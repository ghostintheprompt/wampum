import Foundation
import Darwin

/// Built-in loopback staging target (`127.0.0.1` ephemeral port) for offline rehearsal of
/// OpenAPI mapping, passive header inspection, BOLA/IDOR discovery, and client-patch retest verification.
public final class PlaytestLabServer: @unchecked Sendable {
    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var acceptThread: Thread?
    private var _port: Int = 0
    private var _bolaPatched: Bool = false

    public init() {}

    public var port: Int {
        lock.lock(); defer { lock.unlock() }
        return _port
    }

    public var isRunning: Bool {
        lock.lock(); defer { lock.unlock() }
        return listenFD >= 0 && _port > 0
    }

    public var bolaPatched: Bool {
        get { lock.lock(); defer { lock.unlock() }; return _bolaPatched }
        set { lock.lock(); _bolaPatched = newValue; lock.unlock() }
    }

    @discardableResult
    public func start() throws -> Int {
        lock.lock()
        if listenFD >= 0 && _port > 0 {
            let existing = _port
            lock.unlock()
            return existing
        }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            lock.unlock()
            throw WorkbenchError.invalid("Could not create loopback playtest socket.")
        }
        var yes: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0, Darwin.listen(fd, 16) == 0 else {
            Darwin.close(fd)
            lock.unlock()
            throw WorkbenchError.invalid("Could not bind loopback playtest server on 127.0.0.1.")
        }

        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        let assignedPort = Int(UInt16(bigEndian: bound.sin_port))
        listenFD = fd
        _port = assignedPort

        let thread = Thread { [weak self] in
            self?.acceptLoop(serverFD: fd)
        }
        thread.name = "WampumPlaytestLab"
        acceptThread = thread
        lock.unlock()
        thread.start()
        return assignedPort
    }

    public func stop() {
        lock.lock()
        let fd = listenFD
        listenFD = -1
        _port = 0
        acceptThread = nil
        lock.unlock()
        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }

    deinit {
        stop()
    }

    private func acceptLoop(serverFD: Int32) {
        while true {
            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.accept(serverFD, $0, &clientLen)
                }
            }
            if clientFD < 0 { break }
            handleClient(clientFD)
        }
    }

    private func handleClient(_ fd: Int32) {
        defer { Darwin.close(fd) }
        var tv = timeval(tv_sec: 2, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var buffer = [UInt8](repeating: 0, count: 8192)
        let n = Darwin.read(fd, &buffer, buffer.count)
        guard n > 0 else { return }
        let raw = String(decoding: buffer.prefix(n), as: UTF8.self)
        let lines = raw.components(separatedBy: "\r\n")
        guard let reqLine = lines.first else { return }
        let parts = reqLine.split(separator: " ")
        guard parts.count >= 2 else { return }
        let path = String(parts[1].split(separator: "?").first ?? "/")

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if line.isEmpty { break }
            let kv = line.split(separator: ":", maxSplits: 1)
            if kv.count == 2 {
                headers[kv[0].trimmingCharacters(in: .whitespaces).lowercased()] = kv[1].trimmingCharacters(in: .whitespaces)
            }
        }

        let (status, statusText, extraHeaders, body) = route(path: path, headers: headers)
        let bodyData = Data(body.utf8)
        var resp = "HTTP/1.1 \(status) \(statusText)\r\nContent-Type: application/json\r\nContent-Length: \(bodyData.count)\r\nConnection: close\r\n"
        for (k, v) in extraHeaders {
            resp += "\(k): \(v)\r\n"
        }
        resp += "\r\n"
        let headData = Data(resp.utf8)
        _ = headData.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, headData.count) }
        _ = bodyData.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, bodyData.count) }
    }

    private func route(path: String, headers: [String: String]) -> (Int, String, [(String, String)], String) {
        let misconfigHeaders = [
            ("Server", "LumiereGateway/1.4.2"),
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true")
        ]
        if path == "/openapi.json" {
            let spec = """
            {"openapi":"3.0.3","info":{"title":"Playtest Staging API","version":"1.0"},"security":[{"ApiUser":[]}],"paths":{"/api/v1/health":{"get":{"security":[],"summary":"Health check"}},"/api/v1/invoices/{invoiceId}":{"get":{"summary":"Read tenant invoice"}},"/admin/delete":{"post":{"summary":"Destructive admin reset"}}}}
            """
            return (200, "OK", misconfigHeaders, spec)
        }
        if path == "/api/v1/health" {
            return (200, "OK", misconfigHeaders + [("Set-Cookie", "sid=demo123; Path=/")], #"{"status":"ok","debug":true}"#)
        }
        if path.hasPrefix("/api/v1/invoices/") {
            let invoiceID = String(path.dropFirst("/api/v1/invoices/".count))
            let caller = headers["x-api-user"] ?? ""
            if caller.isEmpty {
                return (401, "Unauthorized", misconfigHeaders, #"{"error":"authentication_required"}"#)
            }
            let patched = bolaPatched
            if invoiceID == "101" {
                if caller == "tenant-a" || !patched {
                    return (200, "OK", misconfigHeaders, #"{"invoice_id":"101","owner":"tenant-a","amount_eur":48200,"iban_last4":"8841"}"#)
                }
                return (403, "Forbidden", misconfigHeaders, #"{"error":"forbidden_cross_tenant"}"#)
            }
            return (404, "Not Found", misconfigHeaders, #"{"error":"not_found"}"#)
        }
        return (404, "Not Found", misconfigHeaders, #"{"error":"route_not_found"}"#)
    }
}
