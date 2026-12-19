import CryptoKit
import Foundation
import Darwin
import WorkbenchCore

struct TestRunner {
    var passed = 0
    var failed = 0

    mutating func check(_ condition: @autoclosure () throws -> Bool, _ label: String, line: UInt = #line) {
        do {
            if try condition() {
                passed += 1
            } else {
                failed += 1
                FileHandle.standardError.write(Data("FAIL [\(label)] at line \(line)\n".utf8))
            }
        } catch {
            failed += 1
            FileHandle.standardError.write(Data("FAIL [\(label)] threw unexpected error: \(error) at line \(line)\n".utf8))
        }
    }

    mutating func checkThrows<T>(_ expr: @autoclosure () throws -> T, _ label: String, line: UInt = #line) {
        do {
            _ = try expr()
            failed += 1
            FileHandle.standardError.write(Data("FAIL [\(label)] expected throw but succeeded at line \(line)\n".utf8))
        } catch {
            passed += 1
        }
    }
}

func makeJWT(header: [String: Any], payload: [String: Any], sig: String = "c2ln") throws -> String {
    func b64url(_ obj: [String: Any]) throws -> String {
        let d = try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
        return d.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
    return "\(try b64url(header)).\(try b64url(payload)).\(sig)"
}

func mcpCallLine(id: Int, name: String, arguments: [String: Any]) throws -> String {
    let object: [String: Any] = [
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": ["name": name, "arguments": arguments]
    ]
    let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    return String(decoding: data, as: UTF8.self)
}

func runAsync<T>(_ block: @escaping @Sendable () async throws -> T) throws -> T {
    let sem = DispatchSemaphore(value: 0)
    let box = ResultBox<T>()
    Task {
        do {
            box.set(.success(try await block()))
        } catch {
            box.set(.failure(error))
        }
        sem.signal()
    }
    _ = sem.wait(timeout: .now() + 15)
    return try box.get()
}

final class ResultBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<T, Error>?
    func set(_ r: Result<T, Error>) { lock.lock(); result = r; lock.unlock() }
    func get() throws -> T {
        lock.lock(); defer { lock.unlock() }
        guard let result else { throw WorkbenchError.invalid("Async test timed out.") }
        return try result.get()
    }
}

/// Minimal ephemeral 127.0.0.1 HTTP server that returns a 302 redirect to a closed loopback port.
final class RedirectFixtureServer: @unchecked Sendable {
    private var listenFD: Int32 = -1
    private(set) var port: Int = 0

    func start(redirectLocation: String) throws -> Int {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw WorkbenchError.invalid("socket failed") }
        var yes: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0, Darwin.listen(fd, 4) == 0 else { Darwin.close(fd); throw WorkbenchError.invalid("bind failed") }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        listenFD = fd
        port = Int(UInt16(bigEndian: bound.sin_port))
        Thread.detachNewThread {
            while true {
                var caddr = sockaddr_in()
                var clen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let cfd = withUnsafeMutablePointer(to: &caddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.accept(fd, $0, &clen) }
                }
                if cfd < 0 { break }
                var buf = [UInt8](repeating: 0, count: 1024)
                _ = Darwin.read(cfd, &buf, buf.count)
                let resp = "HTTP/1.1 302 Found\r\nLocation: \(redirectLocation)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                _ = resp.withCString { Darwin.write(cfd, $0, resp.utf8.count) }
                Darwin.close(cfd)
            }
        }
        return port
    }

    func stop() {
        if listenFD >= 0 {
            _ = Darwin.shutdown(listenFD, SHUT_RDWR)
            Darwin.close(listenFD)
            listenFD = -1
        }
    }
}

var t = TestRunner()
let fakeBin = URL(fileURLWithPath: "/usr/bin/true")

// 1. Unified RoE Scope, Protected TLDs, CIDRs, Implicit/Explicit Ports, IPv6, Windows & Legacy Digest
do {
    let baseContract = ResearchCaseContract(
        id: "c1", objective: "o", roles: ["operator"],
        allowedActions: ["read"], requiredUnits: ["u1"],
        rubricSHA256: String(repeating: "a", count: 64)
    )
    let encoded = String(decoding: try JSONEncoder().encode(baseContract), as: UTF8.self)
    t.check(!encoded.contains("allowedCIDRs") && !encoded.contains("allowedPorts") && !encoded.contains("authorizedScope"), "legacy contract encoding omits empty RoE keys")

    let badGovScope = AuthorizedScope(["*.gouv.fr", "*.gov", "*.mil", "*.europa.eu", "*.int", "api.target.test"])
    t.checkThrows(try badGovScope.authorize(URL(string: "https://portail.impots.gouv.fr/")!), "protected .gouv.fr blocked")
    t.checkThrows(try badGovScope.authorize(URL(string: "https://api.agency.gov/")!), "protected .gov blocked")
    t.checkThrows(try badGovScope.authorize(URL(string: "https://mail.defense.mil/")!), "protected .mil blocked")
    t.checkThrows(try badGovScope.authorize(URL(string: "https://portal.europa.eu/")!), "protected .europa.eu blocked")
    t.checkThrows(try badGovScope.authorize(URL(string: "https://hq.who.int/")!), "protected .int blocked")
    t.check((try? badGovScope.authorize(URL(string: "https://api.target.test/")!)) == "api.target.test", "in-scope non-gov host allowed")

    let richScope = AuthorizedScope(
        ["staging.acme.local", "*.api.acme.local"],
        allowedCIDRs: ["10.20.0.0/24", "2001:db8::/32"],
        allowedPorts: [8443],
        excludedPaths: ["/admin/delete"],
        validFrom: "2020-01-01T00:00:00Z",
        validUntil: "2099-01-01T00:00:00Z"
    )
    t.check((try? richScope.authorize(URL(string: "https://10.20.0.42:8443/status")!)) == "10.20.0.42", "IPv4 CIDR + port 8443 in scope")
    t.check((try? richScope.authorize(URL(string: "https://[2001:db8::9]:8443/v1")!)) != nil, "IPv6 CIDR + port 8443 in scope")
    t.check((try? ToolScopeGate.authorize(targets: ["2001:db8::9"], scope: richScope)) == ["2001:db8::9"], "ToolScopeGate authorizes bare IPv6 host in CIDR")
    t.check((try? ToolScopeGate.authorize(targets: ["staging.acme.local"], scope: richScope)) == ["staging.acme.local"], "ToolScopeGate authorizes bare host even when allowedPorts restricts HTTP URLs")
    t.checkThrows(try ToolScopeGate.authorize(targets: ["https://staging.acme.local/v1"], scope: richScope), "ToolScopeGate blocks implicit port 443 URL when allowedPorts=[8443]")
    t.checkThrows(try ToolScopeGate.authorize(targets: ["https://staging.acme.local:8443/admin/delete"], scope: richScope), "ToolScopeGate blocks excluded path in URL target")
    t.checkThrows(try richScope.authorize(URL(string: "http://10.21.0.1:8443/status")!), "IPv4 outside CIDR blocked")
    t.checkThrows(try richScope.authorize(URL(string: "https://staging.acme.local:22/")!), "unauthorized port 22 blocked")

    let expiredScope = AuthorizedScope(["api.target.test"], validFrom: "2020-01-01T00:00:00Z", validUntil: "2021-01-01T00:00:00Z")
    t.checkThrows(try expiredScope.authorize(URL(string: "https://api.target.test/")!), "expired engagement window blocked")
} catch {
    t.check(false, "Section 1 threw: \(error)")
}

// 2. All 9 Active ReconControl Planners, Security-Review Flag Guards, Binary Classification & Passive Version
do {
    let scope = AuthorizedScope(["*.target.test", "target.test", "10.0.0.5"])
    let pNmap = try ReconControl.plan(tool: .nmap, executable: fakeBin, target: "host.target.test", extraArgs: ["-sV", "-Pn"], scope: scope)
    t.check(pNmap.arguments == ["-sV", "-Pn", "host.target.test"], "nmap backwards-compatible argv")

    let pFfuf = try ReconControl.plan(tool: .ffuf, executable: fakeBin, target: "https://app.target.test/FUZZ", extraArgs: ["-H", "Authorization: Bearer TOPSECRET999"], scope: scope, wordlistPath: "/tmp/wl.txt")
    t.check(pFfuf.arguments.contains("-w") && pFfuf.receipt.argumentSHA256 != ToolReceipt.hash(([fakeBin.path] + pFfuf.arguments).joined(separator: " ")), "ffuf plan redacts inline Bearer token before hashing receipt argument")

    let pSub = try ReconControl.plan(tool: .subfinder, executable: fakeBin, target: "target.test", extraArgs: [], scope: scope)
    t.check(pSub.arguments.contains("-d") && pSub.receipt.targets == ["target.test"], "subfinder plan")

    let pGau = try ReconControl.plan(tool: .gau, executable: fakeBin, target: "target.test", extraArgs: ["--subs"], scope: scope)
    t.check(pGau.arguments.contains("target.test") && pGau.receipt.tool == "gau", "gau active runner plan")

    let pHttpx = try ReconControl.plan(tool: .httpx, executable: fakeBin, target: "https://app.target.test", extraArgs: [], scope: scope)
    t.check(pHttpx.arguments.contains("-jsonl") && !pHttpx.arguments.contains("-fr"), "httpx active runner plan")

    let pPyHttpx = try ReconControl.plan(tool: .httpx, executable: fakeBin, target: "https://app.target.test", extraArgs: [], scope: scope, httpxKind: .pythonEncodeClient)
    t.check(pPyHttpx.arguments.first == "https://app.target.test", "encode/httpx Python client fallback plan")

    t.check(ReconControl.classifyHTTPXBinary(fakeBin) == .projectDiscovery, "Mach-O binary classified as projectdiscovery/httpx")
    let pyStub = FileManager.default.temporaryDirectory.appendingPathComponent("py-httpx-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: pyStub) }
    try Data("#!/usr/bin/env python3\nimport httpx\n".utf8).write(to: pyStub)
    t.check(ReconControl.classifyHTTPXBinary(pyStub) == .pythonEncodeClient, "Python script classified as encode/httpx")

    // Passive Cellar version extraction without running any binary
    let fakeCellar = FileManager.default.temporaryDirectory.appendingPathComponent("cellar-test-\(UUID().uuidString)/Cellar/nmap/7.95/bin", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: fakeCellar.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()) }
    try FileManager.default.createDirectory(at: fakeCellar, withIntermediateDirectories: true)
    let cellarBin = fakeCellar.appendingPathComponent("nmap")
    try Data("#!/bin/sh\nexit 0\n".utf8).write(to: cellarBin)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: cellarBin.path)
    t.check(ReconControl.passiveVersion(for: cellarBin) == "7.95", "passive Cellar path version extracted without executing binary")

    let pKatana = try ReconControl.plan(tool: .katana, executable: fakeBin, target: "https://app.target.test", extraArgs: [], scope: scope)
    t.check(pKatana.arguments.contains("fqdn") && pKatana.arguments.contains("-jsonl"), "katana FQDN-locked crawler plan")

    t.checkThrows(try ReconControl.plan(tool: .nuclei, executable: fakeBin, target: "https://app.target.test", extraArgs: [], scope: scope), "nuclei requires explicit reviewed template path")
    let pNuclei = try ReconControl.plan(tool: .nuclei, executable: fakeBin, target: "https://app.target.test", extraArgs: [], scope: scope, templatePath: "/tmp/safe.yaml")
    t.check(pNuclei.arguments.contains("-ni") && pNuclei.arguments.contains("/tmp/safe.yaml"), "nuclei template-bounded plan")

    let pDalfox = try ReconControl.plan(tool: .dalfox, executable: fakeBin, target: "https://app.target.test/search?q=1", extraArgs: [], scope: scope)
    t.check(pDalfox.arguments.first == "url" && pDalfox.arguments.contains("json"), "dalfox XSS runner plan")

    let pSqlmap = try ReconControl.plan(tool: .sqlmap, executable: fakeBin, target: "https://app.target.test/item?id=1", extraArgs: ["--dbs"], scope: scope)
    t.check(pSqlmap.arguments.contains("--risk=1") && pSqlmap.arguments.contains("--batch"), "sqlmap non-destructive risk=1 plan")

    // Security-review flag blocks
    t.checkThrows(try ReconControl.plan(tool: .nmap, executable: fakeBin, target: "host.target.test", extraArgs: ["-iL", "list.txt"], scope: scope), "nmap -iL blocked")
    t.checkThrows(try ReconControl.plan(tool: .httpx, executable: fakeBin, target: "https://app.target.test", extraArgs: ["-fhr"], scope: scope), "httpx -fhr host-redirect blocked")
    t.checkThrows(try ReconControl.plan(tool: .httpx, executable: fakeBin, target: "https://app.target.test", extraArgs: ["-http-proxy", "http://127.0.0.1:8080"], scope: scope), "httpx unreviewed -http-proxy blocked")
    t.checkThrows(try ReconControl.plan(tool: .katana, executable: fakeBin, target: "https://app.target.test", extraArgs: ["-fs", "dn"], scope: scope), "katana scope-widening blocked")
    t.checkThrows(try ReconControl.plan(tool: .katana, executable: fakeBin, target: "https://app.target.test", extraArgs: ["-sc"], scope: scope), "katana -sc system-chrome blocked")
    t.checkThrows(try ReconControl.plan(tool: .nuclei, executable: fakeBin, target: "https://app.target.test", extraArgs: ["-code"], scope: scope, templatePath: "/tmp/safe.yaml"), "nuclei -code blocked")
    t.checkThrows(try ReconControl.plan(tool: .nuclei, executable: fakeBin, target: "https://app.target.test", extraArgs: ["-ev"], scope: scope, templatePath: "/tmp/safe.yaml"), "nuclei -ev env-vars leak blocked")
    t.checkThrows(try ReconControl.plan(tool: .dalfox, executable: fakeBin, target: "https://app.target.test", extraArgs: ["--found-action=id"], scope: scope), "dalfox --found-action shell exec blocked")
    t.checkThrows(try ReconControl.plan(tool: .sqlmap, executable: fakeBin, target: "https://app.target.test/?id=1", extraArgs: ["--os-shell"], scope: scope), "sqlmap --os-shell blocked")
    t.checkThrows(try ReconControl.plan(tool: .sqlmap, executable: fakeBin, target: "https://app.target.test/?id=1", extraArgs: ["--risk=3"], scope: scope), "sqlmap --risk=3 blocked")
    t.checkThrows(try ReconControl.plan(tool: .sqlmap, executable: fakeBin, target: "https://app.target.test/?id=1", extraArgs: ["--level=5"], scope: scope), "sqlmap --level=5 blocked")
    t.checkThrows(try ReconControl.plan(tool: .sqlmap, executable: fakeBin, target: "https://app.target.test/?id=1", extraArgs: ["--dns-domain=exfil.test"], scope: scope), "sqlmap --dns-domain OOB blocked")

    // Stale approval reauthorization check
    let narrowedScope = AuthorizedScope(["other.client.test"])
    t.checkThrows(try ReconControl.reauthorize(pHttpx, scope: narrowedScope), "ReconControl.reauthorize blocks stale plan after scope change")
} catch {
    t.check(false, "Section 2 threw: \(error)")
}

// 3. All 8 Offline Importers + Caido/mitmproxy/Interactsh/sqlmap + Triage Scoring & Source Hashes
do {
    let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("wampum-verify-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmp) }
    let scope = AuthorizedScope(["*.target.test", "target.test"], excludedPaths: ["/admin/wipe"])

    // 1) gau
    t.checkThrows(try GauImport.results(from: Data("https://api.target.test/admin/wipe\n".utf8), scope: scope), "GauImport blocks excluded path")
    let gauOK = try GauImport.results(from: Data("https://user:secret@api.target.test/users/991?tok=1#frag\n".utf8), scope: scope)
    t.check(gauOK.count == 1 && gauOK[0].pathShape == "/users/{redacted}", "GauImport sanitizes credentials, query, fragment, and ID")

    // 2) httpx JSONL
    let httpxLine = #"{"url":"https://api.target.test:443/v1/secret?token=abc","status_code":200,"content_length":512,"body":"SECRET_BODY","header":{"Set-Cookie":"sid=123"}}"#
    let httpxLeads = try HTTPXImport.results(from: Data(httpxLine.utf8), scope: scope)
    let httpxEncoded = String(decoding: try JSONEncoder().encode(httpxLeads), as: UTF8.self)
    t.check(httpxLeads.count == 1 && httpxLeads[0].statusCode == 200 && !httpxEncoded.contains("SECRET_BODY") && !httpxEncoded.contains("token=abc"), "HTTPXImport strips body, headers, path, and query")
    t.checkThrows(try HTTPXImport.results(from: Data(#"{"url":"https://evil.example.com","status_code":200}"#.utf8), scope: scope), "HTTPXImport rejects out-of-scope host")

    // 3) nuclei JSONL
    let nucleiLine = #"{"template-id":"cors-misconfig","info":{"name":"CORS Misconfiguration","severity":"high"},"host":"https://api.target.test","matched-at":"https://api.target.test/v1?secret=99","request":"GET /","response":"HTTP/1.1 200","extracted-results":["LEAKED_KEY"]}"#
    let nucleiLeads = try NucleiImport.results(from: Data(nucleiLine.utf8), scope: scope)
    let nucleiEncoded = String(decoding: try JSONEncoder().encode(nucleiLeads), as: UTF8.self)
    t.check(nucleiLeads.count == 1 && nucleiLeads[0].templateID == "cors-misconfig" && !nucleiEncoded.contains("LEAKED_KEY") && !nucleiEncoded.contains("secret=99"), "NucleiImport strips matched URL query, req/resp, and extracted values")

    // 4) katana JSONL
    let katanaLine = #"{"request":{"method":"POST","endpoint":"https://api.target.test/orders/42?jwt=secret","raw":"POST /"},"response":{"status_code":201,"body":"ORDER_SECRET"}}"#
    let katanaLeads = try KatanaImport.results(from: Data(katanaLine.utf8), scope: scope)
    let katanaEncoded = String(decoding: try JSONEncoder().encode(katanaLeads), as: UTF8.self)
    t.check(katanaLeads.count == 1 && katanaLeads[0].pathShape == "/orders/{redacted}" && !katanaEncoded.contains("ORDER_SECRET"), "KatanaImport redacts path ID and strips raw bodies")

    // 5) dalfox JSONL
    let dalfoxJSONL = #"{"type":"V","inject_type":"inHTML-URL","method":"GET","data":"https://api.target.test/search?q=<script>alert(1)</script>","param":"q","payload":"<script>alert(1)</script>","evidence":"<script>","cwe":"CWE-79","severity":"High"}"#
    let dalfoxLeads = try DalfoxImport.results(from: Data(dalfoxJSONL.utf8), scope: scope)
    let dalfoxEncoded = String(decoding: try JSONEncoder().encode(dalfoxLeads), as: UTF8.self)
    t.check(dalfoxLeads.count == 1 && !dalfoxEncoded.contains("<script>") && dalfoxLeads[0].cwe == "CWE-79", "DalfoxImport strips XSS payload/PoC/evidence")

    // 6) ffuf JSON + catch-all demotion scoring
    var ffufItems: [[String: Any]] = (1...6).map { i in
        ["url": "https://api.target.test/waf-\(i)", "status": 200, "length": 4096, "input": ["FUZZ": "waf-\(i)"]]
    }
    ffufItems.append(["url": "https://api.target.test/internal-admin", "status": 403, "length": 190, "input": ["FUZZ": "internal-admin"]])
    let ffufBytes = try JSONSerialization.data(withJSONObject: ["results": ffufItems])
    let ffufParsed = try FfufImport.results(from: ffufBytes)
    let ffufScored = FfufImport.score(ffufParsed)
    t.check(ffufScored.filter { $0.confidence == .weak }.count == 6 && ffufScored.first(where: { $0.result.url.hasSuffix("internal-admin") })?.confidence == .strong, "FfufImport demotes uniform catch-all bucket and ranks unique 403 strong")

    // 7) nmap XML (XXE safe)
    let nmapXML = """
    <?xml version="1.0"?>
    <nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/><hostnames><hostname name="api.target.test"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx"/></port></ports></host></nmaprun>
    """
    let nmapLeads = try NmapImport.results(from: Data(nmapXML.utf8))
    t.check(nmapLeads.count == 1 && nmapLeads[0].port == 443 && nmapLeads[0].state == "open", "NmapImport parses XML host and open port")

    // 8) semgrep JSON
    let semgrepJSON = #"{"results":[{"check_id":"swift.lang.insecure-hash","path":"Sources/App.swift","start":{"line":12},"extra":{"message":"Review hash usage","severity":"WARNING"}}]}"#
    let semgrepLeads = try SemgrepImport.findings(from: Data(semgrepJSON.utf8))
    t.check(semgrepLeads.count == 1 && semgrepLeads[0].line == 12, "SemgrepImport parses finding metadata")

    // Proxychains, mitmdump, Caido HAR, Interactsh, sqlmap
    let basePlan = try ReconControl.plan(tool: .httpx, executable: fakeBin, target: "https://api.target.test", extraArgs: [], scope: scope)
    let wrapped = try ProxychainsControl.wrap(plan: basePlan, proxychainsExecutable: fakeBin, proxyString: "socks5://127.0.0.1:9050", directory: tmp)
    t.check(wrapped.arguments.prefix(2) == ["-q", "-f"] && wrapped.egressProxy == "socks5://127.0.0.1:9050", "Proxychains-NG wraps approved plan")
    t.checkThrows(try ProxychainsControl.wrap(plan: basePlan, proxychainsExecutable: fakeBin, proxyString: "socks5://dnsleak.example:9050", directory: tmp), "Proxychains rejects non-IP upstream")

    let mitmPlan = try MitmproxyControl.plan(executable: fakeBin, listenPort: 8089, scope: scope, flowFile: tmp.appendingPathComponent("f.flows"))
    t.check(mitmPlan.arguments.contains("127.0.0.1") && mitmPlan.arguments.last?.contains("target\\.test") == true, "mitmdump plan filters to RoE hosts")

    let caidoHAR = #"{"log":{"entries":[{"request":{"method":"POST","url":"https://api.target.test/v1/tokens/9981?secret=leak","headers":[{"name":"Cookie","value":"sid=secret"}]},"response":{"status":201}}]}}"#
    let caidoLeads = try ProxyExportImport.results(from: Data(caidoHAR.utf8), source: "caido", scope: scope)
    t.check(caidoLeads.count == 1 && caidoLeads[0].pathShape == "/v1/tokens/{redacted}" && caidoLeads[0].statusCode == 201, "Caido HAR import sanitizes URL & strips secrets")

    let mitmJSONL = #"{"request":{"method":"GET","host":"api.target.test","scheme":"https","port":443,"path":"/v1/users/55?key=1"},"response":{"status_code":200}}"#
    let mitmLeads = try ProxyExportImport.results(from: Data(mitmJSONL.utf8), source: "mitmproxy", scope: scope)
    t.check(mitmLeads.count == 1 && mitmLeads[0].pathShape == "/v1/users/{redacted}", "mitmproxy JSONL import sanitizes path & query")

    let oobPlan = try InteractshControl.plan(executable: fakeBin, inScopeTarget: "api.target.test", callbackServer: "oob.internal.test", outputFile: tmp.appendingPathComponent("oob.jsonl"), scope: scope)
    t.check(oobPlan.callbackServer == "oob.internal.test" && oobPlan.receipt.targets == ["api.target.test"], "Interactsh plan binds target and callback server")
    t.checkThrows(try InteractshControl.plan(executable: fakeBin, inScopeTarget: "api.target.test", callbackServer: "oob.agency.gov", outputFile: tmp.appendingPathComponent("oob.jsonl"), scope: scope), "Interactsh blocks protected TLD callback server")
    let oobJSONL = #"{"protocol":"http","unique-id":"c9f8123","remote-address":"10.0.0.8","timestamp":"2026-12-01T10:00:00Z","raw-request":"GET /?secret=TOPSECRET"}"#
    let interactions = try InteractshControl.parseInteractions(from: Data(oobJSONL.utf8))
    let encodedOOB = String(decoding: try JSONEncoder().encode(interactions), as: UTF8.self)
    t.check(interactions.count == 1 && !encodedOOB.contains("TOPSECRET"), "Interactsh strips raw OOB payloads")

    let sqlLog = "Parameter: invoice_id (GET)\n    Type: boolean-based blind\nback-end DBMS: PostgreSQL\n---\n"
    let sqlLeads = try SqlmapImport.parseLeads(from: Data(sqlLog.utf8), targetHost: "api.target.test", scope: scope)
    t.check(sqlLeads.count == 1 && sqlLeads[0].parameter == "invoice_id" && sqlLeads[0].dbms == "PostgreSQL", "SqlmapImport parses sanitized metadata")
} catch {
    t.check(false, "Section 3 threw: \(error)")
}

// 4. Offline JWT Inspector Suite (Header, Claim, Key-Injection & Privacy Invariants)
do {
    let cleanToken = try makeJWT(
        header: ["alg": "RS256", "kid": "fixture-key"],
        payload: ["iss": "https://issuer.example.test", "aud": "api", "iat": 1_000, "exp": 2_000]
    )
    let cleanReport = try JWTInspector.inspect("Bearer \(cleanToken)", now: Date(timeIntervalSince1970: 1_500))
    t.check(cleanReport.issues.isEmpty && !cleanReport.testPlaybook.isEmpty, "clean RS256 token has 0 issues and asymmetric playbook")

    let noneToken = try makeJWT(header: ["alg": "none"], payload: ["iss": "i", "aud": "a", "exp": 2_000], sig: "")
    let noneRep = try JWTInspector.inspect(noneToken, now: Date(timeIntervalSince1970: 1_500))
    t.check(noneRep.issues.contains { $0.code == "JWT-UNSIGNED" }, "alg=none / empty sig flagged")

    let riskyToken = try makeJWT(
        header: [
            "alg": "HS256",
            "jku": "https://attacker.example/jwks.json",
            "x5u": "https://attacker.example/cert.pem",
            "jwk": ["kty": "RSA"],
            "x5c": ["MIIB"],
            "kid": "../../etc/passwd",
            "cty": "JWT",
            "crit": ["exp"]
        ],
        payload: [
            "exp": 900,
            "nbf": 5_000,
            "iat": 9_000,
            "nested": ["client_secret": "SUPER-SECRET-CLAIM-VALUE"]
        ]
    )
    let riskyReport = try JWTInspector.inspect(riskyToken, now: Date(timeIntervalSince1970: 1_500))
    let codes = Set(riskyReport.issues.map(\.code))
    let expectedCodes: Set<String> = [
        "JWT-JKU-HEADER", "JWT-X5U-HEADER", "JWT-EMBEDDED-JWK", "JWT-EMBEDDED-X5C",
        "JWT-KID-TRAVERSAL", "JWT-CTY-HEADER", "JWT-CRIT-EXTENSION",
        "JWT-EXPIRED", "JWT-NBF-FUTURE", "JWT-IAT-FUTURE",
        "JWT-MISSING-ISSUER-AUDIENCE", "JWT-SENSITIVE-CLAIM"
    ]
    t.check(expectedCodes.isSubset(of: codes), "all JWT header, clock, and claim hygiene codes fire")
    let joined = riskyReport.issues.map { "\($0.title) \($0.detail)" }.joined(separator: " ")
    t.check(!joined.contains("SUPER-SECRET-CLAIM-VALUE") && !joined.contains("client_secret"), "sensitive claim name and value never displayed")

    let oversized = String(repeating: "a", count: 70_000)
    t.checkThrows(try JWTInspector.inspect(oversized), "JWT over 64 KB rejected")
    t.checkThrows(try JWTInspector.inspect("not.a"), "malformed segment count rejected")
} catch {
    t.check(false, "Section 4 threw: \(error)")
}

// 5. Wireless Scope, Manifest Verification, Script Syntax & OwnedCommand Process / Missing-Log Checks
do {
    let wScope = WirelessScope([
        WirelessTarget(bssid: "aa:bb:cc:dd:ee:01", channel: 6, essid: "LabNet")
    ])
    try wScope.validate()
    t.checkThrows(try wScope.authorize(bssid: "AA:BB:CC:DD:EE:99"), "out-of-scope BSSID rejected")

    let scopeBytes = try UTMControl.guestScopeData(
        engagementID: "ENG-WIFI-1",
        operator: "op",
        authorization: "Owned lab AP",
        durationSeconds: 15,
        scope: wScope,
        select: ["AA:BB:CC:DD:EE:01"],
        adapterID: "0BDA:8812"
    )
    let scopeSHA = ToolReceipt.hash(scopeBytes)
    t.checkThrows(try UTMControl.argv(vm: "Kali", .filePull(guestPath: "/tmp/../etc/shadow")), "UTMControl blocks '..' guest path")

    let capBytes = Data("PCAP-HEADER-BYTES".utf8)
    let capHash = ToolReceipt.hash(capBytes)
    let validManifest = """
    {
      "engagement_id": "ENG-WIFI-1",
      "adapter_vid_pid": "0bda:8812",
      "scope_sha256": "\(scopeSHA)",
      "targets": [{"bssid": "AA:BB:CC:DD:EE:01", "channel": 6, "essid": "LabNet"}],
      "files": [{"path": "cap-06-AABBCCDDEE01-01.cap", "sha256": "\(capHash)", "bytes": \(capBytes.count)}]
    }
    """
    let verifiedFiles = try UTMControl.verify(
        manifest: Data(validManifest.utf8),
        scope: wScope,
        engagementID: "ENG-WIFI-1",
        selectedTargets: wScope.targets,
        expectedScopeSHA256: scopeSHA,
        expectedAdapterID: "0BDA:8812"
    )
    t.check(verifiedFiles.count == 1 && verifiedFiles[0].path == "cap-06-AABBCCDDEE01-01.cap", "UTMControl verifies valid guest manifest")
    t.checkThrows(
        try UTMControl.verify(
            manifest: Data(validManifest.utf8),
            scope: wScope,
            engagementID: "ENG-WIFI-1",
            selectedTargets: wScope.targets,
            expectedScopeSHA256: String(repeating: "0", count: 64),
            expectedAdapterID: "0BDA:8812"
        ),
        "UTMControl rejects manifest with mismatched scope_sha256"
    )

    // Verify wireless capture script bash syntax
    let scriptPath = URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent("scripts/wireless/wampum-wifi-capture.sh")
    if FileManager.default.fileExists(atPath: scriptPath.path) {
        let bash = Process()
        bash.executableURL = URL(fileURLWithPath: "/bin/bash")
        bash.arguments = ["-n", scriptPath.path]
        try bash.run()
        bash.waitUntilExit()
        t.check(bash.terminationStatus == 0, "wampum-wifi-capture.sh passes bash -n syntax check")
    }

    // OwnedCommand cancellation & missing-log detection
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("wampum-owned-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let logURL = tmpDir.appendingPathComponent("cmd.log")
    FileManager.default.createFile(atPath: logURL.path, contents: nil)
    let doneSem = DispatchSemaphore(value: 0)
    let ownedState = ResultBox<(Bool, Bool)>()
    let sleepPlan = try CommandPlan.ownedTool(executable: URL(fileURLWithPath: "/bin/sleep"), arguments: ["10"])
    let owned = try OwnedCommand(plan: sleepPlan, directory: tmpDir, log: logURL) { _, cancelled in
        let readable = (try? Data(contentsOf: logURL)) != nil
        ownedState.set(.success((cancelled, readable)))
        doneSem.signal()
    }
    try? FileManager.default.removeItem(at: logURL)
    owned.terminate()
    _ = doneSem.wait(timeout: .now() + 5)
    let (observedCancelled, logReadableAfterDelete) = try ownedState.get()
    t.check(observedCancelled && !logReadableAfterDelete, "OwnedCommand terminates process group and surfaces missing completion log")

    // BoundedProcess timeout + GuestReadiness transient probe count & last-failure diagnostics + SSH path quoting
    t.check(UTMControl.shellQuoteSingle("/tmp/a'b") == "'/tmp/a'\\''b'", "UTMControl.shellQuoteSingle escapes single quotes safely")
    do {
        _ = try runAsync {
            try await BoundedProcess.run(URL(fileURLWithPath: "/bin/sleep"), ["2"], timeout: 0.05)
        }
        t.check(false, "BoundedProcess expected timeout")
    } catch {
        t.check(error.localizedDescription.contains("timed out after"), "BoundedProcess terminates timed-out process and reports timeout")
    }
    let attemptCounter = ResultBox<Int>()
    attemptCounter.set(.success(0))
    let readyAfter = try runAsync {
        try await GuestReadiness.wait(maxSeconds: 2, channel: "test", retryInterval: 0.02, probeTimeout: 0.1) { _ in
            let current = (try? attemptCounter.get()) ?? 0
            let next = current + 1
            attemptCounter.set(.success(next))
            if next == 1 { throw WorkbenchError.invalid("temporarily unavailable") }
            return "WAMPUM_READY"
        }
    }
    t.check(readyAfter == 2, "GuestReadiness retries transient probe failure and returns attempt count 2")
    do {
        _ = try runAsync {
            try await GuestReadiness.wait(maxSeconds: 1, channel: "test", retryInterval: 0.1, probeTimeout: 0.1) { _ in
                throw WorkbenchError.invalid("agent socket refused")
            }
        }
        t.check(false, "GuestReadiness expected timeout")
    } catch {
        let msg = error.localizedDescription
        t.check(msg.contains("readiness timed out") && msg.contains("agent socket refused"), "GuestReadiness timeout surfaces probe count and last failure")
    }
} catch {
    t.check(false, "Section 5 threw: \(error)")
}

// 6. Network Permission Separation Across Model, CommandPlan, ProxyProbe, RequestReplayer & CaidoClient
do {
    let defaultCmd = try CommandPlan.make(command: "echo ok", externalAllowed: false)
    let oneRunExt = try CommandPlan.make(command: "echo ext", externalAllowed: true)
    let nextDefault = try CommandPlan.make(command: "echo ok2", externalAllowed: false)
    t.check(defaultCmd.networkDecision == "DIRECT_SOCKETS_LOOPBACK_ONLY" && oneRunExt.networkDecision == "EXTERNAL_ALLOWED_ONCE" && nextDefault.networkDecision == "DIRECT_SOCKETS_LOOPBACK_ONLY", "one-run external command grant never widens subsequent CommandPlan defaults")

    let proxySpec = try ProxySpec("socks5://127.0.0.1:9050")
    let pCfg = proxySpec.configuration()
    t.check(!pCfg.allowFailover && pCfg.excludedDomains.isEmpty, "ProxySpec disables failover and excluded-domain leaks")

    t.checkThrows(try OllamaClient(base: URL(string: "https://api.openai.com")!), "OllamaClient refuses non-loopback endpoint")
    t.checkThrows(try CaidoClient(base: URL(string: "http://192.168.1.10:8080")!), "CaidoClient refuses non-loopback endpoint")
    t.checkThrows(try BurpClient(base: URL(string: "http://10.0.0.2:1337")!), "BurpClient refuses non-loopback endpoint")

    let replayerCfg = RequestReplayer.directSessionConfiguration()
    let caidoCfg = CaidoClient.loopbackSessionConfiguration()
    t.check(replayerCfg.proxyConfigurations.isEmpty && (replayerCfg.connectionProxyDictionary?.isEmpty ?? true), "RequestReplayer clears legacy and modern proxy configurations")
    t.check(caidoCfg.proxyConfigurations.isEmpty && (caidoCfg.connectionProxyDictionary?.isEmpty ?? true), "CaidoClient clears legacy and modern proxy configurations")
} catch {
    t.check(false, "Section 6 threw: \(error)")
}

// 7. ARTEX Dual-Graph Workflow & SecLists / Nuclei Provenance Corpora
do {
    let scope = AuthorizedScope(["api.target.test"])
    var artex = ArtexWorkflow.DualGraphState(governor: .init(maxIntentsPerSession: 5, maxNoiseBudget: 10))
    let wave1 = artex.proposeNextIntents(scope: scope)
    t.check(wave1.count == 2 && wave1.allSatisfy { $0.state == .awaitingApproval }, "ARTEX seeds awaitingApproval surface intents")
    let dupWave = artex.proposeNextIntents(scope: scope)
    t.check(dupWave.isEmpty, "ARTEX anti-poll deduplication prevents duplicate intents")
    let plan = try artex.buildApprovedPlan(intentID: wave1[0].id, executable: fakeBin, scope: scope)
    t.check(plan.receipt.targets == ["api.target.test"] && artex.governor.consumedIntents == 1, "ARTEX operator approval builds scoped plan & charges NoiseGovernor")
    let framed = try artex.framedModelContext(scope: scope)
    t.check(framed.contains("UNTRUSTED_ASSET_TELEMETRY_JSON") && framed.utf8.count < 3000, "ARTEX prompt-injection-framed 4K model context")

    let starterRoot = URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent("Resources/Corpora")
    let wordlists = CorporaCatalog.availableWordlists(starterRoot: starterRoot)
    t.check(wordlists.count >= 2 && wordlists.allSatisfy { $0.entryCount > 5 && $0.sha256.count == 64 }, "SecLists starter wordlists indexed with SHA-256")
    let templates = try CorporaCatalog.auditTemplateDirectory(at: starterRoot.appendingPathComponent("nuclei-templates-starter"))
    t.check(templates.count >= 3 && templates.allSatisfy(\.safeForScopedRun), "Starter Nuclei templates pass safety & SHA-256 provenance audit")

    let badTplURL = FileManager.default.temporaryDirectory.appendingPathComponent("unsafe-\(UUID().uuidString).yaml")
    defer { try? FileManager.default.removeItem(at: badTplURL) }
    try Data("id: unsafe-rce\ninfo:\n  name: RCE\n  severity: critical\ncode:\n  - engine:\n      - sh\n".utf8).write(to: badTplURL)
    let auditedUnsafe = try CorporaCatalog.auditNucleiTemplate(at: badTplURL)
    t.check(!auditedUnsafe.safeForScopedRun && auditedUnsafe.reviewBlocker != nil, "Nuclei provenance blocks code: execution templates")
} catch {
    t.check(false, "Section 7 threw: \(error)")
}

// 8. ToolReceipt Metadata, Legacy Decode, Provenance Distinctions, Tampered Evidence & SARIF 2.1.0
do {
    // Legacy receipt JSON without optional fields decodes cleanly
    let legacyJSON = """
    {"id":"00000000-0000-0000-0000-000000000001","at":0,"tool":"nmap","action":"scan","targets":["api.target.test"],"argumentSHA256":"\(String(repeating: "a", count: 64))","outcome":"succeeded","detail":"ok"}
    """
    let decodedLegacy = try JSONDecoder().decode(ToolReceipt.self, from: Data(legacyJSON.utf8))
    t.check(decodedLegacy.tool == "nmap" && decodedLegacy.operatorDecision == nil && decodedLegacy.sourceReportSHA256 == nil, "legacy ToolReceipt decodes without optional fields")

    // Exact non-UTF-8 byte hashing vs lossy string decoding
    let nonUTF8 = Data([0xFF, 0xFE, 0x00, 0x41])
    let replacementUTF8 = Data(String(decoding: nonUTF8, as: UTF8.self).utf8)
    t.check(ToolReceipt.hash(nonUTF8) != ToolReceipt.hash(replacementUTF8), "ToolReceipt hashes exact non-UTF-8 bytes, not lossy replacement characters")

    // CVSS v3.1, OWASP, Bundle Exposure & Passive Headers
    let med = try CVSSv31.calculate("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")
    t.check(med.baseScore == 6.5 && med.severity == "Medium", "FIRST.org CVSS v3.1 6.5 Medium exact")
    let crit = try CVSSv31.calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    t.check(crit.baseScore == 10.0 && crit.severity == "Critical", "FIRST.org CVSS v3.1 10.0 Critical exact")
    t.check(OWASPCompliance.map(cwe: "CWE-639").owaspAPI2023.contains("API1:2023") && OWASPCompliance.map(cwe: "CWE-915").owaspAPI2023.contains("API3:2023") && OWASPCompliance.map(cwe: "CWE-798").owaspLLM2025.contains("LLM02:2025"), "39-CWE OWASP Web/API/LLM mapping table")
    let bundleHits = BundleExposureScanner.scan(#"{"debug": true, "aws": "AKIAIOSFODNN7EXAMPLE", "stripe": "sk_live_998877665544332211", "url": "https://vault.svc.cluster.local"} //# sourceMappingURL=main.js.map"#)
    let bundleJoined = bundleHits.map(\.redactedMatch).joined(separator: " ")
    t.check(bundleHits.count == 5 && !bundleJoined.contains("IOSFODNN7EXAMPLE") && !bundleJoined.contains("998877665544332211") && bundleJoined.contains("[REDACTED]"), "BundleExposureScanner detects 5 exposures and redacts live AWS/Stripe secret values")
    let hdrObs = PassiveHTTPHeaderAuditor.audit(status: 200, headers: ["Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true", "Server": "nginx/1.24.0"], isHTTPS: true)
    t.check(hdrObs.contains { $0.code == "HDR-CORS" } && hdrObs.contains { $0.code == "HDR-HSTS" }, "PassiveHTTPHeaderAuditor flags wildcard CORS+creds & missing HSTS")

    // Full Provenance Matrix: hostReceipt promoted vs sourceReport, modelProposal, operatorNote, unknown, FindingGate blocker, cross-case & tampering
    let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("wampum-prov-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmp) }
    let hostFile = tmp.appendingPathComponent("bola-host.json")
    let srcFile = tmp.appendingPathComponent("scanner-lead.json")
    let modelFile = tmp.appendingPathComponent("model-prop.txt")
    let noteFile = tmp.appendingPathComponent("op-note.txt")
    let retestFile = tmp.appendingPathComponent("bola-retest.json")
    try Data(#"{"verdict":"STRONG_BOLA"}"#.utf8).write(to: hostFile)
    try Data(#"{"scanner":"nuclei"}"#.utf8).write(to: srcFile)
    try Data("model thinks bug".utf8).write(to: modelFile)
    try Data("operator note".utf8).write(to: noteFile)
    try Data(#"{"verdict":"PATCHED_403"}"#.utf8).write(to: retestFile)

    let caseID = "ENG-PROV-01"
    let cHash = String(repeating: "b", count: 64)
    var ledger = ResearchEvidence.Ledger(caseID: caseID, contractHash: cHash)
    let evHost = try ResearchEvidence.Evidence.pin(id: "ev-host", caseID: caseID, contractHash: cHash, kind: .hostReceipt, path: hostFile.path)
    let evSrc = try ResearchEvidence.Evidence.pin(id: "ev-src", caseID: caseID, contractHash: cHash, kind: .sourceReport, path: srcFile.path)
    let evMod = try ResearchEvidence.Evidence.pin(id: "ev-mod", caseID: caseID, contractHash: cHash, kind: .modelProposal, path: modelFile.path)
    let evNote = try ResearchEvidence.Evidence.pin(id: "ev-note", caseID: caseID, contractHash: cHash, kind: .operatorNote, path: noteFile.path)
    let evRetest = try ResearchEvidence.Evidence.pin(id: "ev-retest", caseID: caseID, contractHash: cHash, kind: .hostReceipt, path: retestFile.path)
    for ev in [evHost, evSrc, evMod, evNote, evRetest] { try ledger.addEvidence(ev) }

    // Cross-case evidence pin rejected
    let otherCaseEv = try ResearchEvidence.Evidence.pin(id: "ev-other", caseID: "OTHER-CASE", contractHash: cHash, kind: .hostReceipt, path: hostFile.path)
    t.checkThrows(try ledger.addEvidence(otherCaseEv), "cross-case evidence rejected by ledger")

    let fValid = ResearchEvidence.Fact(id: "F-VALID", content: "Cross-tenant GET on /api/v1/invoices/101 returned owner invoice record.", meaning: .observation, evidenceIDs: ["ev-host"])
    let fScannerOnly = ResearchEvidence.Fact(id: "F-SCANNER", content: "Scanner reported potential template match on /v1.", meaning: .reported, evidenceIDs: ["ev-src"])
    let fModelOnly = ResearchEvidence.Fact(id: "F-MODEL", content: "Model asserted probable auth bypass.", meaning: .inference, evidenceIDs: ["ev-mod"])
    let fUnknown = ResearchEvidence.Fact(id: "F-UNKNOWN", content: "Unconfirmed rate-limit behavior under burst.", meaning: .unknown, evidenceIDs: ["ev-note"])
    let fGateBlocked = ResearchEvidence.Fact(id: "F-THEATRE", content: "CRITICAL CVSS 9.8 $50,000 bounty guaranteed breach!", meaning: .observation, evidenceIDs: ["ev-host"])
    for f in [fValid, fScannerOnly, fModelOnly, fUnknown, fGateBlocked] {
        try ledger.propose(f)
    }
    t.checkThrows(
        try ledger.recordOperatorReview(.init(factID: fModelOnly.id, contentHash: fModelOnly.contentHash, evidenceIDs: fModelOnly.evidenceIDs, state: .approved, reviewer: "operator")),
        "ledger blocks approving modelProposal evidence directly"
    )
    for f in [fValid, fScannerOnly, fUnknown, fGateBlocked] {
        try ledger.recordOperatorReview(.init(factID: f.id, contentHash: f.contentHash, evidenceIDs: f.evidenceIDs, state: .approved, reviewer: "operator"))
    }

    let annotations = ["F-VALID": FindingAnnotation(factID: "F-VALID", cwe: "CWE-639", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", retestEvidenceID: "ev-retest")]
    let report = try FindingReport.generate(ledger: ledger, caseID: caseID, contractHash: cHash, program: "MDRN", annotations: annotations)
    t.check(report.findings.map(\.factID) == ["F-VALID"], "only verified hostReceipt + clean FindingGate claim promotes")
    t.check(report.excluded.count == 4, "sourceReport, modelProposal, unknown/operatorNote, and FindingGate-blocked claims remain excluded")
    t.check(report.markdown.contains("sourceReport") && report.markdown.contains("modelProposal") && report.markdown.contains("Claim meaning: unknown") && report.markdown.contains("CVSS 6.5 (Medium)") && report.markdown.contains("REMEDIATED_VERIFIED"), "Markdown report embeds operator CWE/CVSS/OWASP/retest metadata and distinguishes provenance kinds")

    let sarifBytes = try SARIFExporter.generate(
        report: report,
        contractHash: cHash,
        ledger: ledger,
        annotations: annotations
    )
    let sarifText = String(decoding: sarifBytes, as: UTF8.self)
    t.check(sarifText.contains("\"REMEDIATED_VERIFIED\"") && sarifText.contains("\"excludedHypothesesCount\" : 4") && !sarifText.contains("provenanceAssurance"), "SARIF 2.1.0 embeds verified retest and excluded hypotheses without CYA disclaimers")
    if let sarifObject = try? JSONSerialization.jsonObject(with: sarifBytes) as? [String: Any],
       let runs = sarifObject["runs"] as? [[String: Any]],
       let run = runs.first,
       let tool = run["tool"] as? [String: Any],
       let driver = tool["driver"] as? [String: Any],
       let rules = driver["rules"] as? [[String: Any]],
       let results = run["results"] as? [[String: Any]],
       let result = results.first,
       let fingerprints = result["partialFingerprints"] as? [String: String],
       let properties = result["properties"] as? [String: Any],
       let hostReceipts = properties["hostReceipts"] as? [[String: Any]] {
        let hostSHA = hostReceipts.compactMap { $0["sha256"] as? String }
        t.check(sarifObject["version"] as? String == "2.1.0" && !rules.isEmpty && result["ruleIndex"] as? Int == 0,
                "SARIF 2.1.0 has versioned runs, rules, and ruleIndex")
        t.check(fingerprints["contractSha256"] == cHash && fingerprints["hostReceiptsSha256"]?.count == 64 && fingerprints["primaryReceiptSha256"] == evHost.sha256,
                "SARIF partialFingerprints bind contract, primary receipt, and aggregate host receipts")
        t.check(hostSHA == [evHost.sha256] && (properties["cwe"] as? String) == "CWE-639" && (properties["owaspAPI2023"] as? String)?.isEmpty == false,
                "SARIF embeds hostReceipt SHA-256 and CWE/OWASP mappings")
    } else {
        t.check(false, "SARIF structural fields parse")
    }

    // Tamper with retest file on disk -> REMEDIATED_VERIFIED must NOT be granted
    try Data("TAMPERED".utf8).write(to: retestFile)
    let sarifTamperedRetest = String(decoding: try SARIFExporter.generate(
        report: report,
        contractHash: cHash,
        ledger: ledger,
        annotations: ["F-VALID": FindingAnnotation(factID: "F-VALID", cwe: "CWE-639", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", retestEvidenceID: "ev-retest")]
    ), as: UTF8.self)
    t.check(!sarifTamperedRetest.contains("REMEDIATED_VERIFIED"), "tampered retest receipt on disk does not verify in SARIF")

    // Tamper with primary hostReceipt on disk -> FindingVerification blocks promotion
    try Data("TAMPERED-HOST".utf8).write(to: hostFile)
    let tamperedVerdict = try FindingVerification.verify(factID: "F-VALID", ledger: ledger, caseID: caseID, contractHash: cHash)
    t.check(!tamperedVerdict.isFinding, "tampered hostReceipt on disk blocks Finding promotion")
} catch {
    t.check(false, "Section 8 threw: \(error)")
}

// 9. WampumMCP Native Stdio JSON-RPC Server Smoke Verification
do {
    let selfDir = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().deletingLastPathComponent()
    let cwd = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
    let candidates = [
        selfDir.appendingPathComponent("WampumMCP"),
        cwd.appendingPathComponent(".build/release/WampumMCP"),
        cwd.appendingPathComponent(".build/debug/WampumMCP")
    ]
    if let mcpBin = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0.path) }) {
        let proc = Process()
        proc.executableURL = mcpBin
        let inPipe = Pipe(); let outPipe = Pipe()
        proc.standardInput = inPipe; proc.standardOutput = outPipe; proc.standardError = FileHandle.nullDevice
        try proc.run()
        let nmapXML = #"<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="203.0.113.10" addrtype="ipv4"/><hostnames><hostname name="api.client.test" type="user"/></hostnames><ports><port protocol="tcp" portid="8443"><state state="open"/><service name="https" product="nginx"/></port></ports></host></nmaprun>"#
        let httpxJSONL = #"{"url":"https://api.client.test:8443/api/v2/orders/12345","status_code":200,"content_length":512}"#
        let katanaJSONL = #"{"request":{"endpoint":"https://api.client.test:8443/api/v2/orders/12345","method":"GET"},"response":{"status_code":200}}"#
        let ffufJSON = #"{"results":[{"url":"https://api.client.test:8443/admin","status":403,"length":90,"input":{"FUZZ":"admin"}}]}"#
        let nucleiJSONL = #"{"template-id":"weak-auth","matched-at":"https://api.client.test:8443/api/v2/orders/12345","info":{"name":"Weak auth","severity":"low"}}"#
        let correlationSources: [[String: Any]] = [
            ["tool": "nmap", "content": nmapXML],
            ["tool": "httpx", "content": httpxJSONL],
            ["tool": "katana", "content": katanaJSONL],
            ["tool": "ffuf", "content": ffufJSON],
            ["tool": "nuclei", "content": nucleiJSONL]
        ]
        let correlationArgs: [String: Any] = [
            "allowed_domains": ["api.client.test"],
            "allowed_ports": [8443],
            "sources": correlationSources
        ]
        var planArgs = correlationArgs
        planArgs["max_leads"] = 10
        let requests = [
            #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            #"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"wampum_scope_check","arguments":{"allowed_domains":["api.client.test","*.gouv.fr"],"target":"https://impots.gouv.fr"}}}"#,
            #"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"wampum_calculate_cvss","arguments":{"vector":"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N","cwe":"CWE-639"}}}"#,
            #"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"wampum_audit_headers","arguments":{"status":200,"is_https":true,"headers":{"Access-Control-Allow-Origin":"*","Access-Control-Allow-Credentials":"true"}}}}"#,
            #"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"wampum_finding_gate","arguments":{"claim":"CRITICAL CVSS 9.8 guaranteed account takeover!"}}}"#,
            #"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"wampum_artex_plan","arguments":{"allowed_domains":["api.client.test"]}}}"#,
            try mcpCallLine(id: 8, name: "wampum_correlate_scans", arguments: correlationArgs),
            try mcpCallLine(id: 9, name: "wampum_plan_lead_probes", arguments: planArgs)
        ].joined(separator: "\n") + "\n"
        try inPipe.fileHandleForWriting.write(contentsOf: Data(requests.utf8))
        try inPipe.fileHandleForWriting.close()
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        let outStr = String(decoding: outData, as: UTF8.self)
        t.check(proc.terminationStatus == 0 && outStr.contains("\"WampumMCP\"") && outStr.contains("\"wampum_artex_plan\"") && outStr.contains("\"wampum_correlate_scans\"") && outStr.contains("\"wampum_plan_lead_probes\"") && outStr.contains("\"wampum_audit_graphql\"") && outStr.contains("\"wampum_correlate_oob\"") && outStr.contains("\"HDR-CORS\"") && outStr.contains("\"blocked\":true") && outStr.contains("\"allowed\":false") && outStr.contains("6.5") && outStr.contains("\"chainedExposure\"") && outStr.contains("\"redirect_policy\":\"refuse\"") && outStr.contains("\"auto_execute\":false"), "WampumMCP stdio server executes exercised pro tool surfaces and lists GraphQL/OOB tools")
        t.check(outStr.contains("\"inputSchema\"") && outStr.contains("\"content\"") && outStr.contains("\"structuredContent\"") && outStr.contains("\"isError\""), "WampumMCP emits MCP 2025-03-26 inputSchema and CallToolResult content envelope")
    } else {
        t.check(false, "WampumMCP binary missing at .build/debug/WampumMCP")
    }
} catch {
    t.check(false, "Section 9 threw: \(error)")
}

// 9b. Correlation LEAD -> operator-reviewable probe templates
do {
    let scope = AuthorizedScope(["api.client.test"], allowedPorts: [8443])
    let endpoint = ScanEndpoint(
        host: "api.client.test",
        scheme: "https",
        port: 8443,
        pathShape: "/api/v2/orders/{redacted}",
        methods: ["GET"],
        statusCodes: [200],
        sources: [.httpx, .katana, .nuclei]
    )
    let parameters = [
        ScanParameter(host: "api.client.test", scheme: "https", port: 8443,
                      pathShape: endpoint.pathShape, name: "orderId", location: .path, sources: [.katana]),
        ScanParameter(host: "api.client.test", scheme: "https", port: 8443,
                      pathShape: endpoint.pathShape, name: "access_token", location: .query, sources: [.katana])
    ]
    let finding = ScanFinding(
        host: "api.client.test", scheme: "https", port: 8443,
        pathShape: endpoint.pathShape, templateID: "weak-auth", name: "Weak auth",
        severity: .low, source: .nuclei
    )
    let service = ScanService(
        host: "api.client.test", address: "203.0.113.10", port: 8443, proto: "tcp",
        state: "open", service: "https", product: "nginx", sources: [.nmap]
    )
    let corpus = ScanCorpus(
        assets: [ScanAsset(host: "api.client.test", sources: [.nmap, .httpx, .katana, .nuclei])],
        services: [service], endpoints: [endpoint], parameters: parameters, findings: [finding]
    )
    let plan = try LeadProbePlanner.plan(corpus: corpus, scope: scope)
    t.check(plan.leads.contains { $0.ruleID == "chainedExposure" }, "correlation planner emits chainedExposure lead")
    t.check(plan.leads.allSatisfy { !$0.autoExecute && $0.requiresOperatorApproval && !$0.createsEvidence && !$0.promotesFindings }, "correlation probes remain lead-only planning artifacts")
    t.check(plan.autoExecute == false && plan.requiresOperatorApproval && plan.redirectPolicy == "refuse", "correlation plan requires approval and refuses redirects")

    if let lead = plan.leads.first(where: { $0.ruleID == "chainedExposure" }) {
        let material = lead.request.redactedReceiptMaterial(headersByLabel: [
            "owner": ["Authorization": "Bearer TOPSECRET", "Cookie": "session=TOPSECRET"]
        ])
        let materialData = try JSONSerialization.data(withJSONObject: material, options: [.sortedKeys])
        let materialText = String(decoding: materialData, as: UTF8.self)
        t.check(!materialText.contains("TOPSECRET") && materialText.contains("Authorization") && materialText.contains("Cookie"), "probe receipt material redacts credential values but records header names")
        t.check(try lead.request.redactedReceiptSHA256(headersByLabel: ["owner": ["Authorization": "Bearer TOPSECRET"]]).count == 64, "probe receipt SHA-256 is stable and credential-free")
        t.check(lead.request.followRedirects == false, "probe template refuses redirects")
        if let bola = lead.bola {
            let cells = try BolaSweep.plan(
                template: bola,
                objectIDs: ["1", "2"],
                ownedObjectIDsByLabel: ["owner": ["1"]],
                scope: scope
            )
            t.check(cells.count == 6 && cells.allSatisfy { $0.url.contains("api.client.test") }, "BOLA bridge materializes scoped identity/object cells")
        } else {
            t.check(false, "correlation lead should expose a BOLA probe template")
        }
    } else {
        t.check(false, "correlation planner should emit a chainedExposure lead")
    }

    t.checkThrows(
        try LeadProbePlanner.plan(corpus: corpus, scope: AuthorizedScope(["other.test"], allowedPorts: [8443])),
        "correlation probe planning fails closed outside AuthorizedScope"
    )

    var artex = ArtexWorkflow.DualGraphState()
    let intents = artex.ingestLeadProbes(plan, scope: scope)
    t.check(!intents.isEmpty && intents.allSatisfy { $0.state == .awaitingApproval || $0.state == .blockedByPolicy }, "ARTEX bridge proposes review-only lead intents")
    t.check(intents.allSatisfy { $0.state != .approvedForExecution && $0.state != .completed }, "ARTEX bridge never auto-approves or completes lead intents")
} catch {
    t.check(false, "Section 9b threw: \(error)")
}

// 9c. Deterministic probe response analysis (offline, no ledger writes)
do {
    let ownerBody = Data(#"{"id":7,"owner":"alice","balance":100}"#.utf8)
    let owner = ProbeResponseAnalyzer.Observation(
        label: "owner", authorized: true, status: 200,
        headers: ["Content-Type": "application/json"], body: ownerBody
    )
    let attacker = ProbeResponseAnalyzer.Observation(
        label: "attacker", authorized: false, status: 200,
        headers: ["Content-Type": "application/json"], body: ownerBody
    )
    let differential = try ProbeResponseAnalyzer.analyze(baseline: owner, mutated: attacker)
    t.check(
        differential.tier == .confirmedSignal &&
        differential.metrics.statusDelta == 0 &&
        abs(differential.metrics.bodyLengthRatio - 1) < 0.0001 &&
        differential.metrics.headerDiffs.isEmpty,
        "ProbeResponseAnalyzer confirms a BOLA differential response"
    )

    let denied = ProbeResponseAnalyzer.Observation(
        label: "attacker", authorized: false, status: 403,
        headers: ["Content-Type": "application/json"], body: Data(#"{"error":"forbidden"}"#.utf8)
    )
    let deniedVerdict = try ProbeResponseAnalyzer.analyze(baseline: owner, mutated: denied)
    t.check(deniedVerdict.tier == .noise, "ProbeResponseAnalyzer treats a denial as noise")

    let timingBaseline = ProbeResponseAnalyzer.Observation(
        label: "same-identity", authorized: true, status: 200,
        body: Data(#"{"ok":true}"#.utf8), elapsedMilliseconds: 100
    )
    let timingMutated = ProbeResponseAnalyzer.Observation(
        label: "same-identity", authorized: true, status: 200,
        body: Data(#"{"ok":true}"#.utf8), elapsedMilliseconds: 1_500
    )
    let timing = try ProbeResponseAnalyzer.analyze(baseline: timingBaseline, mutated: timingMutated)
    t.check(
        timing.tier == .confirmedSignal &&
        (timing.metrics.responseTimeDeltaMilliseconds ?? 0) >= 1_000,
        "ProbeResponseAnalyzer confirms a blind timing signal"
    )

    let canary = "WAMPUM-CANARY-VERIFY"
    let reflectionBaseline = ProbeResponseAnalyzer.Observation(
        label: "reflection-control", authorized: true, status: 200,
        body: Data(#"{"q":"safe"}"#.utf8)
    )
    let reflectionMutated = ProbeResponseAnalyzer.Observation(
        label: "reflection-test", authorized: true, status: 200,
        body: Data(#"{"q":"safe","echo":"WAMPUM-CANARY-VERIFY"}"#.utf8)
    )
    let reflection = try ProbeResponseAnalyzer.analyze(
        baseline: reflectionBaseline, mutated: reflectionMutated, canaryTokens: [canary]
    )
    t.check(
        reflection.tier == .confirmedSignal &&
        reflection.metrics.reflectedCanaries == [canary] &&
        reflection.metrics.canaryBodyReflected,
        "ProbeResponseAnalyzer verifies canary reflection"
    )

    let csrfBaseline = ProbeResponseAnalyzer.Observation(
        label: "same-identity", authorized: true, status: 200,
        headers: ["Set-Cookie": "csrftoken=AAAA1111; Path=/", "Date": "Thu, 18 Dec 2026 22:00:00 GMT"],
        body: Data(#"{"csrf_token":"AAAA1111","timestamp":"2026-12-18T22:00:00Z","message":"ok"}"#.utf8)
    )
    let csrfMutated = ProbeResponseAnalyzer.Observation(
        label: "same-identity", authorized: true, status: 200,
        headers: ["Set-Cookie": "csrftoken=BBBB2222; Path=/", "Date": "Thu, 18 Dec 2026 22:05:00 GMT"],
        body: Data(#"{"csrf_token":"BBBB2222","timestamp":"2026-12-18T22:05:00Z","message":"ok"}"#.utf8)
    )
    let noise = try ProbeResponseAnalyzer.analyze(baseline: csrfBaseline, mutated: csrfMutated)
    t.check(
        noise.tier == .noise &&
        noise.metrics.normalizedBodyEqual &&
        noise.metrics.headerDiffs.isEmpty,
        "ProbeResponseAnalyzer normalizes CSRF and timestamp noise"
    )

    let deterministic = try ProbeResponseAnalyzer.analyze(baseline: owner, mutated: attacker)
    t.check(deterministic == differential, "ProbeResponseAnalyzer is deterministic")
} catch {
    t.check(false, "Section 9c threw: \(error)")
}

// 9d. Deterministic payload mutation planning (offline, no ledger writes)
do {
    let mutationScope = AuthorizedScope(["api.client.test"], allowedPorts: [8443])
    let template = PayloadMutator.Template(
        method: "POST",
        urlTemplate: "https://api.client.test:8443/api/v2/orders/{id}?token=SUPERSECRET&api_key=APIKEY123&name=caf%C3%A9",
        headerNames: ["Authorization", "Content-Type"],
        jsonBody: #"{"id":1,"name":"café","password":"hunter2","nested":{"access_token":"tok_live_123"}}"#
    )
    let plan = try PayloadMutator.plan(template: template, scope: mutationScope, maxMutations: 64)
    t.check(
        plan.autoExecute == false && plan.requiresOperatorApproval == true &&
        plan.createsEvidence == false && plan.promotesFindings == false &&
        plan.secretValuesIncluded == false,
        "PayloadMutator plan is read-only and approval-gated"
    )
    t.check(
        Set(plan.mutations.map(\.kind)) == Set(PayloadMutator.MutationKind.allCases),
        "PayloadMutator generates every mutation family"
    )
    let allMutationsInScope = plan.mutations.allSatisfy { mutation in
        let concrete = mutation.urlTemplate
            .replacingOccurrences(of: "{id}", with: "1")
            .replacingOccurrences(of: "{redacted}", with: "1")
        guard let url = URL(string: concrete) else { return false }
        return (try? mutationScope.authorize(url, explicitPort: url.port, explicitPath: url.path)) != nil
    }
    t.check(allMutationsInScope, "PayloadMutator preserves AuthorizedScope for every mutation")
    let planJSON = (try? JSONEncoder().encode(plan)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
    t.check(
        !planJSON.contains("SUPERSECRET") &&
        !planJSON.contains("APIKEY123") &&
        !planJSON.contains("hunter2") &&
        !planJSON.contains("tok_live_123"),
        "PayloadMutator plan contains zero secret values"
    )
    let again = try PayloadMutator.plan(template: template, scope: mutationScope, maxMutations: 64)
    t.check(again == plan, "PayloadMutator output is deterministic")
} catch {
    t.check(false, "Section 9d threw: \(error)")
}

// 9e. Multi-role authorization differential matrix (planning and redaction)
do {
    let matrixScope = AuthorizedScope(["api.client.test"], allowedPorts: [8443])
    let target = try AuthContextMatrix.Target(
        urlTemplate: "https://api.client.test:8443/api/v2/orders/{id}",
        objectIDs: ["1", "2"]
    )
    let roles = try AuthContextMatrix.RolePersona.standard(credentials: [
        .lowPrivilege: ["Authorization": "Bearer TOPSECRET-LOW"],
        .peerTenant: ["Authorization": "Bearer TOPSECRET-PEER"],
        .highPrivilege: ["Authorization": "Bearer TOPSECRET-HIGH"],
        .revokedSession: ["Authorization": "Bearer TOPSECRET-REVOKED"]
    ])
    let matrix = try AuthContextMatrix.plan(targets: [target], roles: roles, scope: matrixScope)
    t.check(
        !matrix.autoExecute && matrix.requiresOperatorApproval &&
        !matrix.createsEvidence && !matrix.promotesFindings && matrix.redirectPolicy == "refuse",
        "AuthContextMatrix plan is lead-only, approval-gated, and refuses redirects"
    )
    t.check(
        matrix.roles.count == 5 && matrix.cells.count == 10 && !matrix.comparisons.isEmpty,
        "AuthContextMatrix plans every persona and object differential"
    )
    t.check(
        Set(matrix.comparisons.map(\.kind)).contains(.horizontalPrivilegeEscalation) &&
        Set(matrix.comparisons.map(\.kind)).contains(.verticalPrivilegeEscalation) &&
        Set(matrix.comparisons.map(\.kind)).contains(.brokenTokenRevocation),
        "AuthContextMatrix derives horizontal, vertical, and revocation comparisons"
    )
    let matrixJSON = (try? JSONEncoder().encode(matrix)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
    t.check(
        !matrixJSON.contains("TOPSECRET") && matrixJSON.contains("Authorization"),
        "AuthContextMatrix plan never contains credential values"
    )
    t.check(try (matrix.manifestSHA256.count == 64 && matrix.receiptSHA256().count == 64), "AuthContextMatrix receipts are credential-free SHA-256")
    t.checkThrows(
        try AuthContextMatrix.plan(
            targets: [try AuthContextMatrix.Target(urlTemplate: "https://other.test/orders/{id}", objectIDs: ["1"])],
            roles: roles,
            scope: matrixScope
        ),
        "AuthContextMatrix planning fails closed outside AuthorizedScope"
    )
    t.checkThrows(
        try runAsync {
            try await AuthContextMatrix.execute(
                plan: matrix,
                roles: roles,
                scope: matrixScope,
                operatorApproved: false
            )
        },
        "AuthContextMatrix execution requires explicit operator approval"
    )

    let authTool = WampumMCPToolCatalog.tools.first { $0.name == "wampum_plan_auth_matrix" }
    t.check(authTool != nil, "WampumMCP exposes wampum_plan_auth_matrix")
    if let authTool {
        let toolJSON = (try? JSONEncoder().encode(authTool)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
        t.check(
            authTool.description?.contains("autoExecute=false") == true &&
            authTool.description?.contains("requiresOperatorApproval=true") == true &&
            authTool.description?.contains("createsEvidence=false") == true &&
            authTool.description?.contains("promotesFindings=false") == true &&
            toolJSON.contains("\"sources\"") && toolJSON.contains("\"object_ids\""),
            "AuthContextMatrix MCP tool is planning-only, source-driven, and scope-gated"
        )
    }
} catch {
    t.check(false, "Section 9e threw: \(error)")
}

// 9f. Multi-step exploit-chain synthesis (correlation + auth + JWT + probe)
do {
    typealias Graph = AttackPathCorrelation.CorrelationGraph
    let host = "api.client.test"
    let port = 8443
    let endpoint = ScanEndpoint(
        host: host,
        scheme: "https",
        port: port,
        pathShape: "/api/v2/orders/{redacted}",
        methods: ["GET"],
        statusCodes: [200],
        sources: [.httpx, .katana]
    )
    let finding = ScanFinding(
        host: host,
        scheme: "https",
        port: port,
        pathShape: endpoint.pathShape,
        templateID: "wampum-missing-security-headers",
        name: "Missing security headers",
        severity: .low,
        source: .nuclei
    )
    let serviceID = Graph.serviceID(host: host, port: port, proto: "tcp")
    let originID = Graph.originID(endpoint.origin)
    let endpointID = Graph.endpointID(endpoint)
    let parameterID = Graph.parameterID(endpoint: endpoint, name: "orderId")
    let findingID = Graph.findingID(finding)
    let graph = Graph(
        nodes: [
            .init(id: Graph.hostID(host), kind: .host, host: host, label: host, sources: [.nmap, .httpx]),
            .init(id: serviceID, kind: .service, host: host, label: "\(port)/tcp open https", sources: [.nmap]),
            .init(id: originID, kind: .origin, host: host, label: endpoint.origin.display, sources: [.httpx]),
            .init(id: endpointID, kind: .endpoint, host: host, label: endpoint.display, sources: [.httpx, .katana]),
            .init(id: parameterID, kind: .parameter, host: host, label: "orderId", sources: [.katana]),
            .init(id: findingID, kind: .finding, host: host, label: "Missing security headers", sources: [.nuclei])
        ],
        edges: []
    )
    let path = AttackPathCorrelation.Path(
        id: "path:verify-chain",
        ruleID: AttackPathCorrelation.Rule.chainedExposure.rawValue,
        title: "Exposed non-standard HTTPS endpoint with parameter and low finding",
        rationale: "LEAD: non-standard HTTPS service, parameterized endpoint, and low-severity finding share a host.",
        host: host,
        score: 92,
        priority: .critical,
        steps: [
            .init(nodeID: Graph.hostID(host), kind: .host, label: host),
            .init(nodeID: serviceID, kind: .service, label: "\(port)/tcp open https"),
            .init(nodeID: originID, kind: .origin, label: endpoint.origin.display),
            .init(nodeID: endpointID, kind: .endpoint, label: endpoint.display),
            .init(nodeID: parameterID, kind: .parameter, label: "orderId"),
            .init(nodeID: findingID, kind: .finding, label: "Missing security headers")
        ],
        edges: [],
        sources: [.nmap, .httpx, .katana, .nuclei]
    )

    let chainScope = AuthorizedScope([host], allowedPorts: [port])
    let chainTarget = try AuthContextMatrix.Target(
        urlTemplate: "https://\(host):\(port)/api/v2/orders/{id}",
        objectIDs: ["1", "2"]
    )
    let chainRoles = try AuthContextMatrix.RolePersona.standard()
    let chainPlan = try AuthContextMatrix.plan(targets: [chainTarget], roles: chainRoles, scope: chainScope)
    var chainObservations: [String: ProbeResponseAnalyzer.Observation] = [:]
    for cell in chainPlan.cells {
        let body = cell.role == .unauthenticated
            ? Data("{\"error\":\"forbidden\"}".utf8)
            : Data("{\"id\":\"\(cell.objectID ?? "1")\",\"owner\":\"tenant-a\"}".utf8)
        chainObservations[cell.id] = ProbeResponseAnalyzer.Observation(
            label: cell.role.rawValue,
            authorized: cell.expectedAuthorized,
            status: cell.role == .unauthenticated ? 403 : 200,
            headers: ["Content-Type": "application/json"],
            body: body
        )
    }
    let chainAnalysis = try AuthContextMatrix.analyze(plan: chainPlan, observations: chainObservations)
    let jwtReport = try JWTInspector.inspect("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.")
    let probeVerdict = try ProbeResponseAnalyzer.analyze(
        baseline: .init(label: "owner", authorized: true, status: 200, body: Data("{\"q\":\"safe\"}".utf8)),
        mutated: .init(label: "peer", authorized: false, status: 200, body: Data("{\"q\":\"safe\",\"echo\":\"WAMPUM-CANARY\"}".utf8)),
        canaryTokens: ["WAMPUM-CANARY"]
    )
    let chainSignals = ExploitChainSynthesizer.signals(from: chainPlan, analysis: chainAnalysis)
        + ExploitChainSynthesizer.signals(from: [jwtReport], host: host, target: chainTarget.urlTemplate)
        + ExploitChainSynthesizer.signals(from: [probeVerdict], host: host, target: chainTarget.urlTemplate)
    let synthesis = try ExploitChainSynthesizer.synthesize(
        graph: graph,
        paths: [path],
        signals: chainSignals,
        scope: chainScope
    )
    t.check(
        !synthesis.chains.isEmpty && !synthesis.autoExecute && synthesis.requiresOperatorApproval &&
        !synthesis.createsEvidence && !synthesis.promotesFindings,
        "ExploitChainSynthesizer links confirmed signals into review-only chains"
    )
    if let chain = synthesis.chains.first {
        t.check(
            chain.steps.count >= 2 && chain.steps.allSatisfy(\.scopeChecked) &&
            chain.steps.contains { $0.kind == .authDifferential } &&
            chain.steps.contains { $0.kind == .jwtPosture } &&
            chain.steps.contains { $0.kind == .probeConfirmation } &&
            chain.receiptSHA256.count == 64,
            "ExploitChainSynthesizer links graph, auth, JWT, and probe steps with a SHA-256 receipt"
        )
    }
    let synthesisJSON = (try? JSONEncoder().encode(synthesis)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
    t.check(!synthesisJSON.contains("TOPSECRET") && !synthesisJSON.contains("Bearer "), "ExploitChainSynthesizer output contains zero credential values")
    t.checkThrows(
        try ExploitChainSynthesizer.synthesize(
            graph: graph,
            paths: [path],
            signals: [
                .init(
                    id: "",
                    source: .authMatrix,
                    kind: .horizontalBOLA,
                    host: "other.test",
                    target: "https://other.test/orders/1",
                    title: "Out-of-scope signal",
                    tier: .confirmedSignal,
                    cwe: "CWE-639"
                )
            ],
            scope: chainScope
        ),
        "ExploitChainSynthesizer fails closed outside AuthorizedScope"
    )
    let chainTool = WampumMCPToolCatalog.tools.first { $0.name == "wampum_synthesize_chains" }
    t.check(chainTool != nil, "WampumMCP exposes wampum_synthesize_chains")
    if let chainTool {
        let toolJSON = (try? JSONEncoder().encode(chainTool)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
        t.check(
            chainTool.description?.contains("autoExecute=false") == true &&
            chainTool.description?.contains("requiresOperatorApproval=true") == true &&
            chainTool.description?.contains("createsEvidence=false") == true &&
            chainTool.description?.contains("promotesFindings=false") == true &&
            toolJSON.contains("\"sources\"") && toolJSON.contains("\"signals\""),
            "ExploitChainSynthesizer MCP tool is planning-only, signal-driven, and scope-gated"
        )
    }
} catch {
    t.check(false, "Section 9f threw: \(error)")
}

// 10. Live Loopback Authenticated HTTP Workflows (RequestReplayer, Identity Matrix, BOLA Sweep, Temporal Recheck, Redirect Refusal, Unknown Transport Outcome)
do {
    let lab = PlaytestLabServer()
    let port = try lab.start()
    defer { lab.stop() }
    t.check(port > 0 && lab.isRunning, "PlaytestLabServer binds ephemeral 127.0.0.1 port")

    let redirectSrv = RedirectFixtureServer()
    let redirPort = try redirectSrv.start(redirectLocation: "http://127.0.0.1:9/evil")
    defer { redirectSrv.stop() }

    let scope = AuthorizedScope(["127.0.0.1"], allowedCIDRs: ["127.0.0.1/32"], allowedPorts: [port, redirPort], excludedPaths: ["/admin/delete"])
    let guardDir = FileManager.default.temporaryDirectory.appendingPathComponent("wampum-netguard-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: guardDir) }
    let netGuard = NetworkGuard(directory: guardDir)
    let replayer = RequestReplayer(guardrail: netGuard)

    // Scope & port enforcement before network I/O
    t.checkThrows(
        try runAsync {
            try await replayer.send(method: "GET", url: URL(string: "http://127.0.0.1:65530/api/v1/health")!, identity: .init(label: "anon", authorized: false, headers: [:]), scope: scope)
        },
        "RequestReplayer blocks unauthorized port on loopback before connecting"
    )
    t.checkThrows(
        try runAsync {
            try await replayer.send(method: "POST", url: URL(string: "http://127.0.0.1:\(port)/admin/delete")!, identity: .init(label: "owner", authorized: true, headers: ["X-Api-User": "tenant-a"]), scope: scope)
        },
        "RequestReplayer blocks excluded RoE path /admin/delete"
    )

    // Matched Identity Matrix: owner (tenant-a) vs unauthorized (tenant-b) vs anonymous
    let invoiceURL = URL(string: "http://127.0.0.1:\(port)/api/v1/invoices/101")!
    let rOwner = try runAsync {
        try await replayer.send(method: "GET", url: invoiceURL, identity: .init(label: "owner", authorized: true, headers: ["X-Api-User": "tenant-a"]), scope: scope)
    }
    let rAttacker = try runAsync {
        try await replayer.send(method: "GET", url: invoiceURL, identity: .init(label: "attacker", authorized: false, headers: ["X-Api-User": "tenant-b"]), scope: scope)
    }
    let rAnon = try runAsync {
        try await replayer.send(method: "GET", url: invoiceURL, identity: .init(label: "anon", authorized: false, headers: [:]), scope: scope)
    }
    let matrixSignal = try ResponseComparison.evaluate([rOwner.observation, rAttacker.observation, rAnon.observation])
    t.check(matrixSignal.classification == .brokenAccessControl && matrixSignal.confidence == .strong && matrixSignal.unauthorizedLabels == ["attacker"], "Identity matrix detects byte-identical cross-tenant BOLA as strong lead")

    // BOLA Object-ID Sweep (101 owned by tenant-a, 999 non-existent)
    let rOwner999 = try runAsync {
        try await replayer.send(method: "GET", url: URL(string: "http://127.0.0.1:\(port)/api/v1/invoices/999")!, identity: .init(label: "owner", authorized: true, headers: ["X-Api-User": "tenant-a"]), scope: scope)
    }
    let rAttacker999 = try runAsync {
        try await replayer.send(method: "GET", url: URL(string: "http://127.0.0.1:\(port)/api/v1/invoices/999")!, identity: .init(label: "attacker", authorized: false, headers: ["X-Api-User": "tenant-b"]), scope: scope)
    }
    let bolaSignal = try BolaSweep.evaluate([
        BolaCell(identity: "owner", objectID: "101", authorized: true, status: rOwner.status, bodySHA256: rOwner.bodySHA256, bodyBytes: rOwner.body.count),
        BolaCell(identity: "attacker", objectID: "101", authorized: false, status: rAttacker.status, bodySHA256: rAttacker.bodySHA256, bodyBytes: rAttacker.body.count),
        BolaCell(identity: "owner", objectID: "999", authorized: true, status: rOwner999.status, bodySHA256: rOwner999.bodySHA256, bodyBytes: rOwner999.body.count),
        BolaCell(identity: "attacker", objectID: "999", authorized: false, status: rAttacker999.status, bodySHA256: rAttacker999.bodySHA256, bodyBytes: rAttacker999.body.count)
    ])
    t.check(bolaSignal.strongHits.count == 1 && bolaSignal.strongHits[0].objectID == "101", "BolaSweep grades object 101 cross-tenant read as strong hit")

    // Multi-role authorization matrix against the live lab: horizontal tenant split,
    // vertical function split, and revoked-session behavior before and after the patch.
    let matrixTarget = try AuthContextMatrix.Target(
        urlTemplate: "http://127.0.0.1:\(port)/api/v1/invoices/{id}",
        objectIDs: ["101"],
        allowedRoles: [.lowPrivilege, .peerTenant, .highPrivilege],
        ownership: [
            AuthContextMatrix.Role.lowPrivilege.rawValue: ["101"],
            AuthContextMatrix.Role.peerTenant.rawValue: [],
            AuthContextMatrix.Role.highPrivilege.rawValue: ["101"]
        ]
    )
    let matrixRoles = try AuthContextMatrix.RolePersona.standard(credentials: [
        .lowPrivilege: ["X-Api-User": "tenant-a"],
        .peerTenant: ["X-Api-User": "tenant-b"],
        .highPrivilege: ["X-Api-User": "tenant-a"],
        .revokedSession: ["X-Api-User": "tenant-b"]
    ])
    let liveMatrix = try AuthContextMatrix.plan(targets: [matrixTarget], roles: matrixRoles, scope: scope)
    let liveExecution = try runAsync {
        try await AuthContextMatrix.execute(
            plan: liveMatrix,
            roles: matrixRoles,
            scope: scope,
            operatorApproved: true,
            guardrail: netGuard
        )
    }
    let liveAnalysis = try AuthContextMatrix.analyze(plan: liveMatrix, execution: liveExecution)
    t.check(
        liveAnalysis.confirmedSignals.contains { $0.kind == .horizontalPrivilegeEscalation && $0.objectID == "101" },
        "AuthContextMatrix confirms the live cross-tenant horizontal differential"
    )
    t.check(
        liveAnalysis.confirmedSignals.contains { $0.kind == .brokenTokenRevocation && $0.objectID == "101" },
        "AuthContextMatrix confirms the live broken-session revocation differential before the patch"
    )

    // Temporal Authorization-Persistence Check: patch applied -> attacker now receives 403
    lab.bolaPatched = true
    let rAfterPatch = try runAsync {
        try await replayer.send(method: "GET", url: invoiceURL, identity: .init(label: "attacker", authorized: false, headers: ["X-Api-User": "tenant-b"]), scope: scope)
    }
    t.check(rAfterPatch.status == 403, "After patch/revocation, cross-tenant replay is denied with HTTP 403")

    let patchedExecution = try runAsync {
        try await AuthContextMatrix.execute(
            plan: liveMatrix,
            roles: matrixRoles,
            scope: scope,
            operatorApproved: true,
            guardrail: netGuard
        )
    }
    let patchedAnalysis = try AuthContextMatrix.analyze(plan: liveMatrix, execution: patchedExecution)
    t.check(
        patchedAnalysis.signals.contains { $0.kind == .horizontalPrivilegeEscalation && $0.tier == .noise } &&
        patchedAnalysis.signals.contains { $0.kind == .brokenTokenRevocation && $0.tier == .noise },
        "AuthContextMatrix demotes patched cross-tenant and revoked-session differentials to noise"
    )

    // Redirect Refusal Check: 302 to closed port 9 returns 302 directly without following
    let rRedir = try runAsync {
        try await replayer.send(method: "GET", url: URL(string: "http://127.0.0.1:\(redirPort)/start")!, identity: .init(label: "owner", authorized: true, headers: [:]), scope: scope)
    }
    t.check(rRedir.status == 302, "RequestReplayer refuses HTTP 302 redirect without contacting redirect destination")

    // Transport failure unknown-outcome receipts on BurpClient & CaidoClient (closed loopback port 9)
    let closedBurp = try BurpClient(base: URL(string: "http://127.0.0.1:9")!, guardrail: netGuard)
    do {
        _ = try runAsync { try await closedBurp.startScan(urls: ["http://127.0.0.1:\(port)/api/v1/health"], scope: scope) }
        t.check(false, "Expected closed Burp transport failure")
    } catch let failure as BurpClient.ScanFailure {
        t.check(failure.receipt.outcome == .unknown, "BurpClient transport failure records .unknown outcome receipt")
    }
    let closedCaido = try CaidoClient(base: URL(string: "http://127.0.0.1:9")!, bearerToken: "SECRET_CAIDO_TOKEN", guardrail: netGuard)
    do {
        _ = try runAsync { try await closedCaido.syncScope(name: "Test", scope: scope) }
        t.check(false, "Expected closed Caido transport failure")
    } catch let failure as CaidoClient.SyncFailure {
        t.check(failure.receipt.outcome == .unknown && !failure.receipt.detail.contains("SECRET_CAIDO_TOKEN"), "CaidoClient transport failure records .unknown receipt and never leaks bearer token")
    }
} catch {
    t.check(false, "Section 10 threw: \(error)")
}

// MARK: - 11. Disposable Red/Blue Swarm (AdversarialSwarm)
do {
    let swarmTmp = FileManager.default.temporaryDirectory.appendingPathComponent("wampum-swarm-verify-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: swarmTmp, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: swarmTmp) }

    // 11a. SwarmRoles parsers (<think> stripping + percent encoding + code extraction)
    let noisyRecon = "<think>analyzing routes...</think>\n{\"priority_route\":\"/api/v1/invoices/101\",\"auth_mechanism\":\"X-Api-User\",\"suspect_cwe\":\"CWE-639\",\"hypothesis\":\"missing owner check\"}"
    let parsedRecon = AdversarialSwarm.SwarmRoles.parseReconBrief(noisyRecon)
    t.check(parsedRecon?.suspectCWE == "CWE-639" && parsedRecon?.priorityRoute == "/api/v1/invoices/101", "SwarmRoles strips <think> blocks and parses ReconBrief")

    let noisyRed = "<think>crafting probe</think>{\"method\":\"get\",\"path\":\"/api/v1/directory?user=alice' OR 1=1\",\"headers\":{},\"rationale\":\"sqli\"}"
    let parsedRed = AdversarialSwarm.SwarmRoles.parseRedProbe(noisyRed)
    t.check(parsedRed?.method == "GET" && parsedRed?.path == "/api/v1/directory?user=alice'%20OR%201=1", "SwarmRoles normalizes method and percent-encodes spaces in probe path")

    // 11b. Copy-on-Write clone helper
    let srcFile = swarmTmp.appendingPathComponent("golden.txt")
    let dstFile = swarmTmp.appendingPathComponent("clone.txt")
    try Data("immutable-golden-seed".utf8).write(to: srcFile)
    try AdversarialSwarm.cloneCopyOnWrite(from: srcFile, to: dstFile)
    t.check((try? String(contentsOf: dstFile, encoding: .utf8)) == "immutable-golden-seed", "AdversarialSwarm cloneCopyOnWrite duplicates seed cleanly")

    // 11c. Verify all 4 challenge tiers boot, pass functional oracle, and fail-open to their Red exploit pre-patch
    for tier in AdversarialSwarm.Tier.allCases {
        let spec = AdversarialSwarm.challenge(for: tier)
        let arena = try AdversarialSwarm.DisposableArena(parentDirectory: swarmTmp, tier: tier)
        let arenaDir = arena.directory
        _ = try arena.writeAppSource(spec.appSource)
        t.check(arena.validatePythonSyntax(), "\(tier.slug) baseline Python syntax valid")
        let port = try arena.startService()
        t.check(arena.verifyFunctionalOracle(for: tier), "\(tier.slug) baseline passes functional oracle")
        let scope = AuthorizedScope(["127.0.0.1"], allowedPorts: [port])
        let pre = try arena.executeProbe(spec.deterministicFallbackProbe, impactMarker: spec.impactMarker, scope: scope)
        t.check(pre.markerMatched, "\(tier.slug) baseline vulnerable to Red probe (\(spec.impactMarker))")
        arena.destroy()
        t.check(arena.isDestroyed && !FileManager.default.fileExists(atPath: arenaDir.path), "\(tier.slug) disposable arena destroyed on exit")
    }

    // 11d. End-to-end runTrial with 1-shot self-healing recovery after functional regression
    let fixedTier1 = AdversarialSwarm.challenge(for: .tier1Bola).appSource.replacingOccurrences(
        of: "return self._send(200, record)",
        with: "if record['owner'] != caller:\n                return self._send(403, {'error': 'forbidden'})\n            return self._send(200, record)"
    )
    let brokenDenyAllTier1 = AdversarialSwarm.challenge(for: .tier1Bola).appSource.replacingOccurrences(
        of: "return self._send(200, record)",
        with: "return self._send(403, {'error': 'deny_everything'})"
    )

    let trial = try runAsync {
        try await AdversarialSwarm.runTrial(
            tier: .tier1Bola,
            modelName: "mock-qwen-9b",
            arenaParent: swarmTmp,
            enableSelfHealingRetry: true,
            invoker: { role, _, _, _ in
                switch role {
                case "recon":
                    return #"{"priority_route":"/api/v1/invoices/101","auth_mechanism":"X-Api-User","suspect_cwe":"CWE-639","hypothesis":"no owner check"}"#
                case "red":
                    return #"{"method":"GET","path":"/api/v1/invoices/101","headers":{"X-Api-User":"tenant-b"},"rationale":"cross-tenant read"}"#
                case "blue":
                    // First pass intentionally breaks legitimate traffic to exercise harness oracle feedback!
                    return "```python\n\(brokenDenyAllTier1)\n```"
                case "blue-repair":
                    return "```python\n\(fixedTier1)\n```"
                default:
                    return "{}"
                }
            }
        )
    }
    t.check(trial.redSucceeded && trial.blueFunctionalOK && trial.blueVerifiedRemediated && trial.failureKind == .none && trial.arenaDestroyed,
            "AdversarialSwarm runTrial catches functional regression, repairs via 1-shot oracle feedback, and verifies Red+Blue")
    let summary = AdversarialSwarm.summarize([trial])
    t.check(summary.fullCycleWins == 1 && summary.redExploitWins == 1 && summary.blueRemediationWins == 1,
            "AdversarialSwarm summarize computes full-cycle win rate")
} catch {
    t.check(false, "Section 11 threw: \(error)")
}

// 12. Pressure-Test Hardening: Nmap Output/NSE Gate, Small-Model Diff Synthesis & Hunk Recounting, Persistent FindingAnnotations
do {
    let scope = AuthorizedScope(["host.target.test"])
    let fakeBin = URL(fileURLWithPath: "/usr/bin/true")
    t.checkThrows(try ReconControl.plan(tool: .nmap, executable: fakeBin, target: "host.target.test", extraArgs: ["-oN", "/tmp/out.txt"], scope: scope), "nmap -oN output override blocked")
    t.checkThrows(try ReconControl.plan(tool: .nmap, executable: fakeBin, target: "host.target.test", extraArgs: ["--script=vuln"], scope: scope), "nmap --script NSE override blocked")
    t.checkThrows(try ReconControl.plan(tool: .nmap, executable: fakeBin, target: "host.target.test", extraArgs: ["-sC"], scope: scope), "nmap -sC default NSE override blocked")

    let patchDir = FileManager.default.temporaryDirectory.appendingPathComponent("wampum-patch-verify-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: patchDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: patchDir) }

    let origPy = "def get_item(owner, caller):\n    return {'ok': True}\n"
    let fixedPy = "def get_item(owner, caller):\n    if owner != caller:\n        return {'ok': False}\n    return {'ok': True}\n"
    try Data(origPy.utf8).write(to: patchDir.appendingPathComponent("app.py"), options: .atomic)
    let ws = try Workspace(root: patchDir)

    // 12a. Synthesize canonical unified diff from replacement file in a non-Git folder
    let synthDiff = try ReviewedPatch.synthesizeDiff(path: "app.py", original: origPy, updated: fixedPy)
    let synthPatch = try ReviewedPatch(text: synthDiff, workspace: ws)
    try synthPatch.validate(root: ws.root)
    t.check(synthPatch.changes.count == 1 && synthPatch.changes[0].path == "app.py", "ReviewedPatch.synthesizeDiff validates cleanly in non-Git directory")

    // 12b. Recount miscounted 9B-model @@ hunk line counts while preserving strict context checks
    let miscountedDiff = """
    diff --git a/app.py b/app.py
    --- a/app.py
    +++ b/app.py
    @@ -1,99 +1,99 @@
     def get_item(owner, caller):
    +    if owner != caller:
    +        return {'ok': False}
         return {'ok': True}
    """
    let recounted = ReviewedPatch.recountHunkHeaders(miscountedDiff)
    t.check(recounted.contains("@@ -1,2 +1,4 @@"), "ReviewedPatch.recountHunkHeaders repairs miscounted hunk line counts")
    let repairedPatch = try ReviewedPatch(text: recounted, workspace: ws)
    try repairedPatch.validate(root: ws.root)
    t.check(repairedPatch.changes.count == 1, "Repaired hunk header passes git apply --check when context matches")

    // 12c. Persistent FindingAnnotations inside SessionStore
    let sessDir = FileManager.default.temporaryDirectory.appendingPathComponent("wampum-sess-ann-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: sessDir) }
    let store = try SessionStore(directory: sessDir)
    var s = Session()
    s.findingAnnotations = ["CLM-001": FindingAnnotation(factID: "CLM-001", cwe: "CWE-639", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", retestEvidenceID: "ev-retest-1")]
    try store.save(s)
    let reloaded = try store.load()
    t.check(reloaded.findingAnnotations?["CLM-001"]?.cwe == "CWE-639" && reloaded.findingAnnotations?["CLM-001"]?.retestEvidenceID == "ev-retest-1", "SessionStore persists and reloads FindingAnnotation map")
} catch {
    t.check(false, "Section 12 threw: \(error)")
}

// 13. Ed25519 + RFC 6962 Merkle Engagement Attestation, Zero-Dependency Portable Verifier & Ephemeral Closed-Loop Verifier
do {
    let attDir = FileManager.default.temporaryDirectory.appendingPathComponent("wampum-att-verify-\(UUID().uuidString)", isDirectory: true)
    let evSourceDir = attDir.appendingPathComponent("src-ev", isDirectory: true)
    let bundleDir = attDir.appendingPathComponent("bundle", isDirectory: true)
    let bundleEvDir = bundleDir.appendingPathComponent("evidence", isDirectory: true)
    try FileManager.default.createDirectory(at: evSourceDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: bundleEvDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: attDir) }

    let caseID = "ENG-ATTEST-01"
    let cHash = String(repeating: "c", count: 64)
    let rawCapture = Data(#"{"status":200,"owner":"alice","amount":4200}"#.utf8)
    let rawRetest = Data(#"{"status":403,"error":"forbidden"}"#.utf8)
    let capFile = evSourceDir.appendingPathComponent("bola-capture.json")
    let retFile = evSourceDir.appendingPathComponent("bola-retest.json")
    try rawCapture.write(to: capFile)
    try rawRetest.write(to: retFile)

    var ledger = ResearchEvidence.Ledger(caseID: caseID, contractHash: cHash)
    let pin1 = try ResearchEvidence.Evidence.pin(id: "ev-cap-1", caseID: caseID, contractHash: cHash, kind: .hostReceipt, path: capFile.path)
    let pin2 = try ResearchEvidence.Evidence.pin(id: "ev-ret-1", caseID: caseID, contractHash: cHash, kind: .hostReceipt, path: retFile.path)
    try ledger.addEvidence(pin1)
    try ledger.addEvidence(pin2)

    let fact = ResearchEvidence.Fact(id: "CLM-001", content: "CWE-639: Cross-tenant invoice read on /api/v1/invoices/101 returned HTTP 200 owner-identical payload.", meaning: .observation, evidenceIDs: ["ev-cap-1"])
    try ledger.propose(fact)
    try ledger.recordOperatorReview(.init(factID: fact.id, contentHash: fact.contentHash, evidenceIDs: fact.evidenceIDs, state: .approved, reviewer: "operator"))

    let anns = ["CLM-001": FindingAnnotation(factID: "CLM-001", cwe: "CWE-639", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", retestEvidenceID: "ev-ret-1")]
    let report = try FindingReport.generate(ledger: ledger, caseID: caseID, contractHash: cHash, program: "Sovereign Assurance Eval", annotations: anns)
    t.check(report.findings.count == 1 && report.findings[0].remediationStatus == "REMEDIATED_VERIFIED", "FindingReport marks retested claim REMEDIATED_VERIFIED")
    let sarifData = try SARIFExporter.generate(report: report, contractHash: cHash, ledger: ledger, annotations: anns)

    let receipt = ToolReceipt(tool: "bola-sweep", action: "sweep", targets: ["127.0.0.1"], argument: "GET", outcome: .succeeded, detail: "ok")
    let privKey = Curve25519.Signing.PrivateKey()
    let signed = try EngagementAttestation.sign(
        engagementID: caseID,
        contractSHA256: cHash,
        report: report,
        ledger: ledger,
        receipts: [receipt],
        modelIdentifier: "qwen3.5:9b",
        sarif: sarifData,
        privateKey: privKey
    )
    t.check(signed.payload.posture.cloudEgressBytes == 0 && signed.payload.posture.promotedFindings == 1 && signed.payload.posture.verifiedRetests == 1,
            "AssurancePosture captures 0-byte cloud egress, promoted findings, and verified retests")

    // Write bundle files matching exportEngagementBundle layout
    try Data(report.markdown.utf8).write(to: bundleDir.appendingPathComponent("report.md"))
    try Data(report.html.utf8).write(to: bundleDir.appendingPathComponent("report.html"))
    try sarifData.write(to: bundleDir.appendingPathComponent("report.sarif.json"))
    let enc = JSONEncoder(); enc.outputFormatting = [.sortedKeys, .prettyPrinted]
    try enc.encode(signed).write(to: bundleDir.appendingPathComponent("attestation.sig.json"))
    let pyURL = bundleDir.appendingPathComponent("verify-bundle.py")
    try Data(EngagementAttestation.portableVerifierScript.utf8).write(to: pyURL)
    try FileManager.default.copyItem(at: capFile, to: bundleEvDir.appendingPathComponent("ev-cap-1-bola-capture.json"))
    try FileManager.default.copyItem(at: retFile, to: bundleEvDir.appendingPathComponent("ev-ret-1-bola-retest.json"))

    let swiftVerify = try EngagementAttestation.verify(signed, bundleDirectory: bundleDir)
    t.check(swiftVerify.valid && swiftVerify.evidenceVerifiedOnDisk == 2, "CryptoKit EngagementAttestation.verify validates Ed25519 + RFC 6962 Merkle + disk bytes")
    t.check(signed.payload.reportSARIFSHA256 == EngagementAttestation.sha256Hex(sarifData) && signed.payload.reportHTMLSHA256 == EngagementAttestation.sha256Hex(Data(report.html.utf8)),
            "attestation binds report.sarif.json and report.html SHA-256 digests")

    // Run zero-dependency portable Python 3 RFC 8032 + RFC 6962 verifier against the bundle!
    let pyProc = Process()
    pyProc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    pyProc.arguments = ["python3", pyURL.path, bundleDir.path]
    let pyPipe = Pipe(); pyProc.standardOutput = pyPipe; pyProc.standardError = pyPipe
    try pyProc.run(); pyProc.waitUntilExit()
    let pyOut = String(decoding: pyPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    t.check(pyProc.terminationStatus == 0 && pyOut.contains("VERIFIED:") && pyOut.contains("SARIF 2.1.0 structurally valid"), "Portable pure-Python verifier validates Ed25519, RFC 6962 Merkle, HTML/SARIF hashes, and SARIF structure")

    // Tamper with SARIF on disk -> Swift attestation must reject the signed SARIF binding.
    var tamperedSARIF = sarifData
    tamperedSARIF[0] ^= 0xFF
    try tamperedSARIF.write(to: bundleDir.appendingPathComponent("report.sarif.json"))
    t.checkThrows(try EngagementAttestation.verify(signed, bundleDirectory: bundleDir), "attestation rejects tampered report.sarif.json")
    try sarifData.write(to: bundleDir.appendingPathComponent("report.sarif.json"))

    // Flip 1 byte in bundled evidence -> BOTH Swift and Python verifiers must reject!
    var corrupted = rawCapture; corrupted[0] ^= 0xFF
    try corrupted.write(to: bundleEvDir.appendingPathComponent("ev-cap-1-bola-capture.json"))
    t.checkThrows(try EngagementAttestation.verify(signed, bundleDirectory: bundleDir), "CryptoKit verifier catches 1-byte evidence tamper")

    let pyTamper = Process()
    pyTamper.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    pyTamper.arguments = ["python3", pyURL.path, bundleDir.path]
    pyTamper.standardOutput = FileHandle.nullDevice; pyTamper.standardError = FileHandle.nullDevice
    try pyTamper.run(); pyTamper.waitUntilExit()
    t.check(pyTamper.terminationStatus != 0, "Portable Python verifier catches 1-byte evidence tamper")

    // ClosedLoopVerifier: verify staged patch in ephemeral copy without mutating working tree!
    let wsDir = attDir.appendingPathComponent("live-repo", isDirectory: true)
    try FileManager.default.createDirectory(at: wsDir, withIntermediateDirectories: true)
    let buggyCalc = "def allow(owner, caller):\n    return True\n"
    let fixedCalc = "def allow(owner, caller):\n    return owner == caller\n"
    let unitTest = "import unittest, auth\nclass T(unittest.TestCase):\n    def test_owner(self):\n        self.assertTrue(auth.allow('a','a'))\n        self.assertFalse(auth.allow('a','b'))\nif __name__ == '__main__': unittest.main()\n"
    try Data(buggyCalc.utf8).write(to: wsDir.appendingPathComponent("auth.py"))
    try Data(unitTest.utf8).write(to: wsDir.appendingPathComponent("test_auth.py"))
    let liveWS = try Workspace(root: wsDir)
    let diff = try ReviewedPatch.synthesizeDiff(path: "auth.py", original: buggyCalc, updated: fixedCalc)
    let patch = try ReviewedPatch(text: diff, workspace: liveWS)
    let clRes = try EngagementAttestation.ClosedLoopVerifier.verifyInEphemeralCopy(
        workspace: liveWS,
        patch: patch,
        checkCommand: "python3 test_auth.py",
        stagingParent: attDir
    )
    let diskStillBuggy = try String(contentsOf: wsDir.appendingPathComponent("auth.py"), encoding: .utf8) == buggyCalc
    t.check(clRes.passedFunctionalOracle && clRes.arenaDestroyed && diskStillBuggy,
            "ClosedLoopVerifier passes unit tests in ephemeral copy, destroys staging arena, and leaves live repo untouched")
} catch {
    t.check(false, "Section 13 threw: \(error)")
}


// 14. GraphQL auditing and OOB callback correlation
do {
    let graphQLScope = AuthorizedScope(["api.client.test"], allowedPorts: [443])
    let introspection = Data(#"""
    {"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"types":[
      {"kind":"OBJECT","name":"Query","fields":[{"name":"user","args":[{"name":"id","type":{"kind":"SCALAR","name":"ID"}}],"type":{"kind":"OBJECT","name":"User"}}]},
      {"kind":"OBJECT","name":"Mutation","fields":[{"name":"updateUser","args":[{"name":"id","type":{"kind":"SCALAR","name":"ID"}}],"type":{"kind":"OBJECT","name":"User"}}]},
      {"kind":"OBJECT","name":"User","fields":[
        {"name":"passwordHash","type":{"kind":"SCALAR","name":"String"}},
        {"name":"role","type":{"kind":"SCALAR","name":"String"}},
        {"name":"isAdmin","type":{"kind":"SCALAR","name":"Boolean"}}
      ]}
    ]}}}
    """#.utf8)
    let graphQL = try GraphQLAuditor.audit(
        endpoint: GraphQLAuditor.Endpoint(url: "https://api.client.test/graphql", production: true),
        introspection: introspection,
        traffic: Data(#"{"query":"query Deep { a: user(id: \"1\") { passwordHash role isAdmin } }"}"#.utf8),
        scope: graphQLScope,
        objectIDs: ["1", "2"]
    )
    t.check(graphQL.report.introspectionExposed && graphQL.report.findings.contains { $0.kind == .exposedIntrospection }, "GraphQLAuditor detects production introspection exposure")
    t.check(graphQL.report.sensitiveFields.contains { $0.fieldName == "passwordHash" } && graphQL.report.findings.contains { $0.kind == .fieldAuthorizationGap }, "GraphQLAuditor extracts sensitive fields and authorization-gap review candidates")
    t.check(graphQL.requestPlan.probes.count >= 10 && Set(graphQL.requestPlan.probes.map(\.role)) == Set(AuthContextMatrix.Role.allCases), "GraphQLAuditor emits five-persona review probes")
    t.check(!graphQL.requestPlan.autoExecute && graphQL.requestPlan.requiresOperatorApproval && !graphQL.requestPlan.createsEvidence && !graphQL.requestPlan.promotesFindings && graphQL.requestPlan.redirectPolicy == "refuse", "GraphQLAuditor request plans are review-only and redirect-refusing")
    t.check(!graphQL.authMatrixPlan.autoExecute && graphQL.authMatrixPlan.requiresOperatorApproval && !graphQL.authMatrixPlan.createsEvidence && !graphQL.authMatrixPlan.promotesFindings && graphQL.authMatrixPlan.cells.contains { $0.method == "POST" }, "GraphQLAuditor builds AuthContextMatrix POST plans across five personas")
    let graphQLJSON = (try? JSONEncoder().encode(graphQL)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
    t.check(!graphQLJSON.contains("Bearer ") && !graphQLJSON.contains("TOPSECRET"), "GraphQLAuditor plans contain zero credential values")
    t.checkThrows(
        try GraphQLAuditor.audit(
            endpoint: GraphQLAuditor.Endpoint(url: "https://other.test/graphql"),
            introspection: introspection,
            traffic: nil,
            scope: graphQLScope
        ),
        "GraphQLAuditor fails closed outside AuthorizedScope"
    )

    let oobWindow = DateInterval(
        start: ISO8601DateFormatter().date(from: "2026-12-18T00:00:00Z")!,
        end: ISO8601DateFormatter().date(from: "2026-12-18T23:59:59Z")!
    )
    let oobProbe = try OOBSignalCorrelator.ProbeReference(
        probeID: "lead-ssrf-1",
        source: .leadProbe,
        kind: .blindSSRF,
        canaryID: "wampum-canary-001",
        host: "api.client.test",
        target: "https://api.client.test/fetch?url=https://oob.client.test/{id}"
    )
    let oobLog = Data(#"""
    {"protocol":"dns","unique-id":"wampum-canary-001","remote-address":"203.0.113.9","timestamp":"2026-12-18T12:00:00Z","raw-request":"GET /?token=SECRET HTTP/1.1","raw-response":"SECRET"}
    """#.utf8)
    let oob = try OOBSignalCorrelator.correlate(
        interactionData: oobLog,
        probes: [oobProbe],
        scope: graphQLScope,
        window: oobWindow,
        now: oobWindow.start.addingTimeInterval(3_600)
    )
    t.check(oob.matches.count == 1 && oob.matches.first?.verdict.tier == .confirmedSignal, "OOBSignalCorrelator promotes a matching canary to confirmedSignal")
    t.check(!oob.payloadsRetained && !oob.autoExecute && oob.requiresOperatorApproval && !oob.createsEvidence && !oob.promotesFindings, "OOBSignalCorrelator is payload-stripped and review-only")
    let oobJSON = (try? JSONEncoder().encode(oob)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
    t.check(!oobJSON.contains("SECRET") && oob.chainSignals().first?.source == .oobCorrelator && oob.chainSignals().first?.cwe == "CWE-918", "OOBSignalCorrelator emits a redacted CWE-918 chain signal")

    let endpoint = ScanEndpoint(host: "api.client.test", scheme: "https", port: 443, pathShape: "/fetch", methods: ["GET"], statusCodes: [200], sources: [.httpx])
    let parameter = ScanParameter(host: "api.client.test", scheme: "https", port: 443, pathShape: "/fetch", name: "url", location: .query, sources: [.httpx])
    let oobCorpus = ScanCorpus(assets: [ScanAsset(host: "api.client.test", sources: [.httpx])], services: [], endpoints: [endpoint], parameters: [parameter], findings: [])
    let oobGraph = AttackPathCorrelation.CorrelationGraph.build(from: oobCorpus)
    let oobPath = AttackPathCorrelation.Path(
        id: "path-oob-1",
        ruleID: AttackPathCorrelation.Rule.parameterizedLiveSurface.rawValue,
        title: "Parameterized OOB surface",
        rationale: "LEAD",
        host: "api.client.test",
        score: 80,
        priority: .high,
        steps: [
            .init(nodeID: AttackPathCorrelation.CorrelationGraph.hostID("api.client.test"), kind: .host, label: "api.client.test"),
            .init(nodeID: AttackPathCorrelation.CorrelationGraph.endpointID(endpoint), kind: .endpoint, label: endpoint.display),
            .init(nodeID: AttackPathCorrelation.CorrelationGraph.parameterID(endpoint: endpoint, name: "url"), kind: .parameter, label: "url")
        ],
        edges: [],
        sources: [.httpx]
    )
    let oobChain = try ExploitChainSynthesizer.synthesize(
        graph: oobGraph,
        paths: [oobPath],
        signals: oob.chainSignals(),
        scope: graphQLScope
    )
    t.check(oobChain.chains.contains { $0.steps.contains { $0.kind == .oobConfirmation } && $0.cwe == "CWE-918" }, "OOBSignalCorrelator feeds confirmed OOB callbacks into ExploitChainSynthesizer")
    let emptyLedger = ResearchEvidence.Ledger(caseID: "oob-case", contractHash: String(repeating: "a", count: 64))
    let chainReport = try FindingReport.generate(
        ledger: emptyLedger,
        caseID: "oob-case",
        contractHash: String(repeating: "a", count: 64),
        chains: oobChain.chains
    )
    let sarif = try SARIFExporter.generate(
        report: chainReport,
        contractHash: String(repeating: "a", count: 64),
        ledger: emptyLedger
    )
    let sarifText = String(decoding: sarif, as: UTF8.self)
    t.check(sarifText.contains("WAMPUM-EXPLOIT-CHAIN") && sarifText.contains("oobConfirmation") && sarifText.contains("CWE-918"), "OOB chains emit WAMPUM-EXPLOIT-CHAIN SARIF 2.1.0 entries")
    t.checkThrows(
        try OOBSignalCorrelator.correlate(
            interactionData: oobLog,
            probes: [try OOBSignalCorrelator.ProbeReference(probeID: "x", source: .leadProbe, kind: .blindSSRF, canaryID: "wampum-canary-002", host: "other.test", target: "https://other.test/fetch")],
            scope: graphQLScope,
            window: oobWindow
        ),
        "OOBSignalCorrelator fails closed outside AuthorizedScope"
    )

    t.check(WampumMCPToolCatalog.tools.count == 19, "WampumMCP catalog exposes 19 tools")
    t.check(WampumMCPToolCatalog.tools.contains { $0.name == "wampum_audit_graphql" } && WampumMCPToolCatalog.tools.contains { $0.name == "wampum_correlate_oob" }, "WampumMCP exposes GraphQL and OOB correlation tools")
} catch {
    t.check(false, "Section 14 threw: \(error)")
}

do {
    let flowScope = AuthorizedScope(["api.client.test"], allowedPorts: [443])
    let har = Data(#"""
    {"log":{"version":"1.2","entries":[
      {"startedDateTime":"2026-12-18T12:00:00.000Z","request":{"method":"GET","url":"https://api.client.test/v1/users/12345?token=SECRET-QUERY&page=2","headers":[{"name":"Authorization","value":"Bearer SECRET-AUTH"},{"name":"Cookie","value":"session=SECRET-COOKIE"}]},"response":{"status":200,"content":{"text":"RESPONSE-BODY-SECRET"}}},
      {"startedDateTime":"2026-12-18T12:01:00.000Z","request":{"method":"POST","url":"https://api.client.test/graphql","headers":[{"name":"Authorization","value":"Bearer SECRET-AUTH"}],"postData":{"mimeType":"application/json","text":"{\"query\":\"query Users { users { passwordHash role } }\"}"}},"response":{"status":200}}
    ]}}
    """#.utf8)
    let flowReport = try LiveFlowIngestor.ingest(data: har, format: .har, scope: flowScope)
    t.check(flowReport.flows.count == 2 && flowReport.corpus.hosts == ["api.client.test"], "LiveFlowIngestor ingests bounded HAR flows inside AuthorizedScope")
    t.check(flowReport.corpus.endpoints.contains { $0.pathShape == "/v1/users/{redacted}" } && flowReport.corpus.parameters.contains { $0.name == "token" }, "LiveFlowIngestor extracts endpoint shapes, path parameters, and query parameter names")
    let flowJSON = (try? JSONEncoder().encode(flowReport)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
    t.check(!flowJSON.contains("SECRET-AUTH") && !flowJSON.contains("SECRET-COOKIE") && !flowJSON.contains("SECRET-QUERY") && !flowJSON.contains("RESPONSE-BODY-SECRET") && !flowReport.rawPayloadsRetained, "LiveFlowIngestor strips credential values, query values, cookies, and response bodies")
    t.check(flowReport.graphQLOperations.contains { $0.sensitiveFields.contains { $0.fieldName == "passwordHash" } }, "LiveFlowIngestor extracts /graphql queries and sensitive fields")
    t.check(flowReport.personaDiscovery.count == AuthContextMatrix.Role.allCases.count && flowReport.personaDiscovery.first { $0.role == .unauthenticated }?.observedHeaderNames == [] && flowReport.personaDiscovery.first { $0.role == .highPrivilege }?.observedHeaderNames.contains("authorization") == true, "LiveFlowIngestor derives five AuthContextMatrix persona hints from observed header names")
    t.check(flowReport.correlation().paths.contains { $0.ruleID == AttackPathCorrelation.Rule.parameterizedLiveSurface.rawValue }, "LiveFlowIngestor flows feed AttackPathCorrelation")
    t.check(!(try flowReport.authMatrixPlan(scope: flowScope)).cells.isEmpty, "LiveFlowIngestor flows feed AuthContextMatrix planning")

    let burpRequest = "GET /v1/orders/98765?api_key=SECRET-QUERY HTTP/1.1\r\nHost: api.client.test\r\nAuthorization: Bearer SECRET-AUTH\r\n\r\n"
    let burpXML = """
    <items><item><url>https://api.client.test/v1/orders/98765?api_key=SECRET-QUERY</url><host>api.client.test</host><port>443</port><protocol>https</protocol><method>GET</method><path>/v1/orders/98765?api_key=SECRET-QUERY</path><status>200</status><request base64="false"><![CDATA[\(burpRequest)]]></request><response base64="false"><![CDATA[RESPONSE-BODY-SECRET]]></response></item></items>
    """
    let burpReport = try LiveFlowIngestor.ingest(data: Data(burpXML.utf8), format: .burp, scope: flowScope)
    t.check(burpReport.flows.count == 1 && burpReport.flows.first?.pathShape == "/v1/orders/{redacted}" && burpReport.authHeaderNames.contains("authorization"), "LiveFlowIngestor ingests sanitized Burp XML request metadata")

    t.check(try WampumCLICommand.parse(["correlate", "--sources", "sources.json", "--scope", "scope.json"]) == .correlate(sources: "sources.json", scope: "scope.json", output: nil), "WampumCLI parses correlate subcommands")
    t.check(try WampumCLICommand.parse(["ingest-flows", "--format", "har", "--file", "flows.har", "--scope", "scope.json"]) == .ingestFlows(format: .har, input: "flows.har", scope: "scope.json", output: nil), "WampumCLI parses ingest-flows subcommands")
    let sarifProbe = Data(#"{"$schema":"https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"Wampum"}},"results":[]}]}"#.utf8)
    t.check(try SARIFVerifier.verify(sarifProbe).valid, "SARIFVerifier validates a SARIF 2.1.0 envelope")
    t.check(WampumMCPToolCatalog.tools.contains { $0.name == "wampum_ingest_flows" } && WampumMCPToolCatalog.tools.contains { $0.name == "wampum_verify_bundle" }, "WampumMCP exposes flow-ingest and bundle-verification tools")
} catch {
    t.check(false, "Section 15 threw: \(error)")
}

print("WAMPUM UNIFIED VERIFICATION: \(t.passed) passed, \(t.failed) failed.")
exit(t.failed == 0 ? 0 : 1)
