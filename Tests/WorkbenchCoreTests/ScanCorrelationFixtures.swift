import Foundation
@testable import WorkbenchCore

/// Realistic saved-output fixtures for the five supported tools. The values deliberately
/// include credentials and response bodies so tests can prove they never survive ingestion.
enum ScanCorrelationFixtures {
    static let scope = AuthorizedScope(
        ["*.client.test"],
        allowedCIDRs: ["10.20.0.0/24"],
        allowedPorts: [22, 80, 443, 8080, 8443]
    )

    static let nmapXML = """
    <?xml version="1.0"?>
    <nmaprun scanner="nmap" args="nmap -sV -Pn api.client.test app.client.test">
      <host>
        <address addr="10.20.0.9" addrtype="ipv4"/>
        <hostnames><hostname name="api.client.test" type="PTR"/></hostnames>
        <ports>
          <port protocol="tcp" portid="22">
            <state state="open"/>
            <service name="ssh" product="OpenSSH 9.6"/>
          </port>
          <port protocol="tcp" portid="443">
            <state state="open"/>
            <service name="https" product="nginx 1.25"/>
          </port>
          <port protocol="tcp" portid="8443">
            <state state="open"/>
            <service name="https" product="nginx 1.25"/>
          </port>
          <port protocol="tcp" portid="8080">
            <state state="open"/>
            <service name="http-proxy" product="Squid 6.0"/>
          </port>
        </ports>
      </host>
      <host>
        <address addr="10.20.0.10" addrtype="ipv4"/>
        <hostnames><hostname name="app.client.test" type="PTR"/></hostnames>
        <ports>
          <port protocol="tcp" portid="443">
            <state state="open"/>
            <service name="https" product="Caddy"/>
          </port>
        </ports>
      </host>
    </nmaprun>
    """

    static let nucleiJSONL = """
    {"template-id":"wampum-missing-security-headers","matched-at":"https://api.client.test:8443/api/v2/orders/12345?orderId=99&access_token=SECRET-TOKEN","info":{"name":"Missing security headers","severity":"low"},"request":"GET /api/v2/orders/12345?orderId=99&access_token=SECRET-TOKEN HTTP/1.1\\r\\nAuthorization: Bearer SECRET-TOKEN","response":"HTTP/1.1 200 OK\\r\\nSet-Cookie: session=SECRET-SESSION","extracted-results":["SECRET-TOKEN"]}
    {"template-id":"wampum-openapi-exposure","matched-at":"https://api.client.test/docs/openapi.json","info":{"name":"OpenAPI specification exposed","severity":"info"},"request":"GET /docs/openapi.json","response":"{\\"secret\\":\\"SECRET-SPEC\\"}"}
    """

    static let httpxJSONL = """
    {"url":"https://api.client.test:8443/api/v2/orders/12345?orderId=99&access_token=SECRET-TOKEN","input":"api.client.test:8443","scheme":"https","status_code":200,"content_length":512,"response":"SECRET-RESPONSE"}
    {"url":"https://api.client.test/","input":"api.client.test","scheme":"https","status_code":200,"content_length":128}
    {"url":"https://app.client.test/","input":"app.client.test","scheme":"https","status_code":200,"content_length":256}
    """

    static let katanaJSONL = """
    {"request":{"endpoint":"https://api.client.test:8443/api/v2/orders/12345?orderId=99&redirect=https%3A%2F%2Fevil.example","method":"POST","headers":{"Authorization":"Bearer SECRET"},"body":"SECRET-BODY"},"response":{"status_code":200,"body":"SECRET-RESPONSE"}}
    {"request":{"endpoint":"https://api.client.test/login?next=%2Fhome","method":"GET"},"response":{"status_code":302}}
    """

    static let ffufJSON = """
    {"results":[
      {"url":"https://api.client.test:8443/admin","status":403,"length":90,"input":{"FUZZ":"admin"}},
      {"url":"https://api.client.test:8443/config.json","status":200,"length":640,"input":{"FUZZ":"config.json"}},
      {"url":"https://api.client.test:8443/health","status":200,"length":12,"input":{"FUZZ":"health"}}
    ]}
    """

    static var sources: [ScanSource] {
        [
            ScanSource(tool: .nmap, data: Data(nmapXML.utf8), label: "nmap.xml"),
            ScanSource(tool: .httpx, data: Data(httpxJSONL.utf8), label: "httpx.jsonl"),
            ScanSource(tool: .katana, data: Data(katanaJSONL.utf8), label: "katana.jsonl"),
            ScanSource(tool: .ffuf, data: Data(ffufJSON.utf8), label: "ffuf.json"),
            ScanSource(tool: .nuclei, data: Data(nucleiJSONL.utf8), label: "nuclei.jsonl")
        ]
    }

    static func corpus(scope authorizedScope: AuthorizedScope = ScanCorrelationFixtures.scope) throws -> ScanCorpus {
        try ScanIngest.corpus(from: sources, scope: authorizedScope)
    }

    static func source(_ tool: ScanSourceTool) -> ScanSource {
        switch tool {
        case .nmap: return ScanSource(tool: .nmap, data: Data(nmapXML.utf8))
        case .httpx: return ScanSource(tool: .httpx, data: Data(httpxJSONL.utf8))
        case .katana: return ScanSource(tool: .katana, data: Data(katanaJSONL.utf8))
        case .ffuf: return ScanSource(tool: .ffuf, data: Data(ffufJSON.utf8))
        case .nuclei: return ScanSource(tool: .nuclei, data: Data(nucleiJSONL.utf8))
        }
    }

    static func endpointID(host: String, scheme: String = "https", port: Int, pathShape: String) -> String {
        AttackPathCorrelation.CorrelationGraph.endpointID(
            ScanEndpoint(
                host: host,
                scheme: scheme,
                port: port,
                pathShape: pathShape,
                methods: [],
                statusCodes: [],
                sources: []
            )
        )
    }

    static func parameterID(host: String, scheme: String = "https", port: Int, pathShape: String, name: String) -> String {
        AttackPathCorrelation.CorrelationGraph.parameterID(
            endpoint: ScanEndpoint(
                host: host,
                scheme: scheme,
                port: port,
                pathShape: pathShape,
                methods: [],
                statusCodes: [],
                sources: []
            ),
            name: name
        )
    }

    static func findingID(
        host: String,
        scheme: String = "https",
        port: Int,
        pathShape: String,
        templateID: String,
        severity: NucleiResult.Severity = .low
    ) -> String {
        AttackPathCorrelation.CorrelationGraph.findingID(
            ScanFinding(
                host: host,
                scheme: scheme,
                port: port,
                pathShape: pathShape,
                templateID: templateID,
                name: nil,
                severity: severity,
                source: .nuclei
            )
        )
    }
}
