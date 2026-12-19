# Wampum operator guide

Current main: December 19, 2026. This guide mirrors `Sources/WampumMCP/main.swift`, `Sources/WorkbenchCore/WampumMCPToolCatalog.swift`, and the native SwiftUI panels in `Sources/Wampum/ToolsPanel.swift`.

## Release verification

| Check | Current result |
|---|---|
| `WampumVerify` | **WAMPUM UNIFIED VERIFICATION: 224 passed, 0 failed** |
| Python sandbox-exec / independent oracle | **37-test suite, 0 failures** (16 macOS-only skips on Linux) |
| Swift binary targets | **8**: `Wampum`, `WampumController`, `WampumIntegrity`, `WampumDocument`, `WampumQuality`, `WampumMCP`, `WampumVerify`, `WampumCLI` |
| Native MCP catalog | **19 tools** |

```sh
scripts/build-app.sh
codesign --verify --deep --strict build/Wampum.app
.build/release/WampumVerify
python3 -m unittest discover -s scripts
```

## Native workflows

### Access -> Auth Context Matrix

1. Import saved Nuclei, Nmap, ffuf, Katana, or HTTPX output in **Recon -> Import & Leads**, or complete a scoped recon run.
2. Open **Access -> Auth Context Matrix** and select **Refresh Graph**. The panel uses the active engagement's registered scanner output and falls back to sanitized ranked leads when raw output is unavailable.
3. Map each persona to an existing BOLA identity. The UI shows only credential storage type and header names; values stay in Keychain-backed BOLA rows or memory-only handles.
4. Select **1 · Plan Matrix** to derive horizontal BOLA/IDOR, vertical BFLA, and broken-token-revocation comparisons.
5. Select **2 · Run Approved Matrix** to execute the plan with explicit operator approval. Redirects are refused, no evidence is pinned, and no Finding is promoted.
6. Inspect the `ProbeResponseAnalyzer` tier on each comparison and select **Load Cell** to hand it to `RequestReplayer` or `BolaSweep`.

### Findings -> Exploit Chain Synthesizer

1. Complete an auth-matrix run, inspect a JWT in **Access -> Tokens, Headers & Bundles**, or import correlation-ready scanner output.
2. Open **Findings -> Exploit Chain Synthesizer** and select **Synthesize Chains**.
3. Expand a chain to inspect ordered steps, `AuthorizedScope` status, signal sources, and the redacted receipt digest.
4. Toggle **Include in Report** per chain. Only included review-only chains enter `FindingReport`, SARIF, and engagement bundles.
5. Regenerate or export the report. Chains never create evidence and never promote a Finding.

```text
Recon imports / scoped runs
  -> ScanIngest
  -> AttackPathCorrelation
  -> Access -> Auth Context Matrix
  -> RequestReplayer / BolaSweep handoff
  -> Findings -> Exploit Chain Synthesizer
  -> per-chain Include in Report
  -> FindingReport / SARIF / signed bundle
```

### Live flow ingestion

1. Capture or export a HAR 1.2 archive, Caido JSON, mitmproxy JSONL, or Burp XML file. Keep the export within `32 MB` and `5,000` records.
2. Open **Recon -> Import & Leads -> Live Flow Ingest**, choose the format, and select **Choose Flow Export...**.
3. The ingestor rejects out-of-scope hosts, ignores records outside the engagement window, and discards raw `Authorization`, `Cookie`, API-key, query, and response-body values.
4. Inspect sanitized flows, extracted endpoints and parameter names, `/graphql` operations, and the five `AuthContextMatrix` persona hints.
5. Select **Plan Auth Matrix from Flows** or **Synthesize Chains from Flows** to create review-only plans. Neither action sends a request, creates evidence, or promotes a finding.

## Headless CLI (`WampumCLI`)

`WampumCLI` mirrors the offline engines for terminal and CI use. All output is sorted-key JSON; `--output` writes a file instead of stdout. Commands never execute a request, create evidence, or promote a finding.

```sh
.build/release/WampumCLI correlate --sources sources.json --scope scope.json
.build/release/WampumCLI graphql-audit --endpoint https://api.example.test/graphql --introspection introspection.json --traffic traffic.jsonl --scope scope.json
.build/release/WampumCLI oob-correlate --interactions interactsh.jsonl --probes probes.json --scope scope.json
.build/release/WampumCLI auth-matrix --sources sources.json --scope scope.json --object-ids 1,2
.build/release/WampumCLI synthesize-chains --sources sources.json --signals signals.json --scope scope.json
.build/release/WampumCLI ingest-flows --format har --input flows.har --scope scope.json
.build/release/WampumCLI verify-sarif --file report.sarif.json
.build/release/WampumCLI verify-bundle --bundle path/to/wampum-engagement-CASE-STAMP
```

The `--scope` file uses the same keys as the MCP scope object. `--format` accepts `har`, `caido`, `mitmproxy`, or `burp`.

## Active CLI planners

All plans are frozen `argv` vectors for explicit operator approval. Extra arguments cannot add positional targets. The target host is reauthorized against `AuthorizedScope` immediately before launch.

| Tool | Default arguments | Key blocked overrides |
|---|---|---|
| `nmap` | `-oX <reviewed output> <target>` plus validated extra flags | Target lists, output overrides, NSE scripts, decoys, relay/proxy options, resume files |
| `ffuf` | `-u <FUZZ URL>`, optional `-w <wordlist>`, `-of json -o <output> -s` | URL override, raw request file, output-path override |
| `subfinder` | `-d <host> -silent -oJ -o <output>` | Domain overrides, input lists, output overrides |
| `gau` | `--threads 2 --timeout 15 --o <output> <host>` | Output and config overrides |
| `httpx` | `-u <url> -jsonl -silent -nc -rl 15 -o <output>` | Target lists, redirect following, proxy/resolver, method, output overrides |
| `katana` | `-u <url> -jsonl -silent -nc -fs fqdn -d 2 -rl 10 -o <output>` | URL lists, crawl-scope overrides, headless/browser, proxy/resolver, output overrides |
| `nuclei` | `-u <url> -jsonl -silent -nc -ni -rl 10 -t <reviewed template> -o <output>` | Target lists, code/headless/DAST/fuzz, env vars, proxy/resolver, unapproved Interactsh, output overrides |
| `dalfox` | `url <url> --format json --silence --no-color --worker 4 --delay 100 -o <output>` | Bulk files, blind callbacks, proxy, found-action shell execution, output overrides |
| `sqlmap` | `-u <url> --batch --level=1 --risk=1 --timeout=10 --retries=1` | Target overrides, bulk dumps, proxy/OOB, file-system access, OS/SQL shells, `risk > 1`, `level > 2` |

`httpx` detects ProjectDiscovery's Go binary versus the Python `encode/httpx` wrapper. `nuclei` requires an explicit reviewed template path or starter-pack selection. `proxychains4` is optional and uses `strict_chain` plus `proxy_dns`.

## MCP transport

`WampumMCP` is a native stdio server implementing MCP `2025-03-26` over JSON-RPC 2.0. It supports `initialize`, `tools/list`, and `tools/call`. Every successful call returns a `CallToolResult` with:

- `content`: one text block containing sorted-key JSON.
- `structuredContent`: the same payload as an object.
- `isError`: `false` on success, `true` with `{ok:false,error:...}` on failure.

The catalog in `WampumMCPToolCatalog.swift` is the single source of truth; `tools/list` and the verifier read the same definitions.

## MCP tools (19)

Every tool with an RoE surface accepts the common scope object. Required keys are marked.

| Tool | Required inputs | Optional inputs | Purpose |
|---|---|---|---|
| `wampum_scope_check` | `target` | `port`, `path`, scope | Authorize a target against host/CIDR/port/path rules and the protected-TLD gate. |
| `wampum_audit_jwt` | `token` | none | Offline JWT header/claim/key-header and clock-skew analysis with redacted claim values. |
| `wampum_scan_bundle` | `content` | none | Offline JS/HTTP bundle exposure scan for credentials, sourcemaps, stack traces, debug flags, GraphQL, and internal hosts. |
| `wampum_audit_headers` | `headers` | `status`, `is_https` | Passive security-header, wildcard-CORS, cookie-flag, banner, and redirect audit. |
| `wampum_calculate_cvss` | `vector` | `cwe` | FIRST.org CVSS v3.1 base score and 39-CWE OWASP Web/API/LLM mapping. |
| `wampum_finding_gate` | `claim` | none | Deterministic claim lint for premature severity, self-assigned CVEs, invented taxonomy, and unbacked impact. |
| `wampum_triage_cname` | `subdomain`, `cname_target` | `nxdomain` | Classify dangling CNAME reclaimability versus DNS hygiene. |
| `wampum_artex_plan` | none | `http_origins`, `endpoint_shapes`, `max_intents`, `max_noise`, scope | Derive deduplicated, noise-governed 5-stage exploration intents without executing binaries. |
| `wampum_plan_recon` | `tool`, `target` | `extra_args`, `template_path`, scope | Build and validate a fail-closed CLI command plan without executing it. |
| `wampum_import_report` | `format`, `content` | scope | Validate and sanitize saved recon/proxy output. Formats: `gau`, `httpx`, `nuclei`, `katana`, `dalfox`, `ffuf`, `nmap`, `semgrep`, `caido`, `mitmproxy`. |
| `wampum_correlate_scans` | `sources` | scope | Normalize saved Nuclei/Nmap/ffuf/Katana/HTTPX output and return graph-chaining LEADS. |
| `wampum_plan_lead_probes` | `sources` | `max_leads`, scope | Convert high-priority LEADS into non-redirecting `RequestReplayer`/`BolaSweep` templates. |
| `wampum_mutate_probe` | `url_template` | `method`, `header_names`, `json_body`, `max_mutations`, scope | Generate deterministic URL/Unicode/header/JSON/path mutations without accepting header values. |
| `wampum_plan_auth_matrix` | `sources` | `object_ids`, `max_cells`, scope | Plan the five-persona authorization differential matrix, including review-only POST bodies. |
| `wampum_audit_graphql` | `endpoint` | `introspection`, `traffic`, `production`, `object_ids`, `max_operations`, scope | Audit introspection/query traffic and emit sensitive-field, depth/alias, and authorization-gap review candidates plus five-persona probe plans. |
| `wampum_correlate_oob` | `interactions`, `probes` | `window_start`, `window_end`, scope | Correlate payload-stripped Interactsh callbacks to registered canaries and emit confirmedSignal chain inputs. |
| `wampum_synthesize_chains` | `sources` | `signals`, `max_chains`, scope | Synthesize review-only multi-step chains from correlation paths and redacted auth/JWT/probe/OOB signals. |
| `wampum_ingest_flows` | `format`, `content` | `window_start`, `window_end`, scope | Ingest bounded HAR 1.2 / Caido / mitmproxy / Burp flows; extract endpoints, parameter names, auth header names, and `/graphql` operations while stripping raw values and response bodies. |
| `wampum_verify_bundle` | `bundle_path` | none | Verify a local `wampum-attestation/v1` bundle offline: Ed25519 signature, canonical payload hash, RFC 6962 Merkle root, report digests, and bundled evidence bytes. |

## Common scope object

Scope-accepting tools merge these keys into their input schema:

| Key | Type | Meaning |
|---|---|---|
| `allowed_domains` | array of string | Authorized domains or `*.wildcard` patterns. |
| `allowed_cidrs` | array of string | Authorized IPv4/IPv6 CIDR blocks. |
| `allowed_ports` | array of integer | Authorized TCP/UDP ports; empty means any standard port. |
| `excluded_paths` | array of string | Path prefixes excluded by RoE. |
| `valid_from` | string | Optional ISO-8601 start timestamp. |
| `valid_until` | string | Optional ISO-8601 expiration timestamp. |

### GraphQL -> sensitive-field and authorization probes

1. Capture introspection JSON or raw query/mutation traffic from an authorized GraphQL endpoint.
2. Call `wampum_audit_graphql` with `endpoint`, `production`, and the saved `introspection`/`traffic`.
3. Review `report.findings` for production introspection, sensitive fields, deep nesting, alias batching, subscriptions, and field-authorization candidates.
4. Review `requestPlan.probes` for the five personas and `authMatrixPlan` for POST-body BOLA/BFLA cells. Every plan refuses redirects and requires operator approval.

```text
Introspection JSON / query traffic
  -> GraphQLAuditor
  -> sensitive fields + depth/alias findings
  -> RequestReplayer POST probes (5 personas)
  -> AuthContextMatrix POST cells (body hashes only in receipts)
  -> operator review
```

### OOB -> confirmed blind-injection signal

1. Register each `LeadProbePlanner` or `PayloadMutator` probe with a unique canary ID.
2. Export bounded `interactsh-client -json` JSONL. Raw DNS/HTTP/SMTP payloads are stripped on import.
3. Call `wampum_correlate_oob` with `interactions`, `probes`, and the engagement window.
4. Matching callbacks become `ProbeResponseAnalyzer.confirmedSignal` LEADS; `chain_signals` can be passed to `wampum_synthesize_chains`.

```text
LeadProbePlanner / PayloadMutator canary
  -> payload-stripped Interactsh DNS/HTTP/SMTP callback
  -> OOBSignalCorrelator
  -> ProbeResponseAnalyzer.confirmedSignal
  -> ExploitChainSynthesizer
  -> WAMPUM-EXPLOIT-CHAIN SARIF
```

## Scan source schema

`wampum_correlate_scans`, `wampum_plan_lead_probes`, `wampum_plan_auth_matrix`, and `wampum_synthesize_chains` accept:

```json
{
  "sources": [
    {
      "tool": "httpx",
      "content": "{\"url\":\"https://api.client.test/accounts/101\",\"status_code\":200}",
      "label": "httpx export"
    }
  ]
}
```

`tool` is one of `nuclei`, `nmap`, `ffuf`, `katana`, or `httpx`. `content` is the raw saved output text; `label` is optional. At least one source is required. Parsing is offline, scope-gated, fail-closed, and bounded to 32 MB per source.

## Signal schema for `wampum_synthesize_chains`

Each signal is redacted before hashing or rendering:

```json
{
  "source": "authMatrix",
  "kind": "horizontalBOLA",
  "host": "api.client.test",
  "target": "https://api.client.test/accounts/{redacted}",
  "title": "Cross-tenant object read",
  "detail": "peerTenant read an object owned by lowPrivilege",
  "tier": "confirmedSignal",
  "cwe": "CWE-639",
  "evidence_ids": ["auth-matrix-cell-1"]
}
```

- `source`: `correlation`, `authMatrix`, `jwtInspector`, `probeAnalyzer`, or `oobCorrelator`.
- `kind`: `correlationLead`, `horizontalBOLA`, `verticalBFLA`, `brokenRevocation`, `jwtUnsigned`, `jwtKeyInjection`, `jwtWeakAlgorithm`, `probeReflection`, `probeTiming`, `probeDifferential`, `oobBlindSSRF`, `oobBlindXXE`, `oobCommandInjection`, or `oobTemplateInjection`.
- `tier`: optional `confirmedSignal`, `ambiguous`, or `noise`.
- `evidence_ids` are opaque identifiers, not credential values.

## GraphQL probe schema

`wampum_audit_graphql` accepts:

```json
{
  "endpoint": "https://api.client.test/graphql",
  "production": true,
  "introspection": "{\"data\":{\"__schema\":{...}}}",
  "traffic": "{\"query\":\"query { user { passwordHash role } }\"}",
  "object_ids": ["1", "2"]
}
```

The endpoint must be in `AuthorizedScope`. `introspection` and `traffic` are optional individually, but at least one is required. `production: true` enables the exposed-introspection finding. Probe bodies contain field names and `{id}` placeholders only; credentials are never accepted.

## OOB probe schema

`wampum_correlate_oob` accepts:

```json
{
  "interactions": "{\"protocol\":\"dns\",\"unique-id\":\"wampum-canary-001\",\"timestamp\":\"2026-12-18T12:00:00Z\"}",
  "probes": [
    {
      "probe_id": "lead-ssrf-1",
      "source": "leadProbe",
      "kind": "blindSSRF",
      "canary_id": "wampum-canary-001",
      "host": "api.client.test",
      "target": "https://api.client.test/fetch?url=https://oob.client.test/{id}"
    }
  ],
  "window_start": "2026-12-18T00:00:00Z",
  "window_end": "2026-12-18T23:59:59Z"
}
```

`source` is `leadProbe` or `payloadMutation`; `kind` is `blindSSRF`, `blindXXE`, `blindCommandInjection`, or `blindTemplateInjection`. Canaries must be unique. The window defaults to the scope `valid_from`/`valid_until`, then to the last 24 hours. Every probe target is reauthorized against `AuthorizedScope`.

## Read-only guarantees

- Correlation, lead planning, mutation, auth-matrix planning, GraphQL auditing, OOB correlation, and chain synthesis never execute a probe, create evidence, or promote a Finding.
- Auth-matrix execution requires explicit operator approval, refuses redirects, and uses `RequestReplayer` with the active `AuthorizedScope`.
- Chains are `autoExecute=false`, `requiresOperatorApproval=true`, `createsEvidence=false`, and `promotesFindings=false`.
- Credential values are never accepted by MCP. Plans and receipts contain storage type, header names, and redacted JWT posture only.
