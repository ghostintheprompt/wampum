# Wampum

![Wampum artwork: Rockaway marshes, wampum, and jets over Kennedy Airport](Resources/WampumIcon.png)

A sovereign macOS workbench for **air-gapped security verification, engagement governance, and tool engineering**. Inference runs exclusively over loopback (`127.0.0.1`) against local Ollama weights; model output is treated as untrusted data and gated before touching disk, sockets, subprocesses, or deliverables. Built in pure Swift (`CryptoKit`, `Security`, `Network`, `SwiftUI`) with **zero third-party Swift package dependencies**.

Named after finding wampum in the mud and reeds near Kennedy Airport growing up. Source: [github.com/ghostintheprompt/wampum](https://github.com/ghostintheprompt/wampum).

---

## Core Invariants

1. **Loopback Sovereignty (`0 B` Cloud Egress):** Model requests bind strictly to loopback with system proxies cleared, HTTP redirects refused, outbound secrets/aliases masked (`ContentMasker`), and local model weights pinned via `wampum-integrity/v1` SHA-256 manifests (`WampumIntegrity`).
2. **Fail-Closed Scope Mediation (`AuthorizedScope`):** Outward network and CLI actions require an active `ResearchCaseContract` enforcing host/wildcard patterns, IPv4/IPv6 CIDRs, TCP/UDP port allowlists (including scheme defaults `80`/`443`), excluded path prefixes, ISO-8601 validity windows, and a non-disableable block on institutional TLDs (`.gov`, `.mil`, `.gouv.fr`, `.europa.eu`, `.int`).
3. **Proposal → Ephemeral Oracle → Explicit Commit:** Models never mutate files or spawn processes. Code edits synthesize or recount unified diffs (`ReviewedPatch`), pre-test inside disposable `0700` `sandbox-exec` copies (`ClosedLoopVerifier`), and back up originals before write. External commands freeze exact `argv` vectors for operator approval and re-verify contract digests immediately prior to execution.
4. **Evidence-Gated Promotion & Signed Custody:** A claim promotes to a `Finding` only when operator-approved in `ResearchEvidence.Ledger`, clean of `FindingGate` blockers, and backed by on-disk `hostReceipt` captures whose SHA-256 verifies at export time. Scanner imports (`sourceReport`) and `modelProposal` items cannot self-promote.

---

## Architecture & Subsystems

| Surface / Module | Technical Mechanism & Guarantees |
| :--- | :--- |
| **Code, Diff Synthesis & Checks** (`ReviewedPatch`, `ClosedLoopVerifier`) | Syntax-highlighted editor, bounded workspace search (`1 MiB`/file, `16 MiB`/run), `SourceQuoteReview` exact-quote verification, `Build from MD` (`84 KB` prioritized source cap), `git diff --no-index` diff synthesis + `@@` hunk-count repair for 7B–14B models, and loopback-confined `sandbox-exec` task execution. |
| **Sandboxed Document Assembly** (`WampumDocument`, `WampumQuality`) | Byte-windowed multi-source allocation (`ResearchSourcePlan`), zero-network `sandbox-exec` subject vs. independent-oracle verification (`scripts/document-check.py`), and rubric/extraction-gap release gating. |
| **Controlled Browser & Lease** (`BrowserModel`, `WampumController`) | Isolated Chrome bridge over JSON-RPC stdio (`@playwright/mcp`, service workers & downloads disabled, personal profile untouched) with `AuthorizedScope` checks and single-action approval. Optional 15-minute external MCP lease (`20` proposals, `120` RPCs, `256 KB` cap). |
| **Scoped Recon & Proxies** (`ReconControl`, `ProxychainsControl`) | Frozen-`argv` runners for `nmap`, `ffuf`, `subfinder`, `gau`, `httpx` (Mach-O vs. Python wrapper detection), `katana`, `nuclei` (`CorporaCatalog` template safety audit + `-ni`), `dalfox`, `sqlmap` (`--risk=1 --level<=2`), `docker`, loopback `Caido` / `mitmdump` / `Burp`, and payload-stripped `interactsh-client`. Blocks target-list, redirect, output-path, and NSE/code/shell flags; redacts auth tokens prior to hashing; optional `proxychains4` (`strict_chain` + `proxy_dns`). |
| **Sanitizing Importers & ARTEX** (`ArtexWorkflow`, `*Import`) | Scope-filtered, header/cookie/query-stripped ingestion (`32 MB` / `5,000`-record cap) for `nmap`, `ffuf`, `semgrep`, `gau`, `httpx`, `nuclei`, `katana`, `dalfox`, `caido`, and `mitmproxy`. Feeds `ArtexWorkflow`'s deduplicated Asset + 5-stage Intent graphs under `NoiseGovernor` budgets. |
| **Access, Headers & Offline Audit** (`AuthContextMatrix`, `RequestReplayer`, `BolaSweep`) | Native **Access → Auth Context Matrix** sub-tab: refresh the active correlation graph, map BOLA identities by header name only, plan/execute the five-persona matrix, inspect `ProbeResponseAnalyzer` tiers, and hand a selected comparison to `RequestReplayer`/`BolaSweep`. Multi-role authorization differential planning across `unauthenticated`, `lowPrivilege`, `peerTenant`, `highPrivilege`, and `revokedSession` personas, with horizontal BOLA/IDOR, vertical BFLA, and broken-token-revocation comparisons. Credentials stay in memory-only handles or macOS Keychain accounts and are excluded from plan and receipt hashes. Also non-redirecting `BolaSweep` and `RequestReplayer` matrices (reusable headers in macOS Keychain via non-blocking `kSecUseAuthenticationUISkip`), temporal revocation rechecks, CNAME takeover triage, `JWTInspector`, `BundleExposureScanner`, `PassiveHTTPHeaderAuditor` (paste or scoped `GET` + `hostReceipt` pin), and a 1-click loopback `PlaytestLabServer`. |
| **GraphQL & OOB Correlation** (`GraphQLAuditor`, `OOBSignalCorrelator`) | Offline introspection and raw query/mutation parsing for types, queries, mutations, subscriptions, sensitive fields, and deep/aliased selections. Emits five-persona POST probes and `AuthContextMatrix` plans with `AuthorizedScope`, redirect refusal, and zero credential values. Correlates payload-stripped Interactsh DNS/HTTP/SMTP callbacks to `LeadProbePlanner`/`PayloadMutator` canaries, promotes matches to `ProbeResponseAnalyzer.confirmedSignal`, and feeds `ExploitChainSynthesizer` plus `WAMPUM-EXPLOIT-CHAIN` SARIF. |
| **Live Flow & Headless CLI** (`LiveFlowIngestor`, `WampumCLI`, `SARIFVerifier`, `AttestationBundleVerifier`) | Bounded HAR 1.2 and sanitized Caido/mitmproxy/Burp ingestion (`32 MB` / `5,000` records) inside `AuthorizedScope` and the engagement window. Extracts REST endpoints, path/query parameter names, authentication header names, and `/graphql` operations while discarding raw credential values, cookies, API keys, query values, and response bodies. Feeds `AttackPathCorrelation`, `GraphQLAuditor`, and five-persona `AuthContextMatrix` planning. `WampumCLI` exposes the same scope-gated offline workflows headlessly; `SARIFVerifier` validates SARIF 2.1.0 envelopes and `AttestationBundleVerifier` verifies `wampum-attestation/v1` bundles offline. |
| **802.11 Wireless Capture** (`UTMControl`, `GuestReadiness`) | Manages Linux UTM guests (`utmctl` AppleEvents or `SSHRunner`), verifies USB `VID:PID` (`8812au`) and managed-mode recovery, enforces channel/BSSID RoE locks, and validates SHA-256 `.cap` manifests before pinning. |
| **AI Probes & Red/Blue Swarm** (`AdversarialSwarm`, `AIRedTeam`) | Endpoint discovery, prompt-injection/RAG/agency boundary suites, and a disposable Swarm (preferring APFS copy-on-write arenas on `/Volumes/Linux/Wampum-Swarm`) running role-split local workers (`Surface Triage → Red Probe → Function-Scoped Blue Patch → Functional & Retest Oracles`) across live `CWE-639`, `CWE-347`, `CWE-22`, and `CWE-89` services. |
| **Findings, Retest & Attestation** (`FindingReport`, `ExploitChainSynthesizer`, `EngagementAttestation`) | Native **Findings → Exploit Chain Synthesizer** card links correlation paths with confirmed auth/JWT/probe/OOB signals, shows ordered steps and scope status, and exposes a per-chain **Include in Report** toggle. In-app evidence-to-claim promotion, deterministic FIRST.org `CVSS v3.1`, 39-CWE OWASP Web 2021 / API 2023 / LLM 2025 mapping, scoped remediation retest pairing (`REMEDIATED_VERIFIED`), strict OASIS `SARIF 2.1.0` with partial fingerprints and embedded `hostReceipt` SHA-256 digests, sanitized Markdown/HTML narratives with curl reproductions, review-only multi-step exploit-chain proposals rendered in Markdown/HTML/SARIF, and `Ed25519` + RFC 6962 Merkle-signed archives. |

---

## Cryptographic Bundle Attestation (`wampum-attestation/v1`)

Exported report and engagement archives include `report.md`, `report.html`, `report.sarif.json`, `attestation.sig.json`, and a zero-dependency offline verifier (`verify-bundle.py`, pure Python 3 stdlib implementing RFC 8032 extended twisted Edwards verification + RFC 6962 Merkle recomputation + SARIF 2.1.0 structural validation):

- **Signature:** `Ed25519-RFC8032` (`CryptoKit.Curve25519.Signing`, Keychain-backed operator seed) over canonical sorted-key UTF-8 `Payload`.
- **Evidence Tree:** Second-preimage-resistant RFC 6962 binary Merkle root (`SHA256(0x00 || leaf)` for leaves, `SHA256(0x01 || left || right)` for internal nodes) verified byte-for-byte against `evidence/<id>-<file>`.
- **Receipt Chain & Posture:** Sequential `SHA-256` hash chain (`H_0 = 0^32`) over ordered `ToolReceipt` records plus `AssurancePosture` (`cloudEgressBytes`, `scopedExecutions`, `policyBlocks`, `verifiedHostReceipts`, `promotedFindings`, `verifiedRetests`).
- **Report Bindings:** Signed SHA-256 digests cover `report.md`, `report.html`, and `report.sarif.json`. The verifier rejects missing or tampered report files and validates SARIF `2.1.0` runs, rules, `ruleIndex`, `partialFingerprints`, CWE/OWASP properties, and embedded host receipt digests.
- **Repository Verifier:** `scripts/verify-bundle.py` is the source-of-truth verifier embedded into exported bundles; unit tests assert the embedded script stays byte-identical.

```sh
python3 path/to/wampum-engagement-<CASE>-<STAMP>/verify-bundle.py
```

---

## Native MCP Server (`WampumMCP`)

`.build/release/WampumMCP` implements MCP `2025-03-26` over JSON-RPC 2.0 stdio with full JSON Schema `inputSchema` definitions and `CallToolResult` (`content` + `structuredContent` + `isError`) envelopes across 19 tools:

`wampum_scope_check` · `wampum_audit_jwt` · `wampum_scan_bundle` · `wampum_audit_headers` · `wampum_calculate_cvss` · `wampum_finding_gate` · `wampum_triage_cname` · `wampum_artex_plan` · `wampum_plan_recon` · `wampum_import_report` · `wampum_correlate_scans` · `wampum_plan_lead_probes` · `wampum_mutate_probe` · `wampum_plan_auth_matrix` · `wampum_audit_graphql` · `wampum_correlate_oob` · `wampum_synthesize_chains` · `wampum_ingest_flows` · `wampum_verify_bundle`

Correlation bridge: `wampum_correlate_scans` ingests saved Nuclei, Nmap, ffuf, Katana, and HTTPX output into a normalized, scope-gated corpus and returns graph-chaining paths. `wampum_plan_lead_probes` converts high-priority LEADS (`chainedExposure`, `chainedAccessControl`, `parameterizedLiveSurface`) into scope-checked, redirect-refusing request and BOLA templates. Neither tool executes a probe, creates evidence, or promotes a finding; operator approval remains mandatory.

Authorization differential matrix: `wampum_plan_auth_matrix` turns correlated endpoints into a bounded plan across `unauthenticated`, `lowPrivilege`, `peerTenant`, `highPrivilege`, and `revokedSession` personas. It derives horizontal BOLA/IDOR, vertical BFLA, and broken-token-revocation comparisons; execution requires explicit operator approval, refuses redirects, and never creates evidence or promotes a finding. Credential values are never accepted by MCP: plans contain only storage type and header names, while `AuthContextMatrix` execution resolves memory-only or Keychain-backed handles outside the plan and excludes them from receipt hashes.

GraphQL audit: `wampum_audit_graphql` parses operator-supplied introspection JSON and raw query/mutation traffic offline. It extracts types, root operations, subscriptions, sensitive fields, and deep/aliased selections; flags production introspection exposure and field-authorization review candidates; and emits review-only `RequestReplayer` plus five-persona `AuthContextMatrix` POST probes. Plans are `autoExecute=false`, `requiresOperatorApproval=true`, `createsEvidence=false`, `promotesFindings=false`, redirect-refusing, and contain header names only.

OOB correlation: `wampum_correlate_oob` ingests bounded, payload-stripped `interactsh-client` JSONL and matches unique canary IDs to `LeadProbePlanner` or `PayloadMutator` probes inside `AuthorizedScope` and the engagement window. Confirmed DNS/HTTP/SMTP callbacks become `ProbeResponseAnalyzer.confirmedSignal` LEADS for blind SSRF (`CWE-918`), XXE, command injection, and template injection, then flow directly into `ExploitChainSynthesizer` and `WAMPUM-EXPLOIT-CHAIN` SARIF. Raw request/response payloads are discarded.

Live flow ingestion: `wampum_ingest_flows` accepts bounded HAR 1.2, Caido, mitmproxy, or Burp exports inside `AuthorizedScope` and the engagement window. It extracts endpoint shapes, parameter names, authentication header names, and `/graphql` operations; raw credential values, cookies, API keys, query values, and response bodies are discarded. The report feeds `AttackPathCorrelation`, `GraphQLAuditor.audit(parsedOperations:)`, and five-persona `AuthContextMatrix` planning without executing a request.

Bundle verification: `wampum_verify_bundle` reads a local `attestation.sig.json`, verifies the Ed25519 signature and canonical payload hash, recomputes the RFC 6962 Merkle root, and checks bundled report/evidence bytes. No network request is made.

Exploit-chain synthesis: `wampum_synthesize_chains` links scope-gated correlation paths with redacted `AuthContextMatrix`, `JWTInspector`, `ProbeResponseAnalyzer`, and `OOBSignalCorrelator` signals into multi-step exploit-chain proposals. Every step is `AuthorizedScope`-checked; chains are `autoExecute=false`, `requiresOperatorApproval=true`, `createsEvidence=false`, and `promotesFindings=false`. The same proposals render into `FindingReport` Markdown/HTML and strict OASIS `SARIF 2.1.0` under the `WAMPUM-EXPLOIT-CHAIN` rule. Credential values are never accepted, and all signal text is redacted before hashing or rendering.

Probe review: `ProbeResponseAnalyzer` compares baseline and mutated `RequestReplayer` / `BolaSweep` responses offline. It reports status delta, normalized body-length ratio, material header diffs, canary reflection, and response-time anomaly, then assigns `confirmedSignal`, `ambiguous`, or `noise`. It never sends a request or writes a `ResearchEvidence.Ledger` entry.

Mutation planning: `wampum_mutate_probe` exposes `PayloadMutator` for deterministic URL/double-URL encoding, Unicode normalization, header-name casing and hop-by-hop variants, JSON type-confusion bodies, and path-traversal normalization variants. It accepts header names only, redacts sensitive URL/JSON values, re-checks every generated URL against `AuthorizedScope`, and returns `autoExecute: false` with `requiresOperatorApproval: true`.

---

## Native SwiftUI Security Workflows

The newest panels form the operator-facing path from raw scan or proxy evidence to a reviewable chain:

```text
Recon imports / scoped runs / Live Flow Ingest (HAR, Caido, mitmproxy, Burp)
  -> ScanIngest (Nuclei, Nmap, ffuf, Katana, HTTPX) / LiveFlowIngestor
  -> AttackPathCorrelation (assets, services, endpoints, parameters, low-severity findings)
  -> Access -> Auth Context Matrix (5 personas, scope-checked comparisons, ProbeResponseAnalyzer tiers)
  -> RequestReplayer / BolaSweep handoff (explicit operator approval)
  -> Findings -> Exploit Chain Synthesizer (ordered steps, scope status, redacted receipt)
  -> per-chain Include in Report toggle
  -> FindingReport / SARIF / signed engagement bundle
```

- **Recon → Import & Leads → Live Flow Ingest** ingests bounded HAR 1.2 / Caido / mitmproxy / Burp exports inside `AuthorizedScope` and the engagement window, shows sanitized flows, GraphQL operations, and five persona hints, and can plan the auth matrix or synthesize chains without executing a request.
- **Access → Auth Context Matrix** refreshes the active engagement graph from registered multi-tool output (falling back to sanitized ranked leads), maps existing Keychain-backed BOLA identities to `unauthenticated`, `lowPrivilege`, `peerTenant`, `highPrivilege`, and `revokedSession`, and shows only credential storage type and header names.
- **Findings → Exploit Chain Synthesizer** runs `ExploitChainSynthesizer` over the active graph plus confirmed `AuthContextMatrix`, `JWTInspector`, and `ProbeResponseAnalyzer` signals. Chains remain `autoExecute=false`, `requiresOperatorApproval=true`, `createsEvidence=false`, and `promotesFindings=false`; only chains explicitly included by the operator enter reports and SARIF.

## Headless CLI (`WampumCLI`)

`WampumCLI` exposes the same offline, scope-gated engines for CI and terminal workflows. Every command writes sorted-key JSON to stdout or `--output`; no command executes a network request, creates evidence, or promotes a finding.

```sh
.build/release/WampumCLI correlate --sources sources.json --scope scope.json --output correlation.json
.build/release/WampumCLI graphql-audit --endpoint https://api.example.test/graphql --introspection introspection.json --traffic traffic.jsonl --scope scope.json
.build/release/WampumCLI oob-correlate --interactions interactsh.jsonl --probes probes.json --scope scope.json
.build/release/WampumCLI auth-matrix --sources sources.json --scope scope.json --object-ids 1,2 --max-cells 256
.build/release/WampumCLI synthesize-chains --sources sources.json --signals signals.json --scope scope.json
.build/release/WampumCLI ingest-flows --format har --input flows.har --scope scope.json
.build/release/WampumCLI verify-sarif --file report.sarif.json
.build/release/WampumCLI verify-bundle --bundle path/to/wampum-engagement-CASE-STAMP
```

`--scope` accepts the same keys as the MCP scope object (`allowed_domains`, `allowed_cidrs`, `allowed_ports`, `excluded_paths`, `valid_from`, `valid_until`). `ingest-flows` accepts `har`, `caido`, `mitmproxy`, and `burp`; the engagement window is enforced from the scope or an optional flow window.

## Build, Verify & Run

Requires macOS 14+, Swift 5.9+, and local Ollama. External recon/proxy/VM binaries are discovered on demand (`PATH`, `/opt/homebrew/bin`, `~/.local/bin`, or custom tools directory) without auto-installing packages. `scripts/build-app.sh` builds all eight targets (`Wampum`, `WampumController`, `WampumIntegrity`, `WampumDocument`, `WampumQuality`, `WampumMCP`, `WampumVerify`, `WampumCLI`) and signs `build/Wampum.app`:

```sh
scripts/build-app.sh
codesign --verify --deep --strict build/Wampum.app
.build/release/WampumVerify                        # WAMPUM UNIFIED VERIFICATION: 224 passed, 0 failed
python3 -m unittest discover -s scripts            # 37-test Python sandbox-exec/oracle suite; 0 failures
open build/Wampum.app
```

Side-by-side isolated instance:

```sh
WAMPUM_APP_OUTPUT="$PWD/build/Wampum-B.app" \
WAMPUM_APP_NAME="Wampum B" \
WAMPUM_BUNDLE_ID=com.ghostintheprompt.wampum.b \
WAMPUM_STATE_DIR="$HOME/Library/Application Support/Wampum-B" \
scripts/build-app.sh
```

## State & Containment

- **Local Storage:** `~/Library/Application Support/Wampum/` (`WAMPUM_STATE_DIR` override) holds `session.json`, `contracts/`, checkpoints, patch backups, and SHA-256 receipts (`0700` dirs / `0600` files). Launches start clean by default after checkpointing unsaved drafts (`WAMPUM_RESTORE_ON_LAUNCH=1` restores prior state).
- **Keychain & Memory:** Reusable sweep credentials and the `Ed25519` attestation key live in macOS Keychain scoped to the state directory and engagement profile; Caido/Burp tokens remain memory-only per process.

Status and release records: [`STATUS.md`](STATUS.md) · [`PUNCHLIST.md`](PUNCHLIST.md) · [`RELEASE_EVIDENCE.md`](RELEASE_EVIDENCE.md).

Operator guide: [`docs/operator-guide.md`](docs/operator-guide.md).
