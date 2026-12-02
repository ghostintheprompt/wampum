# Wampum Punchlist — December 2, 2026

## Product Direction

Maintain Wampum as a local-first macOS workbench for air-gapped development, security research, and auditing. Every capability routes through explicit operator review, fail-closed `AuthorizedScope` enforcement, and SHA-256 evidence custody.

## Completed — Core Workbench & UX

- [x] Categorize Tools into Recon, ARTEX, Access, AI, Wireless, and Findings while keeping active engagement scope, status, and per-engagement receipts visible.
- [x] Provide a local Setup & Readiness view reporting binary, corpus, Ollama, Node/Playwright, Docker, UTM, and `sandbox-exec` presence without installing packages or mutating system state.
- [x] Discover and review named build/test/lint tasks from `Package.swift`, `package.json`, and `Makefile`, revalidating manifests before execution under loopback-by-default networking.
- [x] Add editor line numbers, syntax coloring (Swift, Python, JavaScript, shell, JSON, Markdown), in-draft search, and bounded workspace search with line navigation.
- [x] Pair unapplied patch proposals with a bounded, read-only Git status and staged/unstaged diff snapshot.
- [x] Show a preflight context manifest (included/omitted files, selection reasons, byte/token caps, history truncation, image attachments) alongside the frozen Exact Request packet.
- [x] Store reusable BOLA/IDOR credentials in macOS Keychain scoped to state directory and case profile, migrate legacy session/scenario/checkpoint files on load, and omit URL paths/queries/tokens from receipts.
- [x] Remove the retired data-exfiltration harness and all associated code and tests cleanly.

## Completed — Security Tooling, Auditability & Regression Suites

- [x] Enforce unified RoE scope (`AuthorizedScope` + `ResearchCaseContract`): host wildcards, IPv4/IPv6 CIDRs, TCP/UDP ports (including scheme-default `80`/`443`), excluded paths, validity windows, and non-disableable `.gov`/`.mil`/`.gouv.fr`/`.europa.eu`/`.int` TLD blocking.
- [x] Harden active CLI planners (`nmap`, `ffuf`, `subfinder`, `gau`, `httpx`, `katana`, `nuclei`, `dalfox`, `sqlmap`) with binary kind classification, strict flag validation, inline credential redaction, contract reauthorization at launch, post-run lead sanitization, and optional `proxychains4` (`strict_chain` + `proxy_dns`) egress.
- [x] Add loopback Caido GraphQL scope sync, owned `mitmdump` RoE-filtered capture, `interactsh-client` OOB callback sanitization, and 10 offline report/proxy importers (`nmap`, `ffuf`, `semgrep`, `gau`, `httpx`, `nuclei`, `katana`, `dalfox`, `caido`, `mitmproxy`) with dual source-byte and sanitized-record SHA-256 receipts.
- [x] Connect imported recon leads and the ARTEX dual-graph planner (`AssetGraph` + `ExplorationGraph` + `NoiseGovernor`) to contract-rechecked, operator-approved follow-up plans.
- [x] Bundle SHA-256-indexed starter `SecLists` wordlists and safety-audited `nuclei-templates` (`CorporaCatalog`), blocking active code, headless browser, OOB, and mutating-method templates.
- [x] Expand offline `JWTInspector` (`alg=none`, `jku`/`x5u`/`jwk`/`x5c`, `kid` traversal/metacharacters, `cty`/`crit`, `exp`/`nbf`/`iat`, `iss`/`aud`, hidden sensitive-claim values), `BundleExposureScanner`, `PassiveHTTPHeaderAuditor`, and the 1-Click loopback `PlaytestLabServer`.
- [x] Enforce strict network-permission and proxy isolation across `CommandPlan`, `ProxyProbeClient`, `OllamaClient`, `RequestReplayer`, `CaidoClient`, `BurpClient`, and `BrowserModel`.
- [x] Standardize `ToolReceipt` metadata (`operatorDecision`, passive `toolVersion`, `exitCode`, `caseContractSHA256`, raw-byte/manifest `resultSHA256`, `sourceReportSHA256`, and `.unknown` transport-loss outcomes).
- [x] Preserve provenance and claim-meaning distinctions across Markdown (`FindingReport`) and OASIS SARIF 2.1.0 (`SARIFExporter`) with embedded operator CWE, deterministic FIRST.org CVSS v3.1, 39-CWE OWASP Web/API/LLM Top 10 mapping, and disk-verified remediation retest pairing (`REMEDIATED_VERIFIED`).
- [x] Expose 10 scope-gated and offline tools via the native `WampumMCP` JSON-RPC 2.0 stdio server (`wampum_scope_check`, `wampum_audit_jwt`, `wampum_scan_bundle`, `wampum_audit_headers`, `wampum_calculate_cvss`, `wampum_finding_gate`, `wampum_triage_cname`, `wampum_artex_plan`, `wampum_plan_recon`, `wampum_import_report`).
- [x] Execute deterministic offline, process, guest-readiness, stdio-MCP, and loopback HTTP verification (`WampumVerify`: 117/117 passed; `scripts/test_document_*.py`: 37/37 passed; release `Wampum.app` signed and verified).

## Open — Hardware, VM & External Toolchain Runs

- [ ] **802.11 RF-lab capture run:** Exercise `runWirelessCapture` → Stop → radio-recovery Preflight → staged pcap/manifest pinning end-to-end against an operator-owned AP with Kali UTM and USB adapter attached (`WirelessCaptureLiveTests`).
- [ ] **Live UTM Linux guest run:** Exercise `UTMRunner` VM detection, resilient start, guest-agent/SSH readiness, and USB probe diagnostics against a live guest (`UTM.app` is currently uninstalled on this host).
- [ ] **Authorized staging HTTP run:** Exercise `RequestReplayer`, `BolaSweep`, and temporal authorization-persistence against a non-loopback staging target under an explicit engagement scope (loopback fixture coverage is complete).
- [ ] **Full Xcode `XCTest` run:** Execute `swift test` across `WorkbenchCoreTests` and `WorkbenchAppTests` once `Xcode.app` (`XCTest.framework`) is installed (`swiftc -parse` and `WampumVerify` pass under Command Line Tools).

## Engineering Standards

- No capability bypasses operator review, `AuthorizedScope`, credential redaction, or `FindingGate` / `hostReceipt` promotion checks.
- Offline, loopback, and lab verification results are recorded accurately by environment.
- No automation is complete without tested stop, revoke, failure, and `.unknown`-outcome paths.
