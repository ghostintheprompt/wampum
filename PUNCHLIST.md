# Wampum Punchlist — December 18, 2026

## Product Direction

Maintain Wampum as a local-first macOS workbench for air-gapped development, security research, and auditing. Every capability routes through explicit operator review, fail-closed `AuthorizedScope` enforcement, and SHA-256 evidence custody.

## Completed — PRs #1–#10

- [x] **#1 Ground assistant replies in supplied project context** (`31de965`): bounded project-context selection, exact-quote review, and context-manifest preflight.
- [x] **#2 Add multi-tool scan ingestion and attack-path correlation** (`44a92cc`): `ScanIngest` + `AttackPathCorrelation` for Nuclei, Nmap, ffuf, Katana, and HTTPX.
- [x] **#3 Bridge correlation LEADS into operator-reviewable probe templates** (`5059e94`): `LeadProbePlanner` request/BOLA templates and `wampum_plan_lead_probes`.
- [x] **#4 Add deterministic ProbeResponseAnalyzer** (`ed2c1d3`): offline baseline-vs-mutated response tiering.
- [x] **#5 Add deterministic PayloadMutator and wampum_mutate_probe** (`45e6478`): URL/Unicode/header/JSON/path mutation planning.
- [x] **#6 Harden report bundles with SARIF, HTML, and verifier checks** (`c598263`): `FindingReport`, `SARIFExporter`, and `verify-bundle.py`.
- [x] **#7 Add multi-role authorization differential matrix** (`f04fe1a`): `AuthContextMatrix` + `wampum_plan_auth_matrix`.
- [x] **#8 Add exploit-chain synthesis and rename swarm harness** (`9d1de89`): `ExploitChainSynthesizer`, `wampum_synthesize_chains`, and `AdversarialSwarm` naming cleanup.
- [x] **#9 Remove duplicate swarm theme case** (`258d61a`): `WorkbenchTheme` cleanup.
- [x] **#10 Wire auth matrix and exploit chains into native SwiftUI** (`0c86ae5`): Access **Auth Context Matrix** and Findings **Exploit Chain Synthesizer** panels with per-chain report toggles.

## Completed — Core Workbench & UX

- [x] Redesign the macOS UI around a streamlined 7-surface workflow rail (`Code`, `Browser`, `Recon`, `Access`, `Wireless`, `Findings`, `Swarm`) plus `System` menu (`Readiness`, `Integrity`, `Controller`, checkpoints, `Clear Workspace History`), in-app `NewEngagementSheet` with URL/`host:port` normalization, visual BOLA/identity row editors, layered graphite cards (`WorkbenchTheme`), and clean-launch session handling.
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
- [x] Preserve provenance and claim-meaning distinctions across sanitized Markdown/HTML (`FindingReport`) and strict OASIS SARIF 2.1.0 (`SARIFExporter`) with `partialFingerprints`, embedded `hostReceipt` SHA-256 digests, operator CWE, deterministic FIRST.org CVSS v3.1, 39-CWE OWASP Web/API/LLM Top 10 mapping, disk-verified remediation retest pairing (`REMEDIATED_VERIFIED`), and sanitized curl reproduction steps.
- [x] Expose 19 scope-gated and offline tools via the native `WampumMCP` JSON-RPC 2.0 stdio server (`wampum_scope_check`, `wampum_audit_jwt`, `wampum_scan_bundle`, `wampum_audit_headers`, `wampum_calculate_cvss`, `wampum_finding_gate`, `wampum_triage_cname`, `wampum_artex_plan`, `wampum_plan_recon`, `wampum_import_report`, `wampum_correlate_scans`, `wampum_plan_lead_probes`, `wampum_mutate_probe`, `wampum_plan_auth_matrix`, `wampum_audit_graphql`, `wampum_correlate_oob`, `wampum_synthesize_chains`, `wampum_ingest_flows`, `wampum_verify_bundle`).
- [x] Add `GraphQLAuditor` + `wampum_audit_graphql`: parse introspection JSON and raw query/mutation traffic, extract types, queries, mutations, subscriptions, sensitive fields, and deep/aliased selections, detect production introspection exposure and field-authorization review candidates, and emit scope-checked, redirect-refusing five-persona `RequestReplayer` and `AuthContextMatrix` POST plans with `autoExecute=false`, `requiresOperatorApproval=true`, `createsEvidence=false`, and `promotesFindings=false`.
- [x] Add `OOBSignalCorrelator` + `wampum_correlate_oob`: ingest bounded, payload-stripped Interactsh DNS/HTTP/SMTP JSONL inside `AuthorizedScope` and the engagement window, correlate canaries to `LeadProbePlanner`/`PayloadMutator` probes, promote matches to `ProbeResponseAnalyzer.confirmedSignal`, and feed confirmed blind SSRF/XXE/command/template-injection signals into `ExploitChainSynthesizer` and `WAMPUM-EXPLOIT-CHAIN` SARIF.
- [x] Add `ExploitChainSynthesizer` + `wampum_synthesize_chains`: link scope-gated correlation paths with confirmed `AuthContextMatrix`, `JWTInspector`, and `ProbeResponseAnalyzer` signals into review-only multi-step chains (`autoExecute=false`, `requiresOperatorApproval=true`, `createsEvidence=false`, `promotesFindings=false`), with every step `AuthorizedScope`-checked and zero credential values. Render chains in `FindingReport` Markdown/HTML and SARIF 2.1.0 (`WAMPUM-EXPLOIT-CHAIN`).
- [x] Wire the auth matrix and chain synthesizer into native SwiftUI: graph refresh from registered multi-tool outputs, persona mapping with header names only, approved matrix execution, RequestReplayer/BOLA handoff, per-chain Include-in-Report toggles, and report/SARIF/engagement-bundle propagation.
- [x] Rename the disposable adversarial harness to `AdversarialSwarm` across code, tests, docs, telemetry, and `/Volumes/Linux/Wampum-Swarm`; zero legacy harness identifiers remain.
- [x] Add `AuthContextMatrix` multi-role authorization differentials: five personas (`unauthenticated`, `lowPrivilege`, `peerTenant`, `highPrivilege`, `revokedSession`), memory-only/Keychain credential handles excluded from plan and receipt hashes, horizontal BOLA/IDOR, vertical BFLA, and broken-token-revocation comparisons, `ProbeResponseAnalyzer` tiering, explicit operator approval, redirect refusal, and no evidence/finding promotion.
- [x] Build the Disposable Red/Blue Swarm (`AdversarialSwarm`) with APFS copy-on-write arena provisioning (`/Volumes/Linux/Wampum-Swarm`), 4 escalating live HTTP microservice challenges (`CWE-639`, `CWE-347`, `CWE-22`, `CWE-89`), role-split local Qwen workers, function-scoped Blue remediation patching, and deterministic Functional + Retest Oracles (`4/4` Red exploit proofs and `3/4` full Red+Blue cycles verified live on `qwen3.5-abliterated:9b`).
- [x] Add `wampum-attestation/v1` cryptographic bundle signing (`CryptoKit` `Ed25519` + RFC 6962 domain-separated Merkle trees + receipt hash chains + `AssurancePosture` + embedded zero-dependency `verify-bundle.py` with SARIF 2.1.0 structural validation and signed `report.html`/`report.sarif.json` digests), in-app `hostReceipt` → Claim → Finding promotion, 1-click scoped remediation retest pairing, `ClosedLoopVerifier` ephemeral `sandbox-exec` patch pre-testing, and full MCP `2025-03-26` `inputSchema` / `CallToolResult` compliance across `WampumMCP`.
- [x] Add `LiveFlowIngestor` for bounded HAR 1.2 / Caido / mitmproxy / Burp ingestion inside `AuthorizedScope` and the engagement window, extracting REST endpoints, path/query parameter names, authentication header names, and `/graphql` operations while stripping raw credential values, cookies, API keys, query values, and response bodies; feed flows into `AttackPathCorrelation`, `GraphQLAuditor`, and five-persona `AuthContextMatrix` planning, with a native **Recon -> Import & Leads -> Live Flow Ingest** panel.
- [x] Add the headless `WampumCLI` target (`correlate`, `graphql-audit`, `oob-correlate`, `auth-matrix`, `synthesize-chains`, `ingest-flows`, `verify-sarif`, `verify-bundle`) with unit-tested subcommand parsing, `SARIFVerifier` 2.1.0 structural verification, and `AttestationBundleVerifier` offline Ed25519/RFC 6962 bundle checks.
- [x] Execute deterministic offline, process, guest-readiness, stdio-MCP, Swarm, cryptographic attestation, multi-tool correlation, and loopback HTTP verification (`WampumVerify`: WAMPUM UNIFIED VERIFICATION 224/224; `scripts/test_document_*.py`: 37 tests, 0 failures (16 macOS-only skips on Linux); release `Wampum.app` signed and verified).

- [x] **Live UTM Linux guest run:** Exercised `UTM.app` (`5.0.9-2` / `utmctl`) VM detection, headless start, QEMU guest-agent readiness (`WAMPUM_READY`), `utmctl file push`/`pull` SHA-256 byte-integrity, non-interactive `sudo`, `wampum-wifi-capture.sh --validate` fail-closed hardware gating, and `8812au.ko` (`usb:v0BDAp8812d*`) DKMS installation against `/Volumes/Linux/Wampum-VMs/Kali.utm`.

## Open — Future Enhancements & External Toolchain Runs

- [ ] **802.11 RF-lab capture run:** Exercise `runWirelessCapture` → Stop → radio-recovery Preflight → staged pcap/manifest pinning end-to-end against an operator-owned AP with the `/Volumes/Linux/Wampum-VMs/Kali.utm` guest and physical `0BDA:8812` USB adapter attached (`WirelessCaptureLiveTests`).
- [ ] **Authorized staging HTTP run:** Exercise `RequestReplayer`, `BolaSweep`, and temporal authorization-persistence against a non-loopback staging target under an explicit engagement scope (loopback fixture coverage is complete).
- [ ] **Full Xcode `XCTest` run:** Execute `swift test` across `WorkbenchCoreTests` and `WorkbenchAppTests` once `Xcode.app` (`XCTest.framework`) is installed (`swiftc -parse` and `WampumVerify` pass under Command Line Tools).

## Engineering Standards

- No capability bypasses operator review, `AuthorizedScope`, credential redaction, or `FindingGate` / `hostReceipt` promotion checks.
- Offline, loopback, and lab verification results are recorded accurately by environment.
- No automation is complete without tested stop, revoke, failure, and `.unknown`-outcome paths.
