Source and development history: [github.com/ghostintheprompt/wampum](https://github.com/ghostintheprompt/wampum). Local sessions, private research, credentials, and generated output stay out of Git through `.gitignore`.

# Wampum

![Wampum artwork: Rockaway marshes, wampum, and jets over Kennedy Airport](Resources/WampumIcon.png)

A native macOS workbench for **local, air-gapped security research and tool development**. Inference runs on-device through local Ollama; model output is treated as untrusted data and gated before anything touches disk, the network, or an engagement report. Zero third-party Swift package dependencies.

Michael's name for the project comes from finding wampum in the mud and reeds near Kennedy Airport growing up.

## Architecture Principles

- **Air-gapped by default.** Inference talks exclusively to loopback Ollama with proxy configurations cleared and HTTP redirects refused. Outward sockets fail closed unless authorized by an engagement scope or a single-run operator grant.
- **Proposal, review, receipt.** Local models produce proposals, never direct mutations. File edits require diff validation and explicit apply; external commands freeze exact `argv` vectors for operator approval, execute in owned process groups, and write SHA-256 receipts.
- **Evidence-gated findings.** A ledger claim promotes to a Finding only when operator-approved, backed by a locally pinned `hostReceipt` whose SHA-256 verifies on disk at report generation, and clean of `FindingGate` blockers. Scanner imports (`sourceReport`), `operatorNote` items, and `modelProposal` entries remain non-promotable leads or context.

## Core Development Loop

- **Review & Send:** Displays a preflight manifest of included files, selection reasons, omitted paths, byte/token budgets, conversation truncation, and image attachments alongside a frozen **Exact Request** view.
- **Build from MD:** Attaches a Markdown brief plus prioritized project source (entrypoints and manifests first; vendored, generated, and lockfiles skipped) under a strict 84,000-byte source cap on the 32K context profile (4,096-token output reserve). Active editor drafts cap at 128,000 UTF-8 bytes.
- **Patch Review & Git Snapshot:** Rejects renames, binaries, symlinks, `.git`, `.env`, and non-clean hunks; backs up originals before writing; pairs proposals with a bounded, read-only Git status and staged/unstaged diff view.
- **Editor, Reviewed Checks & Sandboxed Document Assembly (`WampumDocument`, `WampumQuality`):** Line numbers, syntax highlighting (Swift, Python, JavaScript, shell, JSON, Markdown), in-draft search, bounded workspace search (1 MiB/file, 16 MiB and 200 matches/run), Source-Quote exact-blockquote verification, and reviewed build/test/lint task discovery from `Package.swift`, `package.json`, and `Makefile` (defaulting to `sandbox-exec` loopback networking). For multi-source deliverables, `ResearchSourcePlan` allocates exact UTF-8 byte windows per required unit, `WampumDocument` executes generated verification checks in a zero-network `sandbox-exec` subject/independent-oracle worker (`scripts/document-check.py`), and `WampumQuality` enforces whole-document rubric, coverage, and extraction-gap signoff before export.
- **Controlled Browser & External MCP Lease (`BrowserModel`, `WampumController`):** Drives an ephemeral, isolated Chrome context over JSON-RPC stdio (`@playwright/mcp` via `scripts/playwright-stdio.cjs`, service workers blocked, downloads disabled, personal browser profile untouched) with `AuthorizedScope` enforcement, view-only frame/accessibility capture, and single-action operator approval. `WampumController` exposes an optional, operator-granted 15-minute MCP lease (capped at 20 action/checkpoint proposals, 120 RPC calls, and 256 KB of returned data) so external MCP clients can read frozen handoff notes and propose browser actions, page observations, or checkpoints—each pausing in the app for explicit allow/deny.
- **Outbound Redaction, Proxy HEAD Probe & Model Integrity (`ContentMasker`, `ProxyProbeClient`, `WampumIntegrity`):** Applies local alias rules and secret-token redaction before outbound prompt review, executes approved single-request HTTPS `HEAD` probes through an explicit SOCKS5/HTTP proxy (redirects and direct fallback refused) while logging socket decisions to `network-events.jsonl`, and verifies `wampum-integrity/v1` SHA-256 baselines across local Ollama model weights, manifests, and context directories (`WampumIntegrity`).

## Security & Engagement Tooling

Every engagement action binds to a `ResearchCaseContract` and its `AuthorizedScope`. Empty scope authorizes nothing.

- **Rules of Engagement (`AuthorizedScope`):** Enforces host and subdomain wildcards (`*.example.com`, `.example.com`), IPv4/IPv6 CIDRs (`allowedCIDRs`), TCP/UDP port allowlists (`allowedPorts`, including scheme-default `80`/`443` enforcement), excluded path prefixes (`excludedPaths`), ISO-8601 validity windows (`validFrom`/`validUntil`), and a non-disableable block on US/EU government and intergovernmental TLDs (`.gov`, `.mil`, `.gouv.fr`, `.europa.eu`, `.int`).
- **Active Scope-Gated CLI Runners & Egress (`ReconControl`, `ProxychainsControl`, `DockerControl`):** Plans and executes locally installed `nmap`, `ffuf`, `subfinder`, `gau`, `httpx` (Mach-O `projectdiscovery/httpx` vs Python `encode/httpx` binary classification; redirects disabled), `katana` (`-fs fqdn`), `nuclei` (audited templates required; `-ni` disables default public OOB), `dalfox`, `sqlmap` (`--batch --level=1 --risk=1`; OS/shell/file/OOB flags blocked), and `docker`. Per-tool validators block target-list, redirect, crawl-scope, headless-browser, env-var, and proxy overrides; inline `Authorization`/`Cookie`/`Bearer` tokens are redacted before receipt hashing. Approval revalidates the active contract digest and scope, hashes raw output bytes, ingests sanitized leads, and removes temporary raw output files. Optional `proxychains4` wraps approved plans in `strict_chain` + `proxy_dns` over an IP-literal or `localhost` SOCKS5/HTTP upstream.
- **Intercepting Proxies & OOB (`CaidoClient`, `MitmproxyControl`, `InteractshControl`, `BurpClient`):** Loopback Caido GraphQL scope sync (`127.0.0.1:8080`, pushing authorized targets plus the protected-TLD denylist), owned loopback `mitmdump` capture filtered to in-scope RoE hosts, loopback Burp REST integration, and scope-gated `interactsh-client` OOB callback sessions with raw HTTP/SMTP/DNS payloads stripped on ingest. Transport losses record `.unknown` outcome receipts.
- **Offline Sanitizing Importers, Triage & Corpora:** Imports saved `nmap` XML/greppable, `ffuf` JSON, `semgrep` JSON, `gau` URL lists, `httpx` JSONL, `nuclei` JSONL, `katana` JSONL, `dalfox` JSON/JSONL, and `caido` / `mitmproxy` HAR/JSON/JSONL exports (32 MB / 5,000-record cap). Importers enforce `contract.scope`, strip headers/cookies/queries/bodies/payloads, record both original source-byte SHA-256 and sanitized record SHA-256, and populate confidence-tiered triage queues (`ffuf` catch-all demotion; `nmap` open-service sorting) with contract-rechecked follow-up actions. Bundled `Resources/Corpora/` provides starter `SecLists` wordlists and SHA-256-audited `nuclei-templates` (`CorporaCatalog` blocks `code:`, `headless:`, `javascript:`, `self-contained`, `fuzzing:`, external `interactsh-url`, and mutating HTTP methods).
- **ARTEX Dual-Graph Planner (`ArtexWorkflow`):** Maintains a deduplicated in-scope Asset Graph and a 5-stage Exploration Intent Graph governed by `NoiseGovernor` session/noise budgets and anti-poll `(tool, target)` deduplication, with a `<4 KB` prompt-injection-framed context summary for local model prioritization. Every intent halts in `awaitingApproval` until explicitly approved.
- **Access Control, Takeover, Offline Analyzers & Playtest Lab:** Confidence-tiered `BolaSweep` and `RequestReplayer` identity matrices (reusable credentials stored in macOS Keychain; URL paths/queries omitted from receipts), temporal authorization-persistence checks, purple-team detection-variation profiles, CNAME takeover reclaimability classification, in-memory `JWTInspector` (`alg=none`, `jku`/`x5u`/`jwk`/`x5c`, `kid` traversal/metacharacters, `cty`/`crit`, `exp`/`nbf`/`iat`, `iss`/`aud`, hidden sensitive-claim values), `BundleExposureScanner`, `PassiveHTTPHeaderAuditor`, and a 1-Click loopback `PlaytestLabServer` (`127.0.0.1` ephemeral port) for offline BOLA discovery and patch-retest rehearsal.
- **802.11 Wireless Capture (`UTMControl`, `GuestReadiness`, `BoundedProcess`):** Drives monitor-mode capture in a Linux UTM guest (`utmctl` or `SSHRunner`) with bounded start retries, readiness probe diagnostics, USB VID:PID verification, PID-verified Stop, managed-mode radio recovery preflight gating, and staged SHA-256/RoE manifest verification before pinning `.cap` captures.
- **AI/LLM Red-Team Suite & Disposable Swarm Gym (`AdversarialGym`):** Scope-gated endpoint discovery plus indirect prompt injection, RAG contamination, excessive agency, cross-session memory persistence, multimodal/OCR injection, guardrail robustness, `SecureAgentGuard`, and `AttackGraphOrchestrator`. Includes a disposable Red/Blue Swarm Gym (`AdversarialGym`, preferring APFS copy-on-write arenas on `/Volumes/Linux/Wampum-Gym`) that splits local models into narrow Surface Triage, Red Exploit, and function-scoped Blue Remediation workers across escalating live HTTP microservice challenges (`CWE-639`, `CWE-347`, `CWE-22`, `CWE-89`) graded by deterministic Functional and Retest Oracles.
- **Compliance, Reporting & MCP (`PentestCompliance`, `FindingReport`, `WampumMCP`):** `FindingGate` blocks self-assigned CVEs, ungrounded severity claims, invented taxonomy, and bounty/impact theatre. Operators attach CWE, deterministic FIRST.org CVSS v3.1 vectors, 39-CWE OWASP Web 2021 / API 2023 / LLM 2025 mappings, and disk-verified remediation retest receipts (`REMEDIATED_VERIFIED`), exporting Markdown reports, JSON manifests, OASIS SARIF 2.1.0, and hashed engagement bundles. `WampumMCP` exposes ten scope-gated and offline tools over JSON-RPC 2.0 stdio (`wampum_scope_check`, `wampum_audit_jwt`, `wampum_scan_bundle`, `wampum_audit_headers`, `wampum_calculate_cvss`, `wampum_finding_gate`, `wampum_triage_cname`, `wampum_artex_plan`, `wampum_plan_recon`, `wampum_import_report`).

## Build, Verify, and Launch

Requires macOS 14+, Swift 5.9+, and local Ollama for inference. Optional external integrations are detected locally on demand without auto-installing packages (`nmap`, `ffuf`, `subfinder`, `gau`, `httpx`, `katana`, `nuclei`, `dalfox`, `sqlmap`, `proxychains4`, `mitmdump`, `interactsh-client`, `semgrep`, `docker`, `node` + `@playwright/mcp` + Chrome, and `UTM.app` / `utmctl`). `Package.swift` and `scripts/build-app.sh` build seven executables (`Wampum`, `WampumController`, `WampumIntegrity`, `WampumDocument`, `WampumQuality`, `WampumMCP`, `WampumVerify`) and bundle `Resources/Corpora`:

```sh
scripts/build-app.sh
codesign --verify --deep --strict build/Wampum.app
.build/release/WampumVerify                        # 138-check core, MCP, process, gym & loopback suite
python3 -m unittest discover -s scripts            # 37-test sandbox-exec worker & independent oracle suite
swift test                                         # XCTest suite (requires Xcode.app toolchain)
open build/Wampum.app
```

Build an isolated side-by-side instance with separate bundle identity and state directory:

```sh
WAMPUM_APP_OUTPUT="$PWD/build/Wampum-B.app" \
WAMPUM_APP_NAME="Wampum B" \
WAMPUM_BUNDLE_ID=com.ghostintheprompt.wampum.b \
WAMPUM_STATE_DIR="$HOME/Library/Application Support/Wampum-B" \
scripts/build-app.sh
```

## Local State & Containment

- **State, session lifecycle & credentials:** Session state, checkpoints, file backups, recent-folder index (`recent-projects.json`), and receipts live at `~/Library/Application Support/Wampum/` (overridable via `WAMPUM_STATE_DIR`). Desktop launches start with a clean workspace by default (checkpointing any unsaved drafts first; set `WAMPUM_RESTORE_ON_LAUNCH=1` to auto-reopen the prior session) and provide 1-click workspace/scenario history reset. Reusable sweep credentials are stored in macOS Keychain scoped to the active state directory and case profile; optional Caido and Burp API tokens remain memory-only per process run.
- **Process & network containment:** Reviewed project checks restrict direct outbound sockets to loopback via `sandbox-exec` unless granted external access for a single run. External CLI tools (`ReconControl`, `DockerControl`, `MitmproxyControl`, `InteractshControl`) run in owned process groups gated by `AuthorizedScope` and exact-command operator approval; container runtime egress is managed by the Docker daemon.

---

Engineering status, open hardware/environment items, and release records: [`STATUS.md`](STATUS.md), [`PUNCHLIST.md`](PUNCHLIST.md), and [`RELEASE_EVIDENCE.md`](RELEASE_EVIDENCE.md).
