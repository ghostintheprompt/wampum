# Wampum status — November 15, 2026

## Current build

- Default requests include the active editor file. Additional editor tabs and source-only review are optional context settings, collapsed and off at launch.
- **Build from MD** attaches a saved brief plus prioritized project source, preflights the request against the selected context window, and shows the exact local-model request before sending.
- Model replies remain proposals. Patch review validates paths and hunks, backs up existing files, and writes only after explicit apply. Malformed output is retained in the transcript and makes no project changes.
- Patch review separates the unapplied proposal from a read-only Git snapshot. It shows status (including untracked and ignored paths) and separate staged/unstaged diffs; outputs are bounded and oversized results are labeled. No Git changes are staged, committed, or discarded.
- Project enumeration now reports access failures. The empty explorer tells the operator to reselect a folder when its files cannot be read.
- The editor has line numbers, syntax coloring for Swift, Python, JavaScript, shell, JSON, and Markdown, in-file previous/next search, and bounded local project search with line navigation. Language-server features and semantic diagnostics remain out of scope.
- **Review & Send** now opens a context manifest with included and omitted files, selection reasons, byte/token limits, history omissions, images, and a separate exact-request view. Build-from-MD source selection is strictly capped at 84,000 bytes; ordinary editor context reports its 128,000-byte cap.
- Reusable BOLA/IDOR identity headers and URL templates now live in macOS Keychain, scoped to the Wampum state directory and active profile. Session/scenario/checkpoint writes omit them; legacy session, opened scenario, and restored checkpoint data migrate before being scrubbed. Unopened legacy snapshots remain sensitive until loaded. New replay/BOLA/Burp receipts omit URL paths and queries; old receipts are retained unchanged to preserve their audit chain. Keychain errors preserve legacy files and block further session/checkpoint writes; copied state directories require credentials to be re-entered.

## Offline JWT hygiene review — November 30

- Added an Access-panel inspector for compact JWT headers and claim metadata. It is local-only, bounded to 64 KB, does not verify signatures or contact services, does not persist input, and excludes claim names and values from its report. Results are static hygiene observations, not findings.
- `swift build`, test-source parsing, `git diff --check`, and an isolated runtime smoke check passed. `swift test --filter JWTInspectorTests` could not run because the selected Command Line Tools do not include XCTest and no Xcode app is installed; focused XCTest coverage remains pending.
- The JWT feature did not add `httpx` or `katana` support. The later HTTPX section records the offline JSONL importer; active HTTPX/Katana execution remains future work.

## ProjectDiscovery HTTPX JSONL import — December 1

- Added an offline JSONL importer for ProjectDiscovery HTTPX output. It requires every result host to match the active case scope, rejects malformed or out-of-scope records as a whole, and is bounded to 32 MB / 5,000 results.
- Imported evidence is a sanitized metadata manifest containing only host, scheme, port, status code, and content length. Raw output, paths, query strings, headers, response bodies, and other scanner fields are discarded. Results are `sourceReport` reachability leads, not findings. Wampum does not run HTTPX.
- Confirmed `Downloads/pentest_tools/httpx-master.zip` is `encode/httpx`, the Python HTTP client, not ProjectDiscovery's scanner (`projectdiscovery/httpx`). No downloaded archive was built or installed.
- `swift build`, Swift source/test parsing, `git diff --check`, and an isolated scope/privacy runtime smoke check passed. `swift test --filter HTTPXImportTests` remains blocked because the installed Command Line Tools cannot import `XCTest`; focused tests are present but unrun.

## Nuclei JSONL result import — December 1

- Added an offline Nuclei importer that rejects any record whose host is outside the active case scope, with bounds of 32 MB / 5,000 records.
- Evidence retains only scoped host, template ID, sanitized template name, and scanner-declared severity. Matched URLs, requests, responses, and extracted values are discarded; severity is a triage label, not a confirmed finding. Wampum does not run Nuclei.
- `swift build`, Swift source/test parsing, `git diff --check`, and an isolated scope/privacy runtime smoke check passed. The focused XCTest run remains blocked because this Command Line Tools installation cannot import `XCTest`; focused tests are present but unrun.

## Native offline importer parity — December 1

- The Swift workbench now has offline import support for all eight report formats also supported by the Python workbench: Nmap XML, FFUF JSON, Semgrep JSON, saved gau URL lists, ProjectDiscovery HTTPX JSONL, Nuclei JSONL, Katana JSONL, and Dalfox JSON/JSONL.
- Added Katana and Dalfox file importers. Katana pins only scoped host, scheme, port, redacted path shape, method, and status; Dalfox pins scoped target shapes and allowlisted labels only. Both create review-only source-report leads and discard raw exchanges, payloads, and evidence. Neither importer executes a crawler or scanner.
- Added gau URL-list import. It checks every URL host against the active case scope, removes queries and fragments, redacts dynamic path segments, deduplicates sanitized URLs, and does not query archive services. No original report bytes are retained by these Swift importers.
- The native README and punchlist now reflect these capabilities. `swift build --target Wampum`, Swift test-source parsing, `git diff --check`, and isolated runtime smoke checks for the three new importers passed. XCTest execution remains blocked because this Command Line Tools installation lacks XCTest and Xcode is unavailable. No scanner, archive service, or target was contacted.
- The original Swift importer implementation is committed as `aad1b3e`; source-report receipt hashes and their tests/docs are committed as `c778704`, both present on `main` / `origin/main`. The exact-output-byte follow-up and current status notes are local and uncommitted.

## Offline report source hashes — December 1

- All eight native offline report importers now put the SHA-256 of the exact original input bytes in each corresponding tool receipt. The source bytes are not retained; the existing result hash still identifies each minimized, pinned record.
- Receipt details show the source hash when present. Optional Codable metadata keeps older receipts readable. Regression coverage checks each importer and legacy-receipt decoding.
- `swift build --target Wampum`, Swift parsing of the updated regression tests, and `git diff --check` pass. `swift test --filter ToolReceiptTests` remains blocked because this Command Line Tools installation cannot import `XCTest`.

## Exact receipt byte hashes — December 1

- Burp response receipts, report exports, engagement manifests, and successful Docker/recon runs now hash exact `Data` bytes instead of lossy decoded text. Command receipts hash the full saved log; the UI still displays only the first 128 KiB.
- If a command log cannot be read after execution, the receipt retains the known process exit result but omits the result hash and surfaces the read failure instead of hashing empty fallback data.
- Added a loopback Burp fixture with a non-UTF-8 response byte to distinguish exact-byte hashing from replacement-character hashing. Updated export assertions to compare hashes against bytes read from disk.
- `swift build --target Wampum`, Swift parsing of changed tests, and `git diff --check` pass. XCTest remains blocked because the selected Command Line Tools cannot import `XCTest`.

## Check output-read failures — December 1

- The generic reviewed-check runner now reports a missing/unreadable completion log in its output, status, and error state instead of presenting empty output as if the check completed normally. The process exit code and completion record remain available.
- Added a regression case that removes a temporary check log while its local process is running. It is parsed but cannot be executed here because XCTest is unavailable; no external target is contacted.

## Verification — November 15

- `swift build` passed after the Keychain credential-storage and receipt-redaction changes.
- `swiftc -parse` passed for the changed core/app regression test files; `git diff --check` passed.
- Regression tests cover session/scenario/checkpoint scrubbing, Keychain round-trip and namespacing, legacy session/scenario migration, scenario switching, Keychain-write failure preservation, and receipt redaction. The targeted `swift test` run remains blocked before test execution because the active Swift Command Line Tools cannot import `XCTest`.

## Verification — November 1

- `swift test`: 284 core tests and 111 app tests passed; 16 opt-in tests skipped; zero failures.
- `git diff --check` passed.
- The isolated QA app opened a disposable project, listed both files, opened its brief, discovered local Qwen, and showed the exact frozen request.
- Local Qwen returned malformed patches twice. The first also changed existing behavior. Wampum rejected both responses; readback confirmed the disposable `app.py` was unchanged. Model output accuracy has not passed this check.
- App/core tests cover valid patch application, backup creation, changed-file tabs, malformed-patch rejection, context selection and overflow handling.

## Wireless capture audit — November 15

- The in-app flow now uses unique guest and host run paths, requires root or non-interactive guest sudo, reports USB/launch/transfer failures, and exposes a Stop action that targets only the run's exact script PID. An unconfirmed stop keeps the tool busy until retried; afterward Preflight must verify managed radio mode and active NetworkManager before another capture.
- Capture time is per selected BSSID. The guest script fails on per-target capture errors or empty pcaps, reports radio-restoration failures, and publishes a protected completion marker only after cleanup; it never reuses or recursively clears an old run directory.
- Before changing a case ledger, Wampum checks the manifest against the exact sent-scope hash, selected BSSIDs, channels, ESSIDs, safe unique filenames, non-empty size-bounded files, and one pcap per target. It pulls and hashes every file first, then pins the manifest as `sourceReport` and pcaps as `hostReceipt`; CSV sidecars remain local. Evidence is bound to the initial case contract, and host files use restricted permissions.
- `swift build`, `bash -n scripts/wireless/wampum-wifi-capture.sh`, `swiftc -parse` for the changed Swift source/tests, and `git diff --check` passed. The targeted `swift test --filter UTMControlTests` could not start because the active Command Line Tools do not provide XCTest; `xcodebuild` is unavailable with the current Command Line Tools developer directory.
- No live RF capture was run. The current workflow remains unvalidated end-to-end until exercised on an operator-owned RF lab; the PUNCHLIST item remains open.

## UTM guest diagnostics — November 15

- UTM and SSH commands now share a bounded process runner that drains stdout/stderr concurrently, reports timeouts distinctly, terminates timed-out processes, and surfaces stdin write failures.
- UTM start is capped at three attempts and retries only timeout/AppleEvent failures. Retry reasons are surfaced in the preflight or capture status; permanent failures stop immediately.
- Guest readiness uses a monotonic deadline and returns the successful probe count. On timeout it reports the probe count and last failure instead of swallowing errors or returning a generic `false`.
- Preflight now reports start, readiness, USB utility, and wireless interface/driver failures explicitly. Failed wireless runs report their exact staging root for operator inspection; Wampum does not automatically clear failed-run guest state or administer the guest.
- `swift build`, `swiftc -parse` for the changed Swift source/tests, and `git diff --check` passed. `swift test --filter SSHRunnerTests` could not start because this Command Line Tools installation has no XCTest. UTM is currently off the host to save space; the operator plans to restore it for live validation. The PUNCHLIST item remains open pending focused test execution and guest validation.

## Recon import ranking and approval — November 15

- Imported FFUF leads now appear strongest-first using the existing response-confidence scoring; imported Nmap services put open services first as triage, not exploitability. The review queue shows at most 100 results while all imported records remain pinned as `sourceReport` evidence and receipts retain rank details.
- A ranked lead's follow-up opens the existing exact-command review; plan approval rechecks the active case ID, contract hash, and declared target against the current scope. Target-list and URL/domain override arguments are rejected. Importing and ranking are local-only and do not contact targets.
- Added regression tests for FFUF/Nmap ranking and scope reauthorization. `swift build`, Swift parsing, and `git diff --check` pass. XCTest cannot run with the current Command Line Tools, so the punchlist item remains open until the focused tests execute.

## Authenticated HTTP fixture coverage — November 15

- Existing loopback fixtures cover matched owner/unauthorized/anonymous responses, the app identity-matrix workflow, stale-credential rechecks, evidence promotion, and receipt redaction. Added a RequestReplayer redirect-refusal regression test; its redirect destination is a loopback port with no listener. Scope-denial tests now use only loopback URLs, so a regression cannot send test traffic to a public hostname.
- `swiftc -parse` passed for the related replay, identity-matrix, and BOLA test files, and `git diff --check` passed. `swift test --filter RequestReplayerTests` could not execute because the active Swift Command Line Tools cannot import XCTest. These are fixture tests, not live engagement validation; no authorized external target was contacted, and the PUNCHLIST item remains open pending focused test execution and, if available, separately authorized live validation.

## Network permission separation — November 15

- The browser's default connection is local-only under its own sandbox profile; external browsing requires a separate per-connection confirmation. The command runner's external grant is one-run only; the default command plan remains loopback-restricted. The HTTPS proxy probe binds one explicit proxy to its own single-use approval/session, with no direct fallback. Ollama accepts loopback endpoints only and clears both legacy and modern proxy settings for streaming and non-streaming requests.
- Consolidated the two Ollama request paths on one local-session configuration and added a regression test that an explicit proxy configuration and a one-run command grant do not widen the default command, model, or local-browser policies. `swift build`, Swift parsing, and `git diff --check` passed. `swift test --filter NetworkTests` remains blocked before test execution because the active Swift Command Line Tools cannot import XCTest; the PUNCHLIST item remains open pending focused test execution.

## Tool receipt metadata and approval binding — November 15

- `ToolReceipt` now carries structured operator decision, tool version, exit code, and case-contract hash fields; optional fields preserve decoding of earlier receipts. Docker and recon commands record the reviewed action hash, case ID/contract hash, exact-approval decision, exit code, outcome, and output hash. Docker approval now rechecks the current case contract and authorized target immediately before launch. Imported Burp, Semgrep, FFUF, and Nmap records are labeled as operator-imported reports.
- Every app-recorded receipt now captures the active case-contract digest when it is associated with that case; a contract validation failure is surfaced instead of silently saving an unbound receipt. Network-response workflows hash a canonical manifest of pinned response evidence; endpoint discovery hashes the observed response body. All offline report imports now record the original report-byte hash separately from the result hash of minimized evidence, without retaining source bytes. The manifest excludes local paths and binds evidence ID, case, contract digest, kind, byte count, and content hash. Burp transport failures produce an `unknown` outcome receipt, preventing a lost response from being mislabeled as a confirmed failure; Wampum stores that receipt. The Tools receipt list exposes decision, version, exit, case hash, result hash, and source-report hash. Added metadata round-trip/legacy-decoding, cross-case digest-binding, manifest-order/content, loopback BOLA receipt-hash, and Burp unknown-outcome regressions. `swift build`, Swift parsing, and `git diff --check` passed. Focused XCTest execution remains blocked because XCTest is unavailable in the active Command Line Tools. The broader receipt item remains open; tool versions are not yet populated consistently, other failure paths need review, and all receipt regressions need execution.

## Report provenance and regression coverage — November 15

- Finding reports preserve claim meaning for both promoted findings and excluded hypotheses. Excluded claims retain cited evidence kinds and blockers, including explicit unknown meanings and no-evidence states. Markdown states that local hashes verify bytes but do not authenticate who captured, supplied, or executed them; host receipts, imported source reports, model proposals, and operator notes remain distinct.
- Added report fixture assertions for source-report/model-proposal provenance and for unknown/inference claims backed only by an operator note or no evidence. Existing offline tests cover denied scope, stale approvals, tampered/missing evidence, interrupted browser/check runs, and cross-engagement separation; receipt regressions also assert case-contract/result-manifest hashes, Docker stale approval, and Burp unknown transport outcomes. `swift build`, Swift parsing, and `git diff --check` pass. Focused XCTest runs remain blocked because the active Swift Command Line Tools cannot import XCTest; no RF lab, UTM, or live external validation was performed.

## Release blocker

Coin Droppa has not passed the acceptance workflow. No Coin Droppa files were changed during this QA run. Wampum's source can ship independently, but Coin Droppa is not ready: complete its cleanup through Wampum, inspect every proposed file, and run the project's relevant checks before calling that project ready.

## Recovery reference

The interrupted local merge recovery remains at `/private/tmp/wampum-interrupted-recovery-20261031/`. The prior known-good feature commit is `900abb9` on `tools-pentest-orchestration`.
