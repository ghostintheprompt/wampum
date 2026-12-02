Source and development history: [github.com/ghostintheprompt/wampum](https://github.com/ghostintheprompt/wampum). Local sessions, private research, credentials, and generated output stay out of Git through `.gitignore`.

# Wampum

![Wampum artwork: Rockaway marshes, wampum, and jets over Kennedy Airport](Resources/WampumIcon.png)

A native macOS workbench for **local, offline AI-assisted security research and prototyping**, where the local model is treated as untrusted and every change it proposes is gated before it touches your project. Built for a Mac mini M4 with 16 GB unified memory, running a model entirely on-device through local Ollama. No third-party Swift packages.

Michael's name for the project comes from finding wampum in the mud and reeds near Kennedy Airport growing up.

## What it is, and what it isn't

**It is** a local-first, air-gapped-by-default workbench. The model runs on your Mac; nothing leaves the machine unless you grant it, one run at a time. That makes it suited to confidential work — engagements and data that legally cannot go to a cloud model.

**It isn't** a local stand-in for a frontier model. A small local model (Qwen and the like) hallucinates and will hand back malformed or wrong output. Wampum's value is not the model's intelligence — it's the **gate** around it. The model proposes; nothing it produces reaches your files, your network, or a report without passing review.

## The core loop

Open a project, write a Markdown brief or edit a file, and ask for a change. The model returns a complete file replacement or a unified diff. **Review Patch** validates it and separates the unapplied proposal from a read-only Git snapshot of existing work; **Apply Reviewed Patch** writes it only after you approve, backing up every original first. Malformed output is kept in the transcript and changes nothing on disk.

- **Review & Send** opens a context manifest first: included files and selection reasons, omitted paths and reasons, byte/token limits, older conversation messages omitted, and image attachments. The approximate token count is not Ollama's tokenizer count; the separate **Exact Request** tab shows the frozen text packet.
- **Build from MD** gathers a saved brief plus prioritized project source (entrypoints and manifests first, vendored/generated/lockfiles skipped), caps the combined brief/source text at 84,000 bytes, and selects the 32K context profile with a 4,096-token output reserve. Context fitting may omit lower-priority source files; the manifest shows which and why.
- For ordinary questions, only the active editor draft is attached by default; extra tabs and source-only review are opt-in. Editor text is capped at 128,000 UTF-8 bytes.
- **Editor navigation** includes line numbers, syntax coloring for Swift, Python, JavaScript, shell, JSON, and Markdown, previous/next search in the active draft, and bounded local search across saved project text files (1 MiB per file, 16 MiB and 200 results per search). Search results open at the matching line. Language-server features and semantic diagnostics are not included.

## The gate — why the model's output can't hurt you

- **Patch review** rejects renames, binaries, symlinks, `.git` and `.env` paths, and any diff that doesn't apply cleanly; it backs up changed originals locally and never runs the proposed code. A separate bounded Git view shows existing status (including untracked and ignored paths) and staged/unstaged diffs without staging, committing, or discarding anything.
- **Model client** talks only to localhost Ollama and refuses HTTP redirects.
- **Network guard** is local by default: direct outbound sockets are restricted until an explicit one-run grant.
- **Content masking** and a **separate, opt-in proxy** that only the inspection tool uses — Ollama, shell, browser and MCP never inherit it.
- **Source-quote review** is an exact-text citation check: it verifies Markdown blockquotes against frozen source text and flags anything missing or misattributed. It checks quotes, not truth.
- **Checkpoints**, **editor-tab draft recovery**, and **Close Project** for a clean workspace boot.
- Reusable BOLA/IDOR identity headers and URL templates are stored in macOS Keychain, scoped to this Wampum state directory and the active case/scenario/project profile. Session, scenario, and newly created checkpoint JSON omit them; object IDs and other sweep settings remain local session data. Legacy session credentials migrate at startup, scenario credentials when that scenario is opened, and checkpoint credentials when that checkpoint is restored. If Keychain access fails, the legacy file is left intact and session/checkpoint writes stop until access is repaired and Wampum is restarted. Keychain items do not travel with copied state directories or to another Mac; re-enter credentials there. The optional Burp API key remains memory-only for the current app run. New BOLA, identity-matrix, and Burp receipts omit URL paths and queries. Older receipts are not rewritten because that would invalidate their audit evidence; inspect them before sharing, and treat old, unopened scenario/checkpoint files as sensitive until their lazy migration runs.

## Security tooling (authorized engagements)

All of it routes through one discipline: a per-case **authorized scope** (the rules of engagement), operator review, owned process groups, and hashed receipts. With no scope declared, every outward action fails closed.

- **Hypothesis → Finding evidence path.** A ledger claim promotes to a finding only when it is operator-approved, references a locally pinned host receipt that still verifies byte-for-byte, and passes the finding gate with no blockers. A model assertion, a scanner lead, or a tampered receipt cannot promote. Hashes verify bytes, not who captured or executed them; same-account local records are not authenticated. Severity and impact are the operator's call, never the tool's.
- **Scope-gated tools:** Docker control; Burp Suite over loopback REST; recon (nmap/ffuf/subfinder) whose leads are scored — ffuf results demote the catch-all/soft-404 bucket, and imported FFUF/Nmap/gau/ProjectDiscovery httpx/Nuclei/Katana/Dalfox results appear in an in-app triage ranking. The gau importer accepts saved URL lists only, requires every host to match the active case scope, removes queries/fragments, redacts dynamic path segments, deduplicates sanitized URLs, and never queries archive services. The httpx importer accepts saved JSONL only, requires every host to match the active case scope, and retains only host, scheme, port, status, and content length; it discards response bodies, headers, URL paths, and query strings. The Nuclei importer stores scoped host and template metadata, discarding matched URLs, request/response data, and extracted values; template severity remains an unverified triage label. The Katana importer accepts saved JSONL only, scope-checks endpoint hosts, retains a redacted path shape plus method/status metadata, and discards request/response content. The Dalfox importer accepts saved JSON/JSONL, scope-checks report targets and finding URLs, and retains only redacted target shapes and allowlisted labels; it discards PoCs, payloads, evidence, and request/response content. Katana and Dalfox results are review-only leads, never findings. All eight offline report importers record the original source-byte SHA-256 in each corresponding receipt without retaining the original report; a separate result hash identifies each sanitized pinned record. These imports are capped at 32 MB/5,000 records; Wampum does not run httpx, Nuclei, Katana, or Dalfox. A follow-up rechecks the active case contract and scope, then requires approval of the exact command; importing or ranking does not contact targets. Subdomain enum feeds a **takeover classifier** that grades a dangling CNAME by reclaimability (an unclaimed GitHub Pages/S3/Heroku target is a strong lead; an AWS ELB / DigitalOcean random-name target is DNS hygiene, not a takeover). A request replayer runs a **BOLA/IDOR object-ID sweep and an identity matrix, confidence-tiered**: an unauthorized read byte-identical to an owner's is a strong lead, while an empty or shared/boilerplate 2xx is demoted to weak. Plus an **authorization-persistence** (temporal) check, Semgrep source-review import, and **monitor-mode 802.11 wireless capture** in a Kali UTM guest — one-click VM detect + an explicit preflight with bounded, visible UTM retries and guest/USB/driver diagnostics, with Wampum custodying the hashed evidence. Failed-run guest state is left for operator inspection; Wampum does not automatically administer the guest.
- **Offline JWT hygiene review:** Inspects a compact token's header and claim metadata in memory, flags selected algorithm/lifetime/issuer/audience issues, and detects selected sensitive claim names without displaying names or values. It does not verify signatures, contact an issuer, test server acceptance, persist the token, or promote results to findings.
- **AI/LLM red-team suite** for authorized evaluations: indirect prompt injection and tool weaponization, RAG context contamination, excessive agency, cross-session memory-persistence leaks, multimodal/OCR-layer injection, guardrail-robustness measurement, a defensive agent guard, and a closed-loop attack-graph orchestrator.
- **FindingGate** is a deterministic lint that blocks the tells of a premature "finding" — self-assigned severity/CVSS, invented taxonomy, bounty theatre, breach name-drops, and impact narrated as fact — so an over-claimed report or disclosure email can't ship as a finding.

**Honesty boundary.** The access-control, recon and takeover **classifiers are unit-tested and validated against real public-program recon data** gathered read-only/passively (e.g. correctly demoting 25/25 WAF-uniform paths and 114 non-reclaimable dangling CNAMEs to weak). Active authenticated HTTP workflows have loopback fixture coverage, not live external validation. AI probe cores are tested; this does not establish live target results. **An earlier wireless-capture version was verified end-to-end on an operator-owned network. The current stop, scope-binding, and all-or-nothing evidence changes still require a repeat run on an operator-owned RF lab; the earlier run does not validate this version.** A fixture, loopback, or owned-network pass is not a client engagement; runs against real in-scope targets are operator-driven, and nothing is reported that the evidence path has not promoted.

## Build and launch

Requires macOS 14+, Xcode command-line tools, Swift, and local Ollama for model use.

```sh
swift test            # requires a Swift toolchain with XCTest available
scripts/build-app.sh
open build/Wampum.app  # locally ad-hoc signed; not notarized or App Store distributed
```

Build an isolated instance with its own identity and state, to run beside the main app:

```sh
WAMPUM_APP_OUTPUT="$PWD/build/Wampum-B.app" \
WAMPUM_APP_NAME="Wampum B" \
WAMPUM_BUNDLE_ID=com.ghostintheprompt.wampum.b \
WAMPUM_STATE_DIR="$HOME/Library/Application Support/Wampum-B" \
scripts/build-app.sh
```

## Local state and privacy

State lives at `~/Library/Application Support/Wampum/` — session JSON, checkpoints, file backups, command logs — in plaintext, and holds your work. `WAMPUM_STATE_DIR` redirects it. No sign-in, no analytics SDK, no telemetry. Project edits happen only through Save; checks run under your ordinary macOS account.

## Honest limitations

- The local model can be **wrong or malformed**. In a live QA run Qwen returned malformed diffs twice, once with a behavior change; the gate rejected both and the project stayed byte-for-byte unchanged. That verifies the gate, not the model's accuracy, which is not benchmarked here.
- The runner restricts direct outbound sockets to loopback via `sandbox-exec`, but it is **not** a general security sandbox, a PTY, or process-tree containment; detached children can escape, and force-quit can leave commands alive.
- This is a prototype: ad-hoc signed, not notarized, not distributed.

---

Detailed verification notes and the dated build record live in [`RELEASE_EVIDENCE.md`](RELEASE_EVIDENCE.md) and the Git history.
