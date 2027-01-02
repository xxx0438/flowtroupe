# Changelog

All notable changes to FlowTroupe are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Dates are the merge dates in UTC+8.

FlowTroupe is licensed under AGPL-3.0-only AND Apache-2.0, split by path as
described in [LICENSING.md](LICENSING.md), Copyright (C) 2027 Yizhi Liu.
Releases up to and including 0.13.0 are AGPL-3.0-only.

## [Unreleased]

## [0.14.0] - 2027-01-02

This release includes the RFC 3161 work from #65, the revocation and manifest-signature work from #66, and the per-event tokens, adapter constructor sharing, CLA wording, and registry metadata from this change. Status: implemented and tested. Not released until tagged. Not production-validated.

### Added
- Optional per-event RFC 3161 tokens. `timestamping.per_event` requests one token per event hash, stores it append-only, and exports `event_timestamps.json`. `flowtroupe-verify --require-event-timestamps` accepts either a verified per-event token or a verified Merkle inclusion proof. When `timestamping.required` is set, a missing per-event token fails closed and the write rolls back.
- `flowtroupe-verify --require-anchor-crl` fails closed when a pinned trust anchor has no usable CRL.
- Optional Merkle event-batch timestamps. `timestamping.event_batches` batches events between checkpoints into a Merkle root and requests one RFC 3161 token for that root. The package stores inclusion proofs in `event_batches.json`. The mode is off by default. When `timestamping.required` is set, a missing batch token fails closed.
- Auditor profile. `flowtroupe-verify --strict` and `--profile auditor` require a timestamp, a signed manifest, a revocation check, and event timestamps together.
- A documented compliance preset recommends a CRL, event batches, and manifest signing. Export warns when the manifest is unsigned or no TSA CRL is configured.
- A supplied CRL that verifies and lists a pinned trust anchor as revoked now rejects the timestamp. Anchors are still not required to have a CRL.
- Optional TSA certificate revocation checks. `flowtroupe-verify --tsa-crl` checks a CRL offline. `--fetch-revocation` may fetch a CRL or OCSP response and is off unless set. `--require-revocation-check` fails closed with `timestamp_revocation_unknown` when status cannot be determined. A revoked TSA or intermediate certificate fails with `timestamp_revoked`. `timestamping.crl_file` applies the same CRL check when FlowTroupe stores or re-verifies a token.
- Optional Ed25519 signatures on `manifest.json`. The signing key is read from `audit_package.manifest_signing_key_file`, `FLOWTROUPE_MANIFEST_SIGNING_KEY_FILE`, or `flowtroupe audit export --manifest-key-file`. The key is never logged. `flowtroupe-verify --manifest-pubkey` checks the signature. `--require-signed-manifest` fails closed when the manifest is unsigned or the signature does not verify. This rejects a rewritten manifest after RFC 3161 tokens have been stripped.
- Optional RFC 3161 trusted timestamps. `timestamping.tsa_urls` is off by default. When set, FlowTroupe requests a token over each checkpoint digest and over an audit package `package_sha256`, stores a `flowtroupe-rfc3161-v1` record, and verifies the response before keeping it. `timestamping.required: true` fails closed if no TSA returns a token that chains to `timestamping.ca_file`. Otherwise a warning is logged and the operation continues. `flowtroupe-verify --tsa-ca` and `tools/flowtroupe_audit_verify.py --tsa-ca` check the imprint, the TSA signature, and the certificate chain offline, and report `genTime`. Packages without tokens still verify and report `no_trusted_timestamp`. Checking tokens needs the optional extra `flowtroupe[tsa]` (`asn1crypto>=1.5.1`, `cryptography>=49.0`). Specs: [`docs/spec/audit-package-v1.md`](docs/spec/audit-package-v1.md), [`docs/spec/checkpoint-anchor-v1.md`](docs/spec/checkpoint-anchor-v1.md).
- [`docs/compliance/evidence-mapping.md`](docs/compliance/evidence-mapping.md) maps ledger events, content-bound approvals, provenance, audit packages, checkpoint anchors, RFC 3161 tokens, coverage reports, and export to selected EU AI Act, ISO/IEC 42001, SOC 2, and NIST AI RMF duties. The law cited there requires logging and retention. It does not require cryptographic signatures or third-party verification. The mapping is not a certification.

### Fixed
- Challenge-review notes: the audit-package spec and README now say that stripping every RFC 3161 token and recomputing the unsigned manifest still verifies, and that an auditor who needs a timestamp must pass `--require-timestamp`. The evidence mapping now says a duty-table status describes the supporting artifact, not that the duty is met. A signed manifest, checked with `--require-signed-manifest`, is what rejects that rewrite.
- `verify_chain` now holds the storage lock for the whole check. An outbound helper that verified the chain while another thread was updating ledger tables could previously report a false tamper and refuse a legitimate send.

### Changed
- Licensing is split by path. The standalone audit-package verifier (`flowtroupe_verify.py`, `tools/flowtroupe_audit_verify.py`) and the format specifications in `docs/spec/` are relicensed from AGPL-3.0-only to Apache-2.0. Everything else stays AGPL-3.0-only, including the whole `flowtroupe` package and its framework adapters, which import the core. Commercial licenses for the AGPL-3.0-only code are available from the copyright holder. Package metadata and container labels now read `AGPL-3.0-only AND Apache-2.0`. Runtime behavior is unchanged. See [`LICENSING.md`](LICENSING.md).

## [0.13.0] - 2027-01-02

### Added
- Causal provenance graph and forensic query: adapter tool outputs record hash-only provenance by default. `flowtroupe provenance trace` / `export` (JSON, GraphML, DOT), the console Provenance page, and Admin MCP `admin_provenance_trace` / `admin_export_provenance` answer which untrusted input reached an action, through which agents, and which human approved it. Influence is labeled `observed_data_flow`, `inherited`, or `unverified`. Admin MCP surface is now 20 tools; agent MCP surface stays at 23 tools. See [`docs/security/causal-provenance.md`](docs/security/causal-provenance.md).

### Changed
- Adapter tool outputs taint subsequent actions by default unless the tool is declared trusted or read-only, or the operator sets `taint_tool_outputs=False`. More actions may escalate to human approval.

### Security
- Provenance records are signed ledger events covered by `verify_chain`. Provenance queries fail closed on tamper. Context presence is never reported as LLM reasoning influence.
- Challenge-review fixes: the standalone audit-package verifier now accepts live coverage and provenance event types, checks public-key history even when `events.jsonl` is empty, refuses symlink package files, rejects unexpected or path-traversal manifest names, checks declared file sizes, and requires signed approval and draft events to appear in `approvals.json` and `actions.json`. Directory anchoring verifies every published checkpoint, refuses to publish a checkpoint behind or conflicting with an existing anchor, and a later checkpoint cannot hide an earlier anchored head. When `anchoring.required` is set, drafts, grants, and other mutating writes halt on rollback, mismatch, or a missing published checkpoint, while the first `create_checkpoint` remains allowed so an operator can publish the initial anchor. Coverage lists, forensic provenance queries, approvals, and dry-run also halt on those failures, including when `fail_closed_on_tamper` is false. Default `fail_closed_on_tamper` now also halts drafts, grants, inputs, and other mutating writes after event tamper. Forensic queries no longer treat a sibling-task untrusted input as reaching an unrelated action. The standalone verifier rejects unexpected files in an audit package directory. Quickstart and init now list the console admin principal (`user_admin` for username `admin`) in `allowed_approvers` alongside `human_admin`, so a fresh console sign-in can approve the seeded demo email. Agents still cannot approve.

## [0.12.0] - 2027-01-02

### Added
- One-line first run: `flowtroupe quickstart` creates `$FLOWTROUPE_HOME` or `~/.flowtroupe` with SQLite, signing keys, a console admin, and a clearly labeled fictional demo agent. It starts the existing `up` supervisor, opens a browser when possible, and prints the console URL, how to stop, and a dry-run MCP config snippet. A second run reuses existing state and does not reprint the admin password. Flags: `--no-browser`, `--port`, `--demo/--no-demo`.
- POSIX installer `install.sh` and Windows `install.ps1`, published on GitHub Pages with SHA-256 files. The scripts detect uv, pipx, or Python, install FlowTroupe with uv tool, pipx, or a user virtualenv, and then run `flowtroupe quickstart`. They do not call `sudo` and do not download or execute any other remote installer.
- Container image workflow that publishes `ghcr.io/xxx0438/flowtroupe` on `v*` tags. `docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/xxx0438/flowtroupe quickstart` starts the console. The default container command remains the MCP stdio server.
- `docs/quickstart.md` five-minute tutorial: install, watch the fictional demo agent blocked and approved in the console, then connect an agent through an adapter or MCP.
- Architecture and security documentation: capability audit, threat model, security architecture, architecture-gap report, and execution-assurance roadmap under `docs/strategy/` and `docs/security/`. README English and 中文 link to those documents. This is an analysis record of the current implementation; it does not change runtime behavior.
- Enforcement coverage inventory and reports: humans register runtimes, adapters, tools, connectors, and known-ungoverned paths; agents cannot mark themselves covered. Classes are `fully_governed`, `partially_governed`, `ungoverned`, and `unknown`. Empty inventory is `unknown`. `flowtroupe coverage report --format json|text|html`, the console Coverage page, and Admin MCP coverage tools return a versioned report with visibility limits. Admin MCP surface is now 18 tools; agent MCP surface stays at 23 tools.
- Operator notes: [`docs/security/enforcement-coverage.md`](docs/security/enforcement-coverage.md) and a feasibility note for an optional outbound egress gateway ([`docs/security/egress-gateway-feasibility.md`](docs/security/egress-gateway-feasibility.md)). The gateway is not implemented.
- Offline audit package `flowtroupe-audit-v1`: `flowtroupe audit export --out DIR` writes events, signatures, public-key history, checkpoints, approvals with content hashes, action content hashes, and a SHA-256 manifest. Raw action payloads are omitted unless `--include-action-content` is set. Spec: `docs/spec/audit-package-v1.md`.
- Standalone verifier `flowtroupe-verify` (Python stdlib + `cryptography` only) and the auditor-readable reference script `tools/flowtroupe_audit_verify.py`. Both check the hash chain, Ed25519 event and checkpoint signatures, ordering, approval content hashes, and optional anchored checkpoints, print a human report, can emit JSON, and exit non-zero on failure. `flowtroupe audit verify` wraps the same verifier and does not open the ledger database.
- External checkpoint anchoring: `anchoring.backend: directory` publishes signed checkpoints plus public-key history outside the database rollback domain. `flowtroupe verify` reports `rollback`, `truncation`, and `modification` as distinct codes. S3 Object Lock, GCS retention, Azure immutable blob, and RFC 3161 TSA backends are defined and not implemented. Spec: `docs/spec/checkpoint-anchor-v1.md`.

### Changed
- README English and 中文 now open with the install one-liner, then the `uvx`, `pipx`, `pip`, Docker, and PowerShell alternatives.
- On the development Linux VM, after the package was already installed, three first `flowtroupe quickstart` runs reached a healthy console in 0.48, 0.60, and 0.74 seconds. The CLI reported console ready in 0.29 to 0.36 seconds. Install time is extra.
- Console and agent-report HTTP bind no longer call reverse DNS, so first-run on macOS does not stall on `socket.getfqdn("127.0.0.1")`.
- Quickstart, init, and key writes use permission helpers that work on Windows, where `chmod(..., follow_symlinks=False)` and `os.fchmod` are unavailable.

### Fixed
- Quickstart CI steps fail fast with the process log if the console never becomes healthy or the server does not exit after `--serve-seconds`. HTTP server shutdown no longer blocks forever if `serve_forever` has not started. The CI uv bootstrap download uses connect and overall timeouts.

### Security
- Quickstart refuses a symlink home, keeps keys at `0600` inside a `0700` directory, prints the generated admin password once, and never writes third-party MCP client configs unless `--install-mcp` is passed. `mcp-config` stays dry-run by default.
- Supported wrap, hook, MCP, A2A, and SMTP/X helper paths have regression tests that fail if a bypass is neither blocked nor detected. Coverage reports never claim universal enforcement. `fully_governed` requires a declared wrap, execute path, and enforced egress.
- CLI `flowtroupe approve` and `flowtroupe reject` now verify the hash chain and halt on tamper when `fail_closed_on_tamper` is set, matching console and Admin MCP `HumanOps`. `RunLedger.record_approval` is the shared choke point, so library callers fail closed as well. Scripts that approved against a tampered database will start failing; that is intended.
- Audit package export fails closed if the live ledger does not verify. Package timestamps are labeled application or signed-application; they are not described as independently trusted time.
- When `anchoring.required` is set, protected execution and other fail-closed writes halt if the ledger is behind the latest anchored checkpoint, if no checkpoint has been published, or if the checkpoint signer does not match the anchored public-key history.
- Challenge-review fixes: the installers no longer pipe a third-party uv installer into a shell, pin HTTPS for documented downloads, and install with a user virtualenv when uv and pipx are absent. Quickstart prints the one-time admin password before the console bind, so a later start failure cannot hide the credential. Coverage inventory lists on the CLI and Admin MCP fail closed after ledger tamper. Adapter auto-reports no longer hide uninventoried runtime tools when no human inventory exists. Docker docs publish the console on `127.0.0.1`. Windows docs include a SHA-256 check for `install.ps1`.

## [0.11.0] - 2027-01-02

### Added
- Built-in permission templates mapped onto existing agent grants: `researcher`, `content-drafter`, `outbound-sender`, `code-agent`, `finance-procurement`, and `admin`. Humans still grant first; only agent operations outside those grants are blocked or escalated. CI and automation stay ungated. The finance template uses a fictional 100 USD starting threshold, not measured usage.
- `flowtroupe policy templates list|show|apply <template> --agent <id>`. Apply prints the grant/revoke diff first and records a signed `permission.template_applied` event. `flowtroupe init` can select a permission template per agent, including `--permission-template`.
- Policy dry-run: `flowtroupe policy dry-run --policy <file> [--since ...]` replays recorded ledger operations against a candidate policy and reports allowed / need approval / denied versus what actually happened, with no side effects and no ledger writes. JSON, HTML, the console Manage page, and `admin_policy_dry_run` show the comparison.
- Policy `mode: shadow` evaluates live agent actions, logs `policy.shadow_decision` with the would-be result, and does not block.
- Admin MCP tools `admin_list_permission_templates`, `admin_apply_permission_template`, and `admin_policy_dry_run`. Admin MCP surface is now 14 tools; agent MCP surface stays at 23 tools.
- Optional permission `max_amount_usd` so a grant can allow spend at or under a cap and escalate amounts above it. Missing amounts fail closed.
- Framework tool adapters for existing agent apps: `wrap_langchain_tools` (LangGraph / LangChain), `wrap_crewai_tools` (CrewAI `BaseTool.run` / `arun`), and `wrap_openai_function_tools` (OpenAI Agents SDK `FunctionTool.on_invoke_tool`, plus `openai_tool_input_guardrail`). Each wrapper applies permission checks and approval gates before the tool runs, records the call and result on the signed ledger, reuses a pending or approved action when the same payload is retried, keeps a denied payload denied, and fails closed on gate errors.
- Claude Code command hooks: `flowtroupe claude-hook` reads one PreToolUse / PostToolUse / PostToolUseFailure JSON event from stdin. PreToolUse returns `permissionDecision` `allow` or `deny`. Pending FlowTroupe approvals deny until a human approves. A ready-to-copy snippet lives in `examples/claude_code/settings.json` and uses `onFailure: "block"`.
- Optional extras remain lazy: `flowtroupe[langgraph]`, `flowtroupe[crewai]`, `flowtroupe[openai-agents]` (`openai-agents>=0.7`), `flowtroupe[autogen]`, and `flowtroupe[adapters]`. Importing core FlowTroupe does not import those frameworks.
- Fictional runnable examples: `examples/04_langgraph_tool_gate.py`, `examples/05_crewai_tool_gate.py`, `examples/06_openai_agents_tool_gate.py`, and `examples/07_claude_code_hooks.py`.

### Changed
- Adapter `gate_tool_call` now submits blocked drafts for approval so retries can match the original action after a human decision.
- CI installs the framework extras on Python 3.12 and runs the adapter integration tests. Core CI on 3.11–3.13 still stubs missing frameworks.

### Security
- Challenge-review fixes: policy dry-run evaluates a candidate policy without replacing the live policy, so a concurrent shadow dry-run cannot let an unapproved agent action execute. Nested adapter wraps gate a different inner tool instead of skipping the gate. Claude Code PreToolUse deny exits 2 so a JSON parse failure cannot allow the tool. LangGraph callbacks expose LangChain `ignore_*` flags as properties and keep `raise_error`, so callback gating actually runs. Dry-run on the CLI, console GET, and Admin MCP fails closed after ledger tamper. Adapter tool results are stored redacted on the outcome record.

## [0.10.0] - 2027-01-02

### Added
- Individual and Corporate Contributor License Agreements, CLA assistant workflow, and community files (`CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, issue and pull request templates, CODEOWNERS, Dependabot). Contributors keep copyright; the CLA grants Yizhi Liu a relicenseable copyright and patent license so dual licensing remains possible.
- Mobile approval page: notification links open `/m/approve` for one action, showing the agent, tool, redacted payload summary, and payload hash, with large Approve / Deny buttons. English and 中文. The page fits small screens without horizontal scrolling.

### Security
- A notification link never approves or denies. GET requests have no decision side effects. An optional short-lived single-use `open` token only pre-authenticates viewing; it is bound to `action_id` and approver, expires (default 15 minutes), and is stored hashed. Approving or denying requires a signed-in approver session, an unlocked Ed25519 key, and CSRF. The decision is bound to the `action_id` and payload hash shown on the page and is rejected if the payload changed. Open-token guessing and decisions are rate limited. View, reject, and decide events are audited. Ledger notification records store the approval URL without the open token.
- Challenge-review fixes: the CLA workflow no longer uses `pull_request_target`, which GitHub blocks by default on public repositories, so the check never started. It now runs on `pull_request` and `issue_comment`, still without checking out or executing pull-request code. Mobile approval details refuse to load when the ledger hash chain fails. Console and mobile responses send CSP `frame-ancestors 'none'`. The `/v1/record` handler returns 400 instead of dropping the connection on unexpected errors. The mobile approval page localizes action status in English and 中文 and no longer repeats a raw status banner after a decision. The CLA workflow creates the unprotected `cla-signatures` branch and an empty `signatures/cla.json` when they are missing, because CLA Assistant cannot create that branch itself and fails the first run that has to create the signatures file.

## [0.9.1] - 2027-01-02

### Changed
- Copyright holder changed to Yizhi Liu; license unchanged AGPL-3.0-only.

## [0.9.0] - 2027-01-01

### Added
- Team onboarding: `flowtroupe init` interactive wizard and non-interactive `--non-interactive` / `--answers` / flag mode. Templates: `marketing-team`, `support`, `research`, `blank` (fictional data). Init generates Ed25519 keys (`0600` files, `0700` keys directory), registers principals, writes `policy.yaml`, `permissions.yaml`, and `flowtroupe.yaml`, creates console accounts, writes `.env.example` with env var names only, and prints next steps. Existing files are refused unless `--force`, which writes backups first. Console passwords are prompted or generated and shown once; they are never stored in plaintext.
- `flowtroupe up` starts the multi-user console, notifier, handoff watcher, and agent-report server in one supervised process, with unified component-prefixed logs, crash restart with backoff, and clean shutdown on SIGINT/SIGTERM. `--only` and `--skip` select components. `flowtroupe status` and `flowtroupe doctor` check config, key permissions, required env var names without printing values, ledger reachability, hash-chain verification, and ports.

### Changed
- README EN+ZH quickstart is now `pip install`, `flowtroupe init`, `flowtroupe up`. `flowtroupe init --db-only` keeps the legacy empty-ledger initializer.
- Large-run ledger verification reuses a fingerprint-checked prefix snapshot and caches successful Ed25519 checks after a full hash recompute, so 300-1000 event flowchart tests stay well under the CI timeout without weakening tamper detection.

### Security
- Init refuses symlink project dirs, key paths, and answers files, and rejects principal ids that could escape the keys directory. Config and `.env.example` store secret environment variable names only. Doctor reports missing env vars by name and never prints values.
- Challenge-review fixes: `--force` backups use exclusive no-follow copies, unique names, and never write through a planted backup symlink (including private-key backups). The keys directory is created at mode `0700` instead of chmod after a umask-default mkdir. Init refuses symlink path components under the project dir. Answers YAML must be lists of mappings. `system_notifier` is a reserved principal id. `flowtroupe up` / `doctor` refuse a symlink project dir or keys dir. `up` preflights console/report ports and does not restart bind failures. Supervisor and doctor error text is redacted. Cached SQLite and PostgreSQL `verify_chain` still fail closed on tampered events and tables.

## [0.8.0] - 2027-01-01

### Added
- Approval notifications: when a gated action creates a pending approval, FlowTroupe notifies approvers through pluggable stdout/log, SMTP email, and generic webhook notifiers. SMTP host/port/user/from come from config; the password is read only from an environment variable and is never logged. Webhooks POST JSON with an HMAC-SHA256 signature header and retry with backoff. Each delivery records a signed `notification.sent` or `notification.failed` event. Notification failure never unblocks the action. Links point at the console approval page (`console_base_url`) and contain no secrets or tokens.
- Per-approval timeout with an escalation chain, reminder digest, and a configurable final action. The default final action is auto-deny. Auto-approve never happens unless it is explicitly configured per tool and recorded as a signed `policy.auto_approved` decision. CLI: `flowtroupe notify test|tick|digest|watch`. The console Approvals page shows notification status per pending action.
- Dogfood adapters for non-framework teams: a file-handoff watcher records each new or changed markdown/JSON file as a signed `handoff` event from the declared agent (front-matter or path convention) with a content hash and taint marking for external-sourced content; gated `send_email` (SMTP) and `post_x` / `reply_x` helpers (user-supplied callable or HTTP endpoint; no X credentials in FlowTroupe) execute only after a signed human approval; `flowtroupe record` and the HTTP `/v1/record` agent-report endpoint let chat-based agents record `draft|research|handoff|outbound-request` steps with per-agent keys.
- Fictional `examples/marketing_team/` config, permission policy, sample handoff files, bootstrap script, and EN+ZH README. Drafting/research is allowed; email, X, and publish require approval.

### Security
- Notification and outbound SMTP passwords, plus webhook HMAC secrets, are accepted only from environment variables. Config loaders reject inline password/secret fields. Notification payloads and console links omit tokens. Agent-report HTTP writes require an Ed25519 signature from the declared agent and bind loopback by default.
- Challenge-review fixes: gated `send_email` / `post_x` / `reply_x` bind the side effect to the approved target and content, claim the action on the ledger before I/O so a race cannot double-send, and reject CR/LF header injection. Policy auto-approve requires an explicit allowlist, refuses tainted actions, and timeout decisions stay signed and fail closed. Notification webhooks do not follow redirects; receivers should verify HMAC-SHA256 with `hmac.compare_digest`. Notification targets are host-only redacted. The file-handoff watcher refuses symlinks, path escape, oversized files, and front-matter agent impersonation, treats a missing source as untrusted, and skips a bad file without aborting the rest of the scan. `/v1/record` requires a fresh nonce and timestamp, rejects replay (including concurrent replay), and enforces a loopback Host check. Notification, timeout, handoff, and `flowtroupe record` / `/v1/record` writes halt when the hash chain fails.

## [0.7.0] - 2027-01-01

### Added
- Per-agent metrics: signed `metrics.recorded` events store duration and token usage per step. Missing values stay unknown and are never invented. Optional cost-per-model config (`FLOWTROUPE_METRICS_CONFIG` or `--metrics-config`) fills USD cost only when model, both token counts, and prices are present. LangGraph, CrewAI, OpenAI Agents SDK, and AutoGen adapters capture token usage when the framework exposes it. Metrics appear on the flowchart (phase cards and per-agent rows), the story view, `flowtroupe metrics`, and `flowtroupe flow` JSON/SVG/Mermaid output.
- Run export: `flowtroupe export <run> --format html|pdf` writes a self-contained audit report with timeline, flowchart, approvals and signer, ledger chain verification, and metrics. All ledger text is HTML-escaped. PDF uses the optional `flowtroupe[pdf]` extra (`reportlab`); without it the CLI prints a clear fallback and HTML remains available. The console Story and Technical log views include HTML/PDF export buttons for viewer and higher roles.
- MCP client config: `flowtroupe mcp-config --client claude-desktop|cursor|vscode|windsurf|generic` prints merged config for the agent server (`flowtroupe-mcp`) and admin server (`flowtroupe-admin-mcp`). Dry-run is the default; `--install` backs up an existing config file before writing.
- Online demo: static `site/` (English and 中文, read-only, clearly labeled example data) with landing copy that positions FlowTroupe as permissions, human approval, and signed audit versus tracing-only tools such as LangSmith and AgentOps. A GitHub Pages workflow deploys `site/` on pushes to `main`.

### Security
- Metrics and cost writes halt when the ledger hash chain fails verification. Agents, CI, and system principals can attribute `metrics.recorded` and cost rows only to themselves; a human may still attribute a sample to another registered principal.
- Run export and console story/approval targets use default-deny host-only redaction, so URL userinfo, path, and query secrets are not written into HTML/PDF reports. Exported HTML includes a restrictive Content-Security-Policy, and flowchart SVG with active content is omitted.
- `flowtroupe mcp-config --install` refuses symlink destinations, writes atomically, and keeps unique backups. Dry-run output redacts secret-looking values already present in a client config. Config files store key-file paths, never PEM private keys.
- The optional PDF extra requires `reportlab>=5.1.3`. The GitHub Pages workflow pins actions to commit SHAs and keeps `contents: read`. The static demo site sends a Content-Security-Policy meta tag and loads no third-party trackers. CI runs `pytest -W error` and uses the pytest 9 faulthandler option name.

## [0.6.0] - 2027-01-01

### Added
- Multi-user console: user accounts stored in the ledger DB (SQLite & PostgreSQL) with `hashlib.scrypt` password hashes, per-user Ed25519 signing keys encrypted at rest with AES-256-GCM (unlocked in memory only), server-side RBAC roles (`admin`, `approver`, `operator`, `viewer`), persistent DB sessions surviving restarts, HttpOnly/SameSite=Strict/Secure cookies, login lockout, signed audit events, scoped per-user API tokens (`ftk_...`), CLI `flowtroupe users ...` management, and an Admin Users page. Removed URL `?token=` query-string login.
- Flowchart polish: high-contrast setup box, non-truncating multi-line label wrapping with full `<title>` tooltips, auto-grouping into phases for large runs (300-1000+ events), localized en/zh legend, and deterministic per-agent lane colors across goal filters.
- Shared `HumanOps` service layer: `AdminMCPServer` now delegates all 11 admin tools to `flowtroupe.ui_ops.HumanOps` so the web console and Admin MCP enforce identical authorization and fail-closed tamper verification rules.
- CrewAI cross-thread context propagation: added `propagate_context`, `ContextPropagatingExecutor`, and `FlowTroupeCrewAIAdapter.wrap_callable`, with fail-closed blocking (`fail_closed_without_context=True`) when a worker thread invokes a tool without an active FlowTroupe context.
- Packaged examples inside `flowtroupe.examples` (shipped in both sdist and wheel) runnable from any install via `flowtroupe examples list` and `flowtroupe examples run <01|02|03|all>`.
- Added `.dockerignore` and OCI metadata labels to `Dockerfile` for clean Glama/container builds.

### Changed
- Bumped GitHub Actions workflows (`ci.yml` and `release.yml`) to current major versions (`actions/checkout@v7`, `actions/setup-python@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `softprops/action-gh-release@v3`, `pypa/gh-action-pypi-publish@v1.14.3`) to eliminate Node 20 deprecation warnings.
- Large-run flowchart: default zoom stays readable (about 12px type) with horizontal scroll inside the chart; phase cards size to their content instead of stretching the full lane height; each phase shows a compact per-person summary of done / blocked / tainted counts; click a phase to expand its steps; phase list and mini-map for navigation. English and Chinese.
- Users admin audit: “Recent auth & user audit” now shows plain-language sentences in the viewer’s local time (for example “21:42 Alex Rivera signed in successfully” / “Alex Rivera 创建了用户 Jordan Lee（只读）”), with failed sign-ins highlighted. The raw UTC timestamps and event names remain on the Technical log.

### Security
- Console audit: `user.*` account events and successful logins are now Ed25519-signed hash-chain events (`EVENT_ALLOWED_SIGNER_KINDS` default-deny). Failed logins stay in `user_audit_log`, which is append-only on SQLite and PostgreSQL.
- User-management writes (`/api/users/*`, CLI, `UserManager`) fail closed with `409` / `LedgerIntegrityError` when the ledger is tampered, matching `HumanOps`.
- Login returns a generic `Invalid username or password.` for unknown, disabled, locked, and non-human accounts, and unknown usernames still run `scrypt` to reduce timing enumeration.
- `scrypt` work is capped (4 concurrent hashes), passwords are limited to 256 characters, and stored `scrypt` parameters outside the allowed range are rejected.
- `X-Forwarded-Proto` is honored only with `--trust-proxy`; `--https` marks the console as TLS-terminated. Spoofed forwarded-proto headers no longer set `Secure` on plain HTTP.
- Admin password reset revokes that user's `ftk_` API tokens as well as sessions, and token authentication rejects a key whose public key no longer matches the current principal.
- The last active admin cannot be disabled or demoted from the HTTP API, CLI, or `UserManager`. CLI user disable/enable/set-role/reset-password and token revoke require admin credentials.
- RBAC now allows the console operation names `record_input`, `record_outcome`, `edit_permission`, and `counterfactual`. `/api/health` requires authentication in multi-user mode. Cookie-authenticated API token revoke requires an unlocked signing key (`423` after restart).
- `flowtroupe demo --ui` warns that the printed demo passwords are public.

## [0.5.0] - 2027-01-01

- **Console review fixes** ([#23](https://github.com/xxx0438/flowtroupe/pull/23)): a valid `?token=` on a page URL is now exchanged for a session cookie and redirected (303) to the same URL without the token, so the token does not stay in the address bar or history; the app shell is served without ledger data when not signed in, so the login form works without a URL token. Cookie-authenticated writes that send neither Origin nor Referer are refused unless they carry the CSRF header. Wrong tokens are rate limited (10 per client per minute, `429`), while the correct token still works. Every UI operation verifies the ledger first and is refused with `409 LedgerIntegrityError` when the ledger is tampered and fail-closed is on. Mermaid export also neutralizes newlines, backticks, and pipes in labels.
- **Story and flowchart readability** ([#23](https://github.com/xxx0438/flowtroupe/pull/23)): the summary counts actions that needed human approval (including ones later approved) instead of saying "0 blocked", and says "No cost recorded" / "没有记录成本" when no cost was recorded. Participant numbers use the stored `agent_number` in participant metadata when set, otherwise first-appearance order. The sidebar pluralizes "1 task". The flowchart scrolls inside the chart area only and has zoom out, zoom in, fit width, and 100% controls; wide charts start fitted to the width. Participant registrations now appear as one collapsed setup line in a goal's story and flowchart.

- **Human-readable, operable web app (`flowtroupe ui`)** ([#22](https://github.com/xxx0438/flowtroupe/pull/22)): the default page is now a plain-language Story (summary card, sentences with participant names and task titles, grouping by task / numbered participant / time, collapsed setup records, highlighted blocked, tainted, tamper, and budget problems, per-event technical details), plus a swimlane **Flowchart** view and a **Technical log** view with JSON/JSONL export. New modules `flowtroupe/ui_story.py`, `flowtroupe/flowchart.py`, `flowtroupe/ui_ops.py`, `flowtroupe/ui_web.py`, and CLI `flowtroupe flow`.
- **Signed human operations from the UI** ([#22](https://github.com/xxx0438/flowtroupe/pull/22)): with `--as <human_id> --key-file <pem>`, people can approve/deny, execute, cancel, manage permissions, register participants, create goals, assign tasks, set budgets, mark inputs untrusted, roll back memory, clear taint, record outcomes, checkpoint, and run counterfactual replay. Every write goes through `RunLedger` and is signed by that human. Without a human key the app is in viewer mode (`405` on writes); `--read-only` forces viewer mode. Write mode always requires a token (generated if not supplied), session cookie `HttpOnly; SameSite=Strict`, CSRF token, Origin check, Host allowlist, and refuses non-loopback binds without `--allow-remote` plus `--token`. Agent keys are refused.
- **/api/health** now requires the token when a token is configured and returns only `{"status": "ok"}`.
- **Examples re-runnable**: re-running an example with an existing `--db` now writes to a fresh timestamped ledger and says so, instead of failing with a key mismatch.

- **Review fixes for v0.5.0** ([#21](https://github.com/xxx0438/flowtroupe/pull/21)): framework adapters now gate **all** tool calls by default (fail closed); tools that are safe to run ungated must be listed in the new `read_only_tools` option, missing/unknown tool names are always gated, and an explicit `side_effect_tools` list still narrows gating to the listed names. The AutoGen adapter now recognizes AutoGen Core `FunctionCall` tool messages (`name` + `arguments`). A CrewAI adapter entered as a context manager only governs tool calls made inside its own `with` block, so concurrent crews in the same process are no longer evaluated or recorded under another adapter's principal. `flowtroupe ui` rejects requests whose `Host` header is not a loopback name when bound to loopback (DNS-rebinding protection), escapes quotes in rendered ledger fields, and compares non-ASCII tokens without error. The PostgreSQL backend makes `checkpoints` append-only and blocks `TRUNCATE` on `events` and `checkpoints`, matching SQLite. Added the 5-minute quickstart (EN + ZH) to `README.md`, and CI now runs the live PostgreSQL tests against a Postgres service.

- **5-minute quickstart & realistic fictional examples**: added end-to-end quickstart in `README.md` (EN + ZH) and 3 runnable fictional scenarios in `examples/` (customer-support out-of-scope refund gate, procurement budget & vendor guard, multi-agent research handoff with shared-memory rollback).

- **Shared multi-user / multi-host PostgreSQL ledger (`flowtroupe[postgres]`)**: added `PostgresStorage` (via optional `psycopg[binary]>=3.1` extra; SQLite remains default) using `pg_advisory_xact_lock` for safe concurrent multi-process / multi-host writes with identical Ed25519-signed SHA-256 hash-chain semantics; `RunLedger` and CLI `--db` auto-detect `postgresql://` / `postgres://` DSNs.
- **Fail-closed tamper response**: `RunLedger.execute_action` verifies ledger chain/signature integrity before allowing gate execution; when tampering is detected, it records a signed `ledger.tamper_detected` audit event and halts with `LedgerIntegrityError` (`Policy.fail_closed_on_tamper=True` by default; configurable).

- **Local web console foundation (`flowtroupe ui`)**: self-contained local HTTP server (zero external CDN, binds `127.0.0.1` by default, access token via `--token` / `$FLOWTROUPE_UI_TOKEN`, required for signed human operations) showing runs, causal tree, per-event signature/chain verification, taint, draft vs real status, cost rollups, permission denials, and counterfactual replay; added `RunLedger.list_goals()`.

- **One-line framework adapters**: Added optional extras `flowtroupe[langgraph]`, `flowtroupe[crewai]`, `flowtroupe[openai-agents]`, and `flowtroupe[autogen]` (`flowtroupe.adapters`) sharing `AdapterBridge` to record steps, handoffs, tool results, and gate side-effecting tool calls through `RunLedger`.

## [0.4.5] - 2027-01-01

- **Counterfactual hypotheses**: Apply every supported `grant_overrides` field, including `agent_id` and `action`; reject unsupported override fields and unknown hypothesis identifiers with `ValueError`.
- **Agent write authorization**: `record_cost`, `record_outcome`, `record_credential_use`, `import_boxrouter_execution`, and `attach_decision_ref` enforce agent task assignment. Agents cannot attribute costs to another principal.
- **Deep task-chain performance**: Cache task and ancestor taint with automatic invalidation and add an index for task assignment events, making deep-chain construction and counterfactual replay linear.
- **Changelog links**: Add compare links for 0.4.3, 0.4.4, and 0.4.5 and update the Unreleased link.

## [0.4.4] - 2027-01-01

- **Single-implementation counterfactual replay**: Reimplemented `replay_counterfactual` to replay the signed event log into an isolated in-memory scratch `RunLedger` and evaluate every gate decision through the exact same live `RunLedger.evaluate_action_gate` + `TaintEngine` code path, deleting the parallel taint re-implementation from `siem.py`.
- **Full-chain ancestor taint (no `LIMIT` before filtering)**: Removed `LIMIT` before taint filtering on `task.assigned` ancestor lookups in `_resolve_taint_sources` (filtering `tainted = 1` in SQL across the full ancestor chain with cycle guard; verified on depth-100+ chains).
- **Draft-update taint reconciliation**: `update_action_draft` now emits `tainted`, `taint_source_ids`, and `taint_summary` on `action.content_updated`; `verify_chain()` reconciles them against the `actions` table.
- **Full taint check on memory rollback**: `rollback_memory` computes full `TaintEngine` taint (principal + task + head + target) before evaluating `require_untainted=True` permissions.
- **Assignment & budget hardening**: `record_memory_read` and `update_task_status` enforce agent task assignment; `set_goal_budget` requires a registered human signer (`budget.updated` added to `HUMAN_ONLY_EVENT_TYPES`).

## [0.4.3] - 2027-01-01

### Security & Architecture
- **Single taint choke point (`TaintEngine`)**: Every agent write path (`register_action_draft`, `update_action_draft`, `record_memory_write`, `rollback_memory`, `assign_task`, `record_input`) now routes through `TaintEngine`, enforcing agent task assignment and propagating principal, task-scope, and explicit taint uniformly.
- **Sticky draft taint + dual-principal evaluation**: `record_approval` and `execute_action` evaluate taint across BOTH drafting agent and executing agent, plus sticky draft-time taint so clearing principal taint never launders pre-existing drafts.
- **Event-derived principal taint & explicit event-type signer policy**: Live principal taint is derived strictly from signed `principal.tainted` / `principal.taint_cleared` events (never trusting the mutable `principals.tainted` column). Added `EVENT_ALLOWED_SIGNER_KINDS` (no default allow), added `principal.taint_cleared` to `HUMAN_ONLY_EVENT_TYPES`, and reconciled `principals.tainted` in `verify_chain()`.
- **Tainted handoff principal propagation**: Handoffs (`assign_task`) from a tainted agent now taint both the receiving task and the receiving agent principal.
- **O(1) taint transitions & bounded summaries**: Emit `principal.tainted` only on clean -> tainted transitions, store bounded `taint_source_ids` (max 16) + `taint_summary` (`{count, sample_ids, sha256}`), and add indexed `events` lookups so 3,000 inputs + 3,000 handoffs finish in seconds.
- **Default-deny counterfactual & OTLP CLI wiring**: Fixed `replay_counterfactual` default-deny target redaction to host-only and wired `--include-raw` through `flowtroupe export-otel` and `RunLedger.export_otel`.
- **Container & supply-chain hardening**: `docker/entrypoint.sh` deletes the throwaway `inspect-human.pem` key immediately after bootstrap; `.github/workflows/release.yml` pins all GitHub Actions to commit SHAs.

## [0.4.2] - 2027-01-01

Pull request: [#12](https://github.com/xxx0438/flowtroupe/pull/12)

- Principal-level taint: once an agent records or reads untrusted or tainted
  material, the agent principal itself is marked tainted (signed
  `principal.tainted` event). Later memory writes, action drafts, executions,
  and task or A2A handoffs by that agent stay tainted regardless of `task_id`.
- Tainted agent handoffs taint the receiving task even without `parent_task_id`.
- Agent shared-memory writes require `task_id`, and the agent must be assigned
  to that task.
- Human-only `clear_principal_taint` (signed `principal.taint_cleared` event,
  reason required), available as `flowtroupe clear-principal-taint` and the
  admin MCP tool `admin_clear_principal_taint`. Admin MCP surface is now 11
  tools; agent MCP surface stays at 23 tools.
- Human approvals bind to the taint state at approval time. If that state
  changes before execution, the approval is invalidated, the action returns to
  `awaiting_approval`, and execution is blocked.
- Default-deny exports: SIEM OCSF, OTLP, incident timeline, and counterfactual
  exports emit a fixed structural allowlist (URL targets reduced to host only)
  and replace free-text, content, receipt, metadata, reason, and scope fields
  with a SHA-256 fingerprint and length unless raw output is explicitly
  requested. This is redaction of selected fields, not a claim of full
  de-identification.
- Stricter credential references: `scheme:name` from a fixed allowlist of eight
  schemes, limited charset and length, rejection of high-entropy values,
  passphrases, and known vendor token formats, plus a strict scope pattern.
- Fixed stale MCP tool counts and added a test that checks documented counts
  against the real tool lists.

## [0.4.1] - 2027-01-01

Pull request: [#11](https://github.com/xxx0438/flowtroupe/pull/11)

- Shared taint engine (`flowtroupe/taint.py`) used by both the live gate and
  read-only counterfactual replay, with taint recomputed at execution time.
- Shared-memory taint follows the current head write. Agents cannot write from
  a non-head parent, and task and goal taint are included in memory writes.
- Strict credential reference, metadata, and scope scanning in
  `flowtroupe/redaction.py`, shared by SIEM, OTLP, timeline, and counterfactual
  output.
- Closed HTTP response sockets so the test suite runs with zero warnings.
- README tool lists updated for the 23 agent tools and the admin tools.

## [0.4.0] - 2027-01-01

Pull request: [#10](https://github.com/xxx0438/flowtroupe/pull/10)

- Shared-memory rollback (`flowtroupe memory-rollback`,
  `ledger_rollback_memory`, `admin_rollback_memory`). Registered humans may
  roll back any key. Agents may roll back only their own earlier writes, and
  only within an active human-granted permission; taint stays sticky for
  non-human principals. Lineage is preserved and checked by `verify_chain()`.
- Read-only counterfactual gate replay (`flowtroupe counterfactual`,
  `ledger_counterfactual_replay`): re-evaluates recorded gate decisions under
  hypothetical permission, action, input, or memory changes and reports which
  actions would have been blocked or sent for human approval. It executes
  nothing.

## [0.3.1] - 2027-01-01

Pull request: [#9](https://github.com/xxx0438/flowtroupe/pull/9)

- Agents can no longer mark inputs as trusted. Action drafts inherit taint from
  the task and its ancestor tasks.
- Shared-memory overwrites keep parent taint until a human clears it.
- Stricter credential-reference validation rejects raw secret formats.
- SIEM OCSF export redacts URL userinfo, query values, and secret-like keys.
- MCP schemas expose `input_ids` on `ledger_register_action` and
  `credential_refs` on `ledger_execute_action`.
- Incident timeline replay verifies each event's Ed25519 signature.

## [0.3.0] - 2027-01-01

Pull request: [#8](https://github.com/xxx0438/flowtroupe/pull/8)

- Untrusted-input taint tracking (`record_input`, `ledger_record_input`).
  Permissions can set `require_untainted=True`, so tainted agent actions fall
  back to human approval. Humans and CI/automation remain ungated.
- Credential-use logging by reference only (`ledger_record_credential_use`);
  raw secret values are rejected and never stored.
- Shared-memory write/read provenance with content hashes and parent lineage.
- SIEM export in OCSF v1.1-style JSON Lines (`flowtroupe export-siem`,
  `ledger_export_siem`).
- Incident timeline replay with causal links and chain verification
  (`flowtroupe timeline`, `ledger_replay_timeline`).
- Agent MCP surface grew to 21 tools.

## [0.3.0.dev2] - 2027-01-01

Pull request: [#7](https://github.com/xxx0438/flowtroupe/pull/7)

- Restored 27 regression test cases that an earlier rewrite had removed.
- Fixed seven low-severity review findings, including non-ASCII Bearer tokens,
  glob matching against email and URL targets, edit/cancel rights limited to
  the action creator or a registered human, reconciliation of the remaining
  state tables, refusal of symlinked database paths, bounded A2A nonce caches,
  and protection of the last remaining human principal.

## [0.3.0.dev1] - 2027-01-01

Pull request: [#6](https://github.com/xxx0438/flowtroupe/pull/6)

- Every ledger append requires an authenticated Ed25519 signing key, and
  `verify_chain()` rejects unsigned events.
- Full state-table reconciliation, and execution re-checks the action hash.
- Targets containing backslashes, control characters, whitespace, or URL
  userinfo are rejected.
- A2A Ed25519 requests enforce a timestamp window and nonce replay protection.
- Glob target patterns match parsed host components only.
- Every ledger write is Ed25519-signed.
- Private keys refuse symlinks; new ledger databases are created with mode
  `0o600`; checkpoints must be signed by a registered human.

## [0.3.0.dev0] - 2027-01-01

Pull request: [#5](https://github.com/xxx0438/flowtroupe/pull/5)

- Ed25519 principal authentication on ledger writes.
- Human-only operations moved off the agent MCP server onto the CLI and a
  separate human/admin MCP server (`flowtroupe-admin-mcp`).
- Permissions match the real `action_type`; `action_label` can only narrow.
- Approvals bind a canonical hash of action type, target, and content.
- Principal kind is immutable except through an audited human change.
- Append-only SQLite triggers, signed checkpoints, and state reconciliation.
- OTLP push restricted to http/https and, on MCP, to an operator-configured
  endpoint. A2A HTTP requires authentication and bounds request size.

## [0.2.0] - 2027-01-01

Pull requests: [#2](https://github.com/xxx0438/flowtroupe/pull/2),
[#3](https://github.com/xxx0438/flowtroupe/pull/3),
[#4](https://github.com/xxx0438/flowtroupe/pull/4)

- Coordination-fault detectors for duplicate side effects, duplicate
  assignments, handoff loops, deadlocks, stalled approvals, conflicting
  instructions, and stale tasks.
- Per-goal cost and usage rollups with budget alerts, including BoxRouter
  sandbox costs.
- A2A 1.0 HTTP adapter with AgentCard discovery and W3C `traceparent`
  propagation.
- Live OTLP/HTTP push with retries and secret-header redaction.
- Permission-based approval gate: a registered human grants each agent
  permissions of the form (agent, action, optional target pattern, optional
  expiry). Agent actions outside grants are intercepted; humans and
  CI/automation are recorded but not gated.
- Hardening tests for hash-chain integrity, concurrency, and MCP/CLI paths.

## [0.1.0] - 2027-01-01

Pull request: [#1](https://github.com/xxx0438/flowtroupe/pull/1)

- Initial MVP: append-only SQLite run ledger with a SHA-256 hash chain.
- Cross-agent handoffs with `goal_id`, `parent_task_id`, and W3C
  `traceparent`, plus idempotent assignment deduplication.
- Side-effect ledger separating drafts from executed actions, with a
  human-only approval gate bound to a content hash.
- BoxRouter execution import, Jev decision references, Jev outcome labels, and
  OpenTelemetry OTLP/JSON export.
- MCP stdio server, Click CLI, and a fictional multi-agent demo.

[Unreleased]: https://github.com/xxx0438/flowtroupe/compare/v0.14.0...HEAD
[0.14.0]: https://github.com/xxx0438/flowtroupe/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/xxx0438/flowtroupe/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/xxx0438/flowtroupe/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/xxx0438/flowtroupe/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/xxx0438/flowtroupe/compare/v0.9.1...v0.10.0
[0.9.1]: https://github.com/xxx0438/flowtroupe/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/xxx0438/flowtroupe/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/xxx0438/flowtroupe/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/xxx0438/flowtroupe/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/xxx0438/flowtroupe/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/xxx0438/flowtroupe/compare/v0.4.5...v0.5.0
[0.4.5]: https://github.com/xxx0438/flowtroupe/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/xxx0438/flowtroupe/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/xxx0438/flowtroupe/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/xxx0438/flowtroupe/releases/tag/v0.4.2
[0.4.1]: https://github.com/xxx0438/flowtroupe/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/xxx0438/flowtroupe/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/xxx0438/flowtroupe/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/xxx0438/flowtroupe/compare/v0.2.0...v0.3.0
[0.3.0.dev2]: https://github.com/xxx0438/flowtroupe/releases
[0.3.0.dev1]: https://github.com/xxx0438/flowtroupe/releases
[0.3.0.dev0]: https://github.com/xxx0438/flowtroupe/releases
[0.2.0]: https://github.com/xxx0438/flowtroupe/releases
[0.1.0]: https://github.com/xxx0438/flowtroupe/releases
