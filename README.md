# FlowTroupe

<!-- mcp-name: io.github.xxx0438/flowtroupe -->

**Cryptographically signed execution ledger, fail-closed permission gate, and multi-user RBAC console for multi-agent AI workflows.**

[![License: AGPL-3.0-only AND Apache-2.0](https://img.shields.io/badge/License-AGPL--3.0--only_AND_Apache--2.0-blue.svg)](LICENSING.md)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)
[![PyPI](https://img.shields.io/pypi/v/flowtroupe)](https://pypi.org/project/flowtroupe/)

[English](#english) · [中文说明](#中文说明) · [Online demo](https://xxx0438.github.io/flowtroupe/) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [CLA](docs/legal/ICLA.md)

---

## English

### Quick start

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://xxx0438.github.io/flowtroupe/install.sh | sh
```

That one line installs FlowTroupe and runs `flowtroupe quickstart`. On a clean machine it creates `~/.flowtroupe` (or `$FLOWTROUPE_HOME`), a SQLite ledger, signing keys, and a console admin, starts the console, and prints a dry-run MCP config. No Postgres and no manual config. The installer uses HTTPS only, does not call `sudo`, and does not download or execute any other remote installer. If uv and pipx are missing, it installs into a user virtualenv with the local Python.

Verify the installer before piping it to a shell:

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://xxx0438.github.io/flowtroupe/install.sh -o install.sh
curl --proto '=https' --tlsv1.2 -fsSL https://xxx0438.github.io/flowtroupe/install.sh.sha256 -o install.sh.sha256
sha256sum -c install.sh.sha256   # macOS: shasum -a 256 -c install.sh.sha256
sh install.sh
```

Alternatives, each of which also starts the service:

```bash
uvx flowtroupe quickstart
pipx run flowtroupe quickstart
pip install flowtroupe && flowtroupe quickstart
```

Windows PowerShell:

```powershell
irm https://xxx0438.github.io/flowtroupe/install.ps1 | iex
```

Verify the PowerShell installer first if you prefer:

```powershell
Invoke-WebRequest -Uri https://xxx0438.github.io/flowtroupe/install.ps1 -OutFile install.ps1
Invoke-WebRequest -Uri https://xxx0438.github.io/flowtroupe/install.ps1.sha256 -OutFile install.ps1.sha256
$expected = ((Get-Content install.ps1.sha256) -split '\s+')[0]
$actual = (Get-FileHash -Algorithm SHA256 install.ps1).Hash.ToLower()
if ($actual -ne $expected) { throw "install.ps1 SHA-256 mismatch" }
powershell -File .\install.ps1
```

Docker:

```bash
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/xxx0438/flowtroupe quickstart
```

`flowtroupe quickstart` flags: `--no-browser`, `--port`, `--demo/--no-demo`. The console binds `127.0.0.1` by default. Inside Docker it binds `0.0.0.0` so the published port works; keep the host mapping on `127.0.0.1`. POSIX key files are `0600` in a `0700` directory. On Windows, FlowTroupe refuses symlink homes and keys and relies on the user-profile ACL rather than Unix mode bits. A second run reuses existing state. Stop with Ctrl+C. Five-minute tutorial: [`docs/quickstart.md`](docs/quickstart.md). On the development Linux VM, after the package was already installed, three first `flowtroupe quickstart` runs reached a healthy console in **0.48, 0.60, and 0.74 seconds**. The CLI reported console ready in 0.29 to 0.36 seconds. Install time is extra and depends on the machine and network.

### Why FlowTroupe?

When multiple AI agents hand off tasks and call real tools (email, payments, webhooks, code execution, CRM writes), **plain observability logs are not enough**: logs tell you what went wrong *after* the damage happened, and they cannot prove *who* authorized an action or whether an untrusted prompt tainted it.

**FlowTroupe** sits in the execution path as a lightweight, self-hosted **permission gate + tamper-evident Ed25519 hash-chained ledger + multi-user human console**:

- **Fail-closed permission & approval gate**: On wrapped, hooked, MCP, A2A, and helper paths, agents cannot execute external side effects outside human-granted scopes; tainted inputs automatically escalate to human approval. FlowTroupe does not provide universal enforcement. Unwrapped sockets, subprocesses, and vendor SDKs stay outside the gate.
- **Per-user Ed25519 signatures & multi-user RBAC console**: Every human logs in with their own account (`admin`, `approver`, `operator`, `viewer`); private keys are encrypted at rest with `scrypt -> AES-256-GCM` and unlocked only in memory. Agents can never log in or self-approve.
- **Tamper-evident hash chain & checkpoints**: Append-only SQLite or PostgreSQL event log with SHA-256 hash chaining, Ed25519 signatures, taint propagation, shared-memory rollback, and OCSF SIEM / OpenTelemetry export.
- **Readable console for large runs**: The flowchart keeps type at a readable size and scrolls sideways instead of shrinking; large runs collapse into compact phase cards with per-person done / blocked / tainted counts, a phase list and mini-map, and click-to-expand steps. The Users page writes sign-in and account changes as plain sentences in local time, and keeps the raw audit rows on the Technical log. English and 中文.
- **Framework & protocol native**: Drop-in adapters for **LangGraph / LangChain tools**, **CrewAI tools**, **OpenAI Agents SDK** function tools, **Claude Code** PreToolUse/PostToolUse hooks, and **AutoGen**, plus **MCP** (23 agent tools + 20 admin tools) and **A2A 1.0**. Wrap existing tools in a few lines; permission checks, approval gates, and signed audit records apply before the tool runs. Adapters record duration and any token usage the framework exposes; missing values stay unknown. Wrapped tool outputs record hash-only provenance by default and taint later actions unless the tool is declared trusted or read-only.
- **Permission templates and policy dry-run**: built-in role templates (`researcher`, `content-drafter`, `outbound-sender`, `code-agent`, `finance-procurement`, `admin`) are starting grants on the existing permission model. `flowtroupe policy dry-run` replays recorded operations against a candidate policy with no ledger writes. `mode: shadow` evaluates and logs would-be decisions without blocking.
- **Per-agent metrics, run export, and MCP client setup**: `flowtroupe metrics` and the flowchart/story views show duration, tokens, and cost per participant. `flowtroupe export <run> --format html|pdf` writes a self-contained audit report. `flowtroupe audit export --out DIR` writes a `flowtroupe-audit-v1` package that `flowtroupe-verify` can check without the database. `flowtroupe mcp-config --client claude-desktop|cursor|vscode|windsurf|generic` prints (or, with `--install`, merges) MCP client config.
- **Approval notifications and dogfood adapters**: pending approvals notify humans over stdout, SMTP, or a signed webhook; timeouts escalate and default to auto-deny. File handoffs, gated `send_email` / `post_x` / `reply_x`, and `flowtroupe record` support chat-based teams that are not on LangGraph/CrewAI.
- **Mobile approval page**: email and webhook links open a phone-sized page for one action. The page shows the agent, tool, redacted payload summary, and payload hash, with large Approve / Deny buttons. The link alone never approves.
- **Enforcement coverage**: humans register runtimes, adapters, tools, connectors, and known-ungoverned paths. `flowtroupe coverage report --format json|text|html` and the console Coverage page classify inventory as fully governed, partially governed, ungoverned, or unknown. Empty inventory is unknown. Every report states visibility limits and never claims universal enforcement. See [`docs/security/enforcement-coverage.md`](docs/security/enforcement-coverage.md).
- **Causal provenance**: `flowtroupe provenance trace --action <id>` / `--input <id>` reports which untrusted input reached an action, through which agents, and which human approved it. Edges are labeled observed data-flow, inherited taint, or unverified context presence. Context presence is not treated as LLM reasoning influence. Export JSON, GraphML, or DOT for investigation. See [`docs/security/causal-provenance.md`](docs/security/causal-provenance.md).

### Console Preview

| Multi-User Sign-In | Admin Users & RBAC |
| --- | --- |
| ![Login](docs/images/console-login.png) | ![Admin Users](docs/images/console-users-admin.png) |

| Story View (EN / 中文) | Large-Run Flowchart (readable phases, expand, mini-map) |
| --- | --- |
| ![Story ZH](docs/images/console-story-zh.png) | ![Flowchart Large](docs/images/console-flowchart-large.png) |

| Approver Queue (Role-Scoped) |
| --- |
| ![Approvals](docs/images/console-approvals.png) |

---

### Demo videos

These links point at files intended for the v0.14.0 GitHub release. They work after those assets are uploaded.

- [Overview, 1:57](https://github.com/xxx0438/flowtroupe/releases/download/v0.14.0/flowtroupe-vc-demo.mp4)
- [Developer quickstart, 3:18](https://github.com/xxx0438/flowtroupe/releases/download/v0.14.0/flowtroupe-dev-quickstart.mp4)

### Online demo (no install)

A static, read-only console with a **fictional sample run** (clearly labeled example data) is published at [https://xxx0438.github.io/flowtroupe/](https://xxx0438.github.io/flowtroupe/). English and 中文. It is not a live ledger.

### 60-Second Demo

```bash
pip install flowtroupe
flowtroupe demo --ui
```

This creates a temporary ledger populated with fictional multi-agent runs (including a 360+ event batch run) and 4 demo RBAC accounts (`demo-admin`, `demo-approver`, `demo-operator`, `demo-viewer`), prints their credentials, and opens the multi-user web console at `http://127.0.0.1:8765`. Those demo passwords are public; keep the demo bound to loopback.

Run any bundled fictional example directly from a PyPI install:

```bash
flowtroupe examples list
flowtroupe examples run 01 --db ./support_refund.db
flowtroupe examples run 02 --db ./procurement_budget.db
flowtroupe examples run 03 --db ./research_rollback.db
```

---

### Team project setup: three commands

```bash
pip install flowtroupe
flowtroupe init
flowtroupe up
```

`flowtroupe init` asks for the project directory, team name, humans, agents, a permission template for each agent, outbound actions that need approval, notifier, handoff directory, and console port. It generates principal keys (`0600` files in a `0700` directory), registers principals, writes `policy.yaml` and `flowtroupe.yaml`, creates a console admin, and prints next steps. The admin password is prompted or generated and shown once; it is never written to disk in plaintext. Secrets belong only in environment variables named in `.env.example`.

Non-interactive mode for CI and agents:

```bash
flowtroupe init --non-interactive --template marketing-team --project-dir ./team --generate-admin-password
# flags: --human id:Name:email:role  --agent id:Name:draft,research  --outbound email,x,publish
# or: flowtroupe init --answers ./answers.yaml --non-interactive
flowtroupe up --project-dir ./team
flowtroupe doctor --project-dir ./team
```

Templates: `marketing-team`, `support`, `research`, `blank`. Existing files are left untouched unless you pass `--force` (previous files are backed up to unique names; symlink destinations are refused). `flowtroupe up` starts the console, notifier, handoff watcher, and report server together; `--only` / `--skip` select components. `flowtroupe status` and `flowtroupe doctor` check config, key permissions, required env var names (values are never printed), ledger reachability, chain verification, and ports.

The older manual path still works: `flowtroupe users create --admin ...` then `flowtroupe ui`. PostgreSQL: `flowtroupe --db "postgresql://user:pass@127.0.0.1:5432/flowtroupe" ui`.

#### RBAC Roles

| Role | Read Runs/Story/Flow/Log | Create Goals/Tasks, Mark Untrusted, Feedback | Approve / Deny / Execute / Cancel / Budgets | Permissions, Principals, Memory Rollback, Users |
| --- | :---: | :---: | :---: | :---: |
| `viewer` | Yes | — | — | — |
| `operator` | Yes | Yes | — | — |
| `approver` | Yes | Yes | Yes | — |
| `admin` | Yes | Yes | Yes | Yes |

#### Scoped API Tokens for CI / Automation

```bash
# Prompts for carol's password (or pass --password-env CAROL_PW).
flowtroupe --db ./ledger.db users token create carol --label ci-pipeline --role operator
# Use via HTTP header (URL ?token= login was removed in v0.6.0):
curl -H "Authorization: Bearer ftk_..." http://127.0.0.1:8765/api/story
# Behind TLS termination:
# flowtroupe --db ./ledger.db ui --https
# Behind a trusted reverse proxy that sets X-Forwarded-Proto:
# flowtroupe --db ./ledger.db ui --trust-proxy
```

#### Migrating from Legacy Single-Key Mode (`--as/--key-file`)

Single-key `flowtroupe ui --as <human_id> --key-file <pem>` still works as a **deprecated compatibility path** (it logs a deprecation warning on startup). To migrate, bootstrap an admin user on your existing ledger DB with `flowtroupe --db ./ledger.db users create --admin <name> --admin-principal-id <human_id> --admin-key-file <pem>` and restart `flowtroupe --db ./ledger.db ui` without `--as/--key-file`.

*(Note: Optional OIDC SSO is not included in v0.6.0 and is tracked on the roadmap.)*

---

### Framework Adapters

Install only the extra you need. Core `pip install flowtroupe` does not pull LangGraph, CrewAI, or the OpenAI Agents SDK.

```bash
pip install 'flowtroupe[langgraph]'       # langgraph>=0.2, langchain-core>=0.3
pip install 'flowtroupe[crewai]'          # crewai>=0.80
pip install 'flowtroupe[openai-agents]'   # openai-agents>=0.7
pip install 'flowtroupe[autogen]'         # autogen-core>=0.4
```

Wrap the tools you already have. Each wrapper checks permissions, opens a human approval when needed, records the call and result on the signed ledger, and fails closed if the gate errors. A pending call stays blocked until a human approves that same payload; a denied call stays denied.

```python
# LangGraph / LangChain tools
from flowtroupe.adapters import wrap_langchain_tools
tools = wrap_langchain_tools(tools, ledger, actor=agent_key, goal_id=goal_id, task_id=task_id)

# CrewAI tools (also covers BaseTool.run, which does not fire PRE_TOOL_CALL hooks)
from flowtroupe.adapters import wrap_crewai_tools
tools = wrap_crewai_tools(tools, ledger, actor=agent_key, goal_id=goal_id, task_id=task_id)

# OpenAI Agents SDK function tools
from flowtroupe.adapters import wrap_openai_function_tools
tools = wrap_openai_function_tools(agent.tools, ledger, actor=agent_key, goal_id=goal_id, task_id=task_id)
```

Claude Code uses command hooks. Copy this into `.claude/settings.json` (also in [`examples/claude_code/settings.json`](examples/claude_code/settings.json)). Set `FLOWTROUPE_DB`, `FLOWTROUPE_PRINCIPAL_ID`, `FLOWTROUPE_KEY_FILE`, and `FLOWTROUPE_GOAL_ID`. `onFailure: block` keeps a crashed hook from allowing the tool.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "flowtroupe", "args": ["claude-hook"], "onFailure": "block" }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "flowtroupe", "args": ["claude-hook"], "onFailure": "block" }
        ]
      }
    ]
  }
}
```

`Read`, `Glob`, and `Grep` are treated as read-only by the Claude Code hook. Other tools go through the gate. Pending approvals return `permissionDecision: "deny"` until a FlowTroupe human approves the same tool payload.

Runnable fictional examples: [`examples/04_langgraph_tool_gate.py`](examples/04_langgraph_tool_gate.py), [`examples/05_crewai_tool_gate.py`](examples/05_crewai_tool_gate.py), [`examples/06_openai_agents_tool_gate.py`](examples/06_openai_agents_tool_gate.py), [`examples/07_claude_code_hooks.py`](examples/07_claude_code_hooks.py).

---

### Architecture

```mermaid
flowchart LR
    subgraph Agents["Multi-Agent Runtime (LangGraph / CrewAI / AutoGen / OpenAI / MCP / A2A)"]
        A1[Agent 01] -->|Signed Handoff| A2[Agent 02]
        A2 -->|Propose Side Effect| GATE{FlowTroupe Gate}
    end

    GATE -->|Permitted & Untainted| EXEC[Execute + Signed Receipt]
    GATE -->|Out-of-Scope or Tainted| HOLD[Blocked: Awaiting Human Approval]

    subgraph Console["Multi-User Console (RBAC + Per-User Encrypted Ed25519 Keys)"]
        U1["Approver (Maya)"] -->|Signed Approval| HOLD
        U2["Admin (Alex)"] -->|Manage Users & Permissions| OPS[Shared HumanOps Layer]
        MCPA["Admin MCP (20 tools)"] --> OPS
    end

    HOLD -->|Approved| EXEC
    EXEC --> DB[("Append-Only Ledger (SQLite / PostgreSQL)\nSHA-256 Hash Chain + Ed25519 + Taint")]
    DB --> UI[Story · Flowchart · Approvals · SIEM/OTLP]
```

---

### Security Model

- **Per-user Ed25519 keys encrypted at rest**: Each human account's Ed25519 private key is encrypted in the DB using `scrypt -> AES-256-GCM` derived from their password, and unlocked only in server memory for active sessions. Logout, disable, and password reset evict the in-memory key. After a server restart, persistent DB sessions stay valid for reads while writes return `423 Locked` until the user unlocks their key via `POST /api/session/unlock`. An admin password reset rotates the principal (`user_<name>_v2`, …), revokes that user's sessions and `ftk_` API tokens, and later signatures use the new principal.
- **Agents cannot log in or self-approve**: Only `HUMAN` principals may hold console accounts or sign approvals/permission grants. Login errors are generic (`Invalid username or password.`) for unknown, disabled, locked, and non-human accounts.
- **Session & transport hardening**: `HttpOnly; SameSite=Strict` cookies (`Secure` when the console is started with `--https`, or with `--trust-proxy` behind a reverse proxy that sets `X-Forwarded-Proto: https`), double-submit CSRF tokens on every cookie-authenticated write, strict `Host` allowlist (DNS-rebinding protection), `Origin`/`Referer` checks, `Cache-Control: no-store`, strict CSP, per-IP login rate limiting, 5-failure account lockout, password policy (including a 256-character maximum), bounded `scrypt` parameters, a cap on concurrent `scrypt` work, and removal of URL `?token=` query-string login. `/api/health` requires a signed-in session in multi-user mode.
- **Signed console audit & fail-closed tamper detection**: Account changes and successful logins are Ed25519-signed `user.*` events on the hash chain. Failed logins are recorded in the append-only `user_audit_log`. User-management writes, `HumanOps`, `AdminMCPServer`, and CLI `approve` / `reject` refuse mutations if ledger chain verification fails. The last active admin cannot be disabled or demoted.
- **External checkpoint anchors**: `flowtroupe checkpoint` can publish a signed checkpoint to a directory outside the database. `flowtroupe verify` reports rollback, truncation, and modification as distinct results. Set `anchoring.required: true` to halt mutating writes, approvals, coverage reads, and forensic provenance queries when the ledger is behind that anchor, the published checkpoint is missing, or the anchored head does not match. Application timestamps are not independent timestamps.
- **Optional RFC 3161 timestamps**: set `timestamping.tsa_urls` and `timestamping.ca_file` to request a timestamp token for each checkpoint and for an exported audit package. The feature is off by default. `timestamping.required: true` fails closed if no configured TSA returns a token that verifies. Otherwise FlowTroupe logs a warning and continues. `flowtroupe-verify --tsa-ca` checks the token offline and reports the TSA `genTime`. A package with no token still verifies and reports that no time is independently attested. Revocation is not checked unless the auditor passes `--tsa-crl` or `--fetch-revocation`. `--require-revocation-check` fails closed when revocation status cannot be determined. An operator can sign `manifest.json` with an Ed25519 key file. `flowtroupe-verify --manifest-pubkey --require-signed-manifest` rejects a manifest that was rewritten after export, including the case where every timestamp token was stripped and the unsigned hashes were recomputed. Without that signature check, an auditor who needs a timestamp must still pass `--require-timestamp`. Optional `timestamping.event_batches` timestamps a Merkle root of events between checkpoints and stores an inclusion proof for each event. Optional `timestamping.per_event` requests one RFC 3161 token per event. `flowtroupe-verify --require-event-timestamps` accepts either a verified per-event token or a verified Merkle proof. `--require-anchor-crl` fails unless a usable CRL covers each pinned trust anchor. **Auditor profile:** `flowtroupe-verify --strict` (or `--profile auditor`) requires the timestamp, the signed manifest, the revocation check, and the event timestamps together. Needs `pip install 'flowtroupe[tsa]'` (`asn1crypto`, and `cryptography` 49 or later).

---

### How FlowTroupe Compares to Plain Tracing Tools

LangSmith and AgentOps are tracing / observability products: they record traces, latency, and token usage so teams can inspect a run after it happens. FlowTroupe’s role is permissions, human approval, and a signed audit ledger for multi-agent teams. The two can be used together.

| Capability | LangSmith / AgentOps (tracing & observability) | FlowTroupe |
| --- | --- | --- |
| Primary role | Post-hoc telemetry, latency & token debugging | Pre-execution permission gate + signed accountability ledger |
| Blocks out-of-scope actions before execution | Tracing records what already happened | **Yes** (fail-closed gate in `BLOCK` mode) |
| Cryptographic proof of *who* approved/acted | Not a cryptographic approval ledger | **Yes** (Ed25519 signatures + SHA-256 hash chain + checkpoints) |
| Untrusted-input taint propagation | Manual tagging | **Yes** (automatic escalation to human approval + memory rollback) |
| Multi-user RBAC & per-human signing | Dashboard access control | **Yes** (RBAC + per-human encrypted Ed25519 keys) |
| Best used together? | Yes — export FlowTroupe events to OTLP/SIEM alongside your existing tracer | — |

Competitor descriptions above are limited to their publicly stated tracing and observability role. FlowTroupe does not claim customer logos, benchmarks, or unpublished feature comparisons.

---

### Metrics, export, and MCP client config

```bash
flowtroupe --db ./ledger.db metrics --goal GOAL_ID
flowtroupe --db ./ledger.db export GOAL_ID --format html -o run.html
flowtroupe --db ./ledger.db audit export --out ./audit-package
flowtroupe-verify ./audit-package --json
python3 tools/flowtroupe_audit_verify.py ./audit-package --json
flowtroupe --db ./ledger.db --config ./flowtroupe.yaml verify
# Optional RFC 3161 check. Without --tsa-ca, a present token is reported as not verified.
pip install 'flowtroupe[tsa]'   # asn1crypto>=1.5.1, cryptography>=49.0
flowtroupe-verify ./audit-package --tsa-ca ./tsa-ca.pem --require-timestamp --json
flowtroupe-verify ./audit-package --tsa-ca ./tsa-ca.pem --tsa-crl ./tsa.crl --require-revocation-check --json
flowtroupe-verify ./audit-package --manifest-pubkey ./manifest.pub --require-signed-manifest --json
flowtroupe-verify ./audit-package --strict --tsa-ca ./tsa-ca.pem --tsa-crl ./tsa.crl --manifest-pubkey ./manifest.pub --json
# PDF needs the optional extra:
pip install 'flowtroupe[pdf]'   # requires reportlab>=5.1.3
flowtroupe --db ./ledger.db export GOAL_ID --format pdf -o run.pdf

# Dry-run (default) prints merged Claude Desktop / Cursor / VS Code / Windsurf config
flowtroupe --db ./ledger.db mcp-config --client cursor \
  --agent-principal-id agent_lead --agent-key-file ./agent_lead.pem \
  --admin-principal-id human_ops --admin-key-file ./human_ops.pem
# Write only with --install (existing files are backed up first; symlink paths are refused)
```

Optional cost-per-model table (`FLOWTROUPE_METRICS_CONFIG`):

```yaml
models:
  my-model:
    input_usd_per_million: 0.15
    output_usd_per_million: 0.60
```

If tokens, model, or prices are missing, cost stays unknown.

### Approval notifications and non-framework teams

```bash
# Operator config: SMTP password and webhook secret come from env vars only
export FLOWTROUPE_SMTP_PASSWORD='...'
export FLOWTROUPE_WEBHOOK_SECRET='...'
flowtroupe --db ./ledger.db --config ./flowtroupe.yaml notify test
flowtroupe --db ./ledger.db --config ./flowtroupe.yaml notify watch

# Chat-based agents record signed steps with their own keys
flowtroupe --db ./ledger.db record --agent agent_copy --key-file ./agent_copy.pem \
  --kind draft --task-id TASK_ID --title "Post draft" --content "..."
flowtroupe --db ./ledger.db --config ./flowtroupe.yaml handoffs watch
flowtroupe --db ./ledger.db --config ./flowtroupe.yaml report-serve
```

Optional trusted timestamps, off until configured:

```yaml
timestamping:
  tsa_urls:
    - https://tsa.example.invalid/stamp
  ca_file: ./tsa-ca.pem
  crl_file: ./tsa.crl
  event_batches: false
  per_event: false
  required: false
  timeout_seconds: 10
audit_package:
  manifest_signing_key_file: ./manifest-signing.pem
  compliance_warnings: false
```

`tsa_urls` must be `http` or `https` and must not contain credentials. `ca_file` is a PEM file of TSA or CA certificates that responses must chain to. Only the SHA-256 digest is sent to the TSA. `crl_file` is optional. When set, a stored token must also pass a CRL check. `event_batches` and `per_event` are optional and off by default. `manifest_signing_key_file` is a path to an Ed25519 private key. The key itself does not belong in the config file. `FLOWTROUPE_MANIFEST_SIGNING_KEY_FILE` overrides that path.

Compliance preset, recommended when an auditor will use `--strict`. This is a configuration recommendation, not a certification:

```yaml
timestamping:
  tsa_urls:
    - https://tsa.example.invalid/stamp
  ca_file: ./tsa-ca.pem
  crl_file: ./tsa.crl
  event_batches: true
  per_event: false
  required: true
audit_package:
  manifest_signing_key_file: ./manifest-signing.pem
  compliance_warnings: true
```

Export warns when the manifest is unsigned or no TSA CRL is configured. The warning does not include key material.

Webhook receivers must verify `X-FlowTroupe-Signature` with HMAC-SHA256 over the raw body and a timing-safe compare such as `hmac.compare_digest`. Notification links open the mobile approval page (`/m/approve?action_id=...`). An optional `open` token only authorizes viewing, expires in 15 minutes, is single-use, and is stored hashed. The link never approves or denies. `/v1/record` requires a signed `nonce` and `timestamp`.

See [`examples/marketing_team/`](examples/marketing_team/) for a fictional 10-assistant marketing team: drafting/research allowed, email/X/publish gated.

### Permission templates

Templates are starting points on the existing model: humans grant agent permissions first; only agent operations outside those grants are blocked or escalated. The gate still distinguishes only humans vs agents. CI and other automation are never blocked by approvals.

| Template | Starting grants | Still needs approval |
| --- | --- | --- |
| `researcher` | `other:research` (untainted) | drafts for outbound use, send, publish, spend, deploy, delete |
| `content-drafter` | research, draft | email, X, publish, and other outbound sends |
| `outbound-sender` | research, draft | email and X send/reply |
| `code-agent` | research, draft, `api_write`, `other:repo_write` | deploy, delete |
| `finance-procurement` | research, draft, spend/purchase at or under a fictional 100 USD default | spend over that threshold, missing amounts |
| `admin` | research, draft, ticket, API/repo write | outbound send, spend, deploy, delete. An admin agent is still an agent |

The 100 USD finance cap is a fictional default for new teams, not measured usage. Tune templates later from dry-run or shadow-mode trial data.

```bash
flowtroupe policy templates list
flowtroupe policy templates show content-drafter
flowtroupe --db ./ledger.db policy templates apply content-drafter --agent agent_copy \
  --applied-by human_alex --key-file ./human_alex.pem --preview
flowtroupe --db ./ledger.db policy templates apply content-drafter --agent agent_copy \
  --applied-by human_alex --key-file ./human_alex.pem
flowtroupe init --non-interactive --template blank --permission-template content-drafter \
  --human human_alex:Alex:alex@example.invalid:admin --agent agent_copy:CopyBot:draft \
  --project-dir ./team --generate-admin-password
```

Apply prints the grant/revoke diff first. Applying writes signed `permission.granted` events and a `permission.template_applied` audit event. The console Manage page previews the diff, then applies. Admin MCP `admin_apply_permission_template` writes unless `preview=true`; the result includes the diff. See [`docs/permission-templates-and-dry-run.md`](docs/permission-templates-and-dry-run.md).

### Policy dry-run and shadow mode

```bash
flowtroupe --db ./ledger.db policy dry-run --policy ./candidate-policy.yaml
flowtroupe --db ./ledger.db policy dry-run --policy ./candidate-policy.yaml --since 2027-01-01T00:00:00Z --format html -o dry-run.html
```

Dry-run replays recorded ledger operations against the candidate policy and reports what would be allowed, need approval, or be denied versus what actually happened. It has no side effects and writes nothing to the ledger. A candidate file may include `permissions.grants`; otherwise current ledger grants are used. The console Manage page shows the comparison and an HTML report. Admin MCP: `admin_policy_dry_run`.

To trial a policy on live traffic without blocking:

```yaml
gate_mode: block
mode: shadow
```

Shadow mode evaluates each agent action, logs `policy.shadow_decision` with the would-be result, and does not block. Humans and CI/automation stay ungated.

### MCP Servers (23 Agent Tools + 20 Admin Tools)

- **Agent MCP Server (`flowtroupe-mcp`, 23 tools)**: task handoffs, action drafts, permission checks, execution receipts, untrusted input recording, shared-memory reads/writes, Jev decision import, timeline & verification reads.
- **Admin MCP Server (`flowtroupe-admin-mcp`, 20 tools)**: principal registration/kind changes, permission grant/revoke, permission templates (`admin_list_permission_templates`, `admin_apply_permission_template`), policy dry-run (`admin_policy_dry_run`), human approvals, checkpoints, taint clearing (`admin_clear_principal_taint`), memory rollback (`admin_rollback_memory`), ledger verification (`admin_verify_ledger`), coverage inventory and reports (`admin_list_coverage`, `admin_coverage_report`, `admin_register_coverage_item`, `admin_assert_coverage`), provenance trace and export (`admin_provenance_trace`, `admin_export_provenance`) — backed by the same `HumanOps` service layer as the web console.

---

### FAQ

- **Does FlowTroupe require an external cloud or SaaS account?** No. It runs 100% self-hosted on SQLite (single file) or PostgreSQL with zero external CDN dependencies.
- **What happens to my session if the server restarts?** Sessions are persisted (SHA-256 hashed) in the database, so you remain signed in for read views. Because private keys are never stored plaintext, your first write after a restart asks you to re-enter your password to unlock your signing key in memory.
- **Can I use FlowTroupe with my existing tracing stack?** Yes. FlowTroupe focuses on enforcement and cryptographic accountability, and exports OpenTelemetry (OTLP) spans and OCSF v1.1 SIEM JSONL.

### Roadmap

- Optional OIDC / SAML SSO integration (with hardware-key / KMS-backed human signing options)
- Slack / Teams approval notifications (generic signed webhooks shipped in 0.8.0)
- Richer policy simulation reports beyond dry-run and shadow mode

### Documentation

- [docs/strategy/capability-audit.md](docs/strategy/capability-audit.md) — verified capability status, test evidence, and known limits
- [docs/security/threat-model.md](docs/security/threat-model.md) — threats, mitigations, residual risk, and test coverage
- [docs/security/security-architecture.md](docs/security/security-architecture.md) — architecture boundaries and preventive / detective / evidentiary controls
- [docs/strategy/architecture-gaps.md](docs/strategy/architecture-gaps.md) — gaps against execution-assurance goals
- [docs/strategy/roadmap.md](docs/strategy/roadmap.md) — prioritized P0–P3 plan
- [docs/permission-templates-and-dry-run.md](docs/permission-templates-and-dry-run.md) — permission templates and policy dry-run
- [docs/security/enforcement-coverage.md](docs/security/enforcement-coverage.md) — coverage inventory, reports, and visibility limits
- [docs/security/causal-provenance.md](docs/security/causal-provenance.md) — default adapter provenance, forensic query, and influence labels
- [docs/security/egress-gateway-feasibility.md](docs/security/egress-gateway-feasibility.md) — optional outbound gateway feasibility (not implemented)
- [docs/spec/audit-package-v1.md](docs/spec/audit-package-v1.md) — offline audit package format and standalone verification
- [docs/mcp-registry.md](docs/mcp-registry.md) — MCP Registry metadata and the publish steps. Listing a version still requires that PyPI release and an interactive registry login
- [docs/spec/checkpoint-anchor-v1.md](docs/spec/checkpoint-anchor-v1.md) — external checkpoint anchors and rollback detection
- [docs/compliance/evidence-mapping.md](docs/compliance/evidence-mapping.md) — how ledger artifacts relate to selected logging and oversight duties. Not a certification

### Community

- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup, tests, pull request order, and the CLA
- [docs/legal/ICLA.md](docs/legal/ICLA.md) — Individual Contributor License Agreement
- [docs/legal/CCLA.md](docs/legal/CCLA.md) — Corporate Contributor License Agreement
- [SECURITY.md](SECURITY.md) — supported versions and private vulnerability reporting
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Contributor Covenant 2.1

### License

Copyright (C) 2027 Yizhi Liu. FlowTroupe uses two licenses, split by path:

- **Apache-2.0**: the standalone audit-package verifier (`flowtroupe_verify.py`, `tools/flowtroupe_audit_verify.py`) and the format specifications in `docs/spec/`.
- **AGPL-3.0-only**: everything else, including the whole `flowtroupe` package and its framework adapters.

Commercial licenses for the AGPL-3.0-only code are available from the copyright holder. See [LICENSING.md](LICENSING.md).

---

## 中文说明

### 快速开始

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://xxx0438.github.io/flowtroupe/install.sh | sh
```

这一行会安装 FlowTroupe 并运行 `flowtroupe quickstart`。在干净环境中，它会创建 `~/.flowtroupe`（或 `$FLOWTROUPE_HOME`）、SQLite 账本、签名密钥和控制台管理员，启动控制台，并打印 MCP 配置（默认只打印，不写入第三方客户端）。无需 Postgres，也无需手工改配置。安装脚本只走 HTTPS，不调用 `sudo`，也不会再下载或执行其他远程安装脚本。若本机没有 uv 和 pipx，则用本地 Python 装进用户虚拟环境。

先校验安装脚本再执行：

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://xxx0438.github.io/flowtroupe/install.sh -o install.sh
curl --proto '=https' --tlsv1.2 -fsSL https://xxx0438.github.io/flowtroupe/install.sh.sha256 -o install.sh.sha256
sha256sum -c install.sh.sha256   # macOS: shasum -a 256 -c install.sh.sha256
sh install.sh
```

其他同样能启动服务的方式：

```bash
uvx flowtroupe quickstart
pipx run flowtroupe quickstart
pip install flowtroupe && flowtroupe quickstart
```

Windows PowerShell：

```powershell
irm https://xxx0438.github.io/flowtroupe/install.ps1 | iex
```

如需先校验再执行：

```powershell
Invoke-WebRequest -Uri https://xxx0438.github.io/flowtroupe/install.ps1 -OutFile install.ps1
Invoke-WebRequest -Uri https://xxx0438.github.io/flowtroupe/install.ps1.sha256 -OutFile install.ps1.sha256
$expected = ((Get-Content install.ps1.sha256) -split '\s+')[0]
$actual = (Get-FileHash -Algorithm SHA256 install.ps1).Hash.ToLower()
if ($actual -ne $expected) { throw "install.ps1 SHA-256 mismatch" }
powershell -File .\install.ps1
```

Docker：

```bash
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/xxx0438/flowtroupe quickstart
```

`flowtroupe quickstart` 支持 `--no-browser`、`--port`、`--demo/--no-demo`。控制台默认绑定 `127.0.0.1`。Docker 内绑定 `0.0.0.0` 以便端口映射生效，宿主机请继续映射到 `127.0.0.1`。POSIX 密钥文件为 `0600`，目录为 `0700`。Windows 上会拒绝符号链接 home 与密钥，并依赖用户目录 ACL，而不是 Unix 权限位。再次运行会复用已有状态。用 Ctrl+C 停止。五分钟教程见 [`docs/quickstart.md`](docs/quickstart.md)。在开发用 Linux 虚拟机上，软件包已安装后，三次首次运行 `flowtroupe quickstart` 到控制台健康检查通过分别用时 **0.48、0.60 和 0.74 秒**。CLI 报告控制台就绪用时 0.29 到 0.36 秒。安装耗时另计，取决于机器和网络。

### FlowTroupe 是什么？

当多个 AI 智能体协同交接任务并调用真实外部工具（发邮件、付款、Webhook、改数据）时，**仅靠事后日志追踪远远不够**：普通日志只能在事故发生后回看，既无法在执行前拦截越权动作，也无法密码学证明究竟是哪位负责人批准了该操作。

**FlowTroupe** 提供轻量级、可自托管的**多智能体执行闸门 + 防篡改签名账本 + 多人登录管理台**：

- **默认拦截闸门（Fail-Closed）**：在已包装、钩子、MCP、A2A 与助手路径上，智能体超出人工授权范围，或读取了不可信输入（如外部邮件/网页）时，执行前自动拦截并升级为人工审批。FlowTroupe 不提供全面强制执行。未包装的套接字、子进程和厂商 SDK 仍在闸门之外。
- **多人登录与 RBAC 权限管理台**：支持 `admin`（管理员）、`approver`（审批人）、`operator`（操作员）、`viewer`（只读观察者）四种角色；每位成员拥有独立的 Ed25519 签名密钥，静态加密存储在账本数据库中（`scrypt -> AES-256-GCM`），仅在登录会话期间解锁于内存。退出登录、禁用账号或重置密码会立即清除内存中的密钥。智能体永远无法登录或自批。登录失败一律返回相同错误信息。会话 Cookie 仅在 `--https` 或受信任反向代理（`--trust-proxy`）下附加 `Secure`。用户管理写操作、控制台/`HumanOps`、Admin MCP，以及 CLI `approve` / `reject` 在检测到篡改时一律拒绝（fail-closed）。
- **防篡改哈希链与可视化流程图**：支持 SQLite 和 PostgreSQL，提供中英文双语「动态故事」「流程图（大运行按阶段聚合、默认可读缩放并在图内横向滚动、阶段卡片按内容收缩、按参与者汇总已完成/已拦截/受污染、点击展开步骤、阶段列表与迷你导航）」「审批队列」「用户管理（审计记录显示为本地时间的完整句子，失败登录高亮；原始记录保留在技术日志）」和「技术日志」。
- **外部校验点锚定**：可将签名校验点发布到数据库回滚域之外的目录。`flowtroupe verify` 把回滚、截断和篡改区分为不同结果。设置 `anchoring.required: true` 后，若账本落后于该锚点、缺少已发布校验点，或锚定头不匹配，写操作、审批、覆盖清单读取和溯源查询都会拒绝继续。应用时间戳不是独立可信时间。
- **可选 RFC 3161 时间戳**：配置 `timestamping.tsa_urls` 与 `timestamping.ca_file` 后，可为校验点和导出的审计包请求时间戳令牌。默认关闭。`timestamping.required: true` 时，若没有任何已配置的 TSA 返回可通过校验的令牌，则失败即停。否则记录警告并继续。`flowtroupe-verify --tsa-ca` 可离线核验令牌并报告 TSA 的 `genTime`。没有令牌的旧审计包仍可通过校验，并标明没有独立可信时间。除非审计方传入 `--tsa-crl` 或 `--fetch-revocation`，否则不检查吊销。`--require-revocation-check` 在无法确定吊销状态时失败即停。运营方可使用 Ed25519 密钥文件签署 `manifest.json`。`flowtroupe-verify --manifest-pubkey --require-signed-manifest` 会拒绝导出后被改写的清单，包括去掉全部时间戳令牌并重算未签名哈希的情况。若不做这项签名检查，需要时间戳的审计方仍须加上 `--require-timestamp`。可选的 `timestamping.event_batches` 会把校验点之间的事件收成 Merkle 根并保存每条事件的包含证明。可选的 `timestamping.per_event` 为每条事件请求一个 RFC 3161 令牌。`flowtroupe-verify --require-event-timestamps` 接受已核验的逐事件令牌或已核验的 Merkle 证明。`--require-anchor-crl` 在缺少可用 CRL 覆盖已固定信任锚时失败。**审计配置：** `flowtroupe-verify --strict`（或 `--profile auditor`）同时要求时间戳、已签名清单、吊销检查和事件时间戳。需要 `pip install 'flowtroupe[tsa]'`。
- **生态兼容**：内置 LangGraph / LangChain 工具、CrewAI 工具、OpenAI Agents SDK 函数工具、Claude Code PreToolUse/PostToolUse 钩子，以及 AutoGen 适配器，还有 MCP（23 个智能体工具 + 20 个管理员工具）与 A2A 1.0。现有应用只需包一层工具即可接入权限检查、人工审批和签名审计；闸门出错时默认拦截。适配器会记录耗时，并在框架提供时记录 token；缺失值显示为未知，不会编造。包装后的工具输出默认记录仅含哈希的溯源，并污染后续动作，除非该工具被声明为可信或只读。
- **权限模板与策略试运行**：内置角色模板（`researcher`、`content-drafter`、`outbound-sender`、`code-agent`、`finance-procurement`、`admin`）是现有权限模型上的起点授权。`flowtroupe policy dry-run` 用候选策略回放已记录操作，不写账本。`mode: shadow` 只评估并记录本应作出的决定，不拦截。
- **指标、审计导出与 MCP 客户端配置**：`flowtroupe metrics` 与流程图/动态页展示各参与者的耗时、token 与成本。`flowtroupe export <run> --format html|pdf` 导出含时间线、流程图、审批签名人、验链结果和指标的审计报告。`flowtroupe audit export --out DIR` 导出 `flowtroupe-audit-v1` 离线审计包，可用 `flowtroupe-verify` 在不打开数据库的情况下核验。`flowtroupe mcp-config` 可生成 Claude Desktop、Cursor、VS Code、Windsurf 配置（默认只打印，`--install` 会先备份再写入）。
- **审批通知与非框架团队适配**：待审批动作可通过标准输出、SMTP 或带 HMAC 签名的 Webhook 通知审批人；超时后升级，默认自动拒绝。文件交接、`send_email` / `post_x` / `reply_x` 闸门助手，以及 `flowtroupe record` 支持不依赖 LangGraph/CrewAI 的对话式团队。
- **手机审批页**：邮件和 Webhook 链接打开针对单个动作的手机页面，展示智能体、工具、脱敏后的载荷摘要和载荷哈希，并提供大号「批准 / 拒绝」按钮。仅打开链接不会批准。
- **执行覆盖范围**：人员登记运行时、适配器、工具、连接器和已知未治理路径。`flowtroupe coverage report --format json|text|html` 与控制台「覆盖范围」页将清单分为全面治理、部分治理、未治理或未知。空清单视为未知。每份报告都写明可见性限制，从不声称全面强制执行。见 [`docs/security/enforcement-coverage.md`](docs/security/enforcement-coverage.md)。
- **因果溯源**：`flowtroupe provenance trace --action <id>` / `--input <id>` 报告哪条不可信输入到达了该动作、经过哪些智能体、以及哪位人员批准。边标记为可观察数据流、继承污染或未验证的上下文出现。上下文出现不会被当作模型推理影响的证明。可导出 JSON、GraphML 或 DOT 供事故调查。见 [`docs/security/causal-provenance.md`](docs/security/causal-provenance.md)。

### 演示视频

以下链接指向计划上传到 v0.14.0 GitHub Release 的文件。资源上传后即可打开。

- [概览，1:57](https://github.com/xxx0438/flowtroupe/releases/download/v0.14.0/flowtroupe-vc-demo.mp4)
- [开发者快速开始，3:18](https://github.com/xxx0438/flowtroupe/releases/download/v0.14.0/flowtroupe-dev-quickstart.mp4)

### 在线演示（无需安装）

静态只读控制台与**虚构样例运行**（页面标明为示例数据）发布在 [https://xxx0438.github.io/flowtroupe/](https://xxx0438.github.io/flowtroupe/)，支持中英文。它不是真实账本。

### 60 秒快速体验

```bash
pip install flowtroupe
flowtroupe demo --ui
```

该命令会自动生成包含虚构示例运行（含 360+ 事件的大规模批量运行）与 4 个不同角色演示账号的临时账本，并启动多人登录管理台（`http://127.0.0.1:8765`）。演示密码是公开的，请只绑定本机回环地址。

也可以直接运行内置示例：

```bash
flowtroupe examples list
flowtroupe examples run 01 --db ./support_refund.db
```

### 团队项目：三步设置

```bash
pip install flowtroupe
flowtroupe init
flowtroupe up
```

`flowtroupe init` 会询问项目目录、团队名称、人员、智能体、每个智能体的权限模板、需审批的对外动作、通知方式、交接目录和控制台端口，并生成密钥（密钥文件 `0600`，目录 `0700`）、登记主体、写入 `policy.yaml` 与 `flowtroupe.yaml`、创建控制台管理员。管理员密码可交互输入或自动生成并只显示一次，不会以明文写入磁盘。密钥只通过 `.env.example` 中列出的环境变量名提供。

CI / 智能体可用非交互模式：

```bash
flowtroupe init --non-interactive --template marketing-team --project-dir ./team --generate-admin-password
# 参数：--human id:Name:email:role  --agent id:Name:draft,research  --outbound email,x,publish
# 或：flowtroupe init --answers ./answers.yaml --non-interactive
flowtroupe up --project-dir ./team
flowtroupe doctor --project-dir ./team
```

模板：`marketing-team`、`support`、`research`、`blank`。已有文件默认不覆盖，除非加上 `--force`（会先备份到唯一文件名，并拒绝符号链接目标）。`flowtroupe up` 在同一进程中启动控制台、通知器、交接监视与汇报服务；可用 `--only` / `--skip`。`flowtroupe status` 与 `flowtroupe doctor` 检查配置、密钥权限、环境变量名（不打印值）、账本连通、哈希链和端口。

仍可手动执行 `flowtroupe users create --admin ...` 再运行 `flowtroupe ui`。PostgreSQL：`flowtroupe --db "postgresql://user:pass@127.0.0.1:5432/flowtroupe" ui`。

旧版单密钥模式（`--as/--key-file`）仍保留为废弃兼容路径；推荐尽快迁移至多人账号模式。URL `?token=` 登录已在 v0.6.0 移除，自动化场景请使用 `flowtroupe users token create` 生成按角色受限的 API Token 并通过 `Authorization: Bearer` 请求头传递。

### 与仅做追踪的工具如何区分

LangSmith 与 AgentOps 是追踪 / 可观测性产品：它们记录追踪、延迟和 token 用量，便于事后查看一次运行。FlowTroupe 的职责是为多智能体团队提供权限、人工审批和签名审计账本。两者可以一起使用。

| 能力 | LangSmith / AgentOps（追踪与可观测性） | FlowTroupe |
| --- | --- | --- |
| 主要职责 | 事后遥测、延迟与 token 排查 | 执行前权限闸门 + 签名问责账本 |
| 执行前拦截越权动作 | 追踪记录已经发生的事 | **是**（`BLOCK` 模式下失败即拦截） |
| 密码学证明谁批准/执行 | 不是密码学审批账本 | **是**（Ed25519 签名 + SHA-256 哈希链 + 校验点） |
| 不可信输入污染传播 | 需手工标记 | **是**（自动升级为人工审批 + 记忆回滚） |
| 多人 RBAC 与每人签名 | 仪表盘访问控制 | **是**（RBAC + 每人加密 Ed25519 密钥） |
| 是否适合一起用？ | 可以——把 FlowTroupe 事件导出到 OTLP/SIEM，与现有追踪工具并列 | — |

以上对竞品的描述仅限于其公开的追踪与可观测性定位，不包含客户案例、基准测试或未公开的功能对比。

### 指标、导出与 MCP 客户端配置

```bash
flowtroupe --db ./ledger.db metrics --goal GOAL_ID
flowtroupe --db ./ledger.db export GOAL_ID --format html -o run.html
flowtroupe --db ./ledger.db audit export --out ./audit-package
flowtroupe-verify ./audit-package --json
python3 tools/flowtroupe_audit_verify.py ./audit-package --json
flowtroupe --db ./ledger.db --config ./flowtroupe.yaml verify
# 可选 RFC 3161 核验。不传 --tsa-ca 时，已有令牌会标为未核验。
pip install 'flowtroupe[tsa]'
flowtroupe-verify ./audit-package --tsa-ca ./tsa-ca.pem --require-timestamp --json
flowtroupe-verify ./audit-package --tsa-ca ./tsa-ca.pem --tsa-crl ./tsa.crl --require-revocation-check --json
flowtroupe-verify ./audit-package --manifest-pubkey ./manifest.pub --require-signed-manifest --json
flowtroupe-verify ./audit-package --strict --tsa-ca ./tsa-ca.pem --tsa-crl ./tsa.crl --manifest-pubkey ./manifest.pub --json
# PDF 需要可选依赖：
pip install 'flowtroupe[pdf]'   # 需要 reportlab>=5.1.3
flowtroupe --db ./ledger.db export GOAL_ID --format pdf -o run.pdf

# 默认 dry-run，只打印合并后的 Claude Desktop / Cursor / VS Code / Windsurf 配置
flowtroupe --db ./ledger.db mcp-config --client cursor \
  --agent-principal-id agent_lead --agent-key-file ./agent_lead.pem \
  --admin-principal-id human_ops --admin-key-file ./human_ops.pem
# 仅在加上 --install 时写入；写入前会先备份已有文件，并拒绝符号链接路径
```

可选的按模型计价表（`FLOWTROUPE_METRICS_CONFIG`）在模型、输入/输出 token 和价格都齐全时才估算美元成本；任一缺失则成本保持未知。

### 审批通知与非框架团队

```bash
export FLOWTROUPE_SMTP_PASSWORD='...'
export FLOWTROUPE_WEBHOOK_SECRET='...'
flowtroupe --db ./ledger.db --config ./flowtroupe.yaml notify test
flowtroupe --db ./ledger.db --config ./flowtroupe.yaml notify watch
flowtroupe --db ./ledger.db record --agent agent_copy --key-file ./agent_copy.pem \
  --kind draft --task-id TASK_ID --title "帖子草稿" --content "..."
flowtroupe --db ./ledger.db --config ./flowtroupe.yaml handoffs watch
flowtroupe --db ./ledger.db --config ./flowtroupe.yaml report-serve
```

可选可信时间戳，默认关闭：

```yaml
timestamping:
  tsa_urls:
    - https://tsa.example.invalid/stamp
  ca_file: ./tsa-ca.pem
  crl_file: ./tsa.crl
  event_batches: false
  per_event: false
  required: false
  timeout_seconds: 10
audit_package:
  manifest_signing_key_file: ./manifest-signing.pem
  compliance_warnings: false
```

`tsa_urls` 必须是 `http` 或 `https`，且不得包含凭据。`ca_file` 是 TSA 或 CA 证书的 PEM 文件，响应必须能链到其中的证书。发给 TSA 的只有 SHA-256 摘要。`crl_file` 可选；设置后，保存的令牌还必须通过 CRL 检查。`event_batches` 与 `per_event` 可选，默认关闭。`manifest_signing_key_file` 是 Ed25519 私钥文件的路径，密钥本身不得写入配置。`FLOWTROUPE_MANIFEST_SIGNING_KEY_FILE` 可覆盖该路径。

合规预设，供审计方使用 `--strict` 时参考。这是配置建议，不是认证：

```yaml
timestamping:
  tsa_urls:
    - https://tsa.example.invalid/stamp
  ca_file: ./tsa-ca.pem
  crl_file: ./tsa.crl
  event_batches: true
  per_event: false
  required: true
audit_package:
  manifest_signing_key_file: ./manifest-signing.pem
  compliance_warnings: true
```

导出时，若清单未签名，或未配置 TSA CRL，会给出警告。警告不包含密钥材料。

Webhook 接收方须用 HMAC-SHA256 校验原始正文，并使用 `hmac.compare_digest` 等定时安全比较。通知链接打开手机审批页（`/m/approve?action_id=...`）。可选的 `open` 令牌只能授权查看，15 分钟后过期，一次性使用，并以哈希存储。仅打开链接不会批准或拒绝。`/v1/record` 需要签名的 `nonce` 与 `timestamp`。

虚构营销团队示例见 [`examples/marketing_team/`](examples/marketing_team/)：起草/调研允许，邮件、X 与对外发布需审批。通知链接指向手机审批页；可选查看令牌不能批准或拒绝。

### 权限模板

模板是现有模型上的起点：人员先给智能体授权；只有超出授权的智能体操作才会被拦截或升级。闸门仍然只区分人员与智能体。CI 及其他自动化不会被审批闸门拦截。

| 模板 | 起始授权 | 仍需审批 |
| --- | --- | --- |
| `researcher` | `other:research`（要求未污染） | 对外起草、发送、发布、支出、部署、删除 |
| `content-drafter` | 调研、起草 | 邮件、X、发布及其他对外发送 |
| `outbound-sender` | 调研、起草 | 邮件与 X 发送/回复 |
| `code-agent` | 调研、起草、`api_write`、`other:repo_write` | 部署、删除 |
| `finance-procurement` | 调研、起草、不超过虚构默认 100 美元的支出/采购 | 超过该阈值的支出，以及缺少金额的支出 |
| `admin` | 调研、起草、工单、API/仓库写入 | 对外发送、支出、部署、删除。管理智能体仍然是智能体 |

财务模板的 100 美元上限是给新团队的虚构默认值，不是实测用量。之后可用试运行或影子模式的真实试验数据再调。

```bash
flowtroupe policy templates list
flowtroupe policy templates show content-drafter
flowtroupe --db ./ledger.db policy templates apply content-drafter --agent agent_copy \
  --applied-by human_alex --key-file ./human_alex.pem --preview
flowtroupe --db ./ledger.db policy templates apply content-drafter --agent agent_copy \
  --applied-by human_alex --key-file ./human_alex.pem
flowtroupe init --non-interactive --template blank --permission-template content-drafter \
  --human human_alex:Alex:alex@example.invalid:admin --agent agent_copy:CopyBot:draft \
  --project-dir ./team --generate-admin-password
```

应用前会先打印授予/撤销差异。应用会写入签名的 `permission.granted` 事件和 `permission.template_applied` 审计事件。控制台「管理」页会先预览差异再应用。管理员 MCP 的 `admin_apply_permission_template` 默认会写入，除非设置 `preview=true`；返回结果里带有差异。详见 [`docs/permission-templates-and-dry-run.md`](docs/permission-templates-and-dry-run.md)。

### 策略试运行与影子模式

```bash
flowtroupe --db ./ledger.db policy dry-run --policy ./candidate-policy.yaml
flowtroupe --db ./ledger.db policy dry-run --policy ./candidate-policy.yaml --since 2027-01-01T00:00:00Z --format html -o dry-run.html
```

试运行用候选策略回放已记录的账本操作，报告本应允许、需要审批或拒绝的结果，并与实际结果对照。无副作用，不写账本。候选文件可包含 `permissions.grants`；否则使用账本当前授权。控制台「管理」页展示对照表和 HTML 报告。管理员 MCP：`admin_policy_dry_run`。

若要在真实流量上试用策略且不拦截：

```yaml
gate_mode: block
mode: shadow
```

影子模式评估每个智能体动作，记录带有本应结果的 `policy.shadow_decision`，并且不拦截。人员与 CI/自动化仍然不受闸门限制。

### 框架适配器

按需安装额外依赖。核心包 `pip install flowtroupe` 不会安装 LangGraph、CrewAI 或 OpenAI Agents SDK。

```bash
pip install 'flowtroupe[langgraph]'       # langgraph>=0.2, langchain-core>=0.3
pip install 'flowtroupe[crewai]'          # crewai>=0.80
pip install 'flowtroupe[openai-agents]'   # openai-agents>=0.7
pip install 'flowtroupe[autogen]'         # autogen-core>=0.4
```

```python
from flowtroupe.adapters import wrap_langchain_tools, wrap_crewai_tools, wrap_openai_function_tools
tools = wrap_langchain_tools(tools, ledger, actor=agent_key, goal_id=goal_id, task_id=task_id)
tools = wrap_crewai_tools(tools, ledger, actor=agent_key, goal_id=goal_id, task_id=task_id)
tools = wrap_openai_function_tools(agent.tools, ledger, actor=agent_key, goal_id=goal_id, task_id=task_id)
```

Claude Code 把 [`examples/claude_code/settings.json`](examples/claude_code/settings.json) 复制到 `.claude/settings.json`，并设置 `FLOWTROUPE_DB`、`FLOWTROUPE_PRINCIPAL_ID`、`FLOWTROUPE_KEY_FILE`、`FLOWTROUPE_GOAL_ID`。钩子命令是 `flowtroupe claude-hook`。待审批与拒绝都会返回 deny；闸门异常同样拦截。虚构示例见 `examples/04_langgraph_tool_gate.py` 至 `examples/07_claude_code_hooks.py`。

### MCP 服务（23 个智能体工具 + 20 个管理员工具）

- **智能体 MCP 服务（`flowtroupe-mcp`，23 个工具）**：任务交接、动作草稿、权限检查、执行回执、不可信输入记录、共享记忆读写、Jev 决策导入、时间线与校验读取。
- **管理员 MCP 服务（`flowtroupe-admin-mcp`，20 个工具）**：主体注册/类型变更、权限授予/撤销、权限模板（`admin_list_permission_templates`、`admin_apply_permission_template`）、策略试运行（`admin_policy_dry_run`）、人工审批、校验点、清除污染（`admin_clear_principal_taint`）、记忆回滚（`admin_rollback_memory`）、账本校验（`admin_verify_ledger`）、覆盖清单与报告（`admin_list_coverage`、`admin_coverage_report`、`admin_register_coverage_item`、`admin_assert_coverage`）、溯源查询与导出（`admin_provenance_trace`、`admin_export_provenance`）——与网页控制台共用同一套 `HumanOps` 服务层。

### 文档

- [docs/strategy/capability-audit.md](docs/strategy/capability-audit.md) — 已核实的能力状态、测试证据与已知限制
- [docs/security/threat-model.md](docs/security/threat-model.md) — 威胁、现有缓解、剩余风险与测试覆盖
- [docs/security/security-architecture.md](docs/security/security-architecture.md) — 架构边界与预防 / 检测 / 证据类控制
- [docs/strategy/architecture-gaps.md](docs/strategy/architecture-gaps.md) — 相对执行保障目标的缺口
- [docs/strategy/roadmap.md](docs/strategy/roadmap.md) — P0–P3 优先级计划
- [docs/permission-templates-and-dry-run.md](docs/permission-templates-and-dry-run.md) — 权限模板与策略试运行
- [docs/security/enforcement-coverage.md](docs/security/enforcement-coverage.md) — 覆盖清单、报告与可见性限制
- [docs/security/causal-provenance.md](docs/security/causal-provenance.md) — 默认适配器溯源、取证查询与影响标签
- [docs/security/egress-gateway-feasibility.md](docs/security/egress-gateway-feasibility.md) — 可选出站网关可行性说明（尚未实现）
- [docs/spec/audit-package-v1.md](docs/spec/audit-package-v1.md) — 离线审计包格式与独立校验
- [docs/spec/checkpoint-anchor-v1.md](docs/spec/checkpoint-anchor-v1.md) — 外部校验点锚定与回滚检测
- [docs/compliance/evidence-mapping.md](docs/compliance/evidence-mapping.md) — 账本证据与部分日志、监督义务的对照。不是认证

### 社区

- [CONTRIBUTING.md](CONTRIBUTING.md) — 开发环境、测试、拉取请求顺序与贡献者许可协议（CLA）
- [docs/legal/ICLA.md](docs/legal/ICLA.md) — 个人贡献者许可协议
- [docs/legal/CCLA.md](docs/legal/CCLA.md) — 企业贡献者许可协议
- [SECURITY.md](SECURITY.md) — 支持版本与私下漏洞报告
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Contributor Covenant 2.1 行为准则

### 许可证

Copyright (C) 2027 Yizhi Liu. FlowTroupe 按路径使用两种许可证：

- **Apache-2.0**：独立的审计包校验器（`flowtroupe_verify.py`、`tools/flowtroupe_audit_verify.py`）和 `docs/spec/` 下的格式规范。
- **AGPL-3.0-only**：其余全部内容，包括整个 `flowtroupe` 包及其框架适配器。

如需 AGPL-3.0-only 代码的商业许可证，可联系版权持有人。见 [LICENSING.md](LICENSING.md)。
