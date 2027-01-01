# FlowTroupe

<!-- mcp-name: io.github.xxx0438/flowtroupe -->

**Cross-framework multi-agent orchestration control layer with an append-only, Ed25519-signed Run Ledger.**

FlowTroupe sits above existing agent frameworks (LangGraph, CrewAI, OpenAI Agents SDK, A2A, MCP) and records every cross-agent handoff, draft, permission grant, human approval, external side effect, BoxRouter sandbox execution, and downstream outcome on one verifiable causal chain.

## Why FlowTroupe

- **Cross-agent causal chain & idempotent handoffs**: Every task carries 'goal_id', 'parent_task_id', and W3C 'traceparent'. Duplicate assignments on '(goal_id, to_principal_id, idempotency_key)' are deduplicated while still logged as handoff events.
- **Ed25519 principal authentication**: Every registered principal has an Ed25519 keypair. **Every** ledger write (principal registration/kind changes, goals, task assignments/status updates, A2A handoffs, action drafts/updates/approvals/executions, permission grants/revocations, decisions, BoxRouter executions, outcomes, costs, budgets, and checkpoints) is Ed25519-signed by and attributed to the authenticated principal — never caller-asserted free strings.
- **Separated agent vs. human/admin surfaces**: Human-only operations (registering principals, changing principal kinds, granting/revoking permissions, recording approvals, creating signed checkpoints) are **not** exposed on the agent-facing MCP server ('flowtroupe-mcp', 23 tools). They live on the CLI ('flowtroupe') and a dedicated human/admin MCP server ('flowtroupe-admin-mcp', 11 tools) that requires a registered human principal's Ed25519 key.
- **Simple permission-based approval gate**: The gate distinguishes only **human/automation** vs. **agent** actors.
  - A registered human grants each agent simple permissions: '(agent, action, optional target_pattern, optional expiry)'.
  - Permissions match the action's real 'action_type'; an optional 'action_label' may only narrow a permission (e.g. 'email:newsletter' or a custom label on 'action_type="other"') and can never substitute for a different 'action_type'.
  - Agent actions inside granted permissions pass and are recorded; outside permissions are blocked in 'block' mode (default) until an authenticated registered human approves the action in 'awaiting_approval' status, or flagged 'unapproved_execution=True' in 'record_only' mode.
  - Humans and non-agent automation (CI pipelines, schedulers, system jobs) are never blocked, and are always recorded with their authenticated identity.
  - Approvals bind a canonical SHA-256 hash covering 'action_type', 'target', and 'content'. Editing content or target invalidates prior approvals and resets the action to 'draft'. Rejected, cancelled, and failed actions never execute.
- **Tamper-evident ledger & signed checkpoints**: SQLite 'BEFORE UPDATE'/'BEFORE DELETE' triggers enforce append-only 'events' and 'checkpoints' tables. 'flowtroupe verify' requires a valid Ed25519 signature on **every** event, enforces role rules (e.g. human-only principal, permission, approval, and checkpoint signatures), reconciles all materialized state tables and audit columns ('principals', 'permissions', 'actions' including 'content_json'/'receipt_json', 'approvals' including 'reason'/'expires_at', 'tasks', 'handoffs', 'decisions', 'outcomes', 'usage_costs', 'goal_budgets'), checks 'sqlite_sequence' as a local sanity check, and validates signed human checkpoints exportable for external anchoring.
- **Coordination-fault detectors & per-goal cost rollups**: Detects 7 coordination faults (duplicate side effects, duplicate assignments, handoff loops, deadlocks, stalled approvals, conflicting instructions, stale tasks) and rolls up LLM + BoxRouter sandbox costs per goal with budget alerts.
- **Untrusted-input taint tracking, credential-use references & shared-memory provenance**: Record trusted vs. untrusted inputs (`record_input`; only human/CI/system principals may mark inputs `trusted`), evaluate task + ancestor-task taint at draft, approval, and execution time via a shared taint engine (identical across the live gate and counterfactual replay) with sticky shared-memory taint (agents cannot branch off non-head writes or launder taint; only registered humans may clear taint or roll back to clean state), optionally require untainted input on human permission grants (`require_untainted=True` so tainted agent actions fall back to human approval), log signed credential reference usage under a strict reference allowlist + secret/entropy denylist (never raw secret values), and track shared-memory writes/reads with content hashes and parent lineage.
- **Ecosystem compatibility, SIEM OCSF export & incident timeline replay**: Import BoxRouter execution records, attach Jev decision references and outcome labels, export OpenTelemetry OTLP/JSON, push via OTLP/HTTP (http/https only, operator-configured endpoint on MCP, secret-header redaction), export secret- and URL-redacted SIEM OCSF v1.1-style JSONL (`flowtroupe export-siem`), replay ordered incident timelines with causal links and chain verification (`flowtroupe timeline`), and accept authenticated A2A 1.0 HTTP handoffs (Ed25519 with timestamp-window + nonce replay protection, or Bearer auth; bounded request size; all ledger writes Ed25519-signed).

### Scope & Security Boundaries

- **Key & database handling**: Generate Ed25519 private keys with 'flowtroupe keygen <principal_id> --out <path>' (written in PKCS#8 PEM format with mode '0o600', refusing symlinks via 'O_NOFOLLOW'). New SQLite ledger files are created with mode '0o600' and symlinked database paths are refused. Keep human private keys off agent machines and out of agent environments; FlowTroupe never logs private key material or secret HTTP headers.
- **External anchoring**: Local SQLite hash chains, triggers, and 'sqlite_sequence' are local sanity checks only and cannot by themselves stop an attacker with host filesystem access from replacing the database file or resetting 'sqlite_sequence'. Export human-signed checkpoints ('flowtroupe checkpoint --out ...') to an external immutable store and pass '--checkpoint-file' to 'flowtroupe verify'.
- **v0.5.0 release**: Adds one-line optional framework adapters (`[langgraph]`, `[crewai]`, `[openai-agents]`, `[autogen]`), local web app (`flowtroupe ui`) with a human-readable story, flowchart, technical log, and signed human operations, shared multi-host PostgreSQL ledger (`[postgres]`) with fail-closed tamper response, 5-minute quickstart, and 3 realistic fictional examples — building on universal Ed25519 per-principal signing, strict target parsing/glob matching, bounded A2A replay protection, full state-table reconciliation across all tables, exportable human-signed checkpoints, untrusted-input / prompt-injection taint tracking, credential-reference usage logging, shared-memory provenance, SIEM OCSF JSONL export, incident timeline replay, shared-memory rollback, and read-only counterfactual gate replay.
- **Counterfactual hypotheses and agent write attribution**: `grant_overrides` applies `agent_id`, `action`, `target_pattern`, `require_untainted`, `expires_at`, and `revoked`; unsupported override fields and unknown action, permission, input, or memory identifiers raise `ValueError`. Agents may record costs, outcomes, credential use, BoxRouter executions, and decision references only on tasks they sent or are assigned to. An agent can record costs only for itself; humans and CI may attribute costs to another principal. Task and ancestor taint is cached and invalidated when inputs, memory, handoffs, or task relationships change.

## Quick Start

Install from source (Python >= 3.11):

    pip install -e '.[dev]'

Run the built-in fictional multi-agent demo:

    flowtroupe demo

Run the test suite:

    pytest -W error::ResourceWarning --cov=flowtroupe


### 5-Minute Quickstart

Fictional data only; no API keys required. About five minutes from a clean environment:

1. Install (from PyPI once published, or from a locally built wheel):

       pip install flowtroupe
       # or: pip install dist/flowtroupe-0.5.0-py3-none-any.whl

2. From a repository checkout (`git clone https://github.com/xxx0438/flowtroupe && cd flowtroupe`), record a first run with the fictional customer-support example (an out-of-scope refund email is blocked by the gate; a human-approved escalation ticket executes):

       python examples/01_customer_support_refund_gate.py --db ./support_refund.db

   (From a PyPI install without the repository, `flowtroupe demo` records an equivalent fictional run into `./flowtroupe.db`.)

3. Verify the signed hash chain:

       flowtroupe --db ./support_refund.db verify

4. Inspect the run in the local web app (binds `127.0.0.1` by default; open http://127.0.0.1:8765). Without a human key it opens in viewer mode:

       flowtroupe --db ./support_refund.db ui

More scenarios: [`examples/`](examples/README.md).


## One-Line Framework Adapters

Optional extras keep the core dependency footprint light (`pip install 'flowtroupe[langgraph]'`, `'flowtroupe[crewai]'`, `'flowtroupe[openai-agents]'`, `'flowtroupe[autogen]'`). By default every adapter gates **all** tool calls (fail closed) through `register_action_draft` + `execute_action` (enforcing human grants and taint rules while leaving human/CI principals ungated).

| Framework | One-line integration | What it captures | Known limits |
|---|---|---|---|
| **LangGraph / LangChain** (`flowtroupe[langgraph]`) | `graph.invoke(state, config={"callbacks": [wrap_langgraph(ledger, actor=key, goal_id=goal.goal_id)]})` | Chain/node steps (`on_chain_start`/`end`), side-effect tool gating (`on_tool_start`, raises `ApprovalRequiredError` before execution), tool results/errors (`on_tool_end`/`error`), optional untrusted output tainting. | Only intercepts tools invoked through LangChain/LangGraph callbacks; raw Python side effects inside custom nodes bypass callbacks unless wrapped. Tools that are safe to run ungated must be listed in `read_only_tools`; missing or unknown tool names are always gated. |
| **CrewAI** (`flowtroupe[crewai]`) | `with attach_crewai(ledger, actor=key, goal_id=goal.goal_id): crew.kickoff()` | Global `before_tool_call` (returns `False` or raises on blocked side effects) and `after_tool_call` (records outcomes and optional untrusted tool outputs). | CrewAI hooks are process-global; use the context manager so hooks unregister cleanly. Non-tool LLM prose or direct Python calls outside CrewAI tools are not intercepted. When entered as a context manager, the adapter only governs tool calls made inside its own `with` block, so concurrent crews in the same process are not attributed to it; calling `install()` directly keeps process-global behavior. Tool calls that run in worker threads without a copied contextvars context are not governed by a context-managed adapter; they run ungated, as if no adapter were attached, rather than being attributed to another principal. |
| **OpenAI Agents SDK** (`flowtroupe[openai-agents]`) | `await Runner.run(agent, prompt, hooks=openai_agents_hooks(ledger, actor=key, goal_id=goal.goal_id))` | Agent lifecycle (`on_agent_start`/`end`), cross-agent handoffs (`on_handoff` -> `assign_task`), tool start gating (`on_tool_start`), and tool end results (`on_tool_end`). | `RunHooks.on_tool_start` receives `RunContextWrapper` rather than parsed tool kwargs unless surfaced on `context`; custom `target_extractor` or `side_effect_tools` lets callers refine target matching. |
| **AutoGen Core** (`flowtroupe[autogen]`) | `SingleThreadedAgentRuntime(intervention_handlers=[autogen_intervention(ledger, actor=key, goal_id=goal.goal_id)])` | Inter-agent sends/publishes (`on_send`/`on_publish` -> `assign_task` handoffs), side-effect message gating (returns `DropMessage` or raises `ApprovalRequiredError`), and responses (`on_response`). | Gates messages carrying a `tool_name` attribute/key and AutoGen `FunctionCall` tool messages (`name` + `arguments`); other opaque messages without a tool name are recorded as handoffs rather than blocked as side effects. |

## Web App (flowtroupe ui)

flowtroupe ui serves a local web app (zero external CDN, binds 127.0.0.1 by default).

- **Story** (/): a human-readable account of each run. A summary card says in words what the goal was, who took part, what was completed, what was blocked and why, cost against budget, and whether the ledger verified. Events are plain-language sentences with participant names and task titles, grouped by task, by numbered participant (Agent 01, Person 01, ...), or by time. Routine setup records are collapsed. Blocked actions, untrusted inputs, tampering, and budget overruns are highlighted. Each event has a "Show technical details" toggle.
- **Flowchart** (/flow): a simplified swimlane diagram, one lane per participant, with boxes for steps and arrows for handoffs and causal links. Blocked steps are marked. Also available from the command line: flowtroupe flow --goal GOAL_ID --format svg|mermaid|json --lang zh|en -o flow.svg.
- **Technical log** (/log): the forensic timeline with raw event types, ids, UTC timestamps, and verification status, exportable as JSON or JSONL (/api/export?format=json|jsonl). The earlier technical page remains at /log/classic.
- **Approvals** and **Manage**: human operations — approve or deny pending actions, execute approved actions, cancel actions, grant, edit, or revoke permissions, register participants (with an optional agent number), create goals, assign tasks, set budgets, mark inputs untrusted, roll back shared memory, clear taint, record outcome feedback, create checkpoints, and run what-if (counterfactual) replay. Counterfactual replay is a simulation; it does not change the ledger.
- English and Chinese labels: --lang zh|en, or automatic from the browser's Accept-Language.

**Viewer mode vs operations.** Without --as/--key-file the app starts in viewer mode: pages and exports work, and every write returns 405. To operate from the page, start it with a registered **human** principal's key:

    flowtroupe --db ./support_refund.db ui --as human_ops_lead --key-file ./human_ops_lead.pem

Operations mode always requires an access token. If you do not pass --token, one is generated and printed at startup; enter it on the sign-in page. Every operation goes through the normal RunLedger methods and is recorded as a signed event attributed to that human, visible in both the Story and the Technical log. A key that belongs to an agent is refused at startup, and the ledger itself rejects approvals or permission changes from non-human principals, so agents cannot approve their own actions.

Security controls: token compared in constant time; session cookie HttpOnly; SameSite=Strict; per-session CSRF token required on cookie-authenticated writes; Origin must match Host, and a cookie-authenticated write that sends neither Origin nor Referer is refused unless it carries the CSRF header (non-browser clients may write with the token itself); a valid `?token=` on a page URL is exchanged for a session cookie and redirected to the same URL without the token, and the page shell is served without data so you can sign in with the login form; after 10 wrong tokens from one client within a minute, further wrong attempts get `429` (the correct token still works); every UI operation first verifies the ledger and is refused with `409` when verification fails and fail-closed is on; Host must be a loopback name when bound to loopback (DNS-rebinding protection, 421); non-loopback binds require --allow-remote and --token; strict Content-Security-Policy; all ledger text is rendered as text, never as HTML. /api/health requires the token when a token is set.

JSON API (same server): GET /api/runs, /api/story, /api/flow, /api/timeline, /api/pending, /api/permissions, /api/event, /api/export, /api/causal-tree, /api/denials, /api/counterfactual, /api/session; POST /api/session (sign in) and POST /api/ops/OPERATION where OPERATION is one of approve, deny, execute, cancel, grant_permission, revoke_permission, edit_permission, register_principal, create_goal, assign_task, set_budget, record_input, rollback_memory, clear_taint, record_outcome, checkpoint, counterfactual. Writes need Content-Type: application/json and either Authorization: Bearer TOKEN or the session cookie plus X-CSRF-Token.

## CLI Overview

- 'flowtroupe init' — Initialize a SQLite ledger
- 'flowtroupe keygen <principal_id> --out key.pem' — Generate an Ed25519 keypair (mode '0o600')
- 'flowtroupe register-principal <id> --name ... --kind ... --key-file ...' — Register a principal (self-signed bootstrap for first human; human-signed thereafter)
- 'flowtroupe change-principal-kind <id> --new-kind ... --actor-id ... --key-file ...' — Explicitly change a principal's kind (audited)
- 'flowtroupe grant-permission <agent_id> --action ... --granted-by ... --key-file ...' — Grant a permission
- 'flowtroupe revoke-permission <permission_id> --revoked-by ... --key-file ...' — Revoke a permission
- 'flowtroupe permissions [--agent-id ...] [--active-only]' — List permissions
- 'flowtroupe pending [--goal-id ...]' — List actions awaiting human approval
- 'flowtroupe approve <action_id> --approver <human_id> --key-file ...' — Approve an 'awaiting_approval' action
- 'flowtroupe reject <action_id> --approver <human_id> --key-file ...' — Reject an 'awaiting_approval' action
- 'flowtroupe checkpoint --actor-id <human_id> --key-file ... [--out cp.json]' — Create a signed head checkpoint
- 'flowtroupe verify [--checkpoint-file cp.json]' — Verify hash chain, signatures, state tables, and checkpoints
- 'flowtroupe chain --task-id <id> | --action-id <id>' — Inspect full causal chain
- 'flowtroupe summary [--goal-id ...]' — Ledger counts & verification status
- 'flowtroupe faults [--goal-id ...]' — Detect coordination faults
- 'flowtroupe cost-rollup [--goal-id ...]' / 'flowtroupe set-budget <goal_id> --max-usd ... --actor-id ... --key-file ...' — Cost rollup & budgets
- 'flowtroupe export-otel' / 'flowtroupe push-otel --endpoint https://...' — OpenTelemetry export & HTTP push
- 'flowtroupe export-siem [--goal-id ...] [--out events.jsonl]' — SIEM OCSF v1.1 JSONL export
- 'flowtroupe timeline [--goal-id ...] [--task-id ...] [--actor-id ...] [--checkpoint-file ...]' — Ordered incident timeline replay with causal links & chain verification
- 'flowtroupe a2a-serve --principal-id <id> --key-file <key.pem> [--host 127.0.0.1] [--port 8787] [--auth-token ...]' — Authenticated A2A 1.0 HTTP server
- 'flowtroupe ui [--as <human_id> --key-file <pem>] [--read-only] [--token ...] [--lang en|zh|auto] [--allow-remote]' — Local web app: story, flowchart, technical log, and signed human operations
- 'flowtroupe flow [--goal <goal_id>] [--format svg|mermaid|json] [--lang en|zh] [-o file]' — Simplified swimlane flowchart of a run
- 'flowtroupe mcp --principal-id <agent_id> --key-file <agent.pem> [--otlp-endpoint ...]' — Agent-facing MCP stdio server (**23 tools**)
- 'flowtroupe admin-mcp --principal-id <human_id> --key-file <human.pem>' — Human/admin-only MCP stdio server (**11 tools**)

## MCP Tool Surfaces

### Agent-Facing MCP Server ('flowtroupe-mcp', 23 tools)
Bound to an authenticated principal's Ed25519 key; contains **no** human-only grant/revoke/approval/registration tools:
'ledger_assign_task', 'ledger_register_action', 'ledger_request_approval', 'ledger_execute_action', 'ledger_list_pending_approvals', 'ledger_get_causal_chain', 'ledger_attach_decision', 'ledger_import_boxrouter_execution', 'ledger_record_outcome', 'ledger_export_otel', 'ledger_get_summary', 'ledger_detect_faults', 'ledger_record_cost', 'ledger_get_cost_rollup', 'ledger_push_otel' (operator-configured endpoint only), 'ledger_list_permissions' (read-only), 'ledger_record_input', 'ledger_record_credential_use', 'ledger_record_memory_event', 'ledger_export_siem' (read-only), 'ledger_replay_timeline' (read-only), 'ledger_rollback_memory', 'ledger_counterfactual_replay' (read-only).

### Human/Admin MCP Server ('flowtroupe-admin-mcp', 11 tools)
Bound to a registered **human** principal's Ed25519 key:
'admin_register_principal', 'admin_change_principal_kind', 'admin_grant_permission', 'admin_revoke_permission', 'admin_list_permissions', 'admin_record_approval', 'admin_list_pending_approvals', 'admin_create_checkpoint', 'admin_rollback_memory', 'admin_verify_ledger', 'admin_clear_principal_taint'.

## 中文简介

**FlowTroupe** 是面向多 agent 协作的跨框架编排控制层，以追加写入、支持 Ed25519 签名的 **运行账本（Run Ledger）** 为核心：

- **Ed25519 身份认证与入口隔离**：每个已登记的主体（人类、agent、CI/自动化）拥有独立的 Ed25519 密钥对，所有写操作均由已认证主体签名并归属到该主体，不再信任调用方自报的身份字段。人类专属管理操作（登记主体、变更主体类型、授权/撤权、审批、签发校验点）已从 agent 使用的 MCP 服务（'flowtroupe-mcp'，**23 个工具**）彻底移除，仅通过 CLI 或独立的人类管理 MCP 服务（'flowtroupe-admin-mcp'，**11 个工具**，启动时校验已登记人类私钥）提供。
- **跨 agent 因果链与交接去重**：携带业务目标、父任务与 W3C 'traceparent'，对相同 '(goal_id, to_principal_id, idempotency_key)' 的活跃任务自动去重并记录交接事件。
- **基于权限的审批门禁**：门禁只区分人类/非 agent 自动化（如 CI）与 agent。人类为 agent 授予 '(agent, action, 可选目标模式, 可选过期时间)' 权限；权限严格匹配真实 'action_type'，'action_label' 只能收窄而不能替代其他动作类型。权限内放行并记账，权限外在默认 'block' 模式下等待已登记人类对处于 'awaiting_approval' 状态的动作进行审批（审批绑定覆盖 'action_type'、'target' 和 'content' 的规范 SHA-256 哈希；修改内容或目标后原批准失效；已驳回/已取消/已失败动作永不执行）。
- **防篡改账本与外部锚定校验点**：SQLite 'BEFORE UPDATE/DELETE' 触发器保护 'events' 与 'checkpoints' 表；'flowtroupe verify' 强制要求**每一条**事件携带合法 Ed25519 签名并校验角色权限（人类专属操作与校验点仅接受已登记人类签名），对全部状态表与审计列（'principals'/'permissions'/'actions' 含 'content_json'/'receipt_json'、'approvals' 含 'reason'/'expires_at'、'tasks'/'handoffs'/'decisions'/'outcomes'/'usage_costs'/'goal_budgets'）做全字段回放一致性校验，配合外部锚定的人类签名校验点防回滚/截断。
- **安全边界与路线图说明**：私钥由 'flowtroupe keygen' 以 '0o600' 权限保存（拒绝符号链接）且永不写入日志，新建 SQLite 账本文件默认权限为 '0o600' 且拒绝符号链接数据库路径；单机 SQLite 触发器与 'sqlite_sequence' 仅作为本地自检，无法单独阻止拥有宿主机写权限的攻击者整库替换或重置序列，需将人类签名校验点导出到外部不可变存储并配合 'flowtroupe verify --checkpoint-file' 验证。'0.5.0' 新增主流框架一行接入适配器（`[langgraph]`、`[crewai]`、`[openai-agents]`、`[autogen]`）、本地 Web 应用（`flowtroupe ui`，含人类可读动态、流程图、技术日志和由人员签名的操作）、共享多主机 PostgreSQL 账本（`[postgres]`）及篡改默认熔断、5 分钟快速开始与 3 个完整虚构示例，并延续不可信输入/提示注入污点追踪（可配置权限要求未受污染输入，受污染动作回退至人类审批）、凭证引用使用日志（绝不记录明文密钥）、共享内存写入/读取溯源（内容哈希与父级血缘）、SIEM OCSF JSONL 导出（'flowtroupe export-siem'）、带因果链及验链状态的事件时间线重放、共享内存签名回滚（`flowtroupe memory-rollback` / `ledger_rollback_memory` / `admin_rollback_memory`, `admin_clear_principal_taint`，人类可回滚并恢复干净状态，agent 仅可在授权范围内回滚自身写入且保持污点粘性）以及只读反事实闸门推演（`flowtroupe counterfactual` / `ledger_counterfactual_replay`，与实时闸门共用同一污点引擎，不执行任何副作用）（'flowtroupe timeline'）。
- **反事实假设与写入归属**：`grant_overrides` 支持修改 `agent_id`、`action`、`target_pattern`、`require_untainted`、`expires_at` 和 `revoked`；不支持的覆盖字段或未知的动作、权限、输入、记忆标识会引发 `ValueError`。智能体只能为自己发起或分配给自己的任务记录成本、结果、凭证使用、BoxRouter 执行记录和决策引用，并且只能记录归属于自身的成本；人类和 CI 可以将成本归属于其他主体。任务及其祖先任务的污点会被缓存，并在输入、记忆、任务交接或任务层级发生变化时更新。

- **一线框架单行适配器**：通过可选扩展 `flowtroupe[langgraph]`、`flowtroupe[crewai]`、`flowtroupe[openai-agents]`、`flowtroupe[autogen]` 接入各框架回调/钩子，自动记录步骤、交接与工具结果，并将副作用工具调用统一送入 FlowTroupe 权限审批闸门（人类与 CI 不受拦截；未通过框架钩子直接执行的原生 Python 调用不在拦截范围内）。

### 5 分钟快速开始

仅使用虚构数据，无需任何 API 密钥：

1. 安装：`pip install flowtroupe`（或安装本地构建的 wheel）。
2. 在仓库检出目录中（`git clone https://github.com/xxx0438/flowtroupe && cd flowtroupe`）记录第一次运行：`python examples/01_customer_support_refund_gate.py --db ./support_refund.db`（未克隆仓库时可用 `flowtroupe demo`）。
3. 校验签名哈希链：`flowtroupe --db ./support_refund.db verify`。
4. 在本地 Web 应用中查看（不带人员密钥时为查看模式）：`flowtroupe --db ./support_refund.db ui`，浏览器打开 http://127.0.0.1:8765 。


### Web 应用（flowtroupe ui）

flowtroupe ui 提供本地 Web 应用（不依赖任何外部 CDN，默认绑定 127.0.0.1）。

- **动态**（/）：用普通人能读懂的话讲述每次运行。顶部摘要说明目标是什么、谁参与了、完成了什么、拦截了什么及原因、成本与预算，以及账本是否校验通过。每条事件都是一句自然语言，使用参与者名称和任务标题，可按任务、按编号参与者（智能体 01、人员 01……）或按时间分组；常规设置记录会折叠；被拦截的动作、不可信输入、篡改和超预算会突出显示；每条事件可展开“显示技术细节”。
- **流程图**（/flow）：简化的泳道图，每个参与者一条泳道，方框表示步骤，箭头表示交接和因果关联，被拦截的步骤有标记。命令行也可导出：flowtroupe flow --goal GOAL_ID --format svg|mermaid|json --lang zh|en -o flow.svg。
- **技术日志**（/log）：保留原始事件类型、ID、UTC 时间和校验状态的取证时间线，可导出 JSON 或 JSONL（/api/export?format=json|jsonl）；旧版技术页面仍在 /log/classic。
- **审批**与**管理**：人员可在页面上批准或拒绝待审批动作、执行已批准动作、取消动作，授予、修改或撤销权限，登记参与者（可指定智能体编号），创建目标、分配任务、设置预算，标记不可信输入，回滚共享记忆，清除污染标记，记录结果反馈，创建检查点，以及运行假设推演（反事实重放，仅模拟，不改动账本）。
- 支持中英文界面：--lang zh|en，或根据浏览器 Accept-Language 自动选择。

**查看模式与操作模式。** 不带 --as/--key-file 时以查看模式启动：页面和导出可用，所有写操作返回 405。要在页面上操作，请用已登记的**人员**主体密钥启动：

    flowtroupe --db ./support_refund.db ui --as human_ops_lead --key-file ./human_ops_lead.pem

操作模式始终需要访问令牌；未传 --token 时会自动生成并在启动时打印，在登录页输入即可。每个操作都通过正常的 RunLedger 方法执行，并记录为由该人员签名的事件，在“动态”和“技术日志”中都能看到。属于智能体的密钥会在启动时被拒绝，账本本身也会拒绝非人员主体的审批或权限变更，因此智能体无法通过页面批准自己的动作。

安全措施：令牌常量时间比较；会话 Cookie 为 HttpOnly; SameSite=Strict；使用 Cookie 的写请求必须携带会话 CSRF 令牌；Origin 必须与 Host 一致，使用 Cookie 的写请求如果既没有 Origin 也没有 Referer，且没有携带 CSRF 头，会被拒绝（非浏览器客户端可以用令牌本身写入）；页面地址中有效的 `?token=` 会换成会话 Cookie，并重定向到去掉令牌的同一地址；未登录时只返回不含账本数据的页面外壳，可以在登录页输入令牌；同一客户端一分钟内输错令牌 10 次后，继续输错会返回 `429`（正确令牌仍可登录）；每个页面操作都会先校验账本，开启失败即拒绝（fail-closed）且校验失败时返回 `409`；绑定回环地址时 Host 必须是回环名称（防 DNS 重绑定，返回 421）；绑定非回环地址需要 --allow-remote 和 --token；严格的内容安全策略；账本文本一律按纯文本渲染。设置了令牌时，/api/health 也需要令牌。

## MCP directories

- Official MCP Registry name: `io.github.xxx0438/flowtroupe` (see [server.json](server.json)).
- Glama listing: [glama.ai/mcp/servers/xxx0438/flowtroupe](https://glama.ai/mcp/servers/xxx0438/flowtroupe). Once Glama has indexed this repository, that page lists the server's tools, its quality score, and an online [MCP Inspector](https://glama.ai/mcp/inspector) you can use to try the server before installing it.

The agent-facing server is `flowtroupe-mcp` (23 tools). The human/admin server is `flowtroupe-admin-mcp` (11 tools) and must be bound to a registered human principal's Ed25519 key. Both speak MCP over stdio and require `--principal-id` and `--key-file` (or `FLOWTROUPE_PRINCIPAL_ID` and `FLOWTROUPE_KEY_FILE`).

## License

Copyright (C) 2027 MachineryAEO.

Licensed under the **GNU Affero General Public License v3.0 only** ('AGPL-3.0-only'). See [LICENSE](LICENSE) and [NOTICE](NOTICE).
