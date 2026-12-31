# FlowTroupe

**Cross-framework multi-agent orchestration control layer with an append-only run ledger at its core.**

FlowTroupe sits between your coordinator agent, worker agents, human reviewers, and external side effects. Instead of replacing your agent framework or trace dashboard, it records every handoff, draft, human approval, executed side effect, sandbox run, and business outcome on one W3C-trace-linked causal chain — and enforces **idempotent task deduplication** and a **permission-based approval gate** by default.

## Why FlowTroupe

Existing observability tools trace individual model and tool calls well, but leave gaps between agents and the outside world:

- **Cross-agent causal chains** break across queues, schedules, and human approvals.
- **Duplicate task assignments** waste tokens and trigger repeated outreach before anyone notices.
- **Drafts vs. real side effects** have no shared ledger recording what is still a draft, what is awaiting approval, what actually went out, and which human approved it.
- **Sandbox logs and business outcomes** live outside the agent trace.

## Features (v0.2.0)

- **Handoff protocol & causal chain**: Tasks carry `goal_id`, `parent_task_id`, and W3C `traceparent` context across MCP, A2A, queue, schedule, or human handoffs.
- **Idempotent task assignment & duplicate-assignment dedup**: Repeating an active assignment with the same `(goal_id, to_principal_id, idempotency_key)` returns the existing task and logs a deduplicated handoff instead of creating duplicate work.
- **Append-only hash-chained SQLite ledger**: Every event is SHA-256 hash-chained (`prev_hash` -> `event_hash`) and verifiable with `flowtroupe verify`.
- **Side-effect ledger**: Explicitly tracks `draft` -> `awaiting_approval` -> `approved` -> `executed` (plus `rejected`, `failed`, `cancelled`), bound to the SHA-256 `content_hash` of each draft. Editing content after approval automatically invalidates the prior approval.
- **Permission-based approval gate**: A human first grants each agent permissions of the form `(agent, action, optional target pattern, optional expiry)`. Agent actions **inside** an active grant are allowed and recorded without approval. Agent actions **outside** granted permissions are intercepted: default `gate_mode: block` waits for a human approval, and `record_only` records the execution with `unapproved_execution: true`. Humans and non-agent automation (CI pipelines, schedulers, system jobs) are never blocked, but their actions are still recorded with the actor kind. Only a registered human principal may grant or revoke a permission; agents cannot grant themselves or another agent. Every grant and revoke is a ledger event (`permission.granted`, `permission.revoked`). Approvals remain human-only and bound to the content hash.
- **Minimal YAML/JSON policy**: Configure `gate_mode`, `allowed_approvers`, `approval_ttl_seconds`, and `dedup_active_statuses`. The gate does not use an action-type allowlist or a policy language; agent scope comes only from human-granted permissions.
- **BoxRouter execution record import**: Import BoxRouter `TaskRecord`, `SandboxRecord`, or `AuditEvent` JSON payloads and link sandbox IDs, provider IDs, costs, and `egress_blocked` flags to ledger tasks.
- **Jev decision & outcome label integration**: Attach Jev `ClassificationResult` decision references (choice + confidence) and import Jev `jev-app-human-review-labels-v1` outcome labels back onto the causal chain.
- **OpenTelemetry OTLP/JSON export & live OTLP/HTTP push**: Export tasks, handoffs, actions, approvals, executions, outcomes, and fault span events as OTLP/JSON (`ExportTraceServiceRequest`), or push live via OTLP/HTTP (`flowtroupe push-otel` / `ledger_push_otel`) with exponential-backoff retries and automatic secret-header redaction.
- **A2A 1.0 HTTP transport adapter**: Serve AgentCard discovery (`/.well-known/agent-card.json`) and A2A JSON-RPC 2.0 (`tasks/send`, `tasks/get`, `tasks/cancel`) with W3C `traceparent` propagation and `awaiting_approval` -> `input-required` state mapping.
- **Coordination-fault detectors**: Detect duplicate executed side effects, duplicate handoff attempts, handoff loops/cycles, mutual-waiting task deadlocks, actions stuck awaiting approval, conflicting instructions to the same principal within a goal, and stale/abandoned tasks — surfaced via CLI (`flowtroupe faults`), MCP (`ledger_detect_faults`), and OTel span events (`ledger.fault.*`).
- **Per-goal cost & usage rollups**: Track LLM token, compute, sandbox (including imported BoxRouter execution costs), and API spend per task, rolled up by `goal_id` and `principal_id` with configurable budget warning/exceeded alerts.
- **MCP server (19 tools)**: Standard JSON-RPC 2.0 stdio MCP server (`flowtroupe-mcp` / `flowtroupe mcp`) with W3C `params._meta.traceparent` propagation.

## Quick Start

```bash
# Install from source (Python >= 3.11)
pip install -e '.[dev]'

# Run the end-to-end demo with fictional agents
flowtroupe demo

# Initialize a local SQLite run ledger
flowtroupe --db ./run_ledger.db init

# Check pending human approvals, approve an action, and verify hash-chain integrity
flowtroupe --db ./run_ledger.db pending
flowtroupe --db ./run_ledger.db approve <action_id> --approver human_alex --reason "Looks good"
flowtroupe --db ./run_ledger.db summary
flowtroupe --db ./run_ledger.db verify
```

### Python API

```python
from flowtroupe import GateMode, Policy, PrincipalKind, RunLedger

policy = Policy(gate_mode=GateMode.BLOCK, allowed_approvers=["human_alex"])
with RunLedger(db_path="./run_ledger.db", policy=policy) as ledger:
    ledger.register_principal(principal_id="human_alex", name="Alex (fictional)", kind=PrincipalKind.HUMAN)
    ledger.register_principal(principal_id="agent_lead", name="Lead Agent (fictional)", kind=PrincipalKind.AGENT)
    ledger.register_principal(principal_id="agent_mail", name="Mail Agent (fictional)", kind=PrincipalKind.AGENT)

    goal = ledger.create_goal(name="Fictional Partner Outreach", owner="human_alex")
    task, handoff, is_dup = ledger.assign_task(
        goal_id=goal.goal_id,
        from_principal_id="agent_lead",
        to_principal_id="agent_mail",
        idempotency_key="intro-northstar-001",
        title="Draft intro email",
    )
    action = ledger.register_action_draft(
        task_id=task.task_id,
        action_type="email",
        target="buyer@northstar-robotics.example",
        content={"subject": "Hello", "body": "Sharing our spec sheet."},
        created_by="agent_mail",
        submit_for_approval=True,
    )
    # Human approves exact content_hash; agent approvals are rejected
    ledger.record_approval(
        action_id=action.action_id,
        approver_id="human_alex",
        approver_kind="human",
        decision="approved",
        content_hash=action.content_hash,
    )
    ledger.execute_action(action.action_id, executed_by="agent_mail", receipt={"message_id": "msg_001"})
```

## MCP Server Configuration

FlowTroupe ships a JSON-RPC 2.0 stdio MCP server (`flowtroupe-mcp`) exposing **19 tools**:

```json
{
  "mcpServers": {
    "flowtroupe": {
      "command": "flowtroupe-mcp",
      "args": ["--db", "/path/to/flowtroupe.db", "--gate-mode", "block"]
    }
  }
}
```

Environment variables: `FLOWTROUPE_DB`, `FLOWTROUPE_POLICY`, `FLOWTROUPE_GATE_MODE`.

### MCP Tool Reference (19 Tools)

| # | Tool | Read-Only | Idempotent | Purpose |
|---|---|---|---|---|
| 1 | `ledger_assign_task` | No | Yes | Assign/hand off a task with idempotency-key dedup and W3C `traceparent` propagation |
| 2 | `ledger_register_action` | No | No | Register an external side-effect action as `draft` or `awaiting_approval` with SHA-256 content hash |
| 3 | `ledger_request_approval` | No | Yes | Move a draft or rejected action into `awaiting_approval` |
| 4 | `ledger_record_approval` | No | No | Record a human-only `approved` or `rejected` decision bound to `content_hash` |
| 5 | `ledger_execute_action` | No | No | Enforce the permission-based gate (`block` or `record_only`) and record execution receipt |
| 6 | `ledger_list_pending_approvals` | Yes | Yes | List all actions currently awaiting human review |
| 7 | `ledger_get_causal_chain` | Yes | Yes | Trace the full cross-agent causal chain for a `task_id` or `action_id` |
| 8 | `ledger_attach_decision` | No | No | Attach a structured decision reference or Jev `ClassificationResult` to a task |
| 9 | `ledger_import_boxrouter_execution` | No | No | Import and link a BoxRouter `TaskRecord`, `SandboxRecord`, or `AuditEvent` |
| 10 | `ledger_record_outcome` | No | No | Record a business outcome or import Jev `jev-app-human-review-labels-v1` feedback labels |
| 11 | `ledger_export_otel` | Yes | Yes | Export ledger traces as OpenTelemetry OTLP/JSON (`ExportTraceServiceRequest`) |
| 12 | `ledger_get_summary` | Yes | Yes | Aggregate ledger counts by status, approver attribution, dedup count, and hash-chain verification |
| 13 | `ledger_detect_faults` | Yes | Yes | Detect duplicate side effects, duplicate handoffs, handoff loops, deadlocks, stuck approvals, conflicting instructions, and stale tasks |
| 14 | `ledger_record_cost` | No | No | Record token/compute/sandbox/API cost for a task and principal |
| 15 | `ledger_get_cost_rollup` | Yes | Yes | Roll up recorded + BoxRouter sandbox costs by goal, principal, and category with budget alerts |
| 16 | `ledger_push_otel` | No | Yes | Push OTLP/JSON traces over HTTP POST to a configured OTLP collector with retries and secret redaction (`openWorldHint: true`) |
| 17 | `ledger_grant_permission` | No | No | Human-only grant of `(agent, action, optional target pattern, optional expiry)`; rejects non-human callers |
| 18 | `ledger_revoke_permission` | No | Yes | Human-only revocation of a granted permission; rejects non-human callers |
| 19 | `ledger_list_permissions` | Yes | Yes | List granted permissions, optionally filtered by agent |

Tools 1–15 and 17–19 operate strictly on the local SQLite ledger (`destructiveHint: false`, `openWorldHint: false`); tool 16 (`ledger_push_otel`) pushes traces to a user-configured HTTP collector (`destructiveHint: false`, `openWorldHint: true`).

## CLI Commands

- `flowtroupe init` — Initialize a SQLite run-ledger database
- `flowtroupe pending [--goal-id ...]` — List actions awaiting human approval
- `flowtroupe approve <action_id> --approver <human_id> [--content-hash ...] [--reason ...]` — Record human approval
- `flowtroupe reject <action_id> --approver <human_id> [--reason ...]` — Record human rejection
- `flowtroupe chain --task-id <id> | --action-id <id>` — Print full causal chain JSON
- `flowtroupe summary [--goal-id ...]` — Print run-ledger summary report
- `flowtroupe export-otel [--goal-id ...] [--task-id ...]` — Export OTLP/JSON trace document
- `flowtroupe push-otel --endpoint <url> [--goal-id ...] [--max-retries 3]` — Push OTLP/JSON traces over HTTP (headers via `FLOWTROUPE_OTLP_HEADERS`, redacted in output)
- `flowtroupe a2a-serve [--host 127.0.0.1] [--port 8787]` — Start the A2A 1.0 HTTP JSON-RPC transport server
- `flowtroupe verify` — Verify the append-only SHA-256 event hash chain
- `flowtroupe faults [--goal-id ...] [--stale-seconds 3600] [--approval-wait-seconds 1800]` — Detect coordination faults
- `flowtroupe cost-rollup [--goal-id ...]` — Print per-goal and per-principal cost rollups and budget alerts
- `flowtroupe set-budget <goal_id> --max-usd <amount> [--warn-ratio 0.8] [--max-tokens ...]` — Configure goal cost/token budget thresholds
- `flowtroupe demo` — Run the built-in end-to-end demo with fictional agents (see also `python examples/marketing_team_12h_cycle_demo.py` for a 10-assistant 12-hour marketing cycle scenario)
- `flowtroupe grant-permission <agent_id> --action <name> --granted-by <human_id> [--target-pattern ...] [--expires-in <seconds>]` — Grant an agent permission (registered human only)
- `flowtroupe revoke-permission <permission_id> --revoked-by <human_id>` — Revoke a permission (registered human only)
- `flowtroupe permissions [--agent-id ...] [--active-only]` — List human-granted agent permissions
- `flowtroupe mcp` — Start the MCP stdio server

## 中文简介

**FlowTroupe** 是面向多 agent 协作的跨框架编排控制层，以追加写入的 **运行账本（Run Ledger）** 为核心：

- **跨 agent 因果链与交接去重**：携带业务目标、父任务与 W3C `traceparent`，对相同 `(goal_id, to_principal_id, idempotency_key)` 的活跃任务自动去重。
- **副作用账本与基于权限的审批门禁**：严格区分草稿、待审批、已批准、已执行与已驳回。人类先为每个 agent 授予权限，权限模型为 `(agent, action, 可选目标模式, 可选过期时间)`。agent 在已授予权限内的动作无需审批即可执行并记入账本；超出权限的 agent 动作会被拦截：默认 `block` 模式等待人类审批，`record_only` 模式标记 `unapproved_execution: true`。人类与非 agent 自动化（如 CI）不受门禁拦截，但仍会记录其操作者类型。只有已登记的人类主体可以授予或撤销权限，agent 不能给自己或其他 agent 授权；每次授予和撤销都会写入账本事件。审批仍只认人类参与者并绑定内容 SHA-256 哈希，内容或目标修改后原批准自动失效。
- **生态兼容**：原生支持导入 BoxRouter 沙箱执行记录、挂接 Jev 决策引用与结果标签、导出 OpenTelemetry OTLP/JSON，新增协作故障检测（重复副作用、重复指派、交接循环、互等死锁、审批滞留、冲突指令、过期任务）与按业务目标归集成本/预算告警，支持 A2A 1.0 HTTP 传输适配器与带重试/脱敏的 OTLP/HTTP 实时推送，并提供包含 19 个工具的 MCP 服务（含 `ledger_grant_permission`、`ledger_revoke_permission`、`ledger_list_permissions`）。

## License

Copyright (C) 2027 MachineryAEO.

Licensed under the **GNU Affero General Public License v3.0 only** (`AGPL-3.0-only`). See [LICENSE](LICENSE) and [NOTICE](NOTICE).
