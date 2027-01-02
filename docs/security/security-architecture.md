# FlowTroupe security architecture

**Subject:** FlowTroupe (AGPL-3.0-only AND Apache-2.0, see [LICENSING.md](../../LICENSING.md); Copyright (C) 2027 Yizhi Liu)  
**Baseline:** `main` at `711e8f4` (package `0.11.0`)  
**Date:** 2027-01-01 (UTC)

## Product role

FlowTroupe is being directed toward **Agent Execution Assurance Infrastructure**: the cryptographic authorization and evidentiary execution layer for multi-agent AI systems.

It sits between agent runtimes and external side effects and is meant to answer:

1. **Authorization** — Who authorized this action?
2. **Enforcement** — Did the agent execute exactly what was authorized?
3. **Evidence** — Can the authorization and execution chain be independently verified afterward?

FlowTroupe is not an agent runtime, not an LLM observability platform, and not a generic GRC suite. Identity providers, credential brokers, tracers, and network gateways should remain external systems that FlowTroupe integrates with.

This document describes the architecture that exists today, the intended boundaries, and the enforcement limits. README positioning is unchanged in this revision.

## Architectural boundaries

```text
[ Agent Runtime: LangGraph / CrewAI / AutoGen / OpenAI Agents / Claude Code / custom ]
        |  wrap / hook / MCP / A2A / record   (optional; bypassable today)
        v
[ FlowTroupe ]
   Identity keys (local Ed25519)     Policy & authorization
   Execution gate (library)         Human approval (console / mobile / CLI / Admin MCP)
   Hash-chained ledger              Taint / task lineage
        |
        |  execute_action records a claim; adapters then call the tool
        v
[ External side effects: email, HTTP, SaaS, files, code execution ]

External systems FlowTroupe should integrate with, not replace:
  IdP (OIDC/SAML) · credential broker / KMS · OTLP collector · SIEM · WORM store · TSA
```

| Boundary | What belongs here | What FlowTroupe does today | What FlowTroupe should not become |
| --- | --- | --- | --- |
| Agent runtime | Planning, tool choice, model calls | Records steps/handoffs when adapters are used | A general orchestrator |
| Identity and credentials | Human SSO, workload identity, secret storage | Local Ed25519 principals; console passwords; encrypted console keys | An IdP or secret manager |
| Policy and authorization | Who may do what, to which target | Human-granted agent permissions, templates, dry-run, shadow | A full GRC policy engine |
| Execution enforcement | Allow or deny the side effect | Fail-closed gate on wrapped/hooked/helper paths | A universal sandbox |
| Human approval | Attributable human decision | Signed approval bound to content hash; RBAC console; mobile page | A workflow BPM suite |
| Cryptographic evidence | Hash chain, signatures, checkpoints | SQLite/Postgres ledger, `verify_chain`, checkpoint JSON export | A public transparency log service |
| Enterprise audit and compliance | Retention, SIEM, reports | OCSF/OTLP export, HTML/PDF reports | A compliance program |

## Component map (current code)

| Component | Module | Role |
| --- | --- | --- |
| Signing and checkpoints | `flowtroupe/auth.py` | Ed25519 keys, envelopes, checkpoint payload |
| Ledger API | `flowtroupe/ledger.py` | Drafts, gate, approvals, execute claim, taint, causal task tree |
| SQLite / Postgres | `flowtroupe/storage.py`, `postgres_storage.py` | Append-only events, `verify_chain` |
| Permissions and policy | `flowtroupe/permissions.py`, `policy.py`, `permission_templates.py`, `policy_dry_run.py` | Grants, block/shadow/dry-run |
| Taint | `flowtroupe/taint.py`, `task_taint_cache.py` | Sticky provenance |
| Causal provenance | `flowtroupe/provenance.py`, `ledger.py` | Hash-only graph, forensic query, influence labels |
| Console identity | `flowtroupe/users.py`, `ui_web.py`, `ui_ops.py`, `ui_mobile.py` | RBAC, sessions, approvals |
| Adapters | `flowtroupe/adapters/` | Framework wraps and Claude Code hooks |
| Protocols | `flowtroupe/mcp_server.py`, `a2a.py`, `agent_report.py` | MCP, A2A, `/v1/record` |
| Outbound helpers | `flowtroupe/outbound.py` | Gated SMTP / X send with claim-before-I/O |
| Export | `flowtroupe/siem.py`, `otel.py`, `export_run.py` | OCSF, OTLP, HTML/PDF |

## Control classification

Controls are preventive (stop or constrain), detective (notice), or evidentiary (prove later). A control can be more than one.

### Preventive

| Control | Where | Limit |
| --- | --- | --- |
| Ed25519 authentication of ledger writes | `_authenticate_actor`, `append_event` | Stolen key still authenticates |
| Human-only approve / grant / checkpoint / taint clear | `require_human=True`, `HUMAN_ONLY_EVENT_TYPES` | Authorized human can still approve harm |
| Fail-closed agent gate in `block` + `enforce` | `evaluate_action_gate`, `execute_action` | Only if the caller uses the gate |
| Content-hash bind | `compute_action_hash`, approval and execute | Covers stored action, not unwrapped I/O |
| Permission target matching fail-closed | `permissions.target_matches` | Best-effort target extraction in adapters |
| Taint escalation | `TaintEngine`, `require_untainted` | Requires recorded provenance |
| Default adapter tool-output provenance | `AdapterBridge.record_tool_result` | Unwrapped tools stay outside the adapter |
| Adapter wrap fail-closed | `invoke_gated` | Bypass if wrap is absent |
| Claude Code deny exit 2 + `onFailure: block` | `claude_code.py`, settings snippet | Bypass if hooks are not installed |
| Console RBAC, CSRF, Host allowlist, lockout | `users.py`, `ui_web.py` | Session theft after unlock |
| Append-only DB triggers | `storage.py`, `postgres_storage.py` | DBA can drop triggers |
| Outbound payload match + claim before I/O | `outbound.py` | Only those helpers |
| A2A / record replay windows | `a2a.py`, `agent_report.py` | In-memory nonce caches |
| Notification failure never unblocks | `notify.py` | Does not stop unwrapped sends |

### Detective

| Control | Where | Limit |
| --- | --- | --- |
| `verify_chain` hash, signature, signer policy | `storage.py` | Needs the DB; local rollback can look intact |
| Materialized table reconciliation | `verify_chain` | Same DB trust domain |
| Tail truncation via sequence + checkpoint | `verify_chain` | Full snapshot rollback needs an external anchor |
| Directory checkpoint anchor | `anchoring.py` | Detects rollback when the directory is outside the DB rollback domain; not WORM |
| `ledger.tamper_detected` | `execute_action` | Detection, then fail-closed by default |
| Shadow-mode `policy.shadow_decision` | `execute_action` | Does not block |
| Fault detectors | `faults.py` | Coordination faults, not bypass of unwrapped tools |
| Console / user audit events | `users.py`, signed `user.*` | Failed logins stay in `user_audit_log` |
| Doctor / status checks | `runtime.py` | Local config health, not coverage of tools |

### Evidentiary

| Control | Where | Limit |
| --- | --- | --- |
| Signed hash-chained events | `append_event` | Application timestamps |
| Optional RFC 3161 timestamps | `timestamping.py`, `flowtroupe-verify --tsa-ca` | Off by default. A token shows a digest existed by TSA `genTime`. Revocation is checked only with `--tsa-crl` or `--fetch-revocation`. Application clocks stay untrusted |
| Optional manifest signature | `audit_package.py`, `flowtroupe-verify --manifest-pubkey` | Off unless a key file is configured. `--require-signed-manifest` rejects a rewritten manifest |
| Optional event-batch timestamps | `timestamping.event_batches`, `event_batches.json` | Off by default. A Merkle root covers events between checkpoints. `--require-event-timestamps` checks each inclusion proof. `--strict` requires this together with the other auditor checks |
| Human-signed checkpoints | `create_checkpoint` | Stored in the same DB unless published to an external anchor |
| Approval signatures bound to content hash | `record_approval` | Fail-closed chain check on CLI, console, and Admin MCP |
| Execution receipts on `action.executed` | `execute_action` | Receipt is caller-supplied JSON |
| HTML/PDF reports | `export_run.py` | Human view, not an independent verifier |
| Offline audit package v1 | `audit_package.py`, `flowtroupe-verify` | Independent of the live DB; still trusts the verifier implementation the auditor runs |
| OCSF / OTLP export | `siem.py`, `otel.py` | Copies of ledger facts |
| Provenance graph export | `flowtroupe provenance export` | Investigation aid; not proof of LLM influence |

## Enforcement model (honest)

### What "execute" means

`RunLedger.execute_action` authenticates the actor, verifies the chain, evaluates the gate, and records `action.executed`. It does not open a socket or send mail.

The side effect happens:

- in the wrapped framework tool, after `gate_tool_call` succeeds;
- in `outbound.send_email` / `post_x` / `reply_x`, after the helper claims the action;
- or entirely outside FlowTroupe.

MCP `ledger_execute_action` is a ledger claim. The MCP client is trusted to perform only the approved payload, and FlowTroupe cannot observe that I/O.

### Governed paths (when correctly integrated)

These paths can be fail-closed for agent actors in `gate_mode: block` and `mode: enforce`:

- `wrap_langchain_tools` / documented LangGraph wrap
- `wrap_crewai_tools` (required for `BaseTool.run`)
- `wrap_openai_function_tools`
- AutoGen intervention handler for `FunctionCall`
- Claude Code hooks installed as documented
- MCP clients that draft and execute through FlowTroupe *and* perform I/O only after a successful claim
- `send_email` / `post_x` / `reply_x` helpers
- Console / Admin MCP human operations

On these paths, tests show unapproved agent tools do not run, payload swap after approval is rejected for outbound helpers, and gate errors fail closed.

### Partially governed paths

- Framework callback/hook-only integrations that the reviews marked as secondary to wrap
- CrewAI `attach_crewai` without wrapping `BaseTool.run`
- Shadow mode: decisions are logged, actions are not blocked
- `record_only` gate mode: unapproved execution is flagged, not stopped
- Explicit `side_effect_tools` lists that omit a dangerous tool name
- Claude Code `Read` / `Glob` / `Grep` treated as read-only
- Human and CI/automation actors, recorded but ungated
- A2A handoff recording without tool gating

### Ungoverned paths

- Any tool, HTTP client, subprocess, or SDK call that never enters FlowTroupe
- Agent runtimes started without adapters or hooks
- Direct vendor API use with credentials the agent already holds
- Side effects performed after a stolen key marks an action executed, if the real I/O is elsewhere

### Unknown coverage

Unknown coverage is the default. Empty inventory classifies as `unknown`, not fully governed. Operators can register runtimes, adapters, tools, connectors, and known-ungoverned paths. Humans assert coverage class; agents cannot mark themselves covered. Adapter auto-report records wrapped names as `unknown`.

Coverage reports (`flowtroupe coverage report`, console Coverage page, Admin MCP) always include visibility limits. FlowTroupe cannot see unwrapped sockets, subprocesses, or vendor SDKs. Wrap or hook coverage without enforced egress is at most partially governed. An optional outbound gateway is not implemented.

**FlowTroupe does not provide universal enforcement.** Existence of adapters does not prove that every external side effect is governed. See [`enforcement-coverage.md`](enforcement-coverage.md).

## Authorization path

1. Human registers principals and grants agent permissions (templates optional).
2. Agent drafts an action; content hash binds type, target, and payload.
3. If no matching permission, or taint requires escalation, a human approval is required.
4. Approval is human-signed and bound to the hash. Payload change invalidates it.
5. `execute_action` re-evaluates taint and permissions, then records the claim.

Humans and automation skip steps 3–4 by policy. That is intentional and must stay visible in coverage reports.

## Evidence path

1. Every ledger write appends a signed event.
2. `verify_chain` checks continuity, signatures, signer policy, checkpoints, and table reconciliation.
3. A human may export a checkpoint JSON file.
4. `flowtroupe verify --checkpoint-file` can check the live DB against that file.
5. `flowtroupe audit export` writes a `flowtroupe-audit-v1` package. `flowtroupe-verify` or `tools/flowtroupe_audit_verify.py` checks that package without the ledger database.

HTML/PDF reports help humans; they are not a substitute for cryptographic verification. The auditor still trusts the verifier source they run. Checkpoints stored only inside the database do not survive a full database rollback.

Application timestamps are not independent timestamps. Signed time proves the signer asserted that time, not that a timestamp authority witnessed it. When `timestamping.tsa_urls` is configured, a checkpoint or audit package may carry an RFC 3161 token. The token's `genTime` is independent time only after `flowtroupe-verify --tsa-ca` accepts the imprint, signature, and chain to a certificate the auditor supplied. Revocation stays unchecked unless the auditor supplies a CRL or passes `--fetch-revocation`.

## Identity path

- Principals: `human`, `agent`, `automation`/`ci`, `system`. Kind is immutable except by audited human change.
- Console: local accounts, scrypt passwords, RBAC, encrypted Ed25519 keys.
- MCP: process bound to one key file.
- No OIDC, SAML, or SCIM on `main`. README already notes optional OIDC is not included.

## Approval path

- Console Approvals page, mobile `/m/approve`, CLI, Admin MCP.
- Notification: stdout, SMTP, HMAC webhook. Links never approve.
- Timeout default is auto-deny. Auto-approve requires an explicit allowlist and refuses tainted actions.

## Current fail-closed behavior

- Execute, HumanOps writes, CLI `approve` / `reject`, `record_approval`, and provenance queries halt when `verify_chain` fails (default).
- Adapter gate errors become `ApprovalRequiredError`.
- Unknown event types fail verification.
- Unknown actor kinds are treated as agents.

CLI `approve` / `reject` and `RunLedger.record_approval` halt when `verify_chain` fails and `fail_closed_on_tamper` is set, matching HumanOps. Remaining exceptions: `fail_closed_on_tamper` can be disabled; shadow mode does not block.

## Integration stance

Prefer:

- existing IdPs for human login
- existing KMS/HSM for key custody
- existing OTLP/SIEM pipelines for operations telemetry
- existing egress proxies or sandbox network policy for packets FlowTroupe cannot see

FlowTroupe should emit receipts and evidence those systems can consume. It should not rebuild them.

## Related documents

- Capability status and test evidence: [`docs/strategy/capability-audit.md`](../strategy/capability-audit.md)
- Threats and residual risk: [`docs/security/threat-model.md`](threat-model.md)
- Gaps against the target architecture: [`docs/strategy/architecture-gaps.md`](../strategy/architecture-gaps.md)
- Prioritized work: [`docs/strategy/roadmap.md`](../strategy/roadmap.md)
- Enforcement coverage operator notes: [`enforcement-coverage.md`](enforcement-coverage.md)
- Optional egress gateway feasibility: [`egress-gateway-feasibility.md`](egress-gateway-feasibility.md)
