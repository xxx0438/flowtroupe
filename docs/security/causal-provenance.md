# Causal provenance

**Subject:** FlowTroupe (AGPL-3.0-only AND Apache-2.0, see [LICENSING.md](../../LICENSING.md); Copyright (C) 2027 Yizhi Liu)  
**Status:** implemented and tested in this repository. Not production-validated.

FlowTroupe records observable data-flow provenance for adapter tool outputs by default. Each record stores a source id, trust level, producing principal, and content hash. Raw tool output and other confidential payloads are not stored on the provenance graph.

This is not a claim that an input influenced LLM reasoning. Appearance of an input in model context is labeled `unverified`. Hash matches on recorded arguments or content are labeled `observed_data_flow`. Scope and handoff taint are labeled `inherited`.

## Defaults

Wrapped tool results write an input provenance record unless `record_tool_provenance=False`.

- Outputs are untrusted by default and taint the acting agent.
- Tools listed in `read_only_tools` or `trusted_tools` record trusted provenance and do not taint.
- `untrusted_tools` overrides a read-only or trusted declaration.
- `taint_tool_outputs=False` is the compatibility opt-out: outputs are still hashed and recorded, but marked trusted.

Agents still cannot mark inputs trusted through the library or MCP. Adapter-internal trusted recording is limited to declared trusted or read-only tools.

The next gated action inherits sticky taint. Risky tainted operations continue to escalate to human approval under the existing taint policy. A permission grant without `require_untainted` can still allow a tainted action; that is existing gate behavior.

## Influence model

| Type | Evidence | Confidence | Meaning |
| --- | --- | --- | --- |
| `observed_data_flow` | `content_hash_match` | 0.95 | A recorded input hash appears in the action content or nested arguments. |
| `inherited` | `task_scope_taint`, `handoff_taint` | 0.55 | The action or task is tainted because its scope, ancestor, or principal session is tainted. A sibling-task input is not treated as reaching an unrelated action unless its hash matches or it is listed as a taint source. |
| `unverified` | `context_presence` | 0.15 | The input was recorded on the task or goal. This is not proof of model influence. |
| `approval` | `human_approval` | 1.0 | A human approval is bound to the action. |

Every query and export sets `claims_llm_influence` to false.

## Forensic query

```bash
flowtroupe provenance trace --action <action_id>
flowtroupe provenance trace --input <input_id>
flowtroupe provenance trace --agent <principal_id>
flowtroupe provenance trace --task <task_id>
flowtroupe provenance trace --since 2027-01-01T00:00:00Z --until 2027-01-02T00:00:00Z
flowtroupe provenance export --format json|graphml|dot --out graph.json
```

The query answers: which untrusted input reached this action, through which agents, and which human approved it, using the recorded graph. Missing action, input, task, or agent ids fail closed. Ledger verification failure blocks the query, including rollback against a required anchored checkpoint.

Admin MCP read tools: `admin_provenance_trace`, `admin_export_provenance`. The console Provenance page calls `/api/provenance`.

## Integrity

Provenance nodes and edges are covered by the signed hash chain. New writes embed the node and edge batch on the primary event (`input.recorded`, `task.assigned`, `action.draft_registered`, `action.approved`, `action.rejected`). `verify_chain` also replays older `provenance.node_recorded`, `provenance.edge_recorded`, and `provenance.batch_recorded` events. It reconciles the materialized tables with the replayed graph. Append-only triggers reject UPDATE and DELETE. Tampering fails closed.

Multiple taint sources are preserved on the graph. Sticky taint summaries remain bounded as before; the graph keeps the recorded source ids.

## Limits

- Unrecorded model context is invisible.
- Hash matching sees only recorded inputs and observable argument fragments.
- `actions.content_json` still stores action payloads; the provenance graph does not.
- A DBA who can drop triggers and rewrite tables can still attack a database they administer. `verify_chain` detects divergence when the event log is intact.
