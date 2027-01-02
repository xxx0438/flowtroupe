# FlowTroupe capability audit

**Subject:** FlowTroupe (AGPL-3.0-only AND Apache-2.0, see [LICENSING.md](../../LICENSING.md); Copyright (C) 2027 Yizhi Liu)  
**Audit baseline:** `main` at `711e8f4` (package version `0.11.0`)  
**Also inspected:** open PR [#50](https://github.com/xxx0438/flowtroupe/pull/50) (`cursor/v012-quickstart-6f11`, version `0.12.0`)  
**Audit type:** code and test inspection. No functional changes.  
**Date:** 2027-01-01 (UTC)

This document records what the repository actually implements. README, CHANGELOG, and prior challenge reviews were used as claims to verify, not as proof.

## How status is assigned

| Status | Meaning |
| --- | --- |
| `implemented+tested` | Behavior exists in product code and is exercised by named tests. |
| `implemented-untested` | Behavior exists in product code; no dedicated test was found. |
| `partial` | Some of the claimed behavior exists; important parts of the claim do not. |
| `interface-only` | A hook, comment, or export exists for a future integration; the integration itself is absent. |
| `missing` | No product implementation was found. |

Three further labels are kept separate:

- **Implemented** — present in this repository.
- **Tested** — covered by automated tests in this repository.
- **Production-validated** — evidence that independent operators ran the capability in a real deployment. **Nothing in this repository is production-validated.** `pyproject.toml` classifies the package as `Development Status :: 3 - Alpha`. Challenge reviews in `docs/reviews/` are internal adversarial reviews of this codebase. GitHub Releases `v0.4.5` through `v0.11.0` exist. The README states that FlowTroupe does not claim customer logos or benchmarks. No external-operator validation artifacts were found.

Ed25519, SHA-256, and RBAC are standard primitives. They are not unique intellectual property. The product-specific combination is fail-closed gating of *wrapped* agent actions, human-only approval bound to a content hash, sticky taint, and a signed hash-chained ledger.

## Inspection method

Files read included `README.md`, `CHANGELOG.md`, `pyproject.toml`, `SECURITY.md`, `docs/permission-templates-and-dry-run.md`, `docs/reviews/REVIEW-v0.6.0.md` through `REVIEW-v0.11.0.md`, every module under `flowtroupe/`, and the test files under `tests/`. PR #50 was inspected from `origin/cursor/v012-quickstart-6f11`.

No new performance numbers were measured for this audit. Where a prior document reports a timing, that document and its method are cited. Unknowns are marked.

## Summary table

| Capability | Status | Implemented | Tested | Production-validated |
| --- | --- | --- | --- | --- |
| Ed25519 per-principal identity | implemented+tested | Yes | Yes | No |
| Human-only RBAC and approvals | implemented+tested | Yes | Yes | No |
| SHA-256 hash-chained ledger | implemented+tested | Yes | Yes | No |
| SQLite storage | implemented+tested | Yes | Yes | No |
| PostgreSQL storage | implemented+tested | Yes | Yes (CI Postgres service) | No |
| Content-hash-bound authorization | implemented+tested | Yes | Yes | No |
| Atomic execution claims | partial | Partial | Partial | No |
| Agent handoff tracking | implemented+tested | Yes | Yes | No |
| Sticky taint tracking | implemented+tested | Yes | Yes | No |
| LangGraph / LangChain adapters | implemented+tested | Yes | Yes | No |
| CrewAI adapters | implemented+tested | Yes | Yes | No |
| AutoGen adapter | implemented+tested | Yes | Yes | No |
| OpenAI Agents SDK adapters | implemented+tested | Yes | Yes | No |
| Claude Code hooks | implemented+tested | Yes | Yes | No |
| MCP agent and admin servers | implemented+tested | Yes | Yes | No |
| A2A 1.0 HTTP adapter | implemented+tested | Yes | Yes | No |
| OpenTelemetry export | implemented+tested | Yes | Yes | No |
| OCSF SIEM export | implemented+tested | Yes | Yes | No |
| HTML audit reports | implemented+tested | Yes | Yes | No |
| PDF audit reports | implemented+tested | Yes (optional extra) | Yes | No |
| Permission templates | implemented+tested | Yes | Yes | No |
| Policy shadow mode | implemented+tested | Yes | Yes | No |
| Policy dry-run | implemented+tested | Yes | Yes | No |
| Mobile human approval | implemented+tested | Yes | Yes | No |
| Signed checkpoints with optional external file | implemented+tested | Directory backend publishes signed checkpoints outside the DB | Yes | No |
| External checkpoint anchoring backends | partial | Directory backend implemented; S3/GCS/Azure/TSA defined, not implemented | Yes, for directory | No |
| Standalone offline verifier | implemented | `flowtroupe-verify` checks `flowtroupe-audit-v1` without the DB; live `flowtroupe verify` still needs the DB | Yes | No |
| Trusted / independent timestamps | implemented+tested, optional, off by default | RFC 3161 tokens on checkpoints, audit packages, and optional Merkle event batches. `flowtroupe-verify --strict` requires timestamp, signed manifest, revocation check, and event timestamps together | Yes | No |
| Enforcement coverage subsystem | missing at audit baseline; first slice later implemented+tested | Inventory, reports, dashboard | Yes, after the coverage slice | No |
| Deep causal lineage graph | partial | Task tree + sticky taint | Yes, for current taint | No |
| Enterprise SSO / SCIM / KMS / multi-tenancy | missing | No | No | No |
| v0.12 one-line install / quickstart | implemented+tested on open PR #50 | On PR branch only | Yes, on PR branch | No |

## Claimed capabilities

### Ed25519 per-principal identity

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- `flowtroupe/auth.py`: `SigningKey`, `SignatureEnvelope`, `verify_envelope`, `verify_raw_signature`. Public keys are `ed25519:<base64>`. Private keys save as PKCS#8 PEM with mode `0o600` and refuse symlinks.
- `flowtroupe/ledger.py`: `_authenticate_actor` requires a registered principal whose public key matches the signing key.
- `flowtroupe/users.py`: console users store Ed25519 private keys encrypted at rest with `scrypt` → AES-256-GCM; keys unlock in memory.
- Tests: `tests/test_security_review_regressions.py::test_critical_2_ed25519_auth_and_mcp_surface_separation`, `tests/test_security_review_regressions_v031.py::test_medium3_all_writes_signed`, `tests/test_security_review_regressions_v031.py::test_low5_signing_key_save_refuses_symlink`, `tests/test_v060_multi_user.py::test_password_policy_and_encrypted_keys_at_rest`.

**Known limits**

- Agent and CLI keys are unencrypted PEM files. Protection is filesystem mode, not a KMS or HSM.
- There is no general key-rotation history. Admin password reset rotates the console principal (`user_<name>_v2`, …) as tested by `tests/test_v060_review_fixes.py::test_password_reset_revokes_api_tokens_and_rotates_principal`.
- A stolen private key can sign as that principal until the registered public key is replaced. Replacement of agent keys is not a first-class rotation workflow.

### Human-only RBAC and approval workflows

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- `flowtroupe/policy.py`: only agent (or unknown) actors require approval. Humans, automation/CI, and system actors are ungated.
- `flowtroupe/ledger.py`: `record_approval` requires `require_human=True`. Approvals bind `content_hash`. Status must be `awaiting_approval`.
- `flowtroupe/users.py`: roles `admin`, `approver`, `operator`, `viewer` with `ROLE_ALLOWED_OPS`.
- `flowtroupe/ui_ops.py`: `HumanOps` is shared by the console and Admin MCP; writes fail closed after `verify_chain`.
- Tests: `tests/test_permissions.py::test_only_registered_human_can_grant_or_revoke`, `tests/test_approval_gate.py::test_block_mode_enforces_human_approval_and_content_hash`, `tests/test_v060_multi_user.py::test_rbac_role_x_route_matrix_and_per_user_signatures`, `tests/test_v050_human_ui.py::test_all_human_operations_are_signed_by_human`.

**Known limits**

- Agents cannot log in or self-approve. A malicious *human* approver can still approve a harmful action. There is no dual-control / four-eyes requirement.
- `Policy.allowed_approvers` is optional. If unset, any registered human may approve at the ledger layer; console RBAC still requires the `approver` or `admin` role.
- CLI `flowtroupe approve` / `reject` and `ledger.record_approval` verify the chain and halt on tamper when `fail_closed_on_tamper` is set, matching Console and Admin MCP `HumanOps`.
- Humans and CI/automation execute without the approval gate by design (`tests/test_permissions.py::test_humans_and_ci_are_not_gated_without_permissions`).

### SHA-256 hash-chained execution ledger

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- `flowtroupe/storage.py`: `append_event` chains `prev_hash` → `event_hash`; every event is Ed25519-signed; `EVENT_ALLOWED_SIGNER_KINDS` is default-deny for unknown event types.
- SQLite triggers forbid `UPDATE`/`DELETE` on `events`, `checkpoints`, and `user_audit_log`.
- `verify_chain` recomputes hashes, checks signatures, signer kind, tail truncation via `sqlite_sequence`, stored checkpoints, optional external checkpoint, and reconciles materialized tables against the event log.
- Tests: `tests/test_ledger_core.py::test_hash_chain_verification_and_tamper_detection`, `tests/test_ledger_integrity.py::test_any_field_modification_is_detected`, `tests/test_ledger_integrity.py::test_deleted_middle_event_and_reordered_chain_detected`, `tests/test_ledger_integrity.py::test_tail_truncation_detected_by_sqlite_sequence_and_checkpoint`, `tests/test_security_review_regressions.py::test_high_4_materialized_table_tampering_detected_by_verify_chain`, `tests/test_v043_choke_point_and_invariants.py::test_every_codebase_event_type_has_explicit_signer_policy`.

**Known limits**

- Append-only triggers stop ordinary SQL mutation. A database administrator can drop triggers, rewrite rows, and reset `sqlite_sequence`. Local verification then depends on an *externally stored* checkpoint (`tests/test_security_review_regressions_v031.py::test_low4_external_checkpoint_detects_truncation_even_when_sqlite_sequence_reset`).
- Restoring a complete earlier database snapshot, including matching sequence values and in-database checkpoints, produces a locally consistent chain. Without an external anchor, that rollback is undetectable.
- A local directory backend can publish signed checkpoints outside the database rollback domain. That directory is not WORM storage. S3 Object Lock, GCS retention, Azure immutable blob, and the `rfc3161_tsa` anchor backend are defined and not implemented. Optional RFC 3161 timestamping is a separate client.
- In-database checkpoints still live in the same database as the events they attest. Rollback detection requires an external or anchored checkpoint.

### SQLite and PostgreSQL storage

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- `flowtroupe/storage.py` (`SQLiteStorage`), `flowtroupe/postgres_storage.py` (`PostgresStorage`, optional extra `flowtroupe[postgres]`).
- PostgreSQL uses `pg_advisory_xact_lock` and append-only / `TRUNCATE` triggers.
- `RunLedger` selects the backend from a `postgresql://` / `postgres://` DSN.
- Tests: `tests/test_v050_postgres_and_tamper.py::test_postgres_real_multiprocess_concurrency_and_tamper`, `tests/test_v050_review_fixes.py::test_postgres_checkpoints_append_only_and_truncate_blocked`, `tests/test_v060_multi_user.py::test_postgres_multi_user_accounts_sessions_and_tokens`, `tests/test_v090_review_fixes.py::test_cached_verify_detects_postgres_tamper_after_warmup`. CI starts Postgres 17 (`.github/workflows/ci.yml`).

**Known limits**

- SQLite writes serialize on a process lock plus `BEGIN IMMEDIATE`. PostgreSQL serializes hash-chain appends on one advisory lock key (`DEFAULT_PG_LOCK_KEY`). Throughput under concurrent writers was not measured in this audit.
- There is no multi-tenant schema, row-level isolation, or per-tenant key hierarchy.
- Schema evolution is additive `ALTER TABLE` / `CREATE TABLE IF NOT EXISTS` (`tests/test_ledger_integrity.py::test_legacy_database_without_new_columns_is_migrated`). There is no ledger format version field on events.

### Content-hash-bound authorization

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- `flowtroupe/models.py`: `compute_action_hash` covers `action_type`, `target`, and `content` with type-tagged canonical JSON.
- `record_approval` rejects a mismatched `content_hash`. `execute_action` recomputes the hash from `actions.content_json` and fails on mismatch.
- Draft updates that change content invalidate prior approvals (`action.content_updated` / `approval_invalidated`).
- Tests: `tests/test_approval_gate.py::test_block_mode_enforces_human_approval_and_content_hash`, `tests/test_security_review_regressions.py::test_high_1_toctou_target_swap_invalidates_hash_and_blocks_approval`, `tests/test_security_review_regressions.py::test_medium_3_content_hash_no_str_dict_collision`, `tests/test_ledger_integrity.py::test_content_hash_is_deterministic_and_distinguishes_values`.

**Known limits**

- Binding holds only for actions that go through `register_action_draft` / `execute_action`. An unwrapped tool can send a different payload with no hash check.
- Adapter gating hashes the tool name and input *as presented to the wrapper*. If the wrapper is skipped, or if a tool mutates arguments after the gate, the ledger hash does not cover the live side effect.
- `actions.content_json` stores the raw payload so the hash can be rebound. Operators who can read the database file can read those payloads. Events store hashes. This residual is recorded in `docs/reviews/REVIEW-v0.11.0.md`.

### Atomic execution claims

**Status:** partial. **Production-validated:** no.

**Evidence**

- `execute_action` is `@_serialized_write` and rejects terminal statuses (`executed`, `rejected`, `cancelled`, `failed`).
- Outbound helpers claim the action with `execute_action` *before* SMTP/X I/O (`flowtroupe/outbound.py`). Test: `tests/test_v080_review_fixes.py::test_concurrent_send_email_cannot_double_send`.
- Adapter `gate_tool_call` calls `execute_action` *before* the tool body (`flowtroupe/adapters/base.py`, `flowtroupe/adapters/wrap.py`). Test: `tests/test_v011_framework_adapters.py::test_json_safe_and_gate_reuse_pending_approved_denied`.

**Known limits**

- `execute_action` records a ledger transition. It does not perform the external side effect. MCP `ledger_execute_action` likewise only records (`flowtroupe/mcp_server.py`). A caller can mark an action executed and never perform it, or perform a side effect and never call `execute_action`.
- Adapter claim-before-I/O prevents a second wrapped call of the same action, but a crash after `execute_action` and before the tool runs leaves the ledger saying `executed` with no tool result.
- If the tool succeeds and `record_tool_result` fails, `invoke_gated` raises `ApprovalRequiredError` after the side effect already happened.
- Concurrent double-execution is tested for the email helper, not as a general adapter certification suite.
- Unwrapped paths have no claim at all.

### Agent handoff tracking

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- `assign_task` authenticates the actor, forces `from_principal_id` to the authenticated principal (unless an internal verified id is supplied), writes a handoff, and deduplicates on `(goal_id, to_principal_id, idempotency_key)`.
- File handoff watcher binds identity to directory or `agent_id__` filename (`flowtroupe/handoff_watch.py`).
- Tests: `tests/test_ledger_core.py::test_idempotent_task_assignment_and_dedup`, `tests/test_v080_notifications_and_dogfood.py::test_file_handoff_watcher_records_hash_and_taint`, `tests/test_v080_review_fixes.py::test_handoff_watcher_blocks_impersonation_symlinks_and_oversize`, `tests/test_security_review_regressions_v032.py::test_dev1_low3_cross_agent_cannot_edit_cancel_or_fail_another_agents_action`.

**Known limits**

- Handoffs that never call FlowTroupe are invisible.
- A2A and MCP handoffs are recorded only when those adapters are the transport.
- File-handoff identity is path-based. Anyone who can write the watched directory as that agent path can emit a signed step only if they also hold that agent's key; the watcher loads the declared agent's key from config. Compromise of the watcher's key files is equivalent to agent impersonation.

### Sticky taint tracking

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- `flowtroupe/taint.py`: `TaintEngine` is the shared write/eval choke point. Taint is sticky across principal session, task ancestors, memory heads, and explicit sources. Source id lists stored on rows are bounded (`MAX_TAINT_SUMMARY_IDS = 16`); a SHA-256 summary covers the full ordered set.
- Agents cannot mark inputs trusted (`record_input`).
- Tests: `tests/test_v030_security_and_provenance.py::test_taint_tracking_and_require_untainted_permission_gate`, `tests/test_v042_principal_taint_and_default_deny.py::test_high1_principal_taint_propagates_across_sibling_tasks_and_handoffs`, `tests/test_v044_single_gate_and_deep_taint.py::test_high1_depth_100_tainted_handoff_no_limit_bypass`, `tests/test_v041_structural_hardening.py::test_v041_high1_late_untrusted_input_and_tainted_memory_read_blocked_at_execute`, `tests/test_v042_principal_taint_and_default_deny.py::test_low2_approval_invalidated_when_taint_changes_after_approval`.

**Known limits**

- Taint is a boolean plus source ids. It is scope- and session-based, not a proof that a particular untrusted string changed model reasoning.
- Recording untrusted input is voluntary unless an adapter is configured with `taint_tool_outputs` or `untrusted_tools`. Default adapter config does not taint tool outputs.
- There is no confidence model distinguishing direct data-flow, inherited scope taint, and unverified semantic influence.
- Forensic query by input / agent / time range is not a first-class API. `get_causal_chain` walks the task parent tree.

### LangGraph / LangChain, CrewAI, AutoGen, OpenAI Agents SDK adapters

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- Modules: `flowtroupe/adapters/langgraph.py`, `crewai.py`, `autogen.py`, `openai_agents.py`, shared `base.py` and `wrap.py`.
- Optional extras in `pyproject.toml`. Core import does not require the frameworks (`tests/test_v011_framework_adapters.py::test_core_import_does_not_require_framework_packages`).
- Default gating is fail-closed for every tool unless listed in `read_only_tools`. Unknown tool names are gated.
- Tests: `tests/test_v011_framework_adapters.py` (including real-package integration tests), `tests/test_v050_framework_adapters.py`, `tests/test_v050_review_fixes.py::test_adapter_default_gates_unlisted_and_missing_tool_names`, `tests/test_v011_framework_adapters.py::test_nested_wrap_gates_inner_side_effect_tool`. CI job `test-adapters` installs extras on Python 3.12.

**Known limits** (also listed as residual Low risk in `docs/reviews/REVIEW-v0.11.0.md`)

- Enforcement exists only if the application uses the documented wrap/hook path.
- CrewAI `BaseTool.run` does not fire `PRE_TOOL_CALL`. Direct `run` needs `wrap_crewai_tools`.
- LangChain async callback errors can be swallowed by langchain-core; the documented gate is `wrap_langchain_tools`.
- OpenAI Agents `RunHooks.on_tool_start` is not the documented gate; `wrap_openai_function_tools` is.
- An explicit `side_effect_tools` list narrows gating to those names (unknown names remain gated).
- Nested wrap skips the gate only for the same tool name already on the stack.
- There is no inventory of which tools in a process are wrapped versus unwrapped.

### Claude Code hooks

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- `flowtroupe/adapters/claude_code.py`, CLI `flowtroupe claude-hook`, snippet in `examples/claude_code/settings.json` with `onFailure: "block"`.
- `Read`, `Glob`, and `Grep` are treated as read-only. Other tools go through the gate. PreToolUse deny exits 2.
- Tests: `tests/test_v011_framework_adapters.py::test_claude_code_hook_pending_allow_deny_post_and_fail_closed`, `tests/test_v011_framework_adapters.py::test_claude_hook_camelcase_pretooluse_deny_exits_2`.

**Known limits**

- Hooks apply only when the operator installs the settings and environment variables. Claude Code can run without them.
- The hook trusts the JSON event on stdin, including tool name and input. A compromised Claude Code process can omit the hook or lie about the tool if hooks are not enforced by the runtime.
- `Bash` and other side-effecting tools are gated only when the hook actually runs.

### MCP and A2A integrations

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- Agent MCP: `flowtroupe-mcp`, 23 tools, bound to one principal key. Admin MCP: `flowtroupe-admin-mcp`, 14 tools at the audit baseline, human key, `HumanOps`. Surfaces are separated. The later coverage slice added four Admin MCP tools (`admin_list_coverage`, `admin_coverage_report`, `admin_register_coverage_item`, `admin_assert_coverage`), bringing Admin MCP to 18 tools.
- A2A 1.0: `flowtroupe/a2a.py`, Ed25519 or bearer auth, body cap, timestamp window, nonce replay cache.
- Tests: `tests/test_mcp_and_cli.py::test_mcp_tool_catalog_and_annotations`, `tests/test_security_review_regressions.py::test_critical_2_ed25519_auth_and_mcp_surface_separation`, `tests/test_security_review_regressions.py::test_high_6_a2a_server_auth_body_cap_and_malformed_json`, `tests/test_security_review_regressions_v031.py::test_medium1_and_low1_a2a_replay_and_non_ascii_bearer`, `tests/test_a2a_and_otlp_push.py::test_a2a_http_server_and_client_traceparent_and_states`.

**Known limits**

- MCP is a ledger API. `ledger_execute_action` does not invoke the external tool. An agent that holds its key can skip MCP and call tools directly.
- Agent MCP can register drafts and request execution records; it cannot approve.
- A2A nonce cache is in-process memory. Restart clears it; timestamp window still applies.
- MCP stdio trusts the process environment (`FLOWTROUPE_PRINCIPAL_ID`, `FLOWTROUPE_KEY_FILE`). Key-file theft is principal theft.

### OpenTelemetry and OCSF exports

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- `flowtroupe/otel.py`, `flowtroupe/siem.py`. OTLP push is limited to http/https; MCP push uses an operator-configured endpoint.
- Default SIEM export uses a structural allowlist and redacts secrets.
- Tests: `tests/test_integrations_and_otel.py::test_otel_traceparent_and_otlp_export`, `tests/test_security_review_regressions.py::test_high_5_otlp_rejects_non_http_schemes`, `tests/test_v030_security_and_provenance.py::test_siem_ocsf_export_incident_timeline_mcp_and_cli`, `tests/test_security_review_regressions_v033.py::test_final_high3_credential_ref_rejects_all_12_secret_formats`, `tests/test_security_review_regressions_v033.py::test_final_medium1_siem_export_redacts_url_queries_userinfo_and_receipt_secrets`, `tests/test_a2a_and_otlp_push.py::test_otlp_http_push_retries_and_redacts_secrets`.

**Known limits**

- These are exports, not an observability product. They do not prove enforcement.
- `include_raw` can widen exported fields; default is redacted.
- OTLP optional extra is not required for core.

### HTML/PDF audit reports

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- `flowtroupe/export_run.py`, CLI `flowtroupe export --format html|pdf`. PDF needs `flowtroupe[pdf]` (`reportlab>=5.1.3`).
- HTML is escaped; CSP is restrictive; SVG with active content is omitted; targets are host-only redacted.
- Tests: `tests/test_v070_metrics_export_mcp_demo.py::test_html_export_escapes_content_and_includes_audit_sections`, `tests/test_v070_metrics_export_mcp_demo.py::test_pdf_export_fallback_and_optional_success`, `tests/test_v070_review_fixes.py::test_export_redacts_url_credentials_query_and_secret_targets`.

**Known limits**

- HTML/PDF reports are human-readable views. They are not a substitute for `flowtroupe-audit-v1`.
- `flowtroupe audit export` writes a package that `flowtroupe-verify` can check without the live database. Event `payload_json` is exported as stored.
- Export includes a chain-verification result from the running library, which an auditor who distrusts the application should re-verify with the standalone verifier.

### Policy templates, shadow mode, and policy dry-run

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- `flowtroupe/permission_templates.py`, `flowtroupe/policy_dry_run.py`, `Policy.mode` shadow vs enforce.
- Templates grant on the existing permission model. Finance template uses a fictional 100 USD default, documented as not measured usage.
- Dry-run evaluates a candidate without replacing `ledger.policy` (fixed after the v0.11.0 review).
- Tests: `tests/test_v011_templates_and_dry_run.py` including `test_dry_run_shadow_candidate_does_not_replace_live_policy`, `test_shadow_mode_logs_without_blocking`, `test_dry_run_fails_closed_after_tamper`, `test_ci_is_not_blocked_by_templates_or_shadow`.

**Known limits**

- Shadow mode does not block. It is an explicit operator choice.
- Dry-run classifies recorded actions only. Unrecorded side effects never appear.
- Templates are starting grants, not a second policy language.

### Mobile human approval interface

**Status:** implemented+tested. **Production-validated:** no.

**Evidence**

- `flowtroupe/mobile_approval.py`, `flowtroupe/ui_mobile.py`, route `/m/approve`.
- Open tokens are hashed, single-use, bound to `action_id` and approver, default TTL 15 minutes, and never approve by themselves.
- Decide requires a signed-in approver session, unlocked key, CSRF, and matching payload hash.
- Tests: `tests/test_v010_mobile_approval.py` (all cases), including `test_get_link_never_approves_and_open_token_only_views`, `test_decide_requires_csrf_unlock_role_and_matching_hash`, `test_mobile_view_and_decide_fail_closed_on_tamper`.

**Known limits**

- Notification channels are stdout, SMTP, and generic signed webhooks. Slack and Teams native apps are absent.
- A stolen approver session plus unlocked key can approve. Mobile UI does not add a second factor.

## Evidence and verification capabilities beyond the claim list

### Signed checkpoints

**Status:** partial.

**Evidence:** `RunLedger.create_checkpoint` (human-only), CLI `flowtroupe checkpoint --out`, `verify_chain(anchor_checkpoint=...)`, Admin MCP `admin_create_checkpoint` / `admin_verify_ledger`. Tests: `tests/test_security_review_regressions.py::test_high_4_triggers_and_checkpoint_tail_truncation`, `tests/test_security_review_regressions_v031.py::test_low3_agent_signed_checkpoint_rejected`, `tests/test_security_review_regressions_v031.py::test_low4_external_checkpoint_detects_truncation_even_when_sqlite_sequence_reset`, `tests/test_mcp_and_cli.py::test_cli_demo_and_verify`.

**Limits:** the implemented backend is a local directory, not WORM storage. S3 Object Lock, GCS retention, Azure immutable blob, and the `rfc3161_tsa` anchor backend are defined and not implemented. Directory records include public-key history so signer identity is not taken only from a possibly rolled-back ledger. When timestamping is configured, the directory record can carry the checkpoint's RFC 3161 token.

### `flowtroupe verify`

**Status:** partial as an offline verifier.

The CLI verifies a live database and optionally a checkpoint file, prints JSON, and exits non-zero on failure. Separately, `flowtroupe audit export` writes a `flowtroupe-audit-v1` package and `flowtroupe-verify` / `tools/flowtroupe_audit_verify.py` check that package without the ledger database. The auditor still trusts the verifier source they run.

### BoxRouter execution import

**Status:** implemented+tested as an import, not as a gateway.

`import_boxrouter_execution` records an external sandbox record and can set `egress_blocked` from imported fields (`tests/test_integrations_and_otel.py::test_boxrouter_import_and_egress_detection`). FlowTroupe does not itself enforce network egress.

## PR #50 (v0.12.0 one-line install / quickstart)

**State at audit time:** open, not merged. Head `a99ca30` (`Fix macOS console bind delay and Windows quickstart permissions`). Base `main` `711e8f4`. GitHub reported `mergeable: true` and `mergeable_state: unstable`.

**What it adds (from the PR diff, not from `main`):** `flowtroupe quickstart`, `docs/quickstart.md`, `site/install.sh` / `install.ps1` with SHA-256 files, GHCR workflow on `v*` tags, tests in `tests/test_v012_quickstart.py`. Package version on the PR branch is `0.12.0`.

**Security notes from the PR changelog:** symlink home refused; keys `0600` in a `0700` directory; admin password printed once; MCP client configs written only with `--install-mcp`. The later head commit adds Windows-safe permission helpers and skips reverse DNS on console bind.

**Relation to this audit:** PR #50 is distribution and first-run UX. It does not add enforcement coverage, external anchoring, an offline verifier, causal lineage, or enterprise identity. Capability statuses above remain those of `main` 0.11.0 unless PR #50 later lands.

The PR changelog reports three first `flowtroupe quickstart` runs on one development Linux VM reaching a healthy console in 0.48, 0.60, and 0.74 seconds after the package was already installed, with CLI-reported console-ready times of 0.29 to 0.36 seconds. Those are PR-author measurements, not re-measured here.

## Capabilities that are missing

These are absent from product code on `main`:

- Optional outbound execution gateway / egress proxy
- Detection of side effects that never enter FlowTroupe (unwrapped sockets, subprocesses, vendor SDKs)
- S3 Object Lock, GCS retention, Azure immutable blob, and RFC 3161 TSA anchoring backends
- Retention lock, write-once archival, and archival signing-key history
- Persistent causal graph with direct / inherited / unverified influence and confidence
- OIDC, SAML, SCIM
- KMS/HSM key backends
- Credential broker (beyond recording a `credential_ref`)
- Agent fleet inventory
- Multi-tenant isolation
- Native Slack / Teams approval apps
- Published performance benchmarks
- Adapter certification suite
- Stable versioned authorization API of the form principal / action / target / payload fingerprint / provenance / decision / approval / receipt / evidence ref

## What this audit does not claim

- No capability is production-validated by external users.
- Passing unit tests is not a proof of universal enforcement.
- Internal challenge-review PASS verdicts apply to the reviewed commit and the findings those reviews listed. They do not certify the target architecture in the owner's product direction.
