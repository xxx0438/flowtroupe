# FlowTroupe threat model

**Subject:** FlowTroupe (AGPL-3.0-only AND Apache-2.0, see [LICENSING.md](../../LICENSING.md); Copyright (C) 2027 Yizhi Liu)  
**Baseline:** `main` at `711e8f4` (package `0.11.0`)  
**Date:** 2027-01-01 (UTC)

This threat model covers the current implementation. It does not assume universal enforcement. FlowTroupe gates and records actions that pass through its ledger APIs, framework wrappers, Claude Code hooks, MCP/A2A adapters, and outbound helpers. Side effects that never enter those paths are outside the enforcement boundary.

Ed25519, SHA-256, TLS, and RBAC are standard controls. Residual risk is judged against the product questions: who authorized the action, whether the executed payload matched the authorization, and whether an independent party can verify the chain afterward.

Severity uses impact on those three questions:

| Severity | Meaning |
| --- | --- |
| Critical | An attacker can cause an external side effect that FlowTroupe cannot prevent or later prove was unauthorized, on a path operators are likely to believe is governed. |
| High | Authorization, identity, or evidence can be defeated under realistic operator assumptions. |
| Medium | Defense in depth is incomplete; exploitation needs a further precondition. |
| Low | Limited impact or already constrained by fail-closed defaults. |

## Assets

- Human and agent Ed25519 private keys
- Console passwords, sessions, and `ftk_` API tokens
- Action payloads in `actions.content_json`
- Permission grants and approval records
- Hash-chained events and checkpoints
- Notification webhook HMAC secrets and SMTP credentials (environment variables)
- The integrity of the claim "this side effect was authorized"

## Trust boundaries

1. Agent runtime process versus FlowTroupe library / MCP / hooks
2. Wrapped tool versus unwrapped tool or raw network I/O
3. Human console versus agent MCP
4. Ledger database versus operator / DBA with file or SQL admin rights
5. Same-database checkpoints versus independently stored checkpoints
6. Application clock versus an optional RFC 3161 timestamp authority. Timestamping is off until `timestamping.tsa_urls` is set. A token is trusted only after offline verification against a certificate the auditor chose. Revocation is checked only when the auditor supplies a CRL or opts into a fetch. An optional manifest signature binds the exported hashes to an operator key the auditor chooses to trust

## Threat catalog

### 1. Malicious agent

**Attack surface:** Agent signing key, MCP agent tools, framework adapters, `flowtroupe record`, A2A client.

**Preconditions:** The attacker controls an agent process or its key. The agent is registered.

**Scenario:** The agent drafts an out-of-scope payment, tries to self-approve, or executes without approval.

**Existing mitigation:** Approvals and grants require a human principal (`record_approval`, `grant_permission` with `require_human=True`). Agent MCP has no approve/grant tools (`flowtroupe/mcp_server.py` surface split). `execute_action` blocks unapproved agent actions in `gate_mode: block` unless a matching permission exists. Tests: `tests/test_permissions.py::test_agent_without_permission_is_blocked`, `tests/test_security_review_regressions.py::test_critical_2_ed25519_auth_and_mcp_surface_separation`, `tests/test_approval_gate.py::test_block_mode_enforces_human_approval_and_content_hash`.

**Remaining risk:** High on unwrapped paths. A malicious agent that never calls FlowTroupe can still invoke tools. Inside wrapped paths, a matching human permission allows execution without a per-action approval. Shadow mode and `record_only` do not block.

**Test coverage:** Strong for ledger and adapter wrap paths. Supported wrap, hook, MCP, A2A, and helper paths are covered by `tests/test_enforcement_coverage.py`. An unwrapped tool call that never enters FlowTroupe is still invisible.

**Planned mitigation:** Optional execution proxy. Coverage inventory and supported-path bypass tests are the first slice; they do not close unwrapped I/O.

### 2. Compromised agent runtime

**Attack surface:** LangGraph/CrewAI/AutoGen/OpenAI/Claude Code process memory, tool registry, hook configuration.

**Preconditions:** Attacker has code execution in the agent runtime, or can edit which tools are registered.

**Scenario:** The runtime calls the original unwrapped tool, disables Claude Code hooks, or replaces a wrapped tool object with the original.

**Existing mitigation:** Wrappers fail closed on gate errors (`invoke_gated`). Claude Code snippet sets `onFailure: "block"` and deny exits 2. CrewAI context manager fails closed without propagated context (`tests/test_v060_tech_debt.py::test_crewai_cross_thread_propagation_and_fail_closed_without_context`).

**Remaining risk:** Critical. FlowTroupe is in-process or hook-based. A compromised runtime can bypass in-process wrappers. There is no OS-level or network-level enforcement.

**Test coverage:** Adapter tests assume the wrapper remains installed. No runtime-compromise test.

**Planned mitigation:** Document the trust assumption honestly; optional outbound gateway so side effects require a receipt; coverage report that marks hook/wrapper deployments as partially governed.

### 3. Compromised framework adapter

**Attack surface:** `flowtroupe.adapters.*`, operator-supplied wrap configuration, `read_only_tools`, `side_effect_tools`.

**Preconditions:** Attacker can change adapter configuration, monkeypatch the wrapper, or rely on a framework path the adapter does not cover.

**Scenario:** Mark `send_email` as `read_only_tools`; call CrewAI `BaseTool.run` without wrap; use LangChain async callbacks only.

**Existing mitigation:** Default is gate-all except explicit read-only names. Unknown names are gated. Nested wrap of a different inner tool still gates (`test_nested_wrap_gates_inner_side_effect_tool`). Challenge review `docs/reviews/REVIEW-v0.11.0.md` records remaining adapter residuals.

**Remaining risk:** High. Misconfiguration or an uncovered framework entry point is an ungoverned path. Adapter code is trusted computing base.

**Test coverage:** Good for documented wrap paths. Residual framework paths are documented, not closed.

**Planned mitigation:** Standardized adapter interface; certification suite per framework entry point; coverage inventory of wrapped versus unwrapped tools.

### 4. Malicious human approver

**Attack surface:** Console, mobile approval, CLI `approve`, Admin MCP `admin_record_approval`.

**Preconditions:** Attacker has an approver or admin account and an unlocked signing key.

**Scenario:** Approver signs a harmful payment that policy escalated.

**Existing mitigation:** Approval is attributable: Ed25519 signature, human-only, optional `allowed_approvers`, content-hash bind, RBAC. Last admin cannot be removed. Tests: `tests/test_security_review_regressions.py::test_high_2_unregistered_approver_is_rejected`, `tests/test_v010_mobile_approval.py::test_decide_requires_csrf_unlock_role_and_matching_hash`.

**Remaining risk:** High for insider abuse. FlowTroupe provides accountability, not prevention of a willing authorized human. There is no dual control, amount-based second approver, or hardware-backed human key.

**Test coverage:** Authorization of *who may approve* is tested. Malicious-but-authorized approval is an accepted residual.

**Planned mitigation:** Optional dual control; SSO-bound identity; KMS-backed human keys; keep evidence strong enough that the approval is undeniable.

### 5. Stolen signing key

**Attack surface:** Agent PEM files, human CLI PEM files, unlocked console keys in server memory, MCP environment key files.

**Preconditions:** Attacker reads a `0600` key file, dumps process memory, or steals a backup.

**Scenario:** Attacker signs drafts, handoffs, or (with a human key) approvals as the victim.

**Existing mitigation:** Key files refuse symlinks; init creates `0700` key directories; console keys are encrypted at rest and evicted on logout/disable/reset (`tests/test_v060_review_fixes.py::test_logout_disable_and_reset_evict_unlocked_keys`). Password reset rotates the console principal and revokes tokens.

**Remaining risk:** High. Agent keys are long-lived unencrypted PEMs. There is no HSM, no short-lived workload identity, and no automatic agent-key rotation. Theft equals impersonation until the registered public key changes.

**Test coverage:** File-mode and symlink tests exist. Theft-and-impersonate is inherent if the key is copied.

**Planned mitigation:** KMS/HSM backends; key rotation with historical verification; credential broker so agents never hold long-lived tool credentials.

### 6. Compromised admin account

**Attack surface:** Console admin role, Admin MCP human key, CLI with admin key, database file access if the admin is also the host operator.

**Preconditions:** Attacker authenticates as admin or holds the admin signing key.

**Scenario:** Grant broad agent permissions, clear taint, roll back memory, disable other users, or (with DB access) attempt ledger rewrite.

**Existing mitigation:** Admin actions are signed human events. User-management writes fail closed on tamper. Last admin cannot be disabled. Permission grants are human-only and reconciled by `verify_chain`. Tests: `tests/test_v060_review_fixes.py::test_last_admin_cannot_be_disabled_or_demoted`, `tests/test_v060_review_fixes.py::test_user_writes_fail_closed_on_tamper_and_ops_match_rbac`.

**Remaining risk:** High. A legitimate admin can widen policy. A host admin can attack the database. Signed events make later denial harder only if the verifier still has an untampered copy or an external checkpoint.

**Test coverage:** RBAC and last-admin tests exist. Host-admin DB rewrite is only partly covered (tamper detection, external checkpoint file).

**Planned mitigation:** External anchoring; separation of ledger operator and checkpoint store; optional break-glass audit export.

### 7. Prompt injection

**Attack surface:** Untrusted email, web, tool output, file handoff content, shared memory.

**Preconditions:** Untrusted content is recorded as input, or a wrapped adapter records tool-output provenance (the default). If untrusted content is never recorded, taint does not fire.

**Scenario:** Injected instructions cause an agent to draft an outbound send.

**Existing mitigation:** Untrusted inputs taint the task and principal; tainted actions escalate; `require_untainted` permissions fail; late taint invalidates a prior approval. Wrapped adapter outputs record hash-only provenance by default. Forensic queries label `observed_data_flow`, `inherited`, and `unverified` separately and never claim LLM reasoning influence. Tests: `tests/test_v030_security_and_provenance.py::test_taint_tracking_and_require_untainted_permission_gate`, `tests/test_v041_structural_hardening.py::test_v041_high1_late_untrusted_input_and_tainted_memory_read_blocked_at_execute`, `tests/test_v042_principal_taint_and_default_deny.py::test_low2_approval_invalidated_when_taint_changes_after_approval`, `tests/test_p0_causal_provenance.py`.

**Remaining risk:** High if operators treat taint as complete prompt-injection defense. Recording is not automatic for every model context token. Taint does not prove semantic influence. An agent can omit `record_input` on unwrapped paths. Operators can opt out with `taint_tool_outputs=False` or declare a tool trusted.

**Test coverage:** Strong for recorded provenance, default adapter recording, multi-hop handoff, and fail-closed forensic query. No test that unrecorded context is detected.

**Planned mitigation:** Keep influence labels honest; do not treat context presence as reasoning influence.

### 8. Handoff spoofing

**Attack surface:** `assign_task`, A2A, MCP `ledger_assign_task`, file handoff watcher.

**Preconditions:** Attacker can call assignment APIs or write handoff files.

**Scenario:** Claim a handoff came from another agent; replay an assignment; write a file with another agent's front matter.

**Existing mitigation:** `assign_task` binds `from_principal_id` to the authenticated key. File watcher binds identity to path, refuses front-matter impersonation, symlinks, and oversized files. A2A requires signed requests. Tests: `tests/test_v080_review_fixes.py::test_handoff_watcher_blocks_impersonation_symlinks_and_oversize`, `tests/test_ledger_core.py::test_idempotent_task_assignment_and_dedup`.

**Remaining risk:** Medium. Stolen agent keys still spoof that agent. Handoffs that skip FlowTroupe are invisible. Internal `_verified_principal_id` exists for trusted server paths; misuse of that parameter would be an implementation bug.

**Test coverage:** Good for authenticated mismatch and file impersonation.

**Planned mitigation:** Include handoff signatures in the causal graph; coverage status for untracked handoff channels.

### 9. Credential theft

**Attack surface:** Tool credentials held by the agent runtime; `credential_ref` logging; SMTP/webhook secrets; database payloads.

**Preconditions:** Agent process or DB reader is compromised, or a secret is placed in a forbidden field.

**Scenario:** Agent uses a stolen API key to call a vendor without FlowTroupe; or a secret is written into the ledger.

**Existing mitigation:** `record_credential_use` stores a reference, not the secret; secret-shaped refs are rejected. Notification secrets come from environment variables. Exports redact. Tests: `tests/test_v030_security_and_provenance.py::test_credential_use_logging_rejects_raw_secrets_and_links_to_action`, `tests/test_v041_structural_hardening.py::test_v041_medium1_credential_ref_rejects_new_secret_formats`, `tests/test_v080_notifications_and_dogfood.py::test_config_rejects_inline_secrets_and_unsafe_urls`.

**Remaining risk:** High. FlowTroupe is not a credential broker. Agents typically hold the real tool credentials. Gating is advisory if the agent can call the vendor API directly. `actions.content_json` may contain sensitive payload fields.

**Test coverage:** Logging and redaction are tested. Direct vendor calls with stolen credentials are out of current enforcement.

**Planned mitigation:** Credential broker abstraction; execution proxy that injects credentials only after a valid receipt.

### 10. Replay

**Attack surface:** A2A HTTP, `/v1/record`, approval links, execute of an already executed action, MCP retries.

**Preconditions:** Attacker can resubmit a captured request or retry a tool call.

**Scenario:** Replay an A2A handoff; replay `/v1/record`; reuse an executed `action_id`; reopen a mobile link to approve twice.

**Existing mitigation:** A2A timestamp window and nonce cache. `/v1/record` requires nonce and timestamp and rejects concurrent replay. `execute_action` rejects terminal status. Mobile decide is bound to action id and hash; second decide returns 409. Adapter retries reuse the same pending/approved action for the same payload. Tests: `tests/test_security_review_regressions_v031.py::test_medium1_and_low1_a2a_replay_and_non_ascii_bearer`, `tests/test_v080_review_fixes.py::test_record_http_rejects_replay_rebinding_and_bad_nonce`, `tests/test_v010_mobile_approval.py::test_decide_requires_csrf_unlock_role_and_matching_hash`, `tests/test_security_review_regressions.py::test_medium_2_rejected_cancelled_and_failed_actions_never_execute`.

**Remaining risk:** Medium. A2A nonce cache is in-memory. Ledger execute replay is blocked; unwrapped tool replay is not. Approval of the same hash is one-shot at the action state machine.

**Test coverage:** Good for implemented replay surfaces.

**Planned mitigation:** Persist nonce caches if A2A is multi-process; keep claim-before-I/O on every governed executor.

### 11. TOCTOU

**Attack surface:** Draft edit after approval UI load; payload swap after approval; taint change between approval and execute.

**Preconditions:** Concurrent writer or a second call with the same `action_id` and different arguments.

**Scenario:** Approver sees payload A; agent changes target to B; execute sends B. Or outbound helper is called with swapped recipient after approval.

**Existing mitigation:** Approval requires `awaiting_approval` and matching `content_hash`. Execute recomputes hash from stored content. Outbound helpers require live arguments to match the approved action. Taint change invalidates approval. Mobile page posts the hash it displayed. Tests: `tests/test_security_review_regressions.py::test_high_1_toctou_target_swap_invalidates_hash_and_blocks_approval`, `tests/test_v080_review_fixes.py::test_send_email_and_post_x_reject_payload_swap_after_approval`, `tests/test_v050_human_ui.py::test_taint_change_invalidates_approval_via_ui`.

**Remaining risk:** Medium. Binding covers the stored action, not a tool that ignores the stored payload. Adapter gate hashes wrapper input; if the framework later mutates arguments, the side effect can diverge.

**Test coverage:** Good for ledger and outbound helpers. Framework argument mutation after wrap is not systematically tested.

**Planned mitigation:** Execution proxy that performs I/O from the approved payload only; adapter certification that the invoked arguments equal the hashed payload.

### 12. Concurrent execution

**Attack surface:** Two threads or processes executing the same approved action; concurrent ledger writers.

**Preconditions:** Two workers share an `action_id` or a DSN.

**Scenario:** Double-send email; two hash-chain appends race.

**Existing mitigation:** `@_serialized_write` and SQLite `BEGIN IMMEDIATE`; PostgreSQL advisory lock; terminal-status check; outbound claim before I/O. Tests: `tests/test_hardening_edges.py::test_concurrent_thread_writers_keep_chain_valid`, `tests/test_hardening_edges.py::test_concurrent_duplicate_assignment_across_processes`, `tests/test_v050_postgres_and_tamper.py::test_postgres_real_multiprocess_concurrency_and_tamper`, `tests/test_v080_review_fixes.py::test_concurrent_send_email_cannot_double_send`.

**Remaining risk:** Medium. Adapter `execute_action` before tool I/O serializes the claim, but two different action ids with the same payload can both run if the agent drafts twice. Unwrapped concurrency is ungoverned. Postgres lock contention under load is unmeasured.

**Test coverage:** Good for chain integrity and the email helper. No published throughput benchmark.

**Planned mitigation:** Idempotency keys for side-effect claims; benchmark plan for lock contention.

### 13. Ledger tampering

**Attack surface:** SQLite file, PostgreSQL tables, backups.

**Preconditions:** Attacker can write the database or replace the file. Ordinary SQL `UPDATE`/`DELETE` is blocked by triggers.

**Scenario:** Flip a payload bit; delete a middle event; edit `actions.content_json`; strip signatures.

**Existing mitigation:** Hash chain, mandatory signatures, append-only triggers, table reconciliation, fail-closed execute and HumanOps. Tests: `tests/test_ledger_integrity.py::test_prev_hash_rewrite_detected`, `tests/test_v050_postgres_and_tamper.py::test_fail_closed_halts_execution_on_hash_tamper_and_logs_audit_event`, `tests/test_security_review_regressions_v031.py::test_high1_verify_chain_rejects_unsigned_event_and_post_checkpoint_strip`, `tests/test_v050_console_review.py::test_writes_on_tampered_ledger_fail_closed`.

**Remaining risk:** High against a DB administrator who can drop triggers and re-sign only if they also hold signing keys. Without keys, re-signed history fails verification. With keys, a full rewrite is possible unless an external checkpoint exists. CLI `approve` / `reject` and `record_approval` now verify the chain and halt on tamper when fail-closed is enabled.

**Test coverage:** Strong for detection. Prevention of a privileged rewrite is incomplete without external anchors.

**Planned mitigation:** External anchoring (P0-G). CLI `approve` / `reject` already fail closed on tamper. Offline audit-package export and `flowtroupe-verify` exist; they do not by themselves stop a host administrator from rewriting the live database.

### 14. Database rollback

**Attack surface:** Filesystem snapshot restore, Postgres PITR, copied older `.db` file.

**Preconditions:** Attacker or operator restores an earlier consistent database.

**Scenario:** Remove evidence of an executed action by restoring yesterday's ledger. Local `verify_chain` succeeds.

**Existing mitigation:** Tail truncation is detected if `sqlite_sequence` stays ahead, or if a stored or external checkpoint requires a later head. Test: `tests/test_ledger_integrity.py::test_tail_truncation_detected_by_sqlite_sequence_and_checkpoint`, `tests/test_security_review_regressions_v031.py::test_low4_external_checkpoint_detects_truncation_even_when_sqlite_sequence_reset`.

**Remaining risk:** High for evidence if operators leave anchoring off. A full snapshot rollback that includes sequence values and in-database checkpoints is locally consistent. The directory backend detects rollback when the operator keeps anchors outside the database rollback domain. That directory is not WORM storage.

**Test coverage:** Truncation with sequence reset is tested when an external checkpoint *file* is supplied. Snapshot rollback of the whole DB against an independently retained checkpoint is the same check, but operators must actually keep that file outside the DB.

**Mitigation in this slice:** Directory anchor backend; `flowtroupe verify` reports `rollback` distinctly from `truncation`; `anchoring.required` fails closed on protected execution. WORM/retention backends remain unimplemented.

### 15. Checkpoint compromise

**Attack surface:** `checkpoints` table, exported checkpoint JSON, human checkpoint signer key.

**Preconditions:** Attacker can replace checkpoint rows or the exported file, or steal the human checkpoint key.

**Scenario:** Forge a checkpoint that matches a truncated ledger; or delete later checkpoints.

**Existing mitigation:** Checkpoints are human-signed; agent-signed checkpoints fail verification; checkpoint table is append-only; `verify_chain` checks signature, signer kind, head hash, and event count. Tests: `tests/test_security_review_regressions_v031.py::test_low3_agent_signed_checkpoint_rejected`, `tests/test_security_review_regressions.py::test_high_4_triggers_and_checkpoint_tail_truncation`.

**Remaining risk:** High if anchors stay in the same rollback domain, or if a stolen human key signs a false checkpoint. Directory records carry public-key history. An optional RFC 3161 token can show that the checkpoint signature existed by the TSA `genTime`. It does not stop a later rewrite of an untimestamped ledger, and it does not make the directory write-once.

**Test coverage:** Signature, truncation, rollback, and directory-anchor signer checks exist in `tests/test_p0g_rollback_anchor.py`. RFC 3161 acceptance and rejection cases are in `tests/test_rfc3161_timestamping.py`. Revocation and manifest-signature cases are in `tests/test_revocation_and_manifest.py`.

**Planned mitigation:** WORM/retention backends. Optional RFC 3161 timestamps are implemented and off by default.

### 16. Untrusted plugins

**Attack surface:** Optional framework extras, operator Python code that imports FlowTroupe, webhook receivers, BoxRouter import records.

**Preconditions:** Operator installs extras or runs third-party agent code in-process.

**Scenario:** A malicious LangChain tool ignores the wrapper; a plugin monkeypatches `execute_action`; a BoxRouter record lies about egress.

**Existing mitigation:** Core does not import frameworks until extras are used. BoxRouter import is labeled as imported evidence, not as FlowTroupe enforcement. No plugin entry-point system exists (`importlib` entry points were not found).

**Remaining risk:** Medium. In-process adapters share the interpreter with agent code. Imported sandbox records are only as honest as the importer.

**Test coverage:** Core import isolation is tested. Plugin sandboxing is not applicable because there is no plugin host.

**Planned mitigation:** Keep adapters as explicit wraps; treat imported third-party records as unverified influence; do not add a general plugin runtime.

### 17. External gateway bypass

**Attack surface:** Any network, filesystem, subprocess, or SaaS API reachable from the agent runtime without a FlowTroupe wrap.

**Preconditions:** The agent process can open sockets or spawn processes. This is the default for current deployments.

**Scenario:** Agent uses `requests.post` or an unwrapped MCP tool server to send email. FlowTroupe never sees the call.

**Existing mitigation:** None at the network boundary. Optional BoxRouter import can record that some other system blocked egress. Gated helpers exist only for SMTP email and X post/reply when the caller uses those helpers.

**Remaining risk:** Critical. This is the central enforcement gap. Documentation and architecture must not claim universal enforcement.

**Test coverage:** Supported paths are tested fail-closed. Unwrapped gateway bypass remains unpreventable. Coverage reports state that visibility limit.

**Planned mitigation:** Optional outbound gateway. Coverage inventory, reports, and supported-path tests are implemented; they do not observe packets.

## Cross-cutting notes

- `fail_closed_on_tamper` defaults to true. Setting it false still records `ledger.tamper_detected` but allows execution (`tests/test_v050_postgres_and_tamper.py::test_tamper_response_configurable_fail_open_still_records_audit_event`).
- Humans and CI/automation are ungated. A compromised automation principal is a policy choice, not an agent-gate failure.
- Application timestamps (`occurred_at`, `recorded_at`, checkpoint `created_at`, A2A timestamps) are signed when they are inside signed payloads. They are not independently timestamped. An optional RFC 3161 token timestamps a checkpoint digest or an audit-package digest, not each event clock.
- Prior challenge reviews (`docs/reviews/`) found and fixed specific bugs. Those PASS verdicts do not retire the residual risks above.

## Highest residual risks

1. **Critical** — External side effects can bypass FlowTroupe entirely.
2. **Critical** — Full database rollback is undetectable without an independently stored checkpoint.
3. **High** — Compromised agent runtime can remove in-process wrappers.
4. **High** — Stolen agent keys impersonate the principal; keys are not HSM-backed.
5. **High** — Evidence verification still trusts the FlowTroupe library and the live database.
6. **High** — Taint is incomplete unless provenance is recorded; it is not semantic influence proof. Adapter defaults now record wrapped tool outputs, but unwrapped context remains invisible.
7. **High** — Agents typically hold tool credentials; FlowTroupe does not broker them.
8. **Medium** — `fail_closed_on_tamper` can still be disabled; that remains an explicit operator choice.
9. **Medium** — Adapter claim-before-I/O can record `executed` without a completed side effect.
10. **Medium** — Signed application time can be wrong if the signer is malicious or the clock is wrong. Optional RFC 3161 tokens bound a checkpoint or package digest to a TSA `genTime` when the auditor trusts that TSA. Optional event batches can timestamp a Merkle root and prove that one event hash was in that batch. The mode is off by default. A checkpoint or package token alone still does not timestamp each event. An unsigned manifest can be rewritten after tokens are stripped; `--require-signed-manifest` rejects that rewrite when the operator signed the export.
