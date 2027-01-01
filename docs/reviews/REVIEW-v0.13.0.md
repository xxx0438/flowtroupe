# FlowTroupe v0.13.0 challenge review

**Subject:** FlowTroupe (AGPL-3.0-only, Copyright Yizhi Liu)  
**Reviewed commit:** `8248262` (`main` at review start, PR #62)  
**Last tagged release:** v0.12.0 (annotated tag `c833ad7`, commit `6ccfb51`)  
**Review type:** adversarial security review of the offline audit package and standalone verifier, external checkpoint anchoring, default adapter tool-output provenance, forensic causal queries, and quickstart console approval, plus independent verification  
**Date:** 2027-01-01 (UTC)

`git log v0.12.0..8248262` contains only PR #62. P0-F (offline audit package) and P0-G (rollback / truncation detection) shipped in v0.12.0. The v0.12.0 review recorded that anchoring was not independently re-audited. This review covers the audit package, anchoring, and the provenance work from #62.

## Overall verdict

| Stage | Verdict |
| --- | --- |
| `8248262` as shipped | **FAIL** — High findings on the standalone verifier rejecting live coverage and provenance events, and on directory anchoring that checked only the newest checkpoint. Medium findings on empty-package key history, symlink package files, omitted approval records, required-anchor write and read gaps, sibling-task forensic attribution, and a quickstart policy that blocked the console admin from approving the seeded demo email |
| After the fixes in this review | **PASS** — every High and Medium finding is fixed and covered by tests; remaining items are Low residual risk |

PASS is issued only because the High and Medium findings below were fixed and re-verified. This review does **not** tag or release v0.13.0.

## Implemented, tested, and production-validated

| Surface | Status |
| --- | --- |
| Offline audit package `flowtroupe-audit-v1` and standalone verifier | Implemented and tested in this repository. Not production-validated |
| Directory checkpoint anchoring, rollback / truncation / modification codes | Implemented and tested. The directory backend is not write-once storage. S3, GCS, Azure, and RFC 3161 backends are defined and not implemented |
| Default adapter tool-output provenance and forensic queries | Implemented and tested. Not production-validated. Queries never claim LLM reasoning influence |
| Quickstart console approval of the seeded demo email | Implemented and tested on this branch. Not production-validated |

## Area verdicts (after fixes)

| Area | Verdict | Notes |
| --- | --- | --- |
| Standalone verifier and audit package | **PASS** | Coverage and provenance event types use the live signer policy. Empty `events.jsonl` still checks public-key history. Symlink package files, unexpected directory files, path-traversal manifest names, and mismatched `bytes` fail closed. Signed approvals and drafted actions must appear in `approvals.json` and `actions.json`. `flowtroupe_verify.py` and `tools/flowtroupe_audit_verify.py` stay equivalent from the standalone marker |
| Anchoring, rollback, truncation, modification | **PASS** | Verification checks every published directory record. Publish refuses a checkpoint behind or conflicting with an existing anchor. A later checkpoint cannot hide an earlier anchored head. Local truncation, anchored rollback, and modification stay distinct codes |
| `anchoring.required` fail-closed | **PASS** | Mutating writes, approvals, coverage reads, forensic queries, and dry-run halt on rollback, mismatch, or a missing published checkpoint, including when `fail_closed_on_tamper` is false. The first `create_checkpoint` remains allowed so an operator can publish the initial anchor |
| Default tamper halt | **PASS** | Default `fail_closed_on_tamper` now also halts drafts, grants, inputs, and other mutating writes after event tamper |
| Provenance and forensic queries | **PASS** | Adapter outputs record hash-only provenance by default. Forensic queries do not attribute a sibling-task untrusted input to an unrelated action. `claims_llm_influence` stays false. Default export omits planted action secrets and private keys |
| Adapter wrap / hook paths | **PASS** | LangGraph / LangChain, CrewAI, OpenAI Agents SDK wrap path, Claude Code, and AutoGen keep the existing gate. OpenAI hooks record successful tool ends; the wrap path records tool errors |
| Quickstart console approval | **PASS** | Seeded `allowed_approvers` lists `human_admin` and the console principal `user_admin`. A fresh console sign-in as `admin` can approve the seeded demo email. Agent principals are never added. Agents still cannot approve |
| SQLite / Postgres | **PASS** | Postgres reuses the SQLite verify and write-integrity helpers. Full suite ran with `FLOWTROUPE_TEST_POSTGRES_DSN` |
| Docs accuracy | **PASS** | README EN/ZH anchoring sentences, MCP 23/20, CHANGELOG `[0.13.0]`, version `0.13.0` in `pyproject.toml` and both `server.json` fields, `server.json` description length 95, README `mcp-name: io.github.xxx0438/flowtroupe`, copyright Yizhi Liu |
| Independent verification | **PASS** | Fresh review venv, `pytest -W error --cov=flowtroupe` with Postgres, independent re-probes of every High and Medium finding, MCP counts, version metadata, copyright holder |

## Findings

Severity is the impact at `8248262`. Fix status is after this review.

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| F1 | High | Standalone verifier rejected live `coverage.*` and `provenance.*` event types, so adapter auto-report packages failed undeclared event type | FIXED |
| F2 | High | Directory anchoring verified only `latest()`. After rollback, growing back to the anchored length and publishing a new checkpoint made `verify` return `ok` | FIXED |
| F3 | Medium | Empty `events.jsonl` skipped the `public_keys.json` history check | FIXED |
| F4 | Medium | Verifier followed package file symlinks | FIXED |
| F5 | Medium | `approvals.json` could omit signed approval events and still PASS | FIXED |
| F6 | Medium | `anchoring.required` halted `execute_action` after rollback but not drafts, grants, inputs, or other mutating writes. Default `fail_closed_on_tamper` also left those writes succeeding after event tamper | FIXED |
| F7 | Medium | Forensic query treated a tainted sibling-task input as reaching an unrelated action on the same goal | FIXED |
| F8 | Medium | With `fail_closed_on_tamper=False` and `anchoring.required=True`, library provenance trace/export, CLI coverage list, and CLI provenance trace succeeded after rollback | FIXED |
| F9 | Medium | Quickstart policy listed only `human_admin`, so the console admin `user_admin` could not approve the seeded demo email | FIXED |
| F10 | Low | Extra or path-traversal manifest names were ignored; `files[].bytes` was unused; unexpected package-directory files still PASSed | FIXED |
| F11 | Low | CLI `--config` help omitted anchoring | FIXED |
| F12 | Low | CHANGELOG `[Unreleased]` was not yet `[0.13.0]` | FIXED |

### F1 — Standalone verifier rejected live coverage and provenance events (High) — FIXED

`EVENT_ALLOWED_SIGNER_KINDS` in `flowtroupe_verify.py` omitted `coverage.item_registered`, `coverage.class_asserted`, `coverage.known_ungoverned`, `coverage.adapter_reported`, `coverage.bypass_observed`, `provenance.node_recorded`, `provenance.edge_recorded`, and `provenance.batch_recorded`. A package exported after `report_adapter_coverage` failed with `Undeclared event type at seq=11: 'coverage.item_registered'`. Live `verify_chain` accepted those events. Offline verification of a current ledger was broken.

**Fix:** The standalone verifier uses the same signer policy as live storage. Regression: `test_verifier_signer_policy_matches_live_storage` and `test_adapter_coverage_and_provenance_packages_verify`. Re-probe: adapter coverage plus tool-output export verified `ok`.

### F2 — A later checkpoint could hide an earlier anchored head (High) — FIXED

`DirectoryAnchorBackend.latest()` returned only the newest record, and `verify_chain` checked that record. After restoring an earlier snapshot, an attacker who appended events back to the anchored length and published a new checkpoint replaced `latest()`. Verification then returned `ok` even though an earlier anchored head no longer matched.

**Fix:** Verification checks every published directory record. Publish refuses a checkpoint behind an existing anchor and refuses a conflicting hash at the same `head_seq`. Regression: `test_rewritten_chain_cannot_erase_rollback_with_new_checkpoint` and `test_directory_backend_refuses_behind_and_conflicting_publish`. Re-probe: after rewrite to the later anchored length, `verify_chain_report` returned `checkpoint_mismatch`.

### F3 — Empty events skipped public-key history (Medium) — FIXED

A rewritten package with empty `events.jsonl`, empty checkpoints/approvals/actions, and a recomputed manifest verified `ok` even when `public_keys.json` still held the original history.

**Fix:** Public-key history is compared even when `events.jsonl` is empty. Regression: `test_empty_events_cannot_skip_public_key_history`. Re-probe: `key_history_mismatch`.

### F4 — Verifier followed package file symlinks (Medium) — FIXED

Replacing `events.jsonl` with a symlink to a copy of the same bytes still verified `ok`.

**Fix:** The package directory and each required file must be a regular non-symlink path. Regression: `test_verifier_refuses_symlink_package_files`. Re-probe: verification failed with a symlink finding.

### F5 — Omitted approval records still verified (Medium) — FIXED

Clearing `approvals.json` to `{"approvals":[]}` and rehashing the manifest still PASSed, even though signed `action.approved` events remained in `events.jsonl`. Clearing `actions.json` had the same class of gap.

**Fix:** Every signed approval event must appear in `approvals.json`, and drafted actions referenced by those events must appear in `actions.json`. `ledger_head.event_count` must match `events.jsonl`. Regression: `test_omitted_approvals_and_actions_fail_closed`. Re-probe: `approval_hash_mismatch`.

### F6 — Required anchoring and default tamper halt missed mutating writes (Medium) — FIXED

After a snapshot rollback with `anchoring.required`, `execute_action` halted, but `register_action_draft` and `record_input` succeeded. HumanOps grant after rollback with `fail_closed_on_tamper=False` was already halted in the first probe of approvals; drafts and grants on the library path were not. Separately, default `fail_closed_on_tamper` left drafts, grants, and inputs succeeding after `UPDATE events SET payload_json`.

**Fix:** `_serialized_write` fail-closes every mutating write except `execute_action`, which already verifies and records `ledger.tamper_detected`. `create_checkpoint`, `register_principal`, `change_principal_kind`, and `append_console_audit_event` may proceed when the only failure is an unpublished required anchor, so the first checkpoint can be created. Regression: `test_required_anchor_halts_drafts_until_first_checkpoint`, `test_required_anchor_halts_grant_and_draft_after_rollback`, and `test_default_fail_closed_halts_draft_grant_and_input_after_tamper`. Re-probe: rollback drafts and grants halted; tampered draft, grant, and input halted.

### F7 — Forensic query attributed a sibling-task input (Medium) — FIXED

`_record_action_provenance` linked any tainted goal-sibling input through `or rec.tainted`. A sibling untrusted input appeared in `untrusted_inputs_reaching_action` for an unrelated untainted action on the same goal.

**Fix:** A sibling forensic link is recorded only when the input id is in the action taint ids, or the action is tainted and the input task is an ancestor. Regression: `test_forensic_query_does_not_attribute_sibling_task_input`. Re-probe: sibling input absent from the reaching set; action untainted; `claims_llm_influence` false.

### F8 — Required-anchor reads succeeded when tamper fail-closed was off (Medium) — FIXED

`flowtroupe verify` correctly reported `rollback`. With `fail_closed_on_tamper=False` and `anchoring.required=True`, `trace_provenance` and `export_provenance_graph` still returned. CLI `coverage list` and `provenance trace` exited 0.

**Fix:** Reads and writes that honor integrity now use `integrity_checks_required()`, which is true when either `fail_closed_on_tamper` or `require_anchored_checkpoint` is set. Regression: `test_required_anchor_halts_reads_when_tamper_fail_closed_is_off`. Re-probe: library trace halted; CLI coverage list, provenance trace, and verify exited non-zero; verify output included `rollback`.

### F9 — Quickstart console admin could not approve the demo email (Medium) — FIXED

`flowtroupe init` / `quickstart` registered `human_admin` and then created console user `admin`, whose signing principal is `user_admin`. Seeded `policy.yaml` listed only `human_admin` in `allowed_approvers`. Console `POST /api/ops/approve` as `admin` failed with `ApproverNotAllowedError: Approver 'user_admin' is not in policy.allowed_approvers`. The seeded demo email stayed `awaiting_approval`. `docs/quickstart.md` tells a first-run user to sign in as `admin` and approve that email.

**Fix:** After console users are created, init appends HUMAN admin and approver console principal ids to `allowed_approvers` and rewrites `policy.yaml`. Agent principals are never added. `human_admin` remains listed for the bootstrap key. Regression: `test_quickstart_console_admin_can_approve_demo_email`. Re-probe: policy `['human_admin', 'user_admin']`; console login 200; approve 200; action `approved`; demo agent `record_approval` raised `HumanApprovalOnlyError`.

### F10 — Manifest extras, byte counts, and unexpected package files (Low) — FIXED

A manifest name `../secret` was ignored. Declared `bytes` was unused. An extra `notes.txt` in the package directory still PASSed.

**Fix:** Unexpected or unsafe manifest names, mismatched `bytes`, and unexpected package-directory files fail closed. Regression: `test_manifest_rejects_path_traversal_and_byte_mismatch` and `test_unexpected_package_files_fail_closed`.

### F11 — CLI `--config` help omitted anchoring (Low) — FIXED

**Fix:** `--config` help now lists notifications, handoffs, outbound, and anchoring.

### F12 — CHANGELOG `[0.13.0]` (Low) — FIXED

**Fix:** Version is `0.13.0` in package metadata. CHANGELOG `[0.13.0]` records #62 and this review’s security fixes, including the quickstart console approver alignment.

## Attack-surface checklist

| Item | Result at `8248262` | After fixes |
| --- | --- | --- |
| Forged / reordered / duplicated / missing events | Fail closed | Unchanged |
| `public_keys.json` substitution | `key_history_mismatch` | Unchanged |
| Empty `events.jsonl` key history | Skipped; package PASSed | Fail closed |
| Package file symlinks | Followed | Refused |
| Manifest path traversal / extra names / `bytes` | Ignored | Fail closed |
| Unexpected package-directory files | PASSed | Fail closed |
| Omitted `approvals.json` / `actions.json` rows | PASSed | Fail closed |
| Coverage / provenance event types in standalone verifier | Rejected as undeclared | Accepted under the live signer policy |
| Anchored public-key kind substitution | `checkpoint_signer` | Unchanged |
| Rollback vs truncation vs modification | Distinct codes | Unchanged |
| Directory `latest()` only | Rollback rewrite plus new checkpoint returned `ok` | Every published record is checked; publish refuses behind / conflicting heads |
| `anchoring.required` writes | Execute halted; drafts and grants did not | Mutating writes halt; first checkpoint still allowed |
| Required-anchor reads with tamper fail-closed off | Provenance and coverage list succeeded after rollback | Halt |
| Default tamper halt on draft / grant / input | Succeeded after event tamper | Halt |
| Forensic sibling attribution | Sibling input reported as reaching | Not attributed |
| `claims_llm_influence` | false | Unchanged |
| Default audit export secrets | Planted action `api_key` omitted; no private keys | Unchanged |
| Provenance secret leak | Planted secret absent from graph and events | Unchanged |
| Adapter default provenance | Untrusted tool output recorded and tainted later actions | Unchanged |
| `record_tool_provenance=False` | Explicit opt-out | Unchanged residual |
| Claude Code `Read` / `Glob` / `Grep` | Trusted by default | Unchanged residual |
| Quickstart console approve | `user_admin` not in `allowed_approvers` | Console admin can approve; agents still cannot |
| Human vs agent approval gate | Agents cannot approve | Unchanged |
| MCP counts | Agent 23, admin 20 | Unchanged |
| Version metadata | `0.12.0` on `main` at review start | `0.13.0` in package, pyproject, both `server.json` fields |
| `server.json` description | 95 characters | Unchanged |
| README `mcp-name` | `io.github.xxx0438/flowtroupe` | Unchanged |
| Copyright | Yizhi Liu | Unchanged |

## Independent verification

Environment: virtualenv at `/tmp/flowtroupe-v013-review`, editable install from this tree, Python 3.12.3. PostgreSQL DSN `postgresql://flowtroupe:flowtroupe@127.0.0.1:5432/flowtroupe`. Public PyPI at review time was **0.12.0**, so the README `uvx` / `pipx` / `pip` one-liners cannot install 0.13.0 until that package is published.

### Baseline at `8248262` (before fixes)

- `pytest -W error --cov=flowtroupe` with Postgres: **538 passed**, **6 skipped**, **91%** (141.05s).
- Probe: standalone verifier missing eight live coverage/provenance event types; adapter package failed `modified_event`.
- Probe: empty `events.jsonl` with original `public_keys.json` verified `ok`.
- Probe: symlink `events.jsonl` verified `ok`.
- Probe: omitted `approvals.json` verified `ok`.
- Probe: after rollback with `anchoring.required`, draft and input succeeded; execute was blocked.
- Probe: sibling untrusted input appeared in `untrusted_inputs_reaching_action` for an unrelated action.
- Probe: provenance trace/export after rollback with tamper fail-closed off were allowed; after payload tamper they halted.
- Probe: quickstart `allowed_approvers` was `['human_admin']`; console user `admin` signed as `user_admin`; console approve failed `ApproverNotAllowedError`.
- Probe: key substitution, reordered events, duplicate/missing events, rollback classification, truncation vs modification, checkpoint signer kind substitution, and default export secret omission were not confirmed as bypasses.
- Version metadata on `main`: package `0.12.0`. MCP counts on `main`: agent **23**, admin **20**.

### After fixes

| Check | Result |
| --- | --- |
| `pytest -W error --cov=flowtroupe` with Postgres | **553 passed**, **6 skipped**, **91%** coverage (135.09s) |
| F1 adapter coverage/provenance package | `ok` |
| F2 rewrite to later anchored length | `checkpoint_mismatch` |
| F3 empty events | `key_history_mismatch` |
| F4 symlink package file | Fail closed |
| F5 omitted approvals | `approval_hash_mismatch` |
| F6 rollback draft/grant | Halted; verify code `rollback` |
| F7 sibling forensic | Sibling input not in reaching set |
| F8 required-anchor reads | Library trace halted; CLI coverage list, provenance trace, and verify exited non-zero |
| F9 quickstart console approve | Policy lists `human_admin` and `user_admin`; console approve succeeded; demo agent approval raised `HumanApprovalOnlyError` |
| Default tamper halt | Draft, grant, and input halted |
| Extra package file / traversal / bytes | `package_invalid` / `manifest_invalid` / `manifest_mismatch` |
| Default export | Planted action secret absent; no private key material |
| `flowtroupe_verify.py` vs `tools/flowtroupe_audit_verify.py` | Equivalent from the standalone marker |
| MCP tool lists in process | Agent 23, admin 20 |
| `pyproject.toml` / `server.json` / CHANGELOG `[0.13.0]` | Version 0.13.0; Security notes include this review’s fixes |
| `tests/test_copyright_holder.py` | Passed; copyright holder Yizhi Liu |
| README `mcp-name` | `mcp-name: io.github.xxx0438/flowtroupe` |

Admin MCP tools confirmed in process (20): `admin_register_principal`, `admin_change_principal_kind`, `admin_grant_permission`, `admin_revoke_permission`, `admin_list_permissions`, `admin_record_approval`, `admin_list_pending_approvals`, `admin_create_checkpoint`, `admin_rollback_memory`, `admin_verify_ledger`, `admin_clear_principal_taint`, `admin_list_permission_templates`, `admin_apply_permission_template`, `admin_policy_dry_run`, `admin_list_coverage`, `admin_coverage_report`, `admin_register_coverage_item`, `admin_assert_coverage`, `admin_provenance_trace`, `admin_export_provenance`.

Agent MCP tools confirmed in process (23): `ledger_assign_task`, `ledger_register_action`, `ledger_request_approval`, `ledger_execute_action`, `ledger_list_pending_approvals`, `ledger_get_causal_chain`, `ledger_attach_decision`, `ledger_import_boxrouter_execution`, `ledger_record_outcome`, `ledger_export_otel`, `ledger_get_summary`, `ledger_detect_faults`, `ledger_record_cost`, `ledger_get_cost_rollup`, `ledger_push_otel`, `ledger_list_permissions`, `ledger_record_input`, `ledger_record_credential_use`, `ledger_record_memory_event`, `ledger_export_siem`, `ledger_replay_timeline`, `ledger_rollback_memory`, `ledger_counterfactual_replay`.

## Residual Low risk (accepted)

- The directory anchor backend is not write-once storage. A host administrator who can write the directory can still delete files.
- `record_tool_provenance=False` is an explicit operator opt-out.
- Claude Code `Read`, `Glob`, and `Grep` stay trusted by default. Other Claude tools go through the gate.
- `actions.content_json` still stores action payloads in the ledger. Default audit export omits those payloads.
- S3 Object Lock, GCS retention, Azure immutable blob, and RFC 3161 TSA backends are defined and not implemented. Selecting one fails closed.
- OpenAI Agents SDK hooks record `on_tool_end`. The wrap path records tool errors. The hooks object has no `on_tool_error`.
- Public one-liners install whatever PyPI currently serves. At review time that was 0.12.0.
- Coverage reports and provenance queries describe declared inventory and observed FlowTroupe entry points. They do not claim OS-level or network-level enforcement, and they do not claim LLM reasoning influence.
- This review does not tag or release.

## Conclusion

v0.13.0 at `8248262` added default adapter provenance and forensic causal queries on top of the v0.12.0 audit package and anchoring work. Two High findings were confirmed: the standalone verifier rejected live coverage and provenance events, and directory anchoring could lose an earlier anchored head after a rewrite. Medium findings on empty-package key history, symlink package files, omitted approval records, required-anchor write and read gaps, sibling-task forensic attribution, and quickstart console approval are fixed on this branch with regression tests, along with cheap Low fixes for manifest extras, unexpected package files, CLI `--config` help, and CHANGELOG completeness. Independent verification of the patched tree passed. **Verdict: PASS.** Do not treat this document as a release; v0.13.0 is still untagged.
