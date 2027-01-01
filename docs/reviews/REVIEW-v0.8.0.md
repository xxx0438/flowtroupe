# FlowTroupe v0.8.0 challenge review

**Subject:** FlowTroupe (AGPL-3.0-only, Copyright MachineryAEO)  
**Reviewed commit:** `9b3503a` (`main`, PR #34)  
**Last tagged release:** v0.5.0 (v0.6.0, v0.7.0, and v0.8.0 remain untagged)  
**Review type:** adversarial security review of approval notifications, timeout policy, file handoffs, gated outbound helpers, and `/v1/record`, plus independent verification  
**Date:** 2027-01-01 (UTC)

## Overall verdict

| Stage | Verdict |
| --- | --- |
| `9b3503a` as shipped | **FAIL** — three High findings (post-approval payload swap, concurrent double-send, handoff agent impersonation) and several Medium findings on auto-approve, taint, webhook redirects, notification redaction, handoff file handling, `/v1/record` replay/Host checks, and tamper-halt of the new record path |
| After the fixes in this review | **PASS** — every High and Medium finding is fixed and covered by tests; remaining items are Low residual risk |

PASS is issued only because the High/Medium findings below were fixed and re-verified. This review does **not** tag or release v0.8.0.

## Area verdicts (after fixes)

| Area | Verdict | Notes |
| --- | --- | --- |
| Approval replay / action_id reuse | **PASS** | Human approvals stay bound to `action_id` and `content_hash`. Reusing an executed `action_id` is rejected before SMTP/X I/O |
| TOCTOU payload swap after approval | **PASS** | `send_email` / `post_x` / `reply_x` refuse a recipient, subject, body, or X text that does not match the approved action |
| Race double-send | **PASS** | The helper claims the action with `execute_action` before SMTP/X I/O. A concurrent second caller cannot send |
| Auto-approve misconfig / signed timeout decisions | **PASS** | `final_action=auto_approve` still requires a non-empty allowlist. Ledger `apply_timeout_policy` re-checks the allowlist, refuses tainted actions, and signs `policy.auto_approved` / `policy.timeout_denied`. Default remains deny |
| Notification failure never unblocks | **PASS** | Delivery errors record `notification.failed` and leave the action `awaiting_approval`. Execute still raises `ApprovalRequiredError` |
| SMTP header injection and password leaks | **PASS** | CR/LF/NUL in From/To/Subject are rejected. SMTP passwords stay in environment variables. Auth failures redact to `delivery failed` and are not written to the ledger |
| Webhook SSRF, HMAC, timing-safe compare docs | **PASS** | Webhook URLs stay operator-configured http(s) without credentials. Redirects are not followed. Signature is HMAC-SHA256 over the raw body. README EN+ZH tell receivers to use `hmac.compare_digest` |
| Notification links leak nothing | **PASS** | Links are `{console_base_url}/approvals?action_id=...` with no tokens. Webhook `target` is host-only redacted |
| Handoff watcher path / symlink / impersonation / DoS / taint | **PASS** | Identity is bound to the agent directory or `agent_id__` filename. Front-matter cannot claim another agent. Symlinks, path escape, and files over 256 KiB are refused. A bad file is skipped so the rest of the scan continues. Missing source is treated as untrusted |
| `/v1/record` replay, loopback, Host, impersonation, body size | **PASS** | Signed nonce + timestamp, 300s skew, nonce reuse rejected, including concurrent replay of the same body. Loopback bind by default. Loopback Host check. Body limit 64 KiB. Signature must match the declared agent |
| Tamper halt on new writes | **PASS** | Notification, timeout, file-handoff, agent-step, and `record_agent_step` writes halt when the hash chain fails. Outbound send checks the chain before claiming |
| RBAC for console notification status | **PASS** | Multi-user `/api/pending` returns 401 until sign-in. Viewer and higher roles can read notification status. Approve/deny remain role-gated |
| Independent verification | **PASS** | Fresh venv, `pytest -W error` with coverage, `notify test` stdout, marketing-team handoff scan/watch and `record`, README EN+ZH commands, MCP counts 23/11, CHANGELOG, `server.json` |

## Findings

Severity is the impact at `9b3503a`. Fix status is after this review.

### F1 — Approved email/X actions could send a different payload (High) — FIXED

After Riley approved `send_email` to `buyer@partner.example` with subject `Hello`, a second call with the same `action_id` and `to_addr=attacker@evil.example` sent the swapped message. `post_x` similarly posted `SWAPPED TEXT` after approval of `approved text`. `request_outbound_action` returned the approved action without checking that the new arguments matched the bound content.

**Fix:** Helpers require the live target, content, and label to match the approved action and raise `ContentHashMismatchError` otherwise. Regression: `tests/test_v080_review_fixes.py::test_send_email_and_post_x_reject_payload_swap_after_approval`.

### F2 — Concurrent outbound helpers could double-send (High) — FIXED

`send_email` performed SMTP I/O and only then called `execute_action`. Two threads both passed the gate, both sent, and the loser then saw terminal status `executed`. Probe: two SMTP messages, one `InvalidStateTransitionError`.

**Fix:** The helper claims the action with `execute_action` before SMTP/X I/O. Regression: `test_concurrent_send_email_cannot_double_send`.

### F3 — Handoff front-matter could impersonate another agent (High) — FIXED

Default `agent_id_from=front_matter_then_path` trusted `agent_id` in the file. A file in `handoffs/agent_mail/` with `agent_id: agent_lead` was signed with `agent_lead`'s loaded key.

**Fix:** Path identity (directory or `agent_id__` filename) is required and must match front-matter when both are present. Regression: `test_handoff_watcher_blocks_impersonation_symlinks_and_oversize`.

### F4 — Policy auto-approve executed tainted actions (Medium) — FIXED

With `final_action=auto_approve` and `auto_approve_tools: ["email"]`, a tainted email timed out to `approved` and `execute_action` succeeded. Human approvals are invalidated when taint changes; policy auto-approve was not.

**Fix:** Timeout auto-approve refuses tainted actions and falls back to deny. The live gate ignores `policy.auto_approved` when the action is effectively tainted. Regression: `test_auto_approve_fail_closed_without_allowlist_and_when_tainted`.

### F5 — Ledger auto-approve did not re-check the allowlist (Medium) — FIXED

`apply_timeout_policy(..., decision="auto_approve")` approved and executed a gated email with no allowlist check. Any system/human/CI signer could bypass the configured tool list.

**Fix:** Auto-approve requires a non-empty `allowed_tools` list that contains the action tool key or type. `NotificationService` passes `auto_approve_tools`. Regression: same test as F4.

### F6 — `/v1/record` signatures could be replayed (Medium) — FIXED

The signed body had no nonce or timestamp. Replaying a captured POST created a second draft.

**Fix:** HTTP records require a fresh `nonce` and `timestamp` (300s skew). Used nonces are rejected from ledger payloads. The report server serializes the freshness check and write so two concurrent POSTs of the same body cannot both succeed. Regression: `test_record_http_rejects_replay_rebinding_and_bad_nonce`.

### F7 — Agent-report server had no DNS-rebinding Host check (Medium) — FIXED

`POST /v1/record` with `Host: evil.example` succeeded on a loopback bind. The console already rejects that case.

**Fix:** Loopback binds require a loopback Host name and return 421 otherwise. Regression: same HTTP test as F6.

### F8 — Webhook notifier followed redirects (Medium) — FIXED

A configured webhook that returned 302 to another loopback URL was followed. `urllib` converted the POST into a GET of the redirect target.

**Fix:** Webhook and outbound X HTTP posts use an opener that does not follow redirects. Regression: `test_webhook_does_not_follow_redirects`.

### F9 — Notification webhook payloads leaked raw action targets (Medium) — FIXED

`notify_pending` copied `action.target` into the webhook JSON. Probe target `https://alice:SecretPass@api.example.com/v1?token=abc123` appeared unredacted.

**Fix:** Targets use `redact_target_host_only`. Regression: `test_notification_payload_redacts_target_secrets`.

### F10 — Handoff watcher followed symlinks (Medium) — FIXED

A symlink `handoffs/agent_mail/link.md` pointing outside the watch directory was read and recorded when front-matter named `agent_mail`.

**Fix:** Watch dir, files, and walked directories that are symlinks are refused; resolved paths must stay inside the watch dir. Regression: handoff watcher test.

### F11 — Handoff files had no size limit (Medium) — FIXED

A 2 MiB markdown file was hashed and recorded. That is a cheap watcher DoS.

**Fix:** Files larger than 256 KiB are refused. A refused file is skipped so later files in the same scan still record. Regression: same handoff test.

### F12 — Missing handoff source was treated as trusted (Medium) — FIXED

`is_external_source` returned false when `source`/`external` were omitted. An inbound file could be recorded untainted by leaving those fields out.

**Fix:** Missing or unknown source is tainted unless the file sets `source: internal|trusted` or `external: false`. Regression: unspecified-source assertion in the handoff test. Marketing `linkedin-draft.md` already sets `source: internal`.

### F13 — `/v1/record` could write a draft or input after tamper (Medium) — FIXED

Notification, timeout, handoff, and step events already halted. `record_agent_step(kind=draft)` still inserted an action, then failed on the step event. Tainted research inserted an input row first.

**Fix:** `record_agent_step` verifies the hash chain before any nested write. Regression: `test_new_writes_and_record_fail_closed_on_tamper`.

### F14 — SMTP helpers relied only on `EmailMessage` CR/LF checks (Low) — FIXED

Python's `EmailMessage` already rejects CR/LF in headers. Helpers now reject CR/LF/NUL before claim or send so the error is explicit. Regression: `test_smtp_header_injection_is_rejected`.

### F15 — HMAC verification docs omitted timing-safe compare (Low) — FIXED

Signing used HMAC-SHA256. README now tells receivers to verify with `hmac.compare_digest`. Regression: `test_readme_commands_and_hmac_docs_match`.

### F16 — README ZH omitted notify/handoff/report commands (Low) — FIXED

English listed `notify watch`, `handoffs watch`, and `report-serve`. Chinese now lists the same commands.

### F17 — Outbound X endpoint was not URL-validated (Low) — FIXED

`OutboundXConfig.endpoint` now requires http(s), a host, and no credentials. Regression: `test_outbound_x_endpoint_rejects_non_http`.

### F18 — Concurrent `/v1/record` replay could double-write (Medium) — FIXED

Nonce reuse was checked by scanning ledger events, then the step was written. Two threads posting the same signed body could both observe an unused nonce and both record a draft. Sequential replay was already rejected after the nonce check; the race remained until the check and write were serialized.

**Fix:** `AgentReportServer` holds a lock across freshness check and `record_agent_step`. Regression: concurrent POST assertions in `test_record_http_rejects_replay_rebinding_and_bad_nonce`.

### F19 — One hostile handoff file aborted the watcher scan (Medium) — FIXED

`scan_once` raised on the first symlink, oversized file, or identity mismatch. An agent that could drop one bad file into the watch directory stopped later legitimate handoffs from being recorded.

**Fix:** The watcher logs and skips a bad file, then continues. Unsafe files are still not recorded. Regression: `test_handoff_watcher_blocks_impersonation_symlinks_and_oversize`.

## Attack-surface checklist

| Item | Result at `9b3503a` | After fixes |
| --- | --- | --- |
| Replay approval onto another action_id | Bound to action_id + content_hash | Unchanged |
| Change email recipient/body after approval | Succeeded | `ContentHashMismatchError` |
| Change X text after approval | Succeeded | `ContentHashMismatchError` |
| Concurrent double-send | Two SMTP sends | One send; loser fails closed |
| Reuse executed action_id | Blocked before send | Unchanged; claim happens before I/O |
| Auto-approve without allowlist | Config rejected empty list; ledger API did not | Ledger re-checks allowlist |
| Auto-approve timeout signed | `policy.auto_approved` signed by notifier | Unchanged; tainted refused |
| Default timeout action | Deny | Unchanged |
| Notification failure unblocks | No | Unchanged |
| SMTP CRLF | `EmailMessage` rejected | Explicit reject added |
| SMTP password in ledger/errors | Env only; `_safe_error` redacts | Confirmed |
| Webhook SSRF via redirect | Followed 302 | Redirects refused |
| HMAC | SHA-256 over raw body | Unchanged; docs mention `compare_digest` |
| Notification links | No tokens | Unchanged; targets redacted |
| Handoff path traversal / symlink | Symlink file followed | Refused |
| Front-matter impersonation | Signed as claimed agent | Path identity required |
| Huge handoff file | Accepted | 256 KiB limit; scan continues |
| Taint omitted source | Untainted | Fail-closed taint |
| `/v1/record` replay | Second draft created | Nonce reuse rejected, including concurrent replay |
| Loopback bind | Default 127.0.0.1 | Unchanged |
| DNS rebinding Host | Accepted | 421 |
| Agent impersonation on HTTP | Wrong key rejected | Unchanged |
| Body size | 64 KiB | Unchanged |
| Tamper halt new writes | Step/notify/handoff halted; record draft partial | Record path checks first |
| Console notification RBAC | Auth required in multi-user | Confirmed viewer read / anonymous 401 |

## Independent verification

Environment: fresh virtualenv at `/tmp/flowtroupe-v080-verify`, editable install from this tree, Python 3.12.3. PostgreSQL DSN `postgresql://flowtroupe:flowtroupe@127.0.0.1:5432/flowtroupe`.

### Baseline at `9b3503a` (before fixes)

- `pytest -W error --cov=flowtroupe` with Postgres: **354 passed**, **91%**.
- Probe: post-approval email recipient swap sent mail to `attacker@evil.example`.
- Probe: post-approval X text swap posted `SWAPPED TEXT`.
- Probe: two concurrent `send_email` calls produced two SMTP messages.
- Probe: handoff file in `agent_mail/` with `agent_id: agent_lead` was recorded as `agent_lead`.
- Probe: tainted timeout auto-approve executed.
- Probe: `/v1/record` replay returned 200 twice; `Host: evil.example` returned 200.
- Probe: webhook 302 was followed.
- MCP counts: agent **23**, admin **11**.
- Version metadata: `pyproject.toml`, `server.json`, and package `__version__` were `0.8.0`. CHANGELOG had `[0.8.0]`.

### After fixes

| Check | Result |
| --- | --- |
| Fresh venv `pip install -e '.[dev,postgres]'` | Succeeded |
| `pytest -W error --cov=flowtroupe` with Postgres | **366 passed**, **91%** coverage (124.51s) |
| `flowtroupe notify test` with stdout notifier | Printed approval URL with no token; `status=sent` |
| Marketing bootstrap + `handoffs scan` | Two files recorded; inbound lead tainted; copy draft untainted (`source: internal`) |
| `handoffs watch` | Started, printed watch banner, stopped on interrupt |
| `flowtroupe record --kind draft` as `agent_copy` | Draft recorded; `flowtroupe verify` chain ok |
| README EN and ZH `notify test\|watch`, `record`, `handoffs watch`, `report-serve` | Present and match CLI help |
| `flowtroupe demo` | `agent_mcp_tools_count=23`, `admin_mcp_tools_count=11` |
| MCP tool lists in process | Agent 23, admin 11 — matches README EN and ZH |
| `pyproject.toml` / `server.json` / CHANGELOG `[0.8.0]` | Version 0.8.0; security notes include this review's fixes |

Admin MCP tools confirmed in process (11): `admin_register_principal`, `admin_change_principal_kind`, `admin_grant_permission`, `admin_revoke_permission`, `admin_list_permissions`, `admin_record_approval`, `admin_list_pending_approvals`, `admin_create_checkpoint`, `admin_rollback_memory`, `admin_verify_ledger`, `admin_clear_principal_taint`.

Agent MCP tools confirmed in process (23): `ledger_assign_task`, `ledger_register_action`, `ledger_request_approval`, `ledger_execute_action`, `ledger_list_pending_approvals`, `ledger_get_causal_chain`, `ledger_attach_decision`, `ledger_import_boxrouter_execution`, `ledger_record_outcome`, `ledger_export_otel`, `ledger_get_summary`, `ledger_detect_faults`, `ledger_record_cost`, `ledger_get_cost_rollup`, `ledger_push_otel`, `ledger_list_permissions`, `ledger_record_input`, `ledger_record_credential_use`, `ledger_record_memory_event`, `ledger_export_siem`, `ledger_replay_timeline`, `ledger_rollback_memory`, `ledger_counterfactual_replay`.

## Residual Low risk (accepted)

- An agent that can write its own handoff directory can still mark `source: internal`. Path binding stops impersonation of another agent; it does not make self-declared taint equivalent to an independent sensor.
- `report-serve` loads agent private keys so it can append ledger events after verifying the caller's signature. The listener stays on loopback unless `--allow-remote` is set.
- `/health` on the agent-report server remains unauthenticated and returns only `{"status":"ok"}`.
- Operator-configured webhook and X endpoints may point at loopback or private hosts. That is an operator choice; redirects are no longer followed.
- Direct library calls to `register_action_draft` / `record_input` still skip a full-chain verify on every write so 1,000-input runs stay inside the existing performance bound. The new `flowtroupe record` / `/v1/record` path checks the chain first.
- If SMTP or X I/O fails after the outbound helper has claimed the action, the ledger stays `executed` and a retry cannot send again. That is fail-closed against double-send.
- Digest interval state is in-process; a restart may send another digest.
- CHANGELOG `[Unreleased]` compare currently points at `v0.8.0...HEAD` even though v0.8.0 is untagged. That matches the existing changelog convention.
- This review does not tag or release.

## Conclusion

v0.8.0 at `9b3503a` added approval notifications, timeout policy, file handoffs, gated outbound helpers, and signed agent reporting. The High payload-swap, double-send, and handoff-impersonation issues, plus the Medium auto-approve, taint, webhook, redaction, watcher, replay, Host-check, concurrent nonce, and record tamper-halt issues, are fixed on this branch with regression tests. Independent verification of the patched tree passed. **Verdict: PASS.** Do not treat this document as a release; v0.8.0 is still untagged.
