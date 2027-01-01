# FlowTroupe v0.6.0 challenge review

**Subject:** FlowTroupe (AGPL-3.0-only, Copyright MachineryAEO)  
**Reviewed commit:** `366dc25` (`main`, includes PRs #25–#29)  
**Last tagged release:** v0.5.0  
**Review type:** adversarial security review of the new multi-user console, plus independent verification  
**Date:** 2027-01-01 (UTC)

## Overall verdict

| Stage | Verdict |
| --- | --- |
| `366dc25` as shipped | **FAIL** — two High findings and several Medium findings on the multi-user console |
| After the fixes in this review | **PASS** — every High and Medium finding is fixed and covered by tests; remaining items are Low residual risk |

PASS is issued only because the High/Medium findings below were fixed and re-verified. This review does **not** tag or release v0.6.0.

## Area verdicts (after fixes)

| Area | Verdict | Notes |
| --- | --- | --- |
| scrypt cost as login DoS | **PASS** | Concurrent `scrypt` capped at 4; password length capped at 256; stored `n/r/p` bounded |
| Account enumeration by timing / error text | **PASS** | Unknown users run dummy `scrypt`; all login failures share `Invalid username or password.` |
| Trust of `X-Forwarded-Proto` | **PASS** | Honored only with `--trust-proxy`; `--https` sets `Secure` without trusting client headers |
| In-memory Ed25519 key eviction | **PASS** | Logout, disable, and password reset drop unlocked keys |
| Password reset principal `user_<name>_v2` | **PASS** | New principal is registered; sessions and `ftk_` tokens revoked; token auth checks current public key |
| Session TTL / idle / 423 unlock | **PASS** | 24h TTL, 2h idle, writes after restart return 423 until unlock |
| CSRF on every cookie write | **PASS** | Cookie-authenticated POST requires `X-CSRF-Token`; Origin/Referer checked |
| Per-IP rate limit and 5-failure lockout | **PASS** | 10 failures / IP / minute; 5 bad passwords lock the account for 15 minutes; locked login returns 401 generic |
| RBAC edge cases | **PASS** | Last admin protected in HTTP, CLI, and `UserManager`; agents cannot log in; token role capped to current user role |
| API token revocation | **PASS** | HTTP revoke requires CSRF and an unlocked key; CLI revoke requires admin credentials |
| Failed-login audit | **PASS** | Failures recorded; `user_audit_log` is append-only on SQLite and PostgreSQL. Failed logins remain unsigned (Low residual) |
| CrewAI cross-thread context | **PASS** | Missing context fails closed (`fail_closed_without_context=True`); covered by `tests/test_v060_tech_debt.py` |
| Demo passwords in `flowtroupe demo --ui` | **PASS** | Passwords remain public by design; CLI now warns and default bind stays loopback |
| XSS in audit sentences and flowchart labels | **PASS** | Console uses `textContent`; SVG labels XML-escaped; Mermaid labels neutralized; flowchart inserted via `DOMParser` |
| Tamper halt fail-closed on new write paths | **PASS** | `/api/users/*`, `UserManager`, and signed `user.*` appends refuse writes when the chain fails |
| Postgres + SQLite parity | **PASS** | User tables, signed audit events, and append-only `user_audit_log` triggers exist on both backends |
| Independent verification | **PASS** | Fresh venv, `pytest -W error` + coverage, CLI, examples, demo UI, MCP counts, Docker |

## Findings

Severity is the impact at `366dc25`. Fix status is after this review.

### F1 — Console audit events were never signed (High) — FIXED

`UserManager._record_audit` called a nonexistent `ledger._append_event` and swallowed the exception. `user.*` types were also missing from `EVENT_ALLOWED_SIGNER_KINDS`, so even a correct append would have failed closed. Account create/disable/role/password/token events and successful logins existed only in mutable `user_audit_log` rows.

**Fix:** `RunLedger.append_console_audit_event` writes human-signed `user.*` events; those types are human-only and listed in the signer policy; failures are no longer swallowed (except a tampered ledger may skip the signed `user.login_succeeded` append so an already-authenticated read session can still load). Regression: `tests/test_v060_review_fixes.py::test_signed_console_audit_events_are_on_the_hash_chain`.

### F2 — User-management writes ignored tamper halt (High) — FIXED

After the events table was tampered, `/api/ops/*` returned 409 while `/api/users/create` still returned 200. `UserManager` writes did not call `verify_chain`.

**Fix:** `UserManager._assert_ledger_writable` and an HTTP 409 check on `/api/users/*`. Regression: `test_user_writes_fail_closed_on_tamper_and_ops_match_rbac`.

### F3 — Password reset left API tokens usable (High) — FIXED

Admin reset rotated the principal to `user_<name>_v2` and revoked sessions, but existing `ftk_` tokens still authenticated for reads. Writes failed later on public-key mismatch, which is not a clean revocation.

**Fix:** Reset revokes all of that user's API tokens; `authenticate_api_token` rejects a decrypted key whose public key does not match the current principal. Regression: `test_password_reset_revokes_api_tokens_and_rotates_principal`.

### F4 — Last admin could be disabled or demoted outside the HTTP self-service checks (Medium) — FIXED

HTTP blocked an admin from disabling themselves, but `UserManager.disable_user` / `set_role` and the CLI could remove the last active admin and lock the console.

**Fix:** Last-active-admin guards live in `UserManager`, so HTTP, CLI, and library callers share them. Regression: `test_last_admin_cannot_be_disabled_or_demoted`, `test_cli_cannot_disable_last_admin_or_revoke_token_without_admin`.

### F5 — RBAC names did not match console HumanOps operations (Medium) — FIXED

`ROLE_ALLOWED_OPS` listed `mark_untrusted` / `feedback`, while the console posts `record_input` / `record_outcome`. Admin was missing `edit_permission` and `counterfactual`, so legitimate admin actions returned 403.

**Fix:** Role sets include the HumanOps names; the HTTP handler still aliases the old names. Regression: `test_rbac_includes_console_humanops_names` and the tamper/RBAC HTTP test.

### F6 — Login timing and error messages enumerated accounts (Medium) — FIXED

Unknown users returned immediately (~0.0002s) while known users ran `scrypt` (~0.039s). Disabled, locked, and non-human accounts returned distinct errors.

**Fix:** Unknown usernames verify against a dummy `scrypt` hash; every authentication failure returns `Invalid username or password.` Regression: `test_unknown_user_login_runs_scrypt_and_generic_errors`.

### F7 — `X-Forwarded-Proto` was trusted unconditionally (Medium) — FIXED

Any client could send `X-Forwarded-Proto: https` and receive a `Secure` cookie on plain HTTP, or more generally cause the console to treat a request as HTTPS without a trusted terminator.

**Fix:** `Secure` is set only when the server is started with `--https`, or with `--trust-proxy` and the proxy sends `X-Forwarded-Proto: https`. Live probe on the patched demo: spoofed header did not add `Secure`. Regression: multi-user cookie test and `test_trusted_proxy_forwarded_proto_sets_secure_cookie`.

### F8 — Failed-login log was mutable and unsigned (Medium) — FIXED (residual Low)

Failed logins were stored only in `user_audit_log`, which had no append-only triggers. There is still no human signing key for a failed login, so those rows cannot be Ed25519 events on the hash chain.

**Fix:** SQLite `BEFORE UPDATE/DELETE` triggers and PostgreSQL mutation/truncate triggers make `user_audit_log` append-only. Residual Low: failed logins are not hash-chained. Regression: `test_user_audit_log_is_append_only`, `test_postgres_user_audit_append_only_and_signed_events`.

### F9 — scrypt login was an easy CPU DoS (Medium) — FIXED

`hashlib.scrypt` with `N=2**14` costs ~55ms. `ThreadingHTTPServer` accepted unbounded concurrent logins, passwords had no maximum length, and `verify_password` trusted stored `n/r/p` from the hash string.

**Fix:** Process-wide semaphore of 4 `scrypt` operations; password maximum 256 characters; stored parameters must be in range (`N` power of two between `2**10` and `2**16`, bounded `r`/`p`). Residual Low: `N=2**14` is a moderate work factor, chosen for interactive login latency. Regression: `test_verify_password_rejects_unbounded_scrypt_params`.

### F10 — CLI API token revoke needed no admin (Low) — FIXED

`flowtroupe users token revoke <id>` revoked a token with only filesystem access to the ledger, and without a signed audit actor.

**Fix:** CLI revoke, disable, enable, set-role, and reset-password require `--admin-user` or `--admin-key-file`. Anyone with raw DB access can still edit SQLite; the CLI path now matches the signed-admin model.

### F11 — `/api/health` was unauthenticated in multi-user mode (Low) — FIXED

Health leaked that the console was up without a session. **Fix:** multi-user `/api/health` returns 401 until signed in. Live demo probe confirmed 401.

### F12 — `--token` help still mentioned `?token=` (Low) — FIXED

URL token login was removed in v0.6.0; help text no longer mentions query-string tokens.

### F13 — Demo passwords are public (Low) — FIXED as documentation/warning

`flowtroupe demo --ui` prints `DemoAdmin!2027` and sibling passwords. That is required for a one-command demo. The CLI now states that the passwords are public and the console should stay on loopback. README EN/ZH say the same.

### F14 — Cookie-authenticated token revoke did not require an unlocked key (Low) — FIXED

After restart, a persisted session could revoke tokens without unlocking the Ed25519 key, so the revoke was not signed on the chain. **Fix:** `/api/users/tokens/revoke` returns 423 until unlock. Regression: `test_token_revoke_requires_unlocked_signing_key`.

## Attack-surface checklist

| Item | Result at `366dc25` | After fixes |
| --- | --- | --- |
| scrypt cost as login DoS | Unbounded concurrent hashes, unbounded password length, trusted stored params | Capped concurrency, length, and params |
| Account enumeration by timing | Fast unknown-user path; distinct errors | Dummy scrypt + generic error |
| `X-Forwarded-Proto` trust | Trusted from any client | `--trust-proxy` or `--https` only |
| Key eviction on logout/disable/reset | Present on HTTP paths | Confirmed by `test_logout_disable_and_reset_evict_unlocked_keys` |
| Reset principal `user_<name>_v2` | Rotation happened; tokens not revoked | Rotation + session/token revoke + pubkey check |
| Session 24h / 2h idle / 423 unlock | Implemented | Re-tested in `test_v060_multi_user.py` |
| CSRF on every write | Present for cookie POSTs | Re-tested, including `/api/users/create` and token revoke |
| Per-IP rate limit + 5-failure lockout | Present | Lockout returns generic 401 |
| Last admin removal / self-disable | HTTP only | Enforced in `UserManager` |
| Role downgrade of existing `ftk_` tokens | Effective role already capped to current user role | Confirmed by `test_role_downgrade_caps_existing_api_token` |
| viewer / operator / approver / admin | Matrix mostly held; HumanOps names mismatched | Names aligned; viewer writes 403 |
| Agents can never log in | Non-human principal rejected | Generic error; existing test updated |
| API token revocation | HTTP worked; CLI needed no admin | CLI requires admin; HTTP requires unlock |
| Unsigned failed-login log | Mutable table | Append-only; still unsigned (Low) |
| CrewAI cross-thread registry | Fail-closed default | Existing tech-debt test still passes |
| Demo passwords | Printed in the clear | Warning added; loopback default unchanged |
| XSS in audit sentences / flowchart | `textContent`, XML escape, Mermaid neutralize | Unchanged and still covered by UX/flowchart tests |
| Tamper halt on new writes | Ops halted; user writes did not | User writes halt too |
| Postgres + SQLite parity | User schema present; audit triggers missing | Triggers and signed events on both |

## Independent verification

Environment: fresh virtualenv at `/tmp/flowtroupe-venv`, editable install from this tree, Python 3.12.3. PostgreSQL DSN `postgresql://flowtroupe:flowtroupe@127.0.0.1:5432/flowtroupe`.

### Baseline at `366dc25` (before fixes)

- `pytest -W error` with coverage: **283 passed, 3 skipped, 89%** (Postgres tests skipped until the DSN was provided; live Postgres multi-user tests then passed).
- MCP tool counts: agent **23**, admin **11**.
- `flowtroupe examples run`, `flowtroupe demo --ui`, and `flowtroupe users` CLI succeeded.
- Docker image built; container `tools/list` returned 23 agent tools.

### After fixes

| Check | Result |
| --- | --- |
| `pytest -W error --cov=flowtroupe` with Postgres DSN | **301 passed**, **90%** coverage, 0 skipped |
| README EN quickstart `users create` / `users list` / `users token create` | Pass |
| Last-admin CLI disable | Refused: `Cannot disable the last active admin.` |
| `flowtroupe examples list` and `examples run 01/02/03` | Pass; chains verified |
| `flowtroupe demo --ui --port 18766` | Login page 200; demo-admin login 200; public-password warning printed; unauthenticated `/api/health` 401; unknown user generic error; spoofed `X-Forwarded-Proto` did not set `Secure` |
| Quickstart console `flowtroupe --db ./ledger.db ui --port 18767` | Login page 200; alice admin login succeeded |
| MCP counts in process | Agent 23, admin 11 — matches README EN and ZH |
| Docker rebuild `flowtroupe:v060-review-fixed` | Build succeeded; JSON-RPC `tools/list` returned **23** agent tools |
| README commands | Match behavior, including `--https` / `--trust-proxy` and the token `--password-env` prompt |

Admin MCP tools confirmed in process (11): `admin_register_principal`, `admin_change_principal_kind`, `admin_grant_permission`, `admin_revoke_permission`, `admin_list_permissions`, `admin_record_approval`, `admin_list_pending_approvals`, `admin_create_checkpoint`, `admin_rollback_memory`, `admin_verify_ledger`, `admin_clear_principal_taint`.

## Residual Low risk (accepted)

- Failed logins are append-only but not Ed25519-signed, because a failed login has no unlocked human key.
- Interactive `scrypt` remains `N=2**14`; the DoS fix is concurrency, length, and parameter bounds.
- Per-IP rate limiting uses the TCP peer address. Deployments behind a proxy share that proxy address unless a future trusted-proxy client-IP mode is added.
- Demo credentials stay public so `flowtroupe demo --ui` remains a one-command walkthrough.
- Local CLI `users list` / `users token list` still trust filesystem access to the ledger file.

## Conclusion

v0.6.0 at `366dc25` added a real multi-user console, but account audit events were unsigned, user-management writes were not fail-closed on tamper, and password reset did not revoke API tokens. Those High issues, plus the Medium login, proxy, RBAC, last-admin, scrypt, and audit-log issues, are fixed on this branch with regression tests. Independent verification of the patched tree passed. **Verdict: PASS.** Do not treat this document as a release; v0.6.0 is still untagged.
