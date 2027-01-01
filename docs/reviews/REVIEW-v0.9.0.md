# FlowTroupe v0.9.0 challenge review

**Subject:** FlowTroupe (AGPL-3.0-only, Copyright MachineryAEO)  
**Reviewed commit:** `57e7c5d` (`main`, PR #37)  
**Last tagged release:** v0.5.0 (v0.6.0 through v0.9.0 remain untagged)  
**Review type:** adversarial security review of `flowtroupe init`, `flowtroupe up` / `status` / `doctor`, the shared `verify_chain` signature-helper refactor, and flowchart performance work, plus independent verification  
**Date:** 2027-01-01 (UTC)

## Overall verdict

| Stage | Verdict |
| --- | --- |
| `57e7c5d` as shipped | **FAIL** — one High finding (`--force` backups followed planted symlinks and could write private keys outside the project) and Medium findings on backup clobber, symlink keys directories, and `up` restart storms on occupied ports |
| After the fixes in this review | **PASS** — every High and Medium finding is fixed and covered by tests; remaining items are Low residual risk |

PASS is issued only because the High/Medium findings below were fixed and re-verified. This review does **not** tag or release v0.9.0.

## Area verdicts (after fixes)

| Area | Verdict | Notes |
| --- | --- | --- |
| Key file permissions (0600 / 0700, umask, created-then-chmod) | **PASS** | Keys are opened `O_NOFOLLOW` at `0600`. The keys directory is created with `os.mkdir(..., 0o700)` so a umask-000 probe never observed a world-writable keys dir after init. SQLite ledger files stay `0600` |
| Symlink / path traversal in project dir and `--force` backups | **PASS** | Init and `up`/`doctor` refuse a symlink project dir. `safe_under` refuses symlink path components. `--force` backups use exclusive no-follow copies and unique names, including private-key backups |
| Secrets never written | **PASS** | Admin and teammate passwords are shown once on stdout and are not stored in config, `.env.example`, the ledger, doctor output, or `up` logs. CLI accepts `--admin-password-env`, not a password flag. `.env.example` lists names only |
| Answers-YAML injection | **PASS** | `yaml.safe_load` is used. `!!python/object` is rejected. Display-name newlines do not inject config keys. Secret-looking answers fields are ignored and not copied into `flowtroupe.yaml` |
| Overwrite safety | **PASS** | Existing project files are refused unless `--force`. Failed re-init leaves `policy.yaml` unchanged |
| `up` supervisor: restart storms, env leakage, signals, loopback, ports, log redaction | **PASS** | Components run as threads, so there is no child-process env. Defaults bind `127.0.0.1`. Non-loopback console bind is refused without `--allow-remote`. Occupied ports fail preflight instead of crash-looping. SIGTERM stops cleanly. Crash/doctor errors are redacted |
| Doctor does not print secret values | **PASS** | Missing env vars are reported by name. Set SMTP secrets and Postgres DSN passwords did not appear in doctor output |
| Postgres / SQLite `verify_chain` signature-helper refactor | **PASS** | Postgres reuses SQLite `verify_chain`, `_cached_event_signature_ok`, and checkpoint helpers. After a warm cache, payload, signature, hash, and principals-table tamper still fail closed on both backends |
| Flowchart performance, correctness, XSS | **PASS** | One timeline replay replaces two. Goal-filtered models omit the other goal. SVG labels stay XML-escaped (`<script>` did not appear raw). Large-run tests stayed under the CI bound |
| Independent verification | **PASS** | Fresh venv, `pytest -W error` with coverage and Postgres, non-interactive init of every template, doctor, brief `up`, README EN+ZH quickstart on a TTY, MCP counts 23/11, CHANGELOG `[0.9.0]`, `server.json` description length 95, README `mcp-name` marker |

## Findings

Severity is the impact at `57e7c5d`. Fix status is after this review.

### F1 — `--force` backups followed destination symlinks (High) — FIXED

`_write_file` and the key/db backup paths called `shutil.copy2` onto `name.bak.TIMESTAMP`. A planted symlink `policy.yaml.bak.<utc>` pointing at `/tmp/.../victim.txt` caused `--force` to overwrite the victim with `policy.yaml`. The same plant on `keys/human_admin.pem.bak.<utc>` wrote a PEM private key through the symlink (`BEGIN PRIVATE KEY` appeared in the victim file).

**Fix:** Backups are exclusive `O_CREAT|O_EXCL|O_NOFOLLOW` copies that refuse source symlinks and never open a destination symlink. Regression: `tests/test_v090_review_fixes.py::test_force_backup_refuses_symlink_and_does_not_clobber`, `test_force_key_backup_does_not_write_private_key_through_symlink`.

### F2 — `--force` backups reused the same UTC-second name (Medium) — FIXED

A second `--force` in the same UTC second reused `policy.yaml.bak.TIMESTAMP` and overwrote an existing backup (`KEEP_ME` became the new policy YAML). v0.7.0 already treated this class of backup clobber as Medium for `mcp-config --install`.

**Fix:** Backup names gain a numeric suffix while the candidate exists or is a symlink. Regression: `test_force_backup_refuses_symlink_and_does_not_clobber`.

### F3 — `up` / `doctor` accepted a symlink keys directory (Medium) — FIXED

After init, replacing `keys/` with a symlink to a moved 0700 directory made `resolve_project` follow the link. Doctor reported `keys_dir` mode `0o700` and `all keys 0600` via `stat()`, which follows symlinks. Private keys could live outside the project while doctor stayed healthy.

**Fix:** `resolve_project` refuses a symlink project dir, config file, or keys dir. Doctor uses `lstat` and fails a symlink keys dir. Regression: `test_doctor_and_up_refuse_symlink_keys_dir`.

### F4 — `flowtroupe up` crash-looped when the console port was occupied (Medium) — FIXED

With the console port already bound, the supervisor logged `crashed: [Errno 98] Address already in use` and restarted three times in about two seconds (backoff 0.5s, 1s, 2s, …). Doctor already checked ports; `up` did not.

**Fix:** `up` and `Supervisor.start` preflight console/report ports and raise `ProjectRuntimeError` when a port is in use. Bind / non-loopback failures are fatal and stop the supervisor instead of restarting. Regression: `test_up_preflight_refuses_occupied_console_port`.

### F5 — Answers YAML type errors were uncaught AttributeError (Low) — FIXED

`humans: not-a-list` iterated characters and raised `AttributeError: 'str' object has no attribute 'get'` instead of `InitError`.

**Fix:** `humans` and `agents` must be lists of mappings; capabilities must be a list. Regression: `test_answers_yaml_type_errors_and_reserved_ids`.

### F6 — Keys directory mkdir used the process umask, then chmod 0700 (Low) — FIXED

With umask `000`, a chmod spy observed `keys/` at `0o777` before `os.chmod(..., 0o700)`. Key files themselves were already created `0600` via `os.open`. The window was an empty directory, but the review asked for created-then-chmod races to be closed.

**Fix:** `_ensure_private_dir` creates the keys directory with `os.mkdir(path, 0o700)` and `chmod(..., follow_symlinks=False)`. Regression: `test_keys_dir_created_0700_with_permissive_umask`.

### F7 — `safe_under` resolved through a symlink parent under the project (Low) — FIXED

A symlink `handoffs/` pointing outside the project made `safe_under(root, "handoffs/...")` fail with a path-escape error after `resolve()`, which was fail-closed, but the explicit symlink check only looked at the final candidate.

**Fix:** `_refuse_symlink_chain` walks lexical ancestors under the project root and refuses any symlink component. Regression: `test_safe_under_refuses_symlink_parent`.

### F8 — Supervisor and doctor printed raw exception text (Low) — FIXED

Crash logs used `crashed: {exc}` and doctor used `ledger unreachable: {exc}`. Probes did not observe password or PEM leakage, but DSN or key-path errors could include secret-looking material.

**Fix:** Prefixed supervisor logs and doctor ledger errors pass through `redact_string`. Regression: `test_doctor_redacts_dsn_password_and_omits_env_values`.

### F9 — `system_notifier` could be chosen as a human or agent id (Low) — FIXED

Init always registers `system_notifier`. A colliding agent id failed later with a principal-kind error rather than a clear reserved-id refusal.

**Fix:** `validate_principal_id` rejects `system_notifier`. Regression: `test_answers_yaml_type_errors_and_reserved_ids`.

## Attack-surface checklist

| Item | Result at `57e7c5d` | After fixes |
| --- | --- | --- |
| Key files 0600 / keys dir 0700 | Final modes correct; keys dir mkdir used umask then chmod | Keys dir created at 0700 |
| umask 000 | Key files still 0600; keys dir briefly 0777 | Keys dir created 0700 |
| Symlink project dir | Init refused | Init, `up`, and `doctor` refuse |
| `db_path` / `handoff_dir` `../` escape | Refused | Unchanged |
| `--force` backup dest symlink | Wrote through; key backup leaked PEM | Exclusive no-follow unique backups |
| `--force` backup name collision | Same-second clobber | Unique suffix |
| Admin password in files / `.env.example` / ledger | Not present | Unchanged |
| Password on CLI flag / shell history | No `--admin-password` flag; env name only | Unchanged |
| Answers YAML `!!python` / secret fields | Rejected / not copied | Unchanged; type errors now `InitError` |
| Overwrite without `--force` | Refused | Unchanged |
| `up` bind default | `127.0.0.1`; `0.0.0.0` refused | Unchanged |
| Occupied console port | Restart storm | Preflight fail-fast |
| SIGTERM | Clean stop | Unchanged |
| Child env leakage | Threads, no children | Unchanged |
| Doctor secret values | Names only | Unchanged; errors redacted |
| Cached verify tamper SQLite | Detected payload/signature/hash/table tamper | Unchanged; extra regression tests |
| Cached verify tamper Postgres | Detected payload/signature/table tamper | Unchanged; extra regression tests |
| Flowchart XSS / goal filter | SVG escaped; other goal omitted | Unchanged; extra regression test |
| MCP tools | Agent 23, admin 11 | Unchanged |

## Independent verification

Environment: fresh virtualenv at `/tmp/flowtroupe-v090-verify`, editable install from this tree, Python 3.12.3. PostgreSQL DSN `postgresql://flowtroupe:flowtroupe@127.0.0.1:5432/flowtroupe`.

### Baseline at `57e7c5d` (before fixes)

- `pytest -W error --cov=flowtroupe` with Postgres: **383 passed**, **90%**.
- Probe: `--force` backup symlink overwrote a victim file with `policy.yaml`.
- Probe: `--force` key backup symlink wrote `BEGIN PRIVATE KEY` into the victim file.
- Probe: same-second backup clobber replaced `KEEP_ME`.
- Probe: doctor accepted a symlink `keys/` directory.
- Probe: occupied console port produced three crash/restart cycles in ~2s.
- SQLite cached `verify_chain` detected payload, signature, hash, and principals-table tamper.
- Postgres cached `verify_chain` detected payload, signature, and principals-table tamper.
- Flowchart SVG escaped `<script>`; goal filter omitted the other goal's task.
- Non-interactive init of `marketing-team`, `support`, `research`, and `blank` succeeded; doctor healthy; keys `0600`/`0700`.
- Interactive README quickstart `flowtroupe init` succeeded on a TTY with defaults.
- `flowtroupe up --only console,report` bound loopback; `Host: evil.example` returned 421; SIGTERM stopped cleanly.
- MCP counts: agent **23**, admin **11**. `flowtroupe demo` reported the same counts.
- Version metadata: `pyproject.toml`, `server.json`, and package `__version__` were `0.9.0`. CHANGELOG had `[0.9.0]`. `server.json` description length **95**. README kept `mcp-name: io.github.xxx0438/flowtroupe`.
- PyPI latest at review time was still **0.8.0**, so `pip install flowtroupe` from the index does not yet provide the 0.9.0 wizard. Source install of this tree does. This review does not tag or release.

### After fixes

| Check | Result |
| --- | --- |
| Fresh venv `pip install -e '.[dev,postgres]'` | Succeeded |
| `pytest -W error --cov=flowtroupe` with Postgres | **394 passed**, **90%** coverage (78.87s) |
| `flowtroupe init --non-interactive --template <each> --generate-admin-password` | All four templates wrote policy/config/permissions/`.env.example` and `0600` keys in a `0700` dir |
| `flowtroupe doctor` on each template project | Healthy; no password or PEM in output |
| `flowtroupe up --only console` | Bound loopback, stopped on SIGTERM |
| README EN and ZH three-command quickstart | Present; TTY `flowtroupe init` completed with defaults; `flowtroupe up` documented as step 3 |
| MCP tool lists in process | Agent 23, admin 11 — matches README EN and ZH |
| `pyproject.toml` / `server.json` / CHANGELOG `[0.9.0]` | Version 0.9.0; security notes include this review's fixes |
| Re-probe of F1–F5 | Victim file unchanged; backup `KEEP_ME` preserved; symlink keys dir refused; occupied port refused; bad YAML types raise `InitError` |

Admin MCP tools confirmed in process (11): `admin_register_principal`, `admin_change_principal_kind`, `admin_grant_permission`, `admin_revoke_permission`, `admin_list_permissions`, `admin_record_approval`, `admin_list_pending_approvals`, `admin_create_checkpoint`, `admin_rollback_memory`, `admin_verify_ledger`, `admin_clear_principal_taint`.

Agent MCP tools confirmed in process (23): `ledger_assign_task`, `ledger_register_action`, `ledger_request_approval`, `ledger_execute_action`, `ledger_list_pending_approvals`, `ledger_get_causal_chain`, `ledger_attach_decision`, `ledger_import_boxrouter_execution`, `ledger_record_outcome`, `ledger_export_otel`, `ledger_get_summary`, `ledger_detect_faults`, `ledger_record_cost`, `ledger_get_cost_rollup`, `ledger_push_otel`, `ledger_list_permissions`, `ledger_record_input`, `ledger_record_credential_use`, `ledger_record_memory_event`, `ledger_export_siem`, `ledger_replay_timeline`, `ledger_rollback_memory`, `ledger_counterfactual_replay`.

## Residual Low risk (accepted)

- Init follows parent-directory symlinks when resolving `--project-dir` (for example `link/nested` where `link` is a symlink). The project path itself is refused if it is a symlink. Refusing every ancestor would break layouts such as macOS `/tmp` → `/private/tmp`.
- Generated console passwords are printed once to stdout. Operators who capture CI logs will retain that one-time output. Passwords are still not written to project files.
- Cached `verify_chain` skips Ed25519 recompute when a fingerprint-checked snapshot still matches every stored event field. Any field change invalidates the snapshot and fail-closes. Hash recompute still runs for events outside the intact prefix.
- `report-serve` / `up` load agent private keys so `/v1/record` can append after verifying the caller. Listeners stay on loopback unless an operator edits bind addresses and the underlying servers still refuse non-loopback without an explicit allow-remote path.
- An operator can edit `flowtroupe.yaml` after init. `up` still refuses non-loopback console/report binds without the existing allow-remote checks.
- CHANGELOG `[Unreleased]` compare currently points at `v0.9.0...HEAD` even though v0.9.0 is untagged. That matches the existing changelog convention.
- This review does not tag or release.

## Conclusion

v0.9.0 at `57e7c5d` added the team onboarding wizard, supervised `up`, doctor/status, shared verify-chain helpers, and flowchart performance work. The High `--force` backup symlink issue, plus the Medium backup-clobber, symlink keys-dir, and port-conflict restart-storm issues, are fixed on this branch with regression tests. Independent verification of the patched tree passed. **Verdict: PASS.** Do not treat this document as a release; v0.9.0 is still untagged.
