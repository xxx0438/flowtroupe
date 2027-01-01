# FlowTroupe v0.12.0 challenge review

**Subject:** FlowTroupe (AGPL-3.0-only, Copyright Yizhi Liu)  
**Reviewed commit:** `8b55da3` (`main` at review start, PR #54; includes PRs #50 `34357fe`, #51 `1777a69`, #52 `1eaf1cb`, and #53 `d404e5e`)  
**Last tagged release:** v0.11.0 (`711e8f4`)  
**Review type:** adversarial security review of one-line install, `flowtroupe quickstart`, Docker / GHCR publish, enforcement coverage, and CLI approve/reject tamper halt, plus independent verification  
**Date:** 2027-01-01 (UTC)

PR #56 (`8703def`, external checkpoint anchoring) and PR #55 (`b7cb7a2`, quickstart CI per-step timeouts) merged to `main` while this review was in progress. The fix branch includes both. This review does not re-audit rollback anchoring. P0-H / P0-I work stayed on separate branches. After #55, CI still bootstraps uv from `astral.sh` with connect and overall timeouts; that download is a CI runner step, not the published FlowTroupe installer.

## Overall verdict

| Stage | Verdict |
| --- | --- |
| `8b55da3` as shipped | **FAIL** — Medium findings on installer remote-code execution, a one-time admin password that could be generated and never shown, coverage inventory lists that returned forged `fully_governed` rows after table tamper, adapter observations that hid uninventoried tools after an agent auto-report, and Docker docs that published the console on all host interfaces |
| After the fixes in this review | **PASS** — every Medium finding is fixed and covered by tests; remaining items are Low residual risk |

PASS is issued only because the Medium findings below were fixed and re-verified. This review does **not** tag or release v0.12.0.

## Area verdicts (after fixes)

| Area | Verdict | Notes |
| --- | --- | --- |
| `install.sh` / `install.ps1` supply chain | **PASS** | HTTPS GitHub Pages URLs, published SHA-256 files match the scripts, no `sudo` / elevation, no download or `eval` of any installer other than the documented FlowTroupe script. Missing uv/pipx falls back to a user virtualenv |
| Quickstart credential handling | **PASS** | Generated admin password is printed once on stdout, is absent from home files and ledger events, and is printed before the console bind. A second run does not reprint or rotate keys |
| Quickstart filesystem and bind | **PASS** | POSIX home `0700`, keys `0600`, SQLite `0600`. Windows refuses symlink homes/keys and documents user-profile ACL behavior. Local console binds `127.0.0.1`. Demo agent is labeled fictional |
| Docker / GHCR | **PASS** | Image runs as uid 10001 `flowtroupe`. No secrets baked in. `.dockerignore` excludes `.env` and `*.pem`. GHCR workflow permissions are `contents: read` and `packages: write`. Docs publish `127.0.0.1:8080:8080` |
| Coverage inventory and reports | **PASS** | Agents cannot register or assert coverage. Empty inventory is `unknown`. Reports always set `universal_enforcement: false`. CLI list, Admin MCP list, report, and `GET /api/coverage` fail closed after tamper. SQLite and Postgres migrations create the additive tables |
| CLI approve / reject tamper halt | **PASS** | `flowtroupe approve` and `flowtroupe reject` halt with `LedgerIntegrityError` when `fail_closed_on_tamper` is set, matching HumanOps |
| Docs accuracy | **PASS** | README EN/ZH one-liners, MCP 23/18, CHANGELOG `[0.12.0]`, version `0.12.0` in `pyproject.toml` and both `server.json` fields, `server.json` description length 95, README `mcp-name: io.github.xxx0438/flowtroupe`, copyright Yizhi Liu |
| Independent verification | **PASS** | Fresh venv, `pytest -W error` with coverage and Postgres, local equivalents of the README one-liners against a 0.12.0 wheel, installer venv path, Docker image, MCP counts, version metadata, copyright holder |

## Findings

Severity is the impact at `8b55da3`. Fix status is after this review.

### F1 — Installers executed a third-party remote installer (Medium) — FIXED

`site/install.sh` downloaded `https://astral.sh/uv/install.sh` with `curl -LsSf` or `wget -qO-` and piped it to `sh` when neither uv nor pipx was present. `site/install.ps1` ran `irm https://astral.sh/uv/install.ps1 | iex`. Those downloads were outside the documented FlowTroupe installer, were not covered by the published FlowTroupe SHA-256 files, and `curl`/`wget` were not pinned to HTTPS. The scripts did not call `sudo`. Published Pages hashes matched `main` at review time (`install.sh` `f8ed7f92…`, `install.ps1` `8e98f765…`).

**Fix:** Both installers detect uv, pipx, or local Python. When uv and pipx are absent they create a user virtualenv and install FlowTroupe with that Python. They do not download or execute any other remote installer. Documented POSIX downloads use `curl --proto '=https' --tlsv1.2`. Package arguments are passed after `--`. README EN/ZH and `docs/quickstart.md` document SHA-256 verification for both scripts. Regression: `tests/test_v012_quickstart.py::test_install_scripts_and_hashes`. Re-probe: isolated `HOME`/`PATH` without uv or pipx installed the local wheel through the venv path and ran `flowtroupe quickstart --no-serve`. New hashes: `install.sh` `2000e6f5978dea612d631f425b6458b2c5fd4e1c8dfb276885965b4a4de67145`, `install.ps1` `a76824e7b2a549b490e3ebdb37c06fea992efaa649eee1421563e9cec979fc6d`.

### F2 — First-run admin password could be generated and never shown (Medium) — FIXED

Quickstart wrote `password_printed: true` during `prepare_quickstart`, before the password was printed. The banner printed the password only after the console became healthy. A first run that found the console port already in use exited with empty stdout. The generated password was not stored in plaintext, so it was lost. A second run then claimed the password had been shown on the first start.

**Fix:** `run_quickstart` prints the one-time password before the console bind and sets `password_printed` only after that print. A reuse banner distinguishes a password that was shown from one that was generated and never printed, and the reset command includes `--admin-principal-id` and `--admin-key-file`. Regression: `test_quickstart_prints_password_before_console_bind_failure`. Re-probe: occupied-port first run printed the password, files still omitted it, and the second run did not reprint it.

### F3 — Coverage inventory lists returned forged classes after tamper (Medium) — FIXED

`verify_chain` already failed after `UPDATE coverage_inventory SET coverage_class = 'fully_governed'`. `flowtroupe coverage report` also failed closed. `flowtroupe coverage list` exited 0 and printed the forged `fully_governed` row. Admin MCP `admin_list_coverage` returned the same forged class. An operator listing inventory after tamper would see a human assertion that was never signed.

**Fix:** CLI `coverage list` verifies the chain when `fail_closed_on_tamper` is set. Admin MCP `admin_list_coverage` uses `HumanOps.list_coverage()`, which runs the same tamper check as the coverage report. Regression: `test_cli_coverage_list_fails_closed_after_tamper` and the Admin MCP tamper assertion in `test_console_and_admin_mcp_coverage_report_fail_closed_on_tamper`. Re-probe after the fix: CLI list exits non-zero and does not print `fully_governed`; Admin MCP list raises.

### F4 — Adapter auto-report hid uninventoried runtime tools (Medium) — FIXED

`observe_execution_attempt` treated a name as inventoried when it appeared in adapter auto-report rows and no human inventory existed (`human_inventory or inventory`). An agent that called `report_adapter_coverage` for `wire_transfer` then invoked that tool produced no `uninventoried_runtime_tool` observation. Agents still could not assert `fully_governed`. The detective finding disappeared.

**Fix:** Only human-registered or human-asserted inventory names count as inventoried. An empty human inventory still records the finding. Regression: `test_empty_human_inventory_still_records_uninventoried_runtime_tool` and `test_runtime_tool_missing_from_human_inventory_is_detected`. Re-probe: after this fix, adapter auto-report of `wire_transfer` followed by `observe_execution_attempt` records `uninventoried_runtime_tool`.

### F5 — Docker docs published the console on all host interfaces (Medium) — FIXED

README EN/ZH, `docs/quickstart.md`, CHANGELOG, and the Dockerfile comment used `docker run --rm -p 8080:8080 …`. Inside the container the console binds `0.0.0.0` so the published port works. `-p 8080:8080` maps that port on every host interface, which contradicts the local default bind of `127.0.0.1`.

**Fix:** Documented and CI Docker publishes use `127.0.0.1:8080:8080` (CI: `127.0.0.1:${port}:8080`). README EN/ZH state that the host mapping must stay on loopback. Re-probe: image `flowtroupe:v012-review` ran as uid 10001, printed the one-time password, stored the ledger at `0600`, and listened on host `127.0.0.1:18080`.

### F6 — CHANGELOG `[0.12.0]` was incomplete (Low) — FIXED

`main` already had a `[0.12.0]` heading for the quickstart work, while PRs #51, #52, #53, and #54 remained under `[Unreleased]`.

**Fix:** Those notes, including the offline audit package, now sit in `[0.12.0]` with a Security section for this review’s fixes. `[Unreleased]` is empty.

### F7 — Windows key-permission behavior was undocumented (Low) — FIXED

POSIX `0700` / `0600` modes were documented. Windows cannot express those Unix bits; FlowTroupe refuses symlink homes and keys and relies on the user-profile ACL.

**Fix:** README EN/ZH and `docs/quickstart.md` state that Windows behavior.

### F8 — CI Docker publish used all host interfaces (Low) — FIXED

The `quickstart-docker` job published `-p "${port}:8080"`.

**Fix:** The job now publishes `127.0.0.1:${port}:8080`.

## Attack-surface checklist

| Item | Result at `8b55da3` | After fixes |
| --- | --- | --- |
| Installer HTTPS | Pages URLs were HTTPS; uv bootstrap used `curl -LsSf` / `wget -qO-` without a proto pin | Documented downloads pin HTTPS; installers no longer fetch a second remote installer |
| Remote `eval` / `iex` | `install.sh` piped the uv installer to `sh`; `install.ps1` used `iex` on the uv installer. README `curl \| sh` and `irm \| iex` evaluate only the documented FlowTroupe installer | Only the documented FlowTroupe installer is evaluated |
| Published SHA-256 | Matched `main` scripts | Match the rewritten scripts; Pages will publish the new hashes after this change lands on `main` |
| Silent sudo / elevation | None | Unchanged |
| One-time admin password | Printed after a healthy console; a bind failure hid it; files did not store it | Printed before bind; still absent from files and events |
| Idempotent re-run | Keys were not rotated; password was not reprinted; a failed first start falsely claimed the password had been shown | Re-run still does not rotate or reprint; banner is accurate |
| POSIX modes | Home `0700`, keys `0600`, DB `0600` | Unchanged |
| Windows ACL | Runtime refused symlinks; user docs omitted ACL behavior | Documented |
| Local bind | Console `127.0.0.1` | Unchanged |
| Demo labeling | `Fictional Demo Drafter (example data)` | Unchanged |
| Docker user / secrets | `USER flowtroupe` uid 10001; no baked keys | Unchanged; `.dockerignore` also excludes `.env` |
| GHCR workflow | Tag-only publish; `contents: read`, `packages: write` | Unchanged |
| Agent self-assert coverage | `HumanApprovalOnlyError` | Unchanged |
| Universal enforcement claim | Reports set `universal_enforcement: false` | Unchanged |
| Coverage fail-closed | Report and `GET /api/coverage` failed closed; list paths did not | List paths fail closed |
| Adapter detective findings | Hidden after agent auto-report with empty human inventory | Recorded |
| SQLite / Postgres coverage migrations | Additive `CREATE TABLE IF NOT EXISTS` | Unchanged; Postgres round-trip and legacy migration tests passed |
| CLI approve / reject tamper | Halted with `LedgerIntegrityError` | Unchanged |
| MCP counts | Agent 23, admin 18 | Unchanged |
| Version metadata | `0.12.0` in package, pyproject, both `server.json` fields | Unchanged |
| `server.json` description | 95 characters | Unchanged |
| README `mcp-name` | `io.github.xxx0438/flowtroupe` | Unchanged |
| Copyright | Yizhi Liu | Unchanged |

## Independent verification

Environment: virtualenv at `/tmp/flowtroupe-v012-review`, editable install from this tree, Python 3.12.3. PostgreSQL DSN `postgresql://flowtroupe:flowtroupe@127.0.0.1:5432/flowtroupe`. Docker 29.1.3. Public PyPI at review time was still **0.11.0**, so the README `uvx` / `pipx` / `pip` / `curl … \| sh` one-liners cannot install 0.12.0 until that package is published. GHCR `ghcr.io/xxx0438/flowtroupe` returned 401/403 without a published `v*` tag. Local equivalents used a 0.12.0 wheel built from this tree.

### Baseline at `8b55da3` (before fixes)

- Fresh venv `pip install -e '.[dev,postgres]'`, `pytest -W error --cov=flowtroupe` with Postgres: **507 passed**, **6 skipped**, **91%** (97.91s).
- Probe: `install.sh` piped `https://astral.sh/uv/install.sh` to `sh`; `install.ps1` ran `irm … \| iex`. Pages hashes matched those scripts.
- Probe: occupied console port on first `quickstart` printed nothing; the second run claimed the password had been shown on the first start.
- Probe: after coverage-table tamper, `verify_chain` failed and `coverage report` exited 1; `coverage list` exited 0 and printed `fully_governed`; Admin MCP `admin_list_coverage` returned `fully_governed`.
- Probe: `report_adapter_coverage(..., tool_names=["wire_transfer"])` then `observe_execution_attempt("wire_transfer")` recorded no finding.
- Probe: CLI `approve` and `reject` against a tampered event both exited 1 with `LedgerIntegrityError`.
- Version metadata: package, `pyproject.toml`, and both `server.json` fields were `0.12.0`. `server.json` description length **95**. README kept `mcp-name: io.github.xxx0438/flowtroupe`. MCP counts: agent **23**, admin **18**. CHANGELOG still listed later PRs under `[Unreleased]`.

### After fixes

| Check | Result |
| --- | --- |
| Fresh venv `pip install -e '.[dev,postgres]'` | Succeeded; `__version__` 0.12.0 |
| `pytest -W error --cov=flowtroupe` with Postgres | **526 passed**, **6 skipped**, **91%** coverage (106.72s) after every fix in this review, including PRs #55 and #56 from `main` |
| `pip install <wheel> && flowtroupe quickstart --no-serve` | Home `0700`, keys `0600`, DB `0600`, bind `127.0.0.1`, password printed once and absent from files, demo labeled fictional, second run reused keys and did not reprint the password |
| `uvx --from <wheel> flowtroupe quickstart --no-serve` | Console URL `http://127.0.0.1:18772`, fictional demo labeled |
| `pipx run --spec <wheel> flowtroupe quickstart --no-serve` | Same first-run banner and dry-run MCP snippet |
| `install.sh` with uv and pipx absent | User venv install of the local wheel, then quickstart |
| `flowtroupe quickstart --serve-seconds 8` | Listening on `127.0.0.1:18775` only |
| Docker `quickstart` with `-p 127.0.0.1:18080:8080` | Healthy console, uid 10001, password printed, DB `0600`, host listen `127.0.0.1:18080` |
| Occupied-port re-probe | Password printed before the bind error; files omitted it |
| Coverage list / MCP list tamper re-probe | Fail closed |
| Adapter auto-report re-probe | Uninventoried finding recorded |
| README EN and ZH | HTTPS curl pin, SHA-256 verify, Docker loopback publish, MCP 23/18, Windows ACL note |
| MCP tool lists in process | Agent 23, admin 18 |
| `pyproject.toml` / `server.json` / CHANGELOG `[0.12.0]` | Version 0.12.0; Security notes include this review’s fixes |
| `tests/test_copyright_holder.py` | Passed; copyright holder Yizhi Liu |
| README `mcp-name` | `mcp-name: io.github.xxx0438/flowtroupe` |

Admin MCP tools confirmed in process (18): `admin_register_principal`, `admin_change_principal_kind`, `admin_grant_permission`, `admin_revoke_permission`, `admin_list_permissions`, `admin_record_approval`, `admin_list_pending_approvals`, `admin_create_checkpoint`, `admin_rollback_memory`, `admin_verify_ledger`, `admin_clear_principal_taint`, `admin_list_permission_templates`, `admin_apply_permission_template`, `admin_policy_dry_run`, `admin_list_coverage`, `admin_coverage_report`, `admin_register_coverage_item`, `admin_assert_coverage`.

Agent MCP tools confirmed in process (23): `ledger_assign_task`, `ledger_register_action`, `ledger_request_approval`, `ledger_execute_action`, `ledger_list_pending_approvals`, `ledger_get_causal_chain`, `ledger_attach_decision`, `ledger_import_boxrouter_execution`, `ledger_record_outcome`, `ledger_export_otel`, `ledger_get_summary`, `ledger_detect_faults`, `ledger_record_cost`, `ledger_get_cost_rollup`, `ledger_push_otel`, `ledger_list_permissions`, `ledger_record_input`, `ledger_record_credential_use`, `ledger_record_memory_event`, `ledger_export_siem`, `ledger_replay_timeline`, `ledger_rollback_memory`, `ledger_counterfactual_replay`.

## Residual Low risk (accepted)

- README `curl … \| sh` and `irm … \| iex` evaluate the documented FlowTroupe installer. Operators who want a hash check first can use the documented download-and-verify steps.
- Public one-liners install whatever PyPI currently serves. At review time that was 0.11.0. The GHCR `quickstart` image is published only on `v*` tags.
- `docker logs` retains the one-time admin password because it was printed to container stdout. The password is not written into the `/data` volume.
- GitHub Pages continues to serve the previous installer hashes until this change is on `main` and the Pages workflow deploys `site/`.
- PR #55 landed on `main` during this review and is included on the fix branch. CI still installs uv from `astral.sh` with timeouts; the published `install.sh` / `install.ps1` no longer do that.
- PR #56 landed on `main` during this review. CHANGELOG `[0.12.0]` records that anchoring work. This document does not treat rollback anchoring as independently re-verified.
- Coverage reports describe declared inventory and observed FlowTroupe entry points. They do not claim OS-level or network-level enforcement.
- CHANGELOG `[Unreleased]` compare still follows the existing convention while v0.12.0 is untagged.
- This review does not tag or release.

## Conclusion

v0.12.0 at `8b55da3` added strategy and security docs, CLI approve/reject tamper halt, enforcement coverage, one-line install, `flowtroupe quickstart`, and the offline audit package. No High finding was confirmed. The Medium findings on installer remote execution, the hidden first-run password, coverage list tamper, adapter-hidden detective findings, and Docker host publish are fixed on this branch with regression tests, along with cheap Low fixes for CHANGELOG completeness, Windows permission docs, and CI loopback publish. Independent verification of the patched tree passed. **Verdict: PASS.** Do not treat this document as a release; v0.12.0 is still untagged.
