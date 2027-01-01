# FlowTroupe v0.7.0 challenge review

**Subject:** FlowTroupe (AGPL-3.0-only, Copyright MachineryAEO)  
**Reviewed commit:** `d809139` (`main`, PR #32)  
**Last tagged release:** v0.5.0 (v0.6.0 and v0.7.0 remain untagged)  
**Review type:** adversarial security review of metrics, run export, MCP client config, and the static demo, plus independent verification  
**Date:** 2027-01-01 (UTC)

## Overall verdict

| Stage | Verdict |
| --- | --- |
| `d809139` as shipped | **FAIL** — one High finding and several Medium findings on export redaction, tamper-halt, metrics attribution, `mcp-config --install`, Pages action pins, and the PDF extra |
| After the fixes in this review | **PASS** — every High and Medium finding is fixed and covered by tests; remaining items are Low residual risk |

PASS is issued only because the High/Medium findings below were fixed and re-verified. This review does **not** tag or release v0.7.0.

## Area verdicts (after fixes)

| Area | Verdict | Notes |
| --- | --- | --- |
| XSS / HTML injection in exported reports | **PASS** | Ledger text is HTML-escaped. Flowchart SVG is omitted when it contains script, event handlers, `javascript:`, `foreignObject`, iframe, or `xlink:href`. Exported HTML carries a restrictive CSP meta tag |
| Data leakage in exported reports | **PASS** | Approval, story, and console targets use default-deny host-only redaction. URL userinfo, path, query, and secret-like bare targets are not written into HTML/PDF. Tool-arg secrets such as `Authorization` and `api_key` stay out of the report |
| `file://` or script injection in export | **PASS** | No `file://` fetch path. Script tags in ledger fields are escaped. SVG active content is dropped |
| PDF generator risks | **PASS** | PDF uses ReportLab `canvas.drawString`, not `rl_safe_eval`. Extra now requires `reportlab>=5.1.3` (CVE-2026-157026 / CVE-2026-149215 floor). Missing extra still falls back to HTML |
| RBAC on export endpoints | **PASS** | Anonymous `/api/run-export` returns 401. Viewer and higher roles can export. Multi-user `/api/health` stays 401 until sign-in |
| CSRF on export | **PASS** | Export is GET. Session cookies are `SameSite=Strict`. Cookie POSTs still require CSRF |
| Tamper-halt of export / metrics writes | **PASS** | `record_step_metrics` and `record_cost` refuse writes when the hash chain fails. Export remains a read and shows a failed-verification banner |
| Metrics forgery / cost spoofing | **PASS** | Events are signed with the authenticated actor. Agents, CI, and system principals can attribute samples only to themselves. A human may still attribute a sample to another registered principal |
| Cost calculation never invents values | **PASS** | USD cost is filled only when model, both token counts, and prices exist. Non-finite and negative costs are rejected. Missing samples stay unknown |
| `mcp-config` path / symlink / backup safety | **PASS** | `--install` refuses symlink files and parent directories, writes atomically, and keeps unique backups. Dry-run remains the default |
| Secrets in client configs | **PASS** | Generated entries store key-file paths, never PEM bodies. Dry-run printing redacts secret-looking values already present in a merged client config; `--install` still writes the real merge |
| Cross-platform config paths | **PASS** | Claude Desktop uses macOS / Windows / Linux defaults. Cursor, VS Code, and Windsurf paths match the documented clients. `generic` has no default path and requires `--config-path` to install |
| Demo site data, trackers, CSP | **PASS** | `site/` is labeled fictional example data, contains no unredacted `partners@` addresses, loads no third-party trackers, and now includes CSP meta tags. Console JS parses SVG with `DOMParser` and does not use `innerHTML` |
| GitHub Pages workflow | **PASS** | `contents: read`, `pages: write`, `id-token: write`. Actions pinned to commit SHAs |
| Independent verification | **PASS** | Fresh venv, `pytest -W error` with coverage with and without ReportLab, CLI export, `mcp-config` dry-run for every client, `flowtroupe demo --ui`, README EN+ZH commands, MCP counts, live demo URL |

## Findings

Severity is the impact at `d809139`. Fix status is after this review.

### F1 — Metrics and cost writes succeeded after ledger tamper (High) — FIXED

After `step_metrics` was edited so `verify_chain()` failed, `record_step_metrics` and `record_cost` still appended signed events. Other mutating ledger writes already halted.

**Fix:** `RunLedger._assert_chain_writable` runs before both writes when `fail_closed_on_tamper` is set. Export remains available as an audit read and prints the failed-verification banner. Regression: `tests/test_v070_review_fixes.py::test_metrics_and_cost_writes_fail_closed_on_tamper`.

### F2 — Export and story masks leaked URL secrets and secret-like targets (Medium) — FIXED

`_mask_target` treated any `@` as an email, so `https://alice:SuperSecretPass@api.example.com/v1/pay?token=abc123` became `[REDACTED]@api.example.com/v1/pay?token=abc123`. `mask_target` kept URL userinfo. Bare secret-like targets such as `sk-live-...` were left unchanged because they were neither emails nor URLs. HTML export of that URL leaked `abc123`.

**Fix:** `_mask_target` and `mask_target` now delegate to `redact_target_host_only`, which keeps scheme+host for URLs, `[REDACTED]@domain` for emails, and `[REDACTED]` for secret-like values. Regression: `test_export_redacts_url_credentials_query_and_secret_targets`, `test_mask_helpers_use_default_deny_host_only_redaction`.

### F3 — CI and system principals could attribute metrics or cost to another agent (Medium) — FIXED

Agents were already blocked from spoofing another `principal_id`. `ci_pipeline` and `system_cron` could still record `principal_id="agent_mail"` with an attacker-chosen cost. Human attribution to another principal remains intended.

**Fix:** Non-human principals may attribute metrics and cost only to themselves. The attributed principal must exist. Agent error strings are unchanged. Regression: `test_non_human_cannot_attribute_metrics_or_cost_to_another_principal`. Existing `test_record_cost_agent_attribution` and human-attribution coverage still pass.

### F4 — `mcp-config --install` followed symlinks and could clobber backups (Medium) — FIXED

`--install` wrote through a symlink and overwrote the target file. A second install in the same UTC second could reuse the same `.bak-TIMESTAMP` name. Dry-run also printed secret-looking env values already present in the existing client config.

**Fix:** Config files and parent directories that are symlinks are refused for read and write. Writes use a temp file plus `os.replace`. Backups use `follow_symlinks=False` and a unique suffix if the name exists. Printed JSON redacts secret-looking fields and values; the installed file keeps the real merge. Regression: `test_mcp_config_refuses_symlink_destination_and_parent`, `test_mcp_config_backup_does_not_clobber_existing_backup`, `test_mcp_config_dry_run_redacts_existing_secrets`.

### F5 — GitHub Pages workflow used unpinned action tags (Medium) — FIXED

`.github/workflows/pages.yml` already limited permissions to `contents: read`, `pages: write`, and `id-token: write`, but `actions/checkout@v7`, `configure-pages@v5`, `upload-pages-artifact@v3`, and `deploy-pages@v4` were mutable tags.

**Fix:** Each action is pinned to the commit SHA of the previously used release (`checkout` v7.0.1, `configure-pages` v5.0.0, `upload-pages-artifact` v3.0.1, `deploy-pages` v4.0.5). Regression: `test_demo_site_files_are_labeled_example_data_and_bilingual` now requires 40-character SHAs.

### F6 — PDF extra allowed vulnerable ReportLab releases (Medium) — FIXED

`flowtroupe[pdf]` required `reportlab>=4.0`. ReportLab before 5.1.0 is affected by CVE-2026-157026 (`rl_safe_eval` sandbox bypass); before 5.1.3 by CVE-2026-149215 (denial of service). FlowTroupe PDF generation uses `canvas.drawString` and does not call `rl_safe_eval`, but the extra still permitted those releases.

**Fix:** `pdf = ["reportlab>=5.1.3"]`. Fresh install resolved ReportLab 5.2.0. Regression: `test_pdf_extra_requires_patched_reportlab`.

### F7 — Exported HTML and the demo site had no CSP; SVG sanitizer only stripped `<script` (Low) — FIXED

HTML export escaped text but had no Content-Security-Policy. The SVG guard only dropped markup containing `<script`. The static demo site likewise had no CSP meta tag. GitHub Pages cannot set custom response headers, so a meta tag is the available control.

**Fix:** Exported HTML includes a CSP that allows only inline styles. SVG with event handlers or other active content is omitted. `site/index.html` and `site/console.html` include CSP meta tags (`index.html` keeps `'unsafe-inline'` for its own language script; `console.html` allows only `'self'` scripts). Regression: export CSP assertion, `test_svg_onload_payload_is_stripped_from_html_export`, demo-site CSP assertions.

### F8 — Non-finite or negative cost values were accepted (Low) — FIXED

`record_step_metrics` accepted `cost_usd=inf`. `record_cost` accepted non-finite and negative amounts even though the MCP schema documents `minimum: 0`. `estimate_cost_usd` could theoretically overflow to a non-finite total.

**Fix:** Metrics and cost writes require a finite cost `>= 0`. `estimate_cost_usd` returns `None` for non-finite or negative results. `_as_float` drops non-finite adapter values. Regression: `test_non_finite_cost_is_rejected_and_never_invented`.

### F9 — `pytest -W error` failed on unclosed console `HTTPError` sockets (Low) — FIXED

At `d809139`, `pytest -W error --cov=flowtroupe` reported **320 passed, 1 failed**. The failure was `PytestUnraisableExceptionWarning` from unclosed `urllib.error.HTTPError` sockets in `tests/test_v070_metrics_export_mcp_demo.py`. CI did not use `-W error`, so `main` stayed green.

**Fix:** Those tests close the `HTTPError` objects. CI now runs `pytest -W error`. Pytest 9 renamed `faulthandler_timeout_exit_code` to `faulthandler_exit_on_timeout`; CI uses the current option so `-W error` does not fail on an unknown config warning. After the fixes, the suite is clean under `-W error`.

## Attack-surface checklist

| Item | Result at `d809139` | After fixes |
| --- | --- | --- |
| HTML escaping of step names and reasons | Present | Unchanged; still covered |
| Approval target redaction | Emails masked; URL query/userinfo and secret-like targets leaked | Host-only default-deny redaction |
| Tool-arg secrets in export | `Authorization` / `api_key` not copied into the report | Confirmed again on patched export |
| `file://` / script injection | No fetch of `file://`; scripts escaped | CSP added; SVG active content dropped |
| PDF generator | `drawString` only; extra allowed old ReportLab | Extra requires `reportlab>=5.1.3` |
| Anonymous export | 401 | Confirmed |
| Viewer export | Allowed | Confirmed on `demo --ui` |
| CSRF | GET export + `SameSite=Strict` | Unchanged |
| Tamper-halt on metrics/cost writes | Writes succeeded after tamper | Fail-closed |
| Export after tamper | Read succeeded with failed banner | Unchanged; appropriate for audit |
| Agent spoofing another agent | Blocked | Unchanged |
| CI/system spoofing another principal | Allowed | Blocked |
| Human attribution | Allowed | Unchanged, intended |
| Cost invention | Unknown unless model, tokens, and prices exist | Unchanged; non-finite results now stay unknown |
| `mcp-config` symlink / backup | Followed symlink; backup name collision possible | Refused / unique / atomic |
| Secrets in generated config | Key-file paths only | Unchanged; dry-run now redacts existing secrets |
| Demo labeled fictional | Yes | Confirmed on disk and live URL |
| Demo trackers | None | Confirmed |
| Pages permissions | Least privilege | Unchanged |
| Pages action pins | Mutable tags | SHA-pinned |

## Independent verification

Environment: fresh virtualenv at `/tmp/flowtroupe-v070-fresh`, editable install from this tree, Python 3.12.3. PostgreSQL DSN `postgresql://flowtroupe:flowtroupe@127.0.0.1:5432/flowtroupe`.

### Baseline at `d809139` (before fixes)

- `pytest -W error --cov=flowtroupe` with Postgres, without ReportLab: **320 passed, 1 failed, 90%**. Isolated export tests passed; the failure was the unclosed `HTTPError` warning under `-W error`.
- Probe of HTML export leaked URL query token `abc123` from an approval target.
- Probe of tamper: `record_step_metrics` and `record_cost` succeeded after chain failure.
- Probe of attribution: CI/system actors could record metrics/cost for `agent_mail`.
- Probe of `mcp-config --install`: write followed a symlink.
- Live demo `https://xxx0438.github.io/flowtroupe/` returned 200, labeled fictional, no trackers, no unredacted `partners@`. Live HTML did not yet include the CSP meta tags added in this review.
- MCP counts: agent **23**, admin **11**.
- Pages deploy and CI on `d809139` had succeeded. CI on that commit did not use `-W error`.

### After fixes

| Check | Result |
| --- | --- |
| Fresh venv `pip install -e '.[dev,postgres]'` | Succeeded; ReportLab absent |
| `pytest -W error --cov=flowtroupe` without ReportLab | **331 passed**, **90%** coverage |
| `pip install -e '.[dev,postgres,pdf]'` | ReportLab **5.2.0** |
| `pytest -W error --cov=flowtroupe` with ReportLab | **331 passed**, **91%** coverage; `export_run.py` **100%** |
| `flowtroupe examples run 01` then `metrics` / `export --format html` | Chain verified; HTML report written with CSP and no `<script>` |
| PDF without extra | Exit 1; message names `flowtroupe[pdf]` and HTML fallback |
| PDF with extra, `--lang zh` | `%PDF` file written |
| `mcp-config` dry-run for `claude-desktop`, `cursor`, `vscode`, `windsurf`, `generic` | Printed merged agent + admin servers; no files written; no PEM bodies |
| README EN and ZH `metrics` / `export` / `mcp-config --client cursor` commands | Match behavior |
| `flowtroupe demo` | `agent_mcp_tools_count=23`, `admin_mcp_tools_count=11` |
| `flowtroupe demo --ui --port 18770 --no-browser` | Login page 200; unauthenticated `/api/health` 401; demo-admin login succeeded; viewer HTML export 200 with CSP; `partners@` not present |
| MCP counts in process | Agent 23, admin 11 — matches README EN and ZH |
| `pyproject.toml` / `server.json` descriptions | Mention signed ledger, permissions, metrics, and audit export, matching the shipped commands |
| CHANGELOG `[0.7.0]` | Feature notes plus the security fixes from this review; `[Unreleased]` left empty |
| Live demo URL | 200; example-data labels present; no third-party trackers. CSP meta tags land on Pages after this change is merged to `main` |

Admin MCP tools confirmed in process (11): `admin_register_principal`, `admin_change_principal_kind`, `admin_grant_permission`, `admin_revoke_permission`, `admin_list_permissions`, `admin_record_approval`, `admin_list_pending_approvals`, `admin_create_checkpoint`, `admin_rollback_memory`, `admin_verify_ledger`, `admin_clear_principal_taint`.

Agent MCP tools confirmed in process (23): `ledger_assign_task`, `ledger_register_action`, `ledger_request_approval`, `ledger_execute_action`, `ledger_list_pending_approvals`, `ledger_get_causal_chain`, `ledger_attach_decision`, `ledger_import_boxrouter_execution`, `ledger_record_outcome`, `ledger_export_otel`, `ledger_get_summary`, `ledger_detect_faults`, `ledger_record_cost`, `ledger_get_cost_rollup`, `ledger_push_otel`, `ledger_list_permissions`, `ledger_record_input`, `ledger_record_credential_use`, `ledger_record_memory_event`, `ledger_export_siem`, `ledger_replay_timeline`, `ledger_rollback_memory`, `ledger_counterfactual_replay`.

## Residual Low risk (accepted)

- Export after tamper remains a read so an auditor can still download the failed-verification report.
- A signed-in human may attribute a metrics or cost sample to another registered principal. That is existing intended operator behaviour.
- Local CLI `--config-path` can write any path the operator can write. That is the documented override for a local installer.
- GitHub Pages cannot attach custom CSP response headers. The demo uses a CSP meta tag. `frame-ancestors` in a meta tag is ignored by browsers.
- `site/index.html` needs `script-src 'unsafe-inline'` for its own language toggle.
- The live Pages site continues to serve `d809139` until this change is merged to `main`. This review does not tag or release.
- CHANGELOG `[Unreleased]` compare currently points at `v0.7.0...HEAD` even though v0.7.0 is untagged. That matches the existing changelog convention used for v0.6.0.
- CI still uses `actions/checkout@v7` and `actions/setup-python@v7` tags. The Pages workflow, which holds `pages: write` and `id-token: write`, is SHA-pinned.

## Conclusion

v0.7.0 at `d809139` added signed per-agent metrics, HTML/PDF run export, MCP client config writing, and a static demo. The High tamper-halt gap on metrics/cost writes, plus Medium export-redaction, attribution, `mcp-config` symlink, Pages pin, and ReportLab floor issues, are fixed on this branch with regression tests. Independent verification of the patched tree passed. **Verdict: PASS.** Do not treat this document as a release; v0.7.0 is still untagged.
