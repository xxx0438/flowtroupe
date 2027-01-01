# FlowTroupe v0.10.0 challenge review

**Subject:** FlowTroupe (AGPL-3.0-only, Copyright Yizhi Liu)  
**Reviewed commit:** `7b69e42` (`main`, PR #41; includes PR #40)  
**Last tagged release:** v0.5.0 (v0.6.0 through v0.10.0 remain untagged)  
**Review type:** adversarial security review of the ICLA/CCLA documents, CLA Assistant workflow, community files, Dependabot, and the mobile one-tap approval page `/m/approve`, plus independent verification  
**Date:** 2027-01-01 (UTC)

## Overall verdict

| Stage | Verdict |
| --- | --- |
| `7b69e42` as shipped | **FAIL** — one High finding (the CLA workflow used `pull_request_target`, which GitHub blocks by default on this public repository, so every CLA run ended in `startup_failure` and the check never started) and one Medium finding (mobile approval details still loaded after ledger hash-chain tamper) |
| After the fixes in this review | **PASS** — every High and Medium finding is fixed and covered by tests, including the missing `cla-signatures` branch discovered once the CLA workflow actually ran; remaining items are Low residual risk |

PASS is issued only because the High/Medium findings below were fixed and re-verified. This review does **not** tag or release v0.10.0.

## Area verdicts (after fixes)

| Area | Verdict | Notes |
| --- | --- | --- |
| `pull_request_target` safety: no checkout or execution of PR code, no extra secrets, least privilege, pinned SHA | **PASS** | The shipped workflow already pinned `contributor-assistant/github-action@ca4a40a7d1004f18d9960b404b97e5f30a505a08`, used only `GITHUB_TOKEN`, and did not check out pull-request code. It never ran: GitHub's December 2026 default policy blocked `pull_request_target` on this public repo. The workflow now triggers on `pull_request` and `issue_comment`, still with no checkout and the same pin |
| Comment-trigger spoofing and allowlist bypass | **PASS** | The job starts only for `recheck` or the exact sign phrase. CLA Assistant records a signature only when the commenter's GitHub user id matches an unsigned committer. The allowlist is exact logins, with no wildcard |
| Signature branch tampering | **PASS** | Signatures live on `cla-signatures`, which the action requires to stay unprotected. After this review the workflow creates that branch and an empty `signatures/cla.json` when they are missing. Residual: a collaborator with write access can edit that branch |
| Dependabot config sanity | **PASS** | Weekly `pip` and `github-actions` updates, `open-pull-requests-limit: 5`, label `dependencies`. No extra ecosystems or unbounded PR floods |
| Mobile GET side effects | **PASS** | `GET /m/approve?...&decision=approve` returned 200, left the action `awaiting_approval`, and did not consume the open token. `GET /api/mobile/decide` returned 401 |
| Open-token entropy, hashing, expiry, single-use, binding | **PASS** | Tokens are `secrets.token_urlsafe(32)` (43 characters), stored as SHA-256, default TTL 15 minutes, single-use via `used_at IS NULL`, and bound to `action_id`. A token presented for a different action returned 401. Reuse returned 401 |
| Token leakage via Referer, logs, ledger, notification storage | **PASS** | `Referrer-Policy: no-referrer`. The UI `log_message` is a no-op. Ledger `notification.sent` / `notification.failed` payloads store the approval URL with `open=` stripped. The page removes `open` from the address bar after consume |
| CSRF, clickjacking, session fixation, login redirect | **PASS** | Decide requires a cookie session, `X-CSRF-Token`, and a matching Origin. Cookies are `HttpOnly; SameSite=Strict`. Login issues a new session id. The mobile login form has no `next=` redirect. Responses send `X-Frame-Options: DENY` and, after this review, CSP `frame-ancestors 'none'` |
| TOCTOU, replay / double-submit, rate limiting | **PASS** | The page posts the payload hash it displayed. A mismatched hash returned 409 and left the action awaiting approval. A second decide returned 409. Twelve bad open tokens produced 429 |
| RBAC: non-approvers and viewers | **PASS** | A view cookie cannot decide. A viewer session can view, matching the console pending list, and decide returned 403. An API token without a cookie session cannot decide |
| Tamper halt | **PASS** | Decide already failed closed. After this review, `/api/mobile/approval` also returns 409 when `verify_chain` fails, and the payload is not returned |
| XSS in payload summary | **PASS** | The HTML shell does not embed the payload. The renderer writes ledger text with `textContent` and does not use `innerHTML`. A `<script>` note stayed in the JSON summary and did not appear in the page HTML |
| Responsive layout and i18n | **PASS** | Phone viewport 390×844 showed agent, tool, target, full payload hash, and payload summary with no horizontal scroll. English and 中文 labels work. After this review, status values are localized (`待审批` / `已批准`) |
| CLA text matches the stated intent | **PASS** | Contributor keeps copyright. ICLA and CCLA grant Yizhi Liu a perpetual, worldwide, irrevocable, royalty-free copyright and patent license, including sublicense and relicense under commercial terms. Flags below are wording notes, not legal advice |
| Independent verification | **PASS** | Fresh venv, `pytest -W error` with coverage and Postgres, `/m/approve` HTTP and browser flows, README EN+ZH commands, MCP counts 23/11, CHANGELOG `[0.10.0]`, `server.json` description length 95, README `mcp-name` marker, copyright holder Yizhi Liu |

## Findings

Severity is the impact at `7b69e42`. Fix status is after this review.

### F1 — CLA workflow never started on this public repository (High) — FIXED

PR #40 added `.github/workflows/cla.yml` with `on.pull_request_target`. GitHub began blocking `pull_request_target` by default on affected public repositories on 2 December 2026 unless an Actions event policy allows it. Live runs on this repository all ended `startup_failure` with zero jobs, including the CLA community PR, the mobile-approval PR, and Dependabot PRs. `issue_comment` runs were skipped by the job `if`. The `cla-signatures` branch returned 404. Inbound pull requests therefore never received a CLA status, comment, or signature record.

The shipped workflow was otherwise the safer `pull_request_target` shape: pinned action SHA, `GITHUB_TOKEN` only, no `actions/checkout`, no `github.event.pull_request.head`. The failure was that the check did not run.

**Fix:** Trigger the same pinned, no-checkout workflow on `pull_request` and `issue_comment`. CONTRIBUTING records GitHub's default block, tells maintainers to inspect any pull request that edits `cla.yml`, and notes that `pull_request_target` can return after the owner enables a scoped Actions event policy for this file only. This review cannot change repository Actions settings. Regression: `tests/test_v010_community.py::test_cla_workflow_is_pinned_and_does_not_run_pr_code`.

### F2 — Mobile approval details still loaded after ledger tamper (Medium) — FIXED

Decide already failed closed through `HumanOps`. `GET /api/mobile/approval` did not call `verify_chain`. After a payload tamper that made `verify_chain` return false, an approver session still received HTTP 200 and the redacted payload summary. An approver could review and attempt to sign a view of a ledger that the rest of the console treats as untrusted.

**Fix:** When `fail_closed_on_tamper` is set, `/api/mobile/approval` verifies the chain and returns 409 with a generic `LedgerIntegrityError` message. Re-probe after the fix: view 409, decide 409, action still `awaiting_approval`. Regression: `tests/test_v010_mobile_approval.py::test_mobile_view_and_decide_fail_closed_on_tamper`.

### F3 — CSP lacked `frame-ancestors` (Low) — FIXED

Mobile and console responses already sent `X-Frame-Options: DENY`. The Content-Security-Policy omitted `frame-ancestors 'none'`, so a browser that honors CSP framing and ignores the older header could still embed `/m/approve`.

**Fix:** CSP now includes `frame-ancestors 'none'; base-uri 'none'; form-action 'none'`. Regression: `test_get_link_never_approves_and_open_token_only_views`, `tests/test_v050_web_ui.py::test_ui_server_endpoints_read_only_and_security_headers`.

### F4 — `/v1/record` dropped the connection on unexpected errors (Low) — FIXED

CI on `main` after PR #41 failed `test (3.13)` in `tests/test_v080_review_fixes.py::test_record_http_rejects_replay_rebinding_and_bad_nonce` with `statuses=[200]` and a missing 400. An unexpected exception in the record handler could abort the request thread instead of returning an error, which made the concurrent replay assertion flake. 3.11 and 3.12 passed on that same commit.

**Fix:** Unexpected exceptions return HTTP 400 `record rejected`. The replay racer records a crashed request as status 599 so a dropped connection cannot look like a missing sample. Regression: `test_record_http_rejects_replay_rebinding_and_bad_nonce`.

### F5 — Mobile status stayed in raw English on the 中文 page (Low) — FIXED

Browser exercise of `/m/approve` showed Chinese field labels, while the status value and the post-decision banner stayed `awaiting_approval` / `approved`. After approval the subtitle still said that approving requires sign-in, and the page showed both an `Approved.` banner and a second raw `approved` banner. Critical fields, including the full payload hash, remained visible.

**Fix:** Status values are localized in English and 中文. After a decision the subtitle states that the action is no longer awaiting a decision, and a single localized status banner is shown. Regression: `test_open_token_is_hashed_bound_single_use_and_expires`, `test_mobile_html_renderer_uses_textcontent_for_untrusted_payload`. Browser re-check: 中文 status `待审批` then `已批准`, EN toggle `Approved`, hash still fully visible.

### F6 — CLA Assistant cannot create a missing `cla-signatures` branch (Medium) — FIXED

Once F1 made the workflow run, the first `pull_request` CLA job on this review PR failed with `Branch cla-signatures not found`. CLA Assistant calls the contents API with `branch: cla-signatures` and does not create that ref. The shipped workflow never reached this error because it never started. Without the branch, the check cannot write `signatures/cla.json` or pass.

**Fix:** Before CLA Assistant runs, the workflow creates `refs/heads/cla-signatures` from the default-branch tip when the ref is missing, and creates an empty `signatures/cla.json` when that file is missing. The step uses `GITHUB_TOKEN`, does not check out pull-request code, and leaves the branch unprotected. The first run that had to create the signatures file still failed closed; a `recheck` after the file existed reported that all contributors had signed. Regression: `tests/test_v010_community.py::test_cla_workflow_is_pinned_and_does_not_run_pr_code`.

## Attack-surface checklist

| Item | Result at `7b69e42` | After fixes |
| --- | --- | --- |
| CLA checkout / run of PR code | No checkout; workflow never started | No checkout; workflow runs on `pull_request` |
| CLA secrets | `GITHUB_TOKEN` only; no PAT | Unchanged |
| CLA pin | `ca4a40a7d1004f18d9960b404b97e5f30a505a08` (v2.6.1) | Unchanged |
| CLA permissions | contents, pull-requests, statuses, actions: write | Unchanged; needed to comment, set status, and write `cla-signatures` |
| Comment spoofing | Job starts on the exact phrase; action matches commenter id to committer id | Unchanged |
| Allowlist bypass | Exact names; `cursoragent` is GitHub user Cursor Agent | Unchanged |
| Signature branch | Action requires an unprotected branch; branch absent because CLA never completed | Workflow creates `cla-signatures` and empty `signatures/cla.json` when missing; branch stays unprotected |
| Dependabot | Weekly pip + github-actions, limit 5 | Unchanged |
| GET decide / GET open | No approval; token not consumed | Unchanged |
| Open token | urlsafe 32-byte, SHA-256, 15 min, single-use, bound to `action_id` | Unchanged |
| Token in ledger | `open=` stripped | Unchanged |
| Referrer-Policy | `no-referrer` | Unchanged |
| CSRF / Origin | Required on decide | Unchanged |
| Clickjacking | `X-Frame-Options: DENY`; CSP missing `frame-ancestors` | CSP `frame-ancestors 'none'` |
| Session cookie | New id on login; `HttpOnly; SameSite=Strict` | Unchanged |
| Login `next=` | Mobile login stays on the page | Unchanged |
| Hash TOCTOU | Shown hash posted; mismatch 409; `record_approval` re-checks hash | Unchanged |
| Double-submit | Second decide 409 | Unchanged |
| Rate limit | Bad open tokens 429 | Unchanged |
| Viewer / operator decide | Viewer decide 403; view allowed as on the console | Unchanged |
| Tamper halt on view | View still 200 after chain failure | View 409 |
| XSS | `textContent`; payload absent from HTML shell | Unchanged; extra regression asserts |
| Phone layout | Hash and payload visible; no horizontal scroll | Unchanged |
| i18n | Labels translated; status values raw English | Status values localized |
| MCP tools | Agent 23, admin 11 | Unchanged |

## CLA text sanity check

This section checks whether the documents match the stated product intent. It is not legal advice. Both files already say: **Not legal advice; have counsel review before relying on it.**

Intent checked: the contributor keeps copyright, and grants Yizhi Liu a perpetual, irrevocable, royalty-free copyright and patent license that includes sublicense and relicense, including commercial terms.

| Intent | ICLA | CCLA |
| --- | --- | --- |
| Contributor keeps copyright | "You keep copyright in Your Contributions." | "The Corporation keeps copyright in its Contributions." |
| Licensee | Yizhi Liu, defined to include any successor owner of the Work | Same |
| Copyright grant | perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable; reproduce, derivative works, display, perform, sublicense, relicense, distribute | Same |
| Commercial relicense | "proprietary or commercial license terms" | Same |
| Patent grant | perpetual, worldwide, royalty-free, irrevocable except the litigation termination clause; make, use, sell, import; sublicense and relicense including commercial terms | Same |
| Dual-license purpose | Stated in the preamble: AGPL-3.0-only for the community, plus a separate commercial license | Same |

Wording flags for counsel, not legal advice:

- Both grants allow relicensing under "any later community license that Yizhi Liu chooses," which is broader than naming AGPL-3.0-only.
- "Yizhi Liu" includes "any successor owner of the Work," so a later owner would receive the same grants.
- The patent license ends for a licensee that institutes patent litigation; that is a termination condition on an otherwise irrevocable grant.
- The CCLA is signed out of band by email to liuyizhi774@gmail.com. Designated employees still sign the ICLA on the pull request unless a recorded corporate authorization already covers them.
- Individuals sign by commenting the fixed phrase on a pull request. CLA Assistant records that comment; it is not a wet-ink signature.
- Both documents include an AS IS disclaimer.

## Independent verification

Environment: fresh virtualenv at `/tmp/flowtroupe-v010-review`, editable install from this tree, Python 3.12.3. PostgreSQL DSN `postgresql://flowtroupe:flowtroupe@127.0.0.1:5432/flowtroupe`. A separate live console on `127.0.0.1:8765` was used for HTTP and browser `/m/approve` checks.

### Baseline at `7b69e42` (before fixes)

- Fresh venv `pip install -e '.[dev,postgres]'`, `pytest -W error --cov=flowtroupe` with Postgres: **409 passed**, **90%**.
- GitHub CLA runs: every `pull_request_target` run `startup_failure`; `cla-signatures` 404.
- CI on `main` at `7b69e42`: `test (3.11)` and `test (3.12)` succeeded; `test (3.13)` failed the `/v1/record` replay test.
- Probe: `GET /m/approve` with `decision=approve` did not approve and did not consume the open token.
- Probe: unauthenticated `/api/mobile/approval` 401; open token consume set `ft_view` (`HttpOnly; SameSite=Strict`); view cookie could not decide.
- Probe: viewer decide 403; CSRF missing 403; hash mismatch 409; replay 409.
- Probe: XSS payload stored in the JSON summary; HTML shell omitted it; JS used `textContent`.
- Probe: secrets redacted from the summary (`sk-live_secretvalue`, URL userinfo).
- Probe: ledger notification URLs stripped `open=`.
- Probe: view after chain tamper still 200; decide after tamper 409.
- Probe: CSP lacked `frame-ancestors`; `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer` were present.
- Version metadata: package, `pyproject.toml`, and `server.json` were `0.10.0`. CHANGELOG had `[0.10.0]`. `server.json` description length **95**. README kept `mcp-name: io.github.xxx0438/flowtroupe`.
- MCP counts: agent **23**, admin **11**.

### After fixes

| Check | Result |
| --- | --- |
| Fresh venv `pip install -e '.[dev,postgres]'` | Succeeded; `__version__` 0.10.0 |
| `pytest -W error --cov=flowtroupe` with Postgres | **411 passed**, **90%** coverage (78.19s) after every fix in this review |
| `/m/approve` HTTP E2E | Open link viewed a redacted payload; viewer decide 403; approver approve 200; replay 409 |
| `/m/approve` browser E2E | Phone 390×844 and desktop: open link, view, sign-in, approve. After F5, 中文 status `待审批` / `已批准`, hash fully visible, no horizontal scroll |
| Tamper re-probe | View 409 and decide 409 after chain failure |
| README EN and ZH | `pip install flowtroupe`, `flowtroupe init`, `flowtroupe up` present in both languages |
| Non-interactive `marketing-team` init | Keys `0600` in a `0700` dir; generated passwords printed once and absent from project files |
| `flowtroupe doctor` | Config, policy, keys, env names, ledger, and chain healthy. `console_port` reported in use only because the review console already bound `127.0.0.1:8765` |
| MCP tool lists in process | Agent 23, admin 11 |
| `pyproject.toml` / `server.json` / CHANGELOG `[0.10.0]` | Version 0.10.0; security notes include this review's fixes |
| `tests/test_copyright_holder.py` | Passed; copyright holder Yizhi Liu |
| README `mcp-name` | `mcp-name: io.github.xxx0438/flowtroupe` |

Admin MCP tools confirmed in process (11): `admin_register_principal`, `admin_change_principal_kind`, `admin_grant_permission`, `admin_revoke_permission`, `admin_list_permissions`, `admin_record_approval`, `admin_list_pending_approvals`, `admin_create_checkpoint`, `admin_rollback_memory`, `admin_verify_ledger`, `admin_clear_principal_taint`.

Agent MCP tools confirmed in process (23): `ledger_assign_task`, `ledger_register_action`, `ledger_request_approval`, `ledger_execute_action`, `ledger_list_pending_approvals`, `ledger_get_causal_chain`, `ledger_attach_decision`, `ledger_import_boxrouter_execution`, `ledger_record_outcome`, `ledger_export_otel`, `ledger_get_summary`, `ledger_detect_faults`, `ledger_record_cost`, `ledger_get_cost_rollup`, `ledger_push_otel`, `ledger_list_permissions`, `ledger_record_input`, `ledger_record_credential_use`, `ledger_record_memory_event`, `ledger_export_siem`, `ledger_replay_timeline`, `ledger_rollback_memory`, `ledger_counterfactual_replay`.

## Residual Low risk (accepted)

- A `pull_request` workflow can be rewritten by the pull request itself. Maintainers must inspect edits to `.github/workflows/cla.yml`. After the owner enables an Actions event policy that allows `pull_request_target` for that file only, the safer base-branch trigger can return. Fork `pull_request` tokens are read-only; signing still works through `issue_comment`, which runs in the base repository.
- The open token is a bearer view capability. `approver_id` is stored for issuance and audit. Consume does not require the named approver to already be signed in, because the recipient may open the mail link before login. The token cannot approve or deny.
- Viewers and operators can view a pending payload when signed in, matching the console pending list. They cannot decide.
- Email and webhook delivery URLs contain the open token so the recipient can open the page. Ledger events store the URL with the token stripped. The stdout notifier prints the delivery URL because stdout is the local delivery channel. Operators who retain those logs retain a 15-minute, single-use view link.
- `/api/mobile/*` error strings are English. The page chrome is English and 中文.
- `cla-signatures` stays unprotected because CLA Assistant must commit signature records. Write access to that branch is limited to collaborators.
- The allowlist includes `xxx0438` and automation identities `dependabot[bot]`, `github-actions[bot]`, `cursor[bot]`, `cursoragent`, and `cursor-com[bot]`. Those identities skip CLA by design.
- contributor-assistant/github-action is archived upstream. The workflow pins the v2.6.1 commit SHA.
- CHANGELOG `[Unreleased]` compare still follows the existing convention while v0.10.0 is untagged.
- This review does not tag or release.

## Conclusion

v0.10.0 at `7b69e42` added CLA documents and community files, plus the mobile approval page. The High CLA-workflow finding and the Medium tamper-view finding are fixed on this branch with regression tests, along with cheap Low fixes for CSP framing, the `/v1/record` handler, and mobile status i18n. After the CLA workflow started, a Medium missing-`cla-signatures` finding was also fixed. Independent verification of the patched tree passed. **Verdict: PASS.** Do not treat this document as a release; v0.10.0 is still untagged.
