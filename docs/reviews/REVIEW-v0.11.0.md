# FlowTroupe v0.11.0 challenge review

**Subject:** FlowTroupe (AGPL-3.0-only, Copyright Yizhi Liu)  
**Reviewed commit:** `975cb77` (`main`, PR #48; includes PR #47 `fd8040f`)  
**Last tagged release:** v0.10.0 (`f2721a0`)  
**Review type:** adversarial security review of permission templates, policy dry-run / shadow mode, and framework adapters for LangGraph / LangChain, CrewAI, OpenAI Agents SDK, Claude Code hooks, and AutoGen, plus independent verification  
**Date:** 2027-01-01 (UTC)

## Overall verdict

| Stage | Verdict |
| --- | --- |
| `975cb77` as shipped | **FAIL** — two High findings (policy dry-run replaced the live policy, so a concurrent shadow candidate let an unapproved agent action execute; nested adapter wraps skipped the gate for a different inner tool) and Medium findings on Claude Code deny exit codes, LangGraph callback compatibility with current langchain-core, and dry-run reads that skipped the tamper halt |
| After the fixes in this review | **PASS** — every High and Medium finding is fixed and covered by tests; remaining items are Low residual risk |

PASS is issued only because the High/Medium findings below were fixed and re-verified. This review does **not** tag or release v0.11.0.

## Area verdicts (after fixes)

| Area | Verdict | Notes |
| --- | --- | --- |
| Adapters fail closed on gate errors | **PASS** | `invoke_gated` / `ainvoke_gated` convert unexpected gate errors into `ApprovalRequiredError` and do not call the tool. A ledger-record failure after a successful tool call also fails closed |
| Deny and pending are never treated as allow | **PASS** | Pending and denied payloads raise `ApprovalRequiredError`. Claude Code PreToolUse returns `permissionDecision: "deny"` for both. AutoGen drops the `FunctionCall`. OpenAI wrap and guardrail reject. CrewAI wrap raises |
| Tool args / results recorded without leaking secrets | **PASS** | Drafted ledger events store content hashes. Adapter outcomes now store a redacted, truncated result. Default SIEM export omitted a planted `api_key` / `token`. Residual: the local `actions.content_json` row still holds the payload so the approval hash can bind |
| Claude Code hook cannot be bypassed by exit-code handling | **PASS** | PreToolUse deny, invalid JSON, and hook crashes exit 2. Allow and read-only tools exit 0. The settings snippet keeps `onFailure: "block"` |
| Real current framework APIs | **PASS** | Installed extras: langchain-core 1.9.8, crewai 1.15.56, openai-agents 0.20.0 (`FunctionTool.on_invoke_tool`, `agents.tool_context.ToolContext`), autogen-core 0.7.5 (`FunctionCall` with `name` + `arguments`). Documented wrap paths blocked unapproved tools. AutoGen adapter claim is real |
| Templates: human-only apply, audited, shows a diff | **PASS** | CLI prints the diff, then applies. Console Manage previews, then applies. Apply writes signed `permission.granted` / `permission.template_applied` events. An agent key raised `HumanApprovalOnlyError` |
| Templates cannot silently widen; agents cannot apply to themselves | **PASS** | Apply without `--replace` adds missing template grants and leaves extra grants in place; the diff lists those extras. `--replace` revokes extras only after the human apply. Agents cannot grant or apply |
| Gate still distinguishes only humans vs agents; CI / automation not blocked | **PASS** | `Policy.requires_approval` still uses actor kind. A CI principal executed a webhook under shadow mode without approval |
| Dry-run has zero side effects and no ledger writes | **PASS** | Candidate policy and hypothetical grants are passed into `evaluate_action_gate` as read-only overrides. Live `ledger.policy` is unchanged. Event count stayed the same on a quiet ledger |
| Shadow mode never blocks and never replaces the enforced policy | **PASS** | Live `mode: shadow` logs `policy.shadow_decision` and sets `unapproved_execution`. Dry-run of a shadow candidate no longer assigns `ledger.policy` |
| Docs accuracy | **PASS** | README EN/ZH commands, MCP 23/14, AutoGen extra, CHANGELOG `[0.11.0]`, version `0.11.0` in `pyproject.toml` and both `server.json` fields, `server.json` description length 95, README `mcp-name: io.github.xxx0438/flowtroupe`, copyright Yizhi Liu |
| Independent verification | **PASS** | Fresh venv, `pytest -W error` with coverage and Postgres, adapter extras on Python 3.12, README EN+ZH commands, MCP counts, version metadata, copyright holder |

## Findings

Severity is the impact at `975cb77`. Fix status is after this review.

### F1 — Policy dry-run replaced the live policy (High) — FIXED

`dry_run_policy` swapped `ledger.policy` and `list_permissions` for the candidate, then restored them. A concurrent dry-run whose candidate used `mode: shadow` left the live policy in shadow (`blocks_unapproved()` false). An unapproved email then executed with `unapproved_execution=True`. The dry-run afterwards raised `dry-run wrote ledger events`. Shadow mode is supposed to be an explicit live policy choice. A read-only replay must not change enforcement.

**Fix:** `evaluate_action_gate` and `_find_matching_permission` accept optional read-only `policy` and `permissions` overrides and never assign `self.policy`. Dry-run classifies against the candidate and leaves the live policy object in place. Regression: `tests/test_v011_templates_and_dry_run.py::test_dry_run_shadow_candidate_does_not_replace_live_policy`. Re-probe: concurrent shadow dry-run plus live agent emails; live mode stayed `enforce`, `blocks_unapproved()` stayed true, no unapproved execution.

### F2 — Nested adapter wrap skipped the gate for a different inner tool (High) — FIXED

`invoke_gated` skipped gating whenever any wrap was already on the context stack. That correctly avoided double-gating LangChain `invoke` → `run` for the same tool. A read-only `lookup` that called a wrapped `send_email.invoke` ran the inner tool with no approval (`inner ran 1`).

**Fix:** Skip only when the same tool name is already on the stack. A nested call to a different tool still gates. Regression: `tests/test_v011_framework_adapters.py::test_nested_wrap_gates_inner_side_effect_tool`. Re-probe: nested wrap raised `ApprovalRequiredError` and the inner tool did not run. The same held for wrapped LangChain tools.

### F3 — Claude Code PreToolUse deny exited 0 (Medium) — FIXED

Pending and denied PreToolUse decisions wrote `permissionDecision: "deny"` JSON and returned exit code 0. Current Claude Code applies that JSON on exit 0. Exit 2 always blocks. Other non-zero exits, or stdout that fails schema checks, are non-blocking unless the hook sets `onFailure: "block"`. The shipped snippet already set `onFailure: "block"`. A deny that exited 0 still depended on Claude Code accepting the JSON. Invalid JSON already exited 2.

**Fix:** PreToolUse deny, a missing allow decision, invalid JSON, and hook setup errors exit 2. Allow and read-only tools still exit 0. The handler also reads `hookEventName` as well as `hook_event_name`. Regression: `test_claude_code_hook_pending_allow_deny_post_and_fail_closed`, `test_claude_record_failure_and_env_read_only`, `test_claude_hook_camelcase_pretooluse_deny_exits_2`.

### F4 — LangGraph callback handler did not match current langchain-core (Medium) — FIXED

`FlowTroupeLangGraphCallback` set `raise_error = True` and implemented `on_tool_start`, but it did not define langchain-core 1.9 `ignore_chain` and the other `ignore_*` flags. `CallbackManager.handle_event` reads those flags with `getattr`. A real `tool.invoke(..., config={"callbacks": [handler]})` raised `AttributeError` before the tool ran, so the shipped callback failed closed by crashing. The documented v0.11 path is `wrap_langchain_tools`, which blocked correctly.

A first repair that added `ignore_*` as ordinary methods made `getattr` return a bound method. LangChain treats that as true and skips the handler, including `on_tool_start` (`ignore_agent`). That repair would have turned the crash into a silent allow. The flags must be properties that return `False`, matching `BaseCallbackHandler`.

**Fix:** `ignore_*` are properties returning `False`. `raise_error` stays `True`, so `ApprovalRequiredError` from `on_tool_start` propagates on the sync callback path. Regression: `test_langgraph_callback_ignore_flags_are_false_properties`, `test_langchain_callback_blocks_unapproved_tool`. Re-probe against langchain-core 1.9.8: unapproved `invoke` raised and the tool body did not run.

### F5 — Dry-run reads skipped the tamper halt (Medium) — FIXED

Execute and HumanOps writes already fail closed when `verify_chain` fails. `GET /api/policy-dry-run` and the first Admin MCP `admin_policy_dry_run` path evaluated a tampered ledger and returned a comparison. CLI dry-run also skipped the check. A dry-run report is not an approval, but it is an operator view of a ledger the rest of the console treats as untrusted.

**Fix:** CLI dry-run, console GET `/api/policy-dry-run`, and Admin MCP `admin_policy_dry_run` (via `HumanOps.run_raw`) verify the chain when `fail_closed_on_tamper` is set. Tamper returns a CLI error, MCP `isError`, or HTTP 409. Regression: `test_dry_run_fails_closed_after_tamper`.

### F6 — Adapter outcomes omitted tool results (Low) — FIXED

`record_tool_result` stored `tool` and `error` labels only. Results were not available on the outcome record. The review asked that recorded args and results not leak secrets.

**Fix:** Outcomes store a redacted, truncated `result` preview. Regression: `test_adapter_records_redacted_tool_results` (planted `api_key` / `token` absent from outcomes, events, and default SIEM export).

### F7 — README roadmap and MCP apply wording were stale (Low) — FIXED

The English roadmap still listed “Policy templates and adapter dry-run helpers” after those shipped. EN and ZH said Admin MCP apply used the same preview-then-apply path as the console. MCP `admin_apply_permission_template` defaults to `preview=false` and writes, returning the diff with the apply result. CLI and console still preview first.

**Fix:** Roadmap item updated. EN and ZH now say MCP apply writes unless `preview=true`.

### F8 — CHANGELOG `[0.11.0]` had no Security section (Low) — FIXED

`[0.11.0]` listed Added and Changed only. This review’s fail-closed and dry-run fixes belong in Security, matching earlier releases.

**Fix:** CHANGELOG `[0.11.0]` now has a Security section covering the challenge-review fixes.

### F9 — Dry-run write detector raced with live traffic (Low) — FIXED

After F1, dry-run still compared event counts before and after the replay and raised if they differed. Concurrent live writes made a correct dry-run look like a ledger write.

**Fix:** Dry-run checks that the live policy object is unchanged. It does not treat unrelated live events as dry-run writes. The concurrent regression in F1 covers this.

## Attack-surface checklist

| Item | Result at `975cb77` | After fixes |
| --- | --- | --- |
| Wrap fail-closed on gate error | Unexpected errors become `ApprovalRequiredError`; tool not called | Unchanged |
| Deny / pending treated as allow | Wrap, OpenAI, CrewAI wrap, AutoGen drop, Claude JSON deny | Unchanged; Claude deny now also exits 2 |
| Nested wrap | Inner different tool skipped the gate | Inner different tool is gated |
| Nested same-tool invoke → run | Single gate | Unchanged |
| LangChain wrap on 1.9.8 | Unapproved `invoke` / `run` blocked | Unchanged |
| LangGraph callback on 1.9.8 | `ignore_chain` missing; invoke crashed | Properties return false; unapproved invoke raises; tool body does not run |
| CrewAI wrap `BaseTool.run` | Unapproved run blocked | Unchanged |
| CrewAI `attach_crewai` + direct `BaseTool.run` | Direct `run` does not fire `PRE_TOOL_CALL`; tool ran | Unchanged; README already requires wrap for `BaseTool.run` |
| OpenAI `on_invoke_tool` | Unapproved invoke blocked | Unchanged |
| OpenAI `RunHooks.on_tool_start` | Raise happens before invoke | Unchanged |
| AutoGen `FunctionCall` | Real `autogen_core.FunctionCall` dropped when unapproved | Unchanged |
| Claude deny JSON | `permissionDecision: deny` | Unchanged |
| Claude deny exit code | Exit 0 | Exit 2 |
| Claude invalid JSON / crash | Exit 2 | Unchanged |
| Claude `onFailure` | Snippet `block` | Unchanged |
| Secrets in events / SIEM / outcomes | Events hashed; outcomes omitted results | Outcomes store redacted results; planted secrets absent from events and default SIEM |
| Secrets in `actions.content_json` | Raw payload stored for hash binding | Unchanged residual |
| Template apply actor | Agent key rejected | Unchanged |
| Template apply audit | Signed `permission.template_applied` | Unchanged |
| Template diff | CLI and console preview first | Unchanged; MCP wording corrected |
| Apply without `--replace` | Adds template grants; extras remain and are listed | Unchanged |
| Agent self-apply | Blocked | Unchanged |
| CI / automation | Ungated under templates and shadow | Unchanged |
| Dry-run live policy | Candidate assignment raced; shadow candidate could allow execution | Live policy never replaced |
| Dry-run ledger writes | Quiet ledger wrote nothing; race raised after the fact | No writes; concurrent live traffic no longer false-fails |
| Shadow live mode | Logs `policy.shadow_decision`; does not block | Unchanged |
| Dry-run after tamper | GET / MCP / CLI still evaluated | Fail closed |
| MCP counts | Agent 23, admin 14 | Unchanged |
| AutoGen extra | `flowtroupe[autogen]` installs `autogen-core`; adapter gates `FunctionCall` | Unchanged |
| Version metadata | `0.11.0` in package, pyproject, both `server.json` fields | Unchanged |
| `server.json` description | 95 characters | Unchanged |
| README `mcp-name` | `io.github.xxx0438/flowtroupe` | Unchanged |
| Copyright | Yizhi Liu | Unchanged |

## Independent verification

Environment: fresh virtualenv at `/tmp/flowtroupe-v011-review`, editable install from this tree, Python 3.12.3. Adapter extras virtualenv at `/tmp/flowtroupe-v011-adapters` with langchain-core 1.9.8, crewai 1.15.56, openai-agents 0.20.0, autogen-core 0.7.5. PostgreSQL DSN `postgresql://flowtroupe:flowtroupe@127.0.0.1:5432/flowtroupe`.

### Baseline at `975cb77` (before fixes)

- Fresh venv `pip install -e '.[dev,postgres]'`, `pytest -W error --cov=flowtroupe` with Postgres: **439 passed**, **4 skipped**, **90%**.
- Adapter extras: `tests/test_v011_framework_adapters.py` **19 passed**.
- Probe: concurrent dry-run with a shadow candidate set live `blocks_unapproved()` false; an unapproved email executed.
- Probe: read-only `lookup` calling wrapped `send_email.invoke` ran the inner tool without approval.
- Probe: Claude pending PreToolUse returned deny JSON and exit 0.
- Probe: planted `api_key` stored in `actions.content_json`; drafted events stored the content hash; default SIEM export omitted the secret; outcomes omitted the result.
- Probe: agent `apply_permission_template` raised `HumanApprovalOnlyError`. Preview listed grants and extras. Apply without `--replace` kept extras and added template grants. CI execution stayed ungated.
- Probe: real LangChain wrap, CrewAI wrap, and OpenAI wrap blocked unapproved tools. CrewAI `attach_crewai` plus direct `BaseTool.run` still executed, matching the README wrap requirement. LangGraph callback-only invoke crashed on missing `ignore_chain`. AutoGen `FunctionCall` dropped when unapproved.
- Version metadata: package, `pyproject.toml`, and both `server.json` fields were `0.11.0`. CHANGELOG had `[0.11.0]` without a Security section. `server.json` description length **95**. README kept `mcp-name: io.github.xxx0438/flowtroupe`. MCP counts: agent **23**, admin **14**. AutoGen extra and adapter were present.

### After fixes

| Check | Result |
| --- | --- |
| Fresh venv `pip install -e '.[dev,postgres]'` | Succeeded; `__version__` 0.11.0 |
| `pytest -W error --cov=flowtroupe` with Postgres | **445 passed**, **6 skipped**, **90%** coverage (86.78s) after every fix in this review |
| Adapter extras `pytest -W error` on 3.12 | **25 passed** (`tests/test_v011_framework_adapters.py` and `tests/test_v050_framework_adapters.py`) |
| Nested wrap re-probe | Inner `send_email` did not run |
| Concurrent dry-run re-probe | Live policy stayed enforce; no unapproved execution |
| LangGraph callback re-probe | `ignore_agent` is false; unapproved invoke raised; tool body ran 0 times |
| Claude deny re-probe | Exit 2 and deny JSON |
| Tamper dry-run | CLI error, MCP `isError`, GET 409 |
| README EN and ZH | Template, dry-run, wrap, Claude hook, AutoGen extra, MCP 23/14 present in both languages |
| MCP tool lists in process | Agent 23, admin 14 |
| `pyproject.toml` / `server.json` / CHANGELOG `[0.11.0]` | Version 0.11.0; Security notes include this review’s fixes |
| `tests/test_copyright_holder.py` | Passed; copyright holder Yizhi Liu |
| README `mcp-name` | `mcp-name: io.github.xxx0438/flowtroupe` |

Admin MCP tools confirmed in process (14): `admin_register_principal`, `admin_change_principal_kind`, `admin_grant_permission`, `admin_revoke_permission`, `admin_list_permissions`, `admin_record_approval`, `admin_list_pending_approvals`, `admin_create_checkpoint`, `admin_rollback_memory`, `admin_verify_ledger`, `admin_clear_principal_taint`, `admin_list_permission_templates`, `admin_apply_permission_template`, `admin_policy_dry_run`.

Agent MCP tools confirmed in process (23): `ledger_assign_task`, `ledger_register_action`, `ledger_request_approval`, `ledger_execute_action`, `ledger_list_pending_approvals`, `ledger_get_causal_chain`, `ledger_attach_decision`, `ledger_import_boxrouter_execution`, `ledger_record_outcome`, `ledger_export_otel`, `ledger_get_summary`, `ledger_detect_faults`, `ledger_record_cost`, `ledger_get_cost_rollup`, `ledger_push_otel`, `ledger_list_permissions`, `ledger_record_input`, `ledger_record_credential_use`, `ledger_record_memory_event`, `ledger_export_siem`, `ledger_replay_timeline`, `ledger_rollback_memory`, `ledger_counterfactual_replay`.

## Residual Low risk (accepted)

- CrewAI `BaseTool.run` does not fire `PRE_TOOL_CALL` hooks. `attach_crewai` covers crew kickoff paths that dispatch those hooks. Direct `run` needs `wrap_crewai_tools`, which the README states.
- LangChain async callback errors are swallowed by langchain-core even when `raise_error` is true. The documented gate is `wrap_langchain_tools`, which wraps `ainvoke` / `arun`.
- OpenAI Agents `RunHooks.on_tool_start` can raise before invoke. The documented gate is `wrap_openai_function_tools`.
- The local ledger stores action payloads in `actions.content_json` so approvals bind to `content_hash`. Events store hashes. Console and default SIEM export omit raw secrets. Operators who can read the database file can read those payloads.
- Admin MCP `admin_apply_permission_template` writes unless `preview=true`. The human admin call is authenticated and audited. CLI and console still show the diff before writing.
- Apply without `--replace` widens an agent by adding template grants. That is the purpose of apply, and the diff lists the grants. `--replace` is required to revoke extras.
- Dry-run classifies a shadow candidate as `need_approval` when the candidate would need approval under enforce. Live shadow still does not block.
- CHANGELOG `[Unreleased]` compare still follows the existing convention while v0.11.0 is untagged.
- This review does not tag or release.

## Conclusion

v0.11.0 at `975cb77` added permission templates, policy dry-run / shadow mode, and framework tool adapters. The High dry-run live-policy finding and the High nested-wrap finding are fixed on this branch with regression tests, along with Medium fixes for Claude Code deny exit codes, LangGraph callback flags, and dry-run tamper halt, plus cheap Low fixes for redacted results, docs, and the racy dry-run write detector. Independent verification of the patched tree passed. **Verdict: PASS.** Do not treat this document as a release; v0.11.0 is still untagged.
