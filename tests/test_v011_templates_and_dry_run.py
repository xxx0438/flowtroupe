# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Permission templates, policy dry-run, and shadow mode. All names are fictional."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from flowtroupe import (
    AdminMCPServer,
    ApprovalRequiredError,
    Policy,
    PolicyMode,
    PrincipalKind,
    RunLedger,
    SigningKey,
)
from flowtroupe.cli import main as cli_main
from flowtroupe.mcp_server import ADMIN_TOOLS
from flowtroupe.onboarding import answers_from_mapping, load_template, run_init
from flowtroupe.permission_templates import (
    TEMPLATE_IDS,
    apply_permission_template,
    list_permission_templates,
    load_permission_template,
    preview_permission_template,
)
from flowtroupe.policy_dry_run import dry_run_policy, load_candidate_policy, render_dry_run_html
from flowtroupe.models import ApprovalDecision
from flowtroupe.permissions import extract_amount_usd
from flowtroupe.ui import build_ui_server
from flowtroupe.ui_ops import HumanOps
from flowtroupe.ui_story import _Ctx, describe_event
from tests.helpers import register_keys


def _task(ledger: RunLedger, keys, agent_id: str = "agent_mail"):
    goal = ledger.create_goal(name="Fictional goal", owner="human_alex", actor=keys["human_alex"])
    task, _, _ = ledger.assign_task(
        goal_id=goal.goal_id,
        from_principal_id="human_alex",
        to_principal_id=agent_id,
        idempotency_key=f"task-{agent_id}",
        title="Fictional task",
        actor=keys["human_alex"],
    )
    return task


def test_builtin_templates_are_documented_and_fictional() -> None:
    listed = {row["id"] for row in list_permission_templates()}
    assert listed == set(TEMPLATE_IDS)
    finance = load_permission_template("finance-procurement")
    assert finance["fictional_defaults"]["spend_threshold_usd"] == 100
    blob = json.dumps(finance)
    assert "fictional" in blob.lower()
    assert "usage statistics" in " ".join(finance["notes"]).lower() or "not measured usage" in blob.lower()
    for tid in TEMPLATE_IDS:
        data = load_permission_template(tid)
        assert data["grants"]
        assert data["title"]
        assert data["summary"]


def test_apply_template_shows_diff_and_audits(tmp_path: Path) -> None:
    db = tmp_path / "tmpl.db"
    with RunLedger(str(db)) as ledger:
        keys = register_keys(ledger)
        before = len(ledger.list_events())
        diff = preview_permission_template(ledger, "content-drafter", "agent_mail")
        assert {row["action"] for row in diff["to_grant"]} == {"other:research", "other:draft"}
        assert len(ledger.list_events()) == before
        result = apply_permission_template(
            ledger, "content-drafter", "agent_mail", actor=keys["human_alex"]
        )
        assert result["granted"]
        events = [e.event_type for e in ledger.list_events()]
        assert "permission.template_applied" in events
        assert "permission.granted" in events
        ok, _, err = ledger.verify_chain()
        assert ok, err
        task = _task(ledger, keys)
        draft = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="other",
            action_label="draft",
            target="newsletter",
            content={"body": "fictional draft"},
            actor=keys["agent_mail"],
        )
        executed = ledger.execute_action(draft.action_id, actor=keys["agent_mail"])
        assert executed.status.value == "executed"
        email = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            target="buyer@example.invalid",
            content={"subject": "hi"},
            actor=keys["agent_mail"],
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(email.action_id, actor=keys["agent_mail"])


def test_role_templates_gate_as_documented() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        apply_permission_template(ledger, "researcher", "agent_lead", actor=keys["human_alex"])
        apply_permission_template(ledger, "code-agent", "agent_mail", actor=keys["human_alex"])
        lead_task = _task(ledger, keys, "agent_lead")
        research = ledger.register_action_draft(
            task_id=lead_task.task_id,
            action_type="other",
            action_label="research",
            target="notes",
            content={"q": "fictional"},
            actor=keys["agent_lead"],
        )
        ledger.execute_action(research.action_id, actor=keys["agent_lead"])
        mail_task = _task(ledger, keys, "agent_mail")
        write = ledger.register_action_draft(
            task_id=mail_task.task_id,
            action_type="api_write",
            target="repo-flowtroupe",
            content={"path": "README.md"},
            actor=keys["agent_mail"],
        )
        ledger.execute_action(write.action_id, actor=keys["agent_mail"])
        deploy = ledger.register_action_draft(
            task_id=mail_task.task_id,
            action_type="other",
            action_label="deploy",
            target="prod",
            content={"env": "fictional"},
            actor=keys["agent_mail"],
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(deploy.action_id, actor=keys["agent_mail"])


def test_finance_threshold_and_admin_agent_stays_gated() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        apply_permission_template(ledger, "finance-procurement", "agent_mail", actor=keys["human_alex"])
        task = _task(ledger, keys)
        small = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="other",
            action_label="spend",
            target="vendor.example.invalid",
            content={"amount_usd": 40, "note": "fictional"},
            actor=keys["agent_mail"],
        )
        ledger.execute_action(small.action_id, actor=keys["agent_mail"])
        big = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="other",
            action_label="spend",
            target="vendor.example.invalid",
            content={"amount_usd": 150, "note": "fictional"},
            actor=keys["agent_mail"],
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(big.action_id, actor=keys["agent_mail"])
        missing = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="other",
            action_label="spend",
            target="vendor.example.invalid",
            content={"note": "no amount"},
            actor=keys["agent_mail"],
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(missing.action_id, actor=keys["agent_mail"])

        apply_permission_template(ledger, "admin", "agent_lead", actor=keys["human_alex"])
        assert ledger.get_principal("agent_lead").kind == PrincipalKind.AGENT
        lead_task = _task(ledger, keys, "agent_lead")
        send = ledger.register_action_draft(
            task_id=lead_task.task_id,
            action_type="email",
            target="buyer@example.invalid",
            content={"subject": "no"},
            actor=keys["agent_lead"],
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(send.action_id, actor=keys["agent_lead"])


def test_ci_is_not_blocked_by_templates_or_shadow() -> None:
    policy = Policy(mode=PolicyMode.SHADOW)
    with RunLedger(":memory:", policy=policy) as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(name="CI goal", owner="human_alex", actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_alex",
            to_principal_id="ci_pipeline",
            idempotency_key="ci-1",
            title="CI task",
            actor=keys["human_alex"],
        )
        action = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="webhook",
            target="https://ci.example.invalid/hook",
            content={"ok": True},
            actor=keys["ci_pipeline"],
        )
        executed = ledger.execute_action(action.action_id, actor=keys["ci_pipeline"])
        assert executed.status.value == "executed"


def test_shadow_mode_logs_without_blocking() -> None:
    policy = Policy(mode=PolicyMode.SHADOW)
    with RunLedger(":memory:", policy=policy) as ledger:
        keys = register_keys(ledger)
        task = _task(ledger, keys)
        action = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            target="buyer@example.invalid",
            content={"subject": "shadow"},
            actor=keys["agent_mail"],
        )
        executed = ledger.execute_action(action.action_id, actor=keys["agent_mail"])
        assert executed.status.value == "executed"
        assert executed.unapproved_execution is True
        types = [e.event_type for e in ledger.list_events()]
        assert "policy.shadow_decision" in types
        shadow = [e for e in ledger.list_events() if e.event_type == "policy.shadow_decision"][-1]
        assert shadow.payload["would_need_approval"] is True
        assert shadow.payload["would_block"] is True


def test_dry_run_replays_without_writes(tmp_path: Path) -> None:
    db = tmp_path / "dry.db"
    candidate = tmp_path / "candidate.yaml"
    candidate.write_text(
        yaml.safe_dump(
            {
                "gate_mode": "block",
                "mode": "enforce",
                "permissions": {
                    "grants": [
                        {"agent_id": "agent_mail", "action": "email"},
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    with RunLedger(str(db)) as ledger:
        keys = register_keys(ledger)
        task = _task(ledger, keys)
        action = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            target="buyer@example.invalid",
            content={"subject": "blocked"},
            actor=keys["agent_mail"],
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(action.action_id, actor=keys["agent_mail"])
        before = len(ledger.list_events())
        policy, grants = load_candidate_policy(candidate)
        report = dry_run_policy(ledger, policy, permission_grants=grants)
        assert report["ledger_writes"] is False
        assert report["side_effects"] is False
        assert len(ledger.list_events()) == before
        row = next(r for r in report["rows"] if r["action_id"] == action.action_id)
        assert row["actual"] == "need_approval"
        assert row["would_be"] == "allowed"
        assert row["changed"] is True
        html = render_dry_run_html(report)
        assert "Would be" in html
        assert action.action_id in html


def test_cli_templates_and_dry_run(tmp_path: Path) -> None:
    db = tmp_path / "cli.db"
    key_path = tmp_path / "alex.pem"
    with RunLedger(str(db)) as ledger:
        keys = register_keys(ledger)
        keys["human_alex"].save(key_path)
        task = _task(ledger, keys)
        action = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            target="buyer@example.invalid",
            content={"subject": "cli"},
            actor=keys["agent_mail"],
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(action.action_id, actor=keys["agent_mail"])
    runner = CliRunner()
    listed = runner.invoke(cli_main, ["policy", "templates", "list"])
    assert listed.exit_code == 0, listed.output
    assert "content-drafter" in listed.output
    shown = runner.invoke(cli_main, ["policy", "templates", "show", "outbound-sender"])
    assert shown.exit_code == 0, shown.output
    preview = runner.invoke(
        cli_main,
        [
            "--db",
            str(db),
            "policy",
            "templates",
            "apply",
            "outbound-sender",
            "--agent",
            "agent_mail",
            "--applied-by",
            "human_alex",
            "--key-file",
            str(key_path),
            "--preview",
        ],
    )
    assert preview.exit_code == 0, preview.output
    assert "Diff" in preview.output
    applied = runner.invoke(
        cli_main,
        [
            "--db",
            str(db),
            "policy",
            "templates",
            "apply",
            "outbound-sender",
            "--agent",
            "agent_mail",
            "--applied-by",
            "human_alex",
            "--key-file",
            str(key_path),
        ],
    )
    assert applied.exit_code == 0, applied.output
    policy_file = tmp_path / "candidate.yaml"
    policy_file.write_text("gate_mode: block\nmode: shadow\n", encoding="utf-8")
    dry = runner.invoke(
        cli_main,
        ["--db", str(db), "policy", "dry-run", "--policy", str(policy_file), "--format", "html"],
    )
    assert dry.exit_code == 0, dry.output
    assert "dry-run" in dry.output.lower() or "Would be" in dry.output
    with RunLedger(str(db)) as ledger:
        types = [e.event_type for e in ledger.list_events()]
        assert "permission.template_applied" in types


def test_init_permission_template_and_console_ops(tmp_path: Path) -> None:
    answers = answers_from_mapping(
        {
            **load_template("blank"),
            "project_dir": str(tmp_path),
            "permission_template": "researcher",
            "console_port": 8765,
            "agents": [
                {
                    "id": "agent_researcher",
                    "display_name": "ResearcherBot (fictional)",
                    "capabilities": ["research"],
                }
            ],
        },
        project_dir=tmp_path,
    )
    run_init(answers, admin_password="CorrectHorseBattery1!")
    perms = yaml.safe_load((tmp_path / "permissions.yaml").read_text(encoding="utf-8"))
    actions = {g["action"] for g in perms["grants"]}
    assert "other:research" in actions
    with RunLedger(str(tmp_path / "flowtroupe.db")) as ledger:
        human = None
        # bootstrap human from init
        principals = [p for p in ledger.list_events() if p.event_type == "principal.registered"]
        assert principals
        from flowtroupe.auth import SigningKey as SK

        key = SK.from_file("human_admin", str(tmp_path / "keys" / "human_admin.pem"))
        ops = HumanOps(ledger, key)
        listed = ops.run_raw(
            "preview_permission_template",
            {"template": "admin", "agent_id": "agent_researcher"},
        )
        assert listed["template_id"] == "admin"
        report = ops.policy_dry_run(policy={"gate_mode": "block", "mode": "enforce"})
        assert report["ledger_writes"] is False


def test_admin_mcp_template_and_dry_run_tools() -> None:
    names = {t["name"] for t in ADMIN_TOOLS}
    assert "admin_list_permission_templates" in names
    assert "admin_apply_permission_template" in names
    assert "admin_policy_dry_run" in names
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        server = AdminMCPServer(ledger, keys["human_alex"])
        listed = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "admin_list_permission_templates", "arguments": {}},
            }
        )
        templates = listed["result"]["structuredContent"]["templates"]
        assert len(templates) == 6
        preview = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "admin_apply_permission_template",
                    "arguments": {
                        "template": "content-drafter",
                        "agent_id": "agent_mail",
                        "preview": True,
                    },
                },
            }
        )
        assert preview["result"]["structuredContent"]["to_grant"]
        applied = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "admin_apply_permission_template",
                    "arguments": {"template": "content-drafter", "agent_id": "agent_mail"},
                },
            }
        )
        assert applied["result"]["structuredContent"]["granted"]
        dry = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "admin_policy_dry_run",
                    "arguments": {"policy": {"gate_mode": "block", "mode": "shadow"}},
                },
            }
        )
        assert dry["result"]["structuredContent"]["ledger_writes"] is False


def test_readme_docs_cover_templates_and_dry_run() -> None:
    root = Path(__file__).resolve().parent.parent
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert "mcp-name: io.github.xxx0438/flowtroupe" in readme
    assert "flowtroupe policy templates list" in readme
    assert "flowtroupe policy dry-run" in readme
    zh = readme.split("中文说明", 1)[1]
    assert "权限模板" in zh
    assert "策略试运行" in zh
    docs = (root / "docs" / "permission-templates-and-dry-run.md").read_text(encoding="utf-8")
    assert "fictional" in docs.lower()
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [0.11.0]" in changelog
    assert "docs/permission-templates-and-dry-run.md" in readme


def test_template_aliases_replace_and_error_paths(tmp_path: Path) -> None:
    from flowtroupe.permission_templates import (
        PermissionTemplateError,
        format_permission_template_diff,
        grants_for_agent,
    )

    assert load_permission_template("drafter")["id"] == "content-drafter"
    with pytest.raises(PermissionTemplateError):
        load_permission_template("not-a-template")
    grants = grants_for_agent("finance", "agent_mail")
    assert any(g.get("max_amount_usd") == 100 for g in grants)

    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        ledger.grant_permission(agent_id="agent_mail", action="email", actor=keys["human_alex"])
        preview = preview_permission_template(ledger, "researcher", "agent_mail", replace=True)
        assert preview["to_revoke"]
        text = format_permission_template_diff(preview)
        assert "revoke" in text
        applied = apply_permission_template(
            ledger, "researcher", "agent_mail", actor=keys["human_alex"], replace=True
        )
        assert applied["revoked"]
        again = preview_permission_template(ledger, "researcher", "agent_mail")
        assert again["already_present"]
        assert "already present" in format_permission_template_diff(again)
        with pytest.raises(PermissionTemplateError):
            preview_permission_template(ledger, "researcher", "  ")
        from flowtroupe.errors import HumanApprovalOnlyError

        with pytest.raises(HumanApprovalOnlyError):
            apply_permission_template(ledger, "researcher", "agent_mail", actor=keys["agent_mail"])


def test_amount_extraction_and_policy_modes() -> None:
    assert extract_amount_usd("nope") is None
    assert extract_amount_usd({"amount_usd": True}) is None
    assert extract_amount_usd({"amount_usd": "bad"}) is None
    assert extract_amount_usd({"amount_usd": -1}) is None
    assert extract_amount_usd({"spend": 12.5}) == 12.5
    assert extract_amount_usd({"note": "x"}) is None
    shadow = Policy(mode=PolicyMode.SHADOW)
    assert shadow.is_shadow() is True
    assert shadow.blocks_unapproved() is False
    enforce = Policy()
    assert enforce.blocks_unapproved() is True


def test_dry_run_json_since_denied_and_reports(tmp_path: Path) -> None:
    db = tmp_path / "dry2.db"
    candidate = tmp_path / "candidate.json"
    candidate.write_text(
        json.dumps({"gate_mode": "block", "mode": "enforce", "grants": []}),
        encoding="utf-8",
    )
    with RunLedger(str(db)) as ledger:
        keys = register_keys(ledger)
        task = _task(ledger, keys)
        pending = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            target="buyer@example.invalid",
            content={"subject": "deny-me"},
            actor=keys["agent_mail"],
            submit_for_approval=True,
        )
        ledger.record_approval(
            action_id=pending.action_id,
            actor=keys["human_alex"],
            decision=ApprovalDecision.REJECTED,
            reason="fictional deny",
        )
        leftover = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="other",
            action_label="draft",
            target="notes",
            content={"body": "still a draft"},
            actor=keys["agent_mail"],
        )
        policy, grants = load_candidate_policy(candidate)
        assert grants == []
        report = dry_run_policy(ledger, policy, permission_grants=grants)
        denied = next(r for r in report["rows"] if r["action_id"] == pending.action_id)
        assert denied["actual"] == "denied"
        skipped = dry_run_policy(
            ledger, policy, permission_grants=grants, since="2099-01-01T00:00:00Z"
        )
        assert skipped["counts"]["skipped"] >= 1
        naive = dry_run_policy(ledger, policy, since="2020-01-01T00:00:00")
        assert naive["rows"]
        html = render_dry_run_html(report)
        assert leftover.action_id in html or pending.action_id in html
        from flowtroupe.policy_dry_run import render_dry_run_console

        console = render_dry_run_console(report)
        assert console["ledger_writes"] is False
        assert "Would be" in console["html"]
        bad = tmp_path / "bad.yaml"
        bad.write_text("- not a mapping\n", encoding="utf-8")
        with pytest.raises(ValueError):
            load_candidate_policy(bad)
        bad_grants = tmp_path / "bad-grants.yaml"
        bad_grants.write_text("permissions:\n  grants:\n    - action: email\n", encoding="utf-8")
        policy2, grants2 = load_candidate_policy(bad_grants)
        with pytest.raises(ValueError):
            dry_run_policy(ledger, policy2, permission_grants=grants2)


def test_cli_replace_output_and_errors(tmp_path: Path) -> None:
    db = tmp_path / "cli2.db"
    key_path = tmp_path / "alex.pem"
    with RunLedger(str(db)) as ledger:
        keys = register_keys(ledger)
        keys["human_alex"].save(key_path)
        ledger.grant_permission(agent_id="agent_mail", action="email", actor=keys["human_alex"])
    runner = CliRunner()
    unknown = runner.invoke(cli_main, ["policy", "templates", "show", "nope"])
    assert unknown.exit_code != 0
    replaced = runner.invoke(
        cli_main,
        [
            "--db",
            str(db),
            "policy",
            "templates",
            "apply",
            "researcher",
            "--agent",
            "agent_mail",
            "--applied-by",
            "human_alex",
            "--key-file",
            str(key_path),
            "--replace",
        ],
    )
    assert replaced.exit_code == 0, replaced.output
    assert "revoke" in replaced.output
    grant = runner.invoke(
        cli_main,
        [
            "--db",
            str(db),
            "grant-permission",
            "agent_mail",
            "--action",
            "other:spend",
            "--granted-by",
            "human_alex",
            "--key-file",
            str(key_path),
            "--max-amount-usd",
            "25",
        ],
    )
    assert grant.exit_code == 0, grant.output
    policy_file = tmp_path / "candidate.yaml"
    policy_file.write_text("gate_mode: block\nmode: enforce\n", encoding="utf-8")
    out = tmp_path / "report.json"
    dry = runner.invoke(
        cli_main,
        [
            "--db",
            str(db),
            "policy",
            "dry-run",
            "--policy",
            str(policy_file),
            "--since",
            "2020-01-01T00:00:00Z",
            "-o",
            str(out),
        ],
    )
    assert dry.exit_code == 0, dry.output
    assert out.exists()
    shadow = runner.invoke(
        cli_main,
        ["--db", str(db), "--gate-mode", "shadow", "policy", "templates", "list"],
    )
    assert shadow.exit_code == 0, shadow.output


def test_console_templates_dry_run_and_story(tmp_path: Path) -> None:
    import json as jsonlib
    import threading
    import urllib.error
    import urllib.request

    db = tmp_path / "ui.db"
    ledger = RunLedger(str(db))
    keys = register_keys(ledger)
    apply_permission_template(ledger, "content-drafter", "agent_mail", actor=keys["human_alex"])
    task = _task(ledger, keys)
    action = ledger.register_action_draft(
        task_id=task.task_id,
        action_type="email",
        target="buyer@example.invalid",
        content={"subject": "ui"},
        actor=keys["agent_mail"],
    )
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(action.action_id, actor=keys["agent_mail"])

    def _call(url: str, method: str = "GET", body=None, token: str = "tok-tmpl"):
        data = jsonlib.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", "Bearer " + token)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    server = build_ui_server(ledger, port=0, signer=keys["human_alex"], token="tok-tmpl")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        st, raw = _call(base + "/manage")
        assert st == 200
        html = raw.decode()
        assert "Permission templates" in html or "preview_permission_template" in html
        st, raw = _call(base + "/api/permission-templates")
        assert st == 200
        listed = jsonlib.loads(raw)
        assert len(listed["templates"]) == 6
        st, raw = _call(base + "/api/permission-templates?template=admin")
        assert jsonlib.loads(raw)["template"]["id"] == "admin"
        st, raw = _call(base + "/api/policy-dry-run")
        report = jsonlib.loads(raw)
        assert report["ledger_writes"] is False
        st, raw = _call(base + "/api/policy-dry-run?format=html")
        assert st == 200 and b"Would be" in raw
        st, raw = _call(
            base + "/api/ops/preview_permission_template",
            "POST",
            {"template": "admin", "agent_id": "agent_mail"},
        )
        assert st == 200, raw
        st, raw = _call(
            base + "/api/ops/policy_dry_run",
            "POST",
            {"policy_yaml": "gate_mode: block\nmode: shadow\n"},
        )
        assert st == 200, raw
        ops = HumanOps(ledger, keys["human_alex"])
        via_yaml = ops.policy_dry_run(policy_yaml="gate_mode: block\n")
        assert via_yaml["ledger_writes"] is False
        current = ops.policy_dry_run()
        assert current["rows"]
        ctx = _Ctx(ledger)
        events = [e for e in ledger.list_events() if e.event_type == "permission.template_applied"]
        sentence = describe_event(events[-1].model_dump(mode="json"), ctx, "en")
        assert "permission template" in sentence
    finally:
        server.shutdown()
        server.server_close()
        ledger.close()


def test_shadow_story_sentence_zh() -> None:
    policy = Policy(mode=PolicyMode.SHADOW)
    with RunLedger(":memory:", policy=policy) as ledger:
        keys = register_keys(ledger)
        task = _task(ledger, keys)
        action = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            target="buyer@example.invalid",
            content={"subject": "shadow-zh"},
            actor=keys["agent_mail"],
        )
        ledger.execute_action(action.action_id, actor=keys["agent_mail"])
        ctx = _Ctx(ledger)
        shadow = [e for e in ledger.list_events() if e.event_type == "policy.shadow_decision"][-1]
        zh = describe_event(shadow.model_dump(mode="json"), ctx, "zh")
        assert "影子" in zh
        en = describe_event(shadow.model_dump(mode="json"), ctx, "en")
        assert "shadow mode" in en


def test_admin_mcp_show_one_template_and_policy_yaml() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        server = AdminMCPServer(ledger, keys["human_alex"])
        shown = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "admin_list_permission_templates",
                    "arguments": {"template": "code-agent"},
                },
            }
        )
        assert shown["result"]["structuredContent"]["template"]["id"] == "code-agent"
        dry = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "admin_policy_dry_run",
                    "arguments": {"policy_yaml": "gate_mode: record_only\n"},
                },
            }
        )
        assert dry["result"]["structuredContent"]["ledger_writes"] is False


def test_dry_run_shadow_candidate_does_not_replace_live_policy() -> None:
    import threading

    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        task = _task(ledger, keys)
        blocked = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            target="buyer@example.invalid",
            content={"subject": "blocked"},
            actor=keys["agent_mail"],
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(blocked.action_id, actor=keys["agent_mail"])
        live_policy = ledger.policy
        errors: list[str] = []
        unapproved = {"ran": False}

        def _dry() -> None:
            try:
                for _ in range(15):
                    report = dry_run_policy(ledger, Policy(mode=PolicyMode.SHADOW))
                    assert report["ledger_writes"] is False
                    assert ledger.policy is live_policy
                    assert ledger.policy.blocks_unapproved() is True
            except Exception as exc:  # pragma: no cover - surfaced below
                errors.append(f"dry:{exc}")

        def _live() -> None:
            try:
                for idx in range(8):
                    action = ledger.register_action_draft(
                        task_id=task.task_id,
                        action_type="email",
                        target=f"user{idx}@example.invalid",
                        content={"i": idx},
                        actor=keys["agent_mail"],
                    )
                    try:
                        ledger.execute_action(action.action_id, actor=keys["agent_mail"])
                    except ApprovalRequiredError:
                        pass
                    current = ledger.get_action(action.action_id)
                    if current is not None and current.unapproved_execution:
                        unapproved["ran"] = True
            except Exception as exc:  # pragma: no cover - surfaced below
                errors.append(f"live:{exc}")

        threads = [threading.Thread(target=_dry), threading.Thread(target=_live)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert errors == []
        assert unapproved["ran"] is False
        assert ledger.policy.mode == PolicyMode.ENFORCE
        assert ledger.policy.blocks_unapproved() is True


def test_dry_run_fails_closed_after_tamper(tmp_path: Path) -> None:
    import threading
    import urllib.error
    import urllib.request

    db = tmp_path / "tamper-dry.db"
    candidate = tmp_path / "candidate.yaml"
    candidate.write_text("gate_mode: block\nmode: shadow\n", encoding="utf-8")
    ledger = RunLedger(str(db))
    keys = register_keys(ledger)
    task = _task(ledger, keys)
    action = ledger.register_action_draft(
        task_id=task.task_id,
        action_type="email",
        target="buyer@example.invalid",
        content={"subject": "tamper"},
        actor=keys["agent_mail"],
    )
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(action.action_id, actor=keys["agent_mail"])
    ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
    ledger.storage.conn.execute(
        "UPDATE events SET event_hash = ? WHERE seq = 1",
        ("sha256:" + "f" * 64,),
    )
    ledger.storage.conn.commit()
    assert ledger.verify_chain()[0] is False

    runner = CliRunner()
    dry = runner.invoke(
        cli_main,
        ["--db", str(db), "policy", "dry-run", "--policy", str(candidate)],
    )
    assert dry.exit_code != 0
    assert "LedgerIntegrityError" in dry.output

    server_mcp = AdminMCPServer(ledger, keys["human_alex"])
    denied = server_mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "admin_policy_dry_run", "arguments": {"policy_yaml": "mode: shadow\n"}},
        }
    )
    assert denied["result"]["isError"] is True

    def _call(url: str):
        req = urllib.request.Request(url, method="GET")
        req.add_header("Authorization", "Bearer tok-dry")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    ui = build_ui_server(ledger, port=0, signer=keys["human_alex"], token="tok-dry")
    thread = threading.Thread(target=ui.serve_forever, daemon=True)
    thread.start()
    try:
        status, _raw = _call("http://127.0.0.1:%d/api/policy-dry-run" % ui.server_address[1])
        assert status == 409
    finally:
        ui.shutdown()
        ui.server_close()
        ledger.close()

