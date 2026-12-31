# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Regression and property-style tests for FlowTroupe v0.4.2 structural hardening."""

from __future__ import annotations

import json
import random
import re
from pathlib import Path

import pytest
from click.testing import CliRunner

from flowtroupe.cli import main as cli
from flowtroupe.errors import ApprovalRequiredError, AuthorizationError, HumanApprovalOnlyError
from flowtroupe.ledger import RunLedger
from flowtroupe.mcp_server import ADMIN_TOOLS, AGENT_TOOLS, AdminMCPServer
from flowtroupe.models import ActionType, ApprovalDecision, InputSourceType, PrincipalKind
from flowtroupe.otel import export_otlp_json
from flowtroupe.redaction import redact_string, redact_value, validate_credential_ref
from flowtroupe.siem import export_ocsf_jsonl, replay_counterfactual, replay_incident_timeline
from tests.helpers import register_keys


def _setup(tmp_path: Path):
    ledger = RunLedger(tmp_path / "v042.db")
    keys = register_keys(ledger)
    human = keys["human_alex"]
    scout = keys["agent_mail"]
    writer = keys["agent_lead"]
    goal = ledger.create_goal(name="v042-goal", actor=human)
    return ledger, human, scout, writer, goal


def test_high1_principal_taint_propagates_across_sibling_tasks_and_handoffs(tmp_path: Path) -> None:
    ledger, human, scout, writer, goal = _setup(tmp_path)
    try:
        ledger.grant_permission(
            agent_id="agent_mail",
            action="email",
            target_pattern="*@example.com",
            require_untainted=True,
            actor=human,
        )
        ledger.grant_permission(
            agent_id="agent_lead",
            action="email",
            target_pattern="*@example.com",
            require_untainted=True,
            actor=human,
        )
        t_tainted, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t-tainted",
            title="tainted task",
            actor=human,
        )
        t_clean_sibling, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t-clean-sibling",
            title="clean sibling task",
            actor=human,
        )

        # Agent records untrusted input -> agent principal is now tainted
        ledger.record_input(
            task_id=t_tainted.task_id,
            source_type=InputSourceType.UNTRUSTED,
            content="prompt injection",
            actor=scout,
        )
        assert ledger.get_principal("agent_mail").tainted is True

        # Agent memory write without task_id -> ValueError
        with pytest.raises(ValueError, match="task_id"):
            ledger.record_memory_write(memory_key="notes", content="x", actor=scout)

        # Agent memory write on task assigned to another agent -> AuthorizationError
        t_writer_only, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_lead",
            idempotency_key="t-writer-only",
            title="writer only",
            actor=human,
        )
        with pytest.raises(AuthorizationError, match="not assigned"):
            ledger.record_memory_write(
                memory_key="notes", content="x", task_id=t_writer_only.task_id, actor=scout
            )

        # Agent memory write on a clean sibling task is STILL tainted via principal taint
        mem = ledger.record_memory_write(
            memory_key="notes",
            content="laundered",
            task_id=t_clean_sibling.task_id,
            actor=scout,
        )
        assert mem.tainted is True

        # Action draft & execution on clean sibling task is STILL blocked
        act = ledger.register_action_draft(
            task_id=t_clean_sibling.task_id,
            action_type=ActionType.EMAIL,
            target="buyer@example.com",
            content={"body": "hi"},
            actor=scout,
        )
        assert act.tainted is True
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(act.action_id, actor=scout)

        # Tainted agent hands off to writer (no parent_task_id) -> receiving task is tainted!
        t_handoff, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_mail",
            to_principal_id="agent_lead",
            idempotency_key="t-handoff",
            title="handoff from tainted scout",
            actor=scout,
        )
        act_w = ledger.register_action_draft(
            task_id=t_handoff.task_id,
            action_type=ActionType.EMAIL,
            target="buyer@example.com",
            content={"body": "from handoff"},
            actor=writer,
        )
        assert act_w.tainted is True
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(act_w.action_id, actor=writer)

        # Counterfactual agrees 100%
        cf = replay_counterfactual(ledger)
        assert cf["summary"]["changed_count"] == 0

        # Non-human cannot clear principal taint
        with pytest.raises(HumanApprovalOnlyError):
            ledger.clear_principal_taint("agent_mail", reason="self clear", actor=scout)

        # Empty reason rejected
        with pytest.raises(ValueError, match="reason"):
            ledger.clear_principal_taint("agent_mail", reason="   ", actor=human)

        # Human clears taint via Admin MCP
        admin_srv = AdminMCPServer(ledger, human)
        resp = admin_srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "admin_clear_principal_taint",
                    "arguments": {"principal_id": "agent_mail", "reason": "human reviewed session"},
                },
            }
        )
        assert resp["result"]["isError"] is False
        assert ledger.get_principal("agent_mail").tainted is False

        # After human clear, a fresh clean task can execute under require_untainted=True
        t_fresh, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t-fresh",
            title="fresh after clear",
            actor=human,
        )
        act_clean = ledger.register_action_draft(
            task_id=t_fresh.task_id,
            action_type=ActionType.EMAIL,
            target="buyer@example.com",
            content={"body": "clean now"},
            actor=scout,
        )
        done = ledger.execute_action(act_clean.action_id, actor=scout)
        assert done.status.value == "executed"
        assert done.tainted is False

        # Full chain + state reconciliation passes
        ok, _, err = ledger.verify_chain()
        assert ok and err is None
    finally:
        ledger.close()


def test_low2_approval_invalidated_when_taint_changes_after_approval(tmp_path: Path) -> None:
    ledger, human, scout, _, goal = _setup(tmp_path)
    try:
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t-low2",
            title="approval taint binding",
            actor=human,
        )
        act = ledger.register_action_draft(
            task_id=task.task_id,
            action_type=ActionType.EMAIL,
            target="buyer@example.com",
            content={"body": "hello"},
            actor=scout,
        )
        ledger.request_approval(act.action_id, actor=scout)
        ledger.record_approval(
            action_id=act.action_id,
            actor=human,
            decision=ApprovalDecision.APPROVED,
            reason="looks clean",
        )
        # Late untrusted input arrives AFTER approval!
        ledger.record_input(
            task_id=task.task_id,
            source_type=InputSourceType.UNTRUSTED,
            content="late prompt injection",
            actor=scout,
        )
        # Execution must invalidate the approval and return action to awaiting_approval
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(act.action_id, actor=scout)

        refreshed = ledger.get_action(act.action_id)
        assert refreshed is not None
        assert refreshed.status.value == "awaiting_approval"

        # Counterfactual agrees
        cf = replay_counterfactual(ledger)
        assert cf["summary"]["changed_count"] == 0
        assert cf["evaluations"][-1]["reason"] == "approval_invalidated_by_taint"

        # Re-approving while tainted binds to tainted=True and allows execution
        ledger.record_approval(
            action_id=act.action_id,
            actor=human,
            decision=ApprovalDecision.APPROVED,
            reason="reviewed tainted context and approved",
        )
        done = ledger.execute_action(act.action_id, actor=scout)
        assert done.status.value == "executed"
        assert done.tainted is True
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()


def test_medium1_default_deny_exports_and_hardened_raw_redaction(tmp_path: Path) -> None:
    ledger, human, scout, _, goal = _setup(tmp_path)
    try:
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t-export",
            title="SUPERSECRET_TITLE_MARKER",
            actor=human,
        )
        slack_url = "https://hooks.slack.com/services/T000/B000/SLACKLEAK99"
        act = ledger.register_action_draft(
            task_id=task.task_id,
            action_type=ActionType.WEBHOOK,
            target=slack_url,
            content={"body": "db password: COLONLEAK99"},
            actor=scout,
        )
        ledger.request_approval(act.action_id, actor=scout)
        ledger.record_approval(
            action_id=act.action_id,
            actor=human,
            decision=ApprovalDecision.APPROVED,
            reason="ok X-Api-Key: HDRLEAK99",
        )
        ledger.execute_action(
            act.action_id,
            actor=scout,
            receipt={
                "note": '{"api_key": "JSONLEAK99"}',
                "aws": "aws_secret_access_key=AWSLEAK99",
                "pem": "-----BEGIN PRIVATE KEY-----\nPEMLEAK99\n-----END PRIVATE KEY-----",
            },
        )

        # Default-deny exports (include_raw=False): ZERO leaks!
        siem_default = export_ocsf_jsonl(ledger)
        timeline_default = json.dumps(replay_incident_timeline(ledger))
        cf_default = json.dumps(replay_counterfactual(ledger))
        otel_default = json.dumps(export_otlp_json(ledger))

        markers = [
            "SLACKLEAK99",
            "COLONLEAK99",
            "HDRLEAK99",
            "JSONLEAK99",
            "AWSLEAK99",
            "PEMLEAK99",
            "SUPERSECRET_TITLE_MARKER",
        ]
        for label, blob in [
            ("siem", siem_default),
            ("timeline", timeline_default),
            ("counterfactual", cf_default),
            ("otel", otel_default),
        ]:
            for m in markers:
                assert m not in blob, f"Marker {m} leaked in default-deny {label}!"

        # Opted-in include_raw=True still scrubs all reviewer secret cases via second-layer scanner
        siem_raw = export_ocsf_jsonl(ledger, include_raw=True)
        timeline_raw = json.dumps(replay_incident_timeline(ledger, include_raw=True))
        for m in ["SLACKLEAK99", "COLONLEAK99", "HDRLEAK99", "JSONLEAK99", "AWSLEAK99", "PEMLEAK99"]:
            assert m not in siem_raw
            assert m not in timeline_raw

        # Direct scanner unit checks
        assert "LEAK2" not in redact_string("https://hooks.slack.com/services/T000/B000/LEAK2")
        assert "LEAK7" not in redact_string("password: LEAK7")
        assert "LEAK9" not in redact_string('{"api_key": "LEAK9"}')
        assert "LEAK13" not in redact_string("aws_secret_access_key=LEAK13")
        assert "LEAK27" not in redact_string("X-Api-Key: LEAK27")
        assert "LEAK28" not in redact_string("-----BEGIN PRIVATE KEY-----\nLEAK28\n-----END PRIVATE KEY-----")
        rv = redact_value({"pass": "A", "session": "B", "secretAccessKey": "C", "credentials": "D"})
        assert all(v == "[REDACTED]" for v in rv.values())
    finally:
        ledger.close()


def test_medium2_strict_credential_ref_and_scope_allowlist(tmp_path: Path) -> None:
    ledger, human, scout, _, goal = _setup(tmp_path)
    try:
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t-cred",
            title="cred check",
            actor=human,
        )
        # Valid refs & scopes
        for good_ref in [
            "env:SMTP_KEY",
            "vault:smtp/outreach",
            "1password:vault/item/field",
            "aws-sm:prod/smtp",
            "gcp-sm:projects/p1/secrets/smtp",
            "azure-kv:myvault/smtp-key",
            "k8s-secret:prod/smtp",
            "file:/run/secrets/smtp",
        ]:
            assert validate_credential_ref(good_ref) == good_ref

        # Rejected refs (built via concatenation)
        bad_refs = [
            "secret:abc",
            "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/smtp",
            "env:" + "sq0atp-" + "AbCdEf1234567890_-xy",
            "env:" + "EAA" + "abc123XYZabc123XYZabc123XYZ",
            "env:" + "xkeysib-" + "abcabcabcabcabcabcabcabc",
            "env:" + "dop_v1_" + "0123456789abcdef0123456789abc",
            "env:" + "ya29." + "a0AfB_byC",
            "env:" + "SG." + "abc",
            "env:" + "correcthorse" + "batterystaple",
            "env:" + "wJalrXUtnFEMI/K7MDENG",
            "env:" + "a" * 129,
        ]
        for bad in bad_refs:
            with pytest.raises(ValueError):
                validate_credential_ref(bad)

        # Scope rejects colon-form secrets and free text
        with pytest.raises(ValueError, match="scope"):
            ledger.record_credential_use(
                credential_ref="env:SMTP_KEY",
                actor=scout,
                task_id=task.task_id,
                scope="scope password: SCOPELEAK",
            )

        # Valid scope succeeds
        cu = ledger.record_credential_use(
            credential_ref="env:SMTP_KEY",
            actor=scout,
            task_id=task.task_id,
            scope="smtp:send",
        )
        assert cu.scope == "smtp:send"
    finally:
        ledger.close()


def test_low1_docstring_and_readme_tool_counts_match_real_counts() -> None:
    root = Path(__file__).resolve().parent.parent
    agent_n = len(AGENT_TOOLS)
    admin_n = len(ADMIN_TOOLS)
    assert agent_n == 23
    assert admin_n == 11

    cli_txt = (root / "flowtroupe" / "cli.py").read_text(encoding="utf-8")
    mcp_txt = (root / "flowtroupe" / "mcp_server.py").read_text(encoding="utf-8")
    test_txt = (root / "tests" / "test_mcp_and_cli.py").read_text(encoding="utf-8")
    readme_txt = (root / "README.md").read_text(encoding="utf-8")

    assert f"({agent_n} tools)" in cli_txt
    assert f"({admin_n} tools)" in cli_txt
    assert f"({agent_n} tools;" in mcp_txt
    assert f"({admin_n} tools)" in mcp_txt
    assert f"Agent MCP ({agent_n} tools) and Admin MCP ({admin_n} tools)" in test_txt
    assert f"{agent_n} agent tools" in readme_txt or f"{agent_n} tools" in readme_txt
    assert f"{admin_n} tools" in readme_txt
    assert "admin_clear_principal_taint" in readme_txt
    assert not re.search(r"\b16 tools\b|\b9 tools\b", cli_txt + mcp_txt + test_txt)


def test_cli_clear_principal_taint_and_include_raw_flag(tmp_path: Path) -> None:
    db_path = tmp_path / "cli_v042.db"
    key_path = tmp_path / "connie.key"
    ledger = RunLedger(db_path)
    keys = register_keys(ledger)
    keys["human_alex"].save(key_path)
    goal = ledger.create_goal(name="cli-g", actor=keys["human_alex"])
    task, _, _ = ledger.assign_task(
        goal_id=goal.goal_id,
        from_principal_id="human_alex",
        to_principal_id="agent_mail",
        idempotency_key="t-cli",
        title="cli task",
        actor=keys["human_alex"],
    )
    ledger.record_input(
        task_id=task.task_id,
        source_type=InputSourceType.UNTRUSTED,
        content="bad",
        actor=keys["agent_mail"],
    )
    assert ledger.get_principal("agent_mail").tainted is True
    ledger.close()

    runner = CliRunner()
    res = runner.invoke(
        cli,
        [
            "--db",
            str(db_path),
            "clear-principal-taint",
            "agent_mail",
            "--reason",
            "reviewed in CLI",
            "--actor-id",
            "human_alex",
            "--key-file",
            str(key_path),
        ],
    )
    assert res.exit_code == 0, res.output
    assert json.loads(res.output)["tainted"] is False

    res_siem = runner.invoke(cli, ["--db", str(db_path), "export-siem", "--include-raw"])
    assert res_siem.exit_code == 0, res_siem.output


def test_randomized_live_gate_and_counterfactual_agreement_with_principal_taint(tmp_path: Path) -> None:
    """Randomized property test covering principal taint, human clear, sibling tasks, handoffs, and approvals."""
    rng = random.Random(20270101)
    for trial in range(12):
        ledger = RunLedger(tmp_path / f"prop_{trial}.db")
        keys = register_keys(ledger)
        human, scout, writer = keys["human_alex"], keys["agent_mail"], keys["agent_lead"]
        try:
            goal = ledger.create_goal(name=f"g-{trial}", actor=human)
            ledger.grant_permission(
                agent_id="agent_mail",
                action="email",
                target_pattern="*@example.com",
                require_untainted=True,
                actor=human,
            )
            ledger.grant_permission(
                agent_id="agent_lead",
                action="email",
                target_pattern="*@example.com",
                require_untainted=True,
                actor=human,
            )
            tasks_by_agent = {"agent_mail": [], "agent_lead": []}
            for i in range(2):
                t_s, _, _ = ledger.assign_task(
                    goal_id=goal.goal_id,
                    from_principal_id="human_alex",
                    to_principal_id="agent_mail",
                    idempotency_key=f"s-{i}",
                    title=f"scout-{i}",
                    actor=human,
                )
                t_w, _, _ = ledger.assign_task(
                    goal_id=goal.goal_id,
                    from_principal_id="human_alex",
                    to_principal_id="agent_lead",
                    idempotency_key=f"w-{i}",
                    title=f"writer-{i}",
                    actor=human,
                )
                tasks_by_agent["agent_mail"].append(t_s.task_id)
                tasks_by_agent["agent_lead"].append(t_w.task_id)

            for step in range(15):
                op = rng.choice(["input", "mem_write", "handoff", "clear", "act_exec", "act_approve_late_taint"])
                ag_name = rng.choice(["agent_mail", "agent_lead"])
                ag_key = scout if ag_name == "agent_mail" else writer
                tid = rng.choice(tasks_by_agent[ag_name])

                if op == "input":
                    ledger.record_input(
                        task_id=tid,
                        source_type=InputSourceType.UNTRUSTED,
                        content=f"untrusted-{step}",
                        actor=ag_key,
                    )
                elif op == "mem_write":
                    ledger.record_memory_write(
                        memory_key=f"k-{rng.randint(0, 2)}",
                        content=f"v-{step}",
                        task_id=tid,
                        actor=ag_key,
                    )
                elif op == "handoff":
                    other = "agent_lead" if ag_name == "agent_mail" else "agent_mail"
                    th, _, _ = ledger.assign_task(
                        goal_id=goal.goal_id,
                        from_principal_id=ag_name,
                        to_principal_id=other,
                        idempotency_key=f"hof-{step}",
                        title=f"hof-{step}",
                        actor=ag_key,
                    )
                    tasks_by_agent[other].append(th.task_id)
                elif op == "clear":
                    ledger.clear_principal_taint(ag_name, reason=f"clear-{step}", actor=human)
                elif op == "act_exec":
                    act = ledger.register_action_draft(
                        task_id=tid,
                        action_type=ActionType.EMAIL,
                        target="buyer@example.com",
                        content={"step": step},
                        actor=ag_key,
                    )
                    try:
                        ledger.execute_action(act.action_id, actor=ag_key)
                    except ApprovalRequiredError:
                        pass
                elif op == "act_approve_late_taint":
                    act = ledger.register_action_draft(
                        task_id=tid,
                        action_type=ActionType.EMAIL,
                        target="buyer@example.com",
                        content={"step": step, "kind": "late"},
                        actor=ag_key,
                    )
                    ledger.request_approval(act.action_id, actor=ag_key)
                    ledger.record_approval(
                        action_id=act.action_id,
                        actor=human,
                        decision=ApprovalDecision.APPROVED,
                        reason="approved",
                    )
                    if rng.random() < 0.5:
                        ledger.record_input(
                            task_id=tid,
                            source_type=InputSourceType.UNTRUSTED,
                            content=f"late-{step}",
                            actor=ag_key,
                        )
                    try:
                        ledger.execute_action(act.action_id, actor=ag_key)
                    except ApprovalRequiredError:
                        pass

            cf = replay_counterfactual(ledger)
            assert cf["summary"]["changed_count"] == 0, f"Trial {trial} disagreed: {cf['evaluations']}"
            assert ledger.verify_chain()[0] is True
        finally:
            ledger.close()
