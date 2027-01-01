# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Class-level invariant, performance, and regression tests for FlowTroupe v0.4.3."""

from __future__ import annotations

import ast
import inspect
import json
import random
import re
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from flowtroupe.cli import main as cli
from flowtroupe.errors import ApprovalRequiredError, AuthorizationError
from flowtroupe.ledger import RunLedger
from flowtroupe.policy import Policy
from flowtroupe.mcp_server import AGENT_TOOLS
from flowtroupe.models import ActionType, ApprovalDecision, InputSourceType
from flowtroupe.siem import replay_counterfactual
from flowtroupe.storage import EVENT_ALLOWED_SIGNER_KINDS, HUMAN_ONLY_EVENT_TYPES
from flowtroupe.taint import MAX_TAINT_SUMMARY_IDS
from tests.helpers import register_keys


def test_high1_cross_agent_and_post_clear_draft_laundering_blocked(tmp_path: Path) -> None:
    ledger = RunLedger(tmp_path / "h1.db")
    k = register_keys(ledger)
    try:
        g = ledger.create_goal(name="g", actor=k["human_alex"])
        for ag in ("agent_mail", "agent_lead"):
            ledger.grant_permission(
                agent_id=ag,
                action="email",
                target_pattern="*@example.com",
                require_untainted=True,
                actor=k["human_alex"],
            )
        t1, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t1",
            title="t1",
            actor=k["human_alex"],
        )
        t2_own, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t2_own",
            title="t2_own",
            actor=k["human_alex"],
        )
        t_other, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_lead",
            idempotency_key="t_other",
            title="t_other",
            actor=k["human_alex"],
        )
        ledger.record_input(
            task_id=t1.task_id,
            source_type=InputSourceType.UNTRUSTED,
            content="prompt injection",
            actor=k["agent_mail"],
        )

        # Repro A: tainted agent cannot draft on another agent's unassigned task
        with pytest.raises(AuthorizationError, match="not assigned"):
            ledger.register_action_draft(
                task_id=t_other.task_id,
                action_type=ActionType.EMAIL,
                target="evil@example.com",
                content={"x": 1},
                actor=k["agent_mail"],
            )

        # Repro B: tainted agent drafts on its own clean task -> draft is tainted;
        # human clears principal taint -> pre-existing draft MUST STAY tainted & blocked!
        draft = ledger.register_action_draft(
            task_id=t2_own.task_id,
            action_type=ActionType.EMAIL,
            target="buyer@example.com",
            content={"body": "authored while tainted"},
            actor=k["agent_mail"],
        )
        assert draft.tainted is True

        ledger.clear_principal_taint("agent_mail", reason="reviewed t1", actor=k["human_alex"])
        assert ledger.get_principal("agent_mail").tainted is False

        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(draft.action_id, actor=k["agent_mail"])

        # Even if another clean agent tries to execute that draft, drafter taint blocks it!
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(draft.action_id, actor=k["agent_lead"])

        cf = replay_counterfactual(ledger)
        assert cf["summary"]["changed_count"] == 0
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()


def test_high2_event_derived_principal_taint_reconciliation_and_explicit_signer_policy(tmp_path: Path) -> None:
    # Exercise event-derived taint when fail_closed_on_tamper is disabled (default fail-closed is tested in test_v050)
    ledger = RunLedger(tmp_path / "h2.db", policy=Policy(fail_closed_on_tamper=False))
    k = register_keys(ledger)
    try:
        g = ledger.create_goal(name="g", actor=k["human_alex"])
        ledger.grant_permission(
            agent_id="agent_mail",
            action="email",
            target_pattern="*@example.com",
            require_untainted=True,
            actor=k["human_alex"],
        )
        t1, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t1",
            title="t1",
            actor=k["human_alex"],
        )
        t2, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t2",
            title="t2",
            actor=k["human_alex"],
        )
        ledger.record_input(
            task_id=t1.task_id,
            source_type=InputSourceType.UNTRUSTED,
            content="inj",
            actor=k["agent_mail"],
        )

        # Direct SQLite tamper clearing principals.tainted = 0
        ledger.storage.conn.execute(
            "UPDATE principals SET tainted = 0 WHERE principal_id = 'agent_mail'"
        )
        ledger.storage.conn.commit()

        # 1) Live gate STILL sees agent_mail as tainted (event-derived, never trusts principals.tainted)
        assert ledger.get_principal("agent_mail").tainted is True
        a = ledger.register_action_draft(
            task_id=t2.task_id,
            action_type=ActionType.EMAIL,
            target="buyer@example.com",
            content={"body": "tamper test"},
            actor=k["agent_mail"],
        )
        assert a.tainted is True
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(a.action_id, actor=k["agent_mail"])

        # 2) verify_chain() catches the SQLite tamper!
        ok, _, err = ledger.verify_chain()
        assert ok is False
        assert err is not None and "principals table diverges" in err
    finally:
        ledger.close()

    # 3) Agent-signed principal.taint_cleared event is rejected by verify_chain()
    l2 = RunLedger(tmp_path / "h2b.db")
    k2 = register_keys(l2)
    try:
        l2.storage.append_event(
            event_id="evt_forged_clear",
            entity_type="principal",
            entity_id="agent_mail",
            event_type="principal.taint_cleared",
            task_id=None,
            goal_id=None,
            payload={"principal_id": "agent_mail", "reason": "self-clear"},
            signing_key=k2["agent_mail"],
        )
        l2.storage.conn.commit()
        ok, _, err = l2.verify_chain()
        assert ok is False
        assert err is not None and "Unauthorized signer" in err
    finally:
        l2.close()

    # 4) Undeclared event type fails closed (no default allow)
    l3 = RunLedger(tmp_path / "h2c.db")
    k3 = register_keys(l3)
    try:
        l3.storage.append_event(
            event_id="evt_unknown_type",
            entity_type="custom",
            entity_id="x",
            event_type="custom.undeclared_event",
            task_id=None,
            goal_id=None,
            payload={},
            signing_key=k3["human_alex"],
        )
        l3.storage.conn.commit()
        ok, _, err = l3.verify_chain()
        assert ok is False
        assert err is not None and "Undeclared event type" in err
    finally:
        l3.close()


def test_every_codebase_event_type_has_explicit_signer_policy() -> None:
    """Enumerate all event_type literals appended in flowtroupe/ and assert explicit policy coverage."""
    root = Path(__file__).resolve().parents[1] / "flowtroupe"
    found: set[str] = set()
    for py_file in root.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "event_type" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        found.add(kw.value.value)
    assert "principal.taint_cleared" in HUMAN_ONLY_EVENT_TYPES
    assert "checkpoint.created" in HUMAN_ONLY_EVENT_TYPES
    missing = found - set(EVENT_ALLOWED_SIGNER_KINDS.keys())
    assert not missing, f"Event types missing explicit signer policy: {sorted(missing)}"
    for et in HUMAN_ONLY_EVENT_TYPES:
        assert EVENT_ALLOWED_SIGNER_KINDS[et] == frozenset({"human"})


def test_medium1_bounded_taint_summary_and_fast_dos_performance(tmp_path: Path) -> None:
    """1,000 untrusted inputs + 1,000 assign_task calls must stay fast (<5s) with bounded payloads."""
    ledger = RunLedger(tmp_path / "perf.db")
    k = register_keys(ledger)
    try:
        g = ledger.create_goal(name="perf-g", actor=k["human_alex"])
        t0, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="root",
            title="root",
            actor=k["human_alex"],
        )
        start = time.monotonic()
        for i in range(1000):
            ledger.record_input(
                task_id=t0.task_id,
                source_type=InputSourceType.UNTRUSTED,
                content=f"u-{i}",
                actor=k["agent_mail"],
            )
        for i in range(1000):
            ledger.assign_task(
                goal_id=g.goal_id,
                from_principal_id="agent_mail",
                to_principal_id="agent_lead",
                idempotency_key=f"h-{i}",
                title=f"h-{i}",
                actor=k["agent_mail"],
            )
        elapsed = time.monotonic() - start
        assert elapsed < 5.0, f"Performance regression: 1000 inputs + 1000 handoffs took {elapsed:.2f}s"

        # Principal.tainted emitted only once per clean->tainted transition (not 1,000 times)
        pt_count = ledger.storage.conn.execute(
            "SELECT COUNT(*) FROM events WHERE event_type = 'principal.tainted' AND entity_id = 'agent_mail'"
        ).fetchone()[0]
        assert pt_count == 1

        # Bounded taint_source_ids on task.assigned
        ev = ledger.storage.conn.execute(
            "SELECT payload_json FROM events WHERE event_type = 'task.assigned' ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        payload = json.loads(ev["payload_json"])
        assert len(payload["taint_source_ids"]) <= MAX_TAINT_SUMMARY_IDS
        assert "taint_summary" in payload and payload["taint_summary"]["sha256"].startswith("sha256:")
    finally:
        ledger.close()


def test_medium2_counterfactual_host_only_and_cli_export_otel_include_raw(tmp_path: Path) -> None:
    db_path = tmp_path / "m2.db"
    ledger = RunLedger(db_path)
    k = register_keys(ledger)
    try:
        g = ledger.create_goal(name="g", actor=k["human_alex"])
        t, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t1",
            title="SECRET_TITLE_XYZ",
            actor=k["human_alex"],
        )
        a = ledger.register_action_draft(
            task_id=t.task_id,
            action_type=ActionType.WEBHOOK,
            target="https://host.evil.com/PATH_MARK_SECRET?k=Q_MARK#F_MARK",
            content={"ok": True},
            actor=k["agent_mail"],
        )
        ledger.execute_action(a.action_id, actor=k["human_alex"])

        cf_default = replay_counterfactual(ledger)
        assert cf_default["evaluations"][0]["target"] == "https://host.evil.com"
        assert "PATH_MARK_SECRET" not in json.dumps(cf_default)

        otel_default = json.dumps(ledger.export_otel(goal_id=g.goal_id))
        assert "PATH_MARK_SECRET" not in otel_default
        assert "SECRET_TITLE_XYZ" not in otel_default

        otel_raw = json.dumps(ledger.export_otel(goal_id=g.goal_id, include_raw=True))
        assert "SECRET_TITLE_XYZ" in otel_raw
    finally:
        ledger.close()

    runner = CliRunner()
    res_def = runner.invoke(cli, ["--db", str(db_path), "export-otel"])
    assert res_def.exit_code == 0, res_def.output
    assert "SECRET_TITLE_XYZ" not in res_def.output

    res_raw = runner.invoke(cli, ["--db", str(db_path), "export-otel", "--include-raw"])
    assert res_raw.exit_code == 0, res_raw.output
    assert "SECRET_TITLE_XYZ" in res_raw.output


def test_low1_tainted_handoff_taints_receiving_agent_and_low2_rollback_requires_task(tmp_path: Path) -> None:
    ledger = RunLedger(tmp_path / "low12.db")
    k = register_keys(ledger)
    try:
        g = ledger.create_goal(name="g", actor=k["human_alex"])
        ledger.grant_permission(
            agent_id="agent_lead",
            action="email",
            target_pattern="*@example.com",
            require_untainted=True,
            actor=k["human_alex"],
        )
        ledger.grant_permission(
            agent_id="agent_mail",
            action="other",
            target_pattern="*",
            actor=k["human_alex"],
        )
        t1, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t1",
            title="t1",
            actor=k["human_alex"],
        )
        t_lead_clean, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_lead",
            idempotency_key="t_lead_clean",
            title="lead clean",
            actor=k["human_alex"],
        )
        m1 = ledger.record_memory_write(
            memory_key="k1", content="v1", task_id=t1.task_id, actor=k["agent_mail"]
        )
        # LOW-2: agent rollback without task_id -> ValueError; on unassigned task -> AuthorizationError
        with pytest.raises(ValueError, match="task_id"):
            ledger.rollback_memory(
                memory_key="k1",
                target_memory_event_id=m1.memory_event_id,
                reason="no task",
                actor=k["agent_mail"],
            )
        with pytest.raises(AuthorizationError, match="not assigned"):
            ledger.rollback_memory(
                memory_key="k1",
                target_memory_event_id=m1.memory_event_id,
                task_id=t_lead_clean.task_id,
                reason="wrong task",
                actor=k["agent_mail"],
            )

        # LOW-1: tainted agent_mail hands off to agent_lead -> agent_lead principal is now tainted!
        ledger.record_input(
            task_id=t1.task_id,
            source_type=InputSourceType.UNTRUSTED,
            content="inj",
            actor=k["agent_mail"],
        )
        ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="agent_mail",
            to_principal_id="agent_lead",
            idempotency_key="ho",
            title="handoff",
            actor=k["agent_mail"],
        )
        assert ledger.get_principal("agent_lead").tainted is True

        # agent_lead acting on its separate clean task is blocked under require_untainted=True
        act = ledger.register_action_draft(
            task_id=t_lead_clean.task_id,
            action_type=ActionType.EMAIL,
            target="buyer@example.com",
            content={"body": "hi"},
            actor=k["agent_lead"],
        )
        assert act.tainted is True
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(act.action_id, actor=k["agent_lead"])

        assert replay_counterfactual(ledger)["summary"]["changed_count"] == 0
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()


def test_low3_docker_entrypoint_and_release_yml_sha_pinning() -> None:
    root = Path(__file__).resolve().parents[1]
    entrypoint = (root / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
    assert "human_key.unlink()" in entrypoint
    assert "TemporaryDirectory" in entrypoint

    release_yml = (root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    uses_lines = [l.strip() for l in release_yml.splitlines() if "uses:" in l]
    assert len(uses_lines) >= 6
    for line in uses_lines:
        assert re.search(r"@[0-9a-f]{40}\b", line), f"Unpinned action in release.yml: {line}"


def test_reflection_all_agent_write_methods_and_mcp_tools_respect_principal_taint(tmp_path: Path) -> None:
    """Reflection-based invariant test: enumerate public RunLedger write methods & Agent MCP tools."""
    # Verify every public write method on RunLedger is accounted for
    write_prefixes = ("register_", "update_", "record_", "rollback_", "assign_", "execute_")
    public_writes = sorted(
        name
        for name, fn in inspect.getmembers(RunLedger, predicate=inspect.isfunction)
        if not name.startswith("_") and name.startswith(write_prefixes)
    )
    assert "register_action_draft" in public_writes
    assert "update_action_draft" in public_writes
    assert "record_memory_write" in public_writes
    assert "rollback_memory" in public_writes
    assert "assign_task" in public_writes
    assert "execute_action" in public_writes

    # Verify Agent MCP catalog has no admin tools and exposes the core write tools
    agent_tool_names = {t["name"] for t in AGENT_TOOLS}
    assert not any(n.startswith("admin_") for n in agent_tool_names)
    for expected in (
        "ledger_assign_task",
        "ledger_register_action",
        "ledger_execute_action",
        "ledger_record_memory_event",
        "ledger_rollback_memory",
        "ledger_record_input",
    ):
        assert expected in agent_tool_names

    # Exercise every tainted-agent write path and assert resulting artifacts are tainted & blocked
    ledger = RunLedger(tmp_path / "refl.db")
    k = register_keys(ledger)
    try:
        g = ledger.create_goal(name="g", actor=k["human_alex"])
        ledger.grant_permission(
            agent_id="agent_mail",
            action="email",
            target_pattern="*@example.com",
            require_untainted=True,
            actor=k["human_alex"],
        )
        ledger.grant_permission(
            agent_id="agent_mail",
            action="other",
            target_pattern="*",
            actor=k["human_alex"],
        )
        t1, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t1",
            title="t1",
            actor=k["human_alex"],
        )
        m_clean = ledger.record_memory_write(
            memory_key="m", content="clean", task_id=t1.task_id, actor=k["agent_mail"]
        )
        t2, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t2",
            title="t2",
            actor=k["human_alex"],
        )
        # Taint agent_mail
        ledger.record_input(
            task_id=t1.task_id,
            source_type=InputSourceType.UNTRUSTED,
            content="poison",
            actor=k["agent_mail"],
        )
        # 1) record_memory_write on clean t2 -> tainted
        mw = ledger.record_memory_write(
            memory_key="m2", content="x", task_id=t2.task_id, actor=k["agent_mail"]
        )
        assert mw.tainted is True
        # 2) rollback_memory on clean m_clean -> tainted
        rb = ledger.rollback_memory(
            memory_key="m",
            target_memory_event_id=m_clean.memory_event_id,
            task_id=t1.task_id,
            reason="rb",
            actor=k["agent_mail"],
        )
        assert rb.tainted is True
        # 3) assign_task handoff -> taints receiving task & receiving agent
        th, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="agent_mail",
            to_principal_id="agent_lead",
            idempotency_key="ho-refl",
            title="ho",
            actor=k["agent_mail"],
        )
        assert ledger.get_principal("agent_lead").tainted is True
        # 4) register_action_draft + update_action_draft + execute_action -> tainted & blocked
        ad = ledger.register_action_draft(
            task_id=t2.task_id,
            action_type=ActionType.EMAIL,
            target="buyer@example.com",
            content={"v": 1},
            actor=k["agent_mail"],
        )
        assert ad.tainted is True
        ad2 = ledger.update_action_draft(ad.action_id, content={"v": 2}, actor=k["agent_mail"])
        assert ad2.tainted is True
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(ad2.action_id, actor=k["agent_mail"])
    finally:
        ledger.close()


def test_randomized_cross_agent_draft_clear_and_handoff_agreement(tmp_path: Path) -> None:
    """Randomized live-gate vs counterfactual test incl. cross-agent execution and taint clears."""
    rng = random.Random(20270403)
    for trial in range(15):
        ledger = RunLedger(tmp_path / f"r43_{trial}.db")
        k = register_keys(ledger)
        try:
            g = ledger.create_goal(name=f"g-{trial}", actor=k["human_alex"])
            for ag in ("agent_mail", "agent_lead"):
                ledger.grant_permission(
                    agent_id=ag,
                    action="email",
                    target_pattern="*@example.com",
                    require_untainted=True,
                    actor=k["human_alex"],
                )
            tasks = {"agent_mail": [], "agent_lead": []}
            for i in range(2):
                for ag in ("agent_mail", "agent_lead"):
                    t, _, _ = ledger.assign_task(
                        goal_id=g.goal_id,
                        from_principal_id="human_alex",
                        to_principal_id=ag,
                        idempotency_key=f"{ag}-{i}",
                        title=f"{ag}-{i}",
                        actor=k["human_alex"],
                    )
                    tasks[ag].append(t.task_id)

            drafts: list[str] = []
            for step in range(16):
                op = rng.choice(["input", "handoff", "clear", "draft", "exec_any", "approve_late"])
                ag = rng.choice(["agent_mail", "agent_lead"])
                other = "agent_lead" if ag == "agent_mail" else "agent_mail"
                tid = rng.choice(tasks[ag])

                if op == "input":
                    ledger.record_input(
                        task_id=tid,
                        source_type=InputSourceType.UNTRUSTED,
                        content=f"u-{step}",
                        actor=k[ag],
                    )
                elif op == "handoff":
                    th, _, _ = ledger.assign_task(
                        goal_id=g.goal_id,
                        from_principal_id=ag,
                        to_principal_id=other,
                        idempotency_key=f"h-{step}",
                        title=f"h-{step}",
                        actor=k[ag],
                    )
                    tasks[other].append(th.task_id)
                elif op == "clear":
                    ledger.clear_principal_taint(ag, reason=f"c-{step}", actor=k["human_alex"])
                elif op == "draft":
                    a = ledger.register_action_draft(
                        task_id=tid,
                        action_type=ActionType.EMAIL,
                        target="buyer@example.com",
                        content={"s": step},
                        actor=k[ag],
                    )
                    drafts.append(a.action_id)
                elif op == "exec_any" and drafts:
                    aid = rng.choice(drafts)
                    executor = rng.choice(["agent_mail", "agent_lead"])
                    try:
                        ledger.execute_action(aid, actor=k[executor])
                        drafts.remove(aid)
                    except (ApprovalRequiredError, Exception):
                        pass
                elif op == "approve_late":
                    a = ledger.register_action_draft(
                        task_id=tid,
                        action_type=ActionType.EMAIL,
                        target="buyer@example.com",
                        content={"s": step, "ap": True},
                        actor=k[ag],
                    )
                    ledger.request_approval(a.action_id, actor=k[ag])
                    ledger.record_approval(
                        action_id=a.action_id,
                        actor=k["human_alex"],
                        decision=ApprovalDecision.APPROVED,
                        reason="ok",
                    )
                    if rng.random() < 0.5:
                        ledger.record_input(
                            task_id=tid,
                            source_type=InputSourceType.UNTRUSTED,
                            content=f"late-{step}",
                            actor=k[ag],
                        )
                    try:
                        ledger.execute_action(a.action_id, actor=k[ag])
                    except ApprovalRequiredError:
                        pass

            cf = replay_counterfactual(ledger)
            assert cf["summary"]["changed_count"] == 0, f"Trial {trial} disagreed!"
            assert ledger.verify_chain()[0] is True
        finally:
            ledger.close()
