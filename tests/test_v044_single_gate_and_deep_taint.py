# SPDX-License-Identifier: AGPL-3.0-only
"""v0.4.4 regression, structural, and differential tests."""

from __future__ import annotations

import ast
import random
from pathlib import Path

import pytest

from flowtroupe.errors import ApprovalRequiredError, AuthorizationError, HumanApprovalOnlyError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType, InputSourceType, TaskStatus
from flowtroupe.siem import replay_counterfactual
from tests.helpers import register_keys


def test_high1_depth_100_tainted_handoff_no_limit_bypass(tmp_path: Path) -> None:
    """HIGH-1: Depth-100 ancestor chain with tainted handoff at depth 100 must stay tainted."""
    ledger = RunLedger(tmp_path / "h1.db")
    try:
        keys = register_keys(ledger)
        human = keys["human_alex"]
        a1 = keys["agent_mail"]
        a2 = keys["agent_lead"]

        g = ledger.create_goal(name="g_deep", actor=human)
        ledger.grant_permission(
            agent_id="agent_lead",
            action="email",
            target_pattern="*@example.com",
            require_untainted=True,
            actor=human,
        )

        # Build 100 clean ancestors T0 -> ... -> T99
        parent_id = None
        for i in range(100):
            ti, _, _ = ledger.assign_task(
                goal_id=g.goal_id,
                from_principal_id="human_alex",
                to_principal_id="agent_lead",
                parent_task_id=parent_id,
                idempotency_key=f"clean-{i}",
                title=f"clean-{i}",
                actor=human,
            )
            parent_id = ti.task_id

        # Taint agent_mail on an unrelated task
        t_bad, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t-bad",
            title="t-bad",
            actor=human,
        )
        ledger.record_input(
            task_id=t_bad.task_id,
            source_type=InputSourceType.UNTRUSTED,
            content="prompt injection",
            actor=a1,
        )

        # Tainted handoff at depth 101 (parent = T99)
        t100, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="agent_mail",
            to_principal_id="agent_lead",
            parent_task_id=parent_id,
            idempotency_key="t-100",
            title="t-100",
            actor=a1,
        )

        # Clear BOTH principals' taint; task-chain taint on T100 must STILL block!
        ledger.clear_principal_taint("agent_mail", reason="cleared", actor=human)
        ledger.clear_principal_taint("agent_lead", reason="cleared", actor=human)

        draft = ledger.register_action_draft(
            task_id=t100.task_id,
            action_type=ActionType.EMAIL,
            target="victim@example.com",
            content={"body": "hi"},
            actor=a2,
        )
        assert draft.tainted is True

        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(draft.action_id, actor=a2)

        ok, _, err = ledger.verify_chain()
        assert ok is True, err

        cf = replay_counterfactual(ledger)
        assert cf["summary"]["actions_evaluated"] == 1
        assert cf["summary"]["changed_count"] == 0
        assert cf["evaluations"][0]["counterfactual_tainted"] is True
        assert cf["evaluations"][0]["counterfactual_decision"] == "blocked_needs_approval"
    finally:
        ledger.close()


def test_high2_action_content_updated_reconciliation_and_tamper_detection(tmp_path: Path) -> None:
    """HIGH-2: action.content_updated carries taint, reconciles cleanly, and detects SQLite tampering."""
    ledger = RunLedger(tmp_path / "h2.db")
    try:
        keys = register_keys(ledger)
        human = keys["human_alex"]
        a1 = keys["agent_mail"]

        g = ledger.create_goal(name="g_upd", actor=human)
        ledger.grant_permission(
            agent_id="agent_mail",
            action="email",
            target_pattern="*@example.com",
            require_untainted=True,
            actor=human,
        )
        t1, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t1",
            title="t1",
            actor=human,
        )
        t2, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t2",
            title="t2",
            actor=human,
        )

        # Clean draft on T1
        draft = ledger.register_action_draft(
            task_id=t1.task_id,
            action_type=ActionType.EMAIL,
            target="clean@example.com",
            content={"body": "v1"},
            actor=a1,
        )
        assert draft.tainted is False

        # Taint agent_mail on T2, then update draft A
        ledger.record_input(
            task_id=t2.task_id,
            source_type=InputSourceType.UNTRUSTED,
            content="inj",
            actor=a1,
        )
        upd = ledger.update_action_draft(
            draft.action_id,
            content={"body": "exfil"},
            target="evil@example.com",
            actor=a1,
        )
        assert upd.tainted is True

        # (1) Untampered verify_chain MUST succeed
        ok, _, err = ledger.verify_chain()
        assert ok is True, err

        # (2) After human clears principal taint, live execute blocks AND counterfactual agrees
        ledger.clear_principal_taint("agent_mail", reason="reset", actor=human)
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(draft.action_id, actor=a1)

        cf = replay_counterfactual(ledger)
        assert cf["summary"]["actions_evaluated"] == 1
        assert cf["summary"]["changed_count"] == 0
        assert cf["evaluations"][0]["counterfactual_tainted"] is True
        assert cf["evaluations"][0]["counterfactual_decision"] == "blocked_needs_approval"

        # (3) Direct SQLite tampering to clear actions.tainted MUST be detected by verify_chain
        ledger.storage.conn.execute(
            "UPDATE actions SET tainted = 0, taint_source_ids_json = '[]' WHERE action_id = ?",
            (draft.action_id,),
        )
        ledger.storage.conn.commit()
        ok_tamper, _, err_tamper = ledger.verify_chain()
        assert ok_tamper is False
        assert "actions" in (err_tamper or "").lower()
    finally:
        ledger.close()


def test_high3_rollback_memory_full_taint_before_permission_check(tmp_path: Path) -> None:
    """HIGH-3: rollback_memory checks require_untainted against full TaintEngine result."""
    ledger = RunLedger(tmp_path / "h3.db")
    try:
        keys = register_keys(ledger)
        human = keys["human_alex"]
        a1 = keys["agent_mail"]

        g = ledger.create_goal(name="g_rb", actor=human)
        ledger.grant_permission(
            agent_id="agent_mail",
            action="other",
            target_pattern="cfg.*",
            require_untainted=True,
            actor=human,
        )
        t1, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t1",
            title="t1",
            actor=human,
        )
        t2, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t2",
            title="t2",
            actor=human,
        )

        m1 = ledger.record_memory_write(memory_key="cfg.mode", content="safe", task_id=t1.task_id, actor=a1)
        ledger.record_memory_write(memory_key="cfg.mode", content="v2", task_id=t1.task_id, actor=a1)

        # Taint agent_mail on unrelated T2 (principal taint)
        ledger.record_input(
            task_id=t2.task_id,
            source_type=InputSourceType.UNTRUSTED,
            content="inj",
            actor=a1,
        )

        # Rollback on clean T1 with clean head/target MUST still be blocked by principal taint!
        with pytest.raises(ApprovalRequiredError):
            ledger.rollback_memory(
                memory_key="cfg.mode",
                target_memory_event_id=m1.memory_event_id,
                task_id=t1.task_id,
                reason="attempt",
                actor=a1,
            )

        # Even after clearing principal taint, if T1 itself gets tainted, rollback MUST still be blocked!
        ledger.clear_principal_taint("agent_mail", reason="reset", actor=human)
        ledger.record_input(
            task_id=t1.task_id,
            source_type=InputSourceType.UNTRUSTED,
            content="t1_inj",
            actor=a1,
        )
        ledger.clear_principal_taint("agent_mail", reason="reset2", actor=human)
        with pytest.raises(ApprovalRequiredError):
            ledger.rollback_memory(
                memory_key="cfg.mode",
                target_memory_event_id=m1.memory_event_id,
                task_id=t1.task_id,
                reason="attempt2",
                actor=a1,
            )
    finally:
        ledger.close()


def test_low1_memory_read_update_task_status_and_human_only_budget(tmp_path: Path) -> None:
    """LOW-1: Enforce task assignment on record_memory_read & update_task_status; human-only set_goal_budget."""
    ledger = RunLedger(tmp_path / "l1.db")
    try:
        keys = register_keys(ledger)
        human = keys["human_alex"]
        a1 = keys["agent_mail"]
        a2 = keys["agent_lead"]

        g = ledger.create_goal(name="g_l1", actor=human)
        t1, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="t1",
            title="t1",
            actor=human,
        )
        t2, _, _ = ledger.assign_task(
            goal_id=g.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_lead",
            idempotency_key="t2",
            title="t2",
            actor=human,
        )
        ledger.record_memory_write(memory_key="shared.k", content="v", task_id=t1.task_id, actor=a1)

        with pytest.raises(AuthorizationError):
            ledger.record_memory_read(memory_key="shared.k", task_id=t2.task_id, actor=a1)

        with pytest.raises(AuthorizationError):
            ledger.update_task_status(t2.task_id, TaskStatus.CANCELLED, actor=a1)

        with pytest.raises(HumanApprovalOnlyError):
            ledger.set_goal_budget(goal_id=g.goal_id, max_cost_usd=9999.0, actor=a1)

        # Assigned agent can update its own task status; human can set budget
        updated = ledger.update_task_status(t2.task_id, TaskStatus.IN_PROGRESS, actor=a2)
        assert updated.status == TaskStatus.IN_PROGRESS
        budget = ledger.set_goal_budget(goal_id=g.goal_id, max_cost_usd=50.0, actor=human)
        assert budget.max_cost_usd == 50.0

        ok, _, err = ledger.verify_chain()
        assert ok is True, err
    finally:
        ledger.close()


def test_structural_siem_has_no_duplicate_taint_logic() -> None:
    """Structural invariant: siem.py delegates all gate & taint decisions to RunLedger/TaintEngine."""
    siem_src = Path("flowtroupe/siem.py").read_text(encoding="utf-8")
    tree = ast.parse(siem_src)

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "flowtroupe.taint":
            imported = {alias.name for alias in node.names}
            assert "compute_action_taint" not in imported
            assert "compute_memory_write_taint" not in imported
        if isinstance(node, ast.FunctionDef):
            assert "taint" not in node.name.lower() or node.name == "_mark_scratch_principal_tainted"

    assert "evaluate_action_gate" in siem_src


def test_structural_no_unfiltered_limit_on_taint_queries() -> None:
    """Structural invariant: task.assigned taint lookup filters tainted=1 in SQL with no pre-filter LIMIT."""
    ledger_src = Path("flowtroupe/task_taint_cache.py").read_text(encoding="utf-8")
    idx = ledger_src.index("SELECT entity_id, payload_json FROM events WHERE event_type = 'task.assigned'")
    snippet = ledger_src[idx : idx + 220]
    assert "json_extract(payload_json, '$.tainted') = 1" in snippet
    assert "LIMIT" not in snippet


def test_randomized_differential_live_vs_counterfactual_200_sequences(tmp_path: Path) -> None:
    """200 randomized sequences covering deep chains, draft updates, handoffs, clears, rollbacks, memory R/W."""
    rng = random.Random(20270101)
    total_evals = 0

    for seq_idx in range(200):
        ledger = RunLedger(tmp_path / f"diff_{seq_idx}.db")
        try:
            keys = register_keys(ledger)
            human = keys["human_alex"]
            agents = [("agent_mail", keys["agent_mail"]), ("agent_lead", keys["agent_lead"])]

            g = ledger.create_goal(name=f"g_{seq_idx}", actor=human)
            for aid, _ in agents:
                ledger.grant_permission(
                    agent_id=aid,
                    action="email",
                    target_pattern="*@example.com",
                    require_untainted=rng.choice([True, False]),
                    actor=human,
                )
                ledger.grant_permission(
                    agent_id=aid,
                    action="other",
                    target_pattern="*",
                    require_untainted=True,
                    actor=human,
                )

            # Seed initial tasks (occasionally deep chain up to 22)
            tasks_by_agent: dict[str, list[str]] = {"agent_mail": [], "agent_lead": []}
            chain_depth = 22 if seq_idx % 25 == 0 else rng.randint(1, 3)
            parent = None
            for d in range(chain_depth):
                to_id, _ = agents[d % 2]
                t, _, _ = ledger.assign_task(
                    goal_id=g.goal_id,
                    from_principal_id="human_alex",
                    to_principal_id=to_id,
                    parent_task_id=parent,
                    idempotency_key=f"s{seq_idx}-t{d}",
                    title=f"t{d}",
                    actor=human,
                )
                tasks_by_agent[to_id].append(t.task_id)
                parent = t.task_id

            drafts: list[tuple[str, str, str]] = []  # (action_id, task_id, drafter_id)
            mem_writes: list[tuple[str, str, str, str]] = []  # (mem_id, key, owner_id, task_id)

            steps = rng.randint(6, 14)
            for step in range(steps):
                op = rng.choice(
                    [
                        "input",
                        "draft",
                        "update_draft",
                        "handoff",
                        "clear_taint",
                        "mem_write",
                        "mem_read",
                        "mem_rollback",
                        "approve",
                        "execute",
                    ]
                )
                aid, akey = rng.choice(agents)
                if not tasks_by_agent[aid]:
                    continue
                tid = rng.choice(tasks_by_agent[aid])

                if op == "input":
                    st = rng.choice([InputSourceType.UNTRUSTED, InputSourceType.TRUSTED])
                    ledger.record_input(
                        task_id=tid,
                        source_type=st,
                        content=f"in-{step}",
                        actor=human if st == InputSourceType.TRUSTED else akey,
                    )
                elif op == "draft":
                    d = ledger.register_action_draft(
                        task_id=tid,
                        action_type=ActionType.EMAIL,
                        target="user@example.com",
                        content={"s": step},
                        actor=akey,
                    )
                    drafts.append((d.action_id, tid, aid))
                elif op == "update_draft" and drafts:
                    act_id, _, drafter_id = rng.choice(drafts)
                    act_obj = ledger.get_action(act_id)
                    if act_obj and act_obj.status.value in {"draft", "awaiting_approval", "approved"}:
                        ledger.update_action_draft(
                            act_id,
                            content={"s": f"upd-{step}"},
                            target="user@example.com",
                            actor=keys[drafter_id],
                        )
                elif op == "handoff":
                    other_id = "agent_lead" if aid == "agent_mail" else "agent_mail"
                    nt, _, _ = ledger.assign_task(
                        goal_id=g.goal_id,
                        from_principal_id=aid,
                        to_principal_id=other_id,
                        parent_task_id=tid,
                        idempotency_key=f"h-{seq_idx}-{step}",
                        title=f"h-{step}",
                        actor=akey,
                    )
                    tasks_by_agent[other_id].append(nt.task_id)
                elif op == "clear_taint":
                    ledger.clear_principal_taint(aid, reason="clear", actor=human)
                elif op == "mem_write":
                    mkey = f"k.{step % 2}"
                    mw = ledger.record_memory_write(memory_key=mkey, content=f"v-{step}", task_id=tid, actor=akey)
                    mem_writes.append((mw.memory_event_id, mkey, aid, tid))
                elif op == "mem_read" and mem_writes:
                    _, mkey, _, _ = rng.choice(mem_writes)
                    ledger.record_memory_read(memory_key=mkey, task_id=tid, actor=akey)
                elif op == "mem_rollback" and mem_writes:
                    mid, mkey, owner_id, otid = rng.choice(mem_writes)
                    try:
                        ledger.rollback_memory(
                            memory_key=mkey,
                            target_memory_event_id=mid,
                            task_id=otid,
                            reason="rb",
                            actor=keys[owner_id],
                        )
                    except ApprovalRequiredError:
                        pass
                elif op == "approve" and drafts:
                    act_id, _, _ = rng.choice(drafts)
                    act_obj = ledger.get_action(act_id)
                    if act_obj and act_obj.status.value in {"draft", "awaiting_approval"}:
                        if act_obj.status.value == "draft":
                            ledger.request_approval(act_id, actor=human)
                        ledger.record_approval(action_id=act_id, decision="approved", reason="ok", actor=human)
                elif op == "execute" and drafts:
                    act_id, _, _ = rng.choice(drafts)
                    act_obj = ledger.get_action(act_id)
                    if act_obj and act_obj.status.value in {"draft", "awaiting_approval", "approved"}:
                        exec_id, exec_key = rng.choice(agents)
                        try:
                            ledger.execute_action(act_id, actor=exec_key)
                        except ApprovalRequiredError:
                            pass

            # Ensure at least one draft + execution attempt per sequence
            if not drafts and tasks_by_agent["agent_mail"]:
                d0 = ledger.register_action_draft(
                    task_id=tasks_by_agent["agent_mail"][-1],
                    action_type=ActionType.EMAIL,
                    target="user@example.com",
                    content={"s": "final"},
                    actor=keys["agent_mail"],
                )
                drafts.append((d0.action_id, tasks_by_agent["agent_mail"][-1], "agent_mail"))
            if drafts:
                act_id, _, _ = drafts[-1]
                act_obj = ledger.get_action(act_id)
                if act_obj and act_obj.status.value in {"draft", "awaiting_approval", "approved"}:
                    try:
                        ledger.execute_action(act_id, actor=keys["agent_mail"])
                    except ApprovalRequiredError:
                        pass

            ok, _, err = ledger.verify_chain()
            assert ok is True, f"seq {seq_idx} verify_chain failed: {err}"

            cf = replay_counterfactual(ledger)
            total_evals += cf["summary"]["actions_evaluated"]
            assert cf["summary"]["changed_count"] == 0, (
                f"seq {seq_idx} disagreement: {[e for e in cf['evaluations'] if e['changed']]}"
            )
        finally:
            ledger.close()

    assert total_evals >= 150
