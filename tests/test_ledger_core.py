# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for core ledger entities, idempotent handoffs, causal chain, and hash-chain integrity."""

from __future__ import annotations

import sqlite3
import pytest

from flowtroupe import RunLedger, TaskStatus
from tests.helpers import register_keys


def test_idempotent_task_assignment_and_dedup() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(goal_id="goal_1", name="Fictional Launch", owner="human_alex", actor=keys["human_alex"])
        t1, h1, dup1 = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_writer",
            idempotency_key="post-001",
            title="Write launch post",
            actor=keys["agent_lead"],
        )
        assert not dup1
        assert not h1.is_duplicate

        t2, h2, dup2 = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_writer",
            idempotency_key="post-001",
            title="Write launch post (retry)",
            actor=keys["agent_lead"],
        )
        assert dup2
        assert t2.task_id == t1.task_id
        assert h2.is_duplicate
        assert h2.duplicate_of_task_id == t1.task_id
        assert len(ledger.list_tasks(goal_id=goal.goal_id)) == 1

        t3, _, dup3 = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_reviewer",
            idempotency_key="post-001",
            title="Review launch post",
            actor=keys["agent_lead"],
        )
        assert not dup3
        assert t3.task_id != t1.task_id

        ledger.update_task_status(t1.task_id, TaskStatus.COMPLETED, actor=keys["human_alex"])
        t4, _, dup4 = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_writer",
            idempotency_key="post-001",
            title="Write follow-up post",
            actor=keys["agent_lead"],
        )
        assert not dup4
        assert t4.task_id != t1.task_id


def test_causal_chain_inherits_trace_id_and_walks_tree() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(name="Fictional Chain Test", owner="human_alex", actor=keys["human_alex"])
        root, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_lead",
            idempotency_key="root-1",
            title="Root goal task",
            actor=keys["human_alex"],
        )
        child, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            parent_task_id=root.task_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="child-1",
            title="Child outreach task",
            actor=keys["agent_lead"],
        )
        assert child.trace_id == root.trace_id

        act = ledger.register_action_draft(
            task_id=child.task_id,
            action_type="email",
            target="buyer@example.com",
            content="Hello fictional buyer",
            actor=keys["agent_mail"],
        )
        chain = ledger.get_causal_chain(action_id=act.action_id)
        assert chain["root_task_id"] == root.task_id
        assert chain["trace_id"] == root.trace_id
        assert len(chain["tasks"]) == 2
        assert len(chain["actions"]) == 1


def test_hash_chain_verification_and_tamper_detection() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(name="Integrity Test", actor=keys["human_alex"])
        ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="k1",
            title="Task 1",
            actor=keys["agent_lead"],
        )
        ok, count, err = ledger.verify_chain()
        assert ok is True
        assert count >= 2
        assert err is None

        # Append-only DB trigger blocks direct UPDATE
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            ledger.storage.conn.execute(
                """UPDATE events SET payload_json = '{"tampered":true}' WHERE seq = 1"""
            )

        # Even if an attacker drops triggers and mutates SQLite directly, verify_chain catches it
        ledger.storage.conn.execute("DROP TRIGGER trg_events_no_update")
        ledger.storage.conn.execute(
            """UPDATE events SET payload_json = '{"tampered":true}' WHERE seq = 1"""
        )
        ledger.storage.conn.commit()
        ok2, _, err2 = ledger.verify_chain()
        assert ok2 is False
        assert err2 is not None and "Tampered event" in err2
