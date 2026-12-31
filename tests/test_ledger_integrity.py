# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Ledger integrity, principals, goals, tasks, causal chain, checkpoints, and persistence tests."""

from __future__ import annotations

import sqlite3

import pytest
from tests.helpers import register_keys
from hypothesis import given, settings
from hypothesis import strategies as st

from flowtroupe import (
    NotFoundError,
    PrincipalKind,
    PrincipalKindImmutableError,
    RunLedger,
    SigningKey,
    TaskStatus,
    compute_content_hash,
)
from flowtroupe.storage import GENESIS_HASH

from .helpers import seeded_ledger


def test_empty_chain_verifies_and_first_event_links_to_genesis() -> None:
    with RunLedger(":memory:") as ledger:
        assert ledger.verify_chain() == (True, 0, None)
        keys = register_keys(ledger)
        ledger.create_goal(name="g", actor=keys["human_alex"])
        events = ledger.list_events()
        assert events[0].prev_hash == GENESIS_HASH
        assert events[0].seq == 1


def test_chain_links_each_event_to_previous_hash() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        ledger.update_task_status(task_id, TaskStatus.IN_PROGRESS, actor=keys["agent_mail"])
        events = ledger.list_events()
        for prev, cur in zip(events, events[1:]):
            assert cur.prev_hash == prev.event_hash
        assert ledger.verify_chain()[0] is True


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE events SET payload_json = '{\"x\":1}' WHERE seq = 2",
        "UPDATE events SET event_type = 'task.completed' WHERE seq = 2",
        "UPDATE events SET recorded_at = '2030-01-01T00:00:00+00:00' WHERE seq = 2",
        "UPDATE events SET goal_id = 'other' WHERE seq = 2",
        "UPDATE events SET entity_id = 'forged' WHERE seq = 2",
    ],
)
def test_any_field_modification_is_detected(sql: str) -> None:
    ledger, _, _ = seeded_ledger()
    with ledger:
        # Trigger blocks direct UPDATE
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            ledger.storage.conn.execute(sql)
        # Even if trigger is dropped, verify_chain detects tampering
        ledger.storage.conn.execute("DROP TRIGGER trg_events_no_update")
        ledger.storage.conn.execute(sql)
        ledger.storage.conn.commit()
        ok, _, err = ledger.verify_chain()
        assert ok is False
        assert err is not None and "Tampered" in err


def test_deleted_middle_event_and_reordered_chain_detected() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        ledger.update_task_status(task_id, "completed", actor=keys["agent_mail"])
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            ledger.storage.conn.execute("DELETE FROM events WHERE seq = 3")
        ledger.storage.conn.execute("DROP TRIGGER trg_events_no_delete")
        ledger.storage.conn.execute("DELETE FROM events WHERE seq = 3")
        ledger.storage.conn.commit()
        ok, _, err = ledger.verify_chain()
        assert ok is False and err is not None and "prev_hash mismatch" in err


def test_prev_hash_rewrite_detected() -> None:
    ledger, _, _ = seeded_ledger()
    with ledger:
        ledger.storage.conn.execute("DROP TRIGGER trg_events_no_update")
        ledger.storage.conn.execute("UPDATE events SET prev_hash = ? WHERE seq = 2", (GENESIS_HASH,))
        ledger.storage.conn.commit()
        assert ledger.verify_chain()[0] is False


def test_tail_truncation_detected_by_sqlite_sequence_and_checkpoint() -> None:
    """Tail truncation is caught by triggers, sqlite_sequence, AND external signed checkpoints."""
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        ledger.update_task_status(task_id, "completed", actor=keys["agent_mail"])
        cp = ledger.create_checkpoint(actor=keys["human_alex"])
        assert ledger.verify_chain(anchor_checkpoint=cp)[0] is True

        # Trigger blocks deletion
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            ledger.storage.conn.execute("DELETE FROM events WHERE seq = (SELECT MAX(seq) FROM events)")

        # Drop trigger & delete tail event -> caught by sqlite_sequence
        ledger.storage.conn.execute("DROP TRIGGER trg_events_no_delete")
        ledger.storage.conn.execute("DELETE FROM events WHERE seq = (SELECT MAX(seq) FROM events)")
        ledger.storage.conn.commit()
        ok, _, err = ledger.verify_chain()
        assert ok is False and err is not None and "Tail truncation" in err

        # Even if attacker also resets sqlite_sequence, external checkpoint catches it!
        ledger.storage.conn.execute("UPDATE sqlite_sequence SET seq = (SELECT MAX(seq) FROM events) WHERE name = 'events'")
        ledger.storage.conn.commit()
        ok2, _, err2 = ledger.verify_chain(anchor_checkpoint=cp)
        assert ok2 is False and err2 is not None and "Tail truncation" in err2


def test_list_events_filtered_by_task() -> None:
    ledger, task_id, _ = seeded_ledger()
    with ledger:
        events = ledger.list_events(task_id=task_id)
        assert events and all(e.task_id == task_id for e in events)
        assert len(ledger.list_events()) > len(events)


def test_principal_upsert_ci_alias_and_immutable_kind() -> None:
    with RunLedger(":memory:") as ledger:
        k_alex = SigningKey.generate("human_alex")
        k_ci = SigningKey.generate("ci_1")
        ledger.register_principal(principal_id="human_alex", name="Alex", kind="human", actor=k_alex)
        p = ledger.register_principal(
            principal_id="ci_1", name="CI", kind="ci", public_key=k_ci.public_key, actor=k_alex
        )
        assert p.kind == PrincipalKind.AUTOMATION
        ledger.register_principal(
            principal_id="ci_1", name="CI renamed", kind="automation", platform="github",
            public_key=k_ci.public_key, actor=k_alex,
        )
        again = ledger.get_principal("ci_1")
        assert again is not None and again.name == "CI renamed" and again.platform == "github"
        assert ledger.get_principal("missing") is None
        with pytest.raises(ValueError):
            ledger.register_principal(principal_id="bad", name="Bad", kind="robot", public_key=k_ci.public_key, actor=k_alex)
        with pytest.raises(PrincipalKindImmutableError):
            ledger.register_principal(
                principal_id="ci_1", name="CI", kind="human", public_key=k_ci.public_key, actor=k_alex
            )


def test_goal_upsert_and_lookup() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        g = ledger.create_goal(goal_id="g1", name="One", owner="a", metadata={"k": "v"}, actor=keys["human_alex"])
        assert g.goal_id == "g1"
        ledger.create_goal(goal_id="g1", name="One renamed", owner="b", actor=keys["human_alex"])
        got = ledger.get_goal("g1")
        assert got is not None and got.name == "One renamed" and got.owner == "b"
        auto = ledger.create_goal(name="Auto id", actor=keys["human_alex"])
        assert auto.goal_id.startswith("goal_")
        assert ledger.get_goal("nope") is None


def test_file_database_persists_across_reopen(tmp_path) -> None:
    db = str(tmp_path / "nested" / "ledger.db")
    ledger, task_id, _ = seeded_ledger(db=db)
    ledger.close()
    with RunLedger(db) as reopened:
        assert reopened.get_task(task_id) is not None
        assert reopened.verify_chain()[0] is True
        assert reopened.get_principal("ci_pipeline").kind == PrincipalKind.AUTOMATION


def test_legacy_database_without_new_columns_is_migrated(tmp_path) -> None:
    db = str(tmp_path / "legacy.db")
    conn = sqlite3.connect(db)
    conn.executescript(
        """
        CREATE TABLE approvals (
            approval_id TEXT PRIMARY KEY, action_id TEXT NOT NULL, content_hash TEXT NOT NULL,
            approver_id TEXT NOT NULL, approver_kind TEXT NOT NULL, decision TEXT NOT NULL,
            reason TEXT NOT NULL, decided_at TEXT NOT NULL, expires_at TEXT
        );
        CREATE TABLE actions (
            action_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, goal_id TEXT NOT NULL,
            action_type TEXT NOT NULL, target TEXT NOT NULL, content_json TEXT NOT NULL,
            content_hash TEXT NOT NULL, status TEXT NOT NULL, created_by TEXT NOT NULL,
            receipt_json TEXT, unapproved_execution INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE principals (
            principal_id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
            platform TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
            entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, event_type TEXT NOT NULL,
            task_id TEXT, goal_id TEXT, payload_json TEXT NOT NULL,
            occurred_at TEXT NOT NULL, recorded_at TEXT NOT NULL,
            prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()
    with RunLedger(db) as ledger:
        cols = {r["name"] for r in ledger.storage.conn.execute("PRAGMA table_info(approvals)")}
        acols = {r["name"] for r in ledger.storage.conn.execute("PRAGMA table_info(actions)")}
        pcols = {r["name"] for r in ledger.storage.conn.execute("PRAGMA table_info(principals)")}
        ecols = {r["name"] for r in ledger.storage.conn.execute("PRAGMA table_info(events)")}
        assert "invalidated" in cols
        assert "created_by_kind" in acols
        assert "public_key" in pcols and "key_id" in pcols
        assert "actor_id" in ecols and "signature" in ecols


def test_context_manager_closes_connection() -> None:
    with RunLedger(":memory:") as ledger:
        pass
    with pytest.raises(sqlite3.ProgrammingError):
        ledger.storage.conn.execute("SELECT 1")


def test_assign_task_errors_and_trace_sources() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        with pytest.raises(NotFoundError):
            ledger.assign_task(
                goal_id="g", from_principal_id="agent_lead", to_principal_id="agent_mail",
                idempotency_key="k", title="t", parent_task_id="missing", actor=keys["agent_lead"],
            )
        with pytest.raises(ValueError):
            ledger.assign_task(
                goal_id="g", from_principal_id="agent_lead", to_principal_id="agent_mail",
                idempotency_key="k", title="t", channel="carrier-pigeon", actor=keys["agent_lead"],
            )
        bad_tp, _, _ = ledger.assign_task(
            goal_id="g", from_principal_id="agent_lead", to_principal_id="agent_mail",
            idempotency_key="bad-tp", title="t", traceparent="not-a-traceparent", actor=keys["agent_lead"],
        )
        assert len(bad_tp.trace_id) == 32
        zero_tp, _, _ = ledger.assign_task(
            goal_id="g", from_principal_id="agent_lead", to_principal_id="agent_mail",
            idempotency_key="zero-tp", title="t", traceparent="00-" + "0" * 32 + "-" + "1" * 16 + "-01",
            actor=keys["agent_lead"],
        )
        assert zero_tp.trace_id != "0" * 32


def test_dedup_is_scoped_by_goal_recipient_and_key_and_records_tracestate() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        t1, h1, d1 = ledger.assign_task(
            goal_id="g1", from_principal_id="agent_lead", to_principal_id="agent_mail", idempotency_key="k",
            title="t", tracestate="vendor=1", actor=keys["agent_lead"],
        )
        assert h1.tracestate == "vendor=1"
        _, _, d_goal = ledger.assign_task(
            goal_id="g2", from_principal_id="agent_lead", to_principal_id="agent_mail", idempotency_key="k",
            title="t", actor=keys["agent_lead"],
        )
        _, _, d_key = ledger.assign_task(
            goal_id="g1", from_principal_id="agent_lead", to_principal_id="agent_mail", idempotency_key="k2",
            title="t", actor=keys["agent_lead"],
        )
        t_dup, h_dup, d_same = ledger.assign_task(
            goal_id="g1", from_principal_id="human_alex", to_principal_id="agent_mail", idempotency_key="k",
            title="t", actor=keys["human_alex"],
        )
        assert (d1, d_goal, d_key, d_same) == (False, False, False, True)
        assert t_dup.task_id == t1.task_id
        assert h_dup.from_principal_id == "human_alex"
        assert len(ledger.list_handoffs(task_id=t1.task_id)) == 2
        assert len(ledger.list_handoffs()) == 4


def test_dedup_policy_can_treat_completed_as_active() -> None:
    from flowtroupe import Policy

    policy = Policy(dedup_active_statuses=[TaskStatus.ASSIGNED, TaskStatus.COMPLETED])
    with RunLedger(":memory:", policy=policy) as ledger:
        keys = register_keys(ledger)
        t1, _, _ = ledger.assign_task(
            goal_id="g", from_principal_id="agent_lead", to_principal_id="agent_mail", idempotency_key="k",
            title="t", actor=keys["agent_lead"],
        )
        ledger.update_task_status(t1.task_id, TaskStatus.COMPLETED, actor=keys["agent_mail"])
        t2, _, dup = ledger.assign_task(
            goal_id="g", from_principal_id="agent_lead", to_principal_id="agent_mail", idempotency_key="k",
            title="t", actor=keys["agent_lead"],
        )
        assert dup is True and t2.task_id == t1.task_id


def test_update_task_status_records_previous_status_and_errors() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        updated = ledger.update_task_status(task_id, "in_progress", note="started", actor=keys["agent_mail"])
        assert updated.status == TaskStatus.IN_PROGRESS
        ev = [e for e in ledger.list_events(task_id=task_id) if e.event_type == "task.in_progress"][0]
        assert ev.payload["previous_status"] == "assigned" and ev.payload["note"] == "started"
        with pytest.raises(NotFoundError):
            ledger.update_task_status("missing", "completed", actor=keys["agent_mail"])
        with pytest.raises(ValueError):
            ledger.update_task_status(task_id, "sleeping", actor=keys["agent_mail"])
        assert ledger.get_task("missing") is None


def test_causal_chain_three_levels_and_error_paths() -> None:
    ledger, root_id, keys = seeded_ledger()
    with ledger:
        mid, _, _ = ledger.assign_task(
            goal_id="goal_test", parent_task_id=root_id, from_principal_id="agent_mail",
            to_principal_id="ci_pipeline", idempotency_key="mid", title="mid", actor=keys["agent_mail"],
        )
        leaf, _, _ = ledger.assign_task(
            goal_id="goal_test", parent_task_id=mid.task_id, from_principal_id="ci_pipeline",
            to_principal_id="agent_lead", idempotency_key="leaf", title="leaf", actor=keys["ci_pipeline"],
        )
        chain = ledger.get_causal_chain(task_id=leaf.task_id)
        assert chain["root_task_id"] == root_id
        assert [t["task_id"] for t in chain["tasks"]] == [root_id, mid.task_id, leaf.task_id]
        assert len(chain["handoffs"]) == 3
        with pytest.raises(ValueError):
            ledger.get_causal_chain()
        with pytest.raises(NotFoundError):
            ledger.get_causal_chain(task_id="missing")
        with pytest.raises(NotFoundError):
            ledger.get_causal_chain(action_id="missing")


def test_summary_counts_and_goal_filter() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        ledger.create_goal(goal_id="other", name="Other", actor=keys["human_alex"])
        ledger.assign_task(
            goal_id="other", from_principal_id="agent_lead", to_principal_id="agent_mail",
            idempotency_key="o", title="o", actor=keys["agent_lead"],
        )
        ledger.register_action_draft(
            task_id=task_id, action_type="email", content="x", actor=keys["agent_mail"]
        )
        s_all = ledger.get_summary()
        s_goal = ledger.get_summary(goal_id="goal_test")
        assert s_all["tasks_total"] == 2 and s_goal["tasks_total"] == 1
        assert s_goal["actions_by_status"]["draft"] == 1
        assert s_goal["chain_verified"] is True


@settings(max_examples=60, deadline=None)
@given(
    a=st.one_of(st.text(), st.dictionaries(st.text(max_size=8), st.integers(), max_size=5)),
    b=st.one_of(st.text(), st.dictionaries(st.text(max_size=8), st.integers(), max_size=5)),
)
def test_content_hash_is_deterministic_and_distinguishes_values(a, b) -> None:
    ha = compute_content_hash(a)
    assert ha == compute_content_hash(a)
    assert ha.startswith("sha256:") and len(ha) == len("sha256:") + 64
    if type(a) is not type(b) or a != b:
        assert ha != compute_content_hash(b)


@settings(max_examples=40, deadline=None)
@given(d=st.dictionaries(st.text(max_size=8), st.integers(), max_size=6))
def test_content_hash_ignores_dict_key_order(d) -> None:
    reversed_d = dict(reversed(list(d.items())))
    assert compute_content_hash(d) == compute_content_hash(reversed_d)
