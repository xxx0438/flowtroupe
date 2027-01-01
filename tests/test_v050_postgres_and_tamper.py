# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for fail-closed tamper response and the shared PostgreSQL storage backend."""

from __future__ import annotations

import multiprocessing
import os
from typing import Tuple

import pytest

from flowtroupe.auth import SigningKey
from flowtroupe.errors import LedgerIntegrityError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionStatus, ActionType, PrincipalKind
from flowtroupe.policy import Policy
from flowtroupe.postgres_storage import (
    _HybridRow,
    build_postgres_schema_statements,
    translate_sqlite_sql_to_postgres,
)


def _setup_permitted_action(ledger: RunLedger) -> Tuple[SigningKey, SigningKey, str]:
    h = SigningKey.generate("human_admin")
    a = SigningKey.generate("agent_worker")
    ledger.register_principal(principal_id="human_admin", name="Admin", kind=PrincipalKind.HUMAN, actor=h)
    ledger.register_principal(
        principal_id="agent_worker", name="Worker", kind=PrincipalKind.AGENT, public_key=a.public_key, actor=h
    )
    g = ledger.create_goal(name="Tamper Guard Test", owner="human_admin", actor=h)
    t, _, _ = ledger.assign_task(
        goal_id=g.goal_id,
        from_principal_id="human_admin",
        to_principal_id="agent_worker",
        idempotency_key="t-tamper-1",
        title="Send permitted email",
        actor=h,
    )
    ledger.grant_permission(
        agent_id="agent_worker",
        action="email",
        target_pattern="*@example.com",
        actor=h,
    )
    act = ledger.register_action_draft(
        task_id=t.task_id,
        action_type=ActionType.EMAIL,
        target="ops@example.com",
        content="Daily status update",
        actor=a,
    )
    return h, a, act.action_id


def test_fail_closed_halts_execution_on_hash_tamper_and_logs_audit_event() -> None:
    with RunLedger(":memory:") as ledger:
        _, a, action_id = _setup_permitted_action(ledger)
        # Simulate out-of-band DB tamper by dropping the SQLite trigger and mutating event #1
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        ledger.storage.conn.execute(
            "UPDATE events SET event_hash = ? WHERE seq = 1",
            ("sha256:" + "f" * 64,),
        )
        ledger.storage.conn.commit()

        with pytest.raises(LedgerIntegrityError, match=r"Execution halted \(fail-closed\)"):
            ledger.execute_action(action_id, actor=a)

        # Action must NOT have been executed
        act = ledger.get_action(action_id)
        assert act is not None
        assert act.status == ActionStatus.DRAFT

        # Audit event ledger.tamper_detected MUST be recorded
        tamper_events = [e for e in ledger.list_events() if e.event_type == "ledger.tamper_detected"]
        assert len(tamper_events) == 1
        assert tamper_events[0].entity_id == action_id


def test_fail_closed_halts_execution_on_signature_tamper() -> None:
    with RunLedger(":memory:") as ledger:
        _, a, action_id = _setup_permitted_action(ledger)
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        ledger.storage.conn.execute(
            "UPDATE events SET signature = ? WHERE seq = 2",
            ("deadbeef" * 16,),
        )
        ledger.storage.conn.commit()

        with pytest.raises(LedgerIntegrityError, match=r"Execution halted \(fail-closed\)"):
            ledger.execute_action(action_id, actor=a)

        tamper_events = [e for e in ledger.list_events() if e.event_type == "ledger.tamper_detected"]
        assert len(tamper_events) == 1


def test_tamper_response_configurable_fail_open_still_records_audit_event() -> None:
    with RunLedger(":memory:", policy=Policy(fail_closed_on_tamper=False)) as ledger:
        _, a, action_id = _setup_permitted_action(ledger)
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        ledger.storage.conn.execute(
            "UPDATE events SET event_hash = ? WHERE seq = 1",
            ("sha256:" + "e" * 64,),
        )
        ledger.storage.conn.commit()

        executed = ledger.execute_action(action_id, actor=a, receipt={"sent": True})
        assert executed.status == ActionStatus.EXECUTED

        tamper_events = [e for e in ledger.list_events() if e.event_type == "ledger.tamper_detected"]
        assert len(tamper_events) == 1


def test_postgres_sql_translation_and_schema_builder() -> None:
    assert (
        translate_sqlite_sql_to_postgres("PRAGMA main.data_version")
        == "SELECT COALESCE(MAX(seq), 0) AS data_version FROM events"
    )
    assert (
        translate_sqlite_sql_to_postgres(
            "SELECT * FROM events WHERE event_type = ? AND json_extract(payload_json, '$.kind') = 'human'"
        )
        == "SELECT * FROM events WHERE event_type = %s AND (payload_json::jsonb ->> 'kind') = 'human'"
    )
    assert (
        translate_sqlite_sql_to_postgres(
            "SELECT * FROM events WHERE entity_id = ? AND json_extract(payload_json, '$.tainted') = 1"
        )
        == "SELECT * FROM events WHERE entity_id = %s AND ((payload_json::jsonb ->> 'tainted') IN ('1', 'true'))"
    )
    # Question marks inside string literals are preserved
    assert (
        translate_sqlite_sql_to_postgres("SELECT '?' AS q, id FROM tasks WHERE id = ?")
        == "SELECT '?' AS q, id FROM tasks WHERE id = %s"
    )
    row = _HybridRow([("a", 10), ("b", "ok")])
    assert row["a"] == 10 and row[0] == 10 and row["b"] == "ok" and row[1] == "ok"

    stmts = build_postgres_schema_statements()
    assert any("BIGSERIAL PRIMARY KEY" in s for s in stmts)
    assert all("PRAGMA" not in s.upper() for s in stmts)


def test_postgres_reuses_sqlite_verify_helpers() -> None:
    from flowtroupe.postgres_storage import PostgresStorage
    from flowtroupe.storage import SQLiteStorage

    assert PostgresStorage.verify_chain is SQLiteStorage.verify_chain
    assert PostgresStorage._reconcile_tables is SQLiteStorage._reconcile_tables
    assert PostgresStorage._cached_event_signature_ok is SQLiteStorage._cached_event_signature_ok
    assert PostgresStorage._verify_single_checkpoint is SQLiteStorage._verify_single_checkpoint


def _pg_worker_process(dsn: str, goal_id: str, worker_idx: int, pem: str, count: int) -> int:
    key = SigningKey.from_pem(f"agent_{worker_idx}", pem)
    written = 0
    with RunLedger(dsn) as ledger:
        for i in range(count):
            t, _, _ = ledger.assign_task(
                goal_id=goal_id,
                from_principal_id=f"agent_{worker_idx}",
                to_principal_id=f"agent_{worker_idx}",
                idempotency_key=f"w{worker_idx}-item-{i}",
                title=f"Worker {worker_idx} task {i}",
                actor=key,
            )
            ledger.record_cost(
                task_id=t.task_id,
                cost_usd=0.001,
                input_tokens=10,
                output_tokens=5,
                actor=key,
            )
            written += 1
    return written


@pytest.mark.skipif(
    not os.environ.get("FLOWTROUPE_TEST_POSTGRES_DSN"),
    reason="Set FLOWTROUPE_TEST_POSTGRES_DSN to run real PostgreSQL multi-process concurrency tests",
)
def test_postgres_real_multiprocess_concurrency_and_tamper() -> None:
    import uuid

    import psycopg

    dsn = os.environ["FLOWTROUPE_TEST_POSTGRES_DSN"]
    # Use a fresh schema so the test is repeatable and never touches existing tables
    # (it deliberately tampers with and drops triggers on its own events table).
    schema = "ft_conc_" + uuid.uuid4().hex[:8]
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute(f"CREATE SCHEMA {schema}")
    dsn = dsn + ("&" if "?" in dsn else "?") + f"options=-csearch_path%3D{schema}"
    human = SigningKey.generate("human_pg")
    workers = [SigningKey.generate(f"agent_{i}") for i in range(4)]

    with RunLedger(dsn) as ledger:
        ledger.register_principal(principal_id="human_pg", name="PG Human", kind=PrincipalKind.HUMAN, actor=human)
        for i, wk in enumerate(workers):
            ledger.register_principal(
                principal_id=f"agent_{i}",
                name=f"PG Agent {i}",
                kind=PrincipalKind.AGENT,
                public_key=wk.public_key,
                actor=human,
            )
        goal = ledger.create_goal(name="PG Concurrent Goal", owner="human_pg", actor=human)
        goal_id = goal.goal_id

    ctx = multiprocessing.get_context("spawn")
    with ctx.Pool(processes=4) as pool:
        results = pool.starmap(
            _pg_worker_process,
            [(dsn, goal_id, i, workers[i].to_pem(), 8) for i in range(4)],
        )
    assert sum(results) == 32

    with RunLedger(dsn) as ledger:
        ok, total_events, err = ledger.verify_chain()
        assert ok is True, f"Postgres hash chain verification failed: {err}"
        # 5 principals + 1 goal + 32*(task.assigned + cost.recorded) = 70 events
        assert total_events == 70
        seqs = [int(e.seq) for e in ledger.list_events()]
        assert seqs == list(range(1, 71))

        # Verify fail-closed tamper response on Postgres as well
        ledger.grant_permission(agent_id="agent_0", action="email", target_pattern="*@example.com", actor=human)
        # Pick a task assigned to agent_0 (list order among equal timestamps is not stable).
        t_last = next(t for t in ledger.list_tasks(goal_id=goal_id) if t.to_principal_id == "agent_0")
        act = ledger.register_action_draft(
            task_id=t_last.task_id,
            action_type=ActionType.EMAIL,
            target="ops@example.com",
            content="PG tamper check",
            actor=workers[0],
        )
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_mutation ON events")
        ledger.storage.conn.execute(
            "UPDATE events SET event_hash = ? WHERE seq = 1",
            ("sha256:" + "0" * 64,),
        )
        ledger.storage.conn.commit()
        with pytest.raises(LedgerIntegrityError, match=r"Execution halted \(fail-closed\)"):
            ledger.execute_action(act.action_id, actor=workers[0])
