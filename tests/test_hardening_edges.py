# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Edge cases, malformed imports, policy errors, CLI paths, and SQLite concurrency."""

from __future__ import annotations

import json
import multiprocessing as mp
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pytest
from click.testing import CliRunner

from flowtroupe import (
    InvalidStateTransitionError,
    LedgerMCPServer,
    NotFoundError,
    Policy,
    RunLedger,
    SigningKey,
)
from flowtroupe.cli import main
from flowtroupe.ledger import _coerce_float, _coerce_int, _parse_import_dt
from tests.helpers import draft, register_keys, seeded_ledger


def test_import_coercion_rejects_bad_values() -> None:
    assert _coerce_int(None, "n") is None
    assert _coerce_int("3", "n") == 3
    with pytest.raises(ValueError):
        _coerce_int(True, "n")
    with pytest.raises(ValueError):
        _coerce_int("nope", "n")
    assert _coerce_float(None, "x") is None
    with pytest.raises(ValueError):
        _coerce_float(False, "x")
    with pytest.raises(ValueError):
        _coerce_float("bad", "x")
    with pytest.raises(ValueError):
        _coerce_float(float("inf"), "x")
    naive = datetime(2026, 1, 1)
    assert _parse_import_dt(naive, "t").tzinfo is not None
    assert _parse_import_dt("", "t") is None
    with pytest.raises(ValueError):
        _parse_import_dt(123, "t")
    with pytest.raises(ValueError):
        _parse_import_dt("not-a-date", "t")
    assert _parse_import_dt("2026-01-01T00:00:00", "t").tzinfo == timezone.utc


def test_malformed_boxrouter_and_jev_imports() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        with pytest.raises(ValueError):
            ledger.import_boxrouter_execution(task_id=task_id, record=["nope"], actor=keys["agent_mail"])
        with pytest.raises(ValueError):
            ledger.import_boxrouter_execution(task_id=task_id, record={"route_decision": "x"}, actor=keys["agent_mail"])
        with pytest.raises(ValueError):
            ledger.import_boxrouter_execution(task_id=task_id, record={"metadata": "x"}, actor=keys["agent_mail"])
        with pytest.raises(NotFoundError):
            ledger.import_boxrouter_execution(task_id="missing", record={}, actor=keys["agent_mail"])
        with pytest.raises(ValueError):
            ledger.import_jev_decision(task_id=task_id, classification="nope", actor=keys["agent_mail"])
        with pytest.raises(ValueError):
            ledger.import_jev_decision(task_id=task_id, classification={"choice": "a", "overall_confidence": 1.5}, actor=keys["agent_mail"])
        with pytest.raises(ValueError):
            ledger.import_jev_decision(
                task_id=task_id,
                classification={"choice": "a", "overall_confidence": 0.2, "reason_codes": "x"},
                actor=keys["agent_mail"],
            )
        with pytest.raises(NotFoundError):
            ledger.import_jev_decision(task_id="missing", classification={"choice": "a"}, actor=keys["agent_mail"])
        with pytest.raises(ValueError):
            ledger.import_jev_labels(export_payload=["nope"], actor=keys["human_alex"])
        with pytest.raises(ValueError):
            ledger.import_jev_labels(export_payload={"records": "nope"}, actor=keys["human_alex"])
        with pytest.raises(ValueError):
            ledger.import_jev_labels(export_payload={"records": ["nope"]}, actor=keys["human_alex"])


def test_action_lifecycle_error_paths() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        with pytest.raises(NotFoundError):
            ledger.register_action_draft(
                task_id="missing", action_type="email", content="x", actor=keys["agent_mail"]
            )
        act = draft(ledger, task_id, keys, submit=False)
        with pytest.raises(NotFoundError):
            ledger.update_action_draft("missing", content="y", actor=keys["agent_mail"])
        with pytest.raises(NotFoundError):
            ledger.request_approval("missing", actor=keys["agent_mail"])
        with pytest.raises(NotFoundError):
            ledger.record_approval(
                action_id="missing", actor=keys["human_alex"], decision="approved"
            )
        with pytest.raises(NotFoundError):
            ledger.execute_action("missing", actor=keys["human_alex"])
        done = ledger.execute_action(act.action_id, actor=keys["human_alex"])
        assert done.status.value == "executed"
        with pytest.raises(InvalidStateTransitionError):
            ledger.execute_action(act.action_id, actor=keys["human_alex"])
        with pytest.raises(InvalidStateTransitionError):
            ledger.update_action_draft(act.action_id, content="later", actor=keys["agent_mail"])


def test_policy_loading_errors(tmp_path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("gate_mode: [unterminated", encoding="utf-8")
    with pytest.raises(Exception):
        Policy.from_file(bad)
    invalid = tmp_path / "invalid.json"
    invalid.write_text(json.dumps({"gate_mode": "nope"}), encoding="utf-8")
    with pytest.raises(Exception):
        Policy.from_file(invalid)
    ok = tmp_path / "ok.yaml"
    ok.write_text("gate_mode: record_only\napproval_ttl_seconds: 30\n", encoding="utf-8")
    policy = Policy.from_file(ok)
    assert policy.gate_mode.value == "record_only"
    assert policy.requires_approval("robot") is True
    assert policy.requires_approval("ci") is False


def test_list_filters_and_permission_errors() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        draft(ledger, task_id, keys)
        assert ledger.list_actions(status="awaiting_approval")
        assert ledger.list_actions(task_id=task_id)
        with pytest.raises(ValueError):
            ledger.grant_permission(agent_id="  ", action="email", actor=keys["human_alex"])
        with pytest.raises(ValueError):
            ledger.grant_permission(
                agent_id="agent_mail", action="email", actor=keys["human_alex"], expires_in_seconds=0
            )
        with pytest.raises(NotFoundError):
            ledger.revoke_permission("missing", actor=keys["human_alex"])
        perm = ledger.grant_permission(agent_id="agent_mail", action="email", actor=keys["human_alex"])
        again = ledger.revoke_permission(perm.permission_id, actor=keys["human_alex"])
        twice = ledger.revoke_permission(perm.permission_id, actor=keys["human_alex"])
        assert again.revoked_at == twice.revoked_at
        assert ledger.list_permissions()


def test_outcome_requires_link_and_matching_task() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        with pytest.raises(ValueError):
            ledger.record_outcome(outcome_type="reply", actor=keys["human_alex"])
        act = draft(ledger, task_id, keys, created_by="human_alex")
        with pytest.raises(NotFoundError):
            ledger.record_outcome(outcome_type="reply", action_id="missing", actor=keys["human_alex"])
        other, _, _ = ledger.assign_task(
            goal_id="goal_test",
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="other-task",
            title="Other",
            actor=keys["agent_lead"],
        )
        with pytest.raises(ValueError):
            ledger.record_outcome(outcome_type="reply", action_id=act.action_id, task_id=other.task_id, actor=keys["human_alex"])


def test_mcp_protocol_errors_and_bad_params() -> None:
    ledger, _, keys = seeded_ledger()
    with ledger:
        server = LedgerMCPServer(ledger, keys["agent_mail"])
        assert server.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
        ping = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert ping["result"] == {}
        unknown = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "nope"})
        assert "error" in unknown
        bad_tool = server.handle_request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}}
        )
        assert bad_tool["result"]["isError"] is True
        missing = server.handle_request(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "ledger_assign_task", "arguments": {}}}
        )
        assert missing["result"]["isError"] is True
        init = server.handle_request(
            {"jsonrpc": "2.0", "id": 5, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}}
        )
        assert "protocolVersion" in init["result"]


def test_cli_commands(tmp_path) -> None:
    db = str(tmp_path / "cli.db")
    alex_key = tmp_path / "alex.pem"
    cp_file = tmp_path / "cp.json"
    runner = CliRunner()
    assert runner.invoke(main, ["--db", db, "init", "--db-only"]).exit_code == 0
    with RunLedger(db) as ledger:
        keys = register_keys(ledger)
        keys["human_alex"].save(alex_key)
        goal = ledger.create_goal(goal_id="g", name="g", owner="human_alex", actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_mail",
            to_principal_id="agent_mail",
            idempotency_key="k",
            title="t",
            actor=keys["agent_mail"],
        )
        act = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            content="hi",
            actor=keys["agent_mail"],
            submit_for_approval=True,
        )
        action_id = act.action_id
        task_id = task.task_id

    assert runner.invoke(main, ["--db", db, "pending"]).exit_code == 0
    approved = runner.invoke(
        main, ["--db", db, "approve", action_id, "--approver", "human_alex", "--key-file", str(alex_key)]
    )
    assert approved.exit_code == 0, approved.output
    assert runner.invoke(main, ["--db", db, "chain", "--task-id", task_id]).exit_code == 0
    assert runner.invoke(main, ["--db", db, "summary"]).exit_code == 0
    assert runner.invoke(main, ["--db", db, "export-otel"]).exit_code == 0
    assert runner.invoke(main, ["--db", db, "faults"]).exit_code == 0
    assert runner.invoke(main, ["--db", db, "cost-rollup"]).exit_code == 0
    budget = runner.invoke(main, ["--db", db, "set-budget", "g", "--max-usd", "10", "--actor-id", "human_alex", "--key-file", str(alex_key)])
    assert budget.exit_code == 0, budget.output
    cp_res = runner.invoke(
        main, ["--db", db, "checkpoint", "--actor-id", "human_alex", "--key-file", str(alex_key), "--out", str(cp_file)]
    )
    assert cp_res.exit_code == 0, cp_res.output
    assert runner.invoke(main, ["--db", db, "verify", "--checkpoint-file", str(cp_file)]).exit_code == 0

    db2 = str(tmp_path / "rej.db")
    alex_key2 = tmp_path / "alex2.pem"
    with RunLedger(db2) as ledger:
        keys2 = register_keys(ledger)
        keys2["human_alex"].save(alex_key2)
        ledger.create_goal(goal_id="g", name="g", owner="human_alex", actor=keys2["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id="g",
            from_principal_id="agent_mail",
            to_principal_id="agent_mail",
            idempotency_key="k",
            title="t",
            actor=keys2["agent_mail"],
        )
        act = ledger.register_action_draft(
            task_id=task.task_id, action_type="post", content="p", actor=keys2["agent_mail"], submit_for_approval=True
        )
        rid = act.action_id
    rejected = runner.invoke(
        main, ["--db", db2, "reject", rid, "--approver", "human_alex", "--key-file", str(alex_key2), "--reason", "no"]
    )
    assert rejected.exit_code == 0, rejected.output


def _assign_worker(db: str, key: str, key_file: str) -> str:
    from flowtroupe.auth import SigningKey

    actor_key = SigningKey.from_file("agent_lead", key_file)
    with RunLedger(db) as ledger:
        task, _, _ = ledger.assign_task(
            goal_id="goal_conc",
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key=key,
            title="concurrent",
            actor=actor_key,
        )
        return task.task_id


def test_concurrent_duplicate_assignment_across_processes(tmp_path) -> None:
    db = str(tmp_path / "conc.db")
    lead_key_file = str(tmp_path / "lead.pem")
    with RunLedger(db) as ledger:
        keys = register_keys(ledger)
        keys["agent_lead"].save(lead_key_file)
        ledger.create_goal(goal_id="goal_conc", name="conc", owner="human_alex", actor=keys["human_alex"])
    ctx = mp.get_context("spawn")
    with ctx.Pool(4) as pool:
        ids = pool.starmap(_assign_worker, [(db, "same-key", lead_key_file)] * 8)
    assert len(set(ids)) == 1
    with RunLedger(db) as ledger:
        ok, _, _ = ledger.verify_chain()
        assert ok
        tasks = ledger.list_tasks(goal_id="goal_conc")
        assert len(tasks) == 1


def test_concurrent_thread_writers_keep_chain_valid(tmp_path) -> None:
    db = str(tmp_path / "threads.db")
    with RunLedger(db) as ledger:
        keys = register_keys(ledger)
        ledger.create_goal(goal_id="goal_thr", name="thr", owner="human_alex", actor=keys["human_alex"])

    def write(i: int) -> None:
        with RunLedger(db) as ledger:
            ledger.assign_task(
                goal_id="goal_thr",
                from_principal_id="agent_lead",
                to_principal_id="agent_lead",
                idempotency_key=f"thr-{i}",
                title=f"t-{i}",
                actor=keys["agent_lead"],
            )

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(write, range(12)))
    with RunLedger(db) as ledger:
        ok, count, _ = ledger.verify_chain()
        assert ok
        assert len(ledger.list_tasks(goal_id="goal_thr")) == 12
        assert count >= 12


def test_mcp_remaining_tools_in_process() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        server = LedgerMCPServer(ledger, keys["agent_mail"])

        def call(name, args):
            resp = server.handle_request(
                {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": name, "arguments": args}}
            )
            assert resp["result"]["isError"] is False, resp
            return resp["result"]["structuredContent"]

        call("ledger_attach_decision", {"task_id": task_id, "choice": "rfq", "confidence": 0.9})
        call(
            "ledger_attach_decision",
            {"task_id": task_id, "jev_classification": {"choice": "rfq", "overall_confidence": 0.8}},
        )
        call(
            "ledger_import_boxrouter_execution",
            {"task_id": task_id, "record": {"provider_id": "e2b", "sandbox_id": "sbx", "status": "completed"}},
        )
        call("ledger_record_outcome", {"task_id": task_id, "outcome_type": "reply", "consented": True})
        call(
            "ledger_record_outcome",
            {
                "task_id": task_id,
                "jev_labels_export": {
                    "schema": "jev-app-human-review-labels-v1",
                    "records": [{"task_id": task_id, "label": "ok"}],
                },
            },
        )
        call("ledger_get_causal_chain", {"task_id": task_id})
        call("ledger_export_otel", {"task_id": task_id})
        call("ledger_list_pending_approvals", {})
        call("ledger_detect_faults", {})
        call("ledger_record_cost", {"task_id": task_id, "principal_id": "agent_mail", "cost_usd": 0.01})
        call("ledger_get_cost_rollup", {"goal_id": "goal_test"})
        listed = server.handle_request({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
        assert len(listed["result"]["tools"]) == 23
