# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for coordination-fault detectors, per-goal cost rollups, budgets, and 10-assistant demo."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from click.testing import CliRunner

from examples.marketing_team_12h_cycle_demo import run_marketing_cycle_demo
from flowtroupe import FaultKind, GateMode, Policy, PrincipalKind, RunLedger, SigningKey
from flowtroupe.cli import main as cli_main
from flowtroupe.mcp_server import LedgerMCPServer
from tests.helpers import register_keys


def test_all_coordination_fault_detectors_and_otel_events() -> None:
    policy = Policy(gate_mode=GateMode.RECORD_ONLY)
    with RunLedger(":memory:", policy=policy) as ledger:
        keys = register_keys(ledger)
        k_a = SigningKey.generate("agent_a")
        k_b = SigningKey.generate("agent_b")
        ledger.register_principal(
            principal_id="agent_a", name="A", kind=PrincipalKind.AGENT, public_key=k_a.public_key, actor=keys["human_alex"]
        )
        ledger.register_principal(
            principal_id="agent_b", name="B", kind=PrincipalKind.AGENT, public_key=k_b.public_key, actor=keys["human_alex"]
        )
        goal = ledger.create_goal(goal_id="g_faults", name="Fault Detection Test", owner="human_alex", actor=keys["human_alex"])

        t1, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_a",
            to_principal_id="agent_b",
            idempotency_key="loop-1",
            title="A to B",
            actor=k_a,
        )
        t2, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            parent_task_id=t1.task_id,
            from_principal_id="agent_b",
            to_principal_id="agent_a",
            idempotency_key="loop-2",
            title="B back to A",
            actor=k_b,
        )

        _, _, is_dup = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_a",
            to_principal_id="agent_b",
            idempotency_key="loop-1",
            title="A to B retry",
            actor=k_a,
        )
        assert is_dup

        a1 = ledger.register_action_draft(
            task_id=t1.task_id,
            action_type="email",
            target="buyer@example.com",
            content="Identical outreach body",
            actor=k_b,
        )
        a2 = ledger.register_action_draft(
            task_id=t2.task_id,
            action_type="email",
            target="buyer@example.com",
            content="Identical outreach body",
            actor=k_a,
        )
        ledger.execute_action(a1.action_id, actor=k_b)
        ledger.execute_action(a2.action_id, actor=k_a)

        tw1, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_c",
            idempotency_key="wait-1",
            title="Waiter 1",
            actor=keys["agent_lead"],
        )
        tw2, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_d",
            idempotency_key="wait-2",
            title="Waiter 2",
            payload={"depends_on_task_id": tw1.task_id},
            actor=keys["agent_lead"],
        )
        ledger.storage.conn.execute(
            "UPDATE tasks SET payload_json = ? WHERE task_id = ?",
            (json.dumps({"depends_on_task_id": tw2.task_id}), tw1.task_id),
        )
        ledger.storage.conn.commit()

        ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_e",
            idempotency_key="conf-1",
            title="Push discount",
            payload={"topic": "q1-offer", "directive": "offer_20pct_discount"},
            actor=keys["agent_lead"],
        )
        ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_a",
            to_principal_id="agent_e",
            idempotency_key="conf-2",
            title="Hold price",
            payload={"topic": "q1-offer", "directive": "no_discounts_allowed"},
            actor=k_a,
        )

        ledger.register_action_draft(
            task_id=t1.task_id,
            action_type="post",
            target="x:@fictional",
            content="Waiting post",
            actor=k_b,
            submit_for_approval=True,
        )

        future_now = datetime.now(timezone.utc) + timedelta(hours=3)
        findings = ledger.detect_faults(
            goal_id=goal.goal_id,
            stale_threshold_seconds=3600,
            approval_wait_threshold_seconds=1800,
            now=future_now,
        )
        kinds = {f.kind for f in findings}
        assert FaultKind.DUPLICATE_SIDE_EFFECT in kinds
        assert FaultKind.DUPLICATE_HANDOFF in kinds
        assert FaultKind.HANDOFF_LOOP in kinds
        assert FaultKind.MUTUAL_WAIT_DEADLOCK in kinds
        assert FaultKind.APPROVAL_STUCK in kinds
        assert FaultKind.CONFLICTING_INSTRUCTIONS in kinds
        assert FaultKind.STALE_TASK in kinds

        otlp = ledger.export_otel(goal_id=goal.goal_id, include_faults=True)
        spans = otlp["resourceSpans"][0]["scopeSpans"][0]["spans"]
        event_names = {ev["name"] for sp in spans for ev in sp.get("events", [])}
        assert "ledger.fault.handoff_loop" in event_names
        assert "ledger.fault.duplicate_side_effect" in event_names


def test_per_goal_cost_rollup_boxrouter_and_budget_alerts(tmp_path) -> None:
    db_file = str(tmp_path / "costs.db")
    with RunLedger(db_file) as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(goal_id="g_cost", name="Cost Rollup Test", actor=keys["human_alex"])
        t1, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_writer",
            idempotency_key="c1",
            title="Write copy",
            actor=keys["agent_lead"],
        )
        t2, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_coder",
            idempotency_key="c2",
            title="Run sandbox",
            actor=keys["agent_lead"],
        )
        ledger.set_goal_budget(goal_id="g_cost", max_cost_usd=0.10, warn_ratio=0.8, max_tokens=5000, actor=keys["human_alex"])

        mcp = LedgerMCPServer(ledger, keys["agent_lead"])
        r1 = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "ledger_record_cost",
                    "arguments": {
                        "task_id": t1.task_id,
                        "principal_id": "agent_writer",
                        "cost_usd": 0.085,
                        "input_tokens": 3000,
                        "output_tokens": 1200,
                    },
                },
            }
        )
        assert r1 is not None and not r1["result"]["isError"]

        ledger.import_boxrouter_execution(
            task_id=t2.task_id,
            record={
                "provider_id": "e2b",
                "sandbox_id": "sbx_cost_1",
                "status": "completed",
                "exit_code": 0,
                "estimated_cost_usd": 0.05,
                "measured_cost_usd": 0.025,
            },
            actor=keys["agent_lead"],
        )

        rollup_resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "ledger_get_cost_rollup", "arguments": {"goal_id": "g_cost"}},
            }
        )
        assert rollup_resp is not None and not rollup_resp["result"]["isError"]
        rollup = rollup_resp["result"]["structuredContent"]
        assert abs(rollup["total_cost_usd"] - 0.11) < 1e-6
        assert rollup["by_category"]["sandbox"] == 0.025
        assert rollup["by_principal"]["agent_lead"]["cost_usd"] == 0.085
        assert rollup["by_principal"]["agent_coder"]["cost_usd"] == 0.025
        alert_levels = {(a["metric"], a["level"]) for a in rollup["budget_alerts"]}
        assert ("cost_usd", "exceeded") in alert_levels
        assert ("tokens", "warning") in alert_levels

    runner = CliRunner()
    res_cost = runner.invoke(cli_main, ["--db", db_file, "cost-rollup", "--goal-id", "g_cost"])
    assert res_cost.exit_code == 0
    assert abs(json.loads(res_cost.output)["total_cost_usd"] - 0.11) < 1e-6

    res_faults = runner.invoke(cli_main, ["--db", db_file, "faults", "--goal-id", "g_cost"])
    assert res_faults.exit_code == 0
    assert "faults" in json.loads(res_faults.output)


def test_realistic_10_assistant_marketing_cycle_demo() -> None:
    result = run_marketing_cycle_demo()
    assert result["assistants_count"] == 10
    assert result["summary"]["duplicate_handoffs_prevented"] == 1
    assert result["summary"]["actions_by_status"]["draft"] == 1
    assert result["summary"]["actions_by_status"]["awaiting_approval"] == 1
    assert result["summary"]["actions_by_status"]["executed"] == 1
    assert "duplicate_handoff" in result["fault_kinds"]
    assert "conflicting_instructions" in result["fault_kinds"]
    assert len(result["cost_rollup"]["budget_alerts"]) >= 1
