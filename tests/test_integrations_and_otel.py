# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for BoxRouter execution import, Jev decision/label integration, and OTel export."""

from __future__ import annotations

from flowtroupe import RunLedger
from flowtroupe.otel import format_traceparent, parse_traceparent
from tests.helpers import register_keys


def test_boxrouter_import_and_egress_detection() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(name="Sandbox Integration", actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_coder",
            idempotency_key="code-1",
            title="Run unit tests",
            actor=keys["agent_lead"],
        )
        ex = ledger.import_boxrouter_execution(
            actor=keys["agent_lead"],
            task_id=task.task_id,
            record={
                "task_id": "br_task_1",
                "job_id": "br_job_1",
                "provider_id": "e2b",
                "sandbox_id": "sbx_abc123",
                "network_policy_version": "strict-v2",
                "status": "failed",
                "exit_code": 1,
                "failure_category": "egress_policy_violation",
                "estimated_cost_usd": 0.004,
                "measured_cost_usd": 0.0038,
            },
        )
        assert ex.provider_id == "e2b"
        assert ex.sandbox_id == "sbx_abc123"
        assert ex.egress_blocked is True
        assert ex.measured_cost_usd == 0.0038


def test_jev_decision_and_label_export_import() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(name="Jev Integration", actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="jev-1",
            title="Triage inquiry",
            actor=keys["agent_lead"],
        )
        dec = ledger.import_jev_decision(
            actor=keys["agent_mail"],
            task_id=task.task_id,
            classification={
                "inquiry_intent": "rfq",
                "worth_follow_up": True,
                "overall_confidence": 0.87,
                "reason_codes": ["explicit_quantity", "icp_industry"],
                "engine_name": "jev",
                "model_version": "jev-0.1.6",
            },
        )
        assert dec.source == "jev"
        assert dec.confidence == 0.87
        assert "rfq" in dec.choice

        outcomes = ledger.import_jev_labels(
            task_id=task.task_id,
            actor=keys["human_alex"],
            consented=True,
            export_payload={
                "format": "jev-app-human-review-labels-v1",
                "label_source": "human_review_in_app",
                "records": [
                    {
                        "inquiry_id": "inq_fictional_01",
                        "last_action": "approved",
                        "reviewer_name": "Alex",
                        "reviewed_at": "2027-01-01T09:00:00+08:00",
                        "human_labels": {"inquiry_intent": "rfq", "worth_follow_up": True},
                        "human_corrections": {},
                        "mismatched_fields": [],
                    }
                ],
            },
        )
        assert len(outcomes) == 1
        assert outcomes[0].consented is True
        assert outcomes[0].labels["inquiry_id"] == "inq_fictional_01"


def test_otel_traceparent_and_otlp_export() -> None:
    tp = format_traceparent("a" * 32, "b" * 16)
    assert parse_traceparent(tp) == ("a" * 32, "b" * 16)
    assert parse_traceparent("invalid") is None

    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(name="OTel Export", actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="otel-1",
            title="Traceable task",
            traceparent=tp,
            actor=keys["agent_lead"],
        )
        assert task.trace_id == "a" * 32
        ledger.register_action_draft(
            task_id=task.task_id,
            action_type="post",
            content="Fictional post",
            actor=keys["agent_mail"],
        )
        otlp = ledger.export_otel(goal_id=goal.goal_id)
        spans = otlp["resourceSpans"][0]["scopeSpans"][0]["spans"]
        assert len(spans) == 2
        assert all(s["traceId"] == "a" * 32 for s in spans)