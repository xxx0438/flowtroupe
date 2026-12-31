# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""End-to-end demo with clearly fictional agents exercising every MVP feature."""

from __future__ import annotations

import json
from typing import Any, Dict

from flowtroupe import (
    ApprovalRequiredError,
    GateMode,
    HumanApprovalOnlyError,
    Policy,
    PrincipalKind,
    RunLedger,
)
from flowtroupe.mcp_server import LedgerMCPServer


def run_demo() -> Dict[str, Any]:
    """Run an in-memory multi-agent workflow with fictional principals and return a summary."""
    policy = Policy(gate_mode=GateMode.BLOCK, allowed_approvers=["human_alex"])
    with RunLedger(db_path=":memory:", policy=policy) as ledger:
        # 1. Register fictional principals and a goal
        ledger.register_principal(
            principal_id="human_alex", name="Alex Rivera (fictional)", kind=PrincipalKind.HUMAN
        )
        ledger.register_principal(
            principal_id="agent_lead", name="Lead Coordinator (fictional)", kind=PrincipalKind.AGENT
        )
        ledger.register_principal(
            principal_id="agent_outreach", name="Outreach Writer (fictional)", kind=PrincipalKind.AGENT
        )
        ledger.register_principal(
            principal_id="agent_coder", name="Sandbox Runner (fictional)", kind=PrincipalKind.AGENT
        )
        goal = ledger.create_goal(
            goal_id="goal_fictional_q1_launch",
            name="Fictional Q1 Partner Outreach",
            owner="human_alex",
        )

        # 2. Idempotent task handoff + duplicate-assignment dedup
        root_task, _, is_dup_1 = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_lead",
            idempotency_key="kickoff-northstar",
            title="Coordinate outreach to Northstar Robotics (fictional)",
            channel="human",
        )
        outreach_task, _, is_dup_2 = ledger.assign_task(
            goal_id=goal.goal_id,
            parent_task_id=root_task.task_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_outreach",
            idempotency_key="draft-email-northstar-001",
            title="Draft intro email to Northstar Robotics (fictional)",
            channel="mcp",
        )
        # Duplicate assignment with same (goal, recipient, idempotency_key) -> deduplicated!
        dup_task, _, is_dup_3 = ledger.assign_task(
            goal_id=goal.goal_id,
            parent_task_id=root_task.task_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_outreach",
            idempotency_key="draft-email-northstar-001",
            title="Draft intro email to Northstar Robotics (fictional) [retry]",
            channel="mcp",
        )
        assert not is_dup_1 and not is_dup_2 and is_dup_3
        assert dup_task.task_id == outreach_task.task_id

        # 3. Attach a Jev-compatible decision reference
        ledger.import_jev_decision(
            task_id=outreach_task.task_id,
            classification={
                "inquiry_intent": "product_inquiry",
                "worth_follow_up": True,
                "overall_confidence": 0.91,
                "reason_codes": ["icp_match_fictional", "clear_rfq_signal"],
                "engine_name": "jev",
                "model_version": "jev-demo-v0.1",
            },
        )

        # 4. Register external email draft -> request approval -> block unapproved execution
        email_action = ledger.register_action_draft(
            task_id=outreach_task.task_id,
            action_type="email",
            target="buyer@northstar-robotics.example",
            content={
                "subject": "Intro from Fictional Demo Team",
                "body": "Hello Northstar Robotics (fictional), sharing our spec sheet.",
            },
            created_by="agent_outreach",
            submit_for_approval=True,
        )

        blocked_unapproved = False
        try:
            ledger.execute_action(email_action.action_id, executed_by="agent_outreach")
        except ApprovalRequiredError:
            blocked_unapproved = True
        assert blocked_unapproved

        # 5. Agent self-approval is rejected by the human-only gate
        agent_approval_rejected = False
        try:
            ledger.record_approval(
                action_id=email_action.action_id,
                approver_id="agent_lead",
                approver_kind="human",  # even if spoofed, registered principal is agent!
                decision="approved",
            )
        except HumanApprovalOnlyError:
            agent_approval_rejected = True
        assert agent_approval_rejected

        # 6. Human approves -> approved execution succeeds
        ledger.record_approval(
            action_id=email_action.action_id,
            approver_id="human_alex",
            approver_kind="human",
            decision="approved",
            content_hash=email_action.content_hash,
            reason="Reviewed fictional outreach copy",
        )
        executed = ledger.execute_action(
            email_action.action_id,
            executed_by="agent_outreach",
            receipt={"message_id": "msg_fictional_001"},
        )
        assert executed.status.value == "executed"

        # 7. Import a BoxRouter sandbox execution record on a child coding task
        code_task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            parent_task_id=root_task.task_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_coder",
            idempotency_key="run-spec-check-001",
            title="Validate fictional spec generator in sandbox",
            channel="mcp",
        )
        ledger.import_boxrouter_execution(
            task_id=code_task.task_id,
            record={
                "task_id": "br_task_fictional_001",
                "job_id": "br_job_fictional_001",
                "provider_id": "e2b",
                "sandbox_id": "sbx_fictional_99",
                "network_policy_version": "no-egress-v1",
                "status": "failed",
                "exit_code": 1,
                "failure_category": "egress_policy_blocked",
                "estimated_cost_usd": 0.002,
            },
        )

        # 8. Record a Jev-compatible outcome label on the sent email
        ledger.record_outcome(
            action_id=email_action.action_id,
            outcome_type="reply",
            source="human_review_in_app",
            labels={"reply_sentiment": "positive", "qualified_lead": True},
            consented=True,
        )

        # 9. Verify MCP JSON-RPC round-trip and OTel export
        mcp = LedgerMCPServer(ledger)
        tools_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        otel_doc = ledger.export_otel(goal_id=goal.goal_id)
        summary = ledger.get_summary(goal_id=goal.goal_id)
        chain = ledger.get_causal_chain(action_id=email_action.action_id)

        return {
            "summary": summary,
            "causal_chain_tasks": len(chain["tasks"]),
            "causal_chain_executions": len(chain["executions"]),
            "causal_chain_outcomes": len(chain["outcomes"]),
            "otel_spans_exported": len(otel_doc["resourceSpans"][0]["scopeSpans"][0]["spans"]),
            "mcp_tools_count": len(tools_resp["result"]["tools"]) if tools_resp else 0,
        }


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
