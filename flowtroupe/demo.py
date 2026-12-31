# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""End-to-end demo with clearly fictional agents exercising Ed25519 signing, gating, and checkpoints."""

from __future__ import annotations

import json
from typing import Any, Dict

from flowtroupe import (
    AdminMCPServer,
    ApprovalRequiredError,
    GateMode,
    HumanApprovalOnlyError,
    LedgerMCPServer,
    Policy,
    PrincipalKind,
    RunLedger,
    SigningKey,
)


def run_demo() -> Dict[str, Any]:
    """Run an in-memory multi-agent workflow with fictional principals and return a summary."""
    policy = Policy(gate_mode=GateMode.BLOCK, allowed_approvers=["human_alex"])
    with RunLedger(db_path=":memory:", policy=policy) as ledger:
        # 1. Generate Ed25519 keypairs & register fictional principals
        k_alex = SigningKey.generate("human_alex")
        k_lead = SigningKey.generate("agent_lead")
        k_outreach = SigningKey.generate("agent_outreach")
        k_coder = SigningKey.generate("agent_coder")

        ledger.register_principal(
            principal_id="human_alex",
            name="Alex Rivera (fictional)",
            kind=PrincipalKind.HUMAN,
            actor=k_alex,
        )
        ledger.register_principal(
            principal_id="agent_lead",
            name="Lead Coordinator (fictional)",
            kind=PrincipalKind.AGENT,
            public_key=k_lead.public_key,
            actor=k_alex,
        )
        ledger.register_principal(
            principal_id="agent_outreach",
            name="Outreach Writer (fictional)",
            kind=PrincipalKind.AGENT,
            public_key=k_outreach.public_key,
            actor=k_alex,
        )
        ledger.register_principal(
            principal_id="agent_coder",
            name="Sandbox Runner (fictional)",
            kind=PrincipalKind.AGENT,
            public_key=k_coder.public_key,
            actor=k_alex,
        )
        goal = ledger.create_goal(
            goal_id="goal_fictional_q1_launch",
            name="Fictional Q1 Partner Outreach",
            owner="human_alex",
            actor=k_alex,
        )

        # 2. Idempotent task handoff + duplicate-assignment dedup
        root_task, _, is_dup_1 = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_lead",
            idempotency_key="kickoff-northstar",
            title="Coordinate outreach to Northstar Robotics (fictional)",
            channel="human",
            actor=k_alex,
        )
        outreach_task, _, is_dup_2 = ledger.assign_task(
            goal_id=goal.goal_id,
            parent_task_id=root_task.task_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_outreach",
            idempotency_key="draft-email-northstar-001",
            title="Draft intro email to Northstar Robotics (fictional)",
            channel="mcp",
            actor=k_lead,
        )
        dup_task, _, is_dup_3 = ledger.assign_task(
            goal_id=goal.goal_id,
            parent_task_id=root_task.task_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_outreach",
            idempotency_key="draft-email-northstar-001",
            title="Draft intro email to Northstar Robotics (fictional) [retry]",
            channel="mcp",
            actor=k_lead,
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
            actor=k_outreach,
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
            actor=k_outreach,
            submit_for_approval=True,
        )

        blocked_unapproved = False
        try:
            ledger.execute_action(email_action.action_id, actor=k_outreach)
        except ApprovalRequiredError:
            blocked_unapproved = True
        assert blocked_unapproved

        # 5. Agent self-approval is rejected by the human-only gate
        agent_approval_rejected = False
        try:
            ledger.record_approval(
                action_id=email_action.action_id,
                actor=k_lead,
                decision="approved",
            )
        except HumanApprovalOnlyError:
            agent_approval_rejected = True
        assert agent_approval_rejected

        # 6. Human approves -> approved execution succeeds
        ledger.record_approval(
            action_id=email_action.action_id,
            actor=k_alex,
            decision="approved",
            content_hash=email_action.content_hash,
            reason="Reviewed fictional outreach copy",
        )
        executed = ledger.execute_action(
            email_action.action_id,
            actor=k_outreach,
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
            actor=k_lead,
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
            actor=k_coder,
        )

        # 8. Record a Jev-compatible outcome label on the sent email
        ledger.record_outcome(
            action_id=email_action.action_id,
            outcome_type="reply",
            source="human_review_in_app",
            labels={"reply_sentiment": "positive", "qualified_lead": True},
            consented=True,
            actor=k_alex,
        )

        # 9. Create signed checkpoint and verify agent + admin MCP surfaces
        cp = ledger.create_checkpoint(actor=k_alex)
        ok, count, err = ledger.verify_chain(anchor_checkpoint=cp)
        assert ok and err is None

        agent_mcp = LedgerMCPServer(ledger, k_outreach)
        admin_mcp = AdminMCPServer(ledger, k_alex)
        agent_tools = agent_mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        admin_tools = admin_mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        otel_doc = ledger.export_otel(goal_id=goal.goal_id)
        summary = ledger.get_summary(goal_id=goal.goal_id)
        chain = ledger.get_causal_chain(action_id=email_action.action_id)

        return {
            "summary": summary,
            "checkpoint_id": cp.checkpoint_id,
            "verified_events": count,
            "causal_chain_tasks": len(chain["tasks"]),
            "causal_chain_executions": len(chain["executions"]),
            "causal_chain_outcomes": len(chain["outcomes"]),
            "otel_spans_exported": len(otel_doc["resourceSpans"][0]["scopeSpans"][0]["spans"]),
            "agent_mcp_tools_count": len(agent_tools["result"]["tools"]) if agent_tools else 0,
            "admin_mcp_tools_count": len(admin_tools["result"]["tools"]) if admin_tools else 0,
        }


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
