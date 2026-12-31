# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Realistic 12-hour marketing team orchestration scenario with 10 fictional assistants.

Models a lead coordinator delegating work across 10 specialized marketing assistants for
fictional manufacturer Vanguard Foundry (fictional), demonstrating:
- Ed25519 principal authentication on every ledger write
- Duplicate assignment caught by idempotent handoff dedup AND surfaced by fault detectors
- Conflicting instructions to the same assistant caught by fault detectors
- Clear separation between drafts, awaiting_approval, human-approved, and actually-sent items
- Human-only approval gate blocking unapproved sends and agent self-approvals
- Per-goal cost rollup (LLM tokens + BoxRouter sandbox cost) triggering a budget warning
"""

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
    SigningKey,
)

FICTIONAL_ASSISTANTS = [
    ("agent_prospecting", "Prospecting Scout (fictional)"),
    ("agent_email_outreach", "Email Outreach Assistant (fictional)"),
    ("agent_x_company", "Company X Assistant (fictional)"),
    ("agent_x_founder", "Founder X Assistant (fictional)"),
    ("agent_linkedin", "LinkedIn Content Assistant (fictional)"),
    ("agent_visual_design", "Visual Design Assistant (fictional)"),
    ("agent_copywriter", "Technical Copywriter (fictional)"),
    ("agent_seo_audit", "SEO Audit Assistant (fictional)"),
    ("agent_crm_sync", "CRM Sync Assistant (fictional)"),
    ("agent_analytics", "Campaign Analytics Assistant (fictional)"),
]


def run_marketing_cycle_demo() -> Dict[str, Any]:
    policy = Policy(gate_mode=GateMode.BLOCK, allowed_approvers=["human_morgan"])
    with RunLedger(":memory:", policy=policy) as ledger:
        k_morgan = SigningKey.generate("human_morgan")
        k_coord = SigningKey.generate("agent_coordinator")
        keys: Dict[str, SigningKey] = {"human_morgan": k_morgan, "agent_coordinator": k_coord}

        ledger.register_principal(
            principal_id="human_morgan",
            name="Morgan Chen (fictional)",
            kind=PrincipalKind.HUMAN,
            actor=k_morgan,
        )
        ledger.register_principal(
            principal_id="agent_coordinator",
            name="Lead Marketing Coordinator (fictional)",
            kind=PrincipalKind.AGENT,
            public_key=k_coord.public_key,
            actor=k_morgan,
        )
        for pid, pname in FICTIONAL_ASSISTANTS:
            k = SigningKey.generate(pid)
            keys[pid] = k
            ledger.register_principal(
                principal_id=pid,
                name=pname,
                kind=PrincipalKind.AGENT,
                public_key=k.public_key,
                actor=k_morgan,
            )

        goal = ledger.create_goal(
            goal_id="goal_vanguard_12h_cycle_01",
            name="Vanguard Foundry (fictional) 12h Marketing Cycle",
            owner="human_morgan",
            actor=k_morgan,
        )
        ledger.set_goal_budget(
            goal_id=goal.goal_id, max_cost_usd=0.50, warn_ratio=0.80, max_tokens=100_000, actor=k_morgan
        )

        # Coordinator kicks off the 12-hour cycle
        root_task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_morgan",
            to_principal_id="agent_coordinator",
            idempotency_key="cycle-2027-01-01-am",
            title="Run 12-hour marketing cycle for Vanguard Foundry (fictional)",
            channel="schedule",
            actor=k_morgan,
        )

        # Assign work across all 10 assistants
        assistant_tasks: Dict[str, str] = {}
        for idx, (pid, pname) in enumerate(FICTIONAL_ASSISTANTS, start=1):
            extra_payload: Dict[str, Any] = {}
            if pid == "agent_x_company":
                extra_payload = {"topic": "q1-pricing-post", "directive": "emphasize_heavy_machinery"}
            t, _, _ = ledger.assign_task(
                goal_id=goal.goal_id,
                parent_task_id=root_task.task_id,
                from_principal_id="agent_coordinator",
                to_principal_id=pid,
                idempotency_key=f"cycle-am-task-{idx:02d}",
                title=f"12h cycle deliverable for {pname}",
                payload=extra_payload,
                channel="mcp",
                actor=k_coord,
            )
            assistant_tasks[pid] = t.task_id
            ledger.record_cost(
                task_id=t.task_id,
                principal_id=pid,
                cost_usd=0.042,
                input_tokens=4200,
                output_tokens=1100,
                source="fictional-llm-v1",
                actor=keys[pid],
            )

        # Simulate duplicate assignment bug: coordinator accidentally re-assigns email outreach
        _, _, is_dup = ledger.assign_task(
            goal_id=goal.goal_id,
            parent_task_id=root_task.task_id,
            from_principal_id="agent_coordinator",
            to_principal_id="agent_email_outreach",
            idempotency_key="cycle-am-task-02",
            title="12h cycle deliverable for Email Outreach Assistant (fictional) [duplicate retry]",
            channel="schedule",
            actor=k_coord,
        )
        assert is_dup is True

        # Simulate conflicting instruction to Company X assistant on the same topic
        ledger.assign_task(
            goal_id=goal.goal_id,
            parent_task_id=root_task.task_id,
            from_principal_id="agent_copywriter",
            to_principal_id="agent_x_company",
            idempotency_key="cycle-am-x-override",
            title="Override X post angle",
            payload={"topic": "q1-pricing-post", "directive": "focus_only_on_cnc"},
            channel="mcp",
            actor=keys["agent_copywriter"],
        )

        # External side effects across lifecycle states:
        # 1) LinkedIn post stays in DRAFT
        ledger.register_action_draft(
            task_id=assistant_tasks["agent_linkedin"],
            action_type="post",
            target="linkedin:vanguard-foundry-fictional",
            content="Draft LinkedIn case study (still in review internally).",
            actor=keys["agent_linkedin"],
            submit_for_approval=False,
        )

        # 2) Cold email is AWAITING_APPROVAL (unapproved send blocked!)
        email_pending = ledger.register_action_draft(
            task_id=assistant_tasks["agent_email_outreach"],
            action_type="email",
            target="procurement@apex-earthmovers.example",
            content={"subject": "Heavy Equipment Spec Sheet", "body": "Hello Apex (fictional)..."},
            actor=keys["agent_email_outreach"],
            submit_for_approval=True,
        )
        blocked_send = False
        try:
            ledger.execute_action(email_pending.action_id, actor=keys["agent_email_outreach"])
        except ApprovalRequiredError:
            blocked_send = True
        assert blocked_send

        # 3) Company X post: agent tries self-approval (rejected), then Morgan approves and sends
        x_post = ledger.register_action_draft(
            task_id=assistant_tasks["agent_x_company"],
            action_type="post",
            target="x:@vanguard_foundry_fictional",
            content="How heavy-machinery buyers shortlist suppliers in AI search.",
            actor=keys["agent_x_company"],
            submit_for_approval=True,
        )
        agent_self_approve_blocked = False
        try:
            ledger.record_approval(
                action_id=x_post.action_id,
                actor=k_coord,
                decision="approved",
            )
        except HumanApprovalOnlyError:
            agent_self_approve_blocked = True
        assert agent_self_approve_blocked

        ledger.record_approval(
            action_id=x_post.action_id,
            actor=k_morgan,
            decision="approved",
            content_hash=x_post.content_hash,
            reason="Approved for 12h morning cycle",
        )
        ledger.execute_action(
            x_post.action_id,
            actor=keys["agent_x_company"],
            receipt={"post_id": "x_fictional_8801"},
        )

        # Import a BoxRouter sandbox run for SEO audit (adds $0.015 sandbox cost -> pushes total over 80% warn)
        ledger.import_boxrouter_execution(
            task_id=assistant_tasks["agent_seo_audit"],
            record={
                "provider_id": "e2b",
                "sandbox_id": "sbx_vanguard_seo_01",
                "status": "completed",
                "exit_code": 0,
                "measured_cost_usd": 0.015,
            },
            actor=keys["agent_seo_audit"],
        )

        faults = [f.model_dump(mode="json") for f in ledger.detect_faults(goal_id=goal.goal_id)]
        costs = ledger.get_cost_rollup(goal_id=goal.goal_id)
        summary = ledger.get_summary(goal_id=goal.goal_id)
        ok, count, err = ledger.verify_chain()
        assert ok and err is None

        return {
            "assistants_count": len(FICTIONAL_ASSISTANTS),
            "summary": summary,
            "verified_events": count,
            "faults_detected": len(faults),
            "fault_kinds": [f["kind"] for f in faults],
            "cost_rollup": {
                "total_cost_usd": costs["total_cost_usd"],
                "total_input_tokens": costs["total_input_tokens"],
                "total_output_tokens": costs["total_output_tokens"],
                "budget_alerts": costs["budget_alerts"],
            },
        }


if __name__ == "__main__":
    print(json.dumps(run_marketing_cycle_demo(), indent=2))
