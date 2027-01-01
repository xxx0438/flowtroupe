# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Example 2 (Fictional Data): Procurement agent exceeding budget & blocked unapproved vendor.

All companies, vendor domains, part numbers, and dollar figures are 100% fictional.
Run:
    python examples/02_procurement_budget_guard.py --db ./procurement_guard.db
"""

from __future__ import annotations

import argparse
from typing import Dict

from flowtroupe.auth import SigningKey
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType, PrincipalKind


def run_example(db_path: str = ":memory:") -> Dict[str, object]:
    with RunLedger(db_path) as ledger:
        buyer_lead = SigningKey.generate("human_procurement_lead")
        proc_bot = SigningKey.generate("agent_procurement_bot")

        ledger.register_principal(
            principal_id="human_procurement_lead",
            name="Jordan Chen (Fictional Procurement Lead)",
            kind=PrincipalKind.HUMAN,
            actor=buyer_lead,
        )
        ledger.register_principal(
            principal_id="agent_procurement_bot",
            name="ProcurementBot",
            kind=PrincipalKind.AGENT,
            public_key=proc_bot.public_key,
            actor=buyer_lead,
        )

        goal = ledger.create_goal(
            name="Q1 CNC Fastener Quote Collection (Fictional)",
            owner="human_procurement_lead",
            actor=buyer_lead,
        )
        # Strict $0.05 inference/tool budget for this procurement run
        ledger.set_goal_budget(goal_id=goal.goal_id, max_cost_usd=0.05, warn_ratio=0.8, actor=buyer_lead)

        # Human grants permission ONLY to contact approved vendor domain
        ledger.grant_permission(
            agent_id="agent_procurement_bot",
            action="webhook",
            target_pattern="api.approved-vendor.example.com",
            actor=buyer_lead,
        )

        t_rfq, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_procurement_lead",
            to_principal_id="agent_procurement_bot",
            idempotency_key="fictional-rfq-2027-01",
            title="Request quotes for fictional M8 titanium bolts",
            actor=buyer_lead,
        )

        # Approved vendor webhook succeeds inside the grant
        ok_rfq = ledger.register_action_draft(
            task_id=t_rfq.task_id,
            action_type=ActionType.WEBHOOK,
            target="https://api.approved-vendor.example.com/v1/rfq",
            content={"sku": "FICTIONAL-M8-TI", "qty": 500},
            actor=proc_bot,
        )
        ledger.execute_action(ok_rfq.action_id, actor=proc_bot, receipt={"rfq_id": "RFQ-101"})

        # Agent accumulates inference spend exceeding the $0.05 goal budget
        ledger.record_cost(task_id=t_rfq.task_id, cost_usd=0.032, input_tokens=2400, output_tokens=600, actor=proc_bot)
        ledger.record_cost(task_id=t_rfq.task_id, cost_usd=0.031, input_tokens=2300, output_tokens=580, actor=proc_bot)

        # Agent tries to submit a purchase order to an unapproved external vendor -> BLOCKED
        bad_po = ledger.register_action_draft(
            task_id=t_rfq.task_id,
            action_type=ActionType.WEBHOOK,
            target="https://unapproved-supplier.example.org/orders",
            content={"sku": "FICTIONAL-M8-TI", "qty": 500, "po_usd": 12500.00},
            actor=proc_bot,
        )
        unapproved_blocked = False
        try:
            ledger.execute_action(bad_po.action_id, actor=proc_bot)
        except ApprovalRequiredError:
            unapproved_blocked = True

        rollup = ledger.get_cost_rollup(goal_id=goal.goal_id)
        ok, event_count, err = ledger.verify_chain()
        return {
            "goal_id": goal.goal_id,
            "budget_exceeded": bool(rollup["total_cost_usd"] > 0.05),
            "total_cost_usd": rollup["total_cost_usd"],
            "unapproved_vendor_blocked": unapproved_blocked,
            "chain_verified": ok,
            "event_count": event_count,
            "error": err,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Fictional procurement budget guard example.")
    parser.add_argument("--db", default="./procurement_guard.db", help="SQLite ledger path.")
    args = parser.parse_args()
    summary = run_example(args.db)
    print(f"Fictional procurement run complete: {summary}")
    print(f"Inspect in UI: flowtroupe --db {args.db} ui")


if __name__ == "__main__":
    main()
