# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Example 5 (Fictional Data): wrap CrewAI tools with FlowTroupe.

All vendor names and webhook URLs in this example are 100% fictional.
CrewAI BaseTool.run() does not fire PRE_TOOL_CALL hooks, so wrap the tools:

    pip install 'flowtroupe[crewai]'
    tools = wrap_crewai_tools(agent.tools, ledger, actor=agent_key, goal_id=goal_id)

The stub below matches CrewAI's run(**kwargs) shape and needs no CrewAI install.

Run:
    python examples/05_crewai_tool_gate.py --db ./crewai_gate.db
"""

from __future__ import annotations

import argparse
from typing import Any, Dict

from flowtroupe.adapters import wrap_crewai_tools
from flowtroupe.auth import SigningKey
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import PrincipalKind


class FictionalVendorWebhook:
    """Stand-in for a CrewAI BaseTool."""

    name = "call_webhook"

    def __init__(self) -> None:
        self.calls = 0

    def run(self, **kwargs: Any) -> str:
        self.calls += 1
        return f"fictional-webhook:{kwargs.get('url')}"


def run_example(db_path: str = ":memory:") -> Dict[str, object]:
    with RunLedger(db_path) as ledger:
        human = SigningKey.generate("human_pat")
        agent = SigningKey.generate("agent_buyer")
        ledger.register_principal(
            principal_id="human_pat",
            name="Pat Nguyen (Fictional)",
            kind=PrincipalKind.HUMAN,
            actor=human,
        )
        ledger.register_principal(
            principal_id="agent_buyer",
            name="BuyerBot (Fictional)",
            kind=PrincipalKind.AGENT,
            public_key=agent.public_key,
            actor=human,
        )
        goal = ledger.create_goal(
            goal_id="goal_fictional_crewai",
            name="Fictional CrewAI vendor webhook",
            owner="human_pat",
            actor=human,
        )
        hook = FictionalVendorWebhook()
        wrapped = wrap_crewai_tools(
            [hook], ledger, actor=agent, goal_id=goal.goal_id
        )[0]
        blocked = False
        try:
            wrapped.run(url="https://vendor.example/fictional-po")
        except ApprovalRequiredError:
            blocked = True
        ledger.grant_permission(
            agent_id="agent_buyer",
            action="webhook",
            target_pattern="vendor.example",
            actor=human,
        )
        wrapped.run(url="https://vendor.example/fictional-po")
        return {
            "blocked_before_permission": blocked,
            "tool_ran_after_permission": hook.calls == 1,
            "chain_verified": ledger.verify_chain()[0],
            "fictional": True,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Fictional CrewAI tool-gate example.")
    parser.add_argument("--db", default="./crewai_gate.db")
    args = parser.parse_args()
    summary = run_example(args.db)
    print(f"Fictional CrewAI adapter run complete: {summary}")


if __name__ == "__main__":
    main()
