# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Example 6 (Fictional Data): wrap OpenAI Agents SDK function tools.

All refund amounts and order ids in this example are 100% fictional.

    pip install 'flowtroupe[openai-agents]'
    tools = wrap_openai_function_tools(agent.tools, ledger, actor=agent_key, goal_id=goal_id)

The stub implements FunctionTool.on_invoke_tool(ctx, args_json).

Run:
    python examples/06_openai_agents_tool_gate.py --db ./openai_gate.db
"""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import Any, Dict

from flowtroupe.adapters import wrap_openai_function_tools
from flowtroupe.auth import SigningKey
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import PrincipalKind


class FictionalRefundTool:
    """Stand-in for agents.FunctionTool."""

    name = "issue_refund"

    def __init__(self) -> None:
        self.calls = 0

    async def on_invoke_tool(self, ctx: Any, args: str) -> str:
        self.calls += 1
        payload = json.loads(args)
        return f"fictional-refund:{payload.get('order_id')}"


def run_example(db_path: str = ":memory:") -> Dict[str, object]:
    with RunLedger(db_path) as ledger:
        human = SigningKey.generate("human_sam")
        agent = SigningKey.generate("agent_refunds")
        ledger.register_principal(
            principal_id="human_sam",
            name="Sam Okonkwo (Fictional)",
            kind=PrincipalKind.HUMAN,
            actor=human,
        )
        ledger.register_principal(
            principal_id="agent_refunds",
            name="RefundBot (Fictional)",
            kind=PrincipalKind.AGENT,
            public_key=agent.public_key,
            actor=human,
        )
        goal = ledger.create_goal(
            goal_id="goal_fictional_openai",
            name="Fictional OpenAI Agents refund gate",
            owner="human_sam",
            actor=human,
        )
        tool = FictionalRefundTool()
        wrapped = wrap_openai_function_tools(
            [tool], ledger, actor=agent, goal_id=goal.goal_id
        )[0]
        blocked = False

        async def _blocked() -> None:
            nonlocal blocked
            try:
                await wrapped.on_invoke_tool(None, json.dumps({"order_id": "ord-fictional-9"}))
            except ApprovalRequiredError:
                blocked = True

        asyncio.run(_blocked())
        pending = ledger.list_pending_approvals(goal_id=goal.goal_id)
        if pending:
            ledger.record_approval(
                action_id=pending[0].action_id, actor=human, decision="approved"
            )

        async def _approved() -> str:
            return await wrapped.on_invoke_tool(
                None, json.dumps({"order_id": "ord-fictional-9"})
            )

        result = asyncio.run(_approved())
        return {
            "blocked_before_approval": blocked,
            "tool_ran_after_approval": tool.calls == 1,
            "result": result,
            "chain_verified": ledger.verify_chain()[0],
            "fictional": True,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Fictional OpenAI Agents tool-gate example.")
    parser.add_argument("--db", default="./openai_gate.db")
    args = parser.parse_args()
    summary = run_example(args.db)
    print(f"Fictional OpenAI Agents adapter run complete: {summary}")


if __name__ == "__main__":
    main()
