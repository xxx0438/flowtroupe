# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Example 4 (Fictional Data): wrap LangGraph / LangChain tools with FlowTroupe.

All names, emails, and tool payloads in this example are 100% fictional.
The demo uses a tiny stub tool with the LangChain invoke() shape so it runs
without installing LangGraph. With the extra installed, wrap the real tools
the same way:

    pip install 'flowtroupe[langgraph]'
    tools = wrap_langchain_tools([send_email], ledger, actor=agent_key, goal_id=goal_id)

Run:
    python examples/04_langgraph_tool_gate.py --db ./langgraph_gate.db
"""

from __future__ import annotations

import argparse
from typing import Any, Dict

from flowtroupe.adapters import wrap_langchain_tools
from flowtroupe.auth import SigningKey
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import PrincipalKind


class FictionalMailTool:
    """Stand-in for a LangChain BaseTool. Real tools expose the same invoke()."""

    name = "send_email"
    description = "Send a fictional customer email"

    def __init__(self) -> None:
        self.calls: list[Dict[str, Any]] = []

    def invoke(self, payload: Dict[str, Any], config: Any = None, **kwargs: Any) -> str:
        self.calls.append(dict(payload))
        return f"fictional-sent:{payload.get('to')}"


def run_example(db_path: str = ":memory:") -> Dict[str, object]:
    with RunLedger(db_path) as ledger:
        human = SigningKey.generate("human_alex")
        agent = SigningKey.generate("agent_mail")
        ledger.register_principal(
            principal_id="human_alex",
            name="Alex Rivera (Fictional)",
            kind=PrincipalKind.HUMAN,
            actor=human,
        )
        ledger.register_principal(
            principal_id="agent_mail",
            name="MailBot (Fictional)",
            kind=PrincipalKind.AGENT,
            public_key=agent.public_key,
            actor=human,
        )
        goal = ledger.create_goal(
            goal_id="goal_fictional_langgraph",
            name="Fictional LangGraph mail gate",
            owner="human_alex",
            actor=human,
        )
        mail = FictionalMailTool()
        wrapped = wrap_langchain_tools(
            [mail],
            ledger,
            actor=agent,
            goal_id=goal.goal_id,
        )[0]
        blocked = False
        try:
            wrapped.invoke({"to": "buyer@example.com", "body": "Fictional quote"})
        except ApprovalRequiredError:
            blocked = True
        pending = ledger.list_pending_approvals(goal_id=goal.goal_id)
        if pending:
            ledger.record_approval(
                action_id=pending[0].action_id,
                actor=human,
                decision="approved",
            )
            wrapped.invoke({"to": "buyer@example.com", "body": "Fictional quote"})
        return {
            "blocked_before_approval": blocked,
            "tool_ran_after_approval": len(mail.calls) == 1,
            "chain_verified": ledger.verify_chain()[0],
            "fictional": True,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Fictional LangGraph tool-gate example.")
    parser.add_argument("--db", default="./langgraph_gate.db")
    args = parser.parse_args()
    summary = run_example(args.db)
    print(f"Fictional LangGraph adapter run complete: {summary}")


if __name__ == "__main__":
    main()
