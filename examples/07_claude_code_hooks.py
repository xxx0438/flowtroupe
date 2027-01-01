# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Example 7 (Fictional Data): Claude Code PreToolUse / PostToolUse hooks.

All file paths and commands in this example are 100% fictional.
Copy examples/claude_code/settings.json into .claude/settings.json and set:

    FLOWTROUPE_DB, FLOWTROUPE_PRINCIPAL_ID, FLOWTROUPE_KEY_FILE, FLOWTROUPE_GOAL_ID

This script simulates the hook JSON Claude Code writes to stdin.

Run:
    python examples/07_claude_code_hooks.py --db ./claude_hooks.db
"""

from __future__ import annotations

import argparse
from typing import Dict

from flowtroupe.adapters.claude_code import (
    bridge_from_env,
    claude_code_settings_snippet,
    handle_claude_hook,
)
from flowtroupe.auth import SigningKey
from flowtroupe.ledger import RunLedger
from flowtroupe.models import PrincipalKind


def run_example(db_path: str = ":memory:") -> Dict[str, object]:
    with RunLedger(db_path) as ledger:
        human = SigningKey.generate("human_lee")
        agent = SigningKey.generate("agent_claude")
        ledger.register_principal(
            principal_id="human_lee",
            name="Lee Chen (Fictional)",
            kind=PrincipalKind.HUMAN,
            actor=human,
        )
        ledger.register_principal(
            principal_id="agent_claude",
            name="ClaudeAgent (Fictional)",
            kind=PrincipalKind.AGENT,
            public_key=agent.public_key,
            actor=human,
        )
        goal = ledger.create_goal(
            goal_id="goal_fictional_claude",
            name="Fictional Claude Code hook gate",
            owner="human_lee",
            actor=human,
        )
        bridge = bridge_from_env(ledger, agent, goal_id=goal.goal_id)
        denied = handle_claude_hook(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "/tmp/fictional-notes.txt",
                    "content": "fictional draft",
                },
            },
            bridge,
        )
        pending = ledger.list_pending_approvals(goal_id=goal.goal_id)
        if pending:
            ledger.record_approval(
                action_id=pending[0].action_id, actor=human, decision="approved"
            )
        allowed = handle_claude_hook(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "/tmp/fictional-notes.txt",
                    "content": "fictional draft",
                },
            },
            bridge,
        )
        handle_claude_hook(
            {
                "hook_event_name": "PostToolUse",
                "tool_name": "Write",
                "tool_input": {"file_path": "/tmp/fictional-notes.txt"},
                "tool_response": {"ok": True, "fictional": True},
            },
            bridge,
        )
        snippet = claude_code_settings_snippet()
        return {
            "pre_denied_or_pending": denied["hookSpecificOutput"]["permissionDecision"] == "deny",
            "pre_allowed_after_approval": allowed["hookSpecificOutput"]["permissionDecision"]
            == "allow",
            "settings_has_pre_tool_use": "PreToolUse" in snippet["hooks"],
            "chain_verified": ledger.verify_chain()[0],
            "fictional": True,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Fictional Claude Code hooks example.")
    parser.add_argument("--db", default="./claude_hooks.db")
    args = parser.parse_args()
    summary = run_example(args.db)
    print(f"Fictional Claude Code adapter run complete: {summary}")
    print("Copy examples/claude_code/settings.json to .claude/settings.json")


if __name__ == "__main__":
    main()
