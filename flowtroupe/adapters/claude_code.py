# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Claude Code PreToolUse / PostToolUse command-hook adapter for FlowTroupe."""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Mapping, Optional, Sequence, TextIO

from flowtroupe.adapters.base import AdapterBridge, make_adapter_bridge
from flowtroupe.auth import SigningKey
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType

DEFAULT_CLAUDE_READ_ONLY_TOOLS = ("Read", "Glob", "Grep")

CLAUDE_CODE_SETTINGS_SNIPPET: Dict[str, Any] = {
    "hooks": {
        "PreToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": "flowtroupe",
                        "args": ["claude-hook"],
                        "onFailure": "block",
                    }
                ],
            }
        ],
        "PostToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": "flowtroupe",
                        "args": ["claude-hook"],
                        "onFailure": "block",
                    }
                ],
            }
        ],
        "PostToolUseFailure": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": "flowtroupe",
                        "args": ["claude-hook"],
                        "onFailure": "block",
                    }
                ],
            }
        ],
    }
}


def claude_code_settings_snippet() -> Dict[str, Any]:
    """Return a ready-to-copy Claude Code settings.json hooks object."""
    return json.loads(json.dumps(CLAUDE_CODE_SETTINGS_SNIPPET))


def _claude_target(tool_name: str, tool_input: Any) -> str:
    if isinstance(tool_input, Mapping):
        for key in ("file_path", "command", "path", "url", "query", "pattern"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()[:200]
    if isinstance(tool_input, str) and tool_input.strip():
        return tool_input.strip()[:200]
    return f"tool:{tool_name}"


def _pre_tool_decision(
    decision: str,
    reason: str,
) -> Dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }


def handle_claude_hook(
    event: Mapping[str, Any],
    bridge: AdapterBridge,
) -> Dict[str, Any]:
    """Apply FlowTroupe gates to one Claude Code hook event.

    PreToolUse returns ``permissionDecision`` allow/deny. Pending FlowTroupe
    approvals deny until a human approves in FlowTroupe. PostToolUse records
    the tool result. Unexpected errors fail closed on PreToolUse.
    """
    event_name = str(event.get("hook_event_name") or event.get("hookEventName") or "")
    tool_name = str(event.get("tool_name") or "unknown_tool")
    tool_input = event.get("tool_input", {})
    bridge.report_wrapped_tools([tool_name], adapter_name="claude_code")
    if event_name == "PreToolUse":
        try:
            gated = bridge.gate_tool_call(tool_name, tool_input)
        except ApprovalRequiredError as exc:
            outcome = bridge.last_gate_outcome
            action = bridge.last_blocked_action
            action_id = action.action_id if action is not None else ""
            if outcome == "denied":
                reason = f"FlowTroupe denied {tool_name}: {exc}"
            elif outcome == "pending":
                reason = (
                    f"FlowTroupe approval pending for {tool_name}"
                    + (f" ({action_id})" if action_id else "")
                    + f": {exc}"
                )
            else:
                reason = f"FlowTroupe gate failed closed for {tool_name}: {exc}"
            return _pre_tool_decision("deny", reason)
        except Exception as exc:
            return _pre_tool_decision(
                "deny", f"FlowTroupe gate failed closed for {tool_name}: {exc}"
            )
        if gated is None:
            return _pre_tool_decision("allow", f"FlowTroupe allowed read-only tool {tool_name}")
        return _pre_tool_decision(
            "allow",
            f"FlowTroupe approved {tool_name} as {gated.action_id}",
        )

    if event_name in {"PostToolUse", "PostToolUseFailure"}:
        is_error = event_name == "PostToolUseFailure" or bool(event.get("error"))
        result = event.get("tool_response", event.get("error", ""))
        try:
            bridge.record_tool_result(tool_name, result, is_error=is_error)
        except Exception as exc:
            return {
                "hookSpecificOutput": {
                    "hookEventName": event_name,
                    "additionalContext": f"FlowTroupe failed to record tool result: {exc}",
                }
            }
        return {}

    return {}


def run_claude_hook_stdio(
    bridge: AdapterBridge,
    *,
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
) -> int:
    """Read one Claude Code hook event from stdin and write the decision JSON.

    Returns a process exit code. PreToolUse failures exit 2 so older Claude Code
    builds still block the tool call.
    """
    import sys

    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    raw = in_stream.read()
    try:
        event = json.loads(raw) if raw.strip() else {}
        if not isinstance(event, dict):
            raise ValueError("hook input must be a JSON object")
    except Exception as exc:
        payload = _pre_tool_decision("deny", f"FlowTroupe gate failed closed: {exc}")
        out_stream.write(json.dumps(payload) + "\n")
        return 2
    event_name = str(event.get("hook_event_name") or event.get("hookEventName") or "")
    try:
        payload = handle_claude_hook(event, bridge)
    except Exception as exc:
        if event_name == "PreToolUse" or not event_name:
            payload = _pre_tool_decision(
                "deny", f"FlowTroupe gate failed closed: {exc}"
            )
            out_stream.write(json.dumps(payload) + "\n")
            return 2
        payload = {}
    out_stream.write(json.dumps(payload) + "\n")
    decision = (
        payload.get("hookSpecificOutput", {}) if isinstance(payload, dict) else {}
    ).get("permissionDecision")
    # Exit 2 blocks PreToolUse even if stdout JSON is later ignored or fails schema checks.
    if (event_name == "PreToolUse" or not event_name) and decision == "deny":
        return 2
    if event_name == "PreToolUse" and decision != "allow":
        return 2
    return 0


def bridge_from_env(
    ledger: RunLedger,
    actor: SigningKey,
    *,
    goal_id: Optional[str] = None,
    task_id: Optional[str] = None,
    read_only_tools: Optional[Sequence[str]] = None,
    side_effect_tools: Optional[Mapping[str, ActionType | str] | Sequence[str]] = None,
) -> AdapterBridge:
    """Build an AdapterBridge for Claude Code using env defaults."""
    gid = goal_id or os.environ.get("FLOWTROUPE_GOAL_ID") or ""
    if not gid.strip():
        raise ValueError("FLOWTROUPE_GOAL_ID is required for Claude Code hooks")
    raw_ro = os.environ.get("FLOWTROUPE_READ_ONLY_TOOLS")
    if read_only_tools is None:
        if raw_ro is not None:
            read_only_tools = [part.strip() for part in raw_ro.split(",") if part.strip()]
        else:
            read_only_tools = list(DEFAULT_CLAUDE_READ_ONLY_TOOLS)
    bridge = make_adapter_bridge(
        ledger,
        actor=actor,
        goal_id=gid.strip(),
        task_id=task_id or os.environ.get("FLOWTROUPE_TASK_ID") or None,
        read_only_tools=read_only_tools,
        side_effect_tools=side_effect_tools,
        target_extractor=_claude_target,
    )
    bridge.report_wrapped_tools(
        list(read_only_tools or DEFAULT_CLAUDE_READ_ONLY_TOOLS),
        adapter_name="claude_code",
    )
    return bridge
