# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""One-line AutoGen Core InterventionHandler adapter for FlowTroupe."""

from __future__ import annotations

from typing import Any, Callable, Mapping, Optional, Sequence

from flowtroupe.adapters.base import AdapterBridge, make_adapter_bridge
from flowtroupe.auth import SigningKey
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType

try:
    from autogen_core import DefaultInterventionHandler as _DefaultInterventionHandler
    from autogen_core import DropMessage as _DropMessage
except ImportError:  # pragma: no cover - optional extra
    class _DefaultInterventionHandler:  # type: ignore[no-redef]
        """Lightweight fallback base when autogen-core is not installed."""

    class _DropMessage:  # type: ignore[no-redef]
        """Sentinel fallback when autogen-core is not installed."""


def _is_function_call(message: Any) -> bool:
    """Detect AutoGen Core FunctionCall messages (tool invocations sent to a ToolAgent)."""
    if type(message).__name__ == "FunctionCall":
        return True
    if isinstance(message, Mapping):
        return "name" in message and "arguments" in message and "id" in message
    return all(hasattr(message, attr) for attr in ("name", "arguments", "id")) and not hasattr(
        message, "content"
    )


class FlowTroupeAutoGenIntervention(_DefaultInterventionHandler):
    """AutoGen Core InterventionHandler that records handoffs and gates side-effect messages.

    Pass directly to SingleThreadedAgentRuntime(intervention_handlers=[FlowTroupeAutoGenIntervention(...)]).
    Messages with a tool_name attribute or dict key, and AutoGen FunctionCall messages, are gated
    before delivery; blocked messages either drop (DropMessage) or raise ApprovalRequiredError.
    """

    def __init__(
        self,
        ledger: RunLedger,
        *,
        actor: SigningKey,
        goal_id: str,
        task_id: Optional[str] = None,
        side_effect_tools: Optional[Mapping[str, ActionType | str] | Sequence[str]] = None,
        target_extractor: Optional[Callable[[str, Any], str]] = None,
        taint_tool_outputs: bool = True,
        untrusted_tools: Optional[Sequence[str]] = None,
        trusted_tools: Optional[Sequence[str]] = None,
        read_only_tools: Optional[Sequence[str]] = None,
        agent_principal_map: Optional[Mapping[str, str]] = None,
        raise_on_block: bool = False,
        metrics_config: Optional[Any] = None,
    ) -> None:
        self.bridge = make_adapter_bridge(
            ledger,
            actor=actor,
            goal_id=goal_id,
            task_id=task_id,
            side_effect_tools=side_effect_tools,
            target_extractor=target_extractor,
            taint_tool_outputs=taint_tool_outputs,
            untrusted_tools=untrusted_tools,
            trusted_tools=trusted_tools,
            read_only_tools=read_only_tools,
            metrics_config=metrics_config,
        )
        self.bridge.mark_step_start("autogen-session")
        self.bridge.report_wrapped_tools([], adapter_name="autogen")
        self.agent_principal_map = dict(agent_principal_map or {})
        self.raise_on_block = raise_on_block

    def _inspect_message(self, message: Any, recipient_label: str) -> Any:
        tool_name: Optional[str] = None
        tool_input: Any = message
        if isinstance(message, Mapping) and "tool_name" in message:
            tool_name = str(message["tool_name"])
            tool_input = message.get("tool_input", message)
        elif hasattr(message, "tool_name"):
            tool_name = str(getattr(message, "tool_name"))
            tool_input = getattr(message, "tool_input", message)
        elif _is_function_call(message):
            # autogen_core.FunctionCall (ToolAgent protocol) carries `name` + `arguments`.
            if isinstance(message, Mapping):
                tool_name = str(message.get("name") or "")
                tool_input = message.get("arguments", message)
            else:
                tool_name = str(getattr(message, "name", "") or "")
                tool_input = getattr(message, "arguments", message)
            if not tool_name.strip():
                tool_name = "unknown_tool"

        if tool_name and self.bridge.is_side_effect_tool(tool_name):
            try:
                self.bridge.gate_tool_call(tool_name, tool_input)
            except ApprovalRequiredError:
                if self.raise_on_block:
                    raise
                return _DropMessage
        else:
            to_pid = self.agent_principal_map.get(recipient_label, self.bridge.actor.principal_id)
            self.bridge.record_handoff(
                to_principal_id=to_pid,
                title=f"autogen:{recipient_label}",
                payload={"recipient": recipient_label, "message_type": type(message).__name__},
            )
        return message

    async def on_send(self, message: Any, *, message_context: Any, recipient: Any) -> Any:
        return self._inspect_message(message, str(getattr(recipient, "type", recipient)))

    async def on_publish(self, message: Any, *, message_context: Any) -> Any:
        topic = getattr(message_context, "topic_id", "broadcast")
        return self._inspect_message(message, str(getattr(topic, "type", topic)))

    async def on_response(self, message: Any, *, sender: Any, recipient: Any) -> Any:
        sender_label = str(getattr(sender, "type", sender))
        self.bridge.record_tool_result(sender_label, message, is_error=False)
        self.bridge.record_usage(
            message,
            step_name=sender_label,
            duration_ms=None,
            source="autogen",
        )
        return message


def autogen_intervention(
    ledger: RunLedger,
    *,
    actor: SigningKey,
    goal_id: str,
    task_id: Optional[str] = None,
    side_effect_tools: Optional[Mapping[str, ActionType | str] | Sequence[str]] = None,
    target_extractor: Optional[Callable[[str, Any], str]] = None,
    taint_tool_outputs: bool = True,
    untrusted_tools: Optional[Sequence[str]] = None,
    trusted_tools: Optional[Sequence[str]] = None,
    read_only_tools: Optional[Sequence[str]] = None,
    agent_principal_map: Optional[Mapping[str, str]] = None,
    raise_on_block: bool = False,
    metrics_config: Optional[Any] = None,
) -> FlowTroupeAutoGenIntervention:
    """One-line helper returning an AutoGen Core InterventionHandler bound to FlowTroupe."""
    return FlowTroupeAutoGenIntervention(
        ledger,
        actor=actor,
        goal_id=goal_id,
        task_id=task_id,
        side_effect_tools=side_effect_tools,
        target_extractor=target_extractor,
        taint_tool_outputs=taint_tool_outputs,
        untrusted_tools=untrusted_tools,
        trusted_tools=trusted_tools,
        read_only_tools=read_only_tools,
        agent_principal_map=agent_principal_map,
        raise_on_block=raise_on_block,
        metrics_config=metrics_config,
    )
