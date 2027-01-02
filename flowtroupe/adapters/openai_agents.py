# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""One-line OpenAI Agents SDK RunHooks adapter for FlowTroupe."""

from __future__ import annotations

import json
from typing import Any, Callable, Mapping, Optional, Sequence

from flowtroupe.adapters.base import AdapterBridge, make_adapter_bridge
from flowtroupe.adapters.wrap import ainvoke_gated, is_wrapped, mark_wrapped, set_instance_attr
from flowtroupe.auth import SigningKey
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType, TaskStatus


class _RunHooks:
    """Duck-typed RunHooks base so importing this module never requires openai-agents."""


class FlowTroupeOpenAIAgentsHooks(_RunHooks):  # type: ignore[type-arg]
    """OpenAI Agents SDK RunHooks implementation backed by FlowTroupe's RunLedger.

    Pass directly to Runner.run(agent, prompt, hooks=FlowTroupeOpenAIAgentsHooks(...)).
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
        self.agent_principal_map = dict(agent_principal_map or {})

    async def on_agent_start(self, context: Any, agent: Any) -> None:
        name = str(getattr(agent, "name", "agent"))
        self.bridge.mark_step_start("agent:" + name)
        self.bridge.record_step(f"agent_start:{name}", status=TaskStatus.IN_PROGRESS)

    async def on_agent_end(self, context: Any, agent: Any, output: Any) -> None:
        name = str(getattr(agent, "name", "agent"))
        self.bridge.record_step(f"agent_end:{name}", status=TaskStatus.IN_PROGRESS)
        usage_payload: Any = context
        if getattr(context, "usage", None) is None:
            usage_payload = output if isinstance(output, Mapping) else {"usage": getattr(output, "usage", None)}
        self.bridge.record_usage(
            usage_payload,
            step_name=name,
            duration_ms=self.bridge.elapsed_ms("agent:" + name),
            source="openai-agents",
        )

    async def on_handoff(self, context: Any, from_agent: Any, to_agent: Any) -> None:
        from_name = str(getattr(from_agent, "name", "from_agent"))
        to_name = str(getattr(to_agent, "name", "to_agent"))
        to_pid = self.agent_principal_map.get(to_name, self.bridge.actor.principal_id)
        self.bridge.record_handoff(
            to_principal_id=to_pid,
            title=f"handoff:{from_name}->{to_name}",
            payload={"from_agent": from_name, "to_agent": to_name},
        )

    async def on_tool_start(self, context: Any, agent: Any, tool: Any) -> None:
        tool_name = str(getattr(tool, "name", type(tool).__name__))
        tool_input = getattr(context, "tool_arguments", None) or getattr(context, "context", {})
        self.bridge.gate_tool_call(tool_name, tool_input)

    async def on_tool_end(self, context: Any, agent: Any, tool: Any, result: Any) -> None:
        tool_name = str(getattr(tool, "name", type(tool).__name__))
        self.bridge.record_tool_result(tool_name, result, is_error=False)


def openai_agents_hooks(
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
    metrics_config: Optional[Any] = None,
) -> FlowTroupeOpenAIAgentsHooks:
    """One-line helper returning OpenAI Agents SDK RunHooks bound to FlowTroupe."""
    return FlowTroupeOpenAIAgentsHooks(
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
        metrics_config=metrics_config,
    )


def _parse_tool_arguments(raw: Any) -> Any:
    if isinstance(raw, str):
        text = raw.strip()
        if text.startswith("{") or text.startswith("["):
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return raw
        return raw
    return raw


def wrap_openai_function_tool(tool: Any, bridge: AdapterBridge) -> Any:
    """Wrap a FunctionTool ``on_invoke_tool`` so the SDK cannot skip the gate."""
    if is_wrapped(tool):
        return tool
    original = getattr(tool, "on_invoke_tool", None)
    if original is None:
        raise TypeError("OpenAI Agents tool is missing on_invoke_tool")
    name = str(getattr(tool, "name", None) or "tool")
    bridge.report_wrapped_tools([name], adapter_name="openai_agents")

    async def gated_invoke(ctx: Any, args: Any) -> Any:
        payload = _parse_tool_arguments(args)
        if payload in (None, "", {}):
            payload = getattr(ctx, "tool_arguments", payload)
            payload = _parse_tool_arguments(payload)
        return await ainvoke_gated(
            bridge, name, payload, lambda: original(ctx, args)
        )

    set_instance_attr(tool, "on_invoke_tool", gated_invoke)
    return mark_wrapped(tool)


def wrap_openai_function_tools(
    tools: Sequence[Any],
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
    metrics_config: Optional[Any] = None,
    bridge: Optional[AdapterBridge] = None,
) -> list[Any]:
    """Wrap each OpenAI Agents function tool with FlowTroupe gates."""
    shared = bridge or make_adapter_bridge(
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
    wrapped = [wrap_openai_function_tool(tool, shared) for tool in tools]
    names = [str(getattr(tool, "name", None) or "tool") for tool in tools]
    shared.report_wrapped_tools(names, adapter_name="openai_agents")
    return wrapped


def openai_tool_input_guardrail(bridge: AdapterBridge) -> Any:
    """Return a tool input guardrail that applies FlowTroupe permission checks.

    When openai-agents is installed, the guardrail uses ``ToolGuardrailFunctionOutput``.
    Otherwise it returns a callable that yields ``allow`` / ``reject`` mappings.
    """

    def _decide(data: Any) -> Any:
        context = getattr(data, "context", data)
        tool_name = str(
            getattr(context, "tool_name", None)
            or getattr(data, "tool_name", None)
            or "tool"
        )
        raw_args = getattr(context, "tool_arguments", None)
        payload = _parse_tool_arguments(raw_args if raw_args is not None else {})
        try:
            bridge.gate_tool_call(tool_name, payload)
            allowed = True
            reason = "allowed"
        except ApprovalRequiredError as exc:
            allowed = False
            reason = str(exc)
        except Exception as exc:
            allowed = False
            reason = f"FlowTroupe gate failed closed: {exc}"
        try:
            from agents import ToolGuardrailFunctionOutput
        except ImportError:
            if allowed:
                return {"behavior": "allow", "reason": reason}
            return {"behavior": "reject_content", "reason": reason}
        if allowed:
            return ToolGuardrailFunctionOutput.allow()
        return ToolGuardrailFunctionOutput.reject_content(reason)

    try:
        from agents import tool_input_guardrail
    except ImportError:
        return _decide
    return tool_input_guardrail(_decide)
