# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""One-line OpenAI Agents SDK RunHooks adapter for FlowTroupe."""

from __future__ import annotations

from typing import Any, Callable, Mapping, Optional, Sequence

from flowtroupe.adapters.base import AdapterBridge
from flowtroupe.auth import SigningKey
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType, TaskStatus

try:
    from agents import RunHooks as _RunHooks
except ImportError:  # pragma: no cover - optional extra
    class _RunHooks:  # type: ignore[no-redef]
        """Lightweight fallback base when openai-agents is not installed."""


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
        taint_tool_outputs: bool = False,
        untrusted_tools: Optional[Sequence[str]] = None,
        read_only_tools: Optional[Sequence[str]] = None,
        agent_principal_map: Optional[Mapping[str, str]] = None,
        metrics_config: Optional[Any] = None,
    ) -> None:
        self.bridge = AdapterBridge(
            ledger,
            actor=actor,
            goal_id=goal_id,
            task_id=task_id,
            side_effect_tools=side_effect_tools,
            target_extractor=target_extractor,
            taint_tool_outputs=taint_tool_outputs,
            untrusted_tools=untrusted_tools,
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
    taint_tool_outputs: bool = False,
    untrusted_tools: Optional[Sequence[str]] = None,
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
        read_only_tools=read_only_tools,
        agent_principal_map=agent_principal_map,
        metrics_config=metrics_config,
    )
