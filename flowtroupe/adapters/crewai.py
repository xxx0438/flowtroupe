# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""One-line CrewAI global tool-hook adapter for FlowTroupe."""

from __future__ import annotations

from typing import Any, Callable, Mapping, Optional, Sequence

from flowtroupe.adapters.base import AdapterBridge
from flowtroupe.auth import SigningKey
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType


class FlowTroupeCrewAIAdapter:
    """Registers CrewAI before/after tool-call hooks that gate side effects through FlowTroupe.

    Supports use as a context manager (with attach_crewai(...): crew.kickoff()) so global
    CrewAI hooks are cleanly unregistered on exit.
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
        raise_on_block: bool = False,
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
        )
        self.raise_on_block = raise_on_block
        self._installed = False

    def before_tool_call(self, context: Any) -> Optional[bool]:
        """CrewAI before_tool_call hook: return False (or raise) to block unapproved side effects."""
        tool_name = str(getattr(context, "tool_name", "tool"))
        tool_input = getattr(context, "tool_input", {})
        try:
            self.bridge.gate_tool_call(tool_name, tool_input)
        except ApprovalRequiredError:
            if self.raise_on_block:
                raise
            return False
        return None

    def after_tool_call(self, context: Any) -> Optional[str]:
        """CrewAI after_tool_call hook: record tool result/outcome in the ledger."""
        tool_name = str(getattr(context, "tool_name", "tool"))
        tool_result = getattr(context, "tool_result", None)
        self.bridge.record_tool_result(tool_name, tool_result, is_error=False)
        return None

    def install(self) -> "FlowTroupeCrewAIAdapter":
        """Register hooks with CrewAI's global hook registry (requires crewai extra)."""
        from crewai.hooks import register_after_tool_call_hook, register_before_tool_call_hook

        if not self._installed:
            register_before_tool_call_hook(self.before_tool_call)
            register_after_tool_call_hook(self.after_tool_call)
            self._installed = True
        return self

    def uninstall(self) -> None:
        """Unregister hooks from CrewAI's global hook registry."""
        if not self._installed:
            return
        from crewai.hooks import unregister_after_tool_call_hook, unregister_before_tool_call_hook

        unregister_before_tool_call_hook(self.before_tool_call)
        unregister_after_tool_call_hook(self.after_tool_call)
        self._installed = False

    def __enter__(self) -> "FlowTroupeCrewAIAdapter":
        return self.install()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.uninstall()


def attach_crewai(
    ledger: RunLedger,
    *,
    actor: SigningKey,
    goal_id: str,
    task_id: Optional[str] = None,
    side_effect_tools: Optional[Mapping[str, ActionType | str] | Sequence[str]] = None,
    target_extractor: Optional[Callable[[str, Any], str]] = None,
    taint_tool_outputs: bool = False,
    untrusted_tools: Optional[Sequence[str]] = None,
    raise_on_block: bool = False,
) -> FlowTroupeCrewAIAdapter:
    """One-line helper creating a FlowTroupeCrewAIAdapter (use with attach_crewai(...):)."""
    return FlowTroupeCrewAIAdapter(
        ledger,
        actor=actor,
        goal_id=goal_id,
        task_id=task_id,
        side_effect_tools=side_effect_tools,
        target_extractor=target_extractor,
        taint_tool_outputs=taint_tool_outputs,
        untrusted_tools=untrusted_tools,
        raise_on_block=raise_on_block,
    )
