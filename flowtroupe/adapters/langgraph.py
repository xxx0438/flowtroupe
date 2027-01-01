# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""One-line LangGraph / LangChain callback adapter for FlowTroupe."""

from __future__ import annotations

from typing import Any, Callable, Dict, Mapping, Optional, Sequence

from flowtroupe.adapters.base import AdapterBridge
from flowtroupe.auth import SigningKey
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType, TaskStatus

try:
    from langchain_core.callbacks import BaseCallbackHandler as _BaseCallbackHandler
except ImportError:  # pragma: no cover - optional extra
    class _BaseCallbackHandler:  # type: ignore[no-redef]
        """Lightweight fallback base when langchain-core is not installed."""


class FlowTroupeLangGraphCallback(_BaseCallbackHandler):
    """LangGraph / LangChain callback handler that records steps and gates side-effecting tools.

    Pass directly in config={"callbacks": [FlowTroupeLangGraphCallback(...)]}.
    """

    raise_error: bool = True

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
        metrics_config: Optional[Any] = None,
    ) -> None:
        super().__init__()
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
        self._tool_names_by_run: Dict[str, str] = {}

    def on_chain_start(
        self,
        serialized: Optional[Dict[str, Any]],
        inputs: Dict[str, Any],
        *,
        run_id: Any = None,
        **kwargs: Any,
    ) -> None:
        name = (serialized or {}).get("name") or kwargs.get("name") or "langgraph_step"
        self.bridge.mark_step_start(str(name))
        self.bridge.record_step(str(name), status=TaskStatus.IN_PROGRESS)

    def on_chain_end(
        self,
        outputs: Dict[str, Any],
        *,
        run_id: Any = None,
        **kwargs: Any,
    ) -> None:
        name = kwargs.get("name") or "langgraph_step"
        self.bridge.record_step(str(name), status=TaskStatus.IN_PROGRESS, note=f"step_end:{name}")
        self.bridge.record_usage(
            outputs,
            step_name=str(name),
            duration_ms=self.bridge.elapsed_ms(str(name)),
            source="langgraph",
        )

    def on_llm_start(
        self,
        serialized: Optional[Dict[str, Any]],
        prompts: Any,
        *,
        run_id: Any = None,
        **kwargs: Any,
    ) -> None:
        name = (serialized or {}).get("name") or kwargs.get("name") or "llm"
        self.bridge.mark_step_start("llm:" + str(name) + ":" + str(run_id or ""))

    def on_llm_end(
        self,
        response: Any,
        *,
        run_id: Any = None,
        **kwargs: Any,
    ) -> None:
        name = kwargs.get("name") or "llm"
        key = "llm:" + str(name) + ":" + str(run_id or "")
        self.bridge.record_usage(
            response,
            step_name=str(name),
            duration_ms=self.bridge.elapsed_ms(key),
            source="langgraph",
        )

    def on_tool_start(
        self,
        serialized: Optional[Dict[str, Any]],
        input_str: str,
        *,
        run_id: Any = None,
        inputs: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> None:
        tool_name = str((serialized or {}).get("name") or kwargs.get("name") or "tool")
        if run_id is not None:
            self._tool_names_by_run[str(run_id)] = tool_name
        tool_input: Any = inputs if inputs is not None else input_str
        self.bridge.gate_tool_call(tool_name, tool_input)

    def on_tool_end(
        self,
        output: Any,
        *,
        run_id: Any = None,
        name: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        tool_name = name or self._tool_names_by_run.pop(str(run_id), "tool")
        self.bridge.record_tool_result(str(tool_name), output, is_error=False)

    def on_tool_error(
        self,
        error: BaseException,
        *,
        run_id: Any = None,
        **kwargs: Any,
    ) -> None:
        tool_name = self._tool_names_by_run.pop(str(run_id), "tool")
        self.bridge.record_tool_result(str(tool_name), str(error), is_error=True)


def wrap_langgraph(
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
    metrics_config: Optional[Any] = None,
) -> FlowTroupeLangGraphCallback:
    """One-line helper returning a LangGraph callback handler bound to a FlowTroupe ledger."""
    return FlowTroupeLangGraphCallback(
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
