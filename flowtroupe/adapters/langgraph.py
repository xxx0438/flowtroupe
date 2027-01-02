# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""One-line LangGraph / LangChain callback adapter for FlowTroupe."""

from __future__ import annotations

from typing import Any, Callable, Dict, Mapping, Optional, Sequence

from flowtroupe.adapters.base import AdapterBridge, make_adapter_bridge
from flowtroupe.adapters.wrap import (
    ainvoke_gated,
    invoke_gated,
    is_wrapped,
    mark_wrapped,
    set_instance_attr,
)
from flowtroupe.auth import SigningKey
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType, TaskStatus


class _BaseCallbackHandler:
    """Duck-typed callback base so importing this module never requires langchain-core."""


class FlowTroupeLangGraphCallback(_BaseCallbackHandler):
    """LangGraph / LangChain callback handler that records steps and gates side-effecting tools.

    Pass directly in config={"callbacks": [FlowTroupeLangGraphCallback(...)]}.
    """

    raise_error: bool = True

    # LangChain reads these with getattr(); a plain method is truthy and skips the handler.
    @property
    def ignore_llm(self) -> bool:
        return False

    @property
    def ignore_retry(self) -> bool:
        return False

    @property
    def ignore_chain(self) -> bool:
        return False

    @property
    def ignore_agent(self) -> bool:
        return False

    @property
    def ignore_retriever(self) -> bool:
        return False

    @property
    def ignore_chat_model(self) -> bool:
        return False

    @property
    def ignore_custom_event(self) -> bool:
        return False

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
        metrics_config: Optional[Any] = None,
    ) -> None:
        super().__init__()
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
    taint_tool_outputs: bool = True,
    untrusted_tools: Optional[Sequence[str]] = None,
    trusted_tools: Optional[Sequence[str]] = None,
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
        trusted_tools=trusted_tools,
        read_only_tools=read_only_tools,
        metrics_config=metrics_config,
    )


def _tool_name(tool: Any) -> str:
    return str(getattr(tool, "name", None) or getattr(tool, "__name__", None) or "tool")


def _langchain_gate_payload(tool_input: Any) -> Any:
    """Unwrap a LangChain ToolCall dict so permission matching sees the tool args."""
    if isinstance(tool_input, Mapping) and (
        tool_input.get("type") == "tool_call"
        or ("args" in tool_input and "name" in tool_input and "id" in tool_input)
    ):
        return tool_input.get("args", tool_input)
    return tool_input


def wrap_langchain_tool(tool: Any, bridge: AdapterBridge) -> Any:
    """Wrap a LangChain / LangGraph tool so invoke/run cannot skip the FlowTroupe gate.

    LangGraph ``ToolNode`` requires ``isinstance(tool, BaseTool)``, so this mutates
    the original tool's entry points and returns the same object. ``BaseTool`` is a
    Pydantic model, so assignment uses ``object.__setattr__`` when needed.
    ``invoke`` delegates to ``run``; a nested call of the same tool name shares one gate.
    Plain callables become gated callables. Import of langchain-core stays lazy.
    """
    bridge.report_wrapped_tools([_tool_name(tool)], adapter_name="langchain")
    if is_wrapped(tool):
        return tool
    if callable(tool) and not hasattr(tool, "invoke") and not hasattr(tool, "run"):
        from flowtroupe.adapters.wrap import wrap_sync_callable

        return wrap_sync_callable(tool, bridge, tool_name=_tool_name(tool))

    name = _tool_name(tool)
    original_invoke = getattr(tool, "invoke", None)
    original_ainvoke = getattr(tool, "ainvoke", None)
    original_run = getattr(tool, "run", None)
    original_arun = getattr(tool, "arun", None)

    if original_invoke is not None:
        def gated_invoke(input: Any, config: Any = None, **kwargs: Any) -> Any:
            payload = _langchain_gate_payload(input)

            def _call() -> Any:
                if config is None:
                    return original_invoke(input, **kwargs)
                return original_invoke(input, config=config, **kwargs)

            return invoke_gated(bridge, name, payload, _call)

        set_instance_attr(tool, "invoke", gated_invoke)
    if original_ainvoke is not None:
        async def gated_ainvoke(input: Any, config: Any = None, **kwargs: Any) -> Any:
            payload = _langchain_gate_payload(input)

            def _call() -> Any:
                if config is None:
                    return original_ainvoke(input, **kwargs)
                return original_ainvoke(input, config=config, **kwargs)

            return await ainvoke_gated(bridge, name, payload, _call)

        set_instance_attr(tool, "ainvoke", gated_ainvoke)
    if original_run is not None:
        def gated_run(tool_input: Any = None, *args: Any, **kwargs: Any) -> Any:
            if tool_input is None and not args:
                payload: Any = kwargs
                return invoke_gated(
                    bridge, name, payload, lambda: original_run(**kwargs)
                )
            payload = _langchain_gate_payload(
                tool_input if tool_input is not None else (args[0] if args else kwargs)
            )
            if tool_input is None:
                return invoke_gated(
                    bridge, name, payload, lambda: original_run(*args, **kwargs)
                )
            return invoke_gated(
                bridge,
                name,
                payload,
                lambda: original_run(tool_input, *args, **kwargs),
            )

        set_instance_attr(tool, "run", gated_run)
    if original_arun is not None:
        async def gated_arun(tool_input: Any = None, *args: Any, **kwargs: Any) -> Any:
            if tool_input is None and not args:
                payload: Any = kwargs
                return await ainvoke_gated(
                    bridge, name, payload, lambda: original_arun(**kwargs)
                )
            payload = _langchain_gate_payload(
                tool_input if tool_input is not None else (args[0] if args else kwargs)
            )
            if tool_input is None:
                return await ainvoke_gated(
                    bridge, name, payload, lambda: original_arun(*args, **kwargs)
                )
            return await ainvoke_gated(
                bridge,
                name,
                payload,
                lambda: original_arun(tool_input, *args, **kwargs),
            )

        set_instance_attr(tool, "arun", gated_arun)
    return mark_wrapped(tool)


def wrap_langchain_tools(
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
    """Wrap each LangChain tool; a few lines in an existing LangGraph app."""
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
    wrapped = [wrap_langchain_tool(tool, shared) for tool in tools]
    shared.report_wrapped_tools([_tool_name(tool) for tool in tools], adapter_name="langchain")
    return wrapped
