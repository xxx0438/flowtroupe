# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""One-line CrewAI global tool-hook adapter for FlowTroupe."""

from __future__ import annotations

import contextvars
import functools
import threading
from typing import Any, Callable, Mapping, Optional, Sequence, TypeVar

from flowtroupe.adapters.base import AdapterBridge, make_adapter_bridge
from flowtroupe.adapters.wrap import (
    ainvoke_gated,
    invoke_gated,
    is_wrapped,
    mark_wrapped,
    set_instance_attr,
)
from flowtroupe.auth import SigningKey
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType

_T = TypeVar("_T")

# Adapters activated through the context manager in the current execution context.
# CrewAI hooks are process-global, so a context-managed adapter only governs tool calls
# made inside its own with-block (same thread / copied contextvars context).
_ACTIVE_SCOPED_ADAPTERS: contextvars.ContextVar[tuple] = contextvars.ContextVar(
    "flowtroupe_crewai_active_adapters", default=()
)

# Process-wide registry of currently entered context-managed adapters, used to fail
# closed when a worker thread invokes a tool without a propagated contextvars context.
_ENTERED_LOCK = threading.RLock()
_ENTERED_SCOPED_ADAPTERS: list["FlowTroupeCrewAIAdapter"] = []


def propagate_context(fn: Callable[..., _T]) -> Callable[..., _T]:
    """Wrap fn so it runs inside a copy of the caller's current contextvars context.

    Use this when submitting CrewAI work to worker threads (for example
    executor.submit(propagate_context(fn), *args)) so the active
    attach_crewai(...) scope carries across thread boundaries.
    """
    ctx = contextvars.copy_context()

    @functools.wraps(fn)
    def _wrapped(*args: Any, **kwargs: Any) -> _T:
        return ctx.run(fn, *args, **kwargs)

    return _wrapped


class ContextPropagatingExecutor:
    """Thin wrapper around a concurrent.futures.Executor that copies contextvars on submit."""

    def __init__(self, executor: Any) -> None:
        self._executor = executor

    def submit(self, fn: Callable[..., _T], /, *args: Any, **kwargs: Any) -> Any:
        return self._executor.submit(propagate_context(fn), *args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._executor, name)

    def __enter__(self) -> "ContextPropagatingExecutor":
        if hasattr(self._executor, "__enter__"):
            self._executor.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
        if hasattr(self._executor, "__exit__"):
            return self._executor.__exit__(exc_type, exc, tb)
        return None


class FlowTroupeCrewAIAdapter:
    """Registers CrewAI before/after tool-call hooks that gate side effects through FlowTroupe.

    Supports use as a context manager (with attach_crewai(...): crew.kickoff()) so global
    CrewAI hooks are cleanly unregistered on exit.

    Cross-thread safety:
    - Calls made in the same thread or in worker threads wrapped with
      adapter.wrap_callable(...) / propagate_context(...) /
      ContextPropagatingExecutor(...) are governed by this adapter.
    - When fail_closed_without_context=True (the default), a tool call that runs in
      a worker thread with no active contextvars adapter context while this adapter
      is entered is blocked (fail closed) rather than running ungated, without
      misattributing it as executed by this adapter's principal.
    - Concurrent crews in separate threads that each enter their own attach_crewai(...)
      block have non-empty contextvars contexts and never cross-talk.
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
        raise_on_block: bool = False,
        fail_closed_without_context: bool = True,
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
        self.raise_on_block = raise_on_block
        self.fail_closed_without_context = fail_closed_without_context
        self._installed = False
        self._scoped = False
        self._scope_token: Optional[contextvars.Token] = None

    def wrap_callable(self, fn: Callable[..., _T]) -> Callable[..., _T]:
        """Return a wrapper that runs fn inside the current contextvars context."""
        return propagate_context(fn)

    def _in_scope(self) -> bool:
        if not self._scoped:
            return True
        return any(a is self for a in _ACTIVE_SCOPED_ADAPTERS.get())

    def _is_entered(self) -> bool:
        with _ENTERED_LOCK:
            return any(a is self for a in _ENTERED_SCOPED_ADAPTERS)

    def before_tool_call(self, context: Any) -> Optional[bool]:
        """CrewAI before_tool_call hook: return False (or raise) to block unapproved side effects."""
        if not self._in_scope():
            if (
                self._scoped
                and self.fail_closed_without_context
                and not _ACTIVE_SCOPED_ADAPTERS.get()
                and self._is_entered()
            ):
                raw_name = getattr(context, "tool_name", None)
                tool_name = str(raw_name) if raw_name is not None else ""
                if self.raise_on_block:
                    raise ApprovalRequiredError(
                        f"Blocked CrewAI tool {tool_name!r}: worker thread has no FlowTroupe context "
                        "(wrap worker callables with propagate_context() or ContextPropagatingExecutor)."
                    )
                return False
            return None
        raw_name = getattr(context, "tool_name", None)
        tool_name = str(raw_name) if raw_name is not None else ""
        tool_input = getattr(context, "tool_input", {})
        self.bridge.mark_step_start("crewai:" + (tool_name or "tool"))
        try:
            self.bridge.gate_tool_call(tool_name, tool_input)
        except ApprovalRequiredError:
            if self.raise_on_block:
                raise
            return False
        return None

    def after_tool_call(self, context: Any) -> Optional[str]:
        """CrewAI after_tool_call hook: record tool result/outcome in the ledger."""
        if not self._in_scope():
            return None
        tool_name = str(getattr(context, "tool_name", "tool"))
        tool_result = getattr(context, "tool_result", None)
        self.bridge.record_tool_result(tool_name, tool_result, is_error=False)
        usage_payload: Any = context
        if getattr(context, "usage", None) is None and getattr(context, "token_usage", None) is None:
            usage_payload = {
                "usage": getattr(context, "usage_metrics", None),
                "token_usage": getattr(tool_result, "token_usage", None) if tool_result is not None else None,
                "model": getattr(context, "model", None),
            }
        self.bridge.record_usage(
            usage_payload,
            step_name=tool_name,
            duration_ms=self.bridge.elapsed_ms("crewai:" + tool_name),
            source="crewai",
        )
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
        self.install()
        self._scoped = True
        with _ENTERED_LOCK:
            if not any(a is self for a in _ENTERED_SCOPED_ADAPTERS):
                _ENTERED_SCOPED_ADAPTERS.append(self)
        self._scope_token = _ACTIVE_SCOPED_ADAPTERS.set(_ACTIVE_SCOPED_ADAPTERS.get() + (self,))
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._scope_token is not None:
            try:
                _ACTIVE_SCOPED_ADAPTERS.reset(self._scope_token)
            except ValueError:
                _ACTIVE_SCOPED_ADAPTERS.set(
                    tuple(a for a in _ACTIVE_SCOPED_ADAPTERS.get() if a is not self)
                )
            self._scope_token = None
        with _ENTERED_LOCK:
            _ENTERED_SCOPED_ADAPTERS[:] = [a for a in _ENTERED_SCOPED_ADAPTERS if a is not self]
        self._scoped = False
        self.uninstall()


def attach_crewai(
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
    raise_on_block: bool = False,
    fail_closed_without_context: bool = True,
    metrics_config: Optional[Any] = None,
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
        trusted_tools=trusted_tools,
        read_only_tools=read_only_tools,
        raise_on_block=raise_on_block,
        fail_closed_without_context=fail_closed_without_context,
        metrics_config=metrics_config,
    )


def wrap_crewai_tool(tool: Any, bridge: AdapterBridge) -> Any:
    """Wrap a CrewAI tool's ``run`` / ``arun`` so standalone calls still hit the gate.

    CrewAI ``BaseTool.run`` does not dispatch ``PRE_TOOL_CALL`` hooks, so wrapping
    the tool is required when the tool is invoked outside a crew kickoff.
    """
    if is_wrapped(tool):
        return tool
    name = str(getattr(tool, "name", None) or getattr(tool, "__name__", None) or "tool")
    bridge.report_wrapped_tools([name], adapter_name="crewai")
    original_run = getattr(tool, "run", None)
    original_arun = getattr(tool, "arun", None)
    if original_run is None and callable(tool):
        from flowtroupe.adapters.wrap import wrap_sync_callable

        return wrap_sync_callable(tool, bridge, tool_name=name)

    if original_run is not None:
        def gated_run(*args: Any, **kwargs: Any) -> Any:
            payload: Any = kwargs if kwargs else (args[0] if len(args) == 1 else list(args))
            return invoke_gated(bridge, name, payload, lambda: original_run(*args, **kwargs))

        set_instance_attr(tool, "run", gated_run)
    if original_arun is not None:
        async def gated_arun(*args: Any, **kwargs: Any) -> Any:
            payload: Any = kwargs if kwargs else (args[0] if len(args) == 1 else list(args))
            return await ainvoke_gated(
                bridge, name, payload, lambda: original_arun(*args, **kwargs)
            )

        set_instance_attr(tool, "arun", gated_arun)
    return mark_wrapped(tool)


def wrap_crewai_tools(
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
    """Wrap each CrewAI tool with FlowTroupe permission and approval checks."""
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
    wrapped = [wrap_crewai_tool(tool, shared) for tool in tools]
    names = [
        str(getattr(tool, "name", None) or getattr(tool, "__name__", None) or "tool")
        for tool in tools
    ]
    shared.report_wrapped_tools(names, adapter_name="crewai")
    return wrapped
