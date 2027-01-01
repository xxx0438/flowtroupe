# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Shared helpers that wrap framework tool calls with FlowTroupe gates."""

from __future__ import annotations

import contextvars
import functools
import inspect
from typing import Any, Callable, Optional, TypeVar

from flowtroupe.adapters.base import AdapterBridge
from flowtroupe.errors import ApprovalRequiredError

_T = TypeVar("_T")

_WRAPPED_FLAG = "_flowtroupe_gate_wrapped"
# Nested framework entry points (LangChain invoke -> run) must not gate twice.
# Only the same tool name is skipped; a nested call to a different tool still gates.
_GATE_STACK: contextvars.ContextVar[tuple] = contextvars.ContextVar(
    "flowtroupe_adapter_gate_stack", default=()
)


def invoke_gated(
    bridge: AdapterBridge,
    tool_name: str,
    tool_input: Any,
    call: Callable[[], _T],
    *,
    task_id: Optional[str] = None,
) -> _T:
    """Run ``call`` only after the FlowTroupe gate allows the tool invocation.

    Deny, pending approval, and unexpected gate errors all prevent ``call``.
    Tool results and tool errors are recorded on the ledger.
    """
    stack = _GATE_STACK.get()
    if tool_name in stack:
        return call()
    token = _GATE_STACK.set(stack + (tool_name,))
    try:
        return _invoke_gated_body(bridge, tool_name, tool_input, call, task_id=task_id)
    finally:
        _GATE_STACK.reset(token)


def _invoke_gated_body(
    bridge: AdapterBridge,
    tool_name: str,
    tool_input: Any,
    call: Callable[[], _T],
    *,
    task_id: Optional[str] = None,
) -> _T:
    try:
        bridge.gate_tool_call(tool_name, tool_input, task_id=task_id)
    except ApprovalRequiredError:
        raise
    except Exception as exc:
        raise ApprovalRequiredError(
            f"FlowTroupe gate failed closed for tool {tool_name!r}: {exc}"
        ) from exc
    try:
        result = call()
    except Exception as exc:
        try:
            bridge.record_tool_result(tool_name, str(exc), task_id=task_id, is_error=True)
        except Exception:
            pass
        raise
    try:
        bridge.record_tool_result(tool_name, result, task_id=task_id, is_error=False)
    except Exception as exc:
        raise ApprovalRequiredError(
            f"FlowTroupe ledger record failed closed for tool {tool_name!r}: {exc}"
        ) from exc
    return result


async def ainvoke_gated(
    bridge: AdapterBridge,
    tool_name: str,
    tool_input: Any,
    call: Callable[[], Any],
    *,
    task_id: Optional[str] = None,
) -> Any:
    """Async variant of :func:`invoke_gated`."""
    stack = _GATE_STACK.get()
    if tool_name in stack:
        result = call()
        if inspect.isawaitable(result):
            result = await result
        return result
    token = _GATE_STACK.set(stack + (tool_name,))
    try:
        return await _ainvoke_gated_body(
            bridge, tool_name, tool_input, call, task_id=task_id
        )
    finally:
        _GATE_STACK.reset(token)


async def _ainvoke_gated_body(
    bridge: AdapterBridge,
    tool_name: str,
    tool_input: Any,
    call: Callable[[], Any],
    *,
    task_id: Optional[str] = None,
) -> Any:
    try:
        bridge.gate_tool_call(tool_name, tool_input, task_id=task_id)
    except ApprovalRequiredError:
        raise
    except Exception as exc:
        raise ApprovalRequiredError(
            f"FlowTroupe gate failed closed for tool {tool_name!r}: {exc}"
        ) from exc
    try:
        result = call()
        if inspect.isawaitable(result):
            result = await result
    except Exception as exc:
        try:
            bridge.record_tool_result(tool_name, str(exc), task_id=task_id, is_error=True)
        except Exception:
            pass
        raise
    try:
        bridge.record_tool_result(tool_name, result, task_id=task_id, is_error=False)
    except Exception as exc:
        raise ApprovalRequiredError(
            f"FlowTroupe ledger record failed closed for tool {tool_name!r}: {exc}"
        ) from exc
    return result


def set_instance_attr(obj: Any, name: str, value: Any) -> None:
    """Assign an instance attribute, including on Pydantic / slotted framework tools."""
    try:
        setattr(obj, name, value)
        if getattr(obj, name, None) is value:
            return
    except Exception:
        pass
    object.__setattr__(obj, name, value)


def mark_wrapped(obj: Any) -> Any:
    try:
        set_instance_attr(obj, _WRAPPED_FLAG, True)
    except Exception:
        pass
    return obj


def is_wrapped(obj: Any) -> bool:
    return bool(getattr(obj, _WRAPPED_FLAG, False))


def wrap_sync_callable(
    fn: Callable[..., _T],
    bridge: AdapterBridge,
    *,
    tool_name: Optional[str] = None,
) -> Callable[..., _T]:
    """Wrap a plain function so each call is gated and recorded."""
    name = tool_name or getattr(fn, "__name__", "tool")
    bridge.report_wrapped_tools([str(name)], adapter_name=getattr(bridge, "adapter_name", "callable"))

    @functools.wraps(fn)
    def _wrapped(*args: Any, **kwargs: Any) -> _T:
        payload: Any = kwargs if kwargs else (args[0] if len(args) == 1 else list(args))
        return invoke_gated(bridge, str(name), payload, lambda: fn(*args, **kwargs))

    return mark_wrapped(_wrapped)
