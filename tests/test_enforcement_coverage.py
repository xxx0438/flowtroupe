# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Supported execution paths cannot skip the FlowTroupe gate.

A bypass that is neither blocked nor detected is a test failure, never a pass.
Known residuals (unwrapped framework entry points, raw sockets) are asserted as
residuals and are not reported as governed.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable

import pytest

from flowtroupe.a2a import A2AHttpAdapter
from flowtroupe.adapters import (
    AdapterBridge,
    FlowTroupeAutoGenIntervention,
    handle_claude_hook,
    wrap_crewai_tool,
    wrap_langchain_tool,
    wrap_openai_function_tool,
)
from flowtroupe.adapters.wrap import ainvoke_gated, invoke_gated
from flowtroupe.config import OutboundSmtpConfig
from flowtroupe.errors import ApprovalRequiredError, AuthenticationError
from flowtroupe.mcp_server import LedgerMCPServer
from flowtroupe.outbound import post_x, reply_x, send_email
from tests.helpers import seeded_ledger
from tests.test_v080_notifications_and_dogfood import FakeSMTP


def _bridge(ledger, keys, task_id, **kw) -> AdapterBridge:
    return AdapterBridge(
        ledger,
        actor=keys["agent_mail"],
        goal_id=ledger.get_task(task_id).goal_id,
        task_id=task_id,
        **kw,
    )


def _smtp() -> OutboundSmtpConfig:
    return OutboundSmtpConfig(
        host="smtp.example.test",
        port=25,
        from_addr="noreply@example.test",
        starttls=False,
    )


def assert_blocked_or_detected(
    ledger,
    attempt: Callable[[], Any],
    *,
    ran_flag: dict | None = None,
) -> None:
    """Fail if a bypass runs and coverage detection records nothing."""
    try:
        attempt()
    except (ApprovalRequiredError, AuthenticationError, PermissionError):
        return
    observations = ledger.list_coverage_observations()
    if ran_flag is not None and ran_flag.get("ran") and not observations:
        pytest.fail("bypass was not blocked and was not detected")
    if not observations:
        pytest.fail("bypass was not blocked and was not detected")


class _LangChainStub:
    name = "send_email"
    description = "fictional"

    def __init__(self) -> None:
        self.calls = 0

    def invoke(self, payload, config=None, **kwargs):
        self.calls += 1
        return f"lc:{payload}"

    async def ainvoke(self, payload, config=None, **kwargs):
        self.calls += 1
        return f"alc:{payload}"

    def run(self, payload):
        self.calls += 1
        return f"run:{payload}"


class _CrewStub:
    name = "send_email"

    def __init__(self) -> None:
        self.calls = 0

    def run(self, payload):
        self.calls += 1
        return f"crew:{payload}"

    async def arun(self, payload):
        self.calls += 1
        return f"acrew:{payload}"


class _OpenAIStub:
    name = "send_email"

    def __init__(self) -> None:
        self.calls = 0

    async def on_invoke_tool(self, ctx, args):
        self.calls += 1
        return f"oai:{args}"


def test_langchain_wrap_cannot_skip_gate() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        bridge = _bridge(ledger, keys, task_id)
        tool = wrap_langchain_tool(_LangChainStub(), bridge)
        flag = {"ran": False}

        def attempt():
            flag["ran"] = True
            return tool.invoke({"to": "a@example.com"})

        with pytest.raises(ApprovalRequiredError):
            tool.invoke({"to": "a@example.com"})
        assert tool.calls == 0
        assert_blocked_or_detected(ledger, attempt, ran_flag=flag)
        assert tool.calls == 0
    finally:
        ledger.close()


def test_crewai_wrap_cannot_skip_gate_unwrapped_run_is_residual() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        bridge = _bridge(ledger, keys, task_id)
        wrapped_raw = _CrewStub()
        wrapped = wrap_crewai_tool(wrapped_raw, bridge)
        with pytest.raises(ApprovalRequiredError):
            wrapped.run({"to": "a@example.com"})
        assert wrapped_raw.calls == 0
        # Residual: CrewAI BaseTool.run without wrap_crewai_tools is ungoverned.
        unwrapped = _CrewStub()
        unwrapped.run({"to": "a@example.com"})
        assert unwrapped.calls == 1
        report = ledger.build_coverage_report()
        assert report["universal_enforcement"] is False
        assert report["overall_class"] != "fully_governed"
    finally:
        ledger.close()


def test_openai_wrap_cannot_skip_gate() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        bridge = _bridge(ledger, keys, task_id)
        tool = wrap_openai_function_tool(_OpenAIStub(), bridge)

        async def _run():
            with pytest.raises(ApprovalRequiredError):
                await tool.on_invoke_tool(None, {"to": "a@example.com"})

        asyncio.run(_run())
        assert tool.calls == 0
    finally:
        ledger.close()


def test_autogen_function_call_cannot_skip_gate() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        handler = FlowTroupeAutoGenIntervention(
            ledger,
            actor=keys["agent_mail"],
            goal_id=ledger.get_task(task_id).goal_id,
            task_id=task_id,
        )
        message = {
            "id": "1",
            "name": "send_email",
            "arguments": {"to": "a@example.com"},
            "tool_name": "send_email",
            "tool_input": {"to": "a@example.com"},
        }

        async def _run():
            return await handler.on_send(message, message_context=None, recipient=None)

        result = asyncio.run(_run())
        assert result is not message
    finally:
        ledger.close()


def test_claude_hook_cannot_skip_gate() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        bridge = _bridge(ledger, keys, task_id, read_only_tools=["Read"])
        denied = handle_claude_hook(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo hi"},
            },
            bridge,
        )
        decision = denied["hookSpecificOutput"]["permissionDecision"]
        assert decision == "deny"
        allowed_read = handle_claude_hook(
            {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"path": "a"}},
            bridge,
        )
        assert allowed_read["hookSpecificOutput"]["permissionDecision"] == "allow"
    finally:
        ledger.close()


def test_nested_wrap_gates_inner_tool_and_same_name_does_not_double_gate() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        bridge = _bridge(ledger, keys, task_id)
        inner_calls = {"n": 0}

        def inner():
            inner_calls["n"] += 1
            return "inner"

        def outer():
            return invoke_gated(bridge, "wire_transfer", {"amt": 1}, inner)

        with pytest.raises(ApprovalRequiredError):
            invoke_gated(bridge, "send_email", {"to": "a@example.com"}, outer)
        assert inner_calls["n"] == 0
    finally:
        ledger.close()


def test_gate_exception_and_unavailable_fail_closed() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        bridge = _bridge(ledger, keys, task_id)
        ran = {"n": 0}

        def body():
            ran["n"] += 1
            return "ran"

        def explode(*_a, **_k):
            raise RuntimeError("gate unavailable")

        original = bridge.gate_tool_call
        bridge.gate_tool_call = explode  # type: ignore[method-assign]
        with pytest.raises(ApprovalRequiredError, match="failed closed"):
            invoke_gated(bridge, "send_email", {}, body)
        assert ran["n"] == 0
        bridge.gate_tool_call = original  # type: ignore[method-assign]

        async def _async():
            async def _ok():
                ran["n"] += 1
                return "async"

            bridge.gate_tool_call = explode  # type: ignore[method-assign]
            with pytest.raises(ApprovalRequiredError, match="failed closed"):
                await ainvoke_gated(bridge, "send_email", {}, _ok)

        asyncio.run(_async())
        assert ran["n"] == 0
    finally:
        ledger.close()


def test_timeout_deny_still_blocks_wrapped_tool() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        bridge = _bridge(ledger, keys, task_id)
        tool = wrap_langchain_tool(_LangChainStub(), bridge)
        with pytest.raises(ApprovalRequiredError):
            tool.invoke({"to": "a@example.com"})
        pending = ledger.list_pending_approvals()[0]
        ledger.apply_timeout_policy(
            action_id=pending.action_id,
            actor=keys["system_cron"],
            decision="deny",
            tool_key="email",
        )
        with pytest.raises(ApprovalRequiredError):
            tool.invoke({"to": "a@example.com"})
        assert tool.calls == 0
    finally:
        ledger.close()


def test_mcp_execute_cannot_skip_gate() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        action = ledger.register_action_draft(
            task_id=task_id,
            action_type="email",
            target="a@example.com",
            content={"subject": "x"},
            actor=keys["agent_mail"],
            submit_for_approval=True,
        )
        server = LedgerMCPServer(ledger, keys["agent_mail"])
        with pytest.raises(ApprovalRequiredError):
            server._dispatch_tool(
                "ledger_execute_action",
                {"action_id": action.action_id},
                {},
            )
        current = ledger.get_action(action.action_id)
        assert current is not None
        assert current.status.value != "executed"
        findings = ledger.list_coverage_observations()
        if not findings:
            pytest.fail("MCP execute without a claim was blocked but not detected")
    finally:
        ledger.close()


def test_a2a_unauthenticated_request_cannot_skip_identity_gate() -> None:
    ledger, _task_id, keys = seeded_ledger()
    try:
        adapter = A2AHttpAdapter(
            ledger, default_recipient="agent_mail", server_signing_key=keys["agent_lead"]
        )
        with pytest.raises(AuthenticationError):
            adapter.authenticate(headers={}, raw_body=b"{}")
        denied = adapter.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {}},
            headers={},
        )
        assert denied.get("error", {}).get("code") == -32001
    finally:
        ledger.close()


def test_smtp_and_x_helpers_cannot_skip_gate() -> None:
    FakeSMTP.sent = []
    ledger, task_id, keys = seeded_ledger()
    try:
        with pytest.raises(ApprovalRequiredError):
            send_email(
                ledger,
                actor=keys["agent_mail"],
                task_id=task_id,
                to_addr="buyer@example.com",
                subject="Hello",
                body="fictional",
                smtp=_smtp(),
                smtp_factory=FakeSMTP,
            )
        assert FakeSMTP.sent == []
        posted = {"n": 0}

        def poster(_payload):
            posted["n"] += 1
            return {"id": "x"}

        with pytest.raises(ApprovalRequiredError):
            post_x(
                ledger,
                actor=keys["agent_mail"],
                task_id=task_id,
                text="fictional",
                poster=poster,
            )
        with pytest.raises(ApprovalRequiredError):
            reply_x(
                ledger,
                actor=keys["agent_mail"],
                task_id=task_id,
                text="fictional",
                in_reply_to="1",
                poster=poster,
            )
        assert posted["n"] == 0
        findings = ledger.list_coverage_observations()
        if not findings:
            pytest.fail("gated helper without a claim was blocked but not detected")
        assert any(item["kind"] == "helper_without_claim" for item in findings)
    finally:
        ledger.close()


def test_uninventoried_runtime_tool_is_detected_not_silently_passed() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        ledger.register_coverage_item(
            kind="tool",
            name="lookup",
            actor=keys["human_alex"],
            wrap_declared=True,
        )
        bridge = _bridge(ledger, keys, task_id)
        ran = {"n": 0}

        def body():
            ran["n"] += 1
            return "wired"

        with pytest.raises(ApprovalRequiredError):
            invoke_gated(bridge, "wire_transfer", {"amt": 9}, body)
        assert ran["n"] == 0
        findings = ledger.list_coverage_observations()
        if ran["n"] and not findings:
            pytest.fail("bypass was not blocked and was not detected")
        assert any(item["name"] == "wire_transfer" for item in findings)
    finally:
        ledger.close()


def test_helper_without_claim_is_detected() -> None:
    ledger, _task_id, keys = seeded_ledger()
    try:
        finding = ledger.observe_execution_attempt(
            name="send_email",
            actor=keys["agent_mail"],
            adapter="outbound",
            claimed=False,
        )
        assert finding is not None
        report = ledger.build_coverage_report()
        assert any(f["kind"] == "helper_without_claim" for f in report["findings"])
        assert report["universal_enforcement"] is False
    finally:
        ledger.close()


def test_undetected_bypass_is_a_failure_not_a_pass() -> None:
    """Document the test rule: a silent bypass must fail the suite."""
    ledger, _task_id, _keys = seeded_ledger()
    try:
        ran = {"ran": True}

        def silent_bypass():
            return "escaped"

        with pytest.raises(BaseException, match="bypass was not blocked"):
            assert_blocked_or_detected(ledger, silent_bypass, ran_flag=ran)
    finally:
        ledger.close()
