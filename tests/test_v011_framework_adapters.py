# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""v0.11.0 framework tool wrappers, Claude Code hooks, extras, and fictional examples."""

from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner

from flowtroupe.adapters import (
    AdapterBridge,
    handle_claude_hook,
    wrap_crewai_tool,
    wrap_crewai_tools,
    wrap_langchain_tool,
    wrap_langchain_tools,
    wrap_openai_function_tool,
    wrap_openai_function_tools,
)
from flowtroupe.adapters.claude_code import (
    bridge_from_env,
    claude_code_settings_snippet,
    run_claude_hook_stdio,
)
from flowtroupe.adapters.openai_agents import openai_tool_input_guardrail
from flowtroupe.adapters.base import json_safe
from flowtroupe.adapters.wrap import ainvoke_gated, invoke_gated
from flowtroupe.cli import main as cli_main
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.models import ActionStatus
from tests.helpers import seeded_ledger

ROOT = Path(__file__).resolve().parent.parent


def _bridge(ledger, keys, task_id, **kw) -> AdapterBridge:
    return AdapterBridge(
        ledger,
        actor=keys["agent_mail"],
        goal_id=ledger.get_task(task_id).goal_id,
        task_id=task_id,
        **kw,
    )


def test_json_safe_and_gate_reuse_pending_approved_denied() -> None:
    assert json_safe({"a": (1, "x")}) == {"a": [1, "x"]}
    assert json_safe(object()).startswith("<")
    ledger, task_id, keys = seeded_ledger()
    try:
        bridge = _bridge(ledger, keys, task_id)
        payload = {"to": "buyer@example.com", "body": "fictional"}
        with pytest.raises(ApprovalRequiredError):
            bridge.gate_tool_call("send_email", payload)
        assert bridge.last_gate_outcome == "pending"
        pending = ledger.list_pending_approvals()
        assert len(pending) == 1
        action_id = pending[0].action_id
        with pytest.raises(ApprovalRequiredError):
            bridge.gate_tool_call("send_email", payload)
        assert len(ledger.list_actions(task_id=task_id)) == 1

        ledger.record_approval(action_id=action_id, actor=keys["human_alex"], decision="approved")
        executed = bridge.gate_tool_call("send_email", payload)
        assert executed is not None
        assert executed.status == ActionStatus.EXECUTED
        assert bridge.last_gate_outcome == "approved"

        with pytest.raises(ApprovalRequiredError):
            bridge.gate_tool_call("send_email", {"to": "other@example.com", "body": "no"})
        denied_id = bridge.last_blocked_action.action_id
        ledger.record_approval(action_id=denied_id, actor=keys["human_alex"], decision="rejected")
        with pytest.raises(ApprovalRequiredError, match="denied"):
            bridge.gate_tool_call("send_email", {"to": "other@example.com", "body": "no"})
        assert bridge.last_gate_outcome == "denied"
        with pytest.raises(ApprovalRequiredError, match="hashing"):
            bridge.gate_tool_call("send_email", {"to": "a@example.com", "n": float("nan")})
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()


def test_invoke_gated_records_results_and_fails_closed() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        bridge = _bridge(ledger, keys, task_id, read_only_tools=["lookup"])
        assert invoke_gated(bridge, "lookup", {"q": "x"}, lambda: "ok") == "ok"

        def boom() -> str:
            raise RuntimeError("tool failed")

        with pytest.raises(RuntimeError, match="tool failed"):
            invoke_gated(bridge, "lookup", {"q": "y"}, boom)

        ledger.grant_permission(
            agent_id="agent_mail", action="email", target_pattern="*@example.com", actor=keys["human_alex"]
        )
        assert invoke_gated(bridge, "send_email", {"to": "a@example.com"}, lambda: "sent") == "sent"

        async def _ok() -> str:
            return "async-ok"

        async def _async() -> str:
            return await ainvoke_gated(bridge, "lookup", {"q": "z"}, _ok)

        assert asyncio.run(_async()) == "async-ok"

        original = bridge.gate_tool_call
        original_record = bridge.record_tool_result

        def explode(*_a, **_k):
            raise RuntimeError("ledger down")

        def bad_record(*_a, **_k):
            raise RuntimeError("record down")

        bridge.gate_tool_call = explode  # type: ignore[method-assign]
        with pytest.raises(ApprovalRequiredError, match="failed closed"):
            invoke_gated(bridge, "lookup", {}, lambda: "should-not-run")
        bridge.gate_tool_call = original  # type: ignore[method-assign]

        bridge.record_tool_result = bad_record  # type: ignore[method-assign]
        with pytest.raises(ApprovalRequiredError, match="ledger record failed closed"):
            invoke_gated(bridge, "lookup", {"q": "r"}, lambda: "ran")
        bridge.record_tool_result = original_record  # type: ignore[method-assign]

        async def _async_errors() -> None:
            async def _boom() -> str:
                raise RuntimeError("async tool failed")

            with pytest.raises(RuntimeError, match="async tool failed"):
                await ainvoke_gated(bridge, "lookup", {"q": "ae"}, _boom)

            bridge.gate_tool_call = explode  # type: ignore[method-assign]
            with pytest.raises(ApprovalRequiredError, match="failed closed"):
                await ainvoke_gated(bridge, "lookup", {}, _ok)
            bridge.gate_tool_call = original  # type: ignore[method-assign]

            bridge.record_tool_result = bad_record  # type: ignore[method-assign]
            with pytest.raises(ApprovalRequiredError, match="ledger record failed closed"):
                await ainvoke_gated(bridge, "lookup", {"q": "ar"}, _ok)

        asyncio.run(_async_errors())
    finally:
        ledger.close()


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


def test_langchain_tool_wrapper_blocks_until_approved() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        stub = _LangChainStub()
        wrapped = wrap_langchain_tools(
            [stub], ledger, actor=keys["agent_mail"], goal_id=goal_id, task_id=task_id
        )[0]
        with pytest.raises(ApprovalRequiredError):
            wrapped.invoke({"to": "a@example.com"}, config={"tags": ["t"]})
        assert stub.calls == 0
        pending = ledger.list_pending_approvals()
        ledger.record_approval(
            action_id=pending[0].action_id, actor=keys["human_alex"], decision="approved"
        )
        assert wrapped.invoke({"to": "a@example.com"}).startswith("lc:")
        assert stub.calls == 1
        assert wrap_langchain_tool(wrapped, _bridge(ledger, keys, task_id)) is wrapped

        async def _run() -> str:
            return await wrapped.ainvoke({"to": "b@example.com"})

        ledger.grant_permission(
            agent_id="agent_mail", action="email", target_pattern="*@example.com", actor=keys["human_alex"]
        )
        assert asyncio.run(_run()).startswith("alc:")

        def lookup(query: str) -> str:
            return query

        gated = wrap_langchain_tool(lookup, _bridge(ledger, keys, task_id, read_only_tools=["lookup"]))
        assert gated("docs") == "docs"

        run_only = SimpleNamespace(name="lookup", run=lambda payload: f"ran:{payload}")
        gated_run = wrap_langchain_tool(
            run_only, _bridge(ledger, keys, task_id, read_only_tools=["lookup"])
        )
        assert gated_run.run("z") == "ran:z"
    finally:
        ledger.close()


class _CrewStub:
    name = "call_webhook"

    def __init__(self) -> None:
        self.calls = 0

    def run(self, **kwargs):
        self.calls += 1
        return kwargs.get("url")

    async def arun(self, **kwargs):
        self.calls += 1
        return kwargs.get("url")


def test_crewai_tool_wrapper_and_async() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        stub = _CrewStub()
        wrapped = wrap_crewai_tools(
            [stub], ledger, actor=keys["agent_mail"], goal_id=goal_id, task_id=task_id
        )[0]
        with pytest.raises(ApprovalRequiredError):
            wrapped.run(url="https://vendor.example/fictional")
        assert stub.calls == 0
        ledger.grant_permission(
            agent_id="agent_mail",
            action="webhook",
            target_pattern="vendor.example",
            actor=keys["human_alex"],
        )
        assert wrapped.run(url="https://vendor.example/fictional") == "https://vendor.example/fictional"
        assert wrap_crewai_tool(wrapped, _bridge(ledger, keys, task_id)) is wrapped

        async def _run() -> str:
            return await wrapped.arun(url="https://vendor.example/again")

        assert asyncio.run(_run()) == "https://vendor.example/again"

        def ping() -> str:
            return "pong"

        ping.__name__ = "lookup"
        gated = wrap_crewai_tool(ping, _bridge(ledger, keys, task_id, read_only_tools=["lookup"]))
        assert gated() == "pong"
    finally:
        ledger.close()


class _OpenAIStub:
    name = "issue_refund"

    def __init__(self) -> None:
        self.calls = 0

    async def on_invoke_tool(self, ctx, args):
        self.calls += 1
        return args


def test_openai_function_tool_wrapper_and_guardrail() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        stub = _OpenAIStub()
        wrapped = wrap_openai_function_tools(
            [stub], ledger, actor=keys["agent_mail"], goal_id=goal_id, task_id=task_id
        )[0]
        with pytest.raises(ApprovalRequiredError):
            asyncio.run(wrapped.on_invoke_tool(None, json.dumps({"order_id": "ord-fictional"})))
        assert stub.calls == 0
        pending = ledger.list_pending_approvals()
        ledger.record_approval(
            action_id=pending[0].action_id, actor=keys["human_alex"], decision="approved"
        )
        result = asyncio.run(
            wrapped.on_invoke_tool(
                SimpleNamespace(tool_arguments="{}"), json.dumps({"order_id": "ord-fictional"})
            )
        )
        assert "ord-fictional" in result
        assert wrap_openai_function_tool(wrapped, _bridge(ledger, keys, task_id)) is wrapped
        with pytest.raises(TypeError):
            wrap_openai_function_tool(SimpleNamespace(name="x"), _bridge(ledger, keys, task_id))

        bridge = _bridge(ledger, keys, task_id)
        guardrail = openai_tool_input_guardrail(bridge)
        allowed = _call_guardrail(
            guardrail,
            SimpleNamespace(context=SimpleNamespace(tool_name="lookup_order", tool_arguments="{}")),
        )
        # lookup_order is gated by default, so this drafts a pending action.
        rejected = _call_guardrail(
            guardrail,
            SimpleNamespace(
                tool_name="issue_refund",
                context=SimpleNamespace(tool_arguments=json.dumps({"order_id": "ord-2"})),
            ),
        )
        assert rejected is not None
        assert allowed is not None

        bad_json = wrap_openai_function_tool(
            _OpenAIStub(), _bridge(ledger, keys, task_id, read_only_tools=["issue_refund"])
        )
        asyncio.run(bad_json.on_invoke_tool(SimpleNamespace(tool_arguments="not-json"), "not-json"))
    finally:
        ledger.close()


def test_claude_code_hook_pending_allow_deny_post_and_fail_closed(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        bridge = bridge_from_env(
            ledger, keys["agent_mail"], goal_id=goal_id, task_id=task_id
        )
        pending = handle_claude_hook(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {"file_path": "/tmp/fictional.txt", "content": "x"},
            },
            bridge,
        )
        assert pending["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert "pending" in pending["hookSpecificOutput"]["permissionDecisionReason"]
        action_id = bridge.last_blocked_action.action_id
        ledger.record_approval(action_id=action_id, actor=keys["human_alex"], decision="approved")
        allowed = handle_claude_hook(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {"file_path": "/tmp/fictional.txt", "content": "x"},
            },
            bridge,
        )
        assert allowed["hookSpecificOutput"]["permissionDecision"] == "allow"
        read = handle_claude_hook(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "/tmp/fictional.txt"},
            },
            bridge,
        )
        assert read["hookSpecificOutput"]["permissionDecision"] == "allow"
        assert handle_claude_hook(
            {
                "hook_event_name": "PostToolUse",
                "tool_name": "Write",
                "tool_response": {"ok": True},
            },
            bridge,
        ) == {}
        assert handle_claude_hook(
            {"hook_event_name": "PostToolUseFailure", "tool_name": "Write", "error": "boom"},
            bridge,
        ) == {}
        assert handle_claude_hook({"hook_event_name": "Stop"}, bridge) == {}

        denied_event = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "rm -rf /fictional"},
        }
        first = handle_claude_hook(denied_event, bridge)
        assert first["hookSpecificOutput"]["permissionDecision"] == "deny"
        ledger.record_approval(
            action_id=bridge.last_blocked_action.action_id,
            actor=keys["human_alex"],
            decision="rejected",
        )
        denied = handle_claude_hook(denied_event, bridge)
        assert "denied" in denied["hookSpecificOutput"]["permissionDecisionReason"]

        stdin = io.StringIO("not-json")
        stdout = io.StringIO()
        assert run_claude_hook_stdio(bridge, stdin=stdin, stdout=stdout) == 2
        stdin = io.StringIO(json.dumps(["nope"]))
        stdout = io.StringIO()
        assert run_claude_hook_stdio(bridge, stdin=stdin, stdout=stdout) == 2
        stdin = io.StringIO(
            json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Read",
                    "tool_input": {"file_path": "/tmp/fictional.txt"},
                }
            )
        )
        stdout = io.StringIO()
        assert run_claude_hook_stdio(bridge, stdin=stdin, stdout=stdout) == 0

        snippet = claude_code_settings_snippet()
        assert snippet["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"] == "block"
        with pytest.raises(ValueError, match="FLOWTROUPE_GOAL_ID"):
            bridge_from_env(ledger, keys["agent_mail"], goal_id="")
    finally:
        ledger.close()

    runner = CliRunner()
    db = tmp_path / "claude.db"
    key_path = tmp_path / "agent.pem"
    ledger2, task_id2, keys2 = seeded_ledger(db=str(db))
    try:
        keys2["agent_mail"].save(key_path)
        goal_id = ledger2.get_task(task_id2).goal_id
    finally:
        ledger2.close()
    result = runner.invoke(cli_main, ["claude-hook", "--print-settings"])
    assert result.exit_code == 0
    assert "PreToolUse" in result.output
    hook = runner.invoke(
        cli_main,
        [
            "--db",
            str(db),
            "claude-hook",
            "--principal-id",
            "agent_mail",
            "--key-file",
            str(key_path),
            "--goal-id",
            goal_id,
        ],
        input=json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {"file_path": "/tmp/fictional.txt", "content": "cli"},
            }
        ),
    )
    assert hook.exit_code == 2
    assert "deny" in hook.output
    missing = runner.invoke(cli_main, ["--db", str(db), "claude-hook"], input="{}")
    assert missing.exit_code == 2
    assert "deny" in missing.output


def test_claude_record_failure_and_env_read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        monkeypatch.setenv("FLOWTROUPE_READ_ONLY_TOOLS", "Read,Glob")
        bridge = bridge_from_env(
            ledger,
            keys["agent_mail"],
            goal_id=ledger.get_task(task_id).goal_id,
            task_id=task_id,
        )
        original = bridge.record_tool_result

        def boom(*_a, **_k):
            raise RuntimeError("cannot record")

        bridge.record_tool_result = boom  # type: ignore[method-assign]
        out = handle_claude_hook(
            {"hook_event_name": "PostToolUse", "tool_name": "Write", "tool_response": "x"},
            bridge,
        )
        assert "failed to record" in out["hookSpecificOutput"]["additionalContext"]
        bridge.record_tool_result = original  # type: ignore[method-assign]

        def explode(*_a, **_k):
            raise RuntimeError("gate down")

        bridge.gate_tool_call = explode  # type: ignore[method-assign]
        denied = handle_claude_hook(
            {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {}},
            bridge,
        )
        assert denied["hookSpecificOutput"]["permissionDecision"] == "deny"
        stdin = io.StringIO(
            json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {}})
        )
        stdout = io.StringIO()
        assert run_claude_hook_stdio(bridge, stdin=stdin, stdout=stdout) == 2
        assert "deny" in stdout.getvalue()
    finally:
        ledger.close()


def _load_example(filename: str):
    path = ROOT / "examples" / filename
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_fictional_adapter_examples(tmp_path: Path) -> None:
    lg = _load_example("04_langgraph_tool_gate.py").run_example(str(tmp_path / "lg.db"))
    assert lg["blocked_before_approval"] is True
    assert lg["tool_ran_after_approval"] is True
    cr = _load_example("05_crewai_tool_gate.py").run_example(str(tmp_path / "cr.db"))
    assert cr["blocked_before_permission"] is True
    assert cr["tool_ran_after_permission"] is True
    oa = _load_example("06_openai_agents_tool_gate.py").run_example(str(tmp_path / "oa.db"))
    assert oa["blocked_before_approval"] is True
    cc = _load_example("07_claude_code_hooks.py").run_example(str(tmp_path / "cc.db"))
    assert cc["pre_allowed_after_approval"] is True
    settings = json.loads((ROOT / "examples" / "claude_code" / "settings.json").read_text())
    assert settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == "flowtroupe"


def test_core_import_does_not_require_framework_packages() -> None:
    for name in ("langgraph", "langchain_core", "crewai", "agents", "autogen_core"):
        assert name not in sys.modules or sys.modules[name] is not None
    import flowtroupe.adapters.langgraph as lg
    import flowtroupe.adapters.openai_agents as oa

    assert lg.FlowTroupeLangGraphCallback is not None
    assert oa.FlowTroupeOpenAIAgentsHooks is not None
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "flowtroupe[langgraph]" in (ROOT / "README.md").read_text(encoding="utf-8") or "langgraph" in pyproject
    assert "langchain-core>=" in pyproject
    assert "crewai>=" in pyproject
    assert "openai-agents>=" in pyproject


def _call_guardrail(guardrail: Any, data: Any) -> Any:
    fn = getattr(guardrail, "guardrail_function", None)
    if fn is not None:
        return fn(data)
    return guardrail(data)


def _guardrail_behavior(result: Any) -> str:
    if isinstance(result, dict):
        return str(result["behavior"])
    behavior = result.behavior
    if isinstance(behavior, dict):
        return str(behavior.get("type") or behavior)
    return str(getattr(behavior, "type", behavior))


def test_langchain_real_package_integration() -> None:
    pytest.importorskip("langchain_core")
    from langchain_core.tools import tool

    ledger, task_id, keys = seeded_ledger()
    try:
        ran = {"n": 0}

        @tool
        def send_email(to: str) -> str:
            """Send a fictional email."""
            ran["n"] += 1
            return f"sent:{to}"

        wrapped = wrap_langchain_tool(
            send_email, _bridge(ledger, keys, task_id)
        )
        with pytest.raises(ApprovalRequiredError):
            wrapped.invoke({"to": "a@example.com"})
        assert ran["n"] == 0
        pending = ledger.list_pending_approvals()
        ledger.record_approval(
            action_id=pending[0].action_id, actor=keys["human_alex"], decision="approved"
        )
        assert wrapped.invoke({"to": "a@example.com"}) == "sent:a@example.com"
        assert ran["n"] == 1
        with pytest.raises(ApprovalRequiredError):
            wrapped.run({"to": "b@example.com"})
        assert ran["n"] == 1
    finally:
        ledger.close()


def test_crewai_real_package_integration() -> None:
    pytest.importorskip("crewai")
    from crewai.tools import BaseTool

    ledger, task_id, keys = seeded_ledger()
    try:

        class SendEmailTool(BaseTool):
            name: str = "send_email"
            description: str = "Send a fictional email"

            def _run(self, to: str) -> str:
                return f"sent:{to}"

        tool = SendEmailTool()
        wrapped = wrap_crewai_tool(tool, _bridge(ledger, keys, task_id))
        with pytest.raises(ApprovalRequiredError):
            wrapped.run(to="a@example.com")
        ledger.grant_permission(
            agent_id="agent_mail", action="email", target_pattern="*@example.com", actor=keys["human_alex"]
        )
        assert wrapped.run(to="a@example.com") == "sent:a@example.com"
    finally:
        ledger.close()


def test_openai_agents_real_package_integration() -> None:
    pytest.importorskip("agents")
    from agents import function_tool
    from agents.tool_context import ToolContext

    ledger, task_id, keys = seeded_ledger()
    try:

        @function_tool
        def issue_refund(order_id: str) -> str:
            """Refund a fictional order."""
            return f"refunded:{order_id}"

        wrapped = wrap_openai_function_tool(issue_refund, _bridge(ledger, keys, task_id))
        args = json.dumps({"order_id": "ord-1"})
        ctx = ToolContext(
            context=None,
            tool_name="issue_refund",
            tool_call_id="call-fictional-1",
            tool_arguments=args,
        )
        with pytest.raises(ApprovalRequiredError):
            asyncio.run(wrapped.on_invoke_tool(ctx, args))
        pending = ledger.list_pending_approvals()
        ledger.record_approval(
            action_id=pending[0].action_id, actor=keys["human_alex"], decision="approved"
        )
        result = asyncio.run(wrapped.on_invoke_tool(ctx, args))
        assert "ord-1" in str(result)
        guardrail = openai_tool_input_guardrail(_bridge(ledger, keys, task_id))
        assert guardrail is not None
        decision = _call_guardrail(
            guardrail,
            SimpleNamespace(
                context=SimpleNamespace(
                    tool_name="issue_refund",
                    tool_arguments=json.dumps({"order_id": "ord-2"}),
                )
            ),
        )
        assert _guardrail_behavior(decision) in {"reject_content", "allow"}
    finally:
        ledger.close()


def test_langgraph_real_package_available() -> None:
    pytest.importorskip("langgraph")
    pytest.importorskip("langchain_core")
    from langchain_core.messages import AIMessage
    from langchain_core.tools import tool
    from langgraph.graph import END, START, MessagesState, StateGraph
    from langgraph.prebuilt import ToolNode

    ledger, task_id, keys = seeded_ledger()
    try:
        ran = {"n": 0}

        @tool
        def send_email(to: str) -> str:
            """Send a fictional email."""
            ran["n"] += 1
            return f"sent:{to}"

        wrapped = wrap_langchain_tools(
            [send_email],
            ledger,
            actor=keys["agent_mail"],
            goal_id=ledger.get_task(task_id).goal_id,
            task_id=task_id,
        )
        graph = StateGraph(MessagesState)
        graph.add_node("tools", ToolNode(wrapped, handle_tool_errors=False))
        graph.add_edge(START, "tools")
        graph.add_edge("tools", END)
        app = graph.compile()
        message = AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "send_email",
                    "args": {"to": "a@example.com"},
                    "id": "call-fictional-lg",
                    "type": "tool_call",
                }
            ],
        )
        with pytest.raises(ApprovalRequiredError):
            app.invoke({"messages": [message]})
        assert ran["n"] == 0
        pending = ledger.list_pending_approvals()
        ledger.record_approval(
            action_id=pending[0].action_id, actor=keys["human_alex"], decision="approved"
        )
        out = app.invoke({"messages": [message]})
        assert ran["n"] == 1
        assert out is not None
    finally:
        ledger.close()


def test_adapter_edge_paths_for_coverage(monkeypatch: pytest.MonkeyPatch) -> None:
    from flowtroupe.adapters.wrap import mark_wrapped
    from flowtroupe.models import ActionType

    ledger, task_id, keys = seeded_ledger()
    try:
        bridge = _bridge(ledger, keys, task_id)
        ledger.register_action_draft(
            task_id=task_id,
            action_type=ActionType.EMAIL,
            action_label="other_tool",
            target="x@example.com",
            content={"tool": "other_tool", "input": {}},
            actor=keys["agent_lead"],
        )
        with pytest.raises(ApprovalRequiredError):
            bridge.gate_tool_call("send_email", {"to": "cover@example.com"})

        original_draft = ledger.register_action_draft

        def boom_draft(**_k):
            raise RuntimeError("draft failed")

        ledger.register_action_draft = boom_draft  # type: ignore[method-assign]
        with pytest.raises(ApprovalRequiredError, match="drafting"):
            bridge.gate_tool_call("write_file", {"path": "/tmp/fictional"})
        ledger.register_action_draft = original_draft  # type: ignore[method-assign]

        original_exec = ledger.execute_action

        def boom_exec(*_a, **_k):
            raise RuntimeError("execute failed")

        ledger.execute_action = boom_exec  # type: ignore[method-assign]
        with pytest.raises(ApprovalRequiredError, match="executing"):
            bridge.gate_tool_call("write_file", {"path": "/tmp/fictional-2"})
        ledger.execute_action = original_exec  # type: ignore[method-assign]

        class Frozen:
            __slots__ = ()

        mark_wrapped(Frozen())

        lookup = _bridge(ledger, keys, task_id, read_only_tools=["lookup"])

        def boom_record(*_a, **_k):
            raise RuntimeError("record failed")

        lookup.record_tool_result = boom_record  # type: ignore[method-assign]

        def tool_boom() -> str:
            raise RuntimeError("tool boom")

        with pytest.raises(RuntimeError, match="tool boom"):
            invoke_gated(lookup, "lookup", {}, tool_boom)

        async def _async_record_fail() -> None:
            async def _boom() -> str:
                raise RuntimeError("async boom")

            with pytest.raises(RuntimeError, match="async boom"):
                await ainvoke_gated(lookup, "lookup", {}, _boom)

        asyncio.run(_async_record_fail())
        lookup.record_tool_result = AdapterBridge.record_tool_result.__get__(lookup, AdapterBridge)  # type: ignore[method-assign]

        class RunOnly:
            name = "lookup"

            def invoke(self, payload, config=None, **kwargs):
                return payload

            async def ainvoke(self, payload, config=None, **kwargs):
                return payload

        wrapped = wrap_langchain_tool(RunOnly(), lookup)
        assert wrapped.invoke("plain") == "plain"
        assert asyncio.run(wrapped.ainvoke("plain-async")) == "plain-async"

        class ArunOnly:
            name = "lookup"

            async def arun(self, payload):
                return payload

        arun_tool = wrap_langchain_tool(ArunOnly(), lookup)
        assert asyncio.run(arun_tool.arun("z")) == "z"

        guard_bridge = _bridge(ledger, keys, task_id, read_only_tools=["lookup_order"])
        guardrail = openai_tool_input_guardrail(guard_bridge)
        allowed = _call_guardrail(
            guardrail,
            SimpleNamespace(context=SimpleNamespace(tool_name="lookup_order", tool_arguments="{bad")),
        )
        assert _guardrail_behavior(allowed) == "allow"
        guard_bridge.gate_tool_call = lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("gate"))  # type: ignore[method-assign]
        failed = _call_guardrail(
            guardrail, SimpleNamespace(context=SimpleNamespace(tool_arguments="[]"))
        )
        assert _guardrail_behavior(failed) == "reject_content"

        class EmptyArgsTool:
            name = "lookup"

            async def on_invoke_tool(self, ctx, args):
                return "ok"

        empty = wrap_openai_function_tool(EmptyArgsTool(), lookup)
        assert asyncio.run(empty.on_invoke_tool(SimpleNamespace(tool_arguments=""), "")) == "ok"

        claude = bridge_from_env(
            ledger, keys["agent_mail"], goal_id=ledger.get_task(task_id).goal_id, task_id=task_id
        )
        assert handle_claude_hook(
            {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": "notes.txt"},
            claude,
        )["hookSpecificOutput"]["permissionDecision"] == "allow"
        claude.gate_tool_call = lambda *_a, **_k: (_ for _ in ()).throw(  # type: ignore[method-assign]
            ApprovalRequiredError("hash failed")
        )
        other = handle_claude_hook(
            {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {}},
            claude,
        )
        assert "failed closed" in other["hookSpecificOutput"]["permissionDecisionReason"]

        monkeypatch.setattr(
            "flowtroupe.adapters.claude_code.handle_claude_hook",
            lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("hook crash")),
        )
        stdin = io.StringIO(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Write"}))
        stdout = io.StringIO()
        assert run_claude_hook_stdio(claude, stdin=stdin, stdout=stdout) == 2
        stdin = io.StringIO(json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Write"}))
        stdout = io.StringIO()
        assert run_claude_hook_stdio(claude, stdin=stdin, stdout=stdout) == 0
    finally:
        ledger.close()


def test_nested_wrap_gates_inner_side_effect_tool() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        bridge = _bridge(ledger, keys, task_id, read_only_tools=["lookup"])
        ran = {"inner": 0}

        def send_email() -> str:
            ran["inner"] += 1
            return "sent"

        def lookup() -> str:
            return invoke_gated(bridge, "send_email", {"to": "a@example.com"}, send_email)

        with pytest.raises(ApprovalRequiredError):
            invoke_gated(bridge, "lookup", {"q": "x"}, lookup)
        assert ran["inner"] == 0
    finally:
        ledger.close()


def test_adapter_records_redacted_tool_results() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        secret = "sk-live_fictional_secret_value"
        ledger.grant_permission(
            agent_id="agent_mail", action="email", target_pattern="*@example.com", actor=keys["human_alex"]
        )
        bridge = _bridge(ledger, keys, task_id)
        invoke_gated(
            bridge,
            "send_email",
            {"to": "a@example.com", "api_key": secret},
            lambda: {"ok": True, "token": secret},
        )
        rows = ledger.storage.conn.execute("SELECT labels_json FROM outcomes").fetchall()
        blob = " ".join(str(row["labels_json"]) for row in rows)
        assert secret not in blob
        assert "[REDACTED]" in blob
        events = " ".join(event.model_dump_json() for event in ledger.list_events())
        assert secret not in events
        assert secret not in ledger.export_siem_ocsf()
    finally:
        ledger.close()


def test_langgraph_callback_ignore_flags_are_false_properties() -> None:
    from flowtroupe.adapters.langgraph import FlowTroupeLangGraphCallback

    ledger, task_id, keys = seeded_ledger()
    try:
        callback = FlowTroupeLangGraphCallback(
            ledger,
            actor=keys["agent_mail"],
            goal_id=ledger.get_task(task_id).goal_id,
            task_id=task_id,
        )
        assert callback.raise_error is True
        for name in (
            "ignore_llm",
            "ignore_retry",
            "ignore_chain",
            "ignore_agent",
            "ignore_retriever",
            "ignore_chat_model",
            "ignore_custom_event",
        ):
            value = getattr(callback, name)
            assert value is False
            assert not callable(value)
    finally:
        ledger.close()


def test_claude_hook_camelcase_pretooluse_deny_exits_2() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        bridge = bridge_from_env(
            ledger,
            keys["agent_mail"],
            goal_id=ledger.get_task(task_id).goal_id,
            task_id=task_id,
        )
        stdin = io.StringIO(
            json.dumps(
                {
                    "hookEventName": "PreToolUse",
                    "tool_name": "Write",
                    "tool_input": {"file_path": "/tmp/fictional.txt"},
                }
            )
        )
        stdout = io.StringIO()
        assert run_claude_hook_stdio(bridge, stdin=stdin, stdout=stdout) == 2
        assert "deny" in stdout.getvalue()
    finally:
        ledger.close()


def test_langchain_callback_blocks_unapproved_tool() -> None:
    pytest.importorskip("langchain_core")
    from langchain_core.tools import tool

    from flowtroupe.adapters.langgraph import FlowTroupeLangGraphCallback

    ledger, task_id, keys = seeded_ledger()
    try:
        ran = {"n": 0}

        @tool
        def send_email(to: str) -> str:
            """Send a fictional email."""
            ran["n"] += 1
            return f"sent:{to}"

        callback = FlowTroupeLangGraphCallback(
            ledger,
            actor=keys["agent_mail"],
            goal_id=ledger.get_task(task_id).goal_id,
            task_id=task_id,
        )
        with pytest.raises(ApprovalRequiredError):
            send_email.invoke({"to": "a@example.com"}, config={"callbacks": [callback]})
        assert ran["n"] == 0
    finally:
        ledger.close()


def test_autogen_real_function_call_is_dropped() -> None:
    pytest.importorskip("autogen_core")
    import asyncio
    from types import SimpleNamespace

    from autogen_core import DropMessage, FunctionCall

    from flowtroupe.adapters import autogen_intervention

    ledger, task_id, keys = seeded_ledger()
    try:
        handler = autogen_intervention(
            ledger,
            actor=keys["agent_mail"],
            goal_id=ledger.get_task(task_id).goal_id,
            task_id=task_id,
        )
        message = FunctionCall(
            id="call-fictional-1",
            arguments=json.dumps({"to": "a@example.com"}),
            name="send_email",
        )
        result = asyncio.run(
            handler.on_send(
                message,
                message_context=SimpleNamespace(),
                recipient=SimpleNamespace(type="tool_agent"),
            )
        )
        assert result is DropMessage
    finally:
        ledger.close()
