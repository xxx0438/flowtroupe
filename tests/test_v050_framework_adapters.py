# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Unit tests for v0.5.0 one-line framework adapters (LangGraph, CrewAI, OpenAI Agents, AutoGen)."""

from __future__ import annotations

import asyncio
import sys
import types
from types import SimpleNamespace

import pytest

from flowtroupe.adapters import (
    AdapterBridge,
    FlowTroupeAutoGenIntervention,
    FlowTroupeCrewAIAdapter,
    FlowTroupeLangGraphCallback,
    FlowTroupeOpenAIAgentsHooks,
    attach_crewai,
    autogen_intervention,
    openai_agents_hooks,
    wrap_langgraph,
)
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.models import ActionStatus, ActionType
from tests.helpers import seeded_ledger


def test_adapter_bridge_gates_side_effects_and_leaves_humans_ungated() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        bridge = AdapterBridge(
            ledger,
            actor=keys["agent_mail"],
            goal_id=goal_id,
            task_id=task_id,
            taint_tool_outputs=True,
            read_only_tools=["search_docs"],
        )

        # Read-only tools record trusted provenance and do not taint by default.
        assert bridge.gate_tool_call("search_docs", {"query": "refund policy"}) is None
        bridge.record_tool_result("search_docs", "trusted lookup text")
        assert ledger.get_principal("agent_mail").tainted is False

        lookup = AdapterBridge(
            ledger,
            actor=keys["agent_mail"],
            goal_id=goal_id,
            task_id=task_id,
            untrusted_tools=["fetch_page"],
            read_only_tools=["fetch_page"],
        )
        lookup.record_tool_result("fetch_page", "untrusted doc text")
        assert ledger.get_principal("agent_mail").tainted is True

        # Side-effect tool without permission is blocked BEFORE execution
        with pytest.raises(ApprovalRequiredError):
            bridge.gate_tool_call("send_email", {"to": "buyer@example.com", "body": "hi"})
        assert len(bridge.blocked_actions) == 1

        # Grant permission (allowing tainted) -> succeeds
        ledger.grant_permission(
            agent_id="agent_mail",
            action="email",
            target_pattern="*@example.com",
            require_untainted=False,
            actor=keys["human_alex"],
        )
        executed = bridge.gate_tool_call("send_email", '{"to": "buyer@example.com", "body": "ok"}')
        assert executed is not None
        assert executed.status == ActionStatus.EXECUTED

        # Human actor is ungated
        human_bridge = AdapterBridge(ledger, actor=keys["human_alex"], goal_id=goal_id)
        human_act = human_bridge.gate_tool_call("issue_refund", {"order_id": "ord-999"})
        assert human_act is not None
        assert human_act.status == ActionStatus.EXECUTED
        assert human_bridge.current_task_id is not None

        # Custom sequence side_effect_tools + handoff
        custom_bridge = AdapterBridge(
            ledger,
            actor=keys["agent_mail"],
            goal_id=goal_id,
            task_id=task_id,
            side_effect_tools=["wire_transfer"],
        )
        assert custom_bridge.is_side_effect_tool("wire_transfer")
        assert custom_bridge.action_type_for_tool("wire_transfer") == ActionType.OTHER
        hof = custom_bridge.record_handoff(to_principal_id="agent_lead", title="escalate")
        assert hof.to_principal_id == "agent_lead"
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()


def test_langgraph_callback_steps_gating_and_errors() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        cb = wrap_langgraph(
            ledger,
            actor=keys["agent_mail"],
            goal_id=goal_id,
            task_id=task_id,
            untrusted_tools=["fetch_page"],
            read_only_tools=["fetch_page"],
        )
        assert isinstance(cb, FlowTroupeLangGraphCallback)
        cb.on_chain_start({"name": "triage_node"}, {"msg": "hi"}, run_id="r1")
        cb.on_tool_start({"name": "fetch_page"}, "https://example.com", run_id="t1")
        cb.on_tool_end("page body", run_id="t1")

        with pytest.raises(ApprovalRequiredError):
            cb.on_tool_start({"name": "send_email"}, '{"to": "a@example.com"}', run_id="t2")
        cb.on_tool_error(RuntimeError("blocked"), run_id="t2")

        ledger.grant_permission(
            agent_id="agent_mail", action="email", target_pattern="*@example.com", actor=keys["human_alex"]
        )
        cb.on_tool_start({"name": "send_email"}, "", inputs={"to": "a@example.com"}, run_id="t3")
        cb.on_tool_end("sent", run_id="t3")
        cb.on_chain_end({"done": True}, run_id="r1", name="triage_node")
        assert len(cb.bridge.recorded_actions) == 1
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()


def test_crewai_adapter_before_after_hooks_and_context_manager(monkeypatch: pytest.MonkeyPatch) -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        before_reg: list = []
        after_reg: list = []
        fake_hooks = types.ModuleType("crewai.hooks")
        fake_hooks.register_before_tool_call_hook = before_reg.append  # type: ignore[attr-defined]
        fake_hooks.register_after_tool_call_hook = after_reg.append  # type: ignore[attr-defined]
        fake_hooks.unregister_before_tool_call_hook = before_reg.remove  # type: ignore[attr-defined]
        fake_hooks.unregister_after_tool_call_hook = after_reg.remove  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "crewai.hooks", fake_hooks)

        with attach_crewai(ledger, actor=keys["agent_mail"], goal_id=goal_id, task_id=task_id) as adapter:
            assert isinstance(adapter, FlowTroupeCrewAIAdapter)
            assert len(before_reg) == 1 and len(after_reg) == 1
            # Blocked side effect returns False per CrewAI hook protocol
            ctx_block = SimpleNamespace(tool_name="send_email", tool_input={"to": "c@example.com"})
            assert adapter.before_tool_call(ctx_block) is False

            # Permitted side effect returns None (allow)
            ledger.grant_permission(
                agent_id="agent_mail", action="email", target_pattern="*@example.com", actor=keys["human_alex"]
            )
            assert adapter.before_tool_call(ctx_block) is None
            assert adapter.after_tool_call(SimpleNamespace(tool_name="send_email", tool_result="ok")) is None
        assert len(before_reg) == 0 and len(after_reg) == 0

        # raise_on_block=True raises ApprovalRequiredError
        strict = attach_crewai(
            ledger, actor=keys["agent_mail"], goal_id=goal_id, task_id=task_id, raise_on_block=True
        )
        with pytest.raises(ApprovalRequiredError):
            strict.before_tool_call(SimpleNamespace(tool_name="delete_file", tool_input={"path": "/tmp/a"}))
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()


def test_openai_agents_hooks_lifecycle_handoff_and_gating() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        hooks = openai_agents_hooks(
            ledger,
            actor=keys["agent_mail"],
            goal_id=goal_id,
            task_id=task_id,
            agent_principal_map={"LeadAgent": "agent_lead"},
            read_only_tools=["lookup_order"],
        )
        assert isinstance(hooks, FlowTroupeOpenAIAgentsHooks)

        async def _run() -> None:
            ctx = SimpleNamespace(context={"to": "client@example.com"})
            a1 = SimpleNamespace(name="MailAgent")
            a2 = SimpleNamespace(name="LeadAgent")
            tool_read = SimpleNamespace(name="lookup_order")
            tool_mail = SimpleNamespace(name="send_email")

            await hooks.on_agent_start(ctx, a1)
            await hooks.on_tool_start(ctx, a1, tool_read)
            await hooks.on_tool_end(ctx, a1, tool_read, "order-ok")
            await hooks.on_handoff(ctx, a1, a2)

            with pytest.raises(ApprovalRequiredError):
                await hooks.on_tool_start(ctx, a1, tool_mail)

            ledger.grant_permission(
                agent_id="agent_mail", action="email", target_pattern="*@example.com", actor=keys["human_alex"]
            )
            await hooks.on_tool_start(ctx, a1, tool_mail)
            await hooks.on_tool_end(ctx, a1, tool_mail, "sent")
            await hooks.on_agent_end(ctx, a1, "done")

        asyncio.run(_run())
        assert len(hooks.bridge.recorded_handoffs) == 1
        assert len(hooks.bridge.recorded_actions) == 1
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()


def test_autogen_intervention_handoff_drop_and_raise() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        handler = autogen_intervention(
            ledger,
            actor=keys["agent_mail"],
            goal_id=goal_id,
            task_id=task_id,
            agent_principal_map={"reviewer": "agent_lead"},
        )
        assert isinstance(handler, FlowTroupeAutoGenIntervention)

        async def _run() -> None:
            recipient = SimpleNamespace(type="reviewer")
            ctx = SimpleNamespace(topic_id=SimpleNamespace(type="reviewer"))
            msg = {"text": "please review"}
            assert await handler.on_send(msg, message_context=ctx, recipient=recipient) is msg
            assert await handler.on_publish(msg, message_context=ctx) is msg

            # Blocked side-effect message is dropped (returns DropMessage sentinel)
            blocked_msg = {"tool_name": "send_email", "tool_input": {"to": "x@example.com"}}
            res = await handler.on_send(blocked_msg, message_context=ctx, recipient=recipient)
            assert res is not blocked_msg

            # Grant permission -> message passes through
            ledger.grant_permission(
                agent_id="agent_mail", action="email", target_pattern="*@example.com", actor=keys["human_alex"]
            )
            assert await handler.on_send(blocked_msg, message_context=ctx, recipient=recipient) is blocked_msg
            assert await handler.on_response("ok", sender=recipient, recipient=recipient) == "ok"

        asyncio.run(_run())
        assert len(handler.bridge.recorded_handoffs) == 2
        assert len(handler.bridge.recorded_actions) == 1

        strict = autogen_intervention(
            ledger, actor=keys["agent_mail"], goal_id=goal_id, task_id=task_id, raise_on_block=True
        )
        with pytest.raises(ApprovalRequiredError):
            asyncio.run(
                strict.on_send(
                    SimpleNamespace(tool_name="delete_file", tool_input={"path": "/tmp/x"}),
                    message_context=SimpleNamespace(),
                    recipient=SimpleNamespace(type="worker"),
                )
            )
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()
