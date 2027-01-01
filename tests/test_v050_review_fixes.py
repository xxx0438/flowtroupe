# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Regression tests for the v0.5.0 pre-release challenge review findings."""

from __future__ import annotations

import json
import os
import threading
import urllib.error
import urllib.request
from types import SimpleNamespace

import pytest

from flowtroupe.adapters import AdapterBridge, autogen_intervention
from flowtroupe.adapters.crewai import FlowTroupeCrewAIAdapter
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ui import build_ui_server
from tests.helpers import seeded_ledger


def _bridge(ledger, keys, task_id, **kw):
    return AdapterBridge(
        ledger, actor=keys["agent_mail"], goal_id=ledger.get_task(task_id).goal_id, task_id=task_id, **kw
    )


def test_adapter_default_gates_unlisted_and_missing_tool_names() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        b = _bridge(ledger, keys, task_id)
        with pytest.raises(ApprovalRequiredError):
            b.gate_tool_call("wire_funds", {"account": "acct-1"})
        with pytest.raises(ApprovalRequiredError):
            b.gate_tool_call("tool", {"to": "a@example.com"})
        with pytest.raises(ApprovalRequiredError):
            b.gate_tool_call("", {})
        with pytest.raises(ApprovalRequiredError):
            b.gate_tool_call(None, {})
        # Explicit read-only tools stay ungated.
        ro = _bridge(ledger, keys, task_id, read_only_tools=["search_docs"])
        assert ro.gate_tool_call("search_docs", {"query": "x"}) is None
        with pytest.raises(ApprovalRequiredError):
            ro.gate_tool_call("wire_funds", {"account": "acct-1"})
        # Unknown names stay gated even with an explicit side-effect list or read-only list.
        ex = _bridge(ledger, keys, task_id, side_effect_tools=["wire_funds"], read_only_tools=["tool"])
        assert ex.gate_tool_call("search_docs", {}) is None
        with pytest.raises(ApprovalRequiredError):
            ex.gate_tool_call("tool", {})
    finally:
        ledger.close()


def test_autogen_function_call_messages_are_gated() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        handler = autogen_intervention(ledger, actor=keys["agent_mail"], goal_id=goal_id, task_id=task_id)

        class FunctionCall:
            def __init__(self, id, arguments, name):
                self.id = id
                self.arguments = arguments
                self.name = name

        msg = FunctionCall(id="1", arguments=json.dumps({"to": "x@example.com", "body": "b"}), name="send_email")
        res = __import__("asyncio").run(
            handler.on_send(msg, message_context=SimpleNamespace(), recipient=SimpleNamespace(type="tool_agent"))
        )
        assert res is not msg  # dropped
        unlisted = FunctionCall(id="2", arguments="{}", name="wire_funds")
        res2 = __import__("asyncio").run(
            handler.on_send(unlisted, message_context=SimpleNamespace(), recipient=SimpleNamespace(type="tool_agent"))
        )
        assert res2 is not unlisted
        # Ordinary messages still recorded as handoffs.
        plain = {"text": "hello"}
        assert __import__("asyncio").run(
            handler.on_publish(plain, message_context=SimpleNamespace(topic_id=SimpleNamespace(type="t")))
        ) is plain
    finally:
        ledger.close()


def test_crewai_context_manager_scopes_hooks_to_its_block() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        ledger.grant_permission(agent_id="agent_mail", action="email", actor=keys["human_alex"])
        adapter = FlowTroupeCrewAIAdapter(ledger, actor=keys["agent_mail"], goal_id=goal_id, task_id=task_id)
        adapter._scoped = True  # simulate an entered context manager without requiring crewai
        ctx = SimpleNamespace(tool_name="send_email", tool_input={"to": "a@example.com"})
        # Outside the adapter's block: not governed, nothing recorded under this principal.
        assert adapter.before_tool_call(ctx) is None
        assert adapter.after_tool_call(SimpleNamespace(tool_name="send_email", tool_result="ok")) is None
        assert ledger.list_actions() == []

        from flowtroupe.adapters import crewai as crewai_mod

        token = crewai_mod._ACTIVE_SCOPED_ADAPTERS.set((adapter,))
        try:
            assert adapter.before_tool_call(ctx) is None  # permitted, inside scope
            assert len(ledger.list_actions()) == 1
        finally:
            crewai_mod._ACTIVE_SCOPED_ADAPTERS.reset(token)
        # Direct install() (not scoped) keeps process-global behavior.
        adapter._scoped = False
        adapter.before_tool_call(ctx)
        assert len(ledger.list_actions()) == 2
    finally:
        ledger.close()


def _get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_ui_rejects_dns_rebinding_host_and_escapes_quotes() -> None:
    ledger, task_id, keys = seeded_ledger()
    server = build_ui_server(ledger, host="127.0.0.1", port=0, token="tok")
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{port}"
        assert _get(base + "/api/runs", {"X-FlowTroupe-Token": "tok"})[0] == 200
        assert _get(base + "/api/runs", {"Host": "localhost:%d" % port, "X-FlowTroupe-Token": "tok"})[0] == 200
        assert _get(base + "/api/runs", {"Host": "evil.example:%d" % port, "X-FlowTroupe-Token": "tok"})[0] == 421
        assert _get(base + "/", {"Host": "attacker.test"})[0] == 421
        assert _get(base + "/api/health", {"Host": "attacker.test"})[0] == 421
        # Non-ASCII token is rejected cleanly, not a server error.
        req = urllib.request.Request(base + "/api/runs")
        req.add_header("X-FlowTroupe-Token", "tök".encode("utf-8").decode("latin-1"))
        try:
            urllib.request.urlopen(req, timeout=5)
            status = 200
        except urllib.error.HTTPError as e:
            status = e.code
        assert status == 401
        # The classic technical view still escapes quotes in its esc() helper.
        html = _get(base + "/log/classic", {"X-FlowTroupe-Token": "tok"})[1]
        assert '.replace(/"/g, "&quot;")' in html
        # The human-facing app never builds markup from ledger data.
        app = _get(base + "/", {"X-FlowTroupe-Token": "tok"})[1]
        assert "innerHTML" not in app
        assert "textContent" in app
    finally:
        server.shutdown()
        server.server_close()
        ledger.close()


@pytest.mark.skipif(
    not os.environ.get("FLOWTROUPE_TEST_POSTGRES_DSN"),
    reason="Set FLOWTROUPE_TEST_POSTGRES_DSN to run real PostgreSQL tests",
)
def test_postgres_checkpoints_append_only_and_truncate_blocked() -> None:
    import psycopg

    from flowtroupe.ledger import RunLedger

    import uuid

    import psycopg as _pg

    dsn = os.environ["FLOWTROUPE_TEST_POSTGRES_DSN"]
    schema = "ft_review_" + uuid.uuid4().hex[:8]
    with _pg.connect(dsn, autocommit=True) as c:
        c.execute(f"CREATE SCHEMA {schema}")
    dsn = dsn + ("&" if "?" in dsn else "?") + f"options=-csearch_path%3D{schema}"
    from flowtroupe.auth import SigningKey
    from flowtroupe.models import PrincipalKind

    with RunLedger(dsn) as ledger:
        human = SigningKey.generate("human_cp")
        ledger.register_principal(principal_id="human_cp", name="CP", kind=PrincipalKind.HUMAN, actor=human)
        ledger.create_checkpoint(actor=human)
    with psycopg.connect(dsn, autocommit=True) as c:
        for stmt in ("TRUNCATE events", "DELETE FROM checkpoints", "TRUNCATE checkpoints"):
            with pytest.raises(psycopg.errors.RaiseException):
                c.execute(stmt)
