# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for v0.6.0 tech debt fixes: shared admin service layer, CrewAI cross-thread safety,
packaged examples + CLI, and Docker MCP entrypoint.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from flowtroupe.adapters.crewai import (
    ContextPropagatingExecutor,
    FlowTroupeCrewAIAdapter,
    _ACTIVE_SCOPED_ADAPTERS,
    _ENTERED_LOCK,
    _ENTERED_SCOPED_ADAPTERS,
    propagate_context,
)
from flowtroupe.cli import main as cli_main
from flowtroupe.errors import ApprovalRequiredError, LedgerIntegrityError
from flowtroupe.examples import EXAMPLES, run_named_example
from flowtroupe.mcp_server import AdminMCPServer
from flowtroupe.ui_ops import HumanOps
from tests.helpers import seeded_ledger


def test_admin_mcp_uses_shared_human_ops_and_enforces_tamper_fail_closed() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        srv = AdminMCPServer(ledger, keys["human_alex"])
        assert isinstance(srv.ops, HumanOps)
        assert srv.ops.principal_id == "human_alex"

        # Grant + list + revoke via AdminMCPServer
        g = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "admin_grant_permission",
                    "arguments": {"agent_id": "agent_mail", "action": "email", "target_pattern": "example.com"},
                },
            }
        )
        assert "result" in g and not g["result"].get("isError")
        perm_id = json.loads(g["result"]["content"][0]["text"])["permission"]["permission_id"]

        r = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "admin_revoke_permission", "arguments": {"permission_id": perm_id}},
            }
        )
        assert "result" in r and not r["result"].get("isError")

        # Tamper out-of-band: AdminMCPServer must fail closed via shared HumanOps!
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        ledger.storage.conn.execute("UPDATE events SET payload_json = '{}' WHERE seq = 1")
        ledger.storage.conn.commit()
        with pytest.raises(LedgerIntegrityError):
            srv.ops.run_raw("checkpoint", {})
    finally:
        ledger.close()


def test_crewai_cross_thread_propagation_and_fail_closed_without_context() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        ledger.grant_permission(agent_id="agent_mail", action="email", actor=keys["human_alex"])
        adapter = FlowTroupeCrewAIAdapter(
            ledger,
            actor=keys["agent_mail"],
            goal_id=goal_id,
            task_id=task_id,
            fail_closed_without_context=True,
        )
        # Simulate entered context manager (without requiring crewai package)
        adapter._scoped = True
        with _ENTERED_LOCK:
            _ENTERED_SCOPED_ADAPTERS.append(adapter)
        token = _ACTIVE_SCOPED_ADAPTERS.set((adapter,))
        try:
            ctx = SimpleNamespace(tool_name="send_email", tool_input={"to": "a@example.com"})

            # 1. Worker thread WITHOUT context propagation -> fail closed (blocked, not executed)
            results: list[object] = []

            def bare_worker() -> None:
                results.append(adapter.before_tool_call(ctx))

            t = threading.Thread(target=bare_worker)
            t.start()
            t.join(timeout=5)
            assert results == [False]
            assert ledger.list_actions() == []  # never misattributed as executed

            # 2. Worker thread WITH propagate_context / ContextPropagatingExecutor -> governed & permitted
            with ContextPropagatingExecutor(concurrent.futures.ThreadPoolExecutor(max_workers=1)) as ex:
                fut = ex.submit(adapter.before_tool_call, ctx)
                assert fut.result(timeout=5) is None
            assert len(ledger.list_actions()) == 1

            # 3. Direct wrap_callable also propagates context
            wrapped = adapter.wrap_callable(lambda: adapter.before_tool_call(ctx))
            res2: list[object] = []
            t2 = threading.Thread(target=lambda: res2.append(wrapped()))
            t2.start()
            t2.join(timeout=5)
            assert res2 == [None]
            assert len(ledger.list_actions()) == 2
        finally:
            _ACTIVE_SCOPED_ADAPTERS.reset(token)
            with _ENTERED_LOCK:
                _ENTERED_SCOPED_ADAPTERS[:] = [a for a in _ENTERED_SCOPED_ADAPTERS if a is not adapter]
            adapter._scoped = False
    finally:
        ledger.close()


def test_packaged_examples_and_cli(tmp_path: Path) -> None:
    assert set(EXAMPLES.keys()) == {"01", "02", "03"}
    for key in ("01", "02", "03"):
        summary = run_named_example(key, ":memory:")
        assert summary["chain_verified"] is True

    with pytest.raises(ValueError):
        run_named_example("99", ":memory:")

    runner = CliRunner()
    res_list = runner.invoke(cli_main, ["examples", "list"])
    assert res_list.exit_code == 0
    assert "support_refund_gate" in res_list.output

    db_file = tmp_path / "ex01.db"
    res_run = runner.invoke(cli_main, ["examples", "run", "01", "--db", str(db_file)])
    assert res_run.exit_code == 0, res_run.output
    assert db_file.exists()


def test_docker_entrypoint_boots_mcp_server_with_23_tools(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    entrypoint = repo_root / "docker" / "entrypoint.sh"
    assert entrypoint.exists()
    env = os.environ.copy()
    env["FLOWTROUPE_DATA_DIR"] = str(tmp_path)
    env.pop("FLOWTROUPE_PRINCIPAL_ID", None)
    env.pop("FLOWTROUPE_KEY_FILE", None)
    env.pop("FLOWTROUPE_DB", None)
    venv_bin = str(Path(sys.executable).parent)
    env["PATH"] = venv_bin + os.pathsep + env.get("PATH", "")

    payload = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1"},
                },
            }
        )
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        + "\n"
    )
    proc = subprocess.run(
        ["sh", str(entrypoint)],
        input=payload,
        text=True,
        capture_output=True,
        env=env,
        timeout=30,
        check=True,
    )
    lines = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
    assert len(lines) == 2
    assert lines[0]["result"]["serverInfo"]["name"] == "flowtroupe"
    assert len(lines[1]["result"]["tools"]) == 23
