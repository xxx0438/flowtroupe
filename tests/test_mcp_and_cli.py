# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for MCP JSON-RPC 2.0 server (12 tools + TDQS annotations) and CLI."""

from __future__ import annotations

import json

from click.testing import CliRunner

from flowtroupe import PrincipalKind, RunLedger
from flowtroupe.cli import main as cli_main
from flowtroupe.mcp_server import LedgerMCPServer, TOOLS


def test_mcp_tool_catalog_and_annotations() -> None:
    assert len(TOOLS) == 19
    read_only_tools = {
        "ledger_list_pending_approvals",
        "ledger_get_causal_chain",
        "ledger_export_otel",
        "ledger_get_summary",
        "ledger_detect_faults",
        "ledger_get_cost_rollup",
        "ledger_list_permissions",
    }
    for tool in TOOLS:
        assert len(tool["description"]) >= 80
        ann = tool["annotations"]
        assert ann["destructiveHint"] is False
        if tool["name"] == "ledger_push_otel":
            assert ann["openWorldHint"] is True
        else:
            assert ann["openWorldHint"] is False
        if tool["name"] in read_only_tools:
            assert ann["readOnlyHint"] is True
        else:
            assert ann["readOnlyHint"] is False


def test_mcp_full_workflow_roundtrip() -> None:
    with RunLedger(":memory:") as ledger:
        ledger.register_principal(principal_id="human_alex", name="Alex", kind=PrincipalKind.HUMAN)
        ledger.create_goal(goal_id="g_mcp", name="MCP Demo Goal", owner="human_alex")
        server = LedgerMCPServer(ledger)

        init_resp = server.handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}
        )
        assert init_resp is not None
        assert init_resp["result"]["serverInfo"]["name"] == "flowtroupe"

        # Assign task with W3C traceparent in _meta
        tp = "00-" + ("1" * 32) + "-" + ("2" * 16) + "-01"
        assign_resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "ledger_assign_task",
                    "arguments": {
                        "goal_id": "g_mcp",
                        "from_principal_id": "agent_lead",
                        "to_principal_id": "agent_mail",
                        "idempotency_key": "mcp-task-1",
                        "title": "Draft MCP email",
                    },
                    "_meta": {"traceparent": tp},
                },
            }
        )
        assert assign_resp is not None and not assign_resp["result"]["isError"]
        task_id = assign_resp["result"]["structuredContent"]["task"]["task_id"]
        assert assign_resp["result"]["structuredContent"]["task"]["trace_id"] == "1" * 32

        # Register draft -> request approval -> approve -> execute
        reg = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "ledger_register_action",
                    "arguments": {
                        "task_id": task_id,
                        "action_type": "email",
                        "content": "Fictional MCP email",
                        "created_by": "agent_mail",
                    },
                },
            }
        )
        action_id = reg["result"]["structuredContent"]["action"]["action_id"]

        server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "ledger_request_approval", "arguments": {"action_id": action_id}},
            }
        )

        # Executing before approval returns isError=True
        blocked = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "ledger_execute_action", "arguments": {"action_id": action_id}},
            }
        )
        assert blocked["result"]["isError"] is True

        # Human approval -> execute succeeds
        server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "ledger_record_approval",
                    "arguments": {
                        "action_id": action_id,
                        "approver_id": "human_alex",
                        "approver_kind": "human",
                        "decision": "approved",
                    },
                },
            }
        )
        exec_resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "ledger_execute_action",
                    "arguments": {"action_id": action_id, "receipt": {"ok": True}},
                },
            }
        )
        assert exec_resp["result"]["isError"] is False
        assert exec_resp["result"]["structuredContent"]["action"]["status"] == "executed"

        # Summary & OTel export
        summary = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "ledger_get_summary", "arguments": {"goal_id": "g_mcp"}},
            }
        )
        assert summary["result"]["structuredContent"]["chain_verified"] is True


def test_cli_demo_and_verify(tmp_path) -> None:
    runner = CliRunner()
    demo_res = runner.invoke(cli_main, ["demo"])
    assert demo_res.exit_code == 0
    payload = json.loads(demo_res.output)
    assert payload["summary"]["chain_verified"] is True
    assert payload["mcp_tools_count"] == 19
    assert payload["otel_spans_exported"] >= 4

    db_file = str(tmp_path / "cli_test.db")
    init_res = runner.invoke(cli_main, ["--db", db_file, "init"])
    assert init_res.exit_code == 0
    ver_res = runner.invoke(cli_main, ["--db", db_file, "verify"])
    assert ver_res.exit_code == 0
    assert json.loads(ver_res.output)["verified"] is True


def test_mcp_remaining_tools_and_stdio_subprocess(tmp_path) -> None:
    import subprocess
    import sys

    db_path = str(tmp_path / "stdio.db")
    with RunLedger(db_path) as ledger:
        ledger.create_goal(goal_id="g_sub", name="Subprocess Test")
        t, _, _ = ledger.assign_task(
            goal_id="g_sub",
            from_principal_id="agent_a",
            to_principal_id="agent_b",
            idempotency_key="sub-1",
            title="Subprocess task",
        )
        task_id = t.task_id

    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "ledger_attach_decision",
                "arguments": {"task_id": task_id, "choice": "rfq", "confidence": 0.92},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "ledger_import_boxrouter_execution",
                "arguments": {
                    "task_id": task_id,
                    "record": {"provider_id": "e2b", "sandbox_id": "sbx_1", "status": "completed", "exit_code": 0},
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "ledger_record_outcome",
                "arguments": {"task_id": task_id, "outcome_type": "reply", "consented": True},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "ledger_get_causal_chain", "arguments": {"task_id": task_id}},
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "ledger_export_otel", "arguments": {"task_id": task_id}},
        },
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "ledger_list_pending_approvals", "arguments": {"goal_id": "g_sub"}},
        },
    ]
    stdin_data = "\n".join(json.dumps(r) for r in reqs) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "flowtroupe.mcp_server", "--db", db_path],
        input=stdin_data,
        text=True,
        capture_output=True,
        timeout=15,
        check=True,
    )
    responses = [json.loads(line) for line in proc.stdout.strip().splitlines()]
    assert len(responses) == 7  # notification produces no response
    assert all(not r.get("result", {}).get("isError", False) for r in responses)
    chain = responses[4]["result"]["structuredContent"]
    assert len(chain["decisions"]) == 1
    assert len(chain["executions"]) == 1
    assert len(chain["outcomes"]) == 1
