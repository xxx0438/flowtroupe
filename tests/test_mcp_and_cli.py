# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for separated Agent MCP (23 tools) and Admin MCP (20 tools) servers and CLI."""

from __future__ import annotations

import json
import subprocess
import sys

from click.testing import CliRunner

from flowtroupe import AdminMCPServer, LedgerMCPServer, RunLedger
from flowtroupe.cli import main as cli_main
from flowtroupe.mcp_server import ADMIN_TOOLS, AGENT_TOOLS, TOOLS
from tests.helpers import register_keys


def test_mcp_tool_catalog_and_annotations() -> None:
    assert len(AGENT_TOOLS) == 23
    assert len(TOOLS) == 23
    assert len(ADMIN_TOOLS) == 20

    agent_names = {t["name"] for t in AGENT_TOOLS}
    # Human-only tools MUST NOT be on the agent MCP server
    assert "ledger_grant_permission" not in agent_names
    assert "ledger_revoke_permission" not in agent_names
    assert "ledger_record_approval" not in agent_names

    read_only_agent = {
        "ledger_list_pending_approvals",
        "ledger_get_causal_chain",
        "ledger_export_otel",
        "ledger_get_summary",
        "ledger_detect_faults",
        "ledger_get_cost_rollup",
        "ledger_list_permissions",
        "ledger_export_siem",
        "ledger_replay_timeline",
        "ledger_counterfactual_replay",
    }
    for tool in AGENT_TOOLS:
        assert len(tool["description"]) >= 60
        ann = tool["annotations"]
        assert ann["destructiveHint"] is False
        if tool["name"] == "ledger_push_otel":
            assert ann["openWorldHint"] is True
            assert ann["idempotentHint"] is False
            assert "endpoint" not in tool["inputSchema"]["properties"]
        else:
            assert ann["openWorldHint"] is False
        if tool["name"] == "ledger_assign_task":
            assert ann["idempotentHint"] is False
        if tool["name"] in read_only_agent:
            assert ann["readOnlyHint"] is True
        else:
            assert ann["readOnlyHint"] is False

    read_only_admin = {
        "admin_list_permissions",
        "admin_list_pending_approvals",
        "admin_verify_ledger",
        "admin_list_permission_templates",
        "admin_policy_dry_run",
        "admin_list_coverage",
        "admin_coverage_report",
        "admin_provenance_trace",
        "admin_export_provenance",
    }
    for tool in ADMIN_TOOLS:
        assert len(tool["description"]) >= 50
        ann = tool["annotations"]
        assert ann["destructiveHint"] is False
        assert ann["openWorldHint"] is False
        if tool["name"] in read_only_admin:
            assert ann["readOnlyHint"] is True
        else:
            assert ann["readOnlyHint"] is False


def test_mcp_full_workflow_roundtrip() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        ledger.create_goal(goal_id="g_mcp", name="MCP Demo Goal", owner="human_alex", actor=keys["human_alex"])
        agent_server = LedgerMCPServer(ledger, keys["agent_mail"])
        admin_server = AdminMCPServer(ledger, keys["human_alex"])

        init_resp = agent_server.handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
        )
        assert init_resp is not None
        assert init_resp["result"]["serverInfo"]["name"] == "flowtroupe"

        admin_init = admin_server.handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
        )
        assert admin_init is not None
        assert admin_init["result"]["serverInfo"]["name"] == "flowtroupe-admin"

        # Assign task with W3C traceparent in _meta
        tp = "00-" + ("1" * 32) + "-" + ("2" * 16) + "-01"
        assign_resp = agent_server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "ledger_assign_task",
                    "arguments": {
                        "goal_id": "g_mcp",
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

        # Register draft -> request approval -> blocked -> admin human approves -> execute
        reg = agent_server.handle_request(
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
                    },
                },
            }
        )
        action_id = reg["result"]["structuredContent"]["action"]["action_id"]

        agent_server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "ledger_request_approval", "arguments": {"action_id": action_id}},
            }
        )

        blocked = agent_server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "ledger_execute_action", "arguments": {"action_id": action_id}},
            }
        )
        assert blocked["result"]["isError"] is True

        # Human approves via AdminMCPServer -> execute succeeds
        apr_resp = admin_server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "admin_record_approval",
                    "arguments": {
                        "action_id": action_id,
                        "decision": "approved",
                    },
                },
            }
        )
        assert apr_resp["result"]["isError"] is False

        exec_resp = agent_server.handle_request(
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

        # Checkpoint & verify via AdminMCPServer
        cp_resp = admin_server.handle_request(
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "admin_create_checkpoint", "arguments": {}}}
        )
        assert cp_resp["result"]["isError"] is False
        cp_json = cp_resp["result"]["structuredContent"]["checkpoint"]

        ver_resp = admin_server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "admin_verify_ledger", "arguments": {"anchor_checkpoint": cp_json}},
            }
        )
        assert ver_resp["result"]["structuredContent"]["ok"] is True

        summary = agent_server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 10,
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
    assert payload["agent_mcp_tools_count"] == 23
    assert payload["admin_mcp_tools_count"] == 20
    assert payload["otel_spans_exported"] >= 4

    db_file = str(tmp_path / "cli_test.db")
    init_res = runner.invoke(cli_main, ["--db", db_file, "init", "--db-only"])
    assert init_res.exit_code == 0
    ver_res = runner.invoke(cli_main, ["--db", db_file, "verify"])
    assert ver_res.exit_code == 0
    assert json.loads(ver_res.output)["ok"] is True


def test_mcp_remaining_tools_and_stdio_subprocess(tmp_path) -> None:
    db_path = str(tmp_path / "stdio.db")
    agent_key_path = tmp_path / "agent_lead.pem"
    with RunLedger(db_path) as ledger:
        keys = register_keys(ledger)
        keys["agent_lead"].save(agent_key_path)
        ledger.create_goal(goal_id="g_sub", name="Subprocess Test", actor=keys["human_alex"])
        t, _, _ = ledger.assign_task(
            goal_id="g_sub",
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="sub-1",
            title="Subprocess task",
            actor=keys["agent_lead"],
        )
        task_id = t.task_id

    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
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
        [
            sys.executable,
            "-m",
            "flowtroupe.mcp_server",
            "--db",
            db_path,
            "--principal-id",
            "agent_lead",
            "--key-file",
            str(agent_key_path),
        ],
        input=stdin_data,
        text=True,
        capture_output=True,
        timeout=15,
        check=True,
    )
    responses = [json.loads(line) for line in proc.stdout.strip().splitlines()]
    assert len(responses) == 7
    assert all(not r.get("result", {}).get("isError", False) for r in responses)
    chain = responses[4]["result"]["structuredContent"]
    assert len(chain["decisions"]) == 1
    assert len(chain["executions"]) == 1
    assert len(chain["outcomes"]) == 1
