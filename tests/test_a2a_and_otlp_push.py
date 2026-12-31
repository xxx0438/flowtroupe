# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for authenticated A2A 1.0 HTTP transport adapter and live OTLP/HTTP push exporter."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List

from click.testing import CliRunner

from flowtroupe import (
    A2AClient,
    A2AHttpAdapter,
    PrincipalKind,
    RunLedger,
    SigningKey,
    build_a2a_http_server,
    push_otlp_http,
    redact_headers,
)
from flowtroupe.cli import main as cli_main
from flowtroupe.mcp_server import LedgerMCPServer
from tests.helpers import register_keys


def test_a2a_http_server_and_client_traceparent_and_states() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        ledger.create_goal(goal_id="g_a2a", name="A2A Goal", actor=keys["human_alex"])
        adapter = A2AHttpAdapter(ledger, default_recipient="agent_mail", server_signing_key=keys["agent_lead"])
        srv = build_a2a_http_server(adapter, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        adapter.agent_url = f"http://127.0.0.1:{port}"
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            client = A2AClient(
                f"http://127.0.0.1:{port}", signing_key=keys["agent_lead"]
            )
            card = client.get_agent_card()
            assert card["protocolVersion"] == "1.0"
            assert card["name"] == "FlowTroupe Control Layer"
            assert "Ed25519" in card["authentication"]["schemes"]

            tp_in = "00-" + ("a" * 32) + "-" + ("b" * 16) + "-01"
            resp1, tp_out = client.send_task(
                goal_id="g_a2a",
                from_principal_id="agent_lead",
                to_principal_id="agent_mail",
                idempotency_key="a2a-key-1",
                text="Draft partner email via A2A",
                traceparent=tp_in,
            )
            task_id = resp1["result"]["id"]
            assert resp1["result"]["status"]["state"] == "submitted"
            assert resp1["result"]["metadata"]["is_duplicate"] is False
            assert tp_out is not None and tp_out.startswith("00-" + ("a" * 32) + "-")

            # Duplicate send returns existing task with is_duplicate=True
            resp2, _ = client.send_task(
                goal_id="g_a2a",
                from_principal_id="agent_lead",
                to_principal_id="agent_mail",
                idempotency_key="a2a-key-1",
                text="Draft partner email via A2A (retry)",
                traceparent=tp_in,
            )
            assert resp2["result"]["id"] == task_id
            assert resp2["result"]["metadata"]["is_duplicate"] is True

            # Registering action awaiting approval maps A2A state to input-required
            ledger.register_action_draft(
                task_id=task_id,
                action_type="email",
                target="buyer@example.com",
                content="Hello via A2A",
                actor=keys["agent_mail"],
                submit_for_approval=True,
            )
            got = client.get_task(task_id)
            assert got["result"]["status"]["state"] == "input-required"

            # Cancel via A2A (authenticated as task sender agent_lead)
            canceled = client.cancel_task(task_id)
            assert canceled["result"]["status"]["state"] == "canceled"
        finally:
            srv.shutdown()
            srv.server_close()


def test_otlp_http_push_retries_and_redacts_secrets(tmp_path) -> None:
    received: List[Dict[str, Any]] = []
    call_count = {"n": 0}

    class _MockCollector(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            call_count["n"] += 1
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if self.path == "/fail400":
                self.send_response(400)
                self.end_headers()
                return
            if call_count["n"] == 1:
                self.send_response(503)
                self.end_headers()
                return
            received.append(body)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

    srv = HTTPServer(("127.0.0.1", 0), _MockCollector)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    db_file = str(tmp_path / "otlp.db")
    secret_token = "Bearer super-secret-otlp-token-999"
    try:
        assert redact_headers({"Authorization": secret_token, "X-Custom": "ok"}) == {
            "Authorization": "[REDACTED]",
            "X-Custom": "ok",
        }
        with RunLedger(db_file) as ledger:
            keys = register_keys(ledger)
            goal = ledger.create_goal(goal_id="g_otlp", name="OTLP Push Test", actor=keys["human_alex"])
            ledger.assign_task(
                goal_id=goal.goal_id,
                from_principal_id="agent_lead",
                to_principal_id="agent_mail",
                idempotency_key="otlp-push-1",
                title="Pushable task",
                actor=keys["agent_lead"],
            )
            res = push_otlp_http(
                ledger,
                f"http://127.0.0.1:{port}/v1/traces?api_key=leakme",
                headers={"Authorization": secret_token, "X-Env": "test"},
                max_retries=2,
                backoff_seconds=0.05,
                goal_id="g_otlp",
            )
            assert res["ok"] is True
            assert res["attempts"] == 2
            assert res["spans_exported"] == 1
            assert res["headers_sent"]["Authorization"] == "[REDACTED]"
            assert "super-secret" not in json.dumps(res)
            assert "leakme" not in res["endpoint"]
            assert len(received) == 1

            # Non-retryable 400 fails on first attempt
            fail_res = push_otlp_http(
                ledger,
                f"http://127.0.0.1:{port}/fail400",
                headers={"Authorization": secret_token},
                max_retries=2,
                backoff_seconds=0.01,
            )
            assert fail_res["ok"] is False
            assert fail_res["attempts"] == 1
            assert fail_res["status_code"] == 400
            assert "super-secret" not in json.dumps(fail_res)

            # MCP ledger_push_otel uses operator-configured endpoint & headers
            mcp = LedgerMCPServer(
                ledger,
                keys["agent_lead"],
                otlp_endpoint=f"http://127.0.0.1:{port}/v1/traces",
                otlp_headers={"X-Api-Key": "secret-key-xyz"},
            )
            mcp_res = mcp.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {
                        "name": "ledger_push_otel",
                        "arguments": {"goal_id": "g_otlp"},
                    },
                }
            )
            assert mcp_res is not None and not mcp_res["result"]["isError"]
            sc = mcp_res["result"]["structuredContent"]
            assert sc["ok"] is True
            assert sc["headers_sent"]["X-Api-Key"] == "[REDACTED]"

        # CLI push-otel round-trip
        runner = CliRunner()
        cli_res = runner.invoke(
            cli_main,
            ["--db", db_file, "push-otel", "--endpoint", f"http://127.0.0.1:{port}/v1/traces"],
            env={"FLOWTROUPE_OTLP_HEADERS": "Authorization=Bearer cli-secret-123"},
        )
        assert cli_res.exit_code == 0
        assert "cli-secret-123" not in cli_res.output
        assert json.loads(cli_res.output)["ok"] is True
    finally:
        srv.shutdown()
        srv.server_close()
