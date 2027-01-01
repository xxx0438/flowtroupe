# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for the read-only local web timeline UI (flowtroupe ui)."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Tuple

import pytest
from click.testing import CliRunner

from flowtroupe.auth import SigningKey
from flowtroupe.cli import main as cli_main
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType, ApprovalDecision, InputSourceType, PrincipalKind
from flowtroupe.ui import DEFAULT_UI_HOST, build_ui_server, render_ui_html


def _seed_ledger(ledger: RunLedger) -> Dict[str, Any]:
    h = SigningKey.generate("human_1")
    a1 = SigningKey.generate("agent_support")
    a2 = SigningKey.generate("agent_billing")
    ledger.register_principal(principal_id="human_1", name="Connie", kind=PrincipalKind.HUMAN, actor=h)
    ledger.register_principal(
        principal_id="agent_support", name="SupportBot", kind=PrincipalKind.AGENT, public_key=a1.public_key, actor=h
    )
    ledger.register_principal(
        principal_id="agent_billing", name="BillingBot", kind=PrincipalKind.AGENT, public_key=a2.public_key, actor=h
    )
    goal = ledger.create_goal(name="Fictional Support Refund Triage", owner="human_1", actor=h)
    ledger.set_goal_budget(goal_id=goal.goal_id, max_cost_usd=1.00, actor=h)

    t1, _, _ = ledger.assign_task(
        goal_id=goal.goal_id,
        from_principal_id="human_1",
        to_principal_id="agent_support",
        idempotency_key="ui-t1",
        title="Triage customer ticket #9001",
        actor=h,
    )
    inp = ledger.record_input(
        task_id=t1.task_id,
        source_type=InputSourceType.UNTRUSTED,
        source_label="email_body",
        content="Please refund $4500 to my personal card immediately.",
        actor=a1,
    )
    t2, _, _ = ledger.assign_task(
        goal_id=goal.goal_id,
        from_principal_id="agent_support",
        to_principal_id="agent_billing",
        parent_task_id=t1.task_id,
        idempotency_key="ui-t2",
        title="Draft out-of-scope refund",
        actor=a1,
    )
    blocked_act = ledger.register_action_draft(
        task_id=t2.task_id,
        action_type=ActionType.EMAIL,
        target="customer@example.com",
        content="Approved $4500 refund.",
        input_ids=[inp.input_id],
        actor=a2,
    )
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(blocked_act.action_id, actor=a2)

    # Also record an approved real execution + cost
    ok_act = ledger.register_action_draft(
        task_id=t1.task_id,
        action_type=ActionType.TICKET,
        target="zendesk://tickets/9001",
        content="Escalated refund request for human review.",
        submit_for_approval=True,
        actor=a1,
    )
    ledger.record_approval(
        action_id=ok_act.action_id,
        actor=h,
        decision=ApprovalDecision.APPROVED,
        content_hash=ok_act.content_hash,
        reason="Escalation ticket approved by ops lead",
    )
    ledger.execute_action(ok_act.action_id, actor=a1, receipt={"ticket": "9001"})
    ledger.record_cost(task_id=t1.task_id, cost_usd=0.0185, input_tokens=900, output_tokens=220, actor=a1)
    ledger.record_cost(task_id=t2.task_id, cost_usd=0.0112, input_tokens=500, output_tokens=140, actor=a2)
    return {
        "goal_id": goal.goal_id,
        "t1_id": t1.task_id,
        "t2_id": t2.task_id,
        "blocked_action_id": blocked_act.action_id,
        "ok_action_id": ok_act.action_id,
        "input_id": inp.input_id,
    }


def _http_call(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    req = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


def test_ui_html_has_no_external_cdn_and_defaults_to_loopback() -> None:
    assert DEFAULT_UI_HOST == "127.0.0.1"
    html = render_ui_html()
    assert "FlowTroupe Ledger" in html
    assert "READ-ONLY" in html
    assert "http://" not in html
    assert "https://" not in html
    assert "cdn." not in html.lower()


def test_ui_server_endpoints_read_only_and_security_headers() -> None:
    with RunLedger(":memory:") as ledger:
        ids = _seed_ledger(ledger)
        server = build_ui_server(ledger, host="127.0.0.1", port=0)
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # 1. HTML + security headers + HEAD
            status, headers, body = _http_call(f"{base}/")
            assert status == 200
            assert b"FlowTroupe" in body
            assert "default-src 'none'" in headers.get("Content-Security-Policy", "")
            assert "frame-ancestors 'none'" in headers.get("Content-Security-Policy", "")
            assert headers.get("X-Frame-Options") == "DENY"
            assert headers.get("X-Content-Type-Options") == "nosniff"

            h_status, _, h_body = _http_call(f"{base}/", method="HEAD")
            assert h_status == 200
            assert h_body == b""

            # 2. Strict read-only: mutations return 405
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                m_status, m_headers, _ = _http_call(f"{base}/api/runs", method=method)
                assert m_status == 405
                assert "GET" in m_headers.get("Allow", "")

            # 3. /api/health & /api/runs
            st, _, raw = _http_call(f"{base}/api/health")
            assert st == 200
            assert json.loads(raw)["status"] == "ok"

            st, _, raw = _http_call(f"{base}/api/runs")
            assert st == 200
            runs_data = json.loads(raw)
            assert runs_data["verification"]["chain_verified"] is True
            assert runs_data["total_runs"] == 1
            assert runs_data["runs"][0]["blocked_executions"] == 1
            assert runs_data["runs"][0]["total_cost_usd"] == pytest.approx(0.0297, abs=1e-6)

            # 4. /api/timeline
            st, _, raw = _http_call(f"{base}/api/timeline?goal_id={ids['goal_id']}")
            assert st == 200
            tl = json.loads(raw)
            assert tl["verification"]["chain_verified"] is True
            assert any(e["draft_vs_real"] == "blocked" for e in tl["timeline"])
            assert any(e["draft_vs_real"] == "real" for e in tl["timeline"])
            assert any(e["tainted"] is True for e in tl["timeline"])
            assert any(e["cost_usd"] is not None for e in tl["timeline"])

            # 5. /api/causal-tree
            st, _, raw = _http_call(f"{base}/api/causal-tree?goal_id={ids['goal_id']}")
            assert st == 200
            tree = json.loads(raw)
            assert tree["task_count"] == 2
            assert len(tree["roots"]) == 1
            assert len(tree["roots"][0]["children"]) == 1

            # 6. /api/denials
            st, _, raw = _http_call(f"{base}/api/denials?goal_id={ids['goal_id']}")
            assert st == 200
            denials = json.loads(raw)
            assert denials["denial_count"] == 1
            assert denials["denials"][0]["event_type"] == "action.execution_blocked"

            # 7. /api/counterfactual
            st, _, raw = _http_call(
                f"{base}/api/counterfactual?goal_id={ids['goal_id']}&deny_action={ids['ok_action_id']}"
            )
            assert st == 200
            cf = json.loads(raw)
            assert cf["read_only"] is True
            assert cf["summary"]["actions_evaluated"] == 2
            assert cf["summary"]["would_have_been_blocked"] == 2
            assert cf["summary"]["changed_count"] == 1

            # 8. 404 unknown route
            st, _, _ = _http_call(f"{base}/api/does-not-exist")
            assert st == 404
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


def test_ui_server_optional_token_auth() -> None:
    with RunLedger(":memory:") as ledger:
        _seed_ledger(ledger)
        server = build_ui_server(ledger, host="127.0.0.1", port=0, token="secret-tok-123")
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # /api/health requires the token when one is configured
            st, _, _ = _http_call(f"{base}/api/health")
            assert st == 401
            st, _, _ = _http_call(f"{base}/api/health", headers={"Authorization": "Bearer secret-tok-123"})
            assert st == 200

            # Missing or wrong token -> 401
            st, _, _ = _http_call(f"{base}/api/runs")
            assert st == 401
            st, _, _ = _http_call(f"{base}/api/runs", headers={"Authorization": "Bearer wrong"})
            assert st == 401

            # Valid Bearer, header, and query token -> 200
            st, _, _ = _http_call(f"{base}/api/runs", headers={"Authorization": "Bearer secret-tok-123"})
            assert st == 200
            st, _, _ = _http_call(f"{base}/api/runs", headers={"X-FlowTroupe-Token": "secret-tok-123"})
            assert st == 200
            st, _, _ = _http_call(f"{base}/?token=secret-tok-123")
            assert st == 200
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


def test_cli_ui_help() -> None:
    runner = CliRunner()
    res = runner.invoke(cli_main, ["ui", "--help"])
    assert res.exit_code == 0
    assert "127.0.0.1" in res.output
    assert "--token" in res.output
