# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Regression tests reproducing all 7 Low findings from REVIEW-v0.3.0.dev1.md."""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import threading

import pytest

from flowtroupe import (
    A2AHttpAdapter,
    ApprovalRequiredError,
    AuthorizationError,
    InvalidStateTransitionError,
    RunLedger,
    SigningKey,
    build_a2a_http_server,
)
from flowtroupe.auth import sign_http_body
from flowtroupe.errors import AuthenticationError
from flowtroupe.permissions import target_matches
from tests.helpers import register_keys


def test_dev1_low1_non_ascii_configured_bearer_token_authenticates_over_http() -> None:
    """LOW-1: Correctly configured non-ASCII Bearer token authenticates over raw HTTP (latin-1 header decoding)."""
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        ledger.create_goal(goal_id="g_utf8", name="UTF-8 Bearer", actor=keys["human_alex"])
        token = "s3cret-töken"
        adapter = A2AHttpAdapter(
            ledger,
            auth_token=token,
            bearer_signing_key=keys["agent_lead"],
            server_signing_key=keys["agent_lead"],
        )
        srv = build_a2a_http_server(adapter, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": "1",
                    "method": "tasks/send",
                    "params": {
                        "goal_id": "g_utf8",
                        "to_principal_id": "agent_mail",
                        "idempotency_key": "utf8-bearer-1",
                        "message": {"parts": [{"type": "text", "text": "hello"}]},
                    },
                }
            ).encode("utf-8")
            raw_req = (
                b"POST /a2a HTTP/1.1\r\n"
                + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
                + b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Authorization: Bearer "
                + token.encode("utf-8")
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(raw_req)
                resp = b""
                while chunk := sock.recv(4096):
                    resp += chunk
            status_line = resp.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            assert "200" in status_line, f"Expected 200 OK, got: {status_line}"
        finally:
            srv.shutdown()
            srv.server_close()


def test_dev1_low2_non_host_glob_rejects_email_and_url_targets() -> None:
    """LOW-2: Non-host globs like 'repo-*' never match email addresses or URLs."""
    assert target_matches("repo-*", "repo-alpha")
    assert not target_matches("repo-*", "repo-x@evil.example")
    assert not target_matches("repo-*", "https://repo-x.evil.example/path")
    assert target_matches("repo-*@example.com", "repo-x@example.com")
    assert not target_matches("repo-*@example.com", "repo-x@evil.example")

    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(goal_id="g1", name="G1", actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="k1",
            title="t",
            actor=keys["agent_lead"],
        )
        ledger.grant_permission(
            agent_id="agent_mail",
            action="email",
            target_pattern="repo-*",
            actor=keys["human_alex"],
        )
        act = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            target="repo-x@evil.example",
            content="hi",
            actor=keys["agent_mail"],
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(act.action_id, actor=keys["agent_mail"])


def test_dev1_low3_cross_agent_cannot_edit_cancel_or_fail_another_agents_action() -> None:
    """LOW-3: Only the action's creator or a registered human may edit, cancel, or fail an action."""
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(goal_id="g1", name="G1", actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="k1",
            title="t",
            actor=keys["agent_lead"],
        )
        act = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            target="buyer@example.com",
            content="hello",
            actor=keys["agent_mail"],
            submit_for_approval=True,
        )
        with pytest.raises(AuthorizationError):
            ledger.update_action_draft(act.action_id, content="tampered", actor=keys["agent_lead"])
        with pytest.raises(AuthorizationError):
            ledger.cancel_action(act.action_id, actor=keys["agent_lead"], reason="sabotage")
        with pytest.raises(AuthorizationError):
            ledger.mark_action_failed(act.action_id, actor=keys["agent_lead"], reason="sabotage")

        # Creator and human are still allowed
        ledger.update_action_draft(act.action_id, content="updated by creator", actor=keys["agent_mail"])
        ledger.cancel_action(act.action_id, actor=keys["human_alex"], reason="human override")


@pytest.mark.parametrize(
    "sql,expected_table",
    [
        ("UPDATE tasks SET title = 'forged' WHERE task_id = ?", "tasks"),
        ("UPDATE handoffs SET channel = 'direct' WHERE task_id = ?", "handoffs"),
        ("UPDATE usage_costs SET cost_usd = 999.0 WHERE task_id = ?", "usage_costs"),
        ("UPDATE outcomes SET outcome_type = 'forged' WHERE task_id = ?", "outcomes"),
        ("UPDATE decisions SET choice = 'forged' WHERE task_id = ?", "decisions"),
        ("UPDATE goal_budgets SET max_cost_usd = 9999.0 WHERE goal_id = 'g1'", "goal_budgets"),
        ("UPDATE approvals SET reason = 'forged' WHERE action_id = ?", "approvals"),
        ("UPDATE principals SET name = 'Forged Name' WHERE principal_id = 'agent_mail'", "principals"),
        ('UPDATE actions SET receipt_json = \'{"forged":true}\' WHERE action_id = ?', "actions"),
    ],
)
def test_dev1_low4_verify_chain_reconciles_all_state_tables_and_audit_columns(
    tmp_path, sql: str, expected_table: str
) -> None:
    """LOW-4: verify_chain reconciles tasks, handoffs, usage_costs, outcomes, decisions, goal_budgets, approvals.reason, principals.name, actions.receipt_json."""
    db_file = str(tmp_path / f"low4_{expected_table}.db")
    with RunLedger(db_file) as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(goal_id="g1", name="G1", actor=keys["human_alex"])
        ledger.set_goal_budget(goal_id="g1", max_cost_usd=5.0, actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="k1",
            title="Original title",
            actor=keys["agent_lead"],
        )
        ledger.attach_decision_ref(
            task_id=task.task_id, choice="send", confidence=0.9, actor=keys["agent_mail"]
        )
        ledger.record_cost(task_id=task.task_id, cost_usd=0.05, actor=keys["agent_mail"])
        act = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            target="buyer@example.com",
            content="hi",
            actor=keys["agent_mail"],
            submit_for_approval=True,
        )
        ledger.record_approval(
            action_id=act.action_id,
            actor=keys["human_alex"],
            decision="approved",
            reason="looks good",
        )
        ledger.execute_action(act.action_id, actor=keys["agent_mail"], receipt={"msg_id": "m1"})
        ledger.record_outcome(
            outcome_type="reply", task_id=task.task_id, action_id=act.action_id, actor=keys["human_alex"]
        )
        ok, _, err = ledger.verify_chain()
        assert ok and err is None

    conn = sqlite3.connect(db_file)
    if "?" in sql:
        param = act.action_id if "action_id" in sql else task.task_id
        conn.execute(sql, (param,))
    else:
        conn.execute(sql)
    conn.commit()
    conn.close()

    with RunLedger(db_file) as ledger:
        ok, _, err = ledger.verify_chain()
        assert not ok
        assert err is not None and expected_table in err


def test_dev1_low5_storage_refuses_symlinked_db_paths(tmp_path) -> None:
    """LOW-5: Refuses both dangling and existing symlinks as ledger DB paths."""
    dangling = tmp_path / "dangling.db"
    target = tmp_path / "created_via_dangling.db"
    os.symlink(target, dangling)
    with pytest.raises(ValueError, match="symlink"):
        RunLedger(str(dangling))
    assert not target.exists()

    real_db = tmp_path / "real.db"
    with RunLedger(str(real_db)):
        pass
    existing_link = tmp_path / "link.db"
    os.symlink(real_db, existing_link)
    with pytest.raises(ValueError, match="symlink"):
        RunLedger(str(existing_link))


def test_dev1_low6_a2a_nonce_cache_bounded_per_principal_and_globally() -> None:
    """LOW-6: A2A nonce cache enforces per-principal and global bounds."""
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        adapter = A2AHttpAdapter(
            ledger,
            server_signing_key=keys["agent_lead"],
            max_nonce_cache_size=5,
            max_nonces_per_principal=3,
        )
        body = b'{"jsonrpc":"2.0","id":"1","method":"tasks/get","params":{"id":"x"}}'
        for _ in range(3):
            headers = sign_http_body(keys["agent_lead"], body)
            who, _ = adapter.authenticate(headers, body)
            assert who == "agent_lead"
        # 4th unique nonce from same principal hits per-principal cap
        with pytest.raises(AuthenticationError, match="capacity"):
            adapter.authenticate(sign_http_body(keys["agent_lead"], body), body)
        # Different principal can fill up to global cap (2 more -> total 5)
        for _ in range(2):
            headers = sign_http_body(keys["agent_mail"], body)
            who, _ = adapter.authenticate(headers, body)
            assert who == "agent_mail"
        # 6th total hits global cap
        with pytest.raises(AuthenticationError, match="capacity"):
            adapter.authenticate(sign_http_body(keys["human_alex"], body), body)


def test_dev1_low7_last_human_cannot_be_demoted_and_bootstrap_never_reopens(tmp_path) -> None:
    """LOW-7: Cannot demote last human, and bootstrap never reopens after a human ever existed."""
    db_file = str(tmp_path / "low7.db")
    with RunLedger(db_file) as ledger:
        keys = register_keys(ledger)
        # Demoting the only human must fail
        with pytest.raises(InvalidStateTransitionError, match="last remaining human"):
            ledger.change_principal_kind("human_alex", "agent", actor=keys["human_alex"])

        # Even if a DB attacker directly flips human_alex's kind to agent in SQLite,
        # bootstrap must NOT reopen because a human registration event already exists.
        ledger.storage.conn.execute("UPDATE principals SET kind = 'agent' WHERE principal_id = 'human_alex'")
        ledger.storage.conn.commit()
        rogue = SigningKey.generate("human_rogue")
        with pytest.raises(Exception):
            ledger.register_principal(
                principal_id="human_rogue",
                name="Rogue Human",
                kind="human",
                actor=rogue,
            )
