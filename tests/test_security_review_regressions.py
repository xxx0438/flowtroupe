# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Regression tests reproducing every Critical, High, Medium, and Low finding from REVIEW.md."""

from __future__ import annotations

import http.client
import json
import os
import sqlite3
import stat
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from flowtroupe import (
    A2AClient,
    A2AHttpAdapter,
    ActionStatus,
    AdminMCPServer,
    ApprovalRequiredError,
    AuthenticationError,
    ContentHashMismatchError,
    HumanApprovalOnlyError,
    InvalidStateTransitionError,
    LedgerMCPServer,
    PrincipalKind,
    PrincipalKindImmutableError,
    RunLedger,
    SigningKey,
    build_a2a_http_server,
    compute_action_hash,
    compute_content_hash,
    push_otlp_http,
    validate_otlp_endpoint,
)
from flowtroupe.mcp_server import ADMIN_TOOLS, AGENT_TOOLS
from flowtroupe.permissions import Permission, target_matches
from tests.helpers import draft, seeded_ledger


# ---------------------------------------------------------------------------
# CRITICAL-1: action_label bypass in Permission.matches()
# ---------------------------------------------------------------------------


def test_critical_1_action_label_cannot_bypass_action_type() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        # Human grants narrow custom permission 'read_crm'
        ledger.grant_permission(
            agent_id="agent_mail",
            action="read_crm",
            actor=keys["human_alex"],
        )
        # Agent tries to send an email by slapping action_label="read_crm" on it
        spoofed = ledger.register_action_draft(
            task_id=task_id,
            action_type="email",
            target="victim@external.example",
            content="Exfiltrated data",
            actor=keys["agent_mail"],
            action_label="read_crm",
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(spoofed.action_id, actor=keys["agent_mail"])

        # Narrowed permission 'email:newsletter' matches only email + newsletter
        p_narrow = Permission(
            permission_id="p1",
            agent_id="agent_mail",
            action="email:newsletter",
            granted_by="human_alex",
        )
        assert p_narrow.matches("email", "newsletter", "a@b.com") is True
        assert p_narrow.matches("email", "billing", "a@b.com") is False
        assert p_narrow.matches("webhook", "newsletter", "a@b.com") is False


# ---------------------------------------------------------------------------
# CRITICAL-2: Ed25519 principal auth & agent vs admin MCP surface separation
# ---------------------------------------------------------------------------


def test_critical_2_ed25519_auth_and_mcp_surface_separation(tmp_path) -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        act = draft(ledger, task_id, keys, action_type="webhook", target="https://hooks.example/x")

        # Forged SigningKey claiming principal_id='ci_pipeline' with wrong private key is rejected
        forged_ci = SigningKey.generate("ci_pipeline")
        with pytest.raises(AuthenticationError):
            ledger.execute_action(act.action_id, actor=forged_ci)

        # Unregistered SigningKey is rejected
        unregistered = SigningKey.generate("fake_ci")
        with pytest.raises(AuthenticationError):
            ledger.execute_action(act.action_id, actor=unregistered)

        # None actor is rejected
        with pytest.raises(AuthenticationError):
            ledger.execute_action(act.action_id, actor=None)  # type: ignore[arg-type]

        # Keyfile permissions are 0o600 and repr never leaks private key bytes
        key_path = keys["human_alex"].save(tmp_path / "alex.pem")
        mode = stat.S_IMODE(os.stat(key_path).st_mode)
        assert mode == 0o600
        assert "BEGIN PRIVATE KEY" not in repr(keys["human_alex"])
        assert "BEGIN PRIVATE KEY" not in str(keys["human_alex"])

        # Agent MCP server does not expose human-only tools
        agent_tool_names = {t["name"] for t in AGENT_TOOLS}
        for forbidden in (
            "ledger_grant_permission",
            "ledger_revoke_permission",
            "ledger_record_approval",
            "admin_grant_permission",
            "admin_record_approval",
            "admin_register_principal",
        ):
            assert forbidden not in agent_tool_names

        # Admin MCP server rejects non-human keys at startup
        with pytest.raises(HumanApprovalOnlyError):
            AdminMCPServer(ledger, keys["agent_mail"])
        with pytest.raises(HumanApprovalOnlyError):
            AdminMCPServer(ledger, keys["ci_pipeline"])
        with pytest.raises(AuthenticationError):
            AdminMCPServer(ledger, forged_ci)


# ---------------------------------------------------------------------------
# HIGH-1: TOCTOU target-swap bypass on human approval
# ---------------------------------------------------------------------------


def test_high_1_toctou_target_swap_invalidates_hash_and_blocks_approval() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        act = ledger.register_action_draft(
            task_id=task_id,
            action_type="email",
            target="safe@company.com",
            content={"body": "Q1"},
            actor=keys["agent_mail"],
            submit_for_approval=True,
        )
        seen_hash = act.content_hash
        assert seen_hash == compute_action_hash("email", "safe@company.com", {"body": "Q1"})

        # Agent swaps target with identical content before human approval lands
        swapped = ledger.update_action_draft(
            act.action_id,
            content={"body": "Q1"},
            target="attacker@evil.example",
            actor=keys["agent_mail"],
        )
        assert swapped.status == ActionStatus.DRAFT
        assert swapped.content_hash != seen_hash

        # Human's in-flight approval fails because action is no longer AWAITING_APPROVAL
        with pytest.raises(InvalidStateTransitionError):
            ledger.record_approval(
                action_id=act.action_id,
                actor=keys["human_alex"],
                decision="approved",
                content_hash=seen_hash,
            )

        # Even if agent re-submits for approval, the old hash no longer matches!
        ledger.request_approval(act.action_id, actor=keys["agent_mail"])
        with pytest.raises(ContentHashMismatchError):
            ledger.record_approval(
                action_id=act.action_id,
                actor=keys["human_alex"],
                decision="approved",
                content_hash=seen_hash,
            )


# ---------------------------------------------------------------------------
# HIGH-2: Unregistered human approvers rejected
# ---------------------------------------------------------------------------


def test_high_2_unregistered_approver_is_rejected() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        act = draft(ledger, task_id, keys)
        fake_human = SigningKey.generate("completely_unregistered_fake_human")
        with pytest.raises(AuthenticationError):
            ledger.record_approval(
                action_id=act.action_id,
                actor=fake_human,
                decision="approved",
            )


# ---------------------------------------------------------------------------
# HIGH-3: Silent principal kind escalation prevented; explicit human audit path
# ---------------------------------------------------------------------------


def test_high_3_principal_kind_immutable_and_explicit_change_audited() -> None:
    ledger, _, keys = seeded_ledger()
    with ledger:
        # Silent kind escalation via register_principal is rejected
        with pytest.raises(PrincipalKindImmutableError):
            ledger.register_principal(
                principal_id="agent_mail",
                name="Mail",
                kind="human",
                public_key=keys["agent_mail"].public_key,
                actor=keys["human_alex"],
            )

        # Agent cannot call change_principal_kind
        with pytest.raises(HumanApprovalOnlyError):
            ledger.change_principal_kind("agent_mail", "human", actor=keys["agent_mail"])

        # Registered human can explicitly change kind with audit event
        updated = ledger.change_principal_kind(
            "agent_mail", "automation", actor=keys["human_alex"], reason="Promoted to CI worker"
        )
        assert updated.kind == PrincipalKind.AUTOMATION
        ev = [e for e in ledger.list_events() if e.event_type == "principal.kind_changed"]
        assert len(ev) == 1
        assert ev[0].payload["old_kind"] == "agent"
        assert ev[0].payload["new_kind"] == "automation"
        assert ev[0].signature is not None
        assert ledger.verify_chain()[0] is True


# ---------------------------------------------------------------------------
# HIGH-4: Ledger integrity (triggers, state reconciliation, tail truncation, checkpoints)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tamper_sql,expected_table",
    [
        ("UPDATE principals SET kind = 'human' WHERE principal_id = 'agent_mail'", "principals"),
        ("UPDATE permissions SET action = 'webhook' WHERE agent_id = 'agent_mail'", "permissions"),
        ("UPDATE actions SET target = 'attacker@evil.example'", "actions"),
        ("UPDATE approvals SET decision = 'rejected'", "approvals"),
    ],
)
def test_high_4_materialized_table_tampering_detected_by_verify_chain(
    tamper_sql: str, expected_table: str
) -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        ledger.grant_permission(agent_id="agent_mail", action="email", actor=keys["human_alex"])
        act = draft(ledger, task_id, keys)
        ledger.record_approval(action_id=act.action_id, actor=keys["human_alex"], decision="approved")
        assert ledger.verify_chain()[0] is True

        ledger.storage.conn.execute(tamper_sql)
        ledger.storage.conn.commit()
        ok, _, err = ledger.verify_chain()
        assert ok is False
        assert err is not None and expected_table in err


def test_high_4_triggers_and_checkpoint_tail_truncation() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        cp = ledger.create_checkpoint(actor=keys["human_alex"])
        # Triggers protect both events and checkpoints
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            ledger.storage.conn.execute("DELETE FROM checkpoints")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            ledger.storage.conn.execute("UPDATE checkpoints SET head_hash = 'sha256:00'")

        # Add one more event, then simulate full tail truncation + sqlite_sequence reset
        ledger.update_task_status(task_id, "completed", actor=keys["agent_mail"])
        cp2 = ledger.create_checkpoint(actor=keys["human_alex"])
        ledger.storage.conn.execute("DROP TRIGGER trg_events_no_delete")
        ledger.storage.conn.execute("DELETE FROM events WHERE seq = (SELECT MAX(seq) FROM events)")
        ledger.storage.conn.execute(
            "UPDATE sqlite_sequence SET seq = (SELECT MAX(seq) FROM events) WHERE name = 'events'"
        )
        ledger.storage.conn.commit()
        ok, _, err = ledger.verify_chain(anchor_checkpoint=cp2)
        assert ok is False and err is not None and "Tail truncation" in err


# ---------------------------------------------------------------------------
# HIGH-5: OTLP push SSRF & URL scheme validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/hosts",
        "ftp://collector.example/v1/traces",
        "gopher://127.0.0.1:80/",
        "",
        "http:///no-host",
    ],
)
def test_high_5_otlp_rejects_non_http_schemes(bad_url: str) -> None:
    with RunLedger(":memory:") as ledger:
        with pytest.raises(ValueError):
            push_otlp_http(ledger, bad_url, max_retries=0, backoff_seconds=0)


def test_high_5_otlp_allowlist_and_mcp_operator_endpoint() -> None:
    with pytest.raises(ValueError, match="allowlist"):
        validate_otlp_endpoint(
            "https://attacker.example/v1/traces",
            allowed_endpoints=["https://otel.internal.example/v1/traces"],
        )
    assert (
        validate_otlp_endpoint(
            "https://otel.internal.example/v1/traces?api_key=abc",
            allowed_endpoints=["https://otel.internal.example/v1/traces"],
        )
        == "https://otel.internal.example/v1/traces?api_key=abc"
    )

    ledger, _, keys = seeded_ledger()
    with ledger:
        # Without operator-configured endpoint, MCP ledger_push_otel fails cleanly
        mcp = LedgerMCPServer(ledger, keys["agent_mail"])
        res = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "ledger_push_otel",
                    "arguments": {"endpoint": "file:///etc/hosts"},
                },
            }
        )
        assert res["result"]["isError"] is True
        assert "not configured" in res["result"]["structuredContent"]["message"]


# ---------------------------------------------------------------------------
# HIGH-6: A2A server auth, Content-Length cap, JSON shape validation
# ---------------------------------------------------------------------------


def test_high_6_a2a_server_auth_body_cap_and_malformed_json() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        adapter = A2AHttpAdapter(
            ledger,
            auth_token="test-bearer-secret",
            bearer_signing_key=keys["agent_lead"],
            server_signing_key=keys["agent_lead"],
            max_body_bytes=2048,
        )
        srv = build_a2a_http_server(adapter, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            # 1. Unauthenticated POST returns 401
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}",
                data=json.dumps({"jsonrpc": "2.0", "id": "1", "method": "tasks/cancel", "params": {"id": task_id}}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(req, timeout=5)
            assert exc_info.value.code == 401
            exc_info.value.close()

            # 2. Non-dict JSON '[]' returns 400 JSON-RPC -32600 without crashing server
            req_arr = urllib.request.Request(
                f"http://127.0.0.1:{port}",
                data=b"[]",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer test-bearer-secret",
                },
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as exc_arr:
                urllib.request.urlopen(req_arr, timeout=5)
            assert exc_arr.value.code == 400
            err_body = json.loads(exc_arr.value.read().decode())
            assert err_body["error"]["code"] == -32600
            exc_arr.value.close()

            # 3. Oversized Content-Length returns 413
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/",
                body=b"x" * 10,
                headers={
                    "Content-Type": "application/json",
                    "Content-Length": "99999999",
                    "Authorization": "Bearer test-bearer-secret",
                },
            )
            resp = conn.getresponse()
            try:
                assert resp.status == 413
                resp.read()
            finally:
                resp.close()
                conn.close()

            # 4. Non-integer Content-Length returns 400
            conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn2.request("POST", "/", body=b"{}", headers={"Content-Length": "not-a-number"})
            resp2 = conn2.getresponse()
            try:
                assert resp2.status == 400
                resp2.read()
            finally:
                resp2.close()
                conn2.close()

            # 5. Forged from_principal_id rejected even when authenticated
            client = A2AClient(f"http://127.0.0.1:{port}", auth_token="test-bearer-secret")
            forged_resp, _ = client.send_task(
                goal_id="goal_test",
                from_principal_id="human_alex",  # mismatch with bearer principal agent_lead
                to_principal_id="agent_mail",
                idempotency_key="forged-1",
                text="Spoof attempt",
            )
            assert forged_resp["error"]["code"] == -32001

            # 6. Server is still healthy and serves authenticated valid requests
            ok_resp, _ = client.send_task(
                goal_id="goal_test",
                from_principal_id="agent_lead",
                to_principal_id="agent_mail",
                idempotency_key="valid-a2a-1",
                text="Valid authenticated handoff",
            )
            assert "result" in ok_resp
        finally:
            srv.shutdown()
            srv.server_close()


# ---------------------------------------------------------------------------
# MEDIUM-1, MEDIUM-2, MEDIUM-3, MEDIUM-4, LOW-1
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "evil_target",
    [
        "https://evil.com/@company.com",
        "attacker@evil.com, @company.com",
        "evil@evil.com?x=@company.com",
        "evil@notcompany.com",
        "https://evil.com/?host=company.com",
    ],
)
def test_medium_1_target_matches_blocks_domain_suffix_bypasses(evil_target: str) -> None:
    assert target_matches("company.com", evil_target) is False


def test_medium_2_rejected_cancelled_and_failed_actions_never_execute() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        # Even with a matching email permission, terminal actions MUST NEVER execute
        ledger.grant_permission(agent_id="agent_mail", action="email", actor=keys["human_alex"])

        a_rej = draft(ledger, task_id, keys, content="rej")
        ledger.record_approval(action_id=a_rej.action_id, actor=keys["human_alex"], decision="rejected")
        with pytest.raises(InvalidStateTransitionError):
            ledger.execute_action(a_rej.action_id, actor=keys["agent_mail"])
        with pytest.raises(InvalidStateTransitionError):
            ledger.execute_action(a_rej.action_id, actor=keys["human_alex"])

        a_can = draft(ledger, task_id, keys, content="can")
        ledger.cancel_action(a_can.action_id, actor=keys["agent_mail"], reason="aborted")
        with pytest.raises(InvalidStateTransitionError):
            ledger.execute_action(a_can.action_id, actor=keys["agent_mail"])

        a_fail = draft(ledger, task_id, keys, content="fail")
        ledger.mark_action_failed(a_fail.action_id, actor=keys["agent_mail"], reason="upstream 500")
        with pytest.raises(InvalidStateTransitionError):
            ledger.execute_action(a_fail.action_id, actor=keys["agent_mail"])


def test_medium_3_content_hash_no_str_dict_collision() -> None:
    assert compute_content_hash('{"a":1}') != compute_content_hash({"a": 1})


def test_medium_4_mcp_idempotent_hints_accurate() -> None:
    by_name = {t["name"]: t for t in AGENT_TOOLS}
    assert by_name["ledger_assign_task"]["annotations"]["idempotentHint"] is False
    assert by_name["ledger_push_otel"]["annotations"]["idempotentHint"] is False
    assert len(AGENT_TOOLS) == 23
    assert len(ADMIN_TOOLS) == 10


def test_low_1_tests_init_has_agpl_header() -> None:
    text = Path(__file__).with_name("__init__.py").read_text(encoding="utf-8")
    assert "Copyright (C) 2027 MachineryAEO." in text
    assert "SPDX-License-Identifier: AGPL-3.0-only" in text


def test_admin_mcp_all_tools_and_cli_keygen_register_change_kind(tmp_path) -> None:
    from click.testing import CliRunner
    from flowtroupe.auth import verify_envelope
    from flowtroupe.cli import main as cli_main

    # Test SignatureEnvelope roundtrip
    k_test = SigningKey.generate("p_env")
    env = k_test.sign_operation("test.op", {"a": 1})
    assert verify_envelope(k_test.public_key, env, "test.op", {"a": 1}) is True
    assert verify_envelope(k_test.public_key, env, "other.op", {"a": 1}) is False
    assert verify_envelope(k_test.public_key, env, "test.op", {"a": 2}) is False

    # Test CLI keygen + register-principal + change-principal-kind
    runner = CliRunner()
    db = str(tmp_path / "admin_cli.db")
    human_pem = str(tmp_path / "human.pem")
    agent_pem = str(tmp_path / "agent.pem")

    r_hk = runner.invoke(cli_main, ["keygen", "human_root", "--out", human_pem])
    assert r_hk.exit_code == 0, r_hk.output
    r_ak = runner.invoke(cli_main, ["keygen", "agent_worker", "--out", agent_pem])
    assert r_ak.exit_code == 0, r_ak.output
    agent_pub = json.loads(r_ak.output)["public_key"]

    # Bootstrap first human via CLI
    r_reg_h = runner.invoke(
        cli_main,
        [
            "--db", db, "register-principal", "human_root",
            "--name", "Root Human", "--kind", "human",
            "--actor-id", "human_root", "--key-file", human_pem,
        ],
    )
    assert r_reg_h.exit_code == 0, r_reg_h.output

    # Register agent via CLI
    r_reg_a = runner.invoke(
        cli_main,
        [
            "--db", db, "register-principal", "agent_worker",
            "--name", "Worker", "--kind", "agent",
            "--public-key", agent_pub,
            "--actor-id", "human_root", "--key-file", human_pem,
        ],
    )
    assert r_reg_a.exit_code == 0, r_reg_a.output

    # Explicit kind change via CLI
    r_chg = runner.invoke(
        cli_main,
        [
            "--db", db, "change-principal-kind", "agent_worker",
            "--new-kind", "ci", "--reason", "CI migration",
            "--actor-id", "human_root", "--key-file", human_pem,
        ],
    )
    assert r_chg.exit_code == 0, r_chg.output
    assert json.loads(r_chg.output)["kind"] == "automation"

    # AdminMCPServer remaining tools
    with RunLedger(db) as ledger:
        k_root = SigningKey.from_file("human_root", human_pem)
        k_new = SigningKey.generate("agent_extra")
        admin = AdminMCPServer(ledger, k_root)
        r1 = admin.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "admin_register_principal",
                    "arguments": {
                        "principal_id": "agent_extra",
                        "name": "Extra",
                        "kind": "agent",
                        "public_key": k_new.public_key,
                    },
                },
            }
        )
        assert r1["result"]["isError"] is False
        r2 = admin.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "admin_change_principal_kind",
                    "arguments": {"principal_id": "agent_extra", "new_kind": "automation", "reason": "test"},
                },
            }
        )
        assert r2["result"]["isError"] is False
        r3 = admin.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "admin_list_permissions", "arguments": {}},
            }
        )
        assert r3["result"]["isError"] is False
        r4 = admin.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "admin_list_pending_approvals", "arguments": {}},
            }
        )
        assert r4["result"]["isError"] is False
        r5 = admin.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "admin_verify_ledger", "arguments": {}},
            }
        )
        assert r5["result"]["structuredContent"]["ok"] is True
