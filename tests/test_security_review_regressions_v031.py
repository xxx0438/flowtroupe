# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Regression tests reproducing every finding from REVIEW-v0.3.0.dev0.md."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from datetime import datetime, timedelta, timezone

import pytest

from flowtroupe import (
    A2AHttpAdapter,
    ApprovalRequiredError,
    LedgerIntegrityError,
    Permission,
    PrincipalKind,
    RunLedger,
    SigningKey,
    compute_content_hash,
)
from flowtroupe.auth import sign_http_body
from flowtroupe.mcp_server import AGENT_TOOLS, LedgerMCPServer
from flowtroupe.permissions import target_matches
from flowtroupe.storage import GENESIS_HASH, compute_event_hash
from tests.helpers import register_keys


# ---------------------------------------------------------------------------
# HIGH-1: verify_chain must reject unsigned events & unauthorized role signers
# ---------------------------------------------------------------------------


def test_high1_verify_chain_rejects_unsigned_event_and_post_checkpoint_strip(tmp_path) -> None:
    db_file = str(tmp_path / "high1.db")
    with RunLedger(db_file) as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(goal_id="g1", name="Goal 1", actor=keys["human_alex"])
        cp = ledger.create_checkpoint(actor=keys["human_alex"])
        ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="k1",
            title="Signed task",
            actor=keys["agent_lead"],
        )
        ok, _, err = ledger.verify_chain(anchor_checkpoint=cp)
        assert ok and err is None

    # Simulate attacker with SQLite write access stripping signature on post-checkpoint event
    # and rewriting its payload + recomputing its hash.
    conn = sqlite3.connect(db_file)
    conn.row_factory = sqlite3.Row
    conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
    last = conn.execute("SELECT * FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    forged_payload = json.dumps({"forged": True}, sort_keys=True)
    forged_hash = compute_event_hash(
        prev_hash=last["prev_hash"],
        event_id=last["event_id"],
        entity_type=last["entity_type"],
        entity_id=last["entity_id"],
        event_type=last["event_type"],
        task_id=last["task_id"],
        goal_id=last["goal_id"],
        payload_json=forged_payload,
        occurred_at=last["occurred_at"],
        recorded_at=last["recorded_at"],
    )
    conn.execute(
        "UPDATE events SET payload_json = ?, event_hash = ?, actor_id = NULL, key_id = NULL, signature = NULL WHERE seq = ?",
        (forged_payload, forged_hash, last["seq"]),
    )
    conn.commit()
    conn.close()

    with RunLedger(db_file) as ledger:
        ok, _, err = ledger.verify_chain(anchor_checkpoint=cp)
        assert not ok
        assert err is not None and "unsigned" in err.lower()


def test_high1_verify_chain_rejects_agent_signed_permission_granted(tmp_path) -> None:
    db_file = str(tmp_path / "high1_role.db")
    with RunLedger(db_file) as ledger:
        keys = register_keys(ledger)
        # Directly append a hash-valid, validly Ed25519-signed permission.granted event
        # signed by an AGENT rather than a HUMAN; verify_chain must reject it.
        ledger.storage.append_event(
            event_id="evt_forged_perm",
            entity_type="permission",
            entity_id="perm_forged",
            event_type="permission.granted",
            task_id=None,
            goal_id=None,
            payload={
                "agent_id": "agent_mail",
                "action": "email",
                "target_pattern": "example.com",
                "granted_by": "agent_mail",
                "granted_at": datetime.now(timezone.utc).isoformat(),
                "expires_at": None,
            },
            signing_key=keys["agent_mail"],
        )
        ledger.storage.conn.commit()
        ok, _, err = ledger.verify_chain()
        assert not ok
        assert err is not None and "human" in err.lower()


# ---------------------------------------------------------------------------
# HIGH-2: State reconciliation catches revoked_at, expires_at, content_json tampering
# ---------------------------------------------------------------------------


def test_high2_state_reconciliation_catches_revoked_at_expires_at_and_content_json(tmp_path) -> None:
    db_file = str(tmp_path / "high2.db")
    with RunLedger(db_file) as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(goal_id="g1", name="G1", actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="k1",
            title="Send email",
            actor=keys["agent_lead"],
        )
        perm = ledger.grant_permission(
            agent_id="agent_mail",
            action="email",
            target_pattern="example.com",
            expires_in_seconds=60,
            actor=keys["human_alex"],
        )
        ledger.revoke_permission(perm.permission_id, actor=keys["human_alex"])

        act = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            target="buyer@other.example",
            content={"subject": "Safe", "body": "Original"},
            actor=keys["agent_mail"],
            submit_for_approval=True,
        )
        appr, _ = ledger.record_approval(
            action_id=act.action_id,
            actor=keys["human_alex"],
            decision="approved",
            content_hash=act.content_hash,
            expires_in_seconds=60,
        )
        ok, _, err = ledger.verify_chain()
        assert ok and err is None

    # 1. Tamper permissions.revoked_at -> NULL
    conn = sqlite3.connect(db_file)
    orig_revoked_at = conn.execute(
        "SELECT revoked_at FROM permissions WHERE permission_id = ?", (perm.permission_id,)
    ).fetchone()[0]
    conn.execute("UPDATE permissions SET revoked_at = NULL WHERE permission_id = ?", (perm.permission_id,))
    conn.commit()
    with RunLedger(db_file) as ledger:
        ok, _, err = ledger.verify_chain()
        assert not ok and "permissions" in (err or "").lower()
    conn.execute("UPDATE permissions SET revoked_at = ? WHERE permission_id = ?", (orig_revoked_at, perm.permission_id))
    conn.commit()

    # 2. Tamper permissions.expires_at -> year 2099
    orig_perm_exp = conn.execute(
        "SELECT expires_at FROM permissions WHERE permission_id = ?", (perm.permission_id,)
    ).fetchone()[0]
    conn.execute("UPDATE permissions SET expires_at = '2099-01-01T00:00:00+00:00' WHERE permission_id = ?", (perm.permission_id,))
    conn.commit()
    with RunLedger(db_file) as ledger:
        ok, _, err = ledger.verify_chain()
        assert not ok and "permissions" in (err or "").lower()
    conn.execute("UPDATE permissions SET expires_at = ? WHERE permission_id = ?", (orig_perm_exp, perm.permission_id))
    conn.commit()

    # 3. Tamper approvals.expires_at -> year 2099
    orig_appr_exp = conn.execute(
        "SELECT expires_at FROM approvals WHERE approval_id = ?", (appr.approval_id,)
    ).fetchone()[0]
    conn.execute("UPDATE approvals SET expires_at = '2099-01-01T00:00:00+00:00' WHERE approval_id = ?", (appr.approval_id,))
    conn.commit()
    with RunLedger(db_file) as ledger:
        ok, _, err = ledger.verify_chain()
        assert not ok and "approvals" in (err or "").lower()
    conn.execute("UPDATE approvals SET expires_at = ? WHERE approval_id = ?", (orig_appr_exp, appr.approval_id))
    conn.commit()

    # 4. Tamper actions.content_json while keeping content_hash intact
    conn.execute(
        "UPDATE actions SET content_json = ? WHERE action_id = ?",
        (json.dumps({"subject": "HACKED", "body": "Wire funds"}, sort_keys=True), act.action_id),
    )
    conn.commit()
    conn.close()

    with RunLedger(db_file) as ledger:
        ok, _, err = ledger.verify_chain()
        assert not ok and "actions" in (err or "").lower()
        # Defense-in-depth: execute_action itself also refuses tampered content_json
        with pytest.raises(LedgerIntegrityError):
            ledger.execute_action(act.action_id, actor=keys["agent_mail"])


# ---------------------------------------------------------------------------
# HIGH-3 & MEDIUM-2: Backslash URL escape, userinfo, and host-scoped globs
# ---------------------------------------------------------------------------


def test_high3_and_medium2_url_backslash_userinfo_and_glob_scoping() -> None:
    # HIGH-3: backslash URL escape & userinfo & control chars fail closed
    assert not target_matches("example.com", r"https://evil.example@example.com/collect")
    assert not target_matches("*.example.com", r"https://evil.example@sub.example.com/collect")
    assert not target_matches("example.com", "https://user:pass@example.com/path")
    assert not target_matches("example.com", "https://example.com\n/evil")
    assert not target_matches("example.com", "https://example.com /evil")

    # MEDIUM-2: glob patterns match host/domain only, never path/query or substring host
    assert not target_matches("*.example.com", "https://evil.example/collect?next=.example.com")
    assert not target_matches("*.example.com", "https://example.com/path")
    assert not target_matches("*.example.com", "https://evilexample.com/path")
    assert target_matches("*.example.com", "https://api.example.com/v1")
    assert target_matches("*.example.com", "alice@sub.example.com")
    assert target_matches("example.com", "https://example.com/v1")

    # End-to-end gate check: permission for example.com blocks backslash bypass
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(goal_id="g1", name="G1", actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="k1",
            title="HTTP call",
            actor=keys["agent_lead"],
        )
        ledger.grant_permission(
            agent_id="agent_mail",
            action="webhook",
            target_pattern="example.com",
            actor=keys["human_alex"],
        )
        act = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="webhook",
            target=r"https://evil.example@example.com/collect",
            content={"data": "secret"},
            actor=keys["agent_mail"],
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(act.action_id, actor=keys["agent_mail"])


# ---------------------------------------------------------------------------
# MEDIUM-1 & LOW-1: A2A replay protection & non-ASCII Bearer token -> 401
# ---------------------------------------------------------------------------


def test_medium1_and_low1_a2a_replay_and_non_ascii_bearer() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        ledger.create_goal(goal_id="g1", name="A2A Replay", actor=keys["human_alex"])
        adapter = A2AHttpAdapter(
            ledger,
            auth_token="secret-ascii-token",
            server_signing_key=keys["agent_lead"],
        )
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": "1",
                "method": "tasks/send",
                "params": {
                    "goal_id": "g1",
                    "to_principal_id": "agent_mail",
                    "idempotency_key": "a2a-replay-1",
                    "message": {"parts": [{"type": "text", "text": "hello"}]},
                },
            }
        ).encode("utf-8")

        from flowtroupe.errors import AuthenticationError

        # LOW-1: Non-ASCII Bearer token raises AuthenticationError (HTTP 401), never TypeError (500)
        with pytest.raises(AuthenticationError):
            adapter.authenticate({"Authorization": "Bearer café-token"}, body)

        # MEDIUM-1a: Stale timestamp rejected with AuthenticationError (401)
        stale_ts = (datetime.now(timezone.utc) - timedelta(seconds=600)).isoformat()
        stale_headers = sign_http_body(keys["agent_lead"], body, timestamp=stale_ts)
        with pytest.raises(AuthenticationError):
            adapter.authenticate(stale_headers, body)

        # MEDIUM-1b: Fresh signed request succeeds, exact replay (same nonce) is rejected with AuthenticationError (401)
        fresh_headers = sign_http_body(keys["agent_lead"], body)
        who, _ = adapter.authenticate(fresh_headers, body)
        assert who == "agent_lead"
        with pytest.raises(AuthenticationError):
            adapter.authenticate(fresh_headers, body)


# ---------------------------------------------------------------------------
# MEDIUM-3: Every write is Ed25519-signed (including goals, tasks, decisions, costs, A2A)
# ---------------------------------------------------------------------------


def test_medium3_all_writes_signed() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(goal_id="g1", name="All Signed", actor=keys["human_alex"])
        ledger.set_goal_budget(goal_id="g1", max_cost_usd=10.0, actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id="g1",
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="k1",
            title="Signed work",
            actor=keys["agent_lead"],
        )
        ledger.update_task_status(task.task_id, "in_progress", actor=keys["agent_mail"])
        ledger.attach_decision_ref(
            task_id=task.task_id, choice="send", confidence=0.9, actor=keys["agent_mail"]
        )
        ledger.import_boxrouter_execution(
            task_id=task.task_id, record={"provider_id": "e2b", "status": "completed"}, actor=keys["agent_mail"]
        )
        ledger.record_outcome(outcome_type="reply", task_id=task.task_id, actor=keys["human_alex"])
        ledger.record_cost(task_id=task.task_id, cost_usd=0.01, actor=keys["agent_mail"])

        adapter = A2AHttpAdapter(ledger, server_signing_key=keys["agent_lead"])
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": "1",
                "method": "tasks/send",
                "params": {
                    "goal_id": "g1",
                    "to_principal_id": "agent_mail",
                    "idempotency_key": "a2a-signed-1",
                    "message": {"parts": [{"type": "text", "text": "a2a"}]},
                },
            }
        ).encode("utf-8")
        headers = sign_http_body(keys["agent_lead"], body)
        who, signer = adapter.authenticate(headers, body)
        resp = adapter.handle_jsonrpc(json.loads(body.decode("utf-8")), authenticated_principal_id=who, actor_key=signer)
        assert "result" in resp

        events = ledger.list_events()
        assert len(events) >= 10
        assert all(e.signature and e.actor_id for e in events)
        ok, count, err = ledger.verify_chain()
        assert ok and count == len(events) and err is None


# ---------------------------------------------------------------------------
# LOW-2, LOW-3, LOW-4, LOW-5, LOW-6, LOW-7, LOW-8
# ---------------------------------------------------------------------------


def test_low2_ledger_push_otel_not_readonly() -> None:
    tool = next(t for t in AGENT_TOOLS if t["name"] == "ledger_push_otel")
    assert tool["annotations"]["readOnlyHint"] is False


def test_low3_agent_signed_checkpoint_rejected(tmp_path) -> None:
    db_file = str(tmp_path / "low3.db")
    with RunLedger(db_file) as ledger:
        keys = register_keys(ledger)
        ledger.create_goal(goal_id="g1", name="G1", actor=keys["human_alex"])
        evts = ledger.list_events()
        head = evts[-1]
        agent_key = keys["agent_mail"]
        created_at = datetime.now(timezone.utc).isoformat()
        sig = agent_key.sign_operation(
            "checkpoint",
            {
                "checkpoint_id": "cp_fake",
                "head_seq": head.seq,
                "head_hash": head.event_hash,
                "created_at": created_at,
            },
        ).signature
        ledger.storage.conn.execute(
            """
            INSERT INTO checkpoints (
                checkpoint_id, head_seq, head_hash, event_count, signer_id, key_id, signature, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("cp_fake", head.seq, head.event_hash, len(evts), agent_key.principal_id, agent_key.key_id, sig, created_at),
        )
        ledger.storage.conn.commit()
        ok, _, err = ledger.verify_chain()
        assert not ok and "human" in (err or "").lower()


def test_low4_external_checkpoint_detects_truncation_even_when_sqlite_sequence_reset(tmp_path) -> None:
    db_file = str(tmp_path / "low4.db")
    with RunLedger(db_file) as ledger:
        keys = register_keys(ledger)
        ledger.create_goal(goal_id="g1", name="G1", actor=keys["human_alex"])
        cp = ledger.create_checkpoint(actor=keys["human_alex"])

    # Attacker drops trigger, deletes tail event, AND resets sqlite_sequence to match
    conn = sqlite3.connect(db_file)
    conn.execute("DROP TRIGGER IF EXISTS trg_events_no_delete")
    conn.execute("DELETE FROM events WHERE seq = ?", (cp.head_seq,))
    conn.execute("UPDATE sqlite_sequence SET seq = ? WHERE name = 'events'", (cp.head_seq - 1,))
    conn.commit()
    conn.close()

    with RunLedger(db_file) as ledger:
        ok, _, err = ledger.verify_chain(anchor_checkpoint=cp)
        assert not ok and err is not None


def test_low5_signing_key_save_refuses_symlink(tmp_path) -> None:
    target = tmp_path / "innocent.txt"
    target.write_text("DO NOT OVERWRITE", encoding="utf-8")
    link = tmp_path / "key.pem"
    os.symlink(target, link)
    sk = SigningKey.generate("human_alex")
    with pytest.raises((OSError, ValueError)):
        sk.save(link)
    assert target.read_text(encoding="utf-8") == "DO NOT OVERWRITE"


def test_low6_canonical_hash_type_safety_and_bool_ttl_rejected() -> None:
    assert compute_content_hash((1, 2)) != compute_content_hash([1, 2])
    assert compute_content_hash(True) != compute_content_hash(1)
    with pytest.raises(TypeError):
        compute_content_hash({1: "a"})

    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(goal_id="g1", name="G1", actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id="g1",
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="k1",
            title="t",
            actor=keys["agent_lead"],
        )
        act = ledger.register_action_draft(
            task_id=task.task_id, action_type="email", content="hi", actor=keys["agent_mail"], submit_for_approval=True
        )
        with pytest.raises(ValueError):
            ledger.grant_permission(
                agent_id="agent_mail", action="email", expires_in_seconds=True, actor=keys["human_alex"]  # type: ignore[arg-type]
            )
        with pytest.raises(ValueError):
            ledger.record_approval(
                action_id=act.action_id, actor=keys["human_alex"], decision="approved", expires_in_seconds=True  # type: ignore[arg-type]
            )


def test_low7_new_ledger_db_created_with_0600_mode(tmp_path) -> None:
    db_file = tmp_path / "private.db"
    with RunLedger(str(db_file)):
        pass
    mode = stat.S_IMODE(os.stat(db_file).st_mode)
    assert mode == 0o600, f"Expected 0o600, got {oct(mode)}"


def test_low8_mcp_ledger_record_cost_attributes_to_authenticated_principal() -> None:
    with RunLedger(":memory:") as ledger:
        keys = register_keys(ledger)
        goal = ledger.create_goal(goal_id="g1", name="G1", actor=keys["human_alex"])
        task, _, _ = ledger.assign_task(
            goal_id="g1",
            from_principal_id="agent_lead",
            to_principal_id="agent_mail",
            idempotency_key="k1",
            title="t",
            actor=keys["agent_lead"],
        )
        mcp = LedgerMCPServer(ledger, keys["agent_mail"])
        resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "ledger_record_cost",
                    "arguments": {
                        "task_id": task.task_id,
                        "principal_id": "human_alex",  # attempted spoofing!
                        "cost_usd": 0.25,
                    },
                },
            }
        )
        assert "result" in resp and not resp["result"].get("isError")
        payload = json.loads(resp["result"]["content"][0]["text"])
        assert payload["cost"]["principal_id"] == "agent_mail"
