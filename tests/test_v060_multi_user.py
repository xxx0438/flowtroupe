# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Comprehensive tests for FlowTroupe v0.6.0 multi-user console:
- User accounts (SQLite + live PostgreSQL), scrypt password hashing & policy
- Per-user Ed25519 signing keys encrypted at rest (scrypt -> AES-256-GCM)
- Every write signed as the logged-in human; agents can never log in
- Full Role x Route RBAC enforcement (admin, approver, operator, viewer)
- Persistent DB sessions surviving server restart + 423 unlock flow
- Cookie security flags (HttpOnly, SameSite=Strict, Secure on HTTPS), CSRF, lockout, audit events
- URL ?token= removed; scoped per-user API tokens (hashed in DB, role-capped)
- CLI user management (create, list, set-role, disable, enable, reset-password, token)
"""

from __future__ import annotations

import json
import os
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import pytest
from click.testing import CliRunner

from flowtroupe.auth import SigningKey
from flowtroupe.cli import main as cli_main
from flowtroupe.errors import AuthenticationError, AuthorizationError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import PrincipalKind
from flowtroupe.ui import build_ui_server
from flowtroupe.users import (
    ROLE_ALLOWED_OPS,
    UserManager,
    validate_password_policy,
)


def _http(
    url: str,
    *,
    method: str = "GET",
    body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, dict(resp.headers.items()), (json.loads(raw) if raw.startswith("{") else {"_raw": raw})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"_raw": raw}
        return exc.code, dict(exc.headers.items()), parsed


def _start_server(ledger: RunLedger, **kwargs: Any) -> Tuple[Any, str, threading.Thread]:
    srv = build_ui_server(ledger, host="127.0.0.1", port=0, **kwargs)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}", t


def _login(base: str, username: str, password: str, extra_headers: Optional[Dict[str, str]] = None) -> Tuple[str, str, Dict[str, str], Dict[str, Any]]:
    st, hdrs, data = _http(
        f"{base}/api/session",
        method="POST",
        body={"username": username, "password": password},
        headers=extra_headers,
    )
    assert st == 200, f"Login failed: {st} {data}"
    sc = hdrs.get("Set-Cookie") or ""
    cookie = sc.split(";")[0]
    return cookie, str(data["csrf"]), hdrs, data


def test_password_policy_and_encrypted_keys_at_rest(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        validate_password_policy("short1!")
    with pytest.raises(ValueError):
        validate_password_policy("alllowercase")
    with pytest.raises(ValueError):
        validate_password_policy("AliceStrong123!", username="alice")
    validate_password_policy("ValidPass123!")
    validate_password_policy("a long passphrase without symbols")

    db = tmp_path / "mu.db"
    ledger = RunLedger(str(db))
    try:
        um = UserManager(ledger)
        u = um.create_user(username="alice", display_name="Alice Admin", role="admin", password="StrongPassword1!")
        assert u["role"] == "admin"
        assert u["principal_id"].startswith("user_alice")

        # Raw DB row must NOT contain plaintext password or PEM header
        row = ledger.storage.conn.execute("SELECT password_hash, encrypted_private_key FROM users WHERE username='alice'").fetchone()
        assert "StrongPassword1!" not in str(row["password_hash"])
        assert str(row["password_hash"]).startswith("scrypt$")
        assert "BEGIN PRIVATE KEY" not in str(row["encrypted_private_key"])
        assert str(row["encrypted_private_key"]).startswith("aes256gcm$")

        # Agent principal can NEVER log in even if a row points to it
        _, admin_key = um.authenticate_password("alice", "StrongPassword1!")
        agent_key = SigningKey.generate("agent_bot")
        ledger.register_principal(
            principal_id="agent_bot", name="Bot", kind=PrincipalKind.AGENT, public_key=agent_key.public_key, actor=admin_key
        )
        ledger.storage.conn.execute(
            "INSERT INTO users (username, display_name, role, principal_id, password_hash, encrypted_private_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("agent_bot", "Bot", "admin", "agent_bot", str(row["password_hash"]), str(row["encrypted_private_key"]), "2027-01-01T00:00:00Z"),
        )
        ledger.storage.conn.commit()
        with pytest.raises(AuthenticationError, match="Invalid username or password"):
            um.authenticate_password("agent_bot", "StrongPassword1!")
    finally:
        ledger.close()


def test_rbac_role_x_route_matrix_and_per_user_signatures(tmp_path: Path) -> None:
    db = tmp_path / "rbac.db"
    ledger = RunLedger(str(db))
    try:
        um = UserManager(ledger)
        um.create_user(username="admin1", display_name="Admin One", role="admin", password="AdminPass123!")
        _, admin_key = um.authenticate_password("admin1", "AdminPass123!")
        um.create_user(username="approver1", display_name="Approver One", role="approver", password="ApproverPass1!", acting_admin_key=admin_key)
        um.create_user(username="operator1", display_name="Operator One", role="operator", password="OperatorPass1!", acting_admin_key=admin_key)
        um.create_user(username="viewer1", display_name="Viewer One", role="viewer", password="ViewerPass123!", acting_admin_key=admin_key)

        agent_key = SigningKey.generate("agent_worker")
        ledger.register_principal(principal_id="agent_worker", name="Worker", kind=PrincipalKind.AGENT, public_key=agent_key.public_key, actor=admin_key)
        goal = ledger.create_goal(name="RBAC Test Goal", actor=admin_key)
        task, *_ = ledger.assign_task(
            goal_id=goal.goal_id, from_principal_id=admin_key.principal_id, to_principal_id="agent_worker",
            idempotency_key="rbac_t1", title="Send email", actor=admin_key,
        )
        act1 = ledger.register_action_draft(
            task_id=task.task_id, action_type="email", target="c@example.com",
            content={"subject": "hi"}, submit_for_approval=True, actor=agent_key,
        )
        act2 = ledger.register_action_draft(
            task_id=task.task_id, action_type="email", target="d@example.com",
            content={"subject": "hi2"}, submit_for_approval=True, actor=agent_key,
        )

        srv, base, _ = _start_server(ledger, multi_user=True)
        try:
            # Cookie flags: HttpOnly + SameSite=Strict. Spoofed X-Forwarded-Proto is ignored
            # unless the server is started with trust_proxy=True.
            sessions = {}
            for uname, pw in [
                ("admin1", "AdminPass123!"),
                ("approver1", "ApproverPass1!"),
                ("operator1", "OperatorPass1!"),
                ("viewer1", "ViewerPass123!"),
            ]:
                cookie, csrf, hdrs, _ = _login(base, uname, pw, extra_headers={"X-Forwarded-Proto": "https"})
                sc = hdrs.get("Set-Cookie", "")
                assert "HttpOnly" in sc and "SameSite=Strict" in sc
                assert "Secure" not in sc
                sessions[uname] = {"Cookie": cookie, "X-CSRF-Token": csrf}

            # Read routes: all 4 roles allowed on /api/story, only admin on /api/users
            for uname in sessions:
                st, _, _ = _http(f"{base}/api/story", headers=sessions[uname])
                assert st == 200
                st_u, _, _ = _http(f"{base}/api/users", headers=sessions[uname])
                assert st_u == (200 if uname == "admin1" else 403)

            # Role x write routes matrix
            # 1. create_goal: admin/approver/operator -> 200; viewer -> 403
            for uname, expected in [("viewer1", 403), ("operator1", 200), ("approver1", 200), ("admin1", 200)]:
                st, _, data = _http(f"{base}/api/ops/create_goal", method="POST", body={"name": f"Goal by {uname}"}, headers=sessions[uname])
                assert st == expected, f"create_goal for {uname}: got {st} {data}"

            # 2. approve: viewer/operator -> 403; approver -> 200 (and signed as approver1!)
            for uname in ("viewer1", "operator1"):
                st, _, _ = _http(f"{base}/api/ops/approve", method="POST", body={"action_id": act1.action_id, "reason": "nope"}, headers=sessions[uname])
                assert st == 403
            st, _, data = _http(f"{base}/api/ops/approve", method="POST", body={"action_id": act1.action_id, "reason": "checked by approver"}, headers=sessions["approver1"])
            assert st == 200, data
            # Verify ledger recorded approval signed by approver1's own principal!
            approvals = ledger.list_approvals(action_id=act1.action_id)
            assert len(approvals) == 1
            assert approvals[0].approver_id == um.get_user("approver1")["principal_id"]

            # 3. deny: operator -> 403; admin -> 200
            st, _, _ = _http(f"{base}/api/ops/deny", method="POST", body={"action_id": act2.action_id, "reason": "no"}, headers=sessions["operator1"])
            assert st == 403
            st, _, _ = _http(f"{base}/api/ops/deny", method="POST", body={"action_id": act2.action_id, "reason": "denied by admin"}, headers=sessions["admin1"])
            assert st == 200

            # 4. grant_permission: viewer/operator/approver -> 403; admin -> 200
            for uname, expected in [("viewer1", 403), ("operator1", 403), ("approver1", 403), ("admin1", 200)]:
                st, _, _ = _http(
                    f"{base}/api/ops/grant_permission",
                    method="POST",
                    body={"agent_id": "agent_worker", "action": "email", "target_pattern": "example.com"},
                    headers=sessions[uname],
                )
                assert st == expected

            # 5. /api/users/create: non-admin -> 403; admin -> 200
            for uname in ("viewer1", "operator1", "approver1"):
                st, _, _ = _http(
                    f"{base}/api/users/create",
                    method="POST",
                    body={"username": "newu", "display_name": "New", "role": "viewer", "password": "Fresh!Key9988"},
                    headers=sessions[uname],
                )
                assert st == 403
            st, _, data = _http(
                f"{base}/api/users/create",
                method="POST",
                body={"username": "newu", "display_name": "New User", "role": "viewer", "password": "Fresh!Key9988"},
                headers=sessions["admin1"],
            )
            assert st == 200 and data["user"]["username"] == "newu"

            # 6. Admin user management HTTP routes: set-role, disable, enable, reset-password, self-disable refusal
            st, _, _ = _http(f"{base}/api/users/set-role", method="POST", body={"username": "newu", "role": "operator"}, headers=sessions["admin1"])
            assert st == 200
            st, _, _ = _http(f"{base}/api/users/disable", method="POST", body={"username": "admin1"}, headers=sessions["admin1"])
            assert st == 400
            st, _, _ = _http(f"{base}/api/users/set-role", method="POST", body={"username": "admin1", "role": "viewer"}, headers=sessions["admin1"])
            assert st == 400
            st, _, _ = _http(f"{base}/api/users/disable", method="POST", body={"username": "newu"}, headers=sessions["admin1"])
            assert st == 200
            st, _, _ = _http(f"{base}/api/users/enable", method="POST", body={"username": "newu"}, headers=sessions["admin1"])
            assert st == 200
            st, _, _ = _http(f"{base}/api/users/reset-password", method="POST", body={"username": "newu", "new_password": "Reset!Key8877"}, headers=sessions["admin1"])
            assert st == 200
            st, _, _ = _http(f"{base}/api/users/tokens", headers=sessions["admin1"])
            assert st == 200

            # Verify full ledger chain including all per-user signed events!
            ok, count, err = ledger.verify_chain()
            assert ok, f"Ledger integrity failed: {err}"
            assert count > 10
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        ledger.close()


def test_persistent_session_survives_restart_lockout_and_scoped_api_tokens(tmp_path: Path) -> None:
    db = tmp_path / "persist.db"
    ledger = RunLedger(str(db))
    try:
        um = UserManager(ledger)
        um.create_user(username="connie", display_name="Connie", role="admin", password="Str0ng!Key998")

        # Server instance 1: sign in
        srv1, base1, _ = _start_server(ledger, multi_user=True)
        try:
            cookie, csrf, _, _ = _login(base1, "connie", "Str0ng!Key998")
            # Create a scoped operator API token via HTTP
            st, _, tok_res = _http(
                f"{base1}/api/users/tokens/create",
                method="POST",
                body={"label": "ci-bot", "role": "operator"},
                headers={"Cookie": cookie, "X-CSRF-Token": csrf},
            )
            assert st == 200
            raw_tok = tok_res["token"]
            assert raw_tok.startswith("ftk_")
        finally:
            srv1.shutdown()
            srv1.server_close()

        # Server instance 2 (simulated restart): same DB, empty in-memory unlocked_keys
        srv2, base2, _ = _start_server(ledger, multi_user=True)
        try:
            # Session survives restart for reads!
            st, _, sess = _http(f"{base2}/api/session", headers={"Cookie": cookie})
            assert st == 200 and sess["user"]["username"] == "connie" and sess["key_unlocked"] is False

            # Write returns 423 Locked until unlocked with password
            st, _, locked = _http(
                f"{base2}/api/ops/create_goal",
                method="POST",
                body={"name": "After restart"},
                headers={"Cookie": cookie, "X-CSRF-Token": csrf},
            )
            assert st == 423 and locked["needs_unlock"] is True

            # Unlock with password -> write succeeds!
            st, _, _ = _http(
                f"{base2}/api/session/unlock",
                method="POST",
                body={"password": "Str0ng!Key998"},
                headers={"Cookie": cookie, "X-CSRF-Token": csrf},
            )
            assert st == 200
            st, _, _ = _http(
                f"{base2}/api/ops/create_goal",
                method="POST",
                body={"name": "After unlock"},
                headers={"Cookie": cookie, "X-CSRF-Token": csrf},
            )
            assert st == 200

            # Scoped API token works via Authorization: Bearer, NOT via ?token= URL query
            st_url, _, _ = _http(f"{base2}/api/story?token={raw_tok}")
            assert st_url == 401
            st_hdr, _, _ = _http(f"{base2}/api/story", headers={"Authorization": f"Bearer {raw_tok}"})
            assert st_hdr == 200
            # Operator-scoped token can create_goal (200) but cannot grant_permission (403)
            st_ok, _, _ = _http(
                f"{base2}/api/ops/create_goal",
                method="POST",
                body={"name": "Goal via CI token"},
                headers={"Authorization": f"Bearer {raw_tok}"},
            )
            assert st_ok == 200
            st_deny, _, _ = _http(
                f"{base2}/api/ops/grant_permission",
                method="POST",
                body={"agent_id": "x", "action": "email"},
                headers={"Authorization": f"Bearer {raw_tok}"},
            )
            assert st_deny == 403

            # Logout revokes session
            st_lo, _, _ = _http(f"{base2}/api/session/logout", method="POST", body={}, headers={"Cookie": cookie, "X-CSRF-Token": csrf})
            assert st_lo == 200
            st_after, _, _ = _http(f"{base2}/api/story", headers={"Cookie": cookie})
            assert st_after == 401

            # 5 failed logins trigger lockout
            for _ in range(5):
                st_f, _, _ = _http(f"{base2}/api/session", method="POST", body={"username": "connie", "password": "WrongPassword9!"})
                assert st_f in (401, 429)
            st_locked, _, err_locked = _http(f"{base2}/api/session", method="POST", body={"username": "connie", "password": "Str0ng!Key998"})
            assert st_locked == 401 and err_locked["error"] == "Invalid username or password."
        finally:
            srv2.shutdown()
            srv2.server_close()
    finally:
        ledger.close()


def test_cli_users_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "cli_users.db"
    runner = CliRunner()
    monkeypatch.setenv("FT_ADMIN_PW", "CliAdminPass1!")
    monkeypatch.setenv("FT_OP_PW", "CliOperator12!")
    monkeypatch.setenv("FT_NEW_PW", "CliResetPass9!")

    r1 = runner.invoke(cli_main, ["--db", str(db), "users", "create", "--admin", "boss", "--password-env", "FT_ADMIN_PW"])
    assert r1.exit_code == 0, r1.output

    r2 = runner.invoke(
        cli_main,
        ["--db", str(db), "users", "create", "--role", "operator", "ops1", "--password-env", "FT_OP_PW", "--admin-user", "boss", "--admin-password-env", "FT_ADMIN_PW"],
    )
    assert r2.exit_code == 0, r2.output

    r3 = runner.invoke(cli_main, ["--db", str(db), "users", "list"])
    assert r3.exit_code == 0 and "boss" in r3.output and "ops1" in r3.output

    r4 = runner.invoke(
        cli_main,
        ["--db", str(db), "users", "set-role", "ops1", "approver", "--admin-user", "boss", "--admin-password-env", "FT_ADMIN_PW"],
    )
    assert r4.exit_code == 0 and '"approver"' in r4.output

    r5 = runner.invoke(
        cli_main,
        ["--db", str(db), "users", "reset-password", "ops1", "--password-env", "FT_NEW_PW", "--admin-user", "boss", "--admin-password-env", "FT_ADMIN_PW"],
    )
    assert r5.exit_code == 0, r5.output

    r6 = runner.invoke(
        cli_main,
        ["--db", str(db), "users", "token", "create", "ops1", "--label", "ci", "--role", "operator", "--password-env", "FT_NEW_PW"],
    )
    assert r6.exit_code == 0 and "ftk_" in r6.output
    tid = json.loads(r6.output)["record"]["token_id"]

    r7 = runner.invoke(cli_main, ["--db", str(db), "users", "token", "list", "ops1"])
    assert r7.exit_code == 0 and tid in r7.output and "ftk_" not in r7.output

    r8 = runner.invoke(
        cli_main,
        ["--db", str(db), "users", "token", "revoke", tid, "--admin-user", "boss", "--admin-password-env", "FT_ADMIN_PW"],
    )
    assert r8.exit_code == 0

    r9 = runner.invoke(cli_main, ["--db", str(db), "users", "disable", "ops1", "--admin-user", "boss", "--admin-password-env", "FT_ADMIN_PW"])
    assert r9.exit_code == 0 and '"disabled": true' in r9.output.lower()


def test_postgres_multi_user_accounts_sessions_and_tokens() -> None:
    dsn = os.environ.get("FLOWTROUPE_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("FLOWTROUPE_TEST_POSTGRES_DSN not set")
    import psycopg

    # Clean tables in test DB
    with psycopg.connect(dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")

    ledger = RunLedger(dsn)
    try:
        um = UserManager(ledger)
        u = um.create_user(username="pgadmin", display_name="PG Admin", role="admin", password="PgStr0ng!Key77")
        assert u["role"] == "admin"
        user, key = um.authenticate_password("pgadmin", "PgStr0ng!Key77")
        assert user["username"] == "pgadmin"
        raw_sid, _sh, _csrf, _exp = um.create_session("pgadmin")
        sess = um.validate_session(raw_sid)
        assert sess is not None and sess["user"]["username"] == "pgadmin"
        raw_tok, rec = um.create_api_token(username="pgadmin", signing_key=key, label="pg-ci", role="approver")
        tok_auth = um.authenticate_api_token(raw_tok)
        assert tok_auth is not None and tok_auth[1] == "approver"
        ok, _cnt, err = ledger.verify_chain()
        assert ok, err
    finally:
        ledger.close()

def test_seed_demo_console_creates_4_rbac_accounts_and_runs(tmp_path: Path) -> None:
    from flowtroupe.demo import seed_demo_console

    db = tmp_path / "demo_console.db"
    info = seed_demo_console(str(db), include_large_run=False)
    assert len(info["users"]) == 4
    with RunLedger(str(db)) as ledger:
        ok, count, err = ledger.verify_chain()
        assert ok, err
        assert count > 10
        assert len(UserManager(ledger).list_users()) == 4
