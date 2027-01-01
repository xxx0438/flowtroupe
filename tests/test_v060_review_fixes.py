# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Regression tests for the v0.6.0 challenge-review findings."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import pytest
from click.testing import CliRunner

from flowtroupe.cli import main as cli_main
from flowtroupe.errors import AuthenticationError, LedgerIntegrityError
from flowtroupe.ledger import RunLedger
from flowtroupe.ui import build_ui_server
from flowtroupe.users import ROLE_ALLOWED_OPS, UserManager, hash_password, verify_password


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


def _start_server(ledger: RunLedger, **kwargs: Any) -> Tuple[Any, str]:
    srv = build_ui_server(ledger, host="127.0.0.1", port=0, **kwargs)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _login(base: str, username: str, password: str, extra_headers: Optional[Dict[str, str]] = None) -> Tuple[str, str, Dict[str, str]]:
    st, hdrs, data = _http(
        f"{base}/api/session",
        method="POST",
        body={"username": username, "password": password},
        headers=extra_headers,
    )
    assert st == 200, f"Login failed: {st} {data}"
    cookie = (hdrs.get("Set-Cookie") or "").split(";")[0]
    return cookie, str(data["csrf"]), hdrs


def test_signed_console_audit_events_are_on_the_hash_chain(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    with RunLedger(str(db)) as ledger:
        um = UserManager(ledger)
        um.create_user(username="alice", display_name="Alice", role="admin", password="StrongPassword1!")
        um.authenticate_password("alice", "StrongPassword1!")
        types = [r["event_type"] for r in ledger.storage.conn.execute("SELECT event_type FROM events").fetchall()]
        assert "user.created" in types
        assert "user.login_succeeded" in types
        ok, _count, err = ledger.verify_chain()
        assert ok, err


def test_unknown_user_login_runs_scrypt_and_generic_errors(tmp_path: Path) -> None:
    db = tmp_path / "enum.db"
    with RunLedger(str(db)) as ledger:
        um = UserManager(ledger)
        um.create_user(username="alice", display_name="Alice", role="admin", password="StrongPassword1!")
        t0 = time.perf_counter()
        with pytest.raises(AuthenticationError, match="Invalid username or password"):
            um.authenticate_password("nosuch", "StrongPassword1!")
        unknown = time.perf_counter() - t0
        t1 = time.perf_counter()
        with pytest.raises(AuthenticationError, match="Invalid username or password"):
            um.authenticate_password("alice", "WrongPassword9!")
        known = time.perf_counter() - t1
        assert unknown > 0.01
        assert known > 0.01
    db2 = tmp_path / "enum2.db"
    with RunLedger(str(db2)) as ledger:
        um = UserManager(ledger)
        um.create_user(username="alice", display_name="Alice", role="admin", password="StrongPassword1!")
        _, key = um.authenticate_password("alice", "StrongPassword1!")
        um.create_user(username="bob", display_name="Bob", role="viewer", password="ViewerPass123!", acting_admin_key=key)
        um.disable_user("bob", acting_admin_key=key)
        with pytest.raises(AuthenticationError, match="Invalid username or password"):
            um.authenticate_password("bob", "ViewerPass123!")


def test_last_admin_cannot_be_disabled_or_demoted(tmp_path: Path) -> None:
    db = tmp_path / "lastadmin.db"
    with RunLedger(str(db)) as ledger:
        um = UserManager(ledger)
        um.create_user(username="alice", display_name="Alice", role="admin", password="StrongPassword1!")
        _, key = um.authenticate_password("alice", "StrongPassword1!")
        with pytest.raises(ValueError, match="last active admin"):
            um.disable_user("alice", acting_admin_key=key)
        with pytest.raises(ValueError, match="last active admin"):
            um.set_role("alice", "viewer", acting_admin_key=key)
        um.create_user(username="erin", display_name="Erin", role="admin", password="SecondAdmin99!", acting_admin_key=key)
        um.disable_user("erin", acting_admin_key=key)
        assert um.get_user("erin")["disabled"] is True


def test_password_reset_revokes_api_tokens_and_rotates_principal(tmp_path: Path) -> None:
    db = tmp_path / "reset.db"
    with RunLedger(str(db)) as ledger:
        um = UserManager(ledger)
        um.create_user(username="alice", display_name="Alice", role="admin", password="StrongPassword1!")
        _, key = um.authenticate_password("alice", "StrongPassword1!")
        raw, rec = um.create_api_token(username="alice", signing_key=key, label="ci", role="admin")
        assert um.authenticate_api_token(raw) is not None
        updated = um.reset_password("alice", "NewStrongPass1!", acting_admin_key=key, actor_username="alice")
        assert updated["principal_id"] == "user_alice_v2"
        assert um.authenticate_api_token(raw) is None
        tokens = um.list_api_tokens("alice")
        assert tokens[0]["token_id"] == rec["token_id"]
        assert tokens[0]["revoked_at"]
        user, new_key = um.authenticate_password("alice", "NewStrongPass1!")
        assert user["principal_id"] == "user_alice_v2"
        ledger.create_goal(name="after reset", actor=new_key)
        ok, _c, err = ledger.verify_chain()
        assert ok, err


def test_role_downgrade_caps_existing_api_token(tmp_path: Path) -> None:
    db = tmp_path / "downgrade.db"
    with RunLedger(str(db)) as ledger:
        um = UserManager(ledger)
        um.create_user(username="alice", display_name="Alice", role="admin", password="StrongPassword1!")
        _, key = um.authenticate_password("alice", "StrongPassword1!")
        um.create_user(username="carol", display_name="Carol", role="approver", password="ApproverPass1!", acting_admin_key=key)
        _, ck = um.authenticate_password("carol", "ApproverPass1!")
        raw, _rec = um.create_api_token(username="carol", signing_key=ck, label="appr", role="approver")
        um.set_role("carol", "viewer", acting_admin_key=key)
        auth = um.authenticate_api_token(raw)
        assert auth is not None
        assert auth[1] == "viewer"


def test_rbac_includes_console_humanops_names() -> None:
    assert "record_input" in ROLE_ALLOWED_OPS["operator"]
    assert "record_outcome" in ROLE_ALLOWED_OPS["operator"]
    assert "edit_permission" in ROLE_ALLOWED_OPS["admin"]
    assert "counterfactual" in ROLE_ALLOWED_OPS["admin"]
    assert "edit_permission" not in ROLE_ALLOWED_OPS["approver"]
    assert ROLE_ALLOWED_OPS["viewer"] == frozenset()


def test_user_writes_fail_closed_on_tamper_and_ops_match_rbac(tmp_path: Path) -> None:
    db = tmp_path / "tamper.db"
    ledger = RunLedger(str(db))
    try:
        um = UserManager(ledger)
        um.create_user(username="alice", display_name="Alice", role="admin", password="StrongPassword1!")
        _, key = um.authenticate_password("alice", "StrongPassword1!")
        um.create_user(username="op1", display_name="Op", role="operator", password="OperatorPass1!", acting_admin_key=key)
        srv, base = _start_server(ledger, multi_user=True)
        try:
            cookie, csrf, _ = _login(base, "alice", "StrongPassword1!")
            headers = {"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": base}
            st, _, data = _http(base + "/api/ops/record_input", method="POST", body={"task_id": "missing", "content": "x"}, headers=headers)
            assert st != 403, data
            st, _, data = _http(base + "/api/ops/counterfactual", method="POST", body={}, headers=headers)
            assert st == 200, data
            cookie_op, csrf_op, _ = _login(base, "op1", "OperatorPass1!")
            st, _, data = _http(
                base + "/api/ops/edit_permission",
                method="POST",
                body={"permission_id": "p"},
                headers={"Cookie": cookie_op, "X-CSRF-Token": csrf_op, "Origin": base},
            )
            assert st == 403

            ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
            ledger.storage.conn.execute("UPDATE events SET payload_json = '{}' WHERE seq = 1")
            ledger.storage.conn.commit()
            st, _, data = _http(
                base + "/api/users/create",
                method="POST",
                body={"username": "zed", "display_name": "Zed", "role": "viewer", "password": "ViewerPass123!"},
                headers=headers,
            )
            assert st == 409, data
            with pytest.raises(LedgerIntegrityError):
                um.create_user(username="zed2", display_name="Z2", role="viewer", password="ViewerPass123!", acting_admin_key=key)
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        ledger.close()


def test_csrf_required_on_cookie_writes_and_health_requires_login(tmp_path: Path) -> None:
    db = tmp_path / "csrf.db"
    ledger = RunLedger(str(db))
    try:
        um = UserManager(ledger)
        um.create_user(username="alice", display_name="Alice", role="admin", password="StrongPassword1!")
        srv, base = _start_server(ledger, multi_user=True)
        try:
            st, _, _ = _http(base + "/api/health")
            assert st == 401
            cookie, csrf, _ = _login(base, "alice", "StrongPassword1!")
            st, _, _ = _http(base + "/api/health", headers={"Cookie": cookie})
            assert st == 200
            st, _, data = _http(
                base + "/api/ops/create_goal",
                method="POST",
                body={"name": "n"},
                headers={"Cookie": cookie, "Origin": base},
            )
            assert st == 403, data
            st, _, data = _http(
                base + "/api/ops/create_goal",
                method="POST",
                body={"name": "n"},
                headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": base},
            )
            assert st == 200, data
            st, _, data = _http(
                base + "/api/users/create",
                method="POST",
                body={"username": "vv", "display_name": "V", "role": "viewer", "password": "ViewerPass123!"},
                headers={"Cookie": cookie, "Origin": base},
            )
            assert st == 403, data
            st, _, rec = _http(
                base + "/api/users/tokens/create",
                method="POST",
                body={"label": "ci", "role": "admin"},
                headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": base},
            )
            assert st == 200, rec
            st, _, data = _http(
                base + "/api/users/tokens/revoke",
                method="POST",
                body={"token_id": rec["record"]["token_id"]},
                headers={"Cookie": cookie, "Origin": base},
            )
            assert st == 403, data
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        ledger.close()


def test_trusted_proxy_forwarded_proto_sets_secure_cookie(tmp_path: Path) -> None:
    db = tmp_path / "https.db"
    ledger = RunLedger(str(db))
    try:
        UserManager(ledger).create_user(username="alice", display_name="Alice", role="admin", password="StrongPassword1!")
        srv, base = _start_server(ledger, multi_user=True, trust_proxy=True)
        try:
            _cookie, _csrf, hdrs = _login(base, "alice", "StrongPassword1!", extra_headers={"X-Forwarded-Proto": "https"})
            assert "Secure" in (hdrs.get("Set-Cookie") or "")
        finally:
            srv.shutdown()
            srv.server_close()
        srv2, base2 = _start_server(ledger, multi_user=True, https=True)
        try:
            _cookie, _csrf, hdrs = _login(base2, "alice", "StrongPassword1!")
            assert "Secure" in (hdrs.get("Set-Cookie") or "")
        finally:
            srv2.shutdown()
            srv2.server_close()
    finally:
        ledger.close()


def test_logout_disable_and_reset_evict_unlocked_keys(tmp_path: Path) -> None:
    db = tmp_path / "evict.db"
    ledger = RunLedger(str(db))
    try:
        um = UserManager(ledger)
        um.create_user(username="alice", display_name="Alice", role="admin", password="StrongPassword1!")
        _, key = um.authenticate_password("alice", "StrongPassword1!")
        um.create_user(username="bob", display_name="Bob", role="operator", password="OperatorPass1!", acting_admin_key=key)
        srv, base = _start_server(ledger, multi_user=True)
        try:
            cookie_a, csrf_a, _ = _login(base, "alice", "StrongPassword1!")
            cookie_b, csrf_b, _ = _login(base, "bob", "OperatorPass1!")
            assert "bob" in srv.unlocked_key_users.values()
            st, _, _ = _http(
                base + "/api/session/logout",
                method="POST",
                body={},
                headers={"Cookie": cookie_b, "X-CSRF-Token": csrf_b, "Origin": base},
            )
            assert st == 200
            assert "bob" not in srv.unlocked_key_users.values()
            cookie_b, csrf_b, _ = _login(base, "bob", "OperatorPass1!")
            st, _, _ = _http(
                base + "/api/users/disable",
                method="POST",
                body={"username": "bob"},
                headers={"Cookie": cookie_a, "X-CSRF-Token": csrf_a, "Origin": base},
            )
            assert st == 200
            assert "bob" not in srv.unlocked_key_users.values()
            st, _, _ = _http(
                base + "/api/users/enable",
                method="POST",
                body={"username": "bob"},
                headers={"Cookie": cookie_a, "X-CSRF-Token": csrf_a, "Origin": base},
            )
            assert st == 200
            cookie_b, csrf_b, _ = _login(base, "bob", "OperatorPass1!")
            st, _, _ = _http(
                base + "/api/users/reset-password",
                method="POST",
                body={"username": "bob", "new_password": "OperatorNew99!"},
                headers={"Cookie": cookie_a, "X-CSRF-Token": csrf_a, "Origin": base},
            )
            assert st == 200
            assert "bob" not in srv.unlocked_key_users.values()
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        ledger.close()


def test_token_revoke_requires_unlocked_signing_key(tmp_path: Path) -> None:
    db = tmp_path / "revoke-lock.db"
    ledger = RunLedger(str(db))
    try:
        UserManager(ledger).create_user(username="alice", display_name="Alice", role="admin", password="StrongPassword1!")
        srv, base = _start_server(ledger, multi_user=True)
        try:
            cookie, csrf, _ = _login(base, "alice", "StrongPassword1!")
            headers = {"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": base}
            st, _, rec = _http(base + "/api/users/tokens/create", method="POST", body={"label": "ci"}, headers=headers)
            assert st == 200, rec
            srv.unlocked_keys.clear()
            srv.unlocked_key_users.clear()
            st, _, data = _http(
                base + "/api/users/tokens/revoke",
                method="POST",
                body={"token_id": rec["record"]["token_id"]},
                headers=headers,
            )
            assert st == 423, data
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        ledger.close()


def test_user_audit_log_is_append_only(tmp_path: Path) -> None:
    db = tmp_path / "auditlog.db"
    with RunLedger(str(db)) as ledger:
        UserManager(ledger).create_user(username="alice", display_name="Alice", role="admin", password="StrongPassword1!")
        with pytest.raises(Exception):
            ledger.storage.conn.execute("DELETE FROM user_audit_log")
            ledger.storage.conn.commit()
        with pytest.raises(Exception):
            ledger.storage.conn.execute("UPDATE user_audit_log SET event_type = 'x'")
            ledger.storage.conn.commit()


def test_verify_password_rejects_unbounded_scrypt_params() -> None:
    encoded = hash_password("StrongPassword1!")
    parts = encoded.split("$")
    parts[1] = str(2**20)
    assert verify_password("StrongPassword1!", "$".join(parts)) is False
    with pytest.raises(ValueError, match="at most"):
        from flowtroupe.users import validate_password_policy

        validate_password_policy("A" * 300 + "1!")


def test_cli_cannot_disable_last_admin_or_revoke_token_without_admin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "cli.db"
    runner = CliRunner()
    monkeypatch.setenv("FT_ADMIN_PW", "CliAdminPass1!")
    r1 = runner.invoke(cli_main, ["--db", str(db), "users", "create", "--admin", "boss", "--password-env", "FT_ADMIN_PW"])
    assert r1.exit_code == 0, r1.output
    r2 = runner.invoke(
        cli_main,
        ["--db", str(db), "users", "disable", "boss", "--admin-user", "boss", "--admin-password-env", "FT_ADMIN_PW"],
    )
    assert r2.exit_code != 0
    r3 = runner.invoke(cli_main, ["--db", str(db), "users", "token", "create", "boss", "--password-env", "FT_ADMIN_PW"])
    assert r3.exit_code == 0, r3.output
    tid = json.loads(r3.output)["record"]["token_id"]
    r4 = runner.invoke(cli_main, ["--db", str(db), "users", "token", "revoke", tid])
    assert r4.exit_code != 0
    r4b = runner.invoke(cli_main, ["--db", str(db), "users", "disable", "boss"])
    assert r4b.exit_code != 0
    r4c = runner.invoke(cli_main, ["--db", str(db), "users", "set-role", "boss", "viewer"])
    assert r4c.exit_code != 0
    r5 = runner.invoke(
        cli_main,
        ["--db", str(db), "users", "token", "revoke", tid, "--admin-user", "boss", "--admin-password-env", "FT_ADMIN_PW"],
    )
    assert r5.exit_code == 0, r5.output


def test_postgres_user_audit_append_only_and_signed_events() -> None:
    import os

    dsn = os.environ.get("FLOWTROUPE_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("FLOWTROUPE_TEST_POSTGRES_DSN not set")
    import psycopg

    with psycopg.connect(dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
    ledger = RunLedger(dsn)
    try:
        um = UserManager(ledger)
        um.create_user(username="pgadmin", display_name="PG Admin", role="admin", password="PgStr0ng!Key77")
        um.authenticate_password("pgadmin", "PgStr0ng!Key77")
        types = [r["event_type"] for r in ledger.storage.conn.execute("SELECT event_type FROM events").fetchall()]
        assert "user.created" in types
        ok, _c, err = ledger.verify_chain()
        assert ok, err
        with pytest.raises(Exception):
            ledger.storage.conn.execute("DELETE FROM user_audit_log")
            ledger.storage.conn.commit()
    finally:
        ledger.close()
