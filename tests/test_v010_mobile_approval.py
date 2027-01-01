# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Mobile one-tap approval page: view tokens, no GET side effects, signed decisions."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import pytest

from flowtroupe.ledger import RunLedger
from flowtroupe.mobile_approval import (
    MobileApprovalStore,
    hash_secret,
    mobile_approval_page_url,
    payload_summary_for_action,
    sanitize_action_id,
    strip_open_token_from_url,
)
from flowtroupe.models import ActionStatus, utc_now
from flowtroupe.notify import NotificationService
from flowtroupe.ui import build_ui_server
from flowtroupe.ui_mobile import render_mobile_approval_html
from flowtroupe.users import UserManager
from tests.helpers import draft, seeded_ledger
from tests.test_v080_notifications_and_dogfood import _notify_config


def _http(
    url: str,
    *,
    method: str = "GET",
    body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str], Any]:
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            parsed: Any
            if raw.startswith("{") or raw.startswith("["):
                parsed = json.loads(raw)
            else:
                parsed = {"_raw": raw}
            return resp.status, {k: v for k, v in resp.headers.items()}, parsed
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"_raw": raw}
        return exc.code, {k: v for k, v in exc.headers.items()}, parsed


def _start(ledger: RunLedger, **kwargs: Any) -> Tuple[Any, str]:
    srv = build_ui_server(ledger, host="127.0.0.1", port=0, **kwargs)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _login(base: str, username: str, password: str) -> Tuple[str, str]:
    st, hdrs, data = _http(
        f"{base}/api/session",
        method="POST",
        body={"username": username, "password": password},
    )
    assert st == 200, data
    cookie = (hdrs.get("Set-Cookie") or "").split(";")[0]
    return cookie, str(data["csrf"])


def _setup(tmp_path: Path) -> Tuple[RunLedger, Any, Dict[str, str], UserManager]:
    db = tmp_path / "mobile.db"
    ledger = RunLedger(str(db))
    um = UserManager(ledger)
    um.create_user(username="admin1", display_name="Admin One", role="admin", password="AdminPass123!")
    _, admin_key = um.authenticate_password("admin1", "AdminPass123!")
    um.create_user(
        username="approver1",
        display_name="Approver One",
        role="approver",
        password="ApproverPass1!",
        acting_admin_key=admin_key,
    )
    um.create_user(
        username="viewer1",
        display_name="Viewer One",
        role="viewer",
        password="ViewerPass123!",
        acting_admin_key=admin_key,
    )
    from flowtroupe.auth import SigningKey
    from flowtroupe.models import PrincipalKind

    agent = SigningKey.generate("agent_mail")
    ledger.register_principal(
        principal_id="agent_mail",
        name="Mail Agent",
        kind=PrincipalKind.AGENT,
        public_key=agent.public_key,
        actor=admin_key,
    )
    goal = ledger.create_goal(name="Mobile goal", actor=admin_key)
    task, *_ = ledger.assign_task(
        goal_id=goal.goal_id,
        from_principal_id=admin_key.principal_id,
        to_principal_id="agent_mail",
        idempotency_key="mobile-t1",
        title="Send mail",
        actor=admin_key,
    )
    action = ledger.register_action_draft(
        task_id=task.task_id,
        action_type="email",
        target="https://alice:SecretPass@api.example.com/v1?token=abc123",
        content={
            "subject": "hi",
            "api_key": "sk-live_secretvalue",
            "body": "hello",
            "note": "<script>alert(1)</script>",
        },
        submit_for_approval=True,
        actor=agent,
    )
    return ledger, action, {"admin": "AdminPass123!", "approver": "ApproverPass1!", "viewer": "ViewerPass123!"}, um


def test_open_token_is_hashed_bound_single_use_and_expires(tmp_path: Path) -> None:
    ledger, action, _pw, _um = _setup(tmp_path)
    try:
        store = MobileApprovalStore(ledger)
        raw = store.issue_open_token(action_id=action.action_id, approver_id="user_approver1", ttl_seconds=900)
        row = ledger.storage.conn.execute("SELECT * FROM approval_open_tokens").fetchone()
        assert row["token_hash"] == hash_secret(raw)
        assert raw not in str(row["token_hash"])
        assert row["action_id"] == action.action_id
        view, meta = store.consume_open_token(action_id=action.action_id, raw_token=raw)
        assert meta["approver_id"] == "user_approver1"
        assert store.validate_view_session(view, action.action_id) is not None
        with pytest.raises(PermissionError):
            store.consume_open_token(action_id=action.action_id, raw_token=raw)
        other = store.issue_open_token(action_id=action.action_id, approver_id="user_approver1")
        with pytest.raises(PermissionError):
            store.consume_open_token(action_id="act_other", raw_token=other)
        expired = store.issue_open_token(action_id=action.action_id, approver_id="user_approver1", ttl_seconds=60)
        ledger.storage.conn.execute(
            "UPDATE approval_open_tokens SET expires_at = ? WHERE token_hash = ?",
            ((utc_now() - timedelta(minutes=1)).isoformat(), hash_secret(expired)),
        )
        ledger.storage.conn.commit()
        with pytest.raises(PermissionError):
            store.consume_open_token(action_id=action.action_id, raw_token=expired)
        with pytest.raises(ValueError):
            store.issue_open_token(action_id="", approver_id="x")
        assert sanitize_action_id("bad id") == ""
        assert "open=" not in strip_open_token_from_url(
            "http://127.0.0.1:8765/m/approve?action_id=act_1&open=sekrit"
        )
        html = render_mobile_approval_html("zh", action.action_id)
        assert "viewport" in html
        assert "innerHTML" not in html
        assert "textContent" in html
        assert "overflow-x:hidden" in html.replace(" ", "")
        assert "payload_hash" in html
        assert "Approve" in html or "approve" in html
        assert "待审批" in html
        assert "已批准" in html
        assert "statusLabel" in html
    finally:
        ledger.close()


def test_payload_summary_redacts_secrets_and_keeps_hash(tmp_path: Path) -> None:
    ledger, action, _pw, _um = _setup(tmp_path)
    try:
        summary = payload_summary_for_action(ledger, action)
        dumped = json.dumps(summary)
        assert "SecretPass" not in dumped
        assert "abc123" not in dumped
        assert "sk-live_secretvalue" not in dumped
        assert summary["payload_hash"] == action.content_hash
        assert summary["agent_name"] == "Mail Agent"
        assert summary["tool"] == "email"
        assert "api.example.com" in summary["target"]
    finally:
        ledger.close()


def test_get_link_never_approves_and_open_token_only_views(tmp_path: Path) -> None:
    ledger, action, passwords, _um = _setup(tmp_path)
    srv, base = _start(ledger, multi_user=True)
    try:
        store = MobileApprovalStore(ledger)
        raw = store.issue_open_token(action_id=action.action_id, approver_id="user_approver1")
        page = f"{base}/m/approve?action_id={action.action_id}&open={raw}&decision=approve"
        st, hdrs, data = _http(page)
        assert st == 200
        assert "Approve" in data["_raw"] or "FlowTroupe" in data["_raw"]
        assert "<script>alert(1)</script>" not in data["_raw"]
        csp = hdrs.get("Content-Security-Policy") or ""
        assert "frame-ancestors 'none'" in csp
        assert (hdrs.get("X-Frame-Options") or "") == "DENY"
        assert (hdrs.get("Referrer-Policy") or "") == "no-referrer"
        refreshed = ledger.get_action(action.action_id)
        assert refreshed is not None
        assert refreshed.status == ActionStatus.AWAITING_APPROVAL
        unused = ledger.storage.conn.execute(
            "SELECT used_at FROM approval_open_tokens WHERE token_hash = ?",
            (hash_secret(raw),),
        ).fetchone()
        assert unused["used_at"] is None

        st, _h, body = _http(f"{base}/api/mobile/approval?action_id={action.action_id}")
        assert st == 401

        st, hdrs, opened = _http(
            f"{base}/api/mobile/open",
            method="POST",
            body={"action_id": action.action_id, "open": raw},
        )
        assert st == 200, opened
        assert opened["view_only"] is True
        view_cookie = (hdrs.get("Set-Cookie") or "").split(";")[0]
        st, _h, detail = _http(
            f"{base}/api/mobile/approval?action_id={action.action_id}",
            headers={"Cookie": view_cookie},
        )
        assert st == 200
        assert detail["payload_hash"] == action.content_hash
        assert "sk-live_secretvalue" not in json.dumps(detail)
        assert "<script>alert(1)</script>" in detail["payload_summary"]

        st, _h, denied = _http(
            f"{base}/api/mobile/decide",
            method="POST",
            body={
                "action_id": action.action_id,
                "decision": "approved",
                "content_hash": action.content_hash,
            },
            headers={"Cookie": view_cookie},
        )
        assert st in {401, 403}
        assert ledger.get_action(action.action_id).status == ActionStatus.AWAITING_APPROVAL

        cookie, csrf = _login(base, "approver1", passwords["approver"])
        st, _h, decided = _http(
            f"{base}/api/mobile/decide",
            method="POST",
            body={
                "action_id": action.action_id,
                "decision": "approved",
                "content_hash": action.content_hash,
            },
            headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": base},
        )
        assert st == 200, decided
        assert ledger.get_action(action.action_id).status == ActionStatus.APPROVED
        events = [e.event_type for e in ledger.list_events()]
        assert "action.approved" in events
        audit = [a["event_type"] for a in UserManager(ledger).list_audit_log(limit=50)]
        assert "approval.mobile_decided" in audit
        assert "approval.open_consumed" in audit
    finally:
        srv.shutdown()
        srv.server_close()
        ledger.close()


def test_mobile_view_and_decide_fail_closed_on_tamper(tmp_path: Path) -> None:
    ledger, action, passwords, _um = _setup(tmp_path)
    srv, base = _start(ledger, multi_user=True)
    try:
        cookie, csrf = _login(base, "approver1", passwords["approver"])
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        ledger.storage.conn.execute("UPDATE events SET payload_json = '{}' WHERE seq = 1")
        ledger.storage.conn.commit()
        assert ledger.verify_chain()[0] is False
        st, _h, viewed = _http(
            f"{base}/api/mobile/approval?action_id={action.action_id}",
            headers={"Cookie": cookie},
        )
        assert st == 409
        assert "LedgerIntegrityError" in str(viewed.get("error") or "")
        st, _h, decided = _http(
            f"{base}/api/mobile/decide",
            method="POST",
            body={
                "action_id": action.action_id,
                "decision": "approved",
                "content_hash": action.content_hash,
            },
            headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": base},
        )
        assert st == 409
        assert ledger.get_action(action.action_id).status == ActionStatus.AWAITING_APPROVAL
    finally:
        srv.shutdown()
        srv.server_close()
        ledger.close()


def test_mobile_html_renderer_uses_textcontent_for_untrusted_payload() -> None:
    html = render_mobile_approval_html("en", "act_xss")
    assert "textContent" in html
    assert "innerHTML" not in html
    assert "<script>alert(1)</script>" not in html
    zh = render_mobile_approval_html("zh", "act_xss")
    assert "待审批" in zh
    assert "已批准" in zh
    assert "statusLabel" in zh


def test_decide_requires_csrf_unlock_role_and_matching_hash(tmp_path: Path) -> None:
    ledger, action, passwords, um = _setup(tmp_path)
    srv, base = _start(ledger, multi_user=True)
    try:
        cookie, csrf = _login(base, "approver1", passwords["approver"])
        st, _h, no_csrf = _http(
            f"{base}/api/mobile/decide",
            method="POST",
            body={
                "action_id": action.action_id,
                "decision": "deny",
                "content_hash": action.content_hash,
            },
            headers={"Cookie": cookie, "Origin": base},
        )
        assert st == 403

        viewer_cookie, viewer_csrf = _login(base, "viewer1", passwords["viewer"])
        st, _h, forbidden = _http(
            f"{base}/api/mobile/decide",
            method="POST",
            body={
                "action_id": action.action_id,
                "decision": "approved",
                "content_hash": action.content_hash,
            },
            headers={"Cookie": viewer_cookie, "X-CSRF-Token": viewer_csrf, "Origin": base},
        )
        assert st == 403

        st, _h, mismatch = _http(
            f"{base}/api/mobile/decide",
            method="POST",
            body={
                "action_id": action.action_id,
                "decision": "approved",
                "content_hash": "sha256:deadbeef",
            },
            headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": base},
        )
        assert st == 409
        assert ledger.get_action(action.action_id).status == ActionStatus.AWAITING_APPROVAL

        # Restart-style lock: drop in-memory key
        srv.unlocked_keys.clear()
        st, _h, locked = _http(
            f"{base}/api/mobile/decide",
            method="POST",
            body={
                "action_id": action.action_id,
                "decision": "approved",
                "content_hash": action.content_hash,
            },
            headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": base},
        )
        assert st == 423
        st, _h, unlocked = _http(
            f"{base}/api/session/unlock",
            method="POST",
            body={"password": passwords["approver"]},
            headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": base},
        )
        assert st == 200, unlocked
        st, _h, denied = _http(
            f"{base}/api/mobile/decide",
            method="POST",
            body={
                "action_id": action.action_id,
                "decision": "rejected",
                "content_hash": action.content_hash,
            },
            headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": base},
        )
        assert st == 200, denied
        assert ledger.get_action(action.action_id).status == ActionStatus.REJECTED
    finally:
        srv.shutdown()
        srv.server_close()
        ledger.close()


def test_notification_links_point_at_mobile_page_and_hide_open_token_from_ledger(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger()
    cfg = _notify_config(tmp_path)
    service = NotificationService(ledger, cfg, keys["system_cron"])
    ledger.attach_notification_service(service)
    action = draft(ledger, task_id, keys, submit=True)
    events = [e for e in ledger.list_events() if e.event_type == "notification.sent"]
    assert events
    url = events[0].payload["approval_url"]
    assert url.startswith("http://127.0.0.1:8765/m/approve?action_id=")
    assert "open=" not in url
    raw_rows = ledger.storage.conn.execute("SELECT token_hash FROM approval_open_tokens").fetchall()
    assert raw_rows
    ledger.close()


def test_mobile_url_helper_and_rate_limit_bad_open_tokens(tmp_path: Path) -> None:
    url = mobile_approval_page_url("http://127.0.0.1:8765", "act_abc", open_token="abc", lang="zh")
    assert "action_id=act_abc" in url
    assert "open=abc" in url
    assert "lang=zh" in url
    ledger, action, _pw, _um = _setup(tmp_path)
    srv, base = _start(ledger, multi_user=True)
    try:
        st, _h, html = _http(f"{base}/m/approve?action_id={action.action_id}&lang=zh")
        assert st == 200
        assert "zh" in html["_raw"]
        st, _h, missing = _http(f"{base}/api/mobile/approval")
        assert st == 400
        st, _h, bad = _http(
            f"{base}/api/mobile/decide",
            method="POST",
            body={"action_id": action.action_id},
        )
        assert st in {400, 401, 403}
        last = 0
        for _ in range(12):
            last, _h, _b = _http(
                f"{base}/api/mobile/open",
                method="POST",
                body={"action_id": action.action_id, "open": "not-a-real-token"},
            )
        assert last == 429
    finally:
        srv.shutdown()
        srv.server_close()
        ledger.close()


def test_mobile_decide_rejects_api_token_without_session(tmp_path: Path) -> None:
    ledger, action, passwords, um = _setup(tmp_path)
    srv, base = _start(ledger, multi_user=True)
    try:
        cookie, csrf = _login(base, "approver1", passwords["approver"])
        st, _h, created = _http(
            f"{base}/api/users/tokens/create",
            method="POST",
            body={"label": "mobile-test"},
            headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": base},
        )
        assert st == 200, created
        raw_token = created["token"]
        st, _h, denied = _http(
            f"{base}/api/mobile/decide",
            method="POST",
            body={
                "action_id": action.action_id,
                "decision": "approved",
                "content_hash": action.content_hash,
            },
            headers={"Authorization": f"Bearer {raw_token}", "Origin": base},
        )
        assert st == 401
        assert ledger.get_action(action.action_id).status == ActionStatus.AWAITING_APPROVAL
    finally:
        srv.shutdown()
        srv.server_close()
        ledger.close()


def test_postgres_open_token_roundtrip() -> None:
    import os
    import uuid

    dsn = os.environ.get("FLOWTROUPE_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("FLOWTROUPE_TEST_POSTGRES_DSN not set")
    import psycopg

    schema = "ft_mobile_" + uuid.uuid4().hex[:8]
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    scoped = dsn + ("&" if "?" in dsn else "?") + f"options=-csearch_path%3D{schema}"
    ledger = RunLedger(scoped)
    try:
        from flowtroupe.auth import SigningKey
        from flowtroupe.models import PrincipalKind

        um = UserManager(ledger)
        um.create_user(username="admin1", display_name="Admin One", role="admin", password="AdminPass123!")
        _, admin_key = um.authenticate_password("admin1", "AdminPass123!")
        agent = SigningKey.generate("agent_mail")
        ledger.register_principal(
            principal_id="agent_mail",
            name="Mail Agent",
            kind=PrincipalKind.AGENT,
            public_key=agent.public_key,
            actor=admin_key,
        )
        goal = ledger.create_goal(name="PG mobile", actor=admin_key)
        task, *_ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id=admin_key.principal_id,
            to_principal_id="agent_mail",
            idempotency_key="pg-mobile-t1",
            title="Send mail",
            actor=admin_key,
        )
        action = ledger.register_action_draft(
            task_id=task.task_id,
            action_type="email",
            target="ops@example.com",
            content={"subject": "hi"},
            submit_for_approval=True,
            actor=agent,
        )
        store = MobileApprovalStore(ledger)
        raw = store.issue_open_token(action_id=action.action_id, approver_id="user_approver1")
        view, meta = store.consume_open_token(action_id=action.action_id, raw_token=raw)
        assert meta["action_id"] == action.action_id
        assert store.validate_view_session(view, action.action_id) is not None
        with pytest.raises(PermissionError):
            store.consume_open_token(action_id=action.action_id, raw_token=raw)
        count = ledger.storage.conn.execute("SELECT COUNT(*) AS n FROM approval_open_tokens").fetchone()
        assert int(count["n"]) == 1
        updated = ledger.storage.conn.execute(
            "UPDATE approval_view_sessions SET expires_at = expires_at"
        )
        assert int(updated.rowcount) == 1
    finally:
        ledger.close()
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")
