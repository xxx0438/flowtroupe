# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for readable large-run flowchart defaults and human audit sentences."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Tuple

from flowtroupe.ledger import RunLedger
from flowtroupe.ui import build_ui_server
from flowtroupe.ui_story import describe_audit_event, enrich_audit_log
from flowtroupe.ui_web import render_app_html
from flowtroupe.users import UserManager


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
            return resp.status, dict(resp.headers.items()), parsed
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"_raw": raw}
        return exc.code, dict(exc.headers.items()), parsed


def test_audit_sentences_zh_en_and_escaping() -> None:
    names = {
        "alex": "Alex Rivera (Admin)",
        "jordan": "Jordan Lee (Viewer)",
        "evil": '<img src=x onerror=alert(1)>',
    }
    login = {"event_type": "user.login_succeeded", "username": "alex", "actor_username": "alex", "details": {}}
    assert describe_audit_event(login, names=names, lang="en") == "Alex Rivera signed in successfully"
    assert describe_audit_event(login, names=names, lang="zh") == "Alex Rivera 登录成功"

    created = {
        "event_type": "user.created",
        "username": "jordan",
        "actor_username": "alex",
        "details": {"display_name": "Jordan Lee (Viewer)", "role": "viewer"},
    }
    assert describe_audit_event(created, names=names, lang="en") == "Alex Rivera created user Jordan Lee (read-only)"
    assert describe_audit_event(created, names=names, lang="zh") == "Alex Rivera 创建了用户 Jordan Lee（只读）"

    failed = {
        "event_type": "user.login_failed",
        "username": "jordan",
        "details": {"reason": "bad_password"},
    }
    assert "failed to sign in" in describe_audit_event(failed, names=names, lang="en")
    assert "登录失败" in describe_audit_event(failed, names=names, lang="zh")

    xss = {
        "event_type": "user.created",
        "username": "evil",
        "actor_username": "alex",
        "details": {"display_name": '<img src=x onerror=alert(1)>', "role": "viewer"},
    }
    sentence = describe_audit_event(xss, names=names, lang="en")
    assert "<img src=x onerror=alert(1)>" in sentence
    assert "<script>" not in sentence

    for etype, details in [
        ("user.disabled", {}),
        ("user.enabled", {}),
        ("user.role_changed", {"old_role": "viewer", "new_role": "operator"}),
        ("user.password_reset", {}),
        ("user.token_created", {"label": "ci", "role": "operator"}),
        ("user.token_revoked", {"token_id": "tok"}),
        ("user.unknown_event", {}),
    ]:
        row = {"event_type": etype, "username": "jordan", "actor_username": "alex", "details": details}
        assert describe_audit_event(row, names=names, lang="en")
        assert describe_audit_event(row, names=names, lang="zh")

    enriched = enrich_audit_log(
        [
            {**login, "occurred_at": "2027-01-01T13:42:00+00:00"},
            {**failed, "occurred_at": "2027-01-01T13:43:00+00:00"},
            {**xss, "occurred_at": "2027-01-01T13:44:00+00:00"},
        ],
        [{"username": "alex", "display_name": "Alex Rivera (Admin)"}, {"username": "jordan", "display_name": "Jordan Lee (Viewer)"}],
    )
    assert enriched[0]["sentence_zh"] == "Alex Rivera 登录成功"
    assert enriched[1]["failed"] is True
    assert enriched[2]["failed"] is False
    assert "<img src=x onerror=alert(1)>" in enriched[2]["sentence_en"]


def test_users_api_returns_audit_sentences_and_ui_keeps_raw_log_copy() -> None:
    ledger = RunLedger(":memory:")
    try:
        um = UserManager(ledger)
        um.create_user(username="alex", display_name="Alex Rivera (Admin)", role="admin", password="AdminPass123!")
        _, admin_key = um.authenticate_password("alex", "AdminPass123!")
        um.create_user(
            username="jordan",
            display_name='Jordan <b>Lee</b> (Viewer)',
            role="viewer",
            password="ViewerPass123!",
            acting_admin_key=admin_key,
            actor_username="alex",
        )
        try:
            um.authenticate_password("jordan", "wrong-password")
        except Exception:
            pass
        um.authenticate_password("alex", "AdminPass123!")

        srv = build_ui_server(ledger, host="127.0.0.1", port=0, multi_user=True)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        try:
            st, hdrs, _ = _http(base + "/api/session", method="POST", body={"username": "alex", "password": "AdminPass123!"})
            assert st == 200
            cookie = hdrs.get("Set-Cookie", "").split(";", 1)[0]
            st, _, data = _http(base + "/api/users", headers={"Cookie": cookie})
            assert st == 200
            rows = data["audit_log"]
            assert rows
            assert all("sentence_en" in r and "sentence_zh" in r for r in rows)
            assert any(r["event_type"] == "user.login_succeeded" and "signed in successfully" in r["sentence_en"] for r in rows)
            assert any(r.get("failed") for r in rows)
            created = [r for r in rows if r["event_type"] == "user.created" and r.get("username") == "jordan"]
            assert created
            assert "Jordan <b>Lee</b>" in created[0]["sentence_en"]
            assert created[0]["occurred_at"]
            assert created[0]["event_type"] == "user.created"

            st, _, page = _http(base + "/users", headers={"Cookie": cookie})
            assert st == 200
            html = page["_raw"]
            assert "innerHTML" not in html
            assert "textContent" in html
            assert "localClock" in html
            assert "audit-row" in html
            assert "Recent auth & user audit" in html or "auditLog" in html
            assert "Auth & user audit (raw)" in html
            assert "a.occurred_at" in html and "a.event_type" in html
            assert "minZoom" in html
            assert "expandPhases" in html
            assert "phase-map" in html
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        ledger.close()


def test_flow_api_expand_phase_and_normalize_helpers() -> None:
    from flowtroupe.flowchart import _normalize_expand_phases, build_flow_model, render_flow
    from tests.test_v060_flowchart import _large_batch_ledger

    assert _normalize_expand_phases(None) == set()
    assert _normalize_expand_phases("phase_1, nope, phase_2") == {"phase_1", "phase_2"}
    assert _normalize_expand_phases(["phase_3,phase_1", "bad"]) == {"phase_1", "phase_3"}

    ledger, goal_id = _large_batch_ledger(40)
    try:
        model = build_flow_model(ledger, goal_id=goal_id, lang="en", expand_phases="phase_1")
        assert model["expanded_phases"] == ["phase_1"]
        assert "phase_1" not in {s["id"] for s in model["steps"]}
        mermaid = render_flow(model, "mermaid")
        assert "flowchart" in mermaid
        srv = build_ui_server(ledger, host="127.0.0.1", port=0)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        try:
            st, _, data = _http(base + "/api/flow?goal_id=" + goal_id + "&format=json&expand=phase_1")
            assert st == 200
            assert data["expanded_phases"] == ["phase_1"]
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        ledger.close()


def test_flowchart_ui_defaults_to_readable_zoom_not_fit_width() -> None:
    html = render_app_html("en", "flow")
    assert "innerHTML" not in html
    assert "Fit width" in html
    assert "zoom = 1" in html
    assert "nat > wrap.clientWidth" not in html
    assert "minZoom" in html
    zh = render_app_html("zh", "flow")
    assert "适应宽度" in zh
    assert "点击阶段" in zh
