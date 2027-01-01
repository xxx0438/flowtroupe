# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Console review fixes: token exchange redirect, login shell, origin rules, rate limit, tamper fail-closed, story text."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from flowtroupe.flowchart import render_mermaid, render_svg
from flowtroupe.ledger import RunLedger
from flowtroupe.models import PrincipalKind
from flowtroupe.ui_story import build_story_payload

from tests.test_v050_human_ui import _Server, _call, _call_noredirect, _seed


def _login(base: str, token: str):
    st, hdrs, raw = _call(base + "/api/session", "POST", headers={"Origin": base}, body={"token": token})
    assert st == 200, raw
    return hdrs["Set-Cookie"].split(";")[0], json.loads(raw)["csrf"]


def test_url_token_is_exchanged_and_stripped() -> None:
    ledger = RunLedger(":memory:")
    _seed(ledger)
    srv = _Server(ledger, signer=None, token="tok")
    try:
        st, hdrs, _ = _call_noredirect(srv.base + "/flow?token=tok&goal_id=g1")
        assert st == 303
        assert hdrs["Location"] == "/flow?goal_id=g1"
        assert "token" not in hdrs["Location"]
        assert "HttpOnly" in hdrs["Set-Cookie"] and "SameSite=Strict" in hdrs["Set-Cookie"]
        assert hdrs.get("Referrer-Policy") == "no-referrer"
        cookie = hdrs["Set-Cookie"].split(";")[0]
        assert _call(srv.base + "/api/story", headers={"Cookie": cookie})[0] == 200
        # wrong URL token does not start a session
        st, hdrs, _ = _call_noredirect(srv.base + "/?token=nope")
        assert st != 303 and "Set-Cookie" not in hdrs
    finally:
        srv.close()
        ledger.close()


def test_login_shell_has_no_ledger_data() -> None:
    ledger = RunLedger(":memory:")
    ids = _seed(ledger)
    srv = _Server(ledger, signer=ids["human"], token="tok")
    try:
        st, _, raw = _call(srv.base + "/")
        assert st == 200
        assert b"buyer@example.com" not in raw and ids["pending"].encode() not in raw
        assert _call(srv.base + "/api/runs")[0] == 401
        assert _call(srv.base + "/log/classic")[0] == 401
    finally:
        srv.close()
        ledger.close()


def test_origin_rules_for_cookie_writes() -> None:
    ledger = RunLedger(":memory:")
    ids = _seed(ledger)
    srv = _Server(ledger, signer=ids["human"], token="tok")
    try:
        sid, csrf = _login(srv.base, "tok")
        op = srv.base + "/api/ops/checkpoint"
        body = {"note": "x"}
        # cookie session, no Origin/Referer, no CSRF header -> refused
        assert _call(op, "POST", headers={"Cookie": sid}, body=body)[0] == 403
        # null origin refused even with CSRF
        assert _call(op, "POST", headers={"Cookie": sid, "X-CSRF-Token": csrf, "Origin": "null"}, body=body)[0] == 403
        # foreign referer refused
        assert _call(op, "POST", headers={"Cookie": sid, "X-CSRF-Token": csrf, "Referer": "http://evil.example/"}, body=body)[0] == 403
        # same origin ok
        st, _, raw = _call(op, "POST", headers={"Cookie": sid, "X-CSRF-Token": csrf, "Origin": srv.base}, body=body)
        assert st == 200, raw
        # form content types refused
        for ct in ("application/x-www-form-urlencoded", "text/plain", "multipart/form-data"):
            assert _call(op, "POST", headers={"Cookie": sid, "X-CSRF-Token": csrf, "Origin": srv.base, "Content-Type": ct}, body=body)[0] == 415
        st, hdrs, _ = _call(srv.base + "/api/story", headers={"Cookie": sid})
        assert not any(k.lower().startswith("access-control") for k in hdrs)
    finally:
        srv.close()
        ledger.close()


def test_token_brute_force_is_rate_limited() -> None:
    ledger = RunLedger(":memory:")
    _seed(ledger)
    srv = _Server(ledger, signer=None, token="tok")
    try:
        codes = [_call(srv.base + "/api/session", "POST", headers={"Origin": srv.base}, body={"token": "bad%d" % i})[0] for i in range(12)]
        assert 429 in codes
        # the real token still works while guesses are limited
        st, _, raw = _call(srv.base + "/api/session", "POST", headers={"Origin": srv.base}, body={"token": "tok"})
        assert st == 200, raw
        assert _call(srv.base + "/api/story", headers={"Authorization": "Bearer nope"})[0] in (401, 429)
    finally:
        srv.close()
        ledger.close()


def test_writes_on_tampered_ledger_fail_closed(tmp_path: Path) -> None:
    db = tmp_path / "t.db"
    ledger = RunLedger(str(db))
    ids = _seed(ledger)
    srv = _Server(ledger, signer=ids["human"], token="tok")
    try:
        c = sqlite3.connect(str(db))
        c.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        c.execute("UPDATE events SET payload_json = '{\"x\":1}' WHERE seq = 4")
        c.commit()
        c.close()
        assert ledger.verify_chain()[0] is False
        auth = {"Authorization": "Bearer tok"}
        for op, body in (
            ("approve", {"action_id": ids["pending"]}),
            ("deny", {"action_id": ids["pending"]}),
            ("grant_permission", {"agent_id": "agent_support", "action": "email"}),
            ("checkpoint", {}),
        ):
            st, _, raw = _call(srv.base + "/api/ops/" + op, "POST", headers=auth, body=body)
            assert st == 409, (op, st, raw)
            assert b"LedgerIntegrityError" in raw
        assert ledger.get_action(ids["pending"]).status.value == "awaiting_approval"
    finally:
        srv.close()
        ledger.close()


def test_story_summary_counts_approval_and_cost_and_numbers() -> None:
    ledger = RunLedger(":memory:")
    ids = _seed(ledger)
    zh = build_story_payload(ledger, lang="zh")["summary"]
    en = build_story_payload(ledger, lang="en")["summary"]
    assert not any("拦截了 0" in s for s in zh)
    assert any("需要人工审批" in s for s in zh), zh
    assert any("needed human approval" in s for s in en), en
    assert zh[-1] == "没有记录成本。" or any("没有记录成本" in s for s in zh)
    assert any("No cost recorded" in s for s in en)
    ledger.close()


def test_stored_agent_number_is_honored() -> None:
    from flowtroupe.auth import SigningKey

    ledger = RunLedger(":memory:")
    h = SigningKey.generate("human_1")
    ledger.register_principal(principal_id="human_1", name="H", kind=PrincipalKind.HUMAN, actor=h)
    a = SigningKey.generate("agent_a")
    b = SigningKey.generate("agent_b")
    ledger.register_principal(principal_id="agent_a", name="A", kind=PrincipalKind.AGENT, public_key=a.public_key, actor=h, metadata={"agent_number": 7})
    ledger.register_principal(principal_id="agent_b", name="B", kind=PrincipalKind.AGENT, public_key=b.public_key, actor=h)
    goal = ledger.create_goal(name="g", owner="human_1", actor=h)
    ledger.assign_task(goal_id=goal.goal_id, from_principal_id="human_1", to_principal_id="agent_a", idempotency_key="a", title="t", actor=h)
    ledger.assign_task(goal_id=goal.goal_id, from_principal_id="agent_a", to_principal_id="agent_b", idempotency_key="b", title="t2", actor=a)
    parts = {p["id"]: p["number"] for p in build_story_payload(ledger)["participants"]}
    assert parts["agent_a"] == 7
    assert parts["agent_b"] == 1
    from flowtroupe.flowchart import build_flow_model

    lanes = {l["id"]: l["number"] for l in build_flow_model(ledger, goal_id=goal.goal_id)["lanes"]}
    assert lanes["agent_a"] == 7
    ledger.close()


def test_mermaid_labels_cannot_break_out() -> None:
    ledger = RunLedger(":memory:")
    ids = _seed(ledger)
    from flowtroupe.flowchart import build_flow_model as _bfm
    model = _bfm(ledger, goal_id=ids["goal"])
    text = render_mermaid(model)
    assert "<img" not in text and "onerror" not in text or "#60;" in text
    svg = render_svg(model)
    assert "<img" not in svg
    from flowtroupe.flowchart import _mermaid_text

    evil = _mermaid_text('a\nclick x "javascript:alert(1)"\n``` | b')
    assert "\n" not in evil and "`" not in evil and "|" not in evil
    ledger.close()
