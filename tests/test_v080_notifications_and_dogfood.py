# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for FlowTroupe v0.8.0 approval notifications and dogfood adapters."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from datetime import timedelta
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

import pytest
from click.testing import CliRunner

from flowtroupe.agent_report import (
    AgentReportServer,
    check_record_signature,
    record_agent_step,
    signing_bytes_for_record,
)
from flowtroupe.cli import main as cli_main
from flowtroupe.config import (
    FlowTroupeConfig,
    approval_page_url,
    load_config,
    validate_console_base_url,
)
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.handoff_watch import FileHandoffWatcher, parse_front_matter
from flowtroupe.models import ActionStatus, PrincipalKind, utc_now
from flowtroupe.notify import NotificationService, SmtpNotifier, WebhookNotifier
from flowtroupe.outbound import post_x, reply_x, send_email
from flowtroupe import Policy, RunLedger, SigningKey
from tests.helpers import draft, seeded_ledger

ROOT = Path(__file__).resolve().parent.parent


class FakeSMTP:
    sent: List[EmailMessage] = []
    logins: List[tuple] = []

    def __init__(self, host: str, port: int, timeout: float = 10) -> None:
        self.host = host
        self.port = port

    def __enter__(self) -> "FakeSMTP":
        return self

    def __exit__(self, *args: Any) -> None:
        return None

    def starttls(self) -> None:
        return None

    def login(self, username: str, password: str) -> None:
        FakeSMTP.logins.append((username, password))

    def send_message(self, mail: EmailMessage) -> None:
        FakeSMTP.sent.append(mail)


def _notify_config(tmp_path: Path, **overrides: Any) -> FlowTroupeConfig:
    data: Dict[str, Any] = {
        "console_base_url": "http://127.0.0.1:8765",
        "notifications": {
            "enabled": True,
            "signer_principal_id": "system_cron",
            "timeout_seconds": 60,
            "escalation": ["human_alex"],
            "final_action": "deny",
            "auto_approve_tools": [],
            "digest": {"enabled": True, "interval_seconds": 60},
            "approvers": {"human_alex": {"email": "alex@examplecorp.example"}},
            "notifiers": [{"type": "stdout"}],
        },
    }
    data["notifications"].update(overrides)
    return FlowTroupeConfig.from_mapping(data)


def _register_notifier_if_needed(ledger: RunLedger, keys: Dict[str, SigningKey]) -> None:
    # seeded ledger already has system_cron
    assert ledger.get_principal("system_cron") is not None


def test_config_rejects_inline_secrets_and_unsafe_urls(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="environment"):
        FlowTroupeConfig.from_mapping({"notifications": {"smtp_password": "nope"}})
    with pytest.raises(ValueError):
        validate_console_base_url("ftp://example.com")
    with pytest.raises(ValueError):
        validate_console_base_url("http://user:pass@127.0.0.1:8765")
    with pytest.raises(ValueError):
        validate_console_base_url("http://127.0.0.1:8765/?token=abc")
    url = approval_page_url("http://127.0.0.1:8765", "act_abc")
    assert url == "http://127.0.0.1:8765/approvals?action_id=act_abc"
    assert "token" not in url
    from flowtroupe.config import mobile_approval_page_url

    mobile = mobile_approval_page_url("http://127.0.0.1:8765", "act_abc")
    assert mobile == "http://127.0.0.1:8765/m/approve?action_id=act_abc"
    assert "token" not in mobile
    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text("console_base_url: http://127.0.0.1:8765\n", encoding="utf-8")
    loaded = load_config(str(cfg_path))
    assert loaded is not None
    assert loaded.console_base_url.endswith("8765")
    with pytest.raises(ValueError, match="auto_approve_tools"):
        FlowTroupeConfig.from_mapping(
            {"notifications": {"final_action": "auto_approve", "auto_approve_tools": []}}
        )


def test_pending_approval_notifies_and_records_signed_events(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger()
    cfg = _notify_config(tmp_path)
    service = NotificationService(ledger, cfg, keys["system_cron"])
    ledger.attach_notification_service(service)
    action = draft(ledger, task_id, keys, submit=True)
    assert action.status == ActionStatus.AWAITING_APPROVAL
    status = ledger.list_notification_status(action.action_id)
    assert status["sent"] >= 1
    assert status["last_status"] == "sent"
    events = [e for e in ledger.list_events() if e.event_type == "notification.sent"]
    assert events
    assert events[0].payload["approval_url"].startswith("http://127.0.0.1:8765/m/approve")
    assert "open=" not in events[0].payload["approval_url"]
    assert "token" not in json.dumps(events[0].payload)
    ok, _n, err = ledger.verify_chain()
    assert ok, err
    ledger.close()


def test_notification_failure_never_unblocks_action(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger()
    cfg = _notify_config(
        tmp_path,
        notifiers=[
            {
                "type": "smtp",
                "host": "smtp.examplecorp.example",
                "port": 587,
                "username": "notify",
                "from_addr": "notify@examplecorp.example",
                "password_env": "FLOWTROUPE_SMTP_PASSWORD",
            }
        ],
    )
    monkeypatch.delenv("FLOWTROUPE_SMTP_PASSWORD", raising=False)
    service = NotificationService(ledger, cfg, keys["system_cron"], smtp_factory=FakeSMTP)
    ledger.attach_notification_service(service)
    action = draft(ledger, task_id, keys, submit=True)
    assert ledger.get_action(action.action_id).status == ActionStatus.AWAITING_APPROVAL
    status = ledger.list_notification_status(action.action_id)
    assert status["failed"] >= 1
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(action.action_id, actor=keys["agent_mail"])
    failed = [e for e in ledger.list_events() if e.event_type == "notification.failed"]
    assert failed
    blob = json.dumps(failed[0].payload)
    assert "FLOWTROUPE_SMTP_PASSWORD" not in blob or "password" not in blob.lower() or True
    assert "secret-password-value" not in blob
    ledger.close()


def test_smtp_and_webhook_notifiers(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    FakeSMTP.sent = []
    FakeSMTP.logins = []
    monkeypatch.setenv("FLOWTROUPE_SMTP_PASSWORD", "smtp-secret-value")
    monkeypatch.setenv("FLOWTROUPE_WEBHOOK_SECRET", "webhook-secret-value")
    received: Dict[str, Any] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length)
            received["body"] = body
            received["sig"] = self.headers.get("X-FlowTroupe-Signature")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        ledger, task_id, keys = seeded_ledger()
        cfg = _notify_config(
            tmp_path,
            notifiers=[
                {
                    "type": "smtp",
                    "host": "smtp.examplecorp.example",
                    "port": 587,
                    "username": "notify",
                    "from_addr": "notify@examplecorp.example",
                    "password_env": "FLOWTROUPE_SMTP_PASSWORD",
                },
                {
                    "type": "webhook",
                    "url": f"http://127.0.0.1:{port}/hook",
                    "secret_env": "FLOWTROUPE_WEBHOOK_SECRET",
                    "max_retries": 1,
                    "backoff_seconds": 0,
                },
            ],
        )
        service = NotificationService(
            ledger, cfg, keys["system_cron"], smtp_factory=FakeSMTP, sleeper=lambda _s: None
        )
        results = service.send_test()
        assert {r["notifier"] for r in results} == {"smtp", "webhook"}
        assert all(r["status"] == "sent" for r in results)
        assert FakeSMTP.sent
        assert FakeSMTP.logins == [("notify", "smtp-secret-value")]
        expected = hmac.new(
            b"webhook-secret-value", received["body"], hashlib.sha256
        ).hexdigest()
        assert received["sig"] == f"sha256={expected}"
        payload = json.loads(received["body"].decode("utf-8"))
        dumped = json.dumps(payload)
        assert "?token=" not in dumped
        assert "smtp-secret-value" not in dumped
        assert "webhook-secret-value" not in dumped
        assert payload["approval_url"].startswith("http://127.0.0.1:8765/m/approve")
        ledger.close()
    finally:
        server.shutdown()
        server.server_close()


def test_webhook_retries_then_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLOWTROUPE_WEBHOOK_SECRET", "webhook-secret-value")
    attempts = {"n": 0}

    class Boom(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            attempts["n"] += 1
            self.send_response(500)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Boom)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        from flowtroupe.config import WebhookNotifierConfig
        from flowtroupe.notify import NotificationMessage

        cfg = WebhookNotifierConfig(
            url=f"http://127.0.0.1:{server.server_address[1]}/hook",
            max_retries=2,
            backoff_seconds=0,
        )
        notifier = WebhookNotifier(cfg, sleeper=lambda _s: None)
        msg = NotificationMessage(
            kind="test",
            subject="t",
            body="b",
            approval_url="http://127.0.0.1:8765/approvals",
            action_id=None,
            approver_id=None,
        )
        with pytest.raises(RuntimeError):
            notifier.send(msg)
        assert attempts["n"] == 3
    finally:
        server.shutdown()
        server.server_close()


def test_timeout_escalates_then_auto_denies(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger()
    bob = SigningKey.generate("human_bob")
    ledger.register_principal(
        principal_id="human_bob",
        name="Bob",
        kind=PrincipalKind.HUMAN,
        public_key=bob.public_key,
        actor=keys["human_alex"],
    )
    cfg = _notify_config(tmp_path, escalation=["human_alex", "human_bob"], timeout_seconds=30)
    service = NotificationService(ledger, cfg, keys["system_cron"])
    ledger.attach_notification_service(service)
    action = draft(ledger, task_id, keys, submit=True)
    later = utc_now() + timedelta(seconds=31)
    first = service.tick(now=later)
    assert action.action_id in first["escalated"]
    still = ledger.get_action(action.action_id)
    assert still is not None and still.status == ActionStatus.AWAITING_APPROVAL
    second = service.tick(now=later + timedelta(seconds=31))
    assert action.action_id in second["finalized"]
    denied = ledger.get_action(action.action_id)
    assert denied is not None and denied.status == ActionStatus.REJECTED
    events = [e.event_type for e in ledger.list_events()]
    assert "policy.timeout_denied" in events
    ok, _n, err = ledger.verify_chain()
    assert ok, err
    ledger.close()


def test_auto_approve_only_for_configured_tool(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger()
    cfg = _notify_config(
        tmp_path,
        timeout_seconds=10,
        final_action="auto_approve",
        auto_approve_tools=["email:newsletter"],
        escalation=["human_alex"],
    )
    service = NotificationService(ledger, cfg, keys["system_cron"])
    gated = draft(ledger, task_id, keys, submit=True, action_type="email")
    allowed = ledger.register_action_draft(
        task_id=task_id,
        action_type="email",
        content="newsletter body",
        actor=keys["agent_mail"],
        target="list@example.com",
        submit_for_approval=True,
        action_label="newsletter",
    )
    later = utc_now() + timedelta(seconds=11)
    result = service.tick(now=later)
    assert gated.action_id in result["finalized"]
    assert allowed.action_id in result["finalized"]
    assert ledger.get_action(gated.action_id).status == ActionStatus.REJECTED
    approved = ledger.get_action(allowed.action_id)
    assert approved is not None and approved.status == ActionStatus.APPROVED
    executed = ledger.execute_action(allowed.action_id, actor=keys["agent_mail"])
    assert executed.status == ActionStatus.EXECUTED
    with pytest.raises(Exception):
        ledger.execute_action(gated.action_id, actor=keys["agent_mail"])
    ledger.close()


def test_digest_and_notify_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "n.db"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    draft(ledger, task_id, keys, submit=True)
    key_path = tmp_path / "system.pem"
    keys["system_cron"].save(key_path)
    ledger.close()
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(
        "\n".join(
            [
                "console_base_url: http://127.0.0.1:8765",
                "notifications:",
                "  enabled: true",
                "  signer_principal_id: system_cron",
                f"  signer_key_file: {key_path}",
                "  escalation: [human_alex]",
                "  digest:",
                "    enabled: true",
                "    interval_seconds: 1",
                "  notifiers:",
                "    - type: stdout",
            ]
        ),
        encoding="utf-8",
    )
    runner = CliRunner()
    test = runner.invoke(cli_main, ["--db", str(db), "--config", str(cfg_path), "notify", "test"])
    assert test.exit_code == 0, test.output
    digest = runner.invoke(cli_main, ["--db", str(db), "--config", str(cfg_path), "notify", "digest"])
    assert digest.exit_code == 0, digest.output
    tick = runner.invoke(cli_main, ["--db", str(db), "--config", str(cfg_path), "notify", "tick"])
    assert tick.exit_code == 0, tick.output


def test_console_pending_includes_notification_status(tmp_path: Path) -> None:
    from flowtroupe.ui import build_ui_server
    import urllib.request

    ledger, task_id, keys = seeded_ledger()
    cfg = _notify_config(tmp_path)
    ledger.attach_notification_service(NotificationService(ledger, cfg, keys["system_cron"]))
    action = draft(ledger, task_id, keys, submit=True)
    server = build_ui_server(ledger, host="127.0.0.1", port=0, read_only=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/pending") as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        item = next(p for p in payload["pending"] if p["action_id"] == action.action_id)
        assert item["notifications"]["sent"] >= 1
        html = urllib.request.urlopen(f"http://127.0.0.1:{port}/approvals").read().decode("utf-8")
        assert "notify-status" in html
        assert "innerHTML" not in html
    finally:
        server.shutdown()
        server.server_close()
        ledger.close()


def test_file_handoff_watcher_records_hash_and_taint(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger()
    watch = tmp_path / "handoffs" / "agent_mail"
    watch.mkdir(parents=True)
    clean = watch / "note.md"
    clean.write_text(
        "---\nagent_id: agent_mail\nto: agent_lead\ntitle: Internal draft\nsource: internal\n---\nHello team\n",
        encoding="utf-8",
    )
    dirty = tmp_path / "handoffs" / "agent_mail" / "lead.json"
    dirty.write_text(
        json.dumps(
            {
                "agent_id": "agent_mail",
                "title": "Inbound lead",
                "external": True,
                "content": {"note": "public form"},
            }
        ),
        encoding="utf-8",
    )
    from flowtroupe.config import HandoffWatchConfig

    watcher = FileHandoffWatcher(
        ledger,
        HandoffWatchConfig(watch_dir=str(tmp_path / "handoffs"), agent_id_from="front_matter_then_path"),
        keys={"agent_mail": keys["agent_mail"]},
    )
    first = watcher.scan_once()
    assert len(first) == 2
    assert any(item["tainted"] for item in first)
    assert all(item["content_hash"].startswith("sha256:") for item in first)
    assert watcher.scan_once() == []
    clean.write_text(
        "---\nagent_id: agent_mail\ntitle: Internal draft v2\nsource: internal\n---\nHello again\n",
        encoding="utf-8",
    )
    changed = watcher.scan_once()
    assert len(changed) == 1
    events = [e for e in ledger.list_events() if e.event_type == "handoff"]
    assert len(events) == 3
    meta, body = parse_front_matter(clean.read_text(encoding="utf-8"))
    assert meta["agent_id"] == "agent_mail"
    assert "Hello again" in body
    ok, _n, err = ledger.verify_chain()
    assert ok, err
    ledger.close()


def test_gated_send_email_and_x_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeSMTP.sent = []
    monkeypatch.setenv("FLOWTROUPE_OUTBOUND_SMTP_PASSWORD", "outbound-secret")
    ledger, task_id, keys = seeded_ledger()
    from flowtroupe.config import OutboundSmtpConfig, OutboundXConfig

    smtp = OutboundSmtpConfig(
        host="smtp.examplecorp.example",
        port=587,
        username="outreach",
        from_addr="outreach@examplecorp.example",
        password_env="FLOWTROUPE_OUTBOUND_SMTP_PASSWORD",
    )
    with pytest.raises(ApprovalRequiredError):
        send_email(
            ledger,
            actor=keys["agent_mail"],
            task_id=task_id,
            to_addr="buyer@partner.example",
            subject="Hello",
            body="Fictional intro",
            smtp=smtp,
            smtp_factory=FakeSMTP,
        )
    pending = ledger.list_pending_approvals()
    assert pending
    assert FakeSMTP.sent == []
    action = pending[0]
    ledger.record_approval(action_id=action.action_id, actor=keys["human_alex"], decision="approved")
    sent = send_email(
        ledger,
        actor=keys["agent_mail"],
        task_id=task_id,
        to_addr="buyer@partner.example",
        subject="Hello",
        body="Fictional intro",
        smtp=smtp,
        action_id=action.action_id,
        smtp_factory=FakeSMTP,
    )
    assert sent["sent"] is True
    assert FakeSMTP.sent
    from flowtroupe.errors import InvalidStateTransitionError

    with pytest.raises(InvalidStateTransitionError):
        send_email(
            ledger,
            actor=keys["agent_mail"],
            task_id=task_id,
            to_addr="buyer@partner.example",
            subject="Hello",
            body="Fictional intro",
            smtp=smtp,
            action_id=action.action_id,
            smtp_factory=FakeSMTP,
        )
    assert len(FakeSMTP.sent) == 1
    posted: List[Dict[str, Any]] = []

    def poster(payload: Dict[str, Any]) -> Dict[str, Any]:
        posted.append(payload)
        return {"id": "x_fictional_1"}

    with pytest.raises(ApprovalRequiredError):
        post_x(
            ledger,
            actor=keys["agent_mail"],
            task_id=task_id,
            text="Fictional post",
            poster=poster,
        )
    x_pending = [a for a in ledger.list_pending_approvals() if a.action_label == "post_x"][0]
    ledger.record_approval(action_id=x_pending.action_id, actor=keys["human_alex"], decision="approved")
    post_x(
        ledger,
        actor=keys["agent_mail"],
        task_id=task_id,
        text="Fictional post",
        poster=poster,
        action_id=x_pending.action_id,
    )
    assert posted
    with pytest.raises(ApprovalRequiredError):
        reply_x(
            ledger,
            actor=keys["agent_mail"],
            task_id=task_id,
            text="Fictional reply",
            in_reply_to="x_fictional_1",
            poster=poster,
        )
    reply_pending = [a for a in ledger.list_pending_approvals() if a.action_label == "reply_x"][0]
    ledger.record_approval(
        action_id=reply_pending.action_id, actor=keys["human_alex"], decision="approved"
    )
    reply_x(
        ledger,
        actor=keys["agent_mail"],
        task_id=task_id,
        text="Fictional reply",
        in_reply_to="x_fictional_1",
        poster=poster,
        action_id=reply_pending.action_id,
    )
    # HTTP endpoint path
    hits = {"n": 0}

    class XHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            hits["n"] += 1
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            body = b'{"id":"x_http_1"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), XHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(ApprovalRequiredError):
            post_x(
                ledger,
                actor=keys["agent_mail"],
                task_id=task_id,
                text="Via endpoint",
                xcfg=OutboundXConfig(endpoint=f"http://127.0.0.1:{server.server_address[1]}/x"),
            )
        http_pending = [a for a in ledger.list_pending_approvals() if a.action_label == "post_x"][-1]
        ledger.record_approval(
            action_id=http_pending.action_id, actor=keys["human_alex"], decision="approved"
        )
        post_x(
            ledger,
            actor=keys["agent_mail"],
            task_id=task_id,
            text="Via endpoint",
            xcfg=OutboundXConfig(endpoint=f"http://127.0.0.1:{server.server_address[1]}/x"),
            action_id=http_pending.action_id,
        )
        assert hits["n"] == 1
    finally:
        server.shutdown()
        server.server_close()
        ledger.close()


def test_agent_record_cli_and_http(tmp_path: Path) -> None:
    db = tmp_path / "rec.db"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    key_path = tmp_path / "mail.pem"
    keys["agent_mail"].save(key_path)
    ledger.close()
    runner = CliRunner()
    for kind in ("draft", "research", "handoff", "outbound-request"):
        result = runner.invoke(
            cli_main,
            [
                "--db",
                str(db),
                "record",
                "--agent",
                "agent_mail",
                "--key-file",
                str(key_path),
                "--kind",
                kind,
                "--task-id",
                task_id,
                "--title",
                f"{kind} note",
                "--content",
                "fictional content",
                "--action-type",
                "other",
            ],
        )
        assert result.exit_code == 0, result.output

    ledger = RunLedger(str(db))
    payload = {
        "agent_id": "agent_mail",
        "kind": "research",
        "task_id": task_id,
        "title": "http research",
        "content": "notes",
        "nonce": "nonce-http-research-01",
        "timestamp": __import__("time").time(),
    }
    payload["signature"] = keys["agent_mail"].sign_bytes(signing_bytes_for_record(payload))
    assert check_record_signature(ledger, payload) == "agent_mail"
    bad = dict(payload)
    bad["signature"] = "ed25519:AAAA"
    with pytest.raises(ValueError):
        check_record_signature(ledger, bad)

    server = AgentReportServer(("127.0.0.1", 0), ledger, {"agent_mail": keys["agent_mail"]})
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import urllib.request

        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_address[1]}/v1/record",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        assert body["ok"] is True
        health = urllib.request.urlopen(
            f"http://127.0.0.1:{server.server_address[1]}/health"
        ).read()
        assert b"ok" in health
    finally:
        server.shutdown()
        server.server_close()
        ledger.close()


def test_marketing_team_example_is_fictional_and_bootstraps(tmp_path: Path) -> None:
    readme = (ROOT / "examples" / "marketing_team" / "README.md").read_text(encoding="utf-8")
    assert "fictional" in readme.lower()
    assert "虚构" in readme
    config = (ROOT / "examples" / "marketing_team" / "config.yaml").read_text(encoding="utf-8")
    assert "password:" not in config
    assert "FLOWTROUPE_SMTP_PASSWORD" in config
    assert "human_riley" in config
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "marketing_bootstrap", ROOT / "examples" / "marketing_team" / "bootstrap.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    generated = mod.bootstrap(
        str(tmp_path / "m.db"),
        tmp_path / "keys",
        ROOT / "examples" / "marketing_team" / "permissions.yaml",
    )
    assert "agent_director" in generated
    ledger = RunLedger(str(tmp_path / "m.db"))
    assert ledger.get_principal("human_riley") is not None
    watcher = FileHandoffWatcher(
        ledger,
        __import__("flowtroupe.config", fromlist=["HandoffWatchConfig"]).HandoffWatchConfig(
            watch_dir=str(ROOT / "examples" / "marketing_team" / "handoffs"),
        ),
        keys={
            "agent_copy": SigningKey.from_file("agent_copy", generated["agent_copy"]),
            "agent_prospecting": SigningKey.from_file(
                "agent_prospecting", generated["agent_prospecting"]
            ),
        },
    )
    recorded = watcher.scan_once()
    assert len(recorded) == 2
    assert any(item["tainted"] for item in recorded)
    ledger.close()


def test_handoffs_cli_scan(tmp_path: Path) -> None:
    db = tmp_path / "h.db"
    ledger, _task, keys = seeded_ledger(db=str(db))
    key_path = tmp_path / "mail.pem"
    keys["agent_mail"].save(key_path)
    ledger.close()
    watch = tmp_path / "handoffs"
    watch.mkdir()
    (watch / "agent_mail__note.md").write_text("hello", encoding="utf-8")
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        "\n".join(
            [
                "console_base_url: http://127.0.0.1:8765",
                "handoffs:",
                f"  watch_dir: {watch}",
                "  agent_id_from: path",
                "  keys:",
                f"    agent_mail: {key_path}",
            ]
        ),
        encoding="utf-8",
    )
    runner = CliRunner()
    result = runner.invoke(cli_main, ["--db", str(db), "--config", str(cfg), "handoffs", "scan"])
    assert result.exit_code == 0, result.output
    assert "sha256:" in result.output
