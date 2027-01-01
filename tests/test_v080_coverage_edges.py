# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Edge-path coverage for v0.8.0 notifications, handoffs, outbound helpers, and CLI."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from flowtroupe.agent_report import AgentReportServer, record_agent_step, signing_bytes_for_record
from flowtroupe.cli import main as cli_main
from flowtroupe.config import (
    FlowTroupeConfig,
    HandoffWatchConfig,
    OutboundSmtpConfig,
    OutboundXConfig,
    WebhookNotifierConfig,
    load_config,
    validate_console_base_url,
)
from flowtroupe.errors import ApprovalRequiredError, AuthorizationError, NotFoundError
from flowtroupe.handoff_watch import FileHandoffWatcher, load_handoff_document, parse_front_matter
from flowtroupe.models import ActionStatus
from flowtroupe.notify import (
    NotificationMessage,
    NotificationService,
    SmtpNotifier,
    StdoutNotifier,
    WebhookNotifier,
    attach_notifications_from_config,
    webhook_host,
)
from flowtroupe.outbound import post_x, request_outbound_action, send_email
from flowtroupe.ui_story import _Ctx, describe_event
from flowtroupe import RunLedger
from tests.helpers import draft, seeded_ledger
from tests.test_v080_notifications_and_dogfood import FakeSMTP, _notify_config


def test_parse_and_watch_edge_cases(tmp_path: Path) -> None:
    assert parse_front_matter("no front matter") == ({}, "no front matter")
    assert parse_front_matter("---\nnot closed")[0] == {}
    assert parse_front_matter("---\n- list\n---\nbody")[0] == {}
    json_list = tmp_path / "list.json"
    json_list.write_text("[1, 2]", encoding="utf-8")
    meta, content, _raw = load_handoff_document(json_list)
    assert meta == {}
    assert content == [1, 2]
    ledger, _task, keys = seeded_ledger()
    watch = tmp_path / "empty"
    watcher = FileHandoffWatcher(
        ledger, HandoffWatchConfig(watch_dir=str(watch), poll_seconds=0.01), keys={"agent_mail": keys["agent_mail"]}
    )
    assert watcher.scan_once() == []
    watch.mkdir()
    (watch / "orphan.md").write_text("no agent", encoding="utf-8")
    assert watcher.scan_once() == []
    (watch / "orphan.md").unlink()
    (watch / "agent_mail__ok.md").write_text(
        "---\nsource: internal\n---\nhello\n", encoding="utf-8"
    )
    watcher.config.agent_id_from = "path"
    watcher.watch(once=True)
    watcher.watch(max_cycles=1)
    missing = FileHandoffWatcher(
        ledger, HandoffWatchConfig(watch_dir=str(watch), agent_id_from="path"), keys={}
    )
    assert missing.scan_once() == []
    ledger.close()


def test_record_and_http_error_paths(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger()
    with pytest.raises(ValueError, match="kind"):
        record_agent_step(ledger, actor=keys["agent_mail"], kind="nope", task_id=task_id)
    with pytest.raises(ValueError, match="task_id"):
        record_agent_step(ledger, actor=keys["agent_mail"], kind="research")
    tainted = record_agent_step(
        ledger,
        actor=keys["agent_mail"],
        kind="research",
        task_id=task_id,
        title="web note",
        content="from a public page",
        tainted=True,
    )
    assert tainted["input"]["tainted"] is True
    with pytest.raises(ValueError):
        AgentReportServer(("0.0.0.0", 0), ledger, {})
    server = AgentReportServer(("127.0.0.1", 0), ledger, {"agent_mail": keys["agent_mail"]})
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import urllib.error
        import urllib.request

        base = f"http://127.0.0.1:{server.server_address[1]}"
        with pytest.raises(urllib.error.HTTPError) as missing:
            urllib.request.urlopen(base + "/nope")
        assert missing.value.code == 404
        missing.value.close()
        req = urllib.request.Request(base + "/v1/other", data=b"{}", method="POST")
        with pytest.raises(urllib.error.HTTPError) as post_missing:
            urllib.request.urlopen(req)
        assert post_missing.value.code == 404
        post_missing.value.close()
        bad = urllib.request.Request(
            base + "/v1/record", data=b"[]", headers={"Content-Type": "application/json"}, method="POST"
        )
        with pytest.raises(urllib.error.HTTPError) as bad_body:
            urllib.request.urlopen(bad)
        assert bad_body.value.code == 400
        bad_body.value.close()
        payload = {
            "agent_id": "agent_mail",
            "kind": "draft",
            "task_id": task_id,
            "title": "x",
            "nonce": "nonce-missing-key-01",
            "timestamp": __import__("time").time(),
        }
        payload["signature"] = keys["agent_mail"].sign_bytes(signing_bytes_for_record(payload))
        server.keys.clear()
        req2 = urllib.request.Request(
            base + "/record",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as no_key:
            urllib.request.urlopen(req2)
        assert no_key.value.code == 400
        no_key.value.close()
    finally:
        server.shutdown()
        server.server_close()
        ledger.close()


def test_outbound_and_notify_edges(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ledger, task_id, keys = seeded_ledger()
    with pytest.raises(ValueError, match="Unknown action_id"):
        request_outbound_action(
            ledger,
            actor=keys["agent_mail"],
            task_id=task_id,
            action_type="email",
            target="a@example.com",
            content="x",
            action_id="act_missing",
        )
    draft = ledger.register_action_draft(
        task_id=task_id,
        action_type="email",
        content={"subject": "s", "body": "b", "to": "a@example.com"},
        actor=keys["agent_mail"],
        target="a@example.com",
        submit_for_approval=False,
        action_label="send_email",
    )
    with pytest.raises(ApprovalRequiredError):
        send_email(
            ledger,
            actor=keys["agent_mail"],
            task_id=task_id,
            to_addr="a@example.com",
            subject="s",
            body="b",
            smtp=OutboundSmtpConfig(host="smtp.examplecorp.example", from_addr="n@examplecorp.example"),
            action_id=draft.action_id,
            smtp_factory=FakeSMTP,
        )
    with pytest.raises(ValueError, match="callable or HTTP"):
        pending = ledger.register_action_draft(
            task_id=task_id,
            action_type="post",
            content={"text": "x", "kind": "post"},
            actor=keys["agent_mail"],
            target="x:account",
            submit_for_approval=True,
            action_label="post_x",
        )
        ledger.record_approval(action_id=pending.action_id, actor=keys["human_alex"], decision="approved")
        post_x(
            ledger,
            actor=keys["agent_mail"],
            task_id=task_id,
            text="x",
            action_id=pending.action_id,
        )
    cfg = _notify_config(tmp_path)
    cfg.notifications.enabled = False
    service = NotificationService(ledger, cfg, keys["system_cron"])
    action = ledger.list_actions(task_id=task_id)[0]
    assert service.notify_pending(action) == []
    with pytest.raises(ValueError, match="signer_key_file"):
        attach_notifications_from_config(ledger, _notify_config(tmp_path))
    monkeypatch.setenv("FLOWTROUPE_SMTP_PASSWORD", "x")
    from flowtroupe.config import SmtpNotifierConfig
    from flowtroupe.notify import NotificationMessage

    notifier = SmtpNotifier(
        SmtpNotifierConfig(host="smtp.examplecorp.example", from_addr="n@examplecorp.example", username=""),
        smtp_factory=FakeSMTP,
    )
    notifier.send(
        NotificationMessage(
            kind="test",
            subject="s",
            body="b",
            approval_url="http://127.0.0.1:8765/approvals",
            action_id=None,
            approver_id=None,
        )
    )
    ledger.close()


def test_cli_error_and_watch_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    missing = runner.invoke(cli_main, ["notify", "test"])
    assert missing.exit_code != 0
    db = tmp_path / "c.db"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    key_path = tmp_path / "sys.pem"
    keys["system_cron"].save(key_path)
    mail_key = tmp_path / "mail.pem"
    keys["agent_mail"].save(mail_key)
    ledger.close()
    tick = runner.invoke(cli_main, ["--db", str(db), "notify", "tick"])
    assert tick.exit_code != 0
    digest = runner.invoke(cli_main, ["--db", str(db), "notify", "digest"])
    assert digest.exit_code != 0
    watch = runner.invoke(cli_main, ["--db", str(db), "notify", "watch"])
    assert watch.exit_code != 0
    scan = runner.invoke(cli_main, ["--db", str(db), "handoffs", "scan"])
    assert scan.exit_code != 0
    hw = runner.invoke(cli_main, ["--db", str(db), "handoffs", "watch"])
    assert hw.exit_code != 0
    report = runner.invoke(cli_main, ["--db", str(db), "report-serve"])
    assert report.exit_code != 0

    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        "\n".join(
            [
                "console_base_url: http://127.0.0.1:8765",
                "notifications:",
                "  enabled: true",
                "  signer_principal_id: system_cron",
                f"  signer_key_file: {key_path}",
                "  notifiers:",
                "    - type: stdout",
                "handoffs:",
                f"  watch_dir: {tmp_path / 'handoffs'}",
                "  poll_seconds: 0.01",
                "agent_report:",
                "  host: 127.0.0.1",
                "  port: 8791",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(time, "sleep", lambda *_a, **_k: (_ for _ in ()).throw(KeyboardInterrupt()))
    watched = runner.invoke(
        cli_main, ["--db", str(db), "--config", str(cfg), "notify", "watch", "--interval", "1"]
    )
    assert watched.exit_code == 0, watched.output
    (tmp_path / "handoffs").mkdir()
    hwatch = runner.invoke(cli_main, ["--db", str(db), "--config", str(cfg), "handoffs", "watch"])
    assert hwatch.exit_code == 0, hwatch.output

    content_file = tmp_path / "note.json"
    content_file.write_text('{"text":"from file"}', encoding="utf-8")
    rec = runner.invoke(
        cli_main,
        [
            "--db",
            str(db),
            "record",
            "--agent",
            "agent_mail",
            "--key-file",
            str(mail_key),
            "--kind",
            "draft",
            "--task-id",
            task_id,
            "--content-file",
            str(content_file),
        ],
    )
    assert rec.exit_code == 0, rec.output
    bad = runner.invoke(
        cli_main,
        [
            "--db",
            str(db),
            "record",
            "--agent",
            "agent_mail",
            "--key-file",
            str(mail_key),
            "--kind",
            "draft",
        ],
    )
    assert bad.exit_code != 0

    json_cfg = tmp_path / "cfg.json"
    json_cfg.write_text(json.dumps({"console_base_url": "http://127.0.0.1:8765"}), encoding="utf-8")
    loaded = load_config(str(json_cfg))
    assert loaded is not None
    assert load_config(None) is None


def test_config_from_file_rejects_non_mapping(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("- just a list\n", encoding="utf-8")
    with pytest.raises(ValueError, match="mapping"):
        FlowTroupeConfig.from_file(path)
    with pytest.raises(ValueError):
        FlowTroupeConfig.from_mapping(
            {"notifications": {"notifiers": [{"type": "carrier-pigeon"}]}}
        ).notifications.parsed_notifiers()
    from flowtroupe.config import read_env_secret

    with pytest.raises(ValueError):
        read_env_secret("")


def test_story_sentences_for_v080_events() -> None:
    ledger, task_id, keys = seeded_ledger()
    cfg = _notify_config(Path("."), escalation=["human_alex"])
    ledger.attach_notification_service(NotificationService(ledger, cfg, keys["system_cron"]))
    action = draft(ledger, task_id, keys, submit=True)
    ledger.record_file_handoff(
        actor=keys["agent_mail"],
        path="note.md",
        content_hash="sha256:abc",
        title="Internal note",
        tainted=False,
        task_id=task_id,
    )
    ledger.record_file_handoff(
        actor=keys["agent_mail"],
        path="lead.json",
        content_hash="sha256:def",
        title="Inbound lead",
        tainted=True,
        task_id=task_id,
    )
    ledger.record_agent_step_event(
        actor=keys["agent_mail"], kind="draft", payload={"title": "copy"}, task_id=task_id
    )
    ctx = _Ctx(ledger)
    events = [e.model_dump(mode="json") for e in ledger.list_events()]
    en = " | ".join(describe_event(ev, ctx, "en") for ev in events)
    zh = " | ".join(describe_event(ev, ctx, "zh") for ev in events)
    assert "recorded handoff file" in en
    assert "external-sourced content" in en
    assert "sent an approval notification" in en
    assert "recorded a draft step" in en
    assert "记录了交接文件" in zh
    assert "含外部来源内容" in zh
    assert "已发送审批通知" in zh
    assert "记录了步骤" in zh
    failed_cfg = _notify_config(
        Path("."),
        notifiers=[
            {
                "type": "smtp",
                "host": "smtp.examplecorp.example",
                "from_addr": "n@examplecorp.example",
                "username": "notify",
                "password_env": "FLOWTROUPE_SMTP_PASSWORD_MISSING",
            }
        ],
    )
    ledger.attach_notification_service(NotificationService(ledger, failed_cfg, keys["system_cron"]))
    ledger._dispatch_approval_notifications(action)
    en2 = " | ".join(
        describe_event(e.model_dump(mode="json"), ctx, "en") for e in ledger.list_events()
    )
    assert "failed to send an approval notification" in en2
    ledger.close()


def test_notify_service_and_ledger_error_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ledger, task_id, keys = seeded_ledger()
    disabled = _notify_config(tmp_path, enabled=False, digest={"enabled": False}, escalation=[])
    assert attach_notifications_from_config(ledger, disabled) is None
    service = NotificationService(ledger, disabled, keys["system_cron"])
    assert service.send_digest() == []
    assert service.current_approver("act_none") is None
    empty_chain = _notify_config(tmp_path, escalation=[], timeout_seconds=5)
    timed = NotificationService(ledger, empty_chain, keys["system_cron"])
    ledger.attach_notification_service(timed)
    action = draft(ledger, task_id, keys, submit=True)
    from datetime import timedelta
    from flowtroupe.models import utc_now

    result = timed.tick(now=utc_now() + timedelta(seconds=6))
    assert action.action_id in result["finalized"]
    assert ledger.get_action(action.action_id).status == ActionStatus.REJECTED
    ctx = _Ctx(ledger)
    denied = next(e for e in ledger.list_events() if e.event_type == "policy.timeout_denied")
    assert "auto-denied" in describe_event(denied.model_dump(mode="json"), ctx, "en")
    assert "自动拒绝" in describe_event(denied.model_dump(mode="json"), ctx, "zh")

    overflow = _notify_config(tmp_path, escalation=["human_alex"])
    overflow_svc = NotificationService(ledger, overflow, keys["system_cron"])
    ledger.record_notification_event(
        actor=keys["system_cron"],
        event_type="notification.escalated",
        action_id="act_overflow",
        payload={"action_id": "act_overflow", "escalation_step": 9, "approver_id": "human_alex"},
    )
    assert overflow_svc.current_approver("act_overflow") == "human_alex"

    with pytest.raises(ValueError, match="Unsupported"):
        ledger.record_notification_event(
            actor=keys["system_cron"], event_type="notification.nope", payload={}
        )
    with pytest.raises(AuthorizationError):
        ledger.record_notification_event(
            actor=keys["agent_mail"],
            event_type="notification.sent",
            payload={"action_id": "x"},
        )
    with pytest.raises(AuthorizationError):
        ledger.apply_timeout_policy(
            action_id=action.action_id,
            actor=keys["agent_mail"],
            decision="deny",
            tool_key="email",
        )
    with pytest.raises(NotFoundError):
        ledger.apply_timeout_policy(
            action_id="act_missing",
            actor=keys["system_cron"],
            decision="deny",
            tool_key="email",
        )
    with pytest.raises(Exception):
        ledger.apply_timeout_policy(
            action_id=action.action_id,
            actor=keys["system_cron"],
            decision="deny",
            tool_key="email",
        )

    class Boom:
        def notify_pending(self, _action: Any) -> None:
            raise RuntimeError("notifier exploded")

    ledger.attach_notification_service(Boom())
    still = draft(ledger, task_id, keys, submit=True)
    assert still.status == ActionStatus.AWAITING_APPROVAL

    stream_lines: list[str] = []

    class Stream:
        def write(self, data: str) -> None:
            stream_lines.append(data)

        def flush(self) -> None:
            return None

    StdoutNotifier(stream=Stream()).send(
        NotificationMessage(
            kind="test",
            subject="s",
            body="b",
            approval_url="http://127.0.0.1:8765/approvals",
            action_id=None,
            approver_id=None,
        )
    )
    assert stream_lines

    class BoomSMTP(FakeSMTP):
        def starttls(self) -> None:
            raise RuntimeError("password=should-not-leak")

    notifier = SmtpNotifier(
        __import__("flowtroupe.config", fromlist=["SmtpNotifierConfig"]).SmtpNotifierConfig(
            host="smtp.examplecorp.example", from_addr="n@examplecorp.example"
        ),
        smtp_factory=BoomSMTP,
    )
    with pytest.raises(RuntimeError, match="delivery failed"):
        notifier.send(
            NotificationMessage(
                kind="test",
                subject="s",
                body="b",
                approval_url="http://127.0.0.1:8765/approvals",
                action_id=None,
                approver_id=None,
            )
        )

    monkeypatch.setenv("FLOWTROUPE_WEBHOOK_SECRET", "webhook-secret-value")

    class FakeResp:
        status = 503

        def getcode(self) -> int:
            return 503

        def __enter__(self) -> "FakeResp":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    hook = WebhookNotifier(
        WebhookNotifierConfig(url="http://127.0.0.1:9/hook", max_retries=0, backoff_seconds=0),
        urlopen=lambda *_a, **_k: FakeResp(),
        sleeper=lambda _s: None,
    )
    with pytest.raises(RuntimeError, match="webhook HTTP 503"):
        hook.send(
            NotificationMessage(
                kind="test",
                subject="s",
                body="b",
                approval_url="http://127.0.0.1:8765/approvals",
                action_id=None,
                approver_id=None,
            )
        )
    assert webhook_host("http://hooks.examplecorp.example/x") == "hooks.examplecorp.example"
    with pytest.raises(ValueError):
        validate_console_base_url("")
    with pytest.raises(ValueError):
        validate_console_base_url("http:///nohost")
    with pytest.raises(Exception):
        WebhookNotifierConfig(url="ftp://examplecorp.example/hook")
    with pytest.raises(Exception):
        WebhookNotifierConfig(url="http://user:pass@examplecorp.example/hook")
    with pytest.raises(Exception):
        WebhookNotifierConfig(url="http:///nohost")
    ledger.close()


def test_outbound_helper_error_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    ledger, task_id, keys = seeded_ledger()
    with pytest.raises(ValueError, match="task_id"):
        send_email(
            ledger,
            actor=keys["agent_mail"],
            task_id="",
            to_addr="a@example.com",
            subject="s",
            body="b",
            smtp=OutboundSmtpConfig(host="smtp.examplecorp.example", from_addr="n@examplecorp.example"),
            smtp_factory=FakeSMTP,
        )
    pending = ledger.register_action_draft(
        task_id=task_id,
        action_type="email",
        content={"subject": "s", "body": "b", "to": "a@example.com"},
        actor=keys["agent_mail"],
        target="a@example.com",
        submit_for_approval=True,
        action_label="send_email",
    )
    ledger.record_approval(action_id=pending.action_id, actor=keys["human_alex"], decision="approved")
    with pytest.raises(ValueError, match="SMTP host"):
        send_email(
            ledger,
            actor=keys["agent_mail"],
            task_id=task_id,
            to_addr="a@example.com",
            subject="s",
            body="b",
            smtp=OutboundSmtpConfig(),
            action_id=pending.action_id,
            smtp_factory=FakeSMTP,
        )

    def poster(_payload: dict) -> str:
        return "ok"

    x_pending = ledger.register_action_draft(
        task_id=task_id,
        action_type="post",
        content={"text": "x", "kind": "post"},
        actor=keys["agent_mail"],
        target="x:account",
        submit_for_approval=True,
        action_label="post_x",
    )
    ledger.record_approval(action_id=x_pending.action_id, actor=keys["human_alex"], decision="approved")
    posted = post_x(
        ledger,
        actor=keys["agent_mail"],
        task_id=task_id,
        text="x",
        poster=poster,  # type: ignore[arg-type]
        action_id=x_pending.action_id,
    )
    assert posted["result"]["result"] == "ok"

    class RawHandler:
        def __init__(self) -> None:
            self.status = 200

        def __call__(self, req: Any, timeout: float = 10) -> "RawHandler":
            return self

        def __enter__(self) -> "RawHandler":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def read(self) -> bytes:
            return b"not-json"

        def getcode(self) -> int:
            return 200

    raw_pending = ledger.register_action_draft(
        task_id=task_id,
        action_type="post",
        content={"text": "raw", "kind": "post"},
        actor=keys["agent_mail"],
        target="x:account",
        submit_for_approval=True,
        action_label="post_x",
    )
    ledger.record_approval(action_id=raw_pending.action_id, actor=keys["human_alex"], decision="approved")
    raw = post_x(
        ledger,
        actor=keys["agent_mail"],
        task_id=task_id,
        text="raw",
        xcfg=OutboundXConfig(endpoint="http://127.0.0.1:9/x"),
        action_id=raw_pending.action_id,
        urlopen=RawHandler(),
    )
    assert raw["result"]["raw"] == "not-json"
    ledger.close()


def test_cli_notify_test_and_report_serve(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "cli.db"
    ledger, _task, keys = seeded_ledger(db=str(db))
    key_path = tmp_path / "sys.pem"
    keys["system_cron"].save(key_path)
    mail_key = tmp_path / "mail.pem"
    keys["agent_mail"].save(mail_key)
    ledger.close()
    runner = CliRunner()
    disabled = tmp_path / "disabled.yaml"
    disabled.write_text(
        "\n".join(
            [
                "console_base_url: http://127.0.0.1:8765",
                "notifications:",
                "  enabled: false",
                "  signer_principal_id: system_cron",
                f"  signer_key_file: {key_path}",
                "  notifiers:",
                "    - type: stdout",
            ]
        ),
        encoding="utf-8",
    )
    ok = runner.invoke(cli_main, ["--db", str(db), "--config", str(disabled), "notify", "test"])
    assert ok.exit_code == 0, ok.output

    missing_key = tmp_path / "nokey.yaml"
    missing_key.write_text(
        "notifications:\n  enabled: true\n  signer_principal_id: system_cron\n",
        encoding="utf-8",
    )
    bad = runner.invoke(cli_main, ["--db", str(db), "--config", str(missing_key), "notify", "test"])
    assert bad.exit_code != 0

    fail_cfg = tmp_path / "fail.yaml"
    fail_cfg.write_text(
        "\n".join(
            [
                "console_base_url: http://127.0.0.1:8765",
                "notifications:",
                "  enabled: true",
                "  signer_principal_id: system_cron",
                f"  signer_key_file: {key_path}",
                "  notifiers:",
                "    - type: smtp",
                "      host: smtp.examplecorp.example",
                "      from_addr: n@examplecorp.example",
                "      username: notify",
                "      password_env: FLOWTROUPE_SMTP_PASSWORD_MISSING",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("FLOWTROUPE_SMTP_PASSWORD_MISSING", raising=False)
    failed = runner.invoke(cli_main, ["--db", str(db), "--config", str(fail_cfg), "notify", "test"])
    assert failed.exit_code != 0

    report_cfg = tmp_path / "report.yaml"
    report_cfg.write_text(
        "\n".join(
            [
                "agent_report:",
                "  host: 127.0.0.1",
                "  port: 8791",
                "  keys:",
                f"    agent_mail: {mail_key}",
            ]
        ),
        encoding="utf-8",
    )

    def boom(self: Any) -> None:
        raise KeyboardInterrupt()

    monkeypatch.setattr(AgentReportServer, "serve_forever", boom)
    served = runner.invoke(
        cli_main, ["--db", str(db), "--config", str(report_cfg), "report-serve"]
    )
    assert served.exit_code == 0, served.output
    remote = runner.invoke(
        cli_main,
        ["--db", str(db), "--config", str(report_cfg), "report-serve", "--host", "0.0.0.0"],
    )
    assert remote.exit_code != 0
