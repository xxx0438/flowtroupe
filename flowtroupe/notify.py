# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Pluggable approval notifiers, timeout escalation, and reminder digests.

Notification delivery never unblocks a gated action. SMTP passwords and webhook
HMAC secrets are read from environment variables only and are never written to
logs, ledger payloads, or notification bodies. Links point at the console
approval page and contain no tokens.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import smtplib
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Any, Callable, Dict, List, Optional, Protocol
from urllib.parse import urlsplit

from flowtroupe.auth import SigningKey
from flowtroupe.config import (
    FlowTroupeConfig,
    NotificationConfig,
    SmtpNotifierConfig,
    StdoutNotifierConfig,
    WebhookNotifierConfig,
    mobile_approval_page_url,
    read_env_secret,
)
from flowtroupe.mobile_approval import MobileApprovalStore, strip_open_token_from_url
from flowtroupe.errors import AuthorizationError, InvalidStateTransitionError
from flowtroupe.models import Action, utc_now
from flowtroupe.redaction import redact_target_host_only

logger = logging.getLogger("flowtroupe.notify")

UrlOpen = Callable[..., Any]
SmtpFactory = Callable[..., Any]


class Notifier(Protocol):
    name: str

    def send(self, message: "NotificationMessage") -> None: ...


class NotificationMessage:
    def __init__(
        self,
        *,
        kind: str,
        subject: str,
        body: str,
        approval_url: str,
        action_id: Optional[str],
        approver_id: Optional[str],
        to_email: str = "",
        payload: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.kind = kind
        self.subject = subject
        self.body = body
        self.approval_url = approval_url
        self.action_id = action_id
        self.approver_id = approver_id
        self.to_email = to_email
        self.payload = payload or {}

    def as_json(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "subject": self.subject,
            "body": self.body,
            "approval_url": self.approval_url,
            "action_id": self.action_id,
            "approver_id": self.approver_id,
            **self.payload,
        }


def _safe_error(exc: BaseException) -> str:
    text = f"{type(exc).__name__}: {exc}"
    lowered = text.lower()
    for needle in ("password", "secret", "token", "authorization"):
        if needle in lowered:
            return f"{type(exc).__name__}: delivery failed"
    return text[:500]


class StdoutNotifier:
    name = "stdout"

    def __init__(self, stream: Any = None) -> None:
        self.stream = stream

    def send(self, message: NotificationMessage) -> None:
        line = (
            f"[flowtroupe notify] {message.kind} action={message.action_id or '-'} "
            f"approver={message.approver_id or '-'} url={message.approval_url} "
            f"{message.subject}"
        )
        if self.stream is not None:
            print(line, file=self.stream)
        else:
            logger.info("%s", line)
            print(line)


class SmtpNotifier:
    name = "smtp"

    def __init__(
        self,
        config: SmtpNotifierConfig,
        *,
        smtp_factory: Optional[SmtpFactory] = None,
    ) -> None:
        self.config = config
        self.smtp_factory = smtp_factory or smtplib.SMTP

    def send(self, message: NotificationMessage) -> None:
        password = ""
        if self.config.username:
            password = read_env_secret(self.config.password_env)
        to_addr = message.to_email or self.config.from_addr
        for field, value in (
            ("From", self.config.from_addr),
            ("To", to_addr),
            ("Subject", message.subject),
        ):
            if any(ch in str(value) for ch in ("\r", "\n", "\0")):
                raise RuntimeError(f"SMTP {field} must not contain CR, LF, or NUL")
        mail = EmailMessage()
        mail["From"] = self.config.from_addr
        mail["To"] = to_addr
        mail["Subject"] = message.subject
        mail.set_content(message.body)
        try:
            with self.smtp_factory(
                self.config.host, self.config.port, timeout=self.config.timeout_seconds
            ) as smtp:
                if self.config.starttls:
                    smtp.starttls()
                if self.config.username:
                    smtp.login(self.config.username, password)
                smtp.send_message(mail)
        except Exception as exc:
            raise RuntimeError(_safe_error(exc)) from None
        finally:
            password = ""


class WebhookNotifier:
    name = "webhook"

    def __init__(
        self,
        config: WebhookNotifierConfig,
        *,
        urlopen: Optional[UrlOpen] = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self.urlopen = urlopen or _urlopen_no_redirect
        self.sleeper = sleeper

    def send(self, message: NotificationMessage) -> None:
        secret = read_env_secret(self.config.secret_env)
        body = json.dumps(message.as_json(), sort_keys=True, ensure_ascii=False).encode("utf-8")
        signature = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers = {
            "Content-Type": "application/json",
            self.config.signature_header: f"sha256={signature}",
        }
        last_error = "webhook delivery failed"
        attempts = self.config.max_retries + 1
        for attempt in range(attempts):
            req = urllib.request.Request(
                self.config.url, data=body, headers=headers, method="POST"
            )
            try:
                with self.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                    status = getattr(resp, "status", None) or resp.getcode()
                    if 200 <= int(status) < 300:
                        return
                    last_error = f"webhook HTTP {status}"
            except Exception as exc:
                last_error = _safe_error(exc)
            if attempt + 1 < attempts:
                self.sleeper(self.config.backoff_seconds * (2**attempt))
        raise RuntimeError(last_error)


def build_notifiers(
    config: NotificationConfig,
    *,
    smtp_factory: Optional[SmtpFactory] = None,
    urlopen: Optional[UrlOpen] = None,
    sleeper: Callable[[float], None] = time.sleep,
    stdout_stream: Any = None,
) -> List[Notifier]:
    built: List[Notifier] = []
    for item in config.parsed_notifiers():
        if isinstance(item, StdoutNotifierConfig):
            built.append(StdoutNotifier(stream=stdout_stream))
        elif isinstance(item, SmtpNotifierConfig):
            built.append(SmtpNotifier(item, smtp_factory=smtp_factory))
        elif isinstance(item, WebhookNotifierConfig):
            built.append(WebhookNotifier(item, urlopen=urlopen, sleeper=sleeper))
    return built


def _tool_key(action: Action) -> str:
    label = (action.action_label or "").strip().lower()
    atype = action.action_type.value
    if label:
        return f"{atype}:{label}"
    return atype


class NotificationService:
    """Create, escalate, digest, and time out approval notifications."""

    def __init__(
        self,
        ledger: Any,
        config: FlowTroupeConfig,
        signer: SigningKey,
        *,
        notifiers: Optional[List[Notifier]] = None,
        smtp_factory: Optional[SmtpFactory] = None,
        urlopen: Optional[UrlOpen] = None,
        sleeper: Callable[[float], None] = time.sleep,
        stdout_stream: Any = None,
    ) -> None:
        self.ledger = ledger
        self.config = config
        self.ncfg = config.notifications
        self.signer = signer
        self.notifiers = notifiers or build_notifiers(
            self.ncfg,
            smtp_factory=smtp_factory,
            urlopen=urlopen,
            sleeper=sleeper,
            stdout_stream=stdout_stream,
        )
        self._last_digest_at: Optional[datetime] = None
        self.open_tokens = MobileApprovalStore(ledger)

    def approval_url(self, action_id: Optional[str] = None) -> str:
        return mobile_approval_page_url(self.config.console_base_url, action_id)

    def delivery_url(self, action_id: Optional[str], approver_id: Optional[str], *, issue_open: bool) -> str:
        public = self.approval_url(action_id)
        if not issue_open or not action_id or not approver_id:
            return public
        raw = self.open_tokens.issue_open_token(
            action_id=action_id,
            approver_id=approver_id,
            ttl_seconds=int(self.ncfg.open_token_ttl_seconds),
        )
        return mobile_approval_page_url(
            self.config.console_base_url, action_id, open_token=raw
        )

    def current_approver(self, action_id: str) -> Optional[str]:
        chain = list(self.ncfg.escalation)
        if not chain:
            return None
        step = 0
        for ev in self.ledger.list_events():
            if ev.event_type != "notification.escalated":
                continue
            if ev.payload.get("action_id") == action_id:
                step = int(ev.payload.get("escalation_step") or 0)
        if step >= len(chain):
            return chain[-1]
        return chain[step]

    def notify_pending(self, action: Action, *, kind: str = "pending") -> List[Dict[str, Any]]:
        if not self.ncfg.enabled:
            return []
        approver_id = self.current_approver(action.action_id)
        return self._deliver(
            kind=kind,
            action=action,
            approver_id=approver_id,
            subject=f"FlowTroupe approval needed: {action.action_type.value}",
            extra={
                "content_hash": action.content_hash,
                "target": redact_target_host_only(action.target or ""),
            },
        )

    def send_test(self) -> List[Dict[str, Any]]:
        dummy = NotificationMessage(
            kind="test",
            subject="FlowTroupe notification test",
            body=(
                "This is a FlowTroupe notifier test. Open the approval console at "
                f"{self.approval_url()} . This message contains no secrets or tokens."
            ),
            approval_url=self.approval_url(),
            action_id=None,
            approver_id=(self.ncfg.escalation[0] if self.ncfg.escalation else None),
            to_email=self._email_for(self.ncfg.escalation[0] if self.ncfg.escalation else None),
        )
        return self._deliver_message(dummy, action=None)

    def send_digest(self, *, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        if not self.ncfg.enabled or not self.ncfg.digest.enabled:
            return []
        pending = self.ledger.list_pending_approvals()
        if not pending:
            return []
        stamp = now or utc_now()
        lines = [
            f"Pending approvals: {len(pending)}",
            f"Console: {self.approval_url()}",
        ]
        for action in pending:
            lines.append(
                f"- {action.action_id} {action.action_type.value} {self.approval_url(action.action_id)}"
            )
        approver_id = self.ncfg.escalation[0] if self.ncfg.escalation else None
        message = NotificationMessage(
            kind="digest",
            subject=f"FlowTroupe pending approval digest ({len(pending)})",
            body="\n".join(lines),
            approval_url=self.approval_url(),
            action_id=None,
            approver_id=approver_id,
            to_email=self._email_for(approver_id),
            payload={"pending_count": len(pending), "generated_at": stamp.isoformat()},
        )
        results = self._deliver_message(message, action=None)
        self._last_digest_at = stamp
        return results

    def tick(self, *, now: Optional[datetime] = None) -> Dict[str, Any]:
        """Process timeouts, escalation, final policy action, and optional digest."""
        stamp = now or utc_now()
        escalated: List[str] = []
        finalized: List[str] = []
        if self.ncfg.enabled:
            timeout = timedelta(seconds=self.ncfg.timeout_seconds)
            for action in list(self.ledger.list_pending_approvals()):
                requested_at = self._requested_at(action)
                last_touch = self._last_escalation_at(action.action_id) or requested_at
                if stamp - last_touch < timeout:
                    continue
                step = self._escalation_step(action.action_id)
                chain = list(self.ncfg.escalation)
                if chain and step + 1 < len(chain):
                    next_step = step + 1
                    self.ledger.record_notification_event(
                        actor=self.signer,
                        event_type="notification.escalated",
                        action_id=action.action_id,
                        payload={
                            "action_id": action.action_id,
                            "escalation_step": next_step,
                            "approver_id": chain[next_step],
                            "timeout_seconds": self.ncfg.timeout_seconds,
                        },
                    )
                    self.notify_pending(action, kind="escalation")
                    escalated.append(action.action_id)
                    continue
                decision = self._final_decision(action)
                try:
                    self.ledger.apply_timeout_policy(
                        action_id=action.action_id,
                        actor=self.signer,
                        decision=decision,
                        tool_key=_tool_key(action),
                        allowed_tools=list(self.ncfg.auto_approve_tools),
                        reason=(
                            "Approval timed out; auto-denied by policy"
                            if decision == "deny"
                            else "Approval timed out; auto-approved by explicit per-tool policy"
                        ),
                    )
                except (AuthorizationError, InvalidStateTransitionError):
                    if decision != "auto_approve":
                        raise
                    # Fail closed: if auto-approve is refused (taint, allowlist, tamper), deny.
                    self.ledger.apply_timeout_policy(
                        action_id=action.action_id,
                        actor=self.signer,
                        decision="deny",
                        tool_key=_tool_key(action),
                        reason="Approval timed out; auto-approve refused, denied by policy",
                    )
                finalized.append(action.action_id)
        digest_results: List[Dict[str, Any]] = []
        if self.ncfg.digest.enabled:
            due = self._last_digest_at is None or (
                stamp - self._last_digest_at
                >= timedelta(seconds=self.ncfg.digest.interval_seconds)
            )
            if due:
                digest_results = self.send_digest(now=stamp)
        return {
            "escalated": escalated,
            "finalized": finalized,
            "digest": digest_results,
        }

    def _final_decision(self, action: Action) -> str:
        if self.ncfg.final_action != "auto_approve":
            return "deny"
        if action.tainted:
            return "deny"
        allowed = {item.strip().lower() for item in self.ncfg.auto_approve_tools if item.strip()}
        key = _tool_key(action)
        atype = action.action_type.value
        if key in allowed or atype in allowed:
            return "auto_approve"
        return "deny"

    def _email_for(self, approver_id: Optional[str]) -> str:
        if not approver_id:
            return ""
        contact = self.ncfg.approvers.get(approver_id)
        return contact.email if contact else ""

    def _deliver(
        self,
        *,
        kind: str,
        action: Action,
        approver_id: Optional[str],
        subject: str,
        extra: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        url = self.delivery_url(
            action.action_id,
            approver_id,
            issue_open=kind in {"pending", "escalation", "reminder"},
        )
        body = (
            f"A FlowTroupe action is waiting for human approval.\n"
            f"Action: {action.action_id}\n"
            f"Type: {action.action_type.value}\n"
            f"Open the mobile approval page: {url}\n"
            f"The link cannot approve or deny. Sign in on the page to decide.\n"
            f"An optional open token in the link only authorizes viewing, expires, and is single-use."
        )
        message = NotificationMessage(
            kind=kind,
            subject=subject,
            body=body,
            approval_url=url,
            action_id=action.action_id,
            approver_id=approver_id,
            to_email=self._email_for(approver_id),
            payload=extra or {},
        )
        return self._deliver_message(message, action=action)

    def _deliver_message(
        self, message: NotificationMessage, *, action: Optional[Action]
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for notifier in self.notifiers:
            record: Dict[str, Any] = {
                "notifier": notifier.name,
                "kind": message.kind,
                "action_id": message.action_id,
                "approver_id": message.approver_id,
                "approval_url": message.approval_url,
            }
            try:
                notifier.send(message)
                record["status"] = "sent"
                self.ledger.record_notification_event(
                    actor=self.signer,
                    event_type="notification.sent",
                    action_id=message.action_id,
                    payload={
                        "notifier": notifier.name,
                        "kind": message.kind,
                        "action_id": message.action_id,
                        "approver_id": message.approver_id,
                        "approval_url": strip_open_token_from_url(message.approval_url),
                    },
                    task_id=action.task_id if action else None,
                    goal_id=action.goal_id if action else None,
                )
            except Exception as exc:
                record["status"] = "failed"
                record["error"] = _safe_error(exc)
                try:
                    self.ledger.record_notification_event(
                        actor=self.signer,
                        event_type="notification.failed",
                        action_id=message.action_id,
                        payload={
                            "notifier": notifier.name,
                            "kind": message.kind,
                            "action_id": message.action_id,
                            "approver_id": message.approver_id,
                            "approval_url": strip_open_token_from_url(message.approval_url),
                            "error": record["error"],
                        },
                        task_id=action.task_id if action else None,
                        goal_id=action.goal_id if action else None,
                    )
                except Exception:
                    logger.exception("failed to record notification.failed")
            results.append(record)
        return results

    def _requested_at(self, action: Action) -> datetime:
        latest = action.updated_at
        for ev in self.ledger.list_events(task_id=action.task_id):
            if ev.event_type == "action.approval_requested" and ev.entity_id == action.action_id:
                latest = ev.occurred_at
        if latest.tzinfo is None:
            latest = latest.replace(tzinfo=timezone.utc)
        return latest

    def _escalation_step(self, action_id: str) -> int:
        step = 0
        for ev in self.ledger.list_events():
            if ev.event_type == "notification.escalated" and ev.payload.get("action_id") == action_id:
                step = int(ev.payload.get("escalation_step") or 0)
        return step

    def _last_escalation_at(self, action_id: str) -> Optional[datetime]:
        latest: Optional[datetime] = None
        for ev in self.ledger.list_events():
            if ev.payload.get("action_id") != action_id:
                continue
            if ev.event_type == "notification.escalated":
                latest = ev.occurred_at
        return latest


def attach_notifications_from_config(
    ledger: Any,
    config: FlowTroupeConfig,
    *,
    signer: Optional[SigningKey] = None,
) -> Optional[NotificationService]:
    if not config.notifications.enabled:
        return None
    key = signer
    if key is None:
        key_file = config.notifications.signer_key_file
        principal_id = config.notifications.signer_principal_id
        if not key_file:
            raise ValueError("notifications.signer_key_file is required when notifications are enabled")
        key = SigningKey.from_file(principal_id, key_file)
    service = NotificationService(ledger, config, key)
    ledger.attach_notification_service(service)
    return service


def notification_status_for_action(ledger: Any, action_id: str) -> Dict[str, Any]:
    sent = 0
    failed = 0
    last_status = "none"
    last_notifier = ""
    last_kind = ""
    escalation_step = 0
    events: List[Dict[str, Any]] = []
    for ev in ledger.list_events():
        if ev.payload.get("action_id") != action_id and ev.entity_id != action_id:
            continue
        if ev.event_type not in {
            "notification.sent",
            "notification.failed",
            "notification.escalated",
            "policy.timeout_denied",
            "policy.auto_approved",
        }:
            continue
        item = {
            "event_type": ev.event_type,
            "seq": ev.seq,
            "notifier": ev.payload.get("notifier"),
            "kind": ev.payload.get("kind"),
            "approver_id": ev.payload.get("approver_id"),
            "approval_url": ev.payload.get("approval_url"),
            "error": ev.payload.get("error"),
        }
        events.append(item)
        if ev.event_type == "notification.sent":
            sent += 1
            last_status = "sent"
            last_notifier = str(ev.payload.get("notifier") or "")
            last_kind = str(ev.payload.get("kind") or "")
        elif ev.event_type == "notification.failed":
            failed += 1
            last_status = "failed"
            last_notifier = str(ev.payload.get("notifier") or "")
            last_kind = str(ev.payload.get("kind") or "")
        elif ev.event_type == "notification.escalated":
            escalation_step = int(ev.payload.get("escalation_step") or 0)
    return {
        "action_id": action_id,
        "sent": sent,
        "failed": failed,
        "last_status": last_status,
        "last_notifier": last_notifier,
        "last_kind": last_kind,
        "escalation_step": escalation_step,
        "events": events,
    }


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse webhook redirects so a 3xx cannot bounce the POST onto another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _urlopen_no_redirect(req: Any, timeout: float = 10.0) -> Any:
    opener = urllib.request.build_opener(_NoRedirectHandler)
    return opener.open(req, timeout=timeout)


def webhook_host(url: str) -> str:
    return urlsplit(url).hostname or ""
