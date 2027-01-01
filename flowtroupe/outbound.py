# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Gated outbound helpers for SMTP email and X posts/replies.

These helpers draft an action, submit it for human approval, and execute the
side effect only after a signed human approval (or an explicit signed policy
auto-approve). X credentials never enter FlowTroupe: callers supply a callable
or an HTTP endpoint they operate themselves.
"""

from __future__ import annotations

import json
import smtplib
import urllib.request
from email.message import EmailMessage
from typing import Any, Callable, Dict, Optional

from flowtroupe.auth import SigningKey
from flowtroupe.config import OutboundSmtpConfig, OutboundXConfig, read_env_secret
from flowtroupe.errors import ApprovalRequiredError, InvalidStateTransitionError, LedgerIntegrityError
from flowtroupe.models import Action, ActionStatus

_TERMINAL_STATUSES = {
    ActionStatus.EXECUTED,
    ActionStatus.REJECTED,
    ActionStatus.CANCELLED,
    ActionStatus.FAILED,
}

Poster = Callable[[Dict[str, Any]], Dict[str, Any]]
SmtpFactory = Callable[..., Any]
UrlOpen = Callable[..., Any]


def _require_task(task_id: str) -> str:
    if not task_id or not str(task_id).strip():
        raise ValueError("task_id is required")
    return str(task_id).strip()


def request_outbound_action(
    ledger: Any,
    *,
    actor: SigningKey,
    task_id: str,
    action_type: str,
    target: str,
    content: Any,
    action_label: Optional[str] = None,
    action_id: Optional[str] = None,
) -> Action:
    if action_id:
        existing = ledger.get_action(action_id)
        if existing is None:
            raise ValueError(f"Unknown action_id {action_id}")
        if existing.status == ActionStatus.DRAFT:
            return ledger.request_approval(existing.action_id, actor=actor)
        return existing
    return ledger.register_action_draft(
        task_id=_require_task(task_id),
        action_type=action_type,
        content=content,
        actor=actor,
        target=target,
        submit_for_approval=True,
        action_label=action_label,
    )


def _principal_kind(ledger: Any, actor: SigningKey) -> str:
    principal = ledger.get_principal(actor.principal_id)
    if principal is None:
        return "agent"
    return principal.kind.value


def _assert_side_effect_allowed(ledger: Any, action: Action, *, actor: SigningKey, label: str) -> Action:
    """Fail closed before any SMTP/X side effect: tamper, terminal status, or missing approval."""
    chain_ok, _n, chain_err = ledger.verify_chain()
    if not chain_ok and ledger.policy.fail_closed_on_tamper:
        raise LedgerIntegrityError(
            f"Outbound {label} halted (fail-closed): ledger tamper detected — {chain_err}"
        )
    current = ledger.get_action(action.action_id)
    assert current is not None
    if current.status in _TERMINAL_STATUSES:
        raise InvalidStateTransitionError(
            f"Cannot execute outbound {label} for action {current.action_id} "
            f"in terminal status {current.status.value!r}"
        )
    from flowtroupe.models import utc_now

    gate = ledger.evaluate_action_gate(
        current,
        actor_id=actor.principal_id,
        actor_kind=_principal_kind(ledger, actor),
        now=utc_now(),
    )
    if gate["unapproved"] and ledger.policy.gate_mode.value == "block":
        raise ApprovalRequiredError(
            f"Action {current.action_id} ({label}) requires a valid human approval before execution"
        )
    return current


def send_email(
    ledger: Any,
    *,
    actor: SigningKey,
    task_id: str,
    to_addr: str,
    subject: str,
    body: str,
    smtp: OutboundSmtpConfig,
    action_id: Optional[str] = None,
    smtp_factory: Optional[SmtpFactory] = None,
    from_addr: Optional[str] = None,
) -> Dict[str, Any]:
    """Draft or continue a gated SMTP send. Never sends before the gate allows it."""
    content = {"subject": subject, "body": body, "to": to_addr}
    action = request_outbound_action(
        ledger,
        actor=actor,
        task_id=task_id,
        action_type="email",
        target=to_addr,
        content=content,
        action_label="send_email",
        action_id=action_id,
    )
    current = _assert_side_effect_allowed(ledger, action, actor=actor, label="email")

    sender = from_addr or smtp.from_addr
    if not smtp.host or not sender:
        raise ValueError("outbound SMTP host and from_addr are required to send")
    password = ""
    if smtp.username:
        password = read_env_secret(smtp.password_env)
    mail = EmailMessage()
    mail["From"] = sender
    mail["To"] = to_addr
    mail["Subject"] = subject
    mail.set_content(body)
    factory = smtp_factory or smtplib.SMTP
    try:
        with factory(smtp.host, smtp.port, timeout=smtp.timeout_seconds) as client:
            if smtp.starttls:
                client.starttls()
            if smtp.username:
                client.login(smtp.username, password)
            client.send_message(mail)
    finally:
        password = ""

    executed = ledger.execute_action(
        current.action_id,
        actor=actor,
        receipt={"channel": "smtp", "to": to_addr, "subject": subject},
        credential_refs=["env:outbound-smtp"] if smtp.username else None,
    )
    ledger.record_outcome(
        outcome_type="email_sent",
        actor=actor,
        action_id=executed.action_id,
        source="outbound.send_email",
        labels={"to": to_addr},
    )
    return {"action": executed, "sent": True}


def _post_via_endpoint(
    endpoint: str,
    payload: Dict[str, Any],
    *,
    timeout: float,
    urlopen: Optional[UrlOpen],
) -> Dict[str, Any]:
    body = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urlopen or urllib.request.urlopen
    with opener(req, timeout=timeout) as resp:
        raw = resp.read()
        status = getattr(resp, "status", None) or resp.getcode()
    parsed: Any
    try:
        parsed = json.loads(raw.decode("utf-8") or "{}")
    except json.JSONDecodeError:
        parsed = {"raw": raw.decode("utf-8", errors="replace")}
    if not isinstance(parsed, dict):
        parsed = {"result": parsed}
    parsed.setdefault("http_status", int(status))
    return parsed


def _x_action(
    ledger: Any,
    *,
    actor: SigningKey,
    task_id: str,
    action_label: str,
    target: str,
    content: Dict[str, Any],
    poster: Optional[Poster],
    xcfg: Optional[OutboundXConfig],
    action_id: Optional[str],
    urlopen: Optional[UrlOpen],
) -> Dict[str, Any]:
    action = request_outbound_action(
        ledger,
        actor=actor,
        task_id=task_id,
        action_type="post" if action_label == "post_x" else "comment",
        target=target,
        content=content,
        action_label=action_label,
        action_id=action_id,
    )
    current = _assert_side_effect_allowed(ledger, action, actor=actor, label=action_label)
    if poster is not None:
        result = poster(content)
    elif xcfg is not None and xcfg.endpoint:
        result = _post_via_endpoint(
            xcfg.endpoint, content, timeout=xcfg.timeout_seconds, urlopen=urlopen
        )
    else:
        raise ValueError("post_x/reply_x requires a user-supplied callable or HTTP endpoint")
    if not isinstance(result, dict):
        result = {"result": result}
    executed = ledger.execute_action(
        current.action_id,
        actor=actor,
        receipt={"channel": "x", "label": action_label, "result": result},
    )
    ledger.record_outcome(
        outcome_type=action_label,
        actor=actor,
        action_id=executed.action_id,
        source="outbound.x",
        labels={"target": target},
    )
    return {"action": executed, "result": result}


def post_x(
    ledger: Any,
    *,
    actor: SigningKey,
    task_id: str,
    text: str,
    target: str = "x:account",
    poster: Optional[Poster] = None,
    xcfg: Optional[OutboundXConfig] = None,
    action_id: Optional[str] = None,
    urlopen: Optional[UrlOpen] = None,
) -> Dict[str, Any]:
    return _x_action(
        ledger,
        actor=actor,
        task_id=task_id,
        action_label="post_x",
        target=target,
        content={"text": text, "kind": "post"},
        poster=poster,
        xcfg=xcfg,
        action_id=action_id,
        urlopen=urlopen,
    )


def reply_x(
    ledger: Any,
    *,
    actor: SigningKey,
    task_id: str,
    text: str,
    in_reply_to: str,
    target: str = "x:account",
    poster: Optional[Poster] = None,
    xcfg: Optional[OutboundXConfig] = None,
    action_id: Optional[str] = None,
    urlopen: Optional[UrlOpen] = None,
) -> Dict[str, Any]:
    return _x_action(
        ledger,
        actor=actor,
        task_id=task_id,
        action_label="reply_x",
        target=target,
        content={"text": text, "kind": "reply", "in_reply_to": in_reply_to},
        poster=poster,
        xcfg=xcfg,
        action_id=action_id,
        urlopen=urlopen,
    )
