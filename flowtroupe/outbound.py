# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Gated outbound helpers for SMTP email and X posts/replies.

These helpers draft an action, submit it for human approval, and execute the
side effect only after a signed human approval (or an explicit signed policy
auto-approve). The side effect is bound to the approved target and content.
The action is claimed on the ledger before SMTP/X I/O so a race cannot
double-send. X credentials never enter FlowTroupe: callers supply a callable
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
from flowtroupe.errors import (
    ApprovalRequiredError,
    ContentHashMismatchError,
    InvalidStateTransitionError,
    LedgerIntegrityError,
)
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


def _observe_helper(ledger: Any, actor: SigningKey, name: str, *, claimed: bool) -> None:
    """Record a helper attempt. Detection is detective; the gate still fails closed."""
    try:
        ledger.observe_execution_attempt(
            name=name,
            actor=actor,
            adapter="outbound",
            claimed=claimed,
        )
    except Exception:
        return


def _require_task(task_id: str) -> str:
    if not task_id or not str(task_id).strip():
        raise ValueError("task_id is required")
    return str(task_id).strip()


def _reject_header_injection(value: str, *, field: str) -> str:
    text = "" if value is None else str(value)
    if any(ch in text for ch in ("\r", "\n", "\0")):
        raise ValueError(f"{field} must not contain CR, LF, or NUL")
    return text


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _urlopen_no_redirect(req: Any, timeout: float = 10.0) -> Any:
    opener = urllib.request.build_opener(_NoRedirectHandler)
    return opener.open(req, timeout=timeout)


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
        _assert_payload_bound(existing, target=target, content=content, action_label=action_label)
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


def _assert_payload_bound(
    action: Action,
    *,
    target: str,
    content: Any,
    action_label: Optional[str],
) -> None:
    if action.target != target or action.content != content:
        raise ContentHashMismatchError(
            f"Outbound payload for action {action.action_id} does not match the approved target/content"
        )
    if action_label and action.action_label and action.action_label != action_label:
        raise ContentHashMismatchError(
            f"Outbound action {action.action_id} label {action.action_label!r} does not match {action_label!r}"
        )


def _principal_kind(ledger: Any, actor: SigningKey) -> str:
    principal = ledger.get_principal(actor.principal_id)
    if principal is None:
        return "agent"
    return principal.kind.value


def _assert_side_effect_allowed(ledger: Any, action: Action, *, actor: SigningKey, label: str) -> Action:
    """Fail closed before any SMTP/X side effect: tamper, terminal status, or missing approval."""
    chain_ok, _n, chain_err = ledger.verify_chain()
    if not chain_ok and (
        ledger.policy.fail_closed_on_tamper
        or getattr(ledger, "require_anchored_checkpoint", False)
    ):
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
    to_addr = _reject_header_injection(to_addr, field="to_addr")
    subject = _reject_header_injection(subject, field="subject")
    sender = _reject_header_injection(from_addr or smtp.from_addr, field="from_addr")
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
    try:
        current = _assert_side_effect_allowed(ledger, action, actor=actor, label="email")
        _assert_payload_bound(current, target=to_addr, content=content, action_label="send_email")
    except ApprovalRequiredError:
        _observe_helper(ledger, actor, "send_email", claimed=False)
        raise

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
    # Claim the action on the ledger before SMTP I/O so a concurrent caller cannot double-send.
    executed = ledger.execute_action(
        current.action_id,
        actor=actor,
        receipt={"channel": "smtp", "to": to_addr, "subject": subject, "phase": "claimed"},
        credential_refs=["env:outbound-smtp"] if smtp.username else None,
    )
    if getattr(executed, "status", None) is None or str(getattr(executed.status, "value", executed.status)) != "executed":
        _observe_helper(ledger, actor, "send_email", claimed=False)
        raise ApprovalRequiredError("send_email refused to send without an execute claim")
    _observe_helper(ledger, actor, "send_email", claimed=True)
    try:
        with factory(smtp.host, smtp.port, timeout=smtp.timeout_seconds) as client:
            if smtp.starttls:
                client.starttls()
            if smtp.username:
                client.login(smtp.username, password)
            client.send_message(mail)
    finally:
        password = ""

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
    opener = urlopen or _urlopen_no_redirect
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
    try:
        current = _assert_side_effect_allowed(ledger, action, actor=actor, label=action_label)
        _assert_payload_bound(current, target=target, content=content, action_label=action_label)
    except ApprovalRequiredError:
        _observe_helper(ledger, actor, action_label, claimed=False)
        raise
    if poster is None and not (xcfg is not None and xcfg.endpoint):
        raise ValueError("post_x/reply_x requires a user-supplied callable or HTTP endpoint")
    executed = ledger.execute_action(
        current.action_id,
        actor=actor,
        receipt={"channel": "x", "label": action_label, "phase": "claimed"},
    )
    if getattr(executed, "status", None) is None or str(getattr(executed.status, "value", executed.status)) != "executed":
        _observe_helper(ledger, actor, action_label, claimed=False)
        raise ApprovalRequiredError(f"{action_label} refused to post without an execute claim")
    _observe_helper(ledger, actor, action_label, claimed=True)
    if poster is not None:
        result = poster(content)
    else:
        assert xcfg is not None
        result = _post_via_endpoint(
            xcfg.endpoint, content, timeout=xcfg.timeout_seconds, urlopen=urlopen
        )
    if not isinstance(result, dict):
        result = {"result": result}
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
