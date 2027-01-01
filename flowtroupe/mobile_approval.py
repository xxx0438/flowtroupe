# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Short-lived mobile approval view tokens and redacted approval payloads.

An open token only pre-authenticates viewing of one action. It never approves
or denies. Tokens are stored hashed, bound to action_id + approver, single-use,
and expire (default 15 minutes). Approval still requires a signed-in approver
session with an unlocked Ed25519 key.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlencode

from flowtroupe.config import validate_console_base_url
from flowtroupe.ledger import RunLedger
from flowtroupe.models import Action, ActionStatus
from flowtroupe.redaction import redact_target_host_only, redact_value
from flowtroupe.users import UserManager

DEFAULT_OPEN_TOKEN_TTL_SECONDS = 900
VIEW_COOKIE_NAME = "ft_view"
_SAFE_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def isoformat(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def parse_iso(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    raw = str(value)
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    parsed = datetime.fromisoformat(raw)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def hash_secret(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def sanitize_action_id(action_id: Optional[str]) -> str:
    raw = str(action_id or "").strip()
    if not raw or any(ch not in _SAFE_ID_CHARS for ch in raw):
        return ""
    return raw


def mobile_approval_page_url(
    console_base_url: str,
    action_id: Optional[str] = None,
    *,
    open_token: Optional[str] = None,
    lang: Optional[str] = None,
) -> str:
    """Build a mobile approval URL. The optional open token only authorizes viewing."""
    base = validate_console_base_url(console_base_url)
    url = f"{base}/m/approve"
    params: Dict[str, str] = {}
    safe_id = sanitize_action_id(action_id)
    if safe_id:
        params["action_id"] = safe_id
    if open_token:
        params["open"] = str(open_token)
    if lang in {"en", "zh"}:
        params["lang"] = lang
    if params:
        url = f"{url}?{urlencode(params)}"
    return url


def strip_open_token_from_url(url: str) -> str:
    """Return a ledger-safe approval URL with any open token removed."""
    from urllib.parse import parse_qsl, urlsplit, urlunsplit

    parts = urlsplit(url)
    kept = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != "open"]
    query = urlencode(kept)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def payload_summary_for_action(ledger: RunLedger, action: Action) -> Dict[str, Any]:
    """Return a redacted, hash-bound summary of the action an approver will sign."""
    principal = ledger.get_principal(action.created_by)
    agent_name = principal.name if principal is not None else action.created_by
    redacted_content = redact_value(action.content)
    summary_text = (
        redacted_content
        if isinstance(redacted_content, str)
        else json.dumps(redacted_content, ensure_ascii=False, sort_keys=True, default=str)
    )
    if len(summary_text) > 4000:
        summary_text = summary_text[:4000] + "…"
    return {
        "action_id": action.action_id,
        "task_id": action.task_id,
        "goal_id": action.goal_id,
        "agent_id": action.created_by,
        "agent_name": agent_name,
        "tool": action.action_type.value,
        "action_label": action.action_label or action.action_type.value,
        "target": redact_target_host_only(action.target or ""),
        "payload_summary": summary_text,
        "payload_hash": action.content_hash,
        "status": action.status.value,
        "tainted": bool(action.tainted),
        "awaiting_approval": action.status == ActionStatus.AWAITING_APPROVAL,
    }


class MobileApprovalStore:
    """Hashed open tokens and view sessions for the mobile approval page."""

    def __init__(self, ledger: RunLedger) -> None:
        self.ledger = ledger
        self.users = UserManager(ledger)

    def issue_open_token(
        self,
        *,
        action_id: str,
        approver_id: str,
        ttl_seconds: int = DEFAULT_OPEN_TOKEN_TTL_SECONDS,
        client_ip: str = "",
    ) -> str:
        safe_id = sanitize_action_id(action_id)
        approver = str(approver_id or "").strip()
        if not safe_id or not approver:
            raise ValueError("action_id and approver_id are required to issue an open token")
        ttl = max(60, int(ttl_seconds))
        raw = secrets.token_urlsafe(32)
        now = utc_now()
        with self.ledger.storage.lock:
            self.ledger.storage.conn.execute(
                """
                INSERT INTO approval_open_tokens (
                    token_hash, action_id, approver_id, created_at, expires_at, used_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, NULL, NULL)
                """,
                (
                    hash_secret(raw),
                    safe_id,
                    approver,
                    isoformat(now),
                    isoformat(now + timedelta(seconds=ttl)),
                ),
            )
            self.ledger.storage.conn.commit()
        self.users._record_audit(
            "approval.open_issued",
            username=None,
            client_ip=client_ip,
            details={"action_id": safe_id, "approver_id": approver, "ttl_seconds": ttl},
        )
        return raw

    def consume_open_token(
        self,
        *,
        action_id: str,
        raw_token: str,
        client_ip: str = "",
    ) -> Tuple[str, Dict[str, Any]]:
        """Consume a single-use open token and return a view-session cookie value."""
        safe_id = sanitize_action_id(action_id)
        presented = str(raw_token or "")
        if not safe_id or not presented:
            self._audit_reject(safe_id, client_ip, "missing")
            raise PermissionError("Invalid or expired open token.")
        token_hash = hash_secret(presented)
        now = utc_now()
        with self.ledger.storage.lock:
            row = self.ledger.storage.conn.execute(
                "SELECT * FROM approval_open_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None:
                self._audit_reject(safe_id, client_ip, "unknown")
                raise PermissionError("Invalid or expired open token.")
            stored_hash = str(row["token_hash"])
            if not hmac.compare_digest(stored_hash, token_hash):
                self._audit_reject(safe_id, client_ip, "mismatch")
                raise PermissionError("Invalid or expired open token.")
            if str(row["action_id"]) != safe_id:
                self._audit_reject(safe_id, client_ip, "action_mismatch")
                raise PermissionError("Invalid or expired open token.")
            if row["used_at"] or row["revoked_at"]:
                self._audit_reject(safe_id, client_ip, "used")
                raise PermissionError("Invalid or expired open token.")
            expires = parse_iso(row["expires_at"])
            if expires is None or expires <= now:
                self._audit_reject(safe_id, client_ip, "expired")
                raise PermissionError("Invalid or expired open token.")
            updated = self.ledger.storage.conn.execute(
                "UPDATE approval_open_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL",
                (isoformat(now), token_hash),
            )
            if int(getattr(updated, "rowcount", 0) or 0) != 1:
                self._audit_reject(safe_id, client_ip, "used")
                raise PermissionError("Invalid or expired open token.")
            view_raw = secrets.token_urlsafe(32)
            view_exp = now + timedelta(seconds=DEFAULT_OPEN_TOKEN_TTL_SECONDS)
            self.ledger.storage.conn.execute(
                """
                INSERT INTO approval_view_sessions (
                    session_hash, action_id, approver_id, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    hash_secret(view_raw),
                    safe_id,
                    str(row["approver_id"]),
                    isoformat(now),
                    isoformat(view_exp),
                ),
            )
            self.ledger.storage.conn.commit()
        self.users._record_audit(
            "approval.open_consumed",
            username=None,
            client_ip=client_ip,
            details={"action_id": safe_id, "approver_id": str(row["approver_id"])},
        )
        return view_raw, {
            "action_id": safe_id,
            "approver_id": str(row["approver_id"]),
            "expires_at": isoformat(view_exp),
        }

    def validate_view_session(self, raw_cookie: str, action_id: str) -> Optional[Dict[str, Any]]:
        safe_id = sanitize_action_id(action_id)
        if not raw_cookie or not safe_id:
            return None
        now = utc_now()
        with self.ledger.storage.lock:
            row = self.ledger.storage.conn.execute(
                "SELECT * FROM approval_view_sessions WHERE session_hash = ?",
                (hash_secret(raw_cookie),),
            ).fetchone()
        if row is None:
            return None
        if str(row["action_id"]) != safe_id:
            return None
        expires = parse_iso(row["expires_at"])
        if expires is None or expires <= now:
            return None
        return {
            "action_id": safe_id,
            "approver_id": str(row["approver_id"]),
            "expires_at": str(row["expires_at"]),
        }

    def _audit_reject(self, action_id: str, client_ip: str, reason: str) -> None:
        self.users._record_audit(
            "approval.open_rejected",
            username=None,
            client_ip=client_ip,
            details={"action_id": action_id, "reason": reason},
        )
