# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""CLI/HTTP agent-report surface so chat-based agents can record signed steps.

HTTP requests are authenticated with the agent's Ed25519 key over the canonical
JSON body, including a nonce and timestamp. The loopback server loads agent
private keys only so it can append ledger events after verifying the caller's
signature. Replay of a captured body is rejected.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from flowtroupe.auth import SigningKey, canonical_json_bytes, verify_raw_signature
from flowtroupe.errors import LedgerError
from flowtroupe.models import InputSourceType

RECORD_KINDS = frozenset({"draft", "research", "handoff", "outbound-request"})
_MAX_BODY = 64 * 1024
_MAX_SKEW_SECONDS = 300
_LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
_NONCE_RE_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


def record_agent_step(
    ledger: Any,
    *,
    actor: SigningKey,
    kind: str,
    task_id: Optional[str] = None,
    goal_id: Optional[str] = None,
    title: str = "",
    content: Any = None,
    target: str = "",
    action_type: str = "other",
    to_principal_id: Optional[str] = None,
    source_label: str = "",
    tainted: bool = False,
    nonce: Optional[str] = None,
) -> Dict[str, Any]:
    if hasattr(ledger, "_assert_chain_writable"):
        ledger._assert_chain_writable("Recording an agent step")
    kind_norm = (kind or "").strip().lower()
    if kind_norm not in RECORD_KINDS:
        raise ValueError(f"kind must be one of {sorted(RECORD_KINDS)}")
    nonce_value = (nonce or "").strip() or None
    if kind_norm == "research":
        if not task_id:
            raise ValueError("research records require task_id")
        input_payload = None
        resolved_goal = goal_id
        if tainted:
            rec = ledger.record_input(
                task_id=task_id,
                source_type=InputSourceType.UNTRUSTED,
                content=content if content is not None else title,
                actor=actor,
                source_label=source_label or "research",
                metadata={"kind": "research", "title": title, "nonce": nonce_value},
            )
            input_payload = rec.model_dump(mode="json")
            resolved_goal = resolved_goal or rec.goal_id
        step = ledger.record_agent_step_event(
            actor=actor,
            kind="research",
            task_id=task_id,
            goal_id=resolved_goal,
            payload={
                "title": title,
                "input_id": None if input_payload is None else input_payload.get("input_id"),
                "tainted": bool(tainted),
                "source_label": source_label or "research",
                "nonce": nonce_value,
            },
        )
        return {"kind": "research", "input": input_payload, "event_id": step["event_id"]}
    if kind_norm == "draft":
        if not task_id:
            raise ValueError("draft records require task_id")
        action = ledger.register_action_draft(
            task_id=task_id,
            action_type=action_type or "other",
            content=content if content is not None else title,
            actor=actor,
            target=target,
            submit_for_approval=False,
            action_label="draft",
        )
        step = ledger.record_agent_step_event(
            actor=actor,
            kind="draft",
            task_id=task_id,
            goal_id=action.goal_id,
            payload={
                "action_id": action.action_id,
                "content_hash": action.content_hash,
                "title": title,
                "nonce": nonce_value,
            },
        )
        return {
            "kind": "draft",
            "action_id": action.action_id,
            "status": action.status.value,
            "event_id": step["event_id"],
        }
    if kind_norm == "outbound-request":
        if not task_id:
            raise ValueError("outbound-request records require task_id")
        action = ledger.register_action_draft(
            task_id=task_id,
            action_type=action_type or "other",
            content=content if content is not None else title,
            actor=actor,
            target=target,
            submit_for_approval=True,
            action_label=title or "outbound-request",
        )
        step = ledger.record_agent_step_event(
            actor=actor,
            kind="outbound-request",
            task_id=task_id,
            goal_id=action.goal_id,
            payload={
                "action_id": action.action_id,
                "content_hash": action.content_hash,
                "nonce": nonce_value,
            },
        )
        return {
            "kind": "outbound-request",
            "action_id": action.action_id,
            "status": action.status.value,
            "event_id": step["event_id"],
        }
    # handoff
    result = ledger.record_file_handoff(
        actor=actor,
        path=title or "agent-report",
        content_hash=__import__(
            "flowtroupe.models", fromlist=["compute_content_hash"]
        ).compute_content_hash(content if content is not None else title),
        title=title or "handoff",
        to_principal_id=to_principal_id,
        tainted=tainted,
        goal_id=goal_id,
        task_id=task_id,
        metadata={"kind": "handoff", "via": "agent_report", "nonce": nonce_value},
    )
    return {"kind": "handoff", **result}


def signing_bytes_for_record(payload: Dict[str, Any]) -> bytes:
    unsigned = {k: v for k, v in payload.items() if k != "signature"}
    return canonical_json_bytes(unsigned)


def _parse_timestamp(value: Any) -> float:
    if isinstance(value, bool) or value is None:
        raise ValueError("timestamp is required")
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        raise ValueError("timestamp is required")
    try:
        return float(text)
    except ValueError:
        stamp = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return stamp.timestamp()


def _validate_nonce(nonce: str) -> str:
    value = (nonce or "").strip()
    if not (8 <= len(value) <= 128) or any(ch not in _NONCE_RE_OK for ch in value):
        raise ValueError("nonce must be 8-128 characters of [A-Za-z0-9_-]")
    return value


def nonce_already_used(ledger: Any, agent_id: str, nonce: str) -> bool:
    for ev in ledger.list_events():
        payload = ev.payload or {}
        if payload.get("nonce") == nonce and (
            ev.actor_id == agent_id or payload.get("agent_id") == agent_id
        ):
            return True
        metadata = payload.get("metadata") or {}
        if isinstance(metadata, dict) and metadata.get("nonce") == nonce and ev.actor_id == agent_id:
            return True
    return False


def check_record_signature(ledger: Any, payload: Dict[str, Any]) -> str:
    agent_id = str(payload.get("agent_id") or "").strip()
    signature = str(payload.get("signature") or "")
    if not agent_id or not signature:
        raise ValueError("agent_id and signature are required")
    principal = ledger.get_principal(agent_id)
    if principal is None or not principal.public_key:
        raise ValueError("unknown agent")
    if not verify_raw_signature(principal.public_key, signing_bytes_for_record(payload), signature):
        raise ValueError("invalid agent signature")
    return agent_id


def check_record_freshness(ledger: Any, payload: Dict[str, Any], agent_id: str) -> str:
    nonce = _validate_nonce(str(payload.get("nonce") or ""))
    stamp = _parse_timestamp(payload.get("timestamp"))
    now = time.time()
    if abs(now - stamp) > _MAX_SKEW_SECONDS:
        raise ValueError("timestamp is outside the allowed clock skew")
    if nonce_already_used(ledger, agent_id, nonce):
        raise ValueError("nonce has already been used")
    return nonce


class AgentReportServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def server_bind(self) -> None:
        from flowtroupe.httpbind import bind_http_server

        bind_http_server(self)

    def __init__(
        self,
        server_address: Tuple[str, int],
        ledger: Any,
        keys: Dict[str, SigningKey],
        *,
        allow_remote: bool = False,
    ) -> None:
        host = str(server_address[0]).strip().lower()
        if host not in _LOOPBACK and not allow_remote:
            raise ValueError("agent report server refuses non-loopback bind without allow_remote")
        self.ledger = ledger
        self.keys = keys
        self.enforce_loopback_host = host in _LOOPBACK
        self.record_lock = threading.Lock()
        super().__init__(server_address, _AgentReportHandler)


class _AgentReportHandler(BaseHTTPRequestHandler):
    server: AgentReportServer

    def log_message(self, format: str, *args: Any) -> None:  # pragma: no cover
        return

    def _host_allowed(self) -> bool:
        if not self.server.enforce_loopback_host:
            return True
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return False
        if host.startswith("["):
            name = host[1:].split("]", 1)[0]
        else:
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        return name in _LOOPBACK

    def _reject_bad_host(self) -> bool:
        if self._host_allowed():
            return False
        self._send(
            HTTPStatus.MISDIRECTED_REQUEST,
            {"error": "Rejected: Host header is not a loopback name (DNS-rebinding protection)."},
        )
        return True

    def _send(self, status: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self._reject_bad_host():
            return
        path = urlparse(self.path).path
        if path in {"/health", "/v1/health"}:
            self._send(HTTPStatus.OK, {"status": "ok"})
            return
        self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self._reject_bad_host():
            return
        path = urlparse(self.path).path
        if path not in {"/v1/record", "/record"}:
            self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0 or length > _MAX_BODY:
            self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid body"})
            return
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("JSON object required")
            agent_id = check_record_signature(self.server.ledger, payload)
            actor = self.server.keys.get(agent_id)
            if actor is None:
                raise ValueError("server has no signing key loaded for this agent")
            if actor.public_key != self.server.ledger.get_principal(agent_id).public_key:
                raise ValueError("loaded signing key does not match the registered agent")
            # Serialize freshness check and write so two concurrent replays cannot both pass.
            with self.server.record_lock:
                nonce = check_record_freshness(self.server.ledger, payload, agent_id)
                result = record_agent_step(
                    self.server.ledger,
                    actor=actor,
                    kind=str(payload.get("kind") or ""),
                    task_id=payload.get("task_id"),
                    goal_id=payload.get("goal_id"),
                    title=str(payload.get("title") or ""),
                    content=payload.get("content"),
                    target=str(payload.get("target") or ""),
                    action_type=str(payload.get("action_type") or "other"),
                    to_principal_id=payload.get("to_principal_id"),
                    source_label=str(payload.get("source_label") or ""),
                    tainted=bool(payload.get("tainted")),
                    nonce=nonce,
                )
        except (ValueError, LedgerError, json.JSONDecodeError) as exc:
            self._send(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        except Exception:
            self._send(HTTPStatus.BAD_REQUEST, {"error": "record rejected"})
            return
        self._send(HTTPStatus.OK, {"ok": True, "result": result})
