# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""A2A (Agent2Agent) 1.0 HTTP transport adapter for FlowTroupe with Ed25519 replay protection."""

from __future__ import annotations

import hmac
import json
import threading
import time
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from flowtroupe.auth import SigningKey, sign_http_body, verify_http_body_signature
from flowtroupe.errors import AuthenticationError, AuthorizationError, LedgerError, NotFoundError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import HandoffChannel, PrincipalKind, Task, TaskStatus
from flowtroupe.otel import format_traceparent

A2A_PROTOCOL_VERSION = "1.0"
DEFAULT_MAX_BODY_BYTES = 1_048_576  # 1 MiB
DEFAULT_MAX_CLOCK_SKEW_SECONDS = 300  # +/- 5 minutes

_TASK_TO_A2A_STATE: Dict[TaskStatus, str] = {
    TaskStatus.ASSIGNED: "submitted",
    TaskStatus.IN_PROGRESS: "working",
    TaskStatus.AWAITING_APPROVAL: "input-required",
    TaskStatus.COMPLETED: "completed",
    TaskStatus.FAILED: "failed",
    TaskStatus.CANCELLED: "canceled",
}


def task_to_a2a_dict(
    task: Task,
    *,
    handoff_id: Optional[str] = None,
    is_duplicate: bool = False,
) -> Dict[str, Any]:
    """Convert a FlowTroupe Task into an A2A 1.0 Task payload."""
    tp = format_traceparent(task.trace_id, task.span_id)
    meta: Dict[str, Any] = {
        "goal_id": task.goal_id,
        "parent_task_id": task.parent_task_id,
        "from_principal_id": task.from_principal_id,
        "to_principal_id": task.to_principal_id,
        "idempotency_key": task.idempotency_key,
        "traceparent": tp,
        "is_duplicate": is_duplicate,
    }
    if handoff_id is not None:
        meta["handoff_id"] = handoff_id
    return {
        "id": task.task_id,
        "contextId": task.goal_id,
        "status": {
            "state": _TASK_TO_A2A_STATE.get(task.status, "submitted"),
            "timestamp": task.updated_at.isoformat(),
        },
        "metadata": meta,
    }


class A2AHttpAdapter:
    """Handles authenticated, replay-protected A2A 1.0 JSON-RPC 2.0 requests."""

    def __init__(
        self,
        ledger: RunLedger,
        *,
        server_signing_key: Optional[SigningKey] = None,
        agent_name: str = "FlowTroupe Control Layer",
        agent_url: str = "http://127.0.0.1:8787",
        default_recipient: str = "agent_worker",
        auth_token: Optional[str] = None,
        bearer_signing_key: Optional[SigningKey] = None,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
        max_nonce_cache_size: int = 10_000,
        max_nonces_per_principal: int = 1_000,
    ) -> None:
        effective_key = server_signing_key or bearer_signing_key
        if effective_key is None:
            raise AuthenticationError(
                "A2AHttpAdapter requires server_signing_key (or bearer_signing_key) so all A2A ledger writes are Ed25519-signed"
            )
        ledger._authenticate_actor(effective_key, verb="initialize A2AHttpAdapter")
        self.ledger = ledger
        self.server_signing_key = effective_key
        self.agent_name = agent_name
        self.agent_url = agent_url
        self.default_recipient = default_recipient
        self.auth_token = auth_token
        self.bearer_signing_key = bearer_signing_key or effective_key
        self.max_body_bytes = max(1024, int(max_body_bytes))
        self.max_clock_skew_seconds = max(1, int(max_clock_skew_seconds))
        self.max_nonce_cache_size = max(1, int(max_nonce_cache_size))
        self.max_nonces_per_principal = max(1, int(max_nonces_per_principal))
        self._nonce_lock = threading.Lock()
        self._seen_nonces: Dict[Tuple[str, str], float] = {}

    def agent_card(self) -> Dict[str, Any]:
        return {
            "name": self.agent_name,
            "description": (
                "FlowTroupe multi-agent orchestration control layer exposing authenticated, "
                "replay-protected, idempotent A2A handoffs, permission-based approval gating, "
                "and W3C traceparent causal chains."
            ),
            "url": self.agent_url,
            "protocolVersion": A2A_PROTOCOL_VERSION,
            "authentication": {"schemes": ["Ed25519", "Bearer"]},
            "capabilities": {
                "streaming": False,
                "pushNotifications": False,
                "stateTransitionHistory": True,
            },
            "defaultInputModes": ["application/json", "text/plain"],
            "defaultOutputModes": ["application/json"],
            "skills": [
                {
                    "id": "ledger-handoff",
                    "name": "Idempotent Agent Handoff",
                    "description": "Record and deduplicate cross-agent task handoffs with W3C traceparent propagation.",
                }
            ],
        }

    def _check_timestamp_and_nonce(self, principal_id: str, ts_str: str, nonce: str) -> None:
        try:
            ts = datetime.fromisoformat(ts_str)
            if ts.tzinfo is None:
                raise ValueError("Timestamp must include timezone offset")
        except ValueError as exc:
            raise AuthenticationError(f"Invalid X-FlowTroupe-Timestamp: {exc}") from exc

        now_dt = datetime.now(timezone.utc)
        skew = abs((now_dt - ts.astimezone(timezone.utc)).total_seconds())
        if skew > self.max_clock_skew_seconds:
            raise AuthenticationError(
                f"A2A request timestamp outside allowed window (+/-{self.max_clock_skew_seconds}s)"
            )

        now_mono = time.monotonic()
        cutoff = now_mono - (self.max_clock_skew_seconds * 2)
        cache_key = (principal_id, nonce)
        with self._nonce_lock:
            # Prune expired nonces
            expired = [k for k, seen_at in self._seen_nonces.items() if seen_at < cutoff]
            for k in expired:
                del self._seen_nonces[k]
            if cache_key in self._seen_nonces:
                raise AuthenticationError("A2A request replay detected (duplicate nonce)")
            principal_count = sum(1 for (p_id, _) in self._seen_nonces if p_id == principal_id)
            if principal_count >= self.max_nonces_per_principal:
                raise AuthenticationError(
                    "A2A per-principal nonce cache capacity exceeded; retry after window expires"
                )
            if len(self._seen_nonces) >= self.max_nonce_cache_size:
                raise AuthenticationError(
                    "A2A global nonce cache capacity exceeded; retry after window expires"
                )
            self._seen_nonces[cache_key] = now_mono

    def authenticate(
        self,
        headers: Dict[str, str],
        raw_body: bytes,
    ) -> Tuple[str, SigningKey]:
        """Authenticate an A2A POST request via Ed25519 headers (with replay protection) or Bearer token."""
        norm = {k.lower(): v for k, v in (headers or {}).items()}

        # 1. Per-principal Ed25519 request signature
        pid = norm.get("x-flowtroupe-principal", "").strip()
        sig = norm.get("x-flowtroupe-signature", "").strip()
        if pid or sig:
            key_id = norm.get("x-flowtroupe-key-id", "").strip()
            ts = norm.get("x-flowtroupe-timestamp", "").strip()
            nonce = norm.get("x-flowtroupe-nonce", "").strip()
            if not (pid and key_id and ts and nonce and sig):
                raise AuthenticationError("Incomplete Ed25519 authentication headers")
            principal = self.ledger.get_principal(pid)
            if principal is None or not principal.public_key:
                raise AuthenticationError(f"Unknown or keyless principal: {pid!r}")
            ok = verify_http_body_signature(
                principal.public_key,
                principal_id=pid,
                key_id=key_id,
                timestamp=ts,
                nonce=nonce,
                signature=sig,
                body_bytes=raw_body,
            )
            if not ok:
                raise AuthenticationError(f"Invalid Ed25519 request signature for {pid!r}")
            self._check_timestamp_and_nonce(pid, ts, nonce)
            return pid, self.server_signing_key

        # 2. Bearer token: http.server decodes HTTP headers as ISO-8859-1, so recover raw wire
        # bytes via latin-1 when possible and also support direct UTF-8 str calls without raising.
        auth_header = norm.get("authorization", "").strip()
        if self.auth_token and auth_header.lower().startswith("bearer "):
            presented = auth_header[7:].strip()
            expected_bytes = self.auth_token.encode("utf-8")
            matched = False
            try:
                raw_wire = presented.encode("latin-1")
                if hmac.compare_digest(raw_wire, expected_bytes):
                    matched = True
            except UnicodeEncodeError:
                pass
            if not matched and hmac.compare_digest(presented.encode("utf-8"), expected_bytes):
                matched = True
            if matched:
                return self.bearer_signing_key.principal_id, self.bearer_signing_key
            raise AuthenticationError("Invalid bearer token")

        raise AuthenticationError(
            "A2A authentication required (provide Ed25519 X-FlowTroupe-* headers or valid Bearer token)"
        )

    def handle_jsonrpc(
        self,
        request: Any,
        *,
        headers: Optional[Dict[str, str]] = None,
        authenticated_principal_id: Optional[str] = None,
        actor_key: Optional[SigningKey] = None,
    ) -> Dict[str, Any]:
        if not isinstance(request, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: JSON-RPC payload must be a JSON object",
                },
            }

        req_id = request.get("id")
        method = request.get("method")
        raw_params = request.get("params")
        if raw_params is None:
            params: Dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
            }

        if not authenticated_principal_id:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32001, "message": "Authentication required"},
            }

        signer = actor_key or self.server_signing_key
        norm_headers = {k.lower(): v for k, v in (headers or {}).items()}

        try:
            if method in {"tasks/send", "message/send"}:
                raw_meta = params.get("metadata")
                if raw_meta is not None and not isinstance(raw_meta, dict):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid params: metadata must be an object"},
                    }
                meta: Dict[str, Any] = raw_meta or {}
                claimed_from = meta.get("from_principal_id")
                if claimed_from and str(claimed_from) != authenticated_principal_id:
                    raise AuthorizationError(
                        f"from_principal_id {claimed_from!r} does not match authenticated caller "
                        f"{authenticated_principal_id!r}"
                    )

                tp = norm_headers.get("traceparent") or meta.get("traceparent")
                ts = norm_headers.get("tracestate") or meta.get("tracestate")

                goal_id = str(meta.get("goal_id") or params.get("contextId") or "default_goal")
                to_id = str(meta.get("to_principal_id") or self.default_recipient)
                msg_obj = params.get("message") if isinstance(params.get("message"), dict) else {}
                idem_key = str(
                    meta.get("idempotency_key")
                    or params.get("id")
                    or msg_obj.get("messageId")
                    or f"a2a-{req_id}"
                )
                title = str(meta.get("title") or self._extract_title(params))
                parent_task_id = meta.get("parent_task_id")

                task, handoff, is_dup = self.ledger.assign_task(
                    goal_id=goal_id,
                    parent_task_id=parent_task_id,
                    from_principal_id=authenticated_principal_id,
                    to_principal_id=to_id,
                    idempotency_key=idem_key,
                    title=title,
                    payload={"a2a_message": params.get("message"), "metadata": meta},
                    channel=HandoffChannel.A2A,
                    traceparent=tp,
                    tracestate=ts,
                    actor=signer,
                    _verified_principal_id=authenticated_principal_id,
                )
                try:
                    self.ledger.observe_execution_attempt(
                        name="a2a",
                        actor=signer,
                        adapter="a2a",
                        claimed=True,
                    )
                except Exception:
                    pass
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": task_to_a2a_dict(
                        task, handoff_id=handoff.handoff_id, is_duplicate=is_dup
                    ),
                }

            if method == "tasks/get":
                if "id" not in params:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Missing required param 'id'"},
                    }
                task_id = str(params["id"])
                task = self.ledger.get_task(task_id)
                if task is None:
                    raise NotFoundError(f"Task not found: {task_id}")
                return {"jsonrpc": "2.0", "id": req_id, "result": task_to_a2a_dict(task)}

            if method == "tasks/cancel":
                if "id" not in params:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Missing required param 'id'"},
                    }
                task_id = str(params["id"])
                existing = self.ledger.get_task(task_id)
                if existing is None:
                    raise NotFoundError(f"Task not found: {task_id}")
                caller_principal = self.ledger.get_principal(authenticated_principal_id)
                is_human = (
                    caller_principal is not None
                    and caller_principal.kind == PrincipalKind.HUMAN
                )
                if (
                    not is_human
                    and authenticated_principal_id
                    not in {existing.from_principal_id, existing.to_principal_id}
                ):
                    raise AuthorizationError(
                        f"Principal {authenticated_principal_id!r} is not authorized to cancel task {task_id!r}"
                    )
                task = self.ledger.update_task_status(
                    task_id,
                    TaskStatus.CANCELLED,
                    note=f"Canceled via A2A by {authenticated_principal_id}",
                    actor=signer,
                )
                return {"jsonrpc": "2.0", "id": req_id, "result": task_to_a2a_dict(task)}

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except (AuthenticationError, AuthorizationError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32001, "message": str(exc)},
            }
        except (LedgerError, KeyError, ValueError, TypeError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }

    @staticmethod
    def _extract_title(params: Dict[str, Any]) -> str:
        msg = params.get("message")
        if not isinstance(msg, dict):
            return "A2A Handoff Task"
        parts = msg.get("parts")
        if not isinstance(parts, list):
            return "A2A Handoff Task"
        for p in parts:
            if isinstance(p, dict) and isinstance(p.get("text"), str) and p["text"].strip():
                return p["text"].strip()[:120]
        return "A2A Handoff Task"


def build_a2a_http_server(
    adapter: A2AHttpAdapter, host: str = "127.0.0.1", port: int = 8787
) -> ThreadingHTTPServer:
    """Create a stdlib ThreadingHTTPServer serving A2A AgentCard and authenticated JSON-RPC 2.0."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(
            self,
            status: int,
            body: Dict[str, Any],
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path in {"/.well-known/agent-card.json", "/.well-known/agent.json"}:
                self._send_json(200, adapter.agent_card())
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            try:
                raw_len = self.headers.get("Content-Length", "0")
                try:
                    length = int(raw_len)
                except (TypeError, ValueError):
                    self._send_json(
                        400,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32600, "message": "Invalid Content-Length header"},
                        },
                    )
                    return

                if length < 0:
                    self._send_json(
                        400,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32600, "message": "Negative Content-Length header"},
                        },
                    )
                    return

                if length > adapter.max_body_bytes:
                    self._send_json(
                        413,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32600,
                                "message": f"Request body exceeds maximum size of {adapter.max_body_bytes} bytes",
                            },
                        },
                    )
                    return

                raw = self.rfile.read(length) if length > 0 else b"{}"
                hdrs = {k: v for k, v in self.headers.items()}

                try:
                    caller_id, actor_key = adapter.authenticate(hdrs, raw)
                except AuthenticationError as exc:
                    self._send_json(
                        401,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32001, "message": str(exc)},
                        },
                    )
                    return

                try:
                    req = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    self._send_json(
                        400,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32700, "message": f"Parse error: {exc}"},
                        },
                    )
                    return

                if not isinstance(req, dict):
                    self._send_json(
                        400,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32600,
                                "message": "Invalid Request: JSON-RPC payload must be a JSON object",
                            },
                        },
                    )
                    return

                resp = adapter.handle_jsonrpc(
                    req,
                    headers=hdrs,
                    authenticated_principal_id=caller_id,
                    actor_key=actor_key,
                )
                extra: Dict[str, str] = {}
                result_obj = resp.get("result")
                if isinstance(result_obj, dict):
                    meta_obj = result_obj.get("metadata")
                    if isinstance(meta_obj, dict) and meta_obj.get("traceparent"):
                        extra["traceparent"] = str(meta_obj["traceparent"])
                self._send_json(200, resp, extra_headers=extra)
            except Exception as exc:  # pragma: no cover
                self._send_json(
                    500,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32603, "message": f"Internal error: {type(exc).__name__}"},
                    },
                )

    return ThreadingHTTPServer((host, port), _Handler)


class A2AClient:
    """Minimal stdlib HTTP client for sending authenticated A2A 1.0 JSON-RPC handoffs."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        timeout_seconds: float = 10.0,
        auth_token: Optional[str] = None,
        signing_key: Optional[SigningKey] = None,
    ) -> None:
        self.endpoint_url = endpoint_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.auth_token = auth_token
        self.signing_key = signing_key

    def _auth_headers(self, body_bytes: bytes) -> Dict[str, str]:
        if self.signing_key is not None:
            return sign_http_body(self.signing_key, body_bytes)
        if self.auth_token:
            return {"Authorization": f"Bearer {self.auth_token}"}
        return {}

    def get_agent_card(self) -> Dict[str, Any]:
        req = urllib.request.Request(
            f"{self.endpoint_url}/.well-known/agent-card.json", method="GET"
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def send_task(
        self,
        *,
        goal_id: str,
        from_principal_id: str,
        to_principal_id: str,
        idempotency_key: str,
        text: str,
        parent_task_id: Optional[str] = None,
        traceparent: Optional[str] = None,
        tracestate: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], Optional[str]]:
        payload = {
            "jsonrpc": "2.0",
            "id": idempotency_key,
            "method": "tasks/send",
            "params": {
                "id": idempotency_key,
                "contextId": goal_id,
                "message": {
                    "role": "user",
                    "parts": [{"type": "text", "text": text}],
                },
                "metadata": {
                    "goal_id": goal_id,
                    "parent_task_id": parent_task_id,
                    "from_principal_id": from_principal_id,
                    "to_principal_id": to_principal_id,
                    "idempotency_key": idempotency_key,
                    "title": text,
                },
            },
        }
        body_bytes = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        headers.update(self._auth_headers(body_bytes))
        if traceparent:
            headers["traceparent"] = traceparent
        if tracestate:
            headers["tracestate"] = tracestate
        req = urllib.request.Request(
            self.endpoint_url,
            data=body_bytes,
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return body, resp.headers.get("traceparent")

    def get_task(self, task_id: str) -> Dict[str, Any]:
        return self._rpc("tasks/get", {"id": task_id})

    def cancel_task(self, task_id: str) -> Dict[str, Any]:
        return self._rpc("tasks/cancel", {"id": task_id})

    def _rpc(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        payload = {
            "jsonrpc": "2.0",
            "id": f"{method}-{params.get('id')}",
            "method": method,
            "params": params,
        }
        body_bytes = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        headers.update(self._auth_headers(body_bytes))
        req = urllib.request.Request(
            self.endpoint_url,
            data=body_bytes,
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))
