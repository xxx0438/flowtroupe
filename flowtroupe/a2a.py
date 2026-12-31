# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""A2A (Agent2Agent) 1.0 HTTP transport adapter for FlowTroupe with W3C traceparent propagation."""

from __future__ import annotations

import json
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from flowtroupe.errors import LedgerError, NotFoundError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import HandoffChannel, Task, TaskStatus
from flowtroupe.otel import format_traceparent

A2A_PROTOCOL_VERSION = "1.0"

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
    """Handles A2A 1.0 JSON-RPC 2.0 requests and AgentCard discovery backed by RunLedger."""

    def __init__(
        self,
        ledger: RunLedger,
        *,
        agent_name: str = "FlowTroupe Control Layer",
        agent_url: str = "http://127.0.0.1:8787",
        default_recipient: str = "agent_worker",
    ) -> None:
        self.ledger = ledger
        self.agent_name = agent_name
        self.agent_url = agent_url
        self.default_recipient = default_recipient

    def agent_card(self) -> Dict[str, Any]:
        return {
            "name": self.agent_name,
            "description": (
                "FlowTroupe multi-agent orchestration control layer exposing idempotent A2A handoffs, "
                "permission-based approval gating, and W3C traceparent causal chains."
            ),
            "url": self.agent_url,
            "protocolVersion": A2A_PROTOCOL_VERSION,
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

    def handle_jsonrpc(
        self,
        request: Dict[str, Any],
        *,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}
        norm_headers = {k.lower(): v for k, v in (headers or {}).items()}

        try:
            if method in {"tasks/send", "message/send"}:
                meta = params.get("metadata") or {}
                tp = norm_headers.get("traceparent") or meta.get("traceparent")
                ts = norm_headers.get("tracestate") or meta.get("tracestate")

                goal_id = str(meta.get("goal_id") or params.get("contextId") or "default_goal")
                from_id = str(meta.get("from_principal_id") or "a2a_caller")
                to_id = str(meta.get("to_principal_id") or self.default_recipient)
                idem_key = str(
                    meta.get("idempotency_key")
                    or params.get("id")
                    or (params.get("message") or {}).get("messageId")
                    or f"a2a-{req_id}"
                )
                title = str(meta.get("title") or self._extract_title(params))
                parent_task_id = meta.get("parent_task_id")

                task, handoff, is_dup = self.ledger.assign_task(
                    goal_id=goal_id,
                    parent_task_id=parent_task_id,
                    from_principal_id=from_id,
                    to_principal_id=to_id,
                    idempotency_key=idem_key,
                    title=title,
                    payload={"a2a_message": params.get("message"), "metadata": meta},
                    channel=HandoffChannel.A2A,
                    traceparent=tp,
                    tracestate=ts,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": task_to_a2a_dict(
                        task, handoff_id=handoff.handoff_id, is_duplicate=is_dup
                    ),
                }

            if method == "tasks/get":
                task_id = str(params["id"])
                task = self.ledger.get_task(task_id)
                if task is None:
                    raise NotFoundError(f"Task not found: {task_id}")
                return {"jsonrpc": "2.0", "id": req_id, "result": task_to_a2a_dict(task)}

            if method == "tasks/cancel":
                task_id = str(params["id"])
                task = self.ledger.update_task_status(
                    task_id, TaskStatus.CANCELLED, note="Canceled via A2A"
                )
                return {"jsonrpc": "2.0", "id": req_id, "result": task_to_a2a_dict(task)}

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except (LedgerError, KeyError, ValueError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }

    @staticmethod
    def _extract_title(params: Dict[str, Any]) -> str:
        msg = params.get("message") or {}
        parts = msg.get("parts") or []
        for p in parts:
            if isinstance(p, dict) and isinstance(p.get("text"), str) and p["text"].strip():
                return p["text"].strip()[:120]
        return "A2A Handoff Task"


def build_a2a_http_server(
    adapter: A2AHttpAdapter, host: str = "127.0.0.1", port: int = 8787
) -> ThreadingHTTPServer:
    """Create a stdlib ThreadingHTTPServer serving A2A AgentCard and JSON-RPC 2.0."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # keep quiet in tests/CLI

        def _send_json(self, status: int, body: Dict[str, Any], extra_headers: Optional[Dict[str, str]] = None) -> None:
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
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                req = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError as exc:
                self._send_json(
                    400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
                )
                return
            hdrs = {k: v for k, v in self.headers.items()}
            resp = adapter.handle_jsonrpc(req, headers=hdrs)
            extra: Dict[str, str] = {}
            tp = (resp.get("result") or {}).get("metadata", {}).get("traceparent")
            if tp:
                extra["traceparent"] = tp
            self._send_json(200, resp, extra_headers=extra)

    return ThreadingHTTPServer((host, port), _Handler)


class A2AClient:
    """Minimal stdlib HTTP client for sending A2A 1.0 JSON-RPC handoffs with W3C traceparent."""

    def __init__(self, endpoint_url: str, *, timeout_seconds: float = 10.0) -> None:
        self.endpoint_url = endpoint_url.rstrip("/")
        self.timeout_seconds = timeout_seconds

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
        headers = {"Content-Type": "application/json"}
        if traceparent:
            headers["traceparent"] = traceparent
        if tracestate:
            headers["tracestate"] = tracestate
        req = urllib.request.Request(
            self.endpoint_url,
            data=json.dumps(payload).encode("utf-8"),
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
        payload = {"jsonrpc": "2.0", "id": f"{method}-{params.get('id')}", "method": method, "params": params}
        req = urllib.request.Request(
            self.endpoint_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))
