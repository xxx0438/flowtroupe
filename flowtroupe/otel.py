# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""W3C Trace Context helpers and OpenTelemetry OTLP/JSON export for FlowTroupe."""

from __future__ import annotations

import secrets
from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from flowtroupe.redaction import hash_text_summary, redact_string, redact_target_host_only, redact_url

if TYPE_CHECKING:
    from flowtroupe.ledger import RunLedger


def new_trace_id() -> str:
    """Return a 32-hex-character W3C trace ID."""
    return secrets.token_hex(16)


def new_span_id() -> str:
    """Return a 16-hex-character W3C span ID."""
    return secrets.token_hex(8)


def format_traceparent(trace_id: str, span_id: str, sampled: bool = True) -> str:
    flags = "01" if sampled else "00"
    return f"00-{trace_id}-{span_id}-{flags}"


def parse_traceparent(traceparent: Optional[str]) -> Optional[Tuple[str, str]]:
    """Parse a W3C traceparent header into (trace_id, parent_span_id)."""
    if not traceparent or not isinstance(traceparent, str):
        return None
    parts = traceparent.strip().split("-")
    if len(parts) != 4:
        return None
    version, trace_id, span_id, _flags = parts
    if version != "00" or len(trace_id) != 32 or len(span_id) != 16:
        return None
    try:
        int(trace_id, 16)
        int(span_id, 16)
    except ValueError:
        return None
    if trace_id == "0" * 32 or span_id == "0" * 16:
        return None
    return trace_id.lower(), span_id.lower()


def _dt_to_unix_nano(dt: Optional[datetime]) -> str:
    if dt is None:
        return "0"
    return str(int(dt.timestamp() * 1_000_000_000))


def _attr(key: str, value: Any) -> Dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    return {"key": key, "value": {"stringValue": str(value)}}


def export_otlp_json(
    ledger: "RunLedger",
    *,
    goal_id: Optional[str] = None,
    task_id: Optional[str] = None,
    service_name: str = "flowtroupe",
    include_faults: bool = True,
    include_raw: bool = False,
) -> Dict[str, Any]:
    """Export tasks, handoffs, actions, approvals, executions, and outcomes as OTLP/JSON."""
    tasks = ledger.list_tasks(goal_id=goal_id)
    if task_id is not None:
        chain = ledger.get_causal_chain(task_id=task_id)
        allowed_ids = {t["task_id"] for t in chain["tasks"]}
        tasks = [t for t in tasks if t.task_id in allowed_ids]

    task_span_map = {t.task_id: t.span_id for t in tasks}
    faults_by_task: Dict[str, List[Any]] = {}
    if include_faults:
        for f in ledger.detect_faults(goal_id=goal_id):
            for tid in f.task_ids:
                faults_by_task.setdefault(tid, []).append(f)
    spans: List[Dict[str, Any]] = []

    for task in tasks:
        parent_span_id = (
            task_span_map.get(task.parent_task_id, "") if task.parent_task_id else ""
        )
        span_events: List[Dict[str, Any]] = []

        for h in ledger.list_handoffs(task_id=task.task_id):
            span_events.append(
                {
                    "timeUnixNano": _dt_to_unix_nano(h.created_at),
                    "name": "ledger.handoff",
                    "attributes": [
                        _attr("handoff.id", h.handoff_id),
                        _attr("handoff.from", h.from_principal_id),
                        _attr("handoff.to", h.to_principal_id),
                        _attr("handoff.channel", h.channel.value),
                        _attr("handoff.is_duplicate", h.is_duplicate),
                    ],
                }
            )

        for d in ledger.list_decisions(task_id=task.task_id):
            span_events.append(
                {
                    "timeUnixNano": _dt_to_unix_nano(d.created_at),
                    "name": "ledger.decision_ref",
                    "attributes": [
                        _attr("decision.id", d.decision_id),
                        _attr("decision.source", d.source),
                        _attr("decision.choice", d.choice),
                        _attr("decision.confidence", d.confidence),
                    ],
                }
            )

        for ex in ledger.list_executions(task_id=task.task_id):
            span_events.append(
                {
                    "timeUnixNano": _dt_to_unix_nano(ex.started_at or ex.imported_at),
                    "name": "ledger.sandbox_execution",
                    "attributes": [
                        _attr("execution.id", ex.execution_id),
                        _attr("execution.source", ex.source),
                        _attr("boxrouter.provider_id", ex.provider_id),
                        _attr("boxrouter.sandbox_id", ex.sandbox_id or ""),
                        _attr("boxrouter.egress_blocked", ex.egress_blocked),
                        _attr("boxrouter.status", ex.status),
                    ],
                }
            )

        for f in faults_by_task.get(task.task_id, []):
            span_events.append(
                {
                    "timeUnixNano": _dt_to_unix_nano(f.detected_at),
                    "name": f"ledger.fault.{f.kind.value}",
                    "attributes": [
                        _attr("fault.id", f.fault_id),
                        _attr("fault.kind", f.kind.value),
                        _attr("fault.severity", f.severity.value),
                        _attr("fault.summary", redact_string(f.summary) if include_raw else hash_text_summary(f.summary)["sha256"]),
                    ],
                }
            )

        spans.append(
            {
                "traceId": task.trace_id,
                "spanId": task.span_id,
                "parentSpanId": parent_span_id,
                "name": f"task:{redact_string(task.title)}" if include_raw else f"task:{task.task_id}",
                "kind": 1,  # SPAN_KIND_INTERNAL
                "startTimeUnixNano": _dt_to_unix_nano(task.created_at),
                "endTimeUnixNano": _dt_to_unix_nano(task.updated_at),
                "attributes": [
                    _attr("ledger.entity_type", "task"),
                    _attr("ledger.task_id", task.task_id),
                    _attr("ledger.goal_id", task.goal_id),
                    _attr("ledger.from_principal", task.from_principal_id),
                    _attr("ledger.to_principal", task.to_principal_id),
                    _attr("ledger.idempotency_key", task.idempotency_key),
                    _attr("ledger.task_status", task.status.value),
                ],
                "events": span_events,
                "status": {"code": 2 if task.status.value == "failed" else 1},
            }
        )

        # Emit child spans for actions under this task
        for act in ledger.list_actions(task_id=task.task_id):
            act_span_id = new_span_id()
            act_events: List[Dict[str, Any]] = []
            for ap in ledger.list_approvals(action_id=act.action_id):
                act_events.append(
                    {
                        "timeUnixNano": _dt_to_unix_nano(ap.decided_at),
                        "name": f"ledger.approval.{ap.decision.value}",
                        "attributes": [
                            _attr("approval.id", ap.approval_id),
                            _attr("approval.approver_id", ap.approver_id),
                            _attr("approval.approver_kind", ap.approver_kind.value),
                            _attr("approval.content_hash", ap.content_hash),
                        ],
                    }
                )
            for out in ledger.list_outcomes(action_id=act.action_id):
                act_events.append(
                    {
                        "timeUnixNano": _dt_to_unix_nano(out.occurred_at),
                        "name": "ledger.outcome",
                        "attributes": [
                            _attr("outcome.id", out.outcome_id),
                            _attr("outcome.type", out.outcome_type),
                            _attr("outcome.source", out.source),
                            _attr("outcome.consented", out.consented),
                        ],
                    }
                )
            spans.append(
                {
                    "traceId": task.trace_id,
                    "spanId": act_span_id,
                    "parentSpanId": task.span_id,
                    "name": f"action:{act.action_type.value}",
                    "kind": 3,  # SPAN_KIND_CLIENT (external side effect)
                    "startTimeUnixNano": _dt_to_unix_nano(act.created_at),
                    "endTimeUnixNano": _dt_to_unix_nano(act.updated_at),
                    "attributes": [
                        _attr("ledger.entity_type", "action"),
                        _attr("ledger.action_id", act.action_id),
                        _attr("ledger.task_id", act.task_id),
                        _attr("ledger.goal_id", act.goal_id),
                        _attr("ledger.action_type", act.action_type.value),
                        _attr("ledger.action_status", act.status.value),
                        _attr("ledger.content_hash", act.content_hash),
                        _attr("ledger.unapproved_execution", act.unapproved_execution),
                    ],
                    "events": act_events,
                    "status": {
                        "code": 2
                        if act.status.value in {"rejected", "failed"}
                        else 1
                    },
                }
            )

    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        _attr("service.name", service_name),
                        _attr("telemetry.sdk.name", "flowtroupe"),
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {
                            "name": "flowtroupe.otel",
                            "version": "0.2.0",
                        },
                        "spans": spans,
                    }
                ],
            }
        ]
    }


_SENSITIVE_HEADER_MARKERS = ("auth", "token", "secret", "key", "cookie", "pass")


def redact_headers(headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    """Return a copy of HTTP headers with any secret-bearing values replaced by '[REDACTED]'."""
    if not headers:
        return {}
    out: Dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if any(m in lk for m in _SENSITIVE_HEADER_MARKERS):
            out[k] = "[REDACTED]"
        else:
            out[k] = v
    return out


def _sanitize_endpoint(endpoint: str) -> str:
    return redact_url(endpoint).split("?", 1)[0].split("#", 1)[0]


def _legacy_sanitize_endpoint(endpoint: str) -> str:
    """Strip userinfo and query parameters from an endpoint URL before logging/returning."""
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(endpoint)
    host = parts.hostname or ""
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))



def validate_otlp_endpoint(
    endpoint: str,
    *,
    allowed_endpoints: Optional[List[str]] = None,
) -> str:
    """Validate an OTLP/HTTP endpoint URL (http/https only + optional allowlist)."""
    from urllib.parse import urlsplit

    if not isinstance(endpoint, str) or not endpoint.strip():
        raise ValueError("OTLP endpoint must be a non-empty http:// or https:// URL")
    cleaned = endpoint.strip()
    parts = urlsplit(cleaned)
    scheme = (parts.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError(
            f"Unsupported OTLP endpoint scheme {scheme!r}: only 'http' and 'https' are allowed"
        )
    if not parts.hostname:
        raise ValueError("OTLP endpoint must include a valid hostname")
    if allowed_endpoints is not None:
        normalized_target = _sanitize_endpoint(cleaned).rstrip("/")
        normalized_allow = {
            _sanitize_endpoint(e.strip()).rstrip("/")
            for e in allowed_endpoints
            if isinstance(e, str) and e.strip()
        }
        if normalized_target not in normalized_allow:
            raise ValueError(
                f"OTLP endpoint {_sanitize_endpoint(cleaned)!r} is not in the configured allowlist"
            )
    return cleaned


def push_otlp_http(
    ledger: "RunLedger",
    endpoint: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    allowed_endpoints: Optional[List[str]] = None,
    timeout_seconds: float = 10.0,
    max_retries: int = 3,
    backoff_seconds: float = 0.5,
    goal_id: Optional[str] = None,
    task_id: Optional[str] = None,
    service_name: str = "flowtroupe",
    include_faults: bool = True,
) -> Dict[str, Any]:
    """Push OTLP/JSON spans over HTTP POST with retries, scheme validation, and secret redaction."""
    import json
    import time
    import urllib.error
    import urllib.request

    validated_endpoint = validate_otlp_endpoint(
        endpoint, allowed_endpoints=allowed_endpoints
    )

    payload = export_otlp_json(
        ledger,
        goal_id=goal_id,
        task_id=task_id,
        service_name=service_name,
        include_faults=include_faults,
    )
    spans_count = len(payload["resourceSpans"][0]["scopeSpans"][0]["spans"])
    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    req_headers: Dict[str, str] = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    safe_headers = redact_headers(req_headers)
    safe_endpoint = _sanitize_endpoint(validated_endpoint)

    attempts = 0
    last_status: Optional[int] = None
    last_error: Optional[str] = None
    total_tries = max(1, int(max_retries) + 1)

    for attempt in range(1, total_tries + 1):
        attempts = attempt
        req = urllib.request.Request(
            validated_endpoint, data=body_bytes, headers=req_headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
                last_status = int(resp.status)
                if 200 <= last_status < 300:
                    return {
                        "ok": True,
                        "status_code": last_status,
                        "attempts": attempts,
                        "spans_exported": spans_count,
                        "endpoint": safe_endpoint,
                        "headers_sent": safe_headers,
                        "error": None,
                    }
        except urllib.error.HTTPError as exc:
            last_status = int(exc.code)
            last_error = f"HTTP {exc.code}: {exc.reason}"
            retryable = exc.code == 429 or exc.code >= 500
            exc.close()
            if not retryable or attempt >= total_tries:
                break
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_status = None
            last_error = f"{type(exc).__name__}: {getattr(exc, 'reason', exc)}"
            if attempt >= total_tries:
                break
        if backoff_seconds > 0:
            time.sleep(backoff_seconds * (2 ** (attempt - 1)))

    return {
        "ok": False,
        "status_code": last_status,
        "attempts": attempts,
        "spans_exported": 0,
        "endpoint": safe_endpoint,
        "headers_sent": safe_headers,
        "error": last_error or "Unknown OTLP push failure",
    }
