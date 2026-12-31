# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""SIEM OCSF-style JSONL export (with secret/URL redaction) and incident timeline replay."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from flowtroupe.auth import verify_raw_signature
from flowtroupe.models import ActionType, PrincipalKind
from flowtroupe.permissions import Permission
from flowtroupe.storage import compute_event_signing_bytes

if TYPE_CHECKING:
    from flowtroupe.auth import Checkpoint
    from flowtroupe.ledger import RunLedger
    from flowtroupe.models import LedgerEvent


from flowtroupe.redaction import (
    hash_text_summary as _hash_text_summary,
    redact_string as _redact_string,
    redact_target_host_only as _redact_target_host_only,
    redact_value as _redact_value,
)

# Default-deny structural field allowlist for SIEM / timeline / counterfactual exports (MEDIUM-1)
_STRUCTURAL_ALLOWLIST = frozenset(
    {
        "seq", "event_id", "event_type", "entity_type", "entity_id", "occurred_at",
        "actor_id", "actor_kind", "created_by", "created_by_kind", "executed_by",
        "principal_id", "agent_id", "approver_id", "approver_kind", "granted_by",
        "revoked_by", "cleared_by", "from", "to", "key_id", "task_id", "parent_task_id",
        "goal_id", "action_id", "action_type", "action_label", "handoff_id",
        "duplicate_of_task_id", "permission_id", "approval_id", "checkpoint_id",
        "decision_id", "outcome_id", "cost_id", "input_id", "credential_use_id",
        "credential_ref", "memory_key", "operation", "parent_memory_event_id",
        "rolled_back_to_event_id", "status", "current_status", "decision", "kind",
        "new_kind", "channel", "source_type", "gate_decision", "gate_mode",
        "tainted", "tainted_at_approval", "tainted_at_execution", "taint_source_ids",
        "require_untainted", "unapproved_execution", "content_hash", "event_hash",
        "prev_hash", "metadata_json_sha256", "receipt_json_sha256", "expires_at",
        "revoked_at", "traceparent", "idempotency_key", "amount_usd", "tokens_in",
        "tokens_out", "model", "provider", "source_id",
    }
)


def _sanitize_export_payload(
    payload: Dict[str, Any], *, include_raw: bool = False
) -> Dict[str, Any]:
    """Default-deny payload sanitizer (only structural allowlist verbatim; free-text hashed)."""
    if include_raw:
        return _redact_value(payload)
    out: Dict[str, Any] = {}
    for k, v in payload.items():
        if k in {"target", "new_target"} and isinstance(v, str):
            out[k] = _redact_target_host_only(v)
        elif k in _STRUCTURAL_ALLOWLIST:
            out[k] = _redact_value(v) if isinstance(v, str) else v
        else:
            out[k] = _hash_text_summary(v)
    return out
from flowtroupe.taint import compute_action_taint, compute_memory_write_taint

_OCSF_MAPPING: Dict[str, Dict[str, Any]] = {
    "principal.registered": {
        "category_uid": 3,
        "category_name": "Identity & Access Management",
        "class_uid": 3001,
        "class_name": "Account Change",
        "activity_id": 1,
        "severity_id": 1,
    },
    "principal.kind_changed": {
        "category_uid": 3,
        "category_name": "Identity & Access Management",
        "class_uid": 3001,
        "class_name": "Account Change",
        "activity_id": 3,
        "severity_id": 3,
    },
    "permission.granted": {
        "category_uid": 3,
        "category_name": "Identity & Access Management",
        "class_uid": 3004,
        "class_name": "Entity Management",
        "activity_id": 1,
        "severity_id": 2,
    },
    "permission.revoked": {
        "category_uid": 3,
        "category_name": "Identity & Access Management",
        "class_uid": 3004,
        "class_name": "Entity Management",
        "activity_id": 4,
        "severity_id": 2,
    },
    "action.execution_blocked": {
        "category_uid": 2,
        "category_name": "Findings",
        "class_uid": 2001,
        "class_name": "Security Finding",
        "activity_id": 1,
        "severity_id": 4,
    },
    "action.executed": {
        "category_uid": 6,
        "category_name": "Application Activity",
        "class_uid": 6003,
        "class_name": "API Activity",
        "activity_id": 1,
        "severity_id": 1,
    },
    "credential.used": {
        "category_uid": 3,
        "category_name": "Identity & Access Management",
        "class_uid": 3002,
        "class_name": "Authentication",
        "activity_id": 1,
        "severity_id": 2,
    },
    "input.recorded": {
        "category_uid": 6,
        "category_name": "Application Activity",
        "class_uid": 6003,
        "class_name": "API Activity",
        "activity_id": 2,
        "severity_id": 1,
    },
    "memory.written": {
        "category_uid": 6,
        "category_name": "Application Activity",
        "class_uid": 6003,
        "class_name": "API Activity",
        "activity_id": 1,
        "severity_id": 1,
    },
    "memory.read": {
        "category_uid": 6,
        "category_name": "Application Activity",
        "class_uid": 6003,
        "class_name": "API Activity",
        "activity_id": 2,
        "severity_id": 1,
    },
    "memory.rolled_back": {
        "category_uid": 6,
        "category_name": "Application Activity",
        "class_uid": 6003,
        "class_name": "API Activity",
        "activity_id": 4,
        "severity_id": 2,
    },
}

_DEFAULT_OCSF: Dict[str, Any] = {
    "category_uid": 6,
    "category_name": "Application Activity",
    "class_uid": 6003,
    "class_name": "API Activity",
    "activity_id": 99,
    "severity_id": 1,
}


def _parse_iso_filter(value: Optional[str | datetime], *, field_name: str = "timestamp") -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be an ISO-8601 string or datetime, got {type(value).__name__}")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 {field_name}: {value!r}") from exc
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _validate_id_list(value: Any, *, field_name: str) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, (str, bytes, dict)) or not isinstance(value, (list, tuple, set)):
        raise ValueError(f"{field_name} must be a list of non-empty strings, got {type(value).__name__}")
    out: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{field_name} items must be non-empty strings, got {item!r}")
        out.add(item)
    return out


def _validate_grant_overrides(value: Any) -> Dict[str, Dict[str, Any]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"grant_overrides must be a mapping of permission_id -> override dict, got {type(value).__name__}")
    validated: Dict[str, Dict[str, Any]] = {}
    for pid, ov in value.items():
        if not isinstance(pid, str) or not pid.strip():
            raise ValueError(f"grant_overrides keys must be non-empty permission IDs, got {pid!r}")
        if not isinstance(ov, dict):
            raise ValueError(f"grant_overrides[{pid!r}] must be a dict, got {type(ov).__name__}")
        if "expires_at" in ov and ov["expires_at"] is not None:
            _parse_iso_filter(ov["expires_at"], field_name=f"grant_overrides[{pid!r}].expires_at")
        for str_key in ("agent_id", "action"):
            if str_key in ov and (not isinstance(ov[str_key], str) or not ov[str_key].strip()):
                raise ValueError(f"grant_overrides[{pid!r}].{str_key} must be a non-empty string")
        if "target_pattern" in ov and ov["target_pattern"] is not None and not isinstance(ov["target_pattern"], str):
            raise ValueError(f"grant_overrides[{pid!r}].target_pattern must be a string or None")
        if "require_untainted" in ov and not isinstance(ov["require_untainted"], bool):
            raise ValueError(f"grant_overrides[{pid!r}].require_untainted must be a boolean")
        validated[pid] = dict(ov)
    return validated


def _filter_events(
    events: List[LedgerEvent],
    *,
    goal_id: Optional[str] = None,
    task_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    since: Optional[str | datetime] = None,
    until: Optional[str | datetime] = None,
) -> List[LedgerEvent]:
    since_dt = _parse_iso_filter(since)
    until_dt = _parse_iso_filter(until)
    out: List[LedgerEvent] = []
    for e in events:
        if goal_id is not None and e.goal_id != goal_id:
            continue
        if task_id is not None and e.task_id != task_id:
            continue
        if actor_id is not None and e.actor_id != actor_id:
            continue
        ev_time = e.occurred_at if e.occurred_at.tzinfo else e.occurred_at.replace(tzinfo=timezone.utc)
        if since_dt is not None and ev_time < since_dt:
            continue
        if until_dt is not None and ev_time > until_dt:
            continue
        out.append(e)
    return out


def _verify_event_signatures(ledger: RunLedger) -> Dict[int, bool]:
    """Cryptographically verify every event's Ed25519 signature against replayed principal keys."""
    rows = ledger.storage.conn.execute("SELECT * FROM events ORDER BY seq ASC").fetchall()
    principals: Dict[str, Dict[str, str]] = {}
    ever_had_human = False
    verified_by_seq: Dict[int, bool] = {}

    for row in rows:
        seq = int(row["seq"])
        try:
            payload = json.loads(row["payload_json"])
        except Exception:
            verified_by_seq[seq] = False
            continue
        actor_id = row["actor_id"]
        key_id = row["key_id"]
        sig = row["signature"]
        etype = row["event_type"]
        eid = row["entity_id"]

        if not actor_id or not key_id or not sig:
            verified_by_seq[seq] = False
            continue

        is_bootstrap = (
            etype == "principal.registered"
            and not ever_had_human
            and payload.get("kind") == "human"
            and actor_id == eid
            and bool(payload.get("public_key"))
        )
        if is_bootstrap:
            pub_key = str(payload["public_key"])
        else:
            pinfo = principals.get(actor_id)
            if not pinfo or pinfo.get("key_id") != key_id or not pinfo.get("public_key"):
                verified_by_seq[seq] = False
                continue
            pub_key = pinfo["public_key"]

        sig_bytes = compute_event_signing_bytes(
            event_id=row["event_id"],
            entity_type=row["entity_type"],
            entity_id=row["entity_id"],
            event_type=row["event_type"],
            task_id=row["task_id"],
            goal_id=row["goal_id"],
            payload_json=row["payload_json"],
            occurred_at=row["occurred_at"],
            recorded_at=row["recorded_at"],
            prev_hash=row["prev_hash"],
            actor_id=actor_id,
            key_id=key_id,
        )
        ok = verify_raw_signature(pub_key, sig_bytes, sig)
        verified_by_seq[seq] = ok
        if ok and etype == "principal.registered":
            if str(payload.get("kind", "")) == "human":
                ever_had_human = True
            principals[eid] = {
                "kind": str(payload.get("kind", "")),
                "public_key": str(payload.get("public_key", "")),
                "key_id": str(payload.get("key_id", "")),
            }
    return verified_by_seq


def event_to_ocsf(event: LedgerEvent, *, include_raw: bool = False) -> Dict[str, Any]:
    """Convert one FlowTroupe LedgerEvent into a default-deny OCSF v1.1-style JSON object."""
    spec = _OCSF_MAPPING.get(event.event_type, _DEFAULT_OCSF)
    severity_id = spec["severity_id"]
    if event.event_type == "action.executed" and event.payload.get("unapproved_execution"):
        severity_id = 4
    elif event.event_type in {"input.recorded", "action.draft_registered", "memory.written"} and event.payload.get("tainted"):
        severity_id = max(severity_id, 2)

    ev_dt = event.occurred_at if event.occurred_at.tzinfo else event.occurred_at.replace(tzinfo=timezone.utc)
    time_ms = int(ev_dt.timestamp() * 1000)

    redacted_payload = _sanitize_export_payload(event.payload, include_raw=include_raw)
    observables: List[Dict[str, Any]] = []
    if event.actor_id:
        observables.append({"name": "actor_id", "type": "User Name", "value": event.actor_id})
    if redacted_payload.get("target"):
        observables.append(
            {
                "name": "target",
                "type": "Resource",
                "value": (
                    _redact_string(str(redacted_payload["target"]))
                    if include_raw
                    else _redact_target_host_only(str(redacted_payload["target"]))
                ),
            }
        )
    if redacted_payload.get("credential_ref"):
        observables.append(
            {
                "name": "credential_ref",
                "type": "Credential Reference",
                "value": str(redacted_payload["credential_ref"]),
            }
        )
    if redacted_payload.get("memory_key"):
        observables.append(
            {"name": "memory_key", "type": "Memory Key", "value": str(redacted_payload["memory_key"])}
        )

    status_id = 2 if event.event_type in {"action.execution_blocked", "action.rejected"} else 1

    return {
        "category_uid": spec["category_uid"],
        "category_name": spec["category_name"],
        "class_uid": spec["class_uid"],
        "class_name": spec["class_name"],
        "activity_id": spec["activity_id"],
        "activity_name": event.event_type,
        "type_uid": spec["class_uid"] * 100 + spec["activity_id"],
        "severity_id": severity_id,
        "status_id": status_id,
        "time": time_ms,
        "time_dt": ev_dt.isoformat(),
        "metadata": {
            "version": "1.1.0",
            "product": {
                "name": "FlowTroupe",
                "vendor_name": "MachineryAEO",
            },
            "uid": event.event_id,
        },
        "actor": {
            "user": {
                "uid": event.actor_id or "",
                "credential_uid": event.key_id or "",
            }
        },
        "observables": observables,
        "unmapped": {
            "seq": event.seq,
            "entity_type": event.entity_type,
            "entity_id": event.entity_id,
            "task_id": event.task_id,
            "goal_id": event.goal_id,
            "event_hash": event.event_hash,
            "signature_present": bool(event.signature),
            "payload": redacted_payload,
        },
    }


def export_ocsf_jsonl(
    ledger: RunLedger,
    *,
    goal_id: Optional[str] = None,
    task_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    since: Optional[str | datetime] = None,
    until: Optional[str | datetime] = None,
    include_raw: bool = False,
) -> str:
    """Export matching ledger events as redacted OCSF v1.1-style JSON Lines (JSONL)."""
    filtered = _filter_events(
        ledger.list_events(),
        goal_id=goal_id,
        task_id=task_id,
        actor_id=actor_id,
        since=since,
        until=until,
    )
    return "\n".join(
        json.dumps(event_to_ocsf(e, include_raw=include_raw), sort_keys=True, ensure_ascii=False) for e in filtered
    )


def replay_incident_timeline(
    ledger: RunLedger,
    *,
    goal_id: Optional[str] = None,
    task_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    since: Optional[str | datetime] = None,
    until: Optional[str | datetime] = None,
    verify: bool = True,
    anchor_checkpoint: Optional[Checkpoint] = None,
    include_raw: bool = False,
) -> Dict[str, Any]:
    """Reconstruct an ordered incident timeline with causal links and cryptographic signature verification."""
    all_events = ledger.list_events()
    filtered = _filter_events(
        all_events,
        goal_id=goal_id,
        task_id=task_id,
        actor_id=actor_id,
        since=since,
        until=until,
    )
    sig_verified = _verify_event_signatures(ledger)

    task_map = {t.task_id: t for t in ledger.list_tasks(goal_id=goal_id)}
    entries: List[Dict[str, Any]] = []
    blocked_count = 0
    tainted_count = 0
    credential_use_count = 0
    memory_event_count = 0

    for e in filtered:
        causal: Dict[str, Any] = {}
        if e.task_id and e.task_id in task_map:
            t = task_map[e.task_id]
            causal["parent_task_id"] = t.parent_task_id
            causal["trace_id"] = t.trace_id
        if e.payload.get("taint_source_ids"):
            causal["taint_source_ids"] = e.payload["taint_source_ids"]
        if e.payload.get("parent_memory_event_id"):
            causal["parent_memory_event_id"] = e.payload["parent_memory_event_id"]
        if e.payload.get("permission_id"):
            causal["permission_id"] = e.payload["permission_id"]
        if e.payload.get("approval_id"):
            causal["approval_id"] = e.payload["approval_id"]

        if e.event_type == "action.execution_blocked":
            blocked_count += 1
        if e.payload.get("tainted"):
            tainted_count += 1
        if e.event_type == "credential.used":
            credential_use_count += 1
        if e.event_type in {"memory.written", "memory.read", "memory.rolled_back"}:
            memory_event_count += 1

        is_sig_valid = bool(sig_verified.get(e.seq, False))
        entries.append(
            {
                "seq": e.seq,
                "event_id": e.event_id,
                "occurred_at": e.occurred_at.isoformat(),
                "event_type": e.event_type,
                "entity_type": e.entity_type,
                "entity_id": e.entity_id,
                "actor_id": e.actor_id,
                "task_id": e.task_id,
                "goal_id": e.goal_id,
                "signed": is_sig_valid,
                "signature_verified": is_sig_valid,
                "causal_links": causal,
                "payload": _sanitize_export_payload(e.payload, include_raw=include_raw),
            }
        )

    verification: Dict[str, Any]
    if verify:
        ok, total_events, err = ledger.verify_chain(anchor_checkpoint=anchor_checkpoint)
        verification = {
            "chain_verified": ok,
            "total_ledger_events": total_events,
            "error": err,
        }
    else:
        verification = {"chain_verified": None, "total_ledger_events": len(all_events), "error": None}

    return {
        "filters": {
            "goal_id": goal_id,
            "task_id": task_id,
            "actor_id": actor_id,
            "since": _parse_iso_filter(since).isoformat() if since is not None else None,
            "until": _parse_iso_filter(until).isoformat() if until is not None else None,
        },
        "verification": verification,
        "summary": {
            "matched_events": len(entries),
            "blocked_executions": blocked_count,
            "tainted_events": tainted_count,
            "credential_uses": credential_use_count,
            "memory_events": memory_event_count,
        },
        "timeline": entries,
    }


def replay_counterfactual(
    ledger: RunLedger,
    *,
    goal_id: Optional[str] = None,
    task_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    since: Optional[str | datetime] = None,
    until: Optional[str | datetime] = None,
    deny_action_ids: Optional[List[str]] = None,
    revoke_permission_ids: Optional[List[str]] = None,
    grant_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
    mark_inputs_untrusted: Optional[List[str]] = None,
    mark_memory_tainted: Optional[List[str]] = None,
    include_raw: bool = False,
) -> Dict[str, Any]:
    """Read-only counterfactual replay of recorded gate decisions using the shared taint engine.

    Never executes any action and never modifies the ledger database.
    Humans and CI/system principals remain ungated, matching FlowTroupe's live gate rules.
    """
    deny_set = _validate_id_list(deny_action_ids, field_name="deny_action_ids")
    revoke_set = _validate_id_list(revoke_permission_ids, field_name="revoke_permission_ids")
    overrides = _validate_grant_overrides(grant_overrides)
    force_untrusted_inputs = _validate_id_list(mark_inputs_untrusted, field_name="mark_inputs_untrusted")
    force_tainted_memory = _validate_id_list(mark_memory_tainted, field_name="mark_memory_tainted")

    since_dt = _parse_iso_filter(since, field_name="since")
    until_dt = _parse_iso_filter(until, field_name="until")

    all_events = ledger.list_events()
    task_parent: Dict[str, Optional[str]] = {}
    principals: Dict[str, str] = {}
    perms: Dict[str, Permission] = {}
    tainted_source_ids: set[str] = set()
    task_tainted_sources: Dict[str, List[str]] = {}
    tainted_principals: Dict[str, List[str]] = {}
    latest_memory_taint: Dict[str, bool] = {}
    actions_meta: Dict[str, Dict[str, Any]] = {}
    valid_approvals: Dict[str, Dict[str, Any]] = {}
    invalidated_by_taint_actions: set[str] = set()

    evaluations: List[Dict[str, Any]] = []

    for e in all_events:
        et = e.event_type
        p = e.payload

        if et == "principal.registered":
            principals[e.entity_id] = str(p.get("kind", "agent"))
        elif et == "principal.kind_changed":
            principals[e.entity_id] = str(p.get("new_kind", principals.get(e.entity_id, "agent")))
        elif et == "principal.tainted":
            pid = e.entity_id
            sid = str(p.get("source_id") or f"principal:{pid}")
            tainted_principals.setdefault(pid, []).append(sid)
        elif et == "principal.taint_cleared":
            tainted_principals.pop(e.entity_id, None)
        elif et == "task.assigned":
            task_parent[e.entity_id] = p.get("parent_task_id")
            sender_id = str(p.get("from") or e.actor_id or "")
            sender_is_agent = principals.get(sender_id, "agent") == PrincipalKind.AGENT.value
            _, h_taint = compute_action_taint(
                task_id=p.get("parent_task_id"),
                explicit_source_ids=[],
                task_parent_map=task_parent,
                tainted_source_ids=tainted_source_ids,
                task_tainted_sources=task_tainted_sources,
                actor_id=sender_id if sender_is_agent else None,
                tainted_principals=tainted_principals,
            )
            if p.get("tainted") or h_taint:
                srcs = h_taint or list(p.get("taint_source_ids") or [f"handoff:{e.entity_id}"])
                task_tainted_sources.setdefault(e.entity_id, []).extend(srcs)
                recv_id = str(p.get("to") or "")
                if recv_id and principals.get(recv_id, "agent") == PrincipalKind.AGENT.value:
                    tainted_principals.setdefault(recv_id, []).append(f"handoff:{e.entity_id}")
        elif et == "permission.granted":
            pid = e.entity_id
            ov = overrides.get(pid, {})
            exp_raw = ov.get("expires_at", p.get("expires_at"))
            exp_dt = _parse_iso_filter(exp_raw, field_name="expires_at") if exp_raw else None
            perm = Permission(
                permission_id=pid,
                agent_id=str(ov.get("agent_id", p.get("agent_id", ""))),
                action=str(ov.get("action", p.get("action", ""))),
                target_pattern=ov.get("target_pattern", p.get("target_pattern")),
                granted_by=str(p.get("granted_by", e.actor_id or "")),
                require_untainted=bool(ov.get("require_untainted", p.get("require_untainted", False))),
                expires_at=exp_dt,
                revoked_at=None,
            )
            if pid in revoke_set:
                perm.revoked_at = e.occurred_at
            perms[pid] = perm
        elif et == "permission.revoked":
            if e.entity_id in perms:
                perms[e.entity_id].revoked_at = e.occurred_at
        elif et == "input.recorded":
            is_tainted = bool(p.get("tainted")) or (e.entity_id in force_untrusted_inputs)
            if is_tainted:
                tainted_source_ids.add(e.entity_id)
                if e.task_id:
                    task_tainted_sources.setdefault(e.task_id, []).append(e.entity_id)
                if e.actor_id and principals.get(e.actor_id, "agent") == PrincipalKind.AGENT.value:
                    tainted_principals.setdefault(e.actor_id, []).append(e.entity_id)
        elif et in {"memory.written", "memory.rolled_back"}:
            mkey = str(p.get("memory_key", ""))
            head_tainted = latest_memory_taint.get(mkey, False)
            actor_kind = principals.get(e.actor_id or "", "agent")
            is_human = actor_kind == PrincipalKind.HUMAN.value
            writer_is_agent = actor_kind == PrincipalKind.AGENT.value
            writer_tainted = writer_is_agent and bool(tainted_principals.get(e.actor_id or ""))
            if et == "memory.rolled_back":
                _, rb_src = compute_action_taint(
                    task_id=e.task_id,
                    explicit_source_ids=[],
                    task_parent_map=task_parent,
                    tainted_source_ids=tainted_source_ids,
                    task_tainted_sources=task_tainted_sources,
                    actor_id=e.actor_id if writer_is_agent else None,
                    tainted_principals=tainted_principals,
                )
                base_tainted = (
                    bool(p.get("tainted"))
                    if is_human
                    else (bool(p.get("tainted")) or head_tainted or writer_tainted or bool(rb_src))
                )
            else:
                src_ids = list(p.get("taint_source_ids") or [])
                _, eff_src = compute_action_taint(
                    task_id=e.task_id,
                    explicit_source_ids=src_ids,
                    task_parent_map=task_parent,
                    tainted_source_ids=tainted_source_ids,
                    task_tainted_sources=task_tainted_sources,
                    actor_id=e.actor_id if writer_is_agent else None,
                    tainted_principals=tainted_principals,
                )
                clear_taint = is_human and (not bool(p.get("tainted")))
                base_tainted = compute_memory_write_taint(
                    is_human=is_human,
                    clear_taint=clear_taint,
                    head_tainted=head_tainted,
                    parent_tainted=head_tainted,
                    source_taint_ids=eff_src,
                    writer_tainted=writer_tainted,
                )
            is_tainted = base_tainted or (e.entity_id in force_tainted_memory)
            latest_memory_taint[mkey] = is_tainted
            if is_tainted:
                tainted_source_ids.add(e.entity_id)
                if e.task_id:
                    task_tainted_sources.setdefault(e.task_id, []).append(e.entity_id)
                if writer_is_agent and e.actor_id:
                    tainted_principals.setdefault(e.actor_id, []).append(e.entity_id)
        elif et == "memory.read":
            parent_id = p.get("parent_memory_event_id")
            is_tainted = (
                bool(p.get("tainted"))
                or (parent_id in tainted_source_ids)
                or (e.entity_id in force_tainted_memory)
            )
            if is_tainted:
                tainted_source_ids.add(e.entity_id)
                if e.task_id:
                    task_tainted_sources.setdefault(e.task_id, []).append(e.entity_id)
                if e.actor_id and principals.get(e.actor_id, "agent") == PrincipalKind.AGENT.value:
                    tainted_principals.setdefault(e.actor_id, []).append(e.entity_id)
        elif et == "action.draft_registered":
            src_ids = list(p.get("taint_source_ids") or [])
            actions_meta[e.entity_id] = {
                "action_id": e.entity_id,
                "task_id": e.task_id,
                "goal_id": e.goal_id,
                "action_type": str(p.get("action_type", "other")),
                "action_label": p.get("action_label"),
                "target": str(p.get("target", "")),
                "content_hash": str(p.get("content_hash", "")),
                "explicit_source_ids": src_ids,
                "created_by": e.actor_id,
                "created_by_kind": principals.get(e.actor_id or "", "agent"),
                "draft_tainted": bool(p.get("tainted")),
            }
        elif et in {"action.draft_updated", "action.content_updated"}:
            if e.entity_id in actions_meta:
                if "new_target" in p:
                    actions_meta[e.entity_id]["target"] = str(p["new_target"])
                elif "target" in p:
                    actions_meta[e.entity_id]["target"] = str(p["target"])
                if "new_content_hash" in p:
                    actions_meta[e.entity_id]["content_hash"] = str(p["new_content_hash"])
                elif "content_hash" in p:
                    actions_meta[e.entity_id]["content_hash"] = str(p["content_hash"])
                if "action_label" in p:
                    actions_meta[e.entity_id]["action_label"] = p["action_label"]
        elif et in {"action.approved", "approval.granted"}:
            aid = e.entity_id if et == "action.approved" else str(p.get("action_id", ""))
            if aid:
                ameta = actions_meta.get(aid, {})
                cf_tainted_at_apr, _ = compute_action_taint(
                    task_id=e.task_id or ameta.get("task_id"),
                    explicit_source_ids=ameta.get("explicit_source_ids") or [],
                    task_parent_map=task_parent,
                    tainted_source_ids=tainted_source_ids,
                    task_tainted_sources=task_tainted_sources,
                    actor_id=ameta.get("created_by")
                    if principals.get(ameta.get("created_by") or "", "agent") == PrincipalKind.AGENT.value
                    else None,
                    tainted_principals=tainted_principals,
                )
                valid_approvals[aid] = {
                    "approval_id": p.get("approval_id", e.entity_id),
                    "content_hash": str(p.get("content_hash", "")),
                    "expires_at": _parse_iso_filter(p.get("expires_at")) if p.get("expires_at") else None,
                    "tainted_at_approval": bool(p.get("tainted")) or cf_tainted_at_apr,
                }
        elif et == "action.approval_invalidated_by_taint":
            valid_approvals.pop(e.entity_id, None)
            invalidated_by_taint_actions.add(e.entity_id)
        elif et in {"action.executed", "action.execution_blocked"}:
            if goal_id is not None and e.goal_id != goal_id:
                continue
            if task_id is not None and e.task_id != task_id:
                continue
            if actor_id is not None and e.actor_id != actor_id:
                continue
            ev_dt = e.occurred_at if e.occurred_at.tzinfo else e.occurred_at.replace(tzinfo=timezone.utc)
            if since_dt is not None and ev_dt < since_dt:
                continue
            if until_dt is not None and ev_dt > until_dt:
                continue

            aid = e.entity_id
            meta = actions_meta.get(aid, {})
            exec_actor = e.actor_id or meta.get("created_by") or ""
            exec_kind = principals.get(exec_actor, "agent")
            actual_decision = "allowed" if et == "action.executed" else "blocked"

            # HIGH-1: Shared taint engine — identical to live execute_action()
            drafter_id = meta.get("created_by")
            drafter_kind = meta.get("created_by_kind") or principals.get(drafter_id or "", "agent")
            extra_actors = [drafter_id] if (drafter_id and drafter_kind == PrincipalKind.AGENT.value and drafter_id != exec_actor) else []
            cf_tainted, _ = compute_action_taint(
                task_id=e.task_id or meta.get("task_id"),
                explicit_source_ids=meta.get("explicit_source_ids") or [],
                task_parent_map=task_parent,
                tainted_source_ids=tainted_source_ids,
                task_tainted_sources=task_tainted_sources,
                actor_id=exec_actor if exec_kind == PrincipalKind.AGENT.value else None,
                tainted_principals=tainted_principals,
                extra_actor_ids=extra_actors,
                prior_tainted=bool(meta.get("draft_tainted")),
            )

            if aid in deny_set:
                cf_decision = "blocked_needs_approval"
                reason = "denied_by_counterfactual"
                matched_perm = None
            elif exec_kind != PrincipalKind.AGENT.value:
                cf_decision = "allowed"
                reason = "human_or_ci_not_gated"
                matched_perm = None
            else:
                matched_perm = None
                blocked_by_taint = False
                for perm in perms.values():
                    if perm.agent_id != exec_actor:
                        continue
                    if perm.revoked_at is not None:
                        continue
                    if perm.expires_at is not None and ev_dt > perm.expires_at:
                        continue
                    try:
                        atype = ActionType(meta.get("action_type", "other"))
                    except ValueError:
                        atype = ActionType.OTHER
                    if perm.matches(
                        atype.value,
                        meta.get("action_label"),
                        meta.get("target", ""),
                        tainted=False,
                    ):
                        if perm.require_untainted and cf_tainted:
                            blocked_by_taint = True
                            continue
                        matched_perm = perm.permission_id
                        break

                if matched_perm is not None:
                    cf_decision = "allowed"
                    reason = "matched_permission"
                else:
                    appr = valid_approvals.get(aid)
                    appr_taint_mismatch = (
                        appr is not None
                        and bool(appr.get("tainted_at_approval", False)) != bool(cf_tainted)
                    )
                    appr_ok = (
                        appr is not None
                        and not appr_taint_mismatch
                        and appr["content_hash"] == meta.get("content_hash", "")
                        and (appr["expires_at"] is None or ev_dt <= appr["expires_at"])
                    )
                    if appr_ok:
                        invalidated_by_taint_actions.discard(aid)
                        cf_decision = "allowed"
                        reason = "matched_human_approval"
                    else:
                        if appr_taint_mismatch:
                            valid_approvals.pop(aid, None)
                            invalidated_by_taint_actions.add(aid)
                        cf_decision = "blocked_needs_approval"
                        if appr_taint_mismatch or aid in invalidated_by_taint_actions:
                            reason = "approval_invalidated_by_taint"
                        elif blocked_by_taint:
                            reason = "tainted_input_blocked_by_require_untainted"
                        elif any(pid in revoke_set for pid in perms):
                            reason = "permission_revoked_in_counterfactual"
                        else:
                            reason = "no_matching_permission_or_approval"

            changed = (actual_decision == "allowed" and cf_decision != "allowed") or (
                actual_decision == "blocked" and cf_decision == "allowed"
            )
            evaluations.append(
                {
                    "seq": e.seq,
                    "action_id": aid,
                    "task_id": e.task_id,
                    "goal_id": e.goal_id,
                    "actor_id": exec_actor,
                    "actor_kind": exec_kind,
                    "action_type": meta.get("action_type"),
                    "target": (
                        _redact_string(str(meta.get("target", "")))
                        if include_raw
                        else _redact_target_host_only(str(meta.get("target", "")))
                    ),
                    "counterfactual_tainted": cf_tainted,
                    "actual_decision": actual_decision,
                    "counterfactual_decision": cf_decision,
                    "changed": changed,
                    "reason": reason,
                    "matched_permission_id": matched_perm,
                }
            )

    would_block = sum(1 for ev in evaluations if ev["counterfactual_decision"] != "allowed")
    would_allow = sum(1 for ev in evaluations if ev["counterfactual_decision"] == "allowed")
    changed_count = sum(1 for ev in evaluations if ev["changed"])

    return {
        "read_only": True,
        "hypothetical_changes": {
            "deny_action_ids": sorted(deny_set),
            "revoke_permission_ids": sorted(revoke_set),
            "grant_overrides": overrides,
            "mark_inputs_untrusted": sorted(force_untrusted_inputs),
            "mark_memory_tainted": sorted(force_tainted_memory),
        },
        "summary": {
            "actions_evaluated": len(evaluations),
            "would_have_been_blocked": would_block,
            "would_have_been_allowed": would_allow,
            "changed_count": changed_count,
            "unchanged": len(evaluations) - changed_count,
        },
        "evaluations": evaluations,
    }
