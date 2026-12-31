# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""SIEM OCSF-style JSONL export and incident timeline replay for FlowTroupe."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional

if TYPE_CHECKING:
    from flowtroupe.auth import Checkpoint
    from flowtroupe.ledger import RunLedger
    from flowtroupe.models import LedgerEvent


# OCSF v1.1 category / class mapping for FlowTroupe event families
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
}

_DEFAULT_OCSF: Dict[str, Any] = {
    "category_uid": 6,
    "category_name": "Application Activity",
    "class_uid": 6003,
    "class_name": "API Activity",
    "activity_id": 99,
    "severity_id": 1,
}


def _parse_iso_filter(value: Optional[str | datetime]) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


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


def event_to_ocsf(event: LedgerEvent) -> Dict[str, Any]:
    """Convert one FlowTroupe LedgerEvent into an OCSF v1.1-style JSON object."""
    spec = _OCSF_MAPPING.get(event.event_type, _DEFAULT_OCSF)
    severity_id = spec["severity_id"]
    if event.event_type == "action.executed" and event.payload.get("unapproved_execution"):
        severity_id = 4
    elif event.event_type in {"input.recorded", "action.draft_registered", "memory.written"} and event.payload.get("tainted"):
        severity_id = max(severity_id, 2)

    ev_dt = event.occurred_at if event.occurred_at.tzinfo else event.occurred_at.replace(tzinfo=timezone.utc)
    time_ms = int(ev_dt.timestamp() * 1000)

    observables: List[Dict[str, Any]] = []
    if event.actor_id:
        observables.append({"name": "actor_id", "type": "User Name", "value": event.actor_id})
    if event.payload.get("target"):
        observables.append({"name": "target", "type": "Resource", "value": str(event.payload["target"])})
    if event.payload.get("credential_ref"):
        observables.append(
            {"name": "credential_ref", "type": "Credential Reference", "value": str(event.payload["credential_ref"])}
        )
    if event.payload.get("memory_key"):
        observables.append({"name": "memory_key", "type": "Memory Key", "value": str(event.payload["memory_key"])})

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
            "payload": event.payload,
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
) -> str:
    """Export matching ledger events as OCSF v1.1-style JSON Lines (JSONL)."""
    filtered = _filter_events(
        ledger.list_events(),
        goal_id=goal_id,
        task_id=task_id,
        actor_id=actor_id,
        since=since,
        until=until,
    )
    return "\n".join(
        json.dumps(event_to_ocsf(e), sort_keys=True, ensure_ascii=False) for e in filtered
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
) -> Dict[str, Any]:
    """Reconstruct an ordered incident timeline with causal links and verification status."""
    all_events = ledger.list_events()
    filtered = _filter_events(
        all_events,
        goal_id=goal_id,
        task_id=task_id,
        actor_id=actor_id,
        since=since,
        until=until,
    )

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
        if e.event_type in {"memory.written", "memory.read"}:
            memory_event_count += 1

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
                "signed": bool(e.signature),
                "causal_links": causal,
                "payload": e.payload,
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
