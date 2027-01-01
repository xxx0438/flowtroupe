# Copyright (C) 2027 Yizhi Liu.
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
from flowtroupe.storage import compute_event_hash, compute_event_signing_bytes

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
    "permission.template_applied": {
        "category_uid": 3,
        "category_name": "Identity & Access Management",
        "class_uid": 3004,
        "class_name": "Entity Management",
        "activity_id": 3,
        "severity_id": 2,
    },
    "policy.shadow_decision": {
        "category_uid": 2,
        "category_name": "Findings",
        "class_uid": 2001,
        "class_name": "Security Finding",
        "activity_id": 1,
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
        if "revoked" in ov and not isinstance(ov["revoked"], bool):
            raise ValueError(f"grant_overrides[{pid!r}].revoked must be a boolean")
        supported = {"agent_id", "action", "target_pattern", "require_untainted", "expires_at", "revoked"}
        unknown = set(ov) - supported
        if unknown:
            unknown_text = ", ".join(sorted(str(k) for k in unknown))
            supported_text = ", ".join(sorted(supported))
            raise ValueError(
                f"Unsupported grant_overrides[{pid!r}] field(s): {unknown_text}; supported fields: {supported_text}"
            )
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

        recomputed = compute_event_hash(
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
            signature=sig,
        )
        stored_hash = str(row["event_hash"] or "")
        cache = getattr(ledger.storage, "_sig_ok_cache", None)
        if recomputed == stored_hash and cache is not None and cache.get(seq) == (stored_hash, pub_key):
            ok = True
        else:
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
            ok = bool(recomputed == stored_hash and verify_raw_signature(pub_key, sig_bytes, sig))
            if ok:
                if cache is None:
                    cache = {}
                    ledger.storage._sig_ok_cache = cache
                cache[seq] = (stored_hash, pub_key)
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
                "vendor_name": "Yizhi Liu",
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
    """Read-only counterfactual replay driven by an in-memory scratch RunLedger.

    Replays the recorded signed event log into an isolated in-memory scratch RunLedger
    and evaluates every gate decision through the exact same live code path
    (RunLedger.evaluate_action_gate + TaintEngine). Never executes any action
    and never modifies the source ledger database.
    """
    from flowtroupe.ledger import RunLedger as _ScratchRunLedger

    deny_set = _validate_id_list(deny_action_ids, field_name="deny_action_ids")
    revoke_set = _validate_id_list(revoke_permission_ids, field_name="revoke_permission_ids")
    overrides = _validate_grant_overrides(grant_overrides)
    force_untrusted_inputs = _validate_id_list(mark_inputs_untrusted, field_name="mark_inputs_untrusted")
    force_tainted_memory = _validate_id_list(mark_memory_tainted, field_name="mark_memory_tainted")

    since_dt = _parse_iso_filter(since, field_name="since")
    until_dt = _parse_iso_filter(until, field_name="until")

    all_events = ledger.list_events()

    if deny_set or revoke_set or overrides or force_untrusted_inputs or force_tainted_memory:
        known_permissions: set[str] = set()
        known_inputs: set[str] = set()
        known_memory: set[str] = set()
        known_actions: set[str] = set()
        for recorded in all_events:
            if recorded.event_type == "permission.granted":
                known_permissions.add(recorded.entity_id)
            elif recorded.event_type in {"input.recorded", "input.provenance_recorded"}:
                known_inputs.add(recorded.entity_id)
            elif recorded.event_type in {"memory.written", "memory.read", "memory.rolled_back"}:
                known_memory.add(recorded.entity_id)
                recorded_key = recorded.payload.get("memory_key")
                if isinstance(recorded_key, str) and recorded_key:
                    known_memory.add(recorded_key)
            elif recorded.event_type in {"action.draft_registered", "action.drafted"}:
                known_actions.add(recorded.entity_id)
        for field_name, requested, known in (
            ("deny_action_ids", deny_set, known_actions),
            ("revoke_permission_ids", revoke_set, known_permissions),
            ("grant_overrides", set(overrides), known_permissions),
            ("mark_inputs_untrusted", force_untrusted_inputs, known_inputs),
            ("mark_memory_tainted", force_tainted_memory, known_memory),
        ):
            missing = requested - known
            if missing:
                missing_text = ", ".join(sorted(missing))
                raise ValueError(f"Unknown identifier(s) in {field_name}: {missing_text}")
        for override_pid, override in overrides.items():
            if override.get("revoked") is False and override_pid in revoke_set:
                raise ValueError(
                    f"Conflicting hypotheses for permission {override_pid!r}: "
                    "revoked is false and the permission is also in revoke_permission_ids"
                )
    evaluations: List[Dict[str, Any]] = []
    invalidated_by_taint_actions: set[str] = set()
    revoked_in_cf_perms: List[Permission] = []

    scratch = _ScratchRunLedger(":memory:", policy=ledger.policy)
    try:
        conn = scratch.storage.conn
        seq_counter = 0

        def _insert_scratch_event(
            *,
            event_id: str,
            event_type: str,
            entity_type: str,
            entity_id: str,
            actor_id_val: str,
            task_id_val: Optional[str],
            goal_id_val: Optional[str],
            payload_obj: Dict[str, Any],
            created_at_str: str,
        ) -> None:
            nonlocal seq_counter
            seq_counter += 1
            conn.execute(
                """
                INSERT INTO events (
                    seq, event_id, entity_type, entity_id, event_type,
                    task_id, goal_id, payload_json, occurred_at, recorded_at,
                    prev_hash, event_hash, actor_id, key_id, signature
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '')
                """,
                (
                    seq_counter,
                    event_id,
                    entity_type,
                    entity_id,
                    event_type,
                    task_id_val,
                    goal_id_val,
                    json.dumps(payload_obj, sort_keys=True, ensure_ascii=False),
                    created_at_str,
                    created_at_str,
                    "",
                    f"scratch_{seq_counter}",
                    actor_id_val,
                ),
            )

        def _mark_scratch_principal_tainted(pid: str, source_id: str, created_at_str: str) -> None:
            prow = conn.execute(
                "SELECT kind FROM principals WHERE principal_id = ?", (pid,)
            ).fetchone()
            if prow is None or prow["kind"] != PrincipalKind.AGENT.value:
                return
            if not scratch._is_principal_tainted_from_events(pid):
                conn.execute("UPDATE principals SET tainted = 1 WHERE principal_id = ?", (pid,))
                _insert_scratch_event(
                    event_id=f"scr_pt_{seq_counter + 1}",
                    event_type="principal.tainted",
                    entity_type="principal",
                    entity_id=pid,
                    actor_id_val=pid,
                    task_id_val=None,
                    goal_id_val=None,
                    payload_obj={"principal_id": pid, "tainted": True, "source_id": source_id},
                    created_at_str=created_at_str,
                )

        def _principal_kind(pid: str) -> str:
            row = conn.execute(
                "SELECT kind FROM principals WHERE principal_id = ?", (pid,)
            ).fetchone()
            return str(row["kind"]) if row is not None else PrincipalKind.AGENT.value

        for e in all_events:
            et = e.event_type
            p = e.payload
            ts_str = e.occurred_at.isoformat() if isinstance(e.occurred_at, datetime) else str(e.occurred_at)

            if et == "principal.registered":
                conn.execute(
                    """
                    INSERT OR REPLACE INTO principals (
                        principal_id, name, kind, platform, public_key, key_id, metadata_json, tainted, created_at
                    ) VALUES (?, ?, ?, '', '', '', '{}', 0, ?)
                    """,
                    (
                        e.entity_id,
                        str(p.get("name", e.entity_id)),
                        str(p.get("kind", "agent")),
                        ts_str,
                    ),
                )
            elif et == "principal.kind_changed":
                conn.execute(
                    "UPDATE principals SET kind = ? WHERE principal_id = ?",
                    (str(p.get("new_kind", _principal_kind(e.entity_id))), e.entity_id),
                )
            elif et == "principal.tainted":
                _mark_scratch_principal_tainted(
                    e.entity_id, str(p.get("source_id") or f"principal:{e.entity_id}"), ts_str
                )
            elif et == "principal.taint_cleared":
                conn.execute("UPDATE principals SET tainted = 0 WHERE principal_id = ?", (e.entity_id,))
                _insert_scratch_event(
                    event_id=e.event_id,
                    event_type="principal.taint_cleared",
                    entity_type="principal",
                    entity_id=e.entity_id,
                    actor_id_val=e.actor_id,
                    task_id_val=None,
                    goal_id_val=None,
                    payload_obj=dict(p),
                    created_at_str=ts_str,
                )
            elif et == "task.assigned":
                parent_tid = p.get("parent_task_id")
                sender_id = str(p.get("from") or e.actor_id or "")
                sender_kind = _principal_kind(sender_id)
                to_pid = str(p.get("to") or "")
                h_sources = scratch._resolve_taint_sources(
                    [],
                    task_id=parent_tid,
                    goal_id=e.goal_id,
                    actor_id=sender_id if sender_kind == PrincipalKind.AGENT.value else None,
                    prior_tainted=bool(p.get("tainted")),
                )
                h_tainted = bool(p.get("tainted") or h_sources)
                conn.execute(
                    """
                    INSERT OR REPLACE INTO tasks (
                        task_id, goal_id, parent_task_id, from_principal_id, to_principal_id,
                        idempotency_key, title, payload_json, status, trace_id, span_id, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, '{}', 'pending', '', '', ?, ?)
                    """,
                    (
                        e.entity_id,
                        str(e.goal_id or ""),
                        parent_tid,
                        sender_id,
                        to_pid,
                        str(p.get("idempotency_key", e.entity_id)),
                        str(p.get("title", "")),
                        ts_str,
                        ts_str,
                    ),
                )
                task_payload = dict(p)
                task_payload["tainted"] = h_tainted
                task_payload["taint_source_ids"] = list(
                    dict.fromkeys(list(p.get("taint_source_ids") or []) + h_sources)
                )
                _insert_scratch_event(
                    event_id=e.event_id,
                    event_type="task.assigned",
                    entity_type="task",
                    entity_id=e.entity_id,
                    actor_id_val=e.actor_id,
                    task_id_val=e.entity_id,
                    goal_id_val=e.goal_id,
                    payload_obj=task_payload,
                    created_at_str=ts_str,
                )
                if h_tainted and to_pid:
                    _mark_scratch_principal_tainted(to_pid, f"handoff:{e.entity_id}", ts_str)
            elif et == "permission.granted":
                perm_id = e.entity_id
                ov = overrides.get(perm_id, {})
                is_revoked_in_cf = bool(perm_id in revoke_set or ov.get("revoked"))
                revoked_at_val = ts_str if is_revoked_in_cf else None
                exp_val = ov.get("expires_at", p.get("expires_at"))
                if isinstance(exp_val, datetime):
                    exp_val = exp_val.isoformat()
                req_untainted = bool(ov.get("require_untainted", p.get("require_untainted", False)))
                raw_pat = ov.get("target_pattern", p.get("target_pattern"))
                target_pat = None if raw_pat is None else str(raw_pat)
                max_amount = ov.get("max_amount_usd", p.get("max_amount_usd"))
                conn.execute(
                    """
                    INSERT OR REPLACE INTO permissions (
                        permission_id, agent_id, action, target_pattern,
                        granted_by, granted_at, expires_at, revoked_at, revoked_by, require_untainted,
                        max_amount_usd
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                    """,
                    (
                        perm_id,
                        str(ov.get("agent_id", p.get("agent_id", ""))),
                        str(ov.get("action", p.get("action", "other"))),
                        target_pat,
                        str(p.get("granted_by", e.actor_id)),
                        ts_str,
                        exp_val,
                        revoked_at_val,
                        1 if req_untainted else 0,
                        max_amount,
                    ),
                )
                if is_revoked_in_cf:
                    revoked_in_cf_perms.append(
                        Permission(
                            permission_id=perm_id,
                            agent_id=str(ov.get("agent_id", p.get("agent_id", ""))),
                            action=str(ov.get("action", p.get("action", "other"))),
                            target_pattern=target_pat,
                            granted_by=str(p.get("granted_by", e.actor_id)),
                            require_untainted=req_untainted,
                            max_amount_usd=max_amount,
                        )
                    )
            elif et == "permission.revoked":
                if overrides.get(e.entity_id, {}).get("revoked") is not False:
                    conn.execute(
                        "UPDATE permissions SET revoked_at = ? WHERE permission_id = ?",
                        (ts_str, e.entity_id),
                    )
            elif et in {"input.recorded", "input.provenance_recorded"}:
                is_tainted = bool(p.get("tainted")) or (e.entity_id in force_untrusted_inputs)
                src_type = "untrusted" if is_tainted else str(p.get("source_type", "trusted"))
                conn.execute(
                    """
                    INSERT OR REPLACE INTO input_provenance (
                        input_id, task_id, goal_id, source_type, source_label,
                        content_hash, tainted, recorded_by, metadata_json, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?)
                    """,
                    (
                        e.entity_id,
                        e.task_id,
                        e.goal_id,
                        src_type,
                        str(p.get("source_label", "")),
                        str(p.get("content_hash", "")),
                        1 if is_tainted else 0,
                        e.actor_id,
                        ts_str,
                    ),
                )
                if is_tainted:
                    _mark_scratch_principal_tainted(e.actor_id, e.entity_id, ts_str)
            elif et in {"memory.written", "memory.read", "memory.rolled_back"}:
                mkey = str(p.get("memory_key", ""))
                op = {"memory.written": "write", "memory.read": "read", "memory.rolled_back": "rollback"}[et]
                parent_mid = p.get("parent_memory_event_id")
                actor_kind_m = _principal_kind(e.actor_id)
                if op == "read":
                    parent_tainted = False
                    if parent_mid:
                        pr = conn.execute(
                            "SELECT tainted FROM memory_events WHERE memory_event_id = ?",
                            (parent_mid,),
                        ).fetchone()
                        parent_tainted = bool(pr["tainted"]) if pr is not None else False
                    else:
                        pr = conn.execute(
                            "SELECT tainted FROM memory_events WHERE memory_key = ? AND operation IN ('write', 'rollback') ORDER BY rowid DESC LIMIT 1",
                            (mkey,),
                        ).fetchone()
                        parent_tainted = bool(pr["tainted"]) if pr is not None else False
                    is_tainted = bool(
                        p.get("tainted")
                        or parent_tainted
                        or (e.entity_id in force_tainted_memory)
                        or (mkey in force_tainted_memory)
                    )
                else:
                    head_row = conn.execute(
                        "SELECT tainted FROM memory_events WHERE memory_key = ? AND operation IN ('write', 'rollback') ORDER BY rowid DESC LIMIT 1",
                        (mkey,),
                    ).fetchone()
                    head_tainted = bool(head_row["tainted"]) if head_row is not None else False
                    if actor_kind_m == PrincipalKind.HUMAN.value:
                        is_tainted = bool(
                            p.get("tainted")
                            or (e.entity_id in force_tainted_memory)
                            or (mkey in force_tainted_memory)
                        )
                    else:
                        m_sources = scratch._resolve_taint_sources(
                            [],
                            task_id=e.task_id,
                            goal_id=e.goal_id,
                            actor_id=e.actor_id if actor_kind_m == PrincipalKind.AGENT.value else None,
                            prior_tainted=bool(p.get("tainted") or head_tainted),
                        )
                        is_tainted = bool(
                            p.get("tainted")
                            or head_tainted
                            or m_sources
                            or (e.entity_id in force_tainted_memory)
                            or (mkey in force_tainted_memory)
                        )
                conn.execute(
                    """
                    INSERT OR REPLACE INTO memory_events (
                        memory_event_id, memory_key, operation, task_id, goal_id,
                        principal_id, content_hash, parent_memory_event_id,
                        tainted, metadata_json, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?)
                    """,
                    (
                        e.entity_id,
                        mkey,
                        op,
                        e.task_id,
                        e.goal_id,
                        e.actor_id,
                        str(p.get("content_hash", "")),
                        parent_mid,
                        1 if is_tainted else 0,
                        ts_str,
                    ),
                )
                if is_tainted:
                    _mark_scratch_principal_tainted(e.actor_id, e.entity_id, ts_str)
            elif et in {"action.draft_registered", "action.drafted"}:
                drafter_id = str(p.get("created_by") or e.actor_id)
                drafter_kind = str(p.get("created_by_kind") or _principal_kind(drafter_id))
                explicit_ids = list(p.get("taint_source_ids") or [])
                d_sources = scratch._resolve_taint_sources(
                    explicit_ids,
                    task_id=e.task_id,
                    goal_id=e.goal_id,
                    actor_id=drafter_id if drafter_kind == PrincipalKind.AGENT.value else None,
                    prior_tainted=bool(p.get("tainted")),
                )
                d_tainted = bool(p.get("tainted") or d_sources)
                conn.execute(
                    """
                    INSERT OR REPLACE INTO actions (
                        action_id, task_id, goal_id, action_type, action_label,
                        target, content_json, content_hash, status,
                        created_by, created_by_kind, tainted, taint_source_ids_json,
                        unapproved_execution, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, '{}', ?, 'draft', ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        e.entity_id,
                        str(e.task_id or ""),
                        str(e.goal_id or ""),
                        str(p.get("action_type", "other")),
                        p.get("action_label"),
                        str(p.get("target", "")),
                        str(p.get("content_hash", "")),
                        drafter_id,
                        drafter_kind,
                        1 if d_tainted else 0,
                        json.dumps(d_sources, ensure_ascii=False),
                        ts_str,
                        ts_str,
                    ),
                )
            elif et == "action.content_updated":
                existing = scratch.get_action(e.entity_id)
                if existing is not None:
                    upd_kind = _principal_kind(e.actor_id)
                    u_sources = scratch._resolve_taint_sources(
                        list(dict.fromkeys(list(existing.taint_source_ids) + list(p.get("taint_source_ids") or []))),
                        task_id=existing.task_id,
                        goal_id=existing.goal_id,
                        actor_id=e.actor_id if upd_kind == PrincipalKind.AGENT.value else None,
                        extra_actor_ids=(
                            [existing.created_by]
                            if existing.created_by_kind == PrincipalKind.AGENT.value
                            else None
                        ),
                        prior_tainted=bool(existing.tainted or p.get("tainted")),
                    )
                    u_tainted = bool(existing.tainted or p.get("tainted") or u_sources)
                    conn.execute(
                        """
                        UPDATE actions
                        SET target = ?, content_hash = ?, status = ?, tainted = ?, taint_source_ids_json = ?, updated_at = ?
                        WHERE action_id = ?
                        """,
                        (
                            str(p.get("new_target", existing.target)),
                            str(p.get("new_content_hash", existing.content_hash)),
                            str(p.get("status", existing.status.value)),
                            1 if u_tainted else 0,
                            json.dumps(u_sources, ensure_ascii=False),
                            ts_str,
                            e.entity_id,
                        ),
                    )
                if p.get("approval_invalidated"):
                    conn.execute(
                        "UPDATE approvals SET invalidated = 1 WHERE action_id = ?",
                        (e.entity_id,),
                    )
            elif et == "action.approved":
                invalidated_by_taint_actions.discard(e.entity_id)
                apr_id = str(p.get("approval_id") or f"apr_{seq_counter + 1}")
                existing = scratch.get_action(e.entity_id)
                c_hash = str(p.get("content_hash") or (existing.content_hash if existing else ""))
                tgt = str(p.get("target") or (existing.target if existing else ""))
                conn.execute(
                    """
                    INSERT OR REPLACE INTO approvals (
                        approval_id, action_id, content_hash, approver_id, approver_kind,
                        decision, reason, decided_at, expires_at, tainted_at_approval, invalidated
                    ) VALUES (?, ?, ?, ?, 'human', 'approved', '', ?, ?, ?, 0)
                    """,
                    (
                        apr_id,
                        e.entity_id,
                        c_hash,
                        str(p.get("approver_id", e.actor_id)),
                        ts_str,
                        p.get("expires_at"),
                        1 if (p.get("tainted_at_approval") if "tainted_at_approval" in p else p.get("tainted")) else 0,
                    ),
                )
            elif et == "action.rejected":
                conn.execute(
                    "UPDATE approvals SET invalidated = 1 WHERE action_id = ?",
                    (e.entity_id,),
                )
            elif et == "action.approval_invalidated_by_taint":
                invalidated_by_taint_actions.add(e.entity_id)
                conn.execute(
                    "UPDATE approvals SET invalidated = 1 WHERE action_id = ?",
                    (e.entity_id,),
                )
            elif et in {"action.executed", "action.execution_blocked"}:
                if goal_id is not None and e.goal_id != goal_id:
                    continue
                if task_id is not None and e.task_id != task_id:
                    continue
                if actor_id is not None and e.actor_id != actor_id:
                    continue
                ev_dt = e.occurred_at if isinstance(e.occurred_at, datetime) else datetime.fromisoformat(str(e.occurred_at))
                if ev_dt.tzinfo is None:
                    ev_dt = ev_dt.replace(tzinfo=timezone.utc)
                if since_dt is not None and ev_dt < since_dt:
                    continue
                if until_dt is not None and ev_dt > until_dt:
                    continue

                aid = e.entity_id
                act = scratch.get_action(aid)
                if act is None:
                    continue
                exec_actor = e.actor_id
                exec_kind = _principal_kind(exec_actor)

                gate = scratch.evaluate_action_gate(
                    act, actor_id=exec_actor, actor_kind=exec_kind, now=ev_dt
                )
                cf_tainted = bool(gate["effective_tainted"])
                cf_sources = list(gate["effective_taint_sources"])
                matched_perm = gate["permission"].permission_id if gate["permission"] is not None else None

                if aid in deny_set:
                    cf_decision = "blocked_needs_approval"
                    reason = "denied_by_counterfactual"
                    matched_perm = None
                elif gate["gate_decision"] == "not_gated_non_agent_actor":
                    cf_decision = "allowed"
                    reason = "human_or_ci_not_gated"
                elif gate["gate_decision"] == "allowed_by_permission":
                    cf_decision = "allowed"
                    reason = "matched_permission"
                elif gate["gate_decision"] == "allowed_by_human_approval":
                    cf_decision = "allowed"
                    reason = "matched_human_approval"
                elif gate["gate_decision"] == "approval_invalidated_by_taint" or aid in invalidated_by_taint_actions:
                    cf_decision = "blocked_needs_approval"
                    reason = "approval_invalidated_by_taint"
                elif gate["blocked_by_taint"]:
                    cf_decision = "blocked_needs_approval"
                    reason = "tainted_input_blocked_by_require_untainted"
                else:
                    cf_decision = "blocked_needs_approval"
                    if any(
                        rp.agent_id == exec_actor
                        and rp.matches(act.action_type.value, act.action_label, act.target, tainted=cf_tainted)
                        for rp in revoked_in_cf_perms
                    ):
                        reason = "permission_revoked_in_counterfactual"
                    else:
                        reason = "no_matching_permission_or_approval"

                actual_decision = "allowed" if et == "action.executed" else "blocked_needs_approval"
                changed = cf_decision != actual_decision
                evaluations.append(
                    {
                        "seq": e.seq,
                        "action_id": aid,
                        "task_id": e.task_id,
                        "goal_id": e.goal_id,
                        "actor_id": exec_actor,
                        "actor_kind": exec_kind,
                        "action_type": act.action_type.value,
                        "target": (
                            _redact_string(act.target)
                            if include_raw
                            else _redact_target_host_only(act.target)
                        ),
                        "counterfactual_tainted": cf_tainted,
                        "actual_decision": actual_decision,
                        "counterfactual_decision": cf_decision,
                        "changed": changed,
                        "reason": reason,
                        "matched_permission_id": matched_perm,
                    }
                )
    finally:
        scratch.close()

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
