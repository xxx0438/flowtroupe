# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Export a versioned offline audit package from a live FlowTroupe ledger.

The package is a directory of JSON files plus a hash manifest. It is meant to
be verified later by ``flowtroupe-verify`` or ``tools/flowtroupe_audit_verify.py``
without a running server or the ledger database.

The package contains ledger facts the database already holds: signed events
(including ``payload_json`` as stored), public-key history reconstructed from
those events, checkpoints, approval records with content hashes, and action
metadata with content hashes. Raw action payloads are omitted unless the
operator passes ``include_action_content=True``. Private keys, console
password hashes, session tokens, and encrypted console keys are never exported.

``exported_at`` is an application timestamp. It is not independently trusted.
With ``timestamping`` configured, the package also carries RFC 3161 tokens: one
per timestamped checkpoint, and one over ``package_sha256``.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from flowtroupe.errors import LedgerIntegrityError, TimestampUnavailableError
from flowtroupe.ledger import RunLedger
from flowtroupe_verify import (
    FORMAT_ID,
    FORMAT_VERSION,
    REQUIRED_FILES,
    canonical_json_bytes,
    sha256_bytes,
    sha256_file,
)

PACKAGE_FILES = REQUIRED_FILES


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _refuse_symlink(path: Path) -> None:
    if path.exists() and path.is_symlink():
        raise ValueError("Refusing to write an audit package through a symlink: " + str(path))


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def _event_export_row(row: Any) -> Dict[str, Any]:
    return {
        "seq": int(row["seq"]),
        "event_id": row["event_id"],
        "entity_type": row["entity_type"],
        "entity_id": row["entity_id"],
        "event_type": row["event_type"],
        "task_id": row["task_id"],
        "goal_id": row["goal_id"],
        "payload_json": row["payload_json"],
        "occurred_at": row["occurred_at"],
        "recorded_at": row["recorded_at"],
        "prev_hash": row["prev_hash"],
        "event_hash": row["event_hash"],
        "actor_id": row["actor_id"],
        "key_id": row["key_id"],
        "signature": row["signature"],
        "timestamp_class": {
            "occurred_at": "signed_application",
            "recorded_at": "signed_application",
        },
    }


def public_key_history_from_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Rebuild public-key history from signed principal.registered events."""
    history: Dict[str, Dict[str, Any]] = {}
    for event in events:
        payload = json.loads(event["payload_json"])
        if event["event_type"] == "principal.registered":
            history[event["entity_id"]] = {
                "principal_id": event["entity_id"],
                "public_key": payload.get("public_key"),
                "key_id": payload.get("key_id"),
                "kind": payload.get("kind"),
                "registered_seq": event["seq"],
                "source_event_id": event["event_id"],
            }
        elif event["event_type"] == "principal.kind_changed" and event["entity_id"] in history:
            history[event["entity_id"]]["kind"] = payload.get("new_kind")
            history[event["entity_id"]]["kind_changed_seq"] = event["seq"]
    return [history[key] for key in sorted(history)]


def export_audit_package(
    ledger: RunLedger,
    out_dir: str | Path,
    *,
    include_action_content: bool = False,
) -> Dict[str, Any]:
    """Write a flowtroupe-audit-v1 package. Fails closed if the live chain does not verify.

    Also fails closed, leaving no package behind, when a trusted timestamp is
    required and cannot be obtained.
    """
    ok, event_count, err = ledger.verify_chain()
    if not ok:
        raise LedgerIntegrityError(
            "Audit export halted (fail-closed): ledger verification failed — " + str(err)
        )

    dest = Path(out_dir)
    _refuse_symlink(dest)
    dest.mkdir(parents=True, exist_ok=True)
    _refuse_symlink(dest)

    rows = ledger.storage.conn.execute("SELECT * FROM events ORDER BY seq ASC").fetchall()
    events = [_event_export_row(row) for row in rows]
    events_path = dest / "events.jsonl"
    with events_path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")

    keys = public_key_history_from_events(events)
    _write_json(dest / "public_keys.json", {"format": FORMAT_ID, "keys": keys})

    checkpoints = [cp.model_dump(mode="json") for cp in ledger.list_checkpoints()]
    timestamps = ledger.storage.list_checkpoint_timestamps()
    for checkpoint in checkpoints:
        checkpoint["timestamp_class"] = {"created_at": "signed_application"}
        if checkpoint["checkpoint_id"] in timestamps:
            checkpoint["independent_timestamp"] = timestamps[checkpoint["checkpoint_id"]]
    _write_json(dest / "checkpoints.json", {"format": FORMAT_ID, "checkpoints": checkpoints})

    approvals = []
    for approval in ledger.list_approvals():
        approvals.append(
            {
                "approval_id": approval.approval_id,
                "action_id": approval.action_id,
                "content_hash": approval.content_hash,
                "approver_id": approval.approver_id,
                "approver_kind": approval.approver_kind.value,
                "decision": approval.decision.value,
                "reason": approval.reason,
                "decided_at": approval.decided_at.isoformat(),
                "expires_at": approval.expires_at.isoformat() if approval.expires_at else None,
                "tainted_at_approval": approval.tainted_at_approval,
                "invalidated": approval.invalidated,
                "timestamp_class": {"decided_at": "signed_application"},
            }
        )
    _write_json(dest / "approvals.json", {"format": FORMAT_ID, "approvals": approvals})

    actions = []
    for action in ledger.list_actions():
        item: Dict[str, Any] = {
            "action_id": action.action_id,
            "task_id": action.task_id,
            "goal_id": action.goal_id,
            "action_type": action.action_type.value,
            "target": action.target,
            "content_hash": action.content_hash,
            "status": action.status.value,
            "created_by": action.created_by,
        }
        if include_action_content:
            item["content"] = action.content
        actions.append(item)
    _write_json(
        dest / "actions.json",
        {
            "format": FORMAT_ID,
            "include_action_content": include_action_content,
            "actions": actions,
        },
    )

    head_seq, count, head_hash = ledger.storage.get_head()
    files = {}
    for name in PACKAGE_FILES:
        path = dest / name
        files[name] = {"sha256": sha256_file(path), "bytes": path.stat().st_size}
    declared = {name: meta["sha256"] for name, meta in files.items()}
    package_sha256 = sha256_bytes(canonical_json_bytes(declared))
    timestamp = None
    if ledger.timestamp_client is not None:
        try:
            timestamp = ledger.timestamp_client.stamp("audit_package", package_sha256)
        except TimestampUnavailableError:
            for name in (*PACKAGE_FILES, "manifest.json"):
                (dest / name).unlink(missing_ok=True)
            raise
    exported_at = _utc_now_iso()
    manifest = {
        "format": FORMAT_ID,
        "format_version": FORMAT_VERSION,
        "exported_at": exported_at,
        "timestamps": {
            "exported_at": {
                "value": exported_at,
                "class": "application",
                "trusted": False,
            }
        },
        "ledger_head": {
            "head_seq": head_seq,
            "event_count": count,
            "head_hash": head_hash,
        },
        "include_action_content": include_action_content,
        "contents": {
            "events": "Signed hash-chained events, including payload_json as stored on the ledger.",
            "public_keys": "Public-key history reconstructed from principal.registered events. No private keys.",
            "checkpoints": "Human-signed checkpoints stored in the ledger.",
            "approvals": "Approval records bound to content hashes.",
            "actions": (
                "Action metadata and content hashes"
                + ("; raw action content included by operator request." if include_action_content else "; raw action content omitted.")
            ),
        },
        "omitted": [
            "private keys",
            "console password hashes",
            "session and API tokens",
            "encrypted console signing keys",
            "notification webhook secrets",
        ],
        "files": files,
        "package_sha256": package_sha256,
        "event_count": event_count,
    }
    if timestamp is not None:
        manifest["contents"]["independent_timestamp"] = "RFC 3161 token over package_sha256."
        manifest["independent_timestamp"] = timestamp
    _write_json(dest / "manifest.json", manifest)
    return manifest
