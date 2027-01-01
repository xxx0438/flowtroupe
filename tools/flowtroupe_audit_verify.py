# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

# Reference single-file verifier for auditors.
# This file is intentionally self-contained: Python 3.11+ stdlib + cryptography.
# Keep it equivalent to flowtroupe_verify.py. Run:
#   python3 tools/flowtroupe_audit_verify.py ./audit-package --json
"""Standalone FlowTroupe audit-package verifier.

This module is intentionally independent of the FlowTroupe application, ledger
database, and console. Runtime dependencies: Python 3.11+ standard library and
``cryptography`` (Ed25519). An auditor can also run the equivalent single-file
reference verifier at ``tools/flowtroupe_audit_verify.py``.

Application timestamps in a package are never treated as independently trusted
time. Signed timestamps prove only that a signer asserted that time.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

FORMAT_ID = "flowtroupe-audit-v1"
FORMAT_VERSION = 1
GENESIS_HASH = "sha256:" + ("0" * 64)
ED25519_PREFIX = "ed25519:"
REQUIRED_FILES = (
    "events.jsonl",
    "public_keys.json",
    "checkpoints.json",
    "approvals.json",
    "actions.json",
)
ACTION_TYPES = frozenset(
    {"email", "post", "comment", "dm", "ticket", "webhook", "api_write", "other"}
)
ALL_REGISTERED_KINDS = frozenset({"human", "agent", "ci", "automation", "system"})
EVENT_ALLOWED_SIGNER_KINDS: Dict[str, frozenset[str]] = {
    "principal.registered": frozenset({"human"}),
    "principal.kind_changed": frozenset({"human"}),
    "permission.granted": frozenset({"human"}),
    "permission.revoked": frozenset({"human"}),
    "permission.template_applied": frozenset({"human"}),
    "action.approved": frozenset({"human"}),
    "action.rejected": frozenset({"human"}),
    "checkpoint.created": frozenset({"human"}),
    "principal.taint_cleared": frozenset({"human"}),
    "goal.created": ALL_REGISTERED_KINDS,
    "goal.budget_set": ALL_REGISTERED_KINDS,
    "task.assigned": ALL_REGISTERED_KINDS,
    "task.in_progress": ALL_REGISTERED_KINDS,
    "task.waiting": ALL_REGISTERED_KINDS,
    "task.completed": ALL_REGISTERED_KINDS,
    "task.failed": ALL_REGISTERED_KINDS,
    "task.cancelled": ALL_REGISTERED_KINDS,
    "task.status_changed": ALL_REGISTERED_KINDS,
    "handoff.deduplicated": ALL_REGISTERED_KINDS,
    "action.draft_registered": ALL_REGISTERED_KINDS,
    "action.draft_updated": ALL_REGISTERED_KINDS,
    "action.content_updated": ALL_REGISTERED_KINDS,
    "action.status_updated": ALL_REGISTERED_KINDS,
    "budget.updated": frozenset({"human"}),
    "action.approval_requested": ALL_REGISTERED_KINDS,
    "action.approval_invalidated_by_taint": ALL_REGISTERED_KINDS,
    "action.execution_blocked": ALL_REGISTERED_KINDS,
    "action.executed": ALL_REGISTERED_KINDS,
    "action.cancelled": ALL_REGISTERED_KINDS,
    "action.failed": ALL_REGISTERED_KINDS,
    "decision.attached": ALL_REGISTERED_KINDS,
    "execution.imported": ALL_REGISTERED_KINDS,
    "outcome.recorded": ALL_REGISTERED_KINDS,
    "cost.recorded": ALL_REGISTERED_KINDS,
    "metrics.recorded": ALL_REGISTERED_KINDS,
    "input.recorded": ALL_REGISTERED_KINDS,
    "credential.used": ALL_REGISTERED_KINDS,
    "memory.written": ALL_REGISTERED_KINDS,
    "memory.read": ALL_REGISTERED_KINDS,
    "memory.rolled_back": ALL_REGISTERED_KINDS,
    "principal.tainted": ALL_REGISTERED_KINDS,
    "ledger.tamper_detected": ALL_REGISTERED_KINDS,
    "user.created": frozenset({"human"}),
    "user.disabled": frozenset({"human"}),
    "user.enabled": frozenset({"human"}),
    "user.role_changed": frozenset({"human"}),
    "user.password_reset": frozenset({"human"}),
    "user.login_succeeded": frozenset({"human"}),
    "user.token_created": frozenset({"human"}),
    "user.token_revoked": frozenset({"human"}),
    "notification.sent": frozenset({"human", "system", "automation", "ci"}),
    "notification.failed": frozenset({"human", "system", "automation", "ci"}),
    "notification.escalated": frozenset({"human", "system", "automation", "ci"}),
    "policy.timeout_denied": frozenset({"human", "system", "automation", "ci"}),
    "policy.auto_approved": frozenset({"human", "system", "automation", "ci"}),
    "policy.shadow_decision": ALL_REGISTERED_KINDS,
    "handoff": ALL_REGISTERED_KINDS,
    "step.recorded": ALL_REGISTERED_KINDS,
    "coverage.item_registered": frozenset({"human"}),
    "coverage.class_asserted": frozenset({"human"}),
    "coverage.known_ungoverned": frozenset({"human"}),
    "coverage.adapter_reported": ALL_REGISTERED_KINDS,
    "coverage.bypass_observed": ALL_REGISTERED_KINDS,
    "provenance.node_recorded": ALL_REGISTERED_KINDS,
    "provenance.edge_recorded": ALL_REGISTERED_KINDS,
    "provenance.batch_recorded": ALL_REGISTERED_KINDS,
}


def canonical_json_bytes(data: Any) -> bytes:
    return json.dumps(
        data, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def parse_public_key(public_key_str: str) -> Ed25519PublicKey:
    if not isinstance(public_key_str, str) or not public_key_str.startswith(ED25519_PREFIX):
        raise ValueError("Invalid Ed25519 public key format (expected 'ed25519:<base64>')")
    raw = base64.b64decode(public_key_str[len(ED25519_PREFIX) :], validate=True)
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be 32 raw bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def compute_key_id(public_key_str: str) -> str:
    raw = parse_public_key(public_key_str).public_bytes(Encoding.Raw, PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def verify_raw_signature(public_key_str: str, message: bytes, signature: str) -> bool:
    if not isinstance(signature, str) or not signature.startswith(ED25519_PREFIX):
        return False
    try:
        raw_sig = base64.b64decode(signature[len(ED25519_PREFIX) :], validate=True)
        parse_public_key(public_key_str).verify(raw_sig, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def compute_event_signing_bytes(event: Mapping[str, Any]) -> bytes:
    return canonical_json_bytes(
        {
            "v": 1,
            "event_id": event["event_id"],
            "entity_type": event["entity_type"],
            "entity_id": event["entity_id"],
            "event_type": event["event_type"],
            "task_id": event.get("task_id"),
            "goal_id": event.get("goal_id"),
            "payload_json": event["payload_json"],
            "occurred_at": event["occurred_at"],
            "recorded_at": event["recorded_at"],
            "prev_hash": event["prev_hash"],
            "actor_id": event.get("actor_id"),
            "key_id": event.get("key_id"),
        }
    )


def compute_event_hash(event: Mapping[str, Any]) -> str:
    body: Dict[str, Any] = {
        "event_id": event["event_id"],
        "entity_type": event["entity_type"],
        "entity_id": event["entity_id"],
        "event_type": event["event_type"],
        "task_id": event.get("task_id"),
        "goal_id": event.get("goal_id"),
        "payload_json": event["payload_json"],
        "occurred_at": event["occurred_at"],
        "recorded_at": event["recorded_at"],
        "prev_hash": event["prev_hash"],
    }
    actor_id = event.get("actor_id")
    key_id = event.get("key_id")
    signature = event.get("signature")
    if actor_id is not None or key_id is not None or signature is not None:
        body["actor_id"] = actor_id
        body["key_id"] = key_id
        body["signature"] = signature
    return sha256_bytes(canonical_json_bytes(body))


def _canonicalize_for_hash(value: Any) -> Any:
    if value is None:
        return ["null"]
    if isinstance(value, bool):
        return ["bool", value]
    if isinstance(value, int):
        return ["int", value]
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("Non-finite float is not allowed in canonical content hash")
        return ["float", repr(value)]
    if isinstance(value, str):
        return ["str", value]
    if isinstance(value, tuple):
        return ["tuple", [_canonicalize_for_hash(v) for v in value]]
    if isinstance(value, list):
        return ["list", [_canonicalize_for_hash(v) for v in value]]
    if isinstance(value, dict):
        items = []
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("Canonical content hash requires string dict keys")
            items.append((key, _canonicalize_for_hash(item)))
        items.sort(key=lambda kv: kv[0])
        return ["dict", items]
    raise TypeError("Unsupported type for canonical content hash: " + type(value).__name__)


def compute_content_hash(content: Any) -> str:
    tagged = _canonicalize_for_hash(content)
    canonical = json.dumps(tagged, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return sha256_bytes(canonical)


def compute_action_hash(action_type: str, target: str, content: Any) -> str:
    if action_type not in ACTION_TYPES:
        raise ValueError("Unknown action_type: " + repr(action_type))
    return compute_content_hash(
        {"v": 1, "action_type": action_type, "target": target, "content": content}
    )


def checkpoint_signing_payload(checkpoint: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "v": 1,
        "checkpoint_id": checkpoint["checkpoint_id"],
        "head_seq": checkpoint["head_seq"],
        "event_count": checkpoint["event_count"],
        "head_hash": checkpoint["head_hash"],
        "created_at": checkpoint["created_at"],
        "signer_id": checkpoint["signer_id"],
        "key_id": checkpoint["key_id"],
    }


class Finding:
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message

    def as_dict(self) -> Dict[str, str]:
        return {"code": self.code, "message": self.message}


def _is_regular_file(path: Path) -> bool:
    return path.exists() and not path.is_symlink() and path.is_file()


def _unsafe_package_name(name: str) -> bool:
    if not name or name in {".", ".."}:
        return True
    if "/" in name or "\\" in name or name != Path(name).name:
        return True
    return False


def _load_json(path: Path) -> Any:
    if path.is_symlink():
        raise OSError("Refusing to follow a symlink package file: " + path.name)
    return json.loads(path.read_text(encoding="utf-8"))


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    if path.is_symlink():
        raise OSError("Refusing to follow a symlink package file: " + path.name)
    rows: List[Dict[str, Any]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        item = json.loads(line)
        if not isinstance(item, dict):
            raise ValueError(f"{path.name}:{lineno} is not a JSON object")
        rows.append(item)
    return rows


def _fail(findings: List[Finding], code: str, message: str) -> None:
    findings.append(Finding(code, message))


def verify_manifest(package_dir: Path, findings: List[Finding]) -> Optional[Dict[str, Any]]:
    manifest_path = package_dir / "manifest.json"
    if manifest_path.is_symlink():
        _fail(findings, "manifest_invalid", "manifest.json must be a regular file, not a symlink")
        return None
    if not _is_regular_file(manifest_path):
        _fail(findings, "manifest_missing", "manifest.json is missing")
        return None
    try:
        manifest = _load_json(manifest_path)
    except (OSError, json.JSONDecodeError) as exc:
        _fail(findings, "manifest_invalid", "manifest.json could not be parsed: " + str(exc))
        return None
    if not isinstance(manifest, dict):
        _fail(findings, "manifest_invalid", "manifest.json must be a JSON object")
        return None
    if manifest.get("format") != FORMAT_ID or int(manifest.get("format_version") or 0) != FORMAT_VERSION:
        _fail(
            findings,
            "unsupported_format",
            "Package format must be flowtroupe-audit-v1 version 1",
        )
    files = manifest.get("files")
    if not isinstance(files, dict):
        _fail(findings, "manifest_invalid", "manifest.files must be an object of filename -> hash")
        return manifest
    for name in files:
        if _unsafe_package_name(str(name)) or str(name) not in REQUIRED_FILES:
            _fail(
                findings,
                "manifest_invalid",
                "manifest.files contains an unexpected or unsafe name: " + repr(name),
            )
    for name in REQUIRED_FILES:
        if name not in files:
            _fail(findings, "manifest_invalid", "manifest.files is missing " + name)
            continue
        path = package_dir / name
        if path.is_symlink():
            _fail(findings, "file_missing", name + " must be a regular file, not a symlink")
            continue
        if not _is_regular_file(path):
            _fail(findings, "file_missing", name + " is missing from the package")
            continue
        expected = files[name]
        expected_hash = expected.get("sha256") if isinstance(expected, dict) else expected
        actual = sha256_file(path)
        if actual != expected_hash:
            _fail(
                findings,
                "manifest_mismatch",
                name + " hash mismatch: expected " + str(expected_hash) + ", found " + actual,
            )
        if isinstance(expected, dict) and "bytes" in expected:
            try:
                declared_bytes = int(expected["bytes"])
            except (TypeError, ValueError):
                _fail(findings, "manifest_invalid", name + " bytes field is not an integer")
            else:
                actual_bytes = path.stat().st_size
                if declared_bytes != actual_bytes:
                    _fail(
                        findings,
                        "manifest_mismatch",
                        name + " size mismatch: expected " + str(declared_bytes)
                        + " bytes, found " + str(actual_bytes),
                    )
    declared = {
        name: (
            meta.get("sha256") if isinstance(meta, dict) else meta
        )
        for name, meta in files.items()
    }
    package_hash = sha256_bytes(canonical_json_bytes(declared))
    if manifest.get("package_sha256") != package_hash:
        _fail(
            findings,
            "manifest_mismatch",
            "package_sha256 does not match the declared file hashes",
        )
    return manifest


def _replay_principals(events: Sequence[Mapping[str, Any]]) -> Dict[str, Dict[str, str]]:
    principals: Dict[str, Dict[str, str]] = {}
    for event in events:
        payload = json.loads(event["payload_json"])
        etype = event["event_type"]
        eid = event["entity_id"]
        if etype == "principal.registered":
            principals[eid] = {
                "kind": str(payload.get("kind", "")),
                "public_key": str(payload.get("public_key", "")),
                "key_id": str(payload.get("key_id", "")),
            }
        elif etype == "principal.kind_changed" and eid in principals:
            principals[eid]["kind"] = str(payload.get("new_kind", ""))
    return principals


def verify_events(
    events: Sequence[Mapping[str, Any]],
    public_keys: Sequence[Mapping[str, Any]],
    findings: List[Finding],
) -> Tuple[Dict[int, str], Dict[str, Dict[str, str]]]:
    seq_to_hash: Dict[int, str] = {}
    seen_ids: Dict[str, int] = {}
    seen_seq: Dict[int, int] = {}
    expected_prev = GENESIS_HASH
    principals: Dict[str, Dict[str, str]] = {}
    ever_had_human = False

    for index, event in enumerate(events):
        try:
            seq = int(event["seq"])
        except (KeyError, TypeError, ValueError):
            _fail(findings, "modified_event", "Event at index " + str(index) + " has no integer seq")
            continue
        event_id = str(event.get("event_id") or "")
        if event_id in seen_ids:
            _fail(
                findings,
                "duplicate_event",
                "Duplicate event_id " + event_id + " at seq " + str(seq),
            )
        seen_ids[event_id] = seq
        if seq in seen_seq:
            _fail(findings, "duplicate_event", "Duplicate seq " + str(seq))
        seen_seq[seq] = index
        expected_seq = index + 1
        if seq != expected_seq:
            if seq < expected_seq:
                _fail(
                    findings,
                    "reordered_event",
                    "Event seq " + str(seq) + " is out of order; expected " + str(expected_seq),
                )
            else:
                _fail(
                    findings,
                    "missing_event",
                    "Missing event seq " + str(expected_seq) + "; next present seq is " + str(seq),
                )
        if event.get("prev_hash") != expected_prev:
            _fail(
                findings,
                "reordered_event" if seq != expected_seq else "modified_event",
                "Chain break at seq=" + str(seq) + ": prev_hash mismatch",
            )
        try:
            recomputed = compute_event_hash(event)
        except (KeyError, TypeError, ValueError) as exc:
            _fail(findings, "modified_event", "Event seq=" + str(seq) + " hash could not be recomputed: " + str(exc))
            continue
        if recomputed != event.get("event_hash"):
            _fail(
                findings,
                "modified_event",
                "Tampered event at seq=" + str(seq) + " (" + event_id + "): event_hash mismatch",
            )
        actor_id = event.get("actor_id")
        key_id = event.get("key_id")
        signature = event.get("signature")
        if not actor_id or not key_id or not signature:
            _fail(
                findings,
                "signature_failure",
                "Unsigned event at seq=" + str(seq) + " (" + event_id + ")",
            )
            expected_prev = str(event.get("event_hash") or expected_prev)
            seq_to_hash[seq] = str(event.get("event_hash") or "")
            continue
        try:
            payload = json.loads(event["payload_json"])
        except (KeyError, json.JSONDecodeError, TypeError):
            _fail(findings, "modified_event", "Event seq=" + str(seq) + " payload_json is not valid JSON")
            expected_prev = str(event.get("event_hash") or expected_prev)
            seq_to_hash[seq] = str(event.get("event_hash") or "")
            continue
        etype = str(event.get("event_type") or "")
        eid = str(event.get("entity_id") or "")
        is_bootstrap_human = (
            etype == "principal.registered"
            and not ever_had_human
            and payload.get("kind") == "human"
            and actor_id == eid
            and bool(payload.get("public_key"))
        )
        if is_bootstrap_human:
            pub_key = str(payload["public_key"])
            actor_kind = "human"
        else:
            signer_info = principals.get(str(actor_id))
            if not signer_info or not signer_info.get("public_key"):
                _fail(
                    findings,
                    "signature_failure",
                    "Event seq=" + str(seq) + " signed by unregistered principal " + repr(actor_id),
                )
                expected_prev = str(event.get("event_hash") or expected_prev)
                seq_to_hash[seq] = str(event.get("event_hash") or "")
                continue
            pub_key = signer_info["public_key"]
            actor_kind = signer_info["kind"]
            if key_id != signer_info.get("key_id"):
                _fail(
                    findings,
                    "signature_failure",
                    "Event seq=" + str(seq) + " key_id mismatch for principal " + repr(actor_id),
                )
        allowed = EVENT_ALLOWED_SIGNER_KINDS.get(etype)
        if allowed is None:
            _fail(
                findings,
                "modified_event",
                "Undeclared event type at seq=" + str(seq) + ": " + repr(etype),
            )
        elif actor_kind not in allowed:
            _fail(
                findings,
                "signature_failure",
                "Unauthorized signer at seq=" + str(seq) + ": event " + repr(etype)
                + " requires " + str(sorted(allowed)) + ", got " + repr(actor_kind),
            )
        if not verify_raw_signature(pub_key, compute_event_signing_bytes(event), str(signature)):
            _fail(
                findings,
                "signature_failure",
                "Invalid Ed25519 signature at seq=" + str(seq) + " for actor " + repr(actor_id),
            )
        if etype == "principal.registered":
            if str(payload.get("kind", "")) == "human":
                ever_had_human = True
            principals[eid] = {
                "kind": str(payload.get("kind", "")),
                "public_key": str(payload.get("public_key", "")),
                "key_id": str(payload.get("key_id", "")),
            }
        elif etype == "principal.kind_changed" and eid in principals:
            principals[eid]["kind"] = str(payload.get("new_kind", ""))
        seq_to_hash[seq] = str(event.get("event_hash") or "")
        expected_prev = str(event.get("event_hash") or expected_prev)

    exported = {
        (str(row.get("principal_id")), str(row.get("public_key")), str(row.get("key_id")), str(row.get("kind")))
        for row in public_keys
    }
    replayed = {
        (pid, info["public_key"], info["key_id"], info["kind"])
        for pid, info in principals.items()
    }
    if exported != replayed:
        _fail(
            findings,
            "key_history_mismatch",
            "public_keys.json does not match principal history replayed from events",
        )
    return seq_to_hash, principals


def verify_checkpoint(
    checkpoint: Mapping[str, Any],
    *,
    principals: Mapping[str, Mapping[str, str]],
    seq_to_hash: Mapping[int, str],
    event_count: int,
    findings: List[Finding],
    source: str,
) -> None:
    checkpoint_id = str(checkpoint.get("checkpoint_id") or "")
    signer_id = str(checkpoint.get("signer_id") or "")
    signer = principals.get(signer_id)
    if not signer or not signer.get("public_key"):
        _fail(findings, "checkpoint_signer", source + " checkpoint " + checkpoint_id + ": unknown signer " + repr(signer_id))
        return
    if signer.get("kind") != "human":
        _fail(
            findings,
            "checkpoint_signer",
            source + " checkpoint " + checkpoint_id + ": signer kind is " + repr(signer.get("kind")) + ", expected 'human'",
        )
        return
    if checkpoint.get("key_id") != signer.get("key_id"):
        _fail(
            findings,
            "checkpoint_signer",
            source + " checkpoint " + checkpoint_id + ": key_id does not match signer public-key history",
        )
    if not verify_raw_signature(
        signer["public_key"],
        canonical_json_bytes(checkpoint_signing_payload(checkpoint)),
        str(checkpoint.get("signature") or ""),
    ):
        _fail(
            findings,
            "signature_failure",
            source + " checkpoint " + checkpoint_id + ": invalid Ed25519 signature",
        )
        return
    try:
        head_seq = int(checkpoint["head_seq"])
        required_count = int(checkpoint["event_count"])
    except (KeyError, TypeError, ValueError):
        _fail(findings, "checkpoint_mismatch", source + " checkpoint " + checkpoint_id + " has invalid head fields")
        return
    if event_count < required_count or (head_seq and head_seq not in seq_to_hash):
        code = "rollback" if source == "anchored" else "truncation"
        _fail(
            findings,
            code,
            source + " checkpoint " + checkpoint_id + " requires head_seq="
            + str(head_seq) + " event_count=" + str(required_count)
            + "; package has " + str(event_count) + " events",
        )
        return
    if head_seq == 0:
        if checkpoint.get("head_hash") != GENESIS_HASH:
            _fail(findings, "checkpoint_mismatch", source + " checkpoint " + checkpoint_id + ": genesis head_hash mismatch")
        return
    actual = seq_to_hash.get(head_seq)
    if actual != checkpoint.get("head_hash"):
        _fail(
            findings,
            "checkpoint_mismatch",
            source + " checkpoint " + checkpoint_id + " mismatch at seq=" + str(head_seq)
            + ": expected " + str(checkpoint.get("head_hash")) + ", found " + str(actual),
        )


def verify_approvals(
    approvals: Sequence[Mapping[str, Any]],
    actions: Sequence[Mapping[str, Any]],
    events: Sequence[Mapping[str, Any]],
    findings: List[Finding],
) -> None:
    actions_by_id = {str(row.get("action_id")): row for row in actions}
    approval_events: Dict[str, Mapping[str, Any]] = {}
    for event in events:
        if event.get("event_type") in {"action.approved", "action.rejected"}:
            try:
                payload = json.loads(event["payload_json"])
            except (KeyError, json.JSONDecodeError, TypeError):
                continue
            approval_id = str(payload.get("approval_id") or "")
            if approval_id:
                approval_events[approval_id] = payload
    for action in actions:
        action_id = str(action.get("action_id") or "")
        content_hash = str(action.get("content_hash") or "")
        if not action_id or not content_hash:
            _fail(findings, "approval_hash_mismatch", "Action record is missing action_id or content_hash")
            continue
        if "content" in action:
            try:
                recomputed = compute_action_hash(
                    str(action.get("action_type") or ""),
                    str(action.get("target") or ""),
                    action.get("content"),
                )
            except (TypeError, ValueError) as exc:
                _fail(findings, "approval_hash_mismatch", "Action " + action_id + " content hash could not be recomputed: " + str(exc))
                continue
            if recomputed != content_hash:
                _fail(
                    findings,
                    "approval_hash_mismatch",
                    "Action " + action_id + " content does not match content_hash",
                )
    for approval in approvals:
        approval_id = str(approval.get("approval_id") or "")
        action_id = str(approval.get("action_id") or "")
        content_hash = str(approval.get("content_hash") or "")
        action = actions_by_id.get(action_id)
        if action is None:
            _fail(findings, "approval_hash_mismatch", "Approval " + approval_id + " refers to missing action " + action_id)
            continue
        if content_hash != str(action.get("content_hash") or ""):
            _fail(
                findings,
                "approval_hash_mismatch",
                "Approval " + approval_id + " content_hash does not match action " + action_id,
            )
        event_payload = approval_events.get(approval_id)
        if event_payload is None:
            _fail(
                findings,
                "approval_hash_mismatch",
                "Approval " + approval_id + " has no matching signed approval event",
            )
        elif str(event_payload.get("content_hash") or "") != content_hash:
            _fail(
                findings,
                "approval_hash_mismatch",
                "Approval " + approval_id + " content_hash does not match the signed approval event",
            )
    listed_approvals = {str(row.get("approval_id") or "") for row in approvals}
    for approval_id in approval_events:
        if approval_id not in listed_approvals:
            _fail(
                findings,
                "approval_hash_mismatch",
                "Signed approval event " + approval_id + " is missing from approvals.json",
            )
    drafted_actions = {
        str(event.get("entity_id") or "")
        for event in events
        if event.get("event_type") == "action.draft_registered" and event.get("entity_id")
    }
    for action_id in drafted_actions:
        if action_id not in actions_by_id:
            _fail(
                findings,
                "approval_hash_mismatch",
                "Signed action " + action_id + " is missing from actions.json",
            )


def timestamp_notes(manifest: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    exported = None
    if manifest:
        stamps = manifest.get("timestamps") or {}
        exported = stamps.get("exported_at") if isinstance(stamps, dict) else None
    return {
        "application": "Package exported_at and any unlabeled clock values are application timestamps. They are not independently trusted.",
        "signed": "Event occurred_at/recorded_at and checkpoint created_at are signed application timestamps: a signer asserted that time.",
        "independent": "No RFC 3161 or other independent timestamp is present in audit package v1.",
        "exported_at": exported,
        "trusted_time": False,
    }


def verify_package(
    package_dir: str | Path,
    *,
    anchor_checkpoint: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    findings: List[Finding] = []
    root = Path(package_dir)
    if root.is_symlink():
        _fail(findings, "package_invalid", "Audit package directory must not be a symlink: " + str(root))
        return _report(findings, None, 0)
    if not root.is_dir():
        _fail(findings, "package_missing", "Audit package directory does not exist: " + str(root))
        return _report(findings, None, 0)
    allowed_names = set(REQUIRED_FILES) | {"manifest.json"}
    try:
        children = list(root.iterdir())
    except OSError as exc:
        _fail(findings, "package_invalid", "Audit package directory could not be listed: " + str(exc))
        return _report(findings, None, 0)
    for child in children:
        if child.name not in allowed_names:
            _fail(
                findings,
                "package_invalid",
                "Audit package contains an unexpected file: " + child.name,
            )
        elif child.is_symlink() or not child.is_file():
            _fail(
                findings,
                "file_missing",
                child.name + " must be a regular file, not a symlink or directory",
            )
    manifest = verify_manifest(root, findings)
    events: List[Dict[str, Any]] = []
    public_keys: List[Dict[str, Any]] = []
    checkpoints: List[Dict[str, Any]] = []
    approvals: List[Dict[str, Any]] = []
    actions: List[Dict[str, Any]] = []
    try:
        if _is_regular_file(root / "events.jsonl"):
            events = _load_jsonl(root / "events.jsonl")
        if _is_regular_file(root / "public_keys.json"):
            loaded = _load_json(root / "public_keys.json")
            public_keys = list(loaded["keys"] if isinstance(loaded, dict) else loaded)
        if _is_regular_file(root / "checkpoints.json"):
            loaded_cp = _load_json(root / "checkpoints.json")
            checkpoints = list(loaded_cp["checkpoints"] if isinstance(loaded_cp, dict) else loaded_cp)
        if _is_regular_file(root / "approvals.json"):
            loaded_ap = _load_json(root / "approvals.json")
            approvals = list(loaded_ap["approvals"] if isinstance(loaded_ap, dict) else loaded_ap)
        if _is_regular_file(root / "actions.json"):
            loaded_ac = _load_json(root / "actions.json")
            actions = list(loaded_ac["actions"] if isinstance(loaded_ac, dict) else loaded_ac)
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        _fail(findings, "package_invalid", "Package files could not be parsed: " + str(exc))
        return _report(findings, manifest, len(events))

    seq_to_hash, principals = verify_events(events, public_keys, findings)
    for checkpoint in checkpoints:
        verify_checkpoint(
            checkpoint,
            principals=principals,
            seq_to_hash=seq_to_hash,
            event_count=len(events),
            findings=findings,
            source="package",
        )
    if anchor_checkpoint is not None:
        verify_checkpoint(
            anchor_checkpoint,
            principals=principals,
            seq_to_hash=seq_to_hash,
            event_count=len(events),
            findings=findings,
            source="anchored",
        )
        try:
            anchor_count = int(anchor_checkpoint.get("event_count") or 0)
        except (TypeError, ValueError):
            anchor_count = 0
        if len(events) < anchor_count:
            # Distinct from local package truncation: the supplied independent
            # anchor is ahead of this package.
            if not any(f.code == "rollback" for f in findings):
                _fail(
                    findings,
                    "rollback",
                    "Package is behind the anchored checkpoint (rollback or incomplete export)",
                )
    verify_approvals(approvals, actions, events, findings)
    if manifest and manifest.get("ledger_head"):
        head = manifest["ledger_head"]
        if int(head.get("event_count") or 0) != len(events):
            _fail(
                findings,
                "missing_event" if len(events) < int(head.get("event_count") or 0) else "modified_event",
                "manifest.ledger_head event_count does not match events.jsonl",
            )
        if events:
            last = events[-1]
            if int(head.get("head_seq") or 0) != int(last.get("seq") or 0) or head.get("head_hash") != last.get("event_hash"):
                _fail(findings, "modified_event", "manifest.ledger_head does not match the last event")
        elif int(head.get("head_seq") or 0) != 0:
            _fail(findings, "missing_event", "manifest.ledger_head claims events but events.jsonl is empty")
    return _report(findings, manifest, len(events))


def _report(findings: Sequence[Finding], manifest: Optional[Mapping[str, Any]], event_count: int) -> Dict[str, Any]:
    codes = [item.code for item in findings]
    primary = codes[0] if codes else "ok"
    return {
        "ok": not findings,
        "code": primary if findings else "ok",
        "event_count": event_count,
        "findings": [item.as_dict() for item in findings],
        "format": FORMAT_ID,
        "timestamps": timestamp_notes(manifest),
        "error": None if not findings else findings[0].message,
    }


def format_human_report(report: Mapping[str, Any]) -> str:
    lines = [
        "FlowTroupe audit package verification",
        "format: " + str(report.get("format")),
        "result: " + ("PASS" if report.get("ok") else "FAIL"),
        "code: " + str(report.get("code")),
        "event_count: " + str(report.get("event_count")),
        "timestamps: application clocks are not independently trusted; signed times are signer assertions only.",
    ]
    stamps = report.get("timestamps") or {}
    if isinstance(stamps, dict):
        lines.append("independent_timestamp: " + str(stamps.get("independent")))
    findings = report.get("findings") or []
    if findings:
        lines.append("findings:")
        for item in findings:
            lines.append("  - [" + str(item.get("code")) + "] " + str(item.get("message")))
    else:
        lines.append("findings: none")
    return "\n".join(lines) + "\n"


def load_anchor(path: Optional[str]) -> Optional[Dict[str, Any]]:
    if not path:
        return None
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and "checkpoint" in data and isinstance(data["checkpoint"], dict):
        return data["checkpoint"]
    if not isinstance(data, dict):
        raise ValueError("Anchor checkpoint must be a JSON object")
    return data


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="flowtroupe-verify",
        description="Verify a FlowTroupe audit package without a running server or database.",
    )
    parser.add_argument("package", help="Path to an exported flowtroupe-audit-v1 directory")
    parser.add_argument("--anchor", default=None, help="Optional anchored checkpoint JSON file")
    parser.add_argument("--json", action="store_true", help="Emit the machine-readable JSON report")
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        anchor = load_anchor(args.anchor)
        report = verify_package(args.package, anchor_checkpoint=anchor)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        report = {
            "ok": False,
            "code": "package_invalid",
            "event_count": 0,
            "findings": [{"code": "package_invalid", "message": str(exc)}],
            "format": FORMAT_ID,
            "timestamps": timestamp_notes(None),
            "error": str(exc),
        }
    sys.stdout.write(format_human_report(report))
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
