# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: Apache-2.0

# Reference single-file verifier for auditors.
# This file is intentionally self-contained: Python 3.11+ stdlib + cryptography.
# asn1crypto is needed only to check RFC 3161 timestamps (--tsa-ca).
# Keep it equivalent to flowtroupe_verify.py. Run:
#   python3 tools/flowtroupe_audit_verify.py ./audit-package --json
"""Standalone FlowTroupe audit-package verifier.

This module is intentionally independent of the FlowTroupe application, ledger
database, and console. Runtime dependencies: Python 3.11+ standard library and
``cryptography`` (Ed25519). Checking RFC 3161 timestamps also needs
``asn1crypto`` and ``cryptography`` 49 or later. Both are loaded only when the
auditor supplies trusted TSA certificates. An auditor can also run the
equivalent single-file reference verifier at ``tools/flowtroupe_audit_verify.py``.

Application timestamps in a package are never treated as independently trusted
time. Signed timestamps prove only that a signer asserted that time. The only
independently attested time is the genTime of an RFC 3161 token that verifies
against a TSA certificate the auditor chose to trust.

Revocation of the TSA certificate is not assumed. ``--tsa-crl`` checks a CRL
the auditor already has. ``--fetch-revocation`` may fetch a CRL or OCSP
response. ``--require-revocation-check`` fails closed when that status cannot
be determined. An optional Ed25519 signature over the manifest is checked with
``--manifest-pubkey``. ``--require-signed-manifest`` fails closed when the
signature is missing or does not verify.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

import cryptography
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
from cryptography.x509.oid import ExtendedKeyUsageOID

FORMAT_ID = "flowtroupe-audit-v1"
FORMAT_VERSION = 1
TIMESTAMP_FORMAT_ID = "flowtroupe-rfc3161-v1"
TIMESTAMP_FORMAT_VERSION = 1
EVENT_BATCH_FORMAT_ID = "flowtroupe-event-batch-v1"
EVENT_BATCH_FORMAT_VERSION = 1
EVENT_BATCH_FILE = "event_batches.json"
EVENT_TIMESTAMP_FILE = "event_timestamps.json"
EVENT_TIMESTAMP_FORMAT_ID = "flowtroupe-event-timestamp-v1"
OPTIONAL_PACKAGE_FILES = (EVENT_BATCH_FILE, EVENT_TIMESTAMP_FILE)
MANIFEST_SIGNATURE_FORMAT = "flowtroupe-manifest-sig-v1"
MANIFEST_SIGNATURE_VERSION = 1
MAX_REVOCATION_BYTES = 1024 * 1024
MAX_OCSP_BYTES = 64 * 1024
MAX_TIMESTAMP_TOKEN_BYTES = 64 * 1024
MAX_TIMESTAMP_CERTIFICATES = 16
MAX_TIMESTAMP_CHAIN_DEPTH = 5
# Older releases can hang while building a path from a hostile certificate bag (CVE-2026-69249).
MIN_TIMESTAMP_CRYPTOGRAPHY = 49
# SHA-1 is excluded: a chosen-prefix collision would let a holder of one genuine
# token swap in signed content with an earlier genTime.
TIMESTAMP_HASHES = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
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


class TimestampError(ValueError):
    """An RFC 3161 token was not accepted. ``code`` is a stable finding code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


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
        if _unsafe_package_name(str(name)) or str(name) not in set(REQUIRED_FILES) | set(OPTIONAL_PACKAGE_FILES):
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
    for name in OPTIONAL_PACKAGE_FILES:
        present = _is_regular_file(package_dir / name)
        if present and name not in files:
            _fail(findings, "manifest_invalid", "manifest.files is missing optional file " + name)
            continue
        if name in files and not present:
            _fail(findings, "file_missing", name + " is listed in the manifest but missing from the package")
            continue
        if not present:
            continue
        expected = files[name]
        expected_hash = expected.get("sha256") if isinstance(expected, dict) else expected
        actual_hash = sha256_file(package_dir / name)
        if actual_hash != expected_hash:
            _fail(
                findings,
                "manifest_mismatch",
                name + " hash mismatch: expected " + str(expected_hash) + ", found " + actual_hash,
            )
        if isinstance(expected, dict) and "bytes" in expected:
            try:
                declared_bytes = int(expected["bytes"])
            except (TypeError, ValueError):
                _fail(findings, "manifest_invalid", name + " bytes field is not an integer")
            else:
                if declared_bytes != (package_dir / name).stat().st_size:
                    _fail(
                        findings,
                        "manifest_mismatch",
                        name + " size mismatch: expected " + str(declared_bytes)
                        + " bytes, found " + str((package_dir / name).stat().st_size),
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


def _sha256_raw(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _event_hash_bytes(event_hash: str) -> bytes:
    text = str(event_hash)
    if not text.startswith("sha256:") or len(text) != 71:
        raise ValueError("event hash must be sha256: followed by 64 hex characters")
    return bytes.fromhex(text[7:])


def merkle_leaf_hash(event_hash: str) -> bytes:
    """RFC 6962-style leaf: SHA-256(0x00 || event hash bytes)."""
    return _sha256_raw(b"\x00" + _event_hash_bytes(event_hash))


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 6962-style node: SHA-256(0x01 || left || right)."""
    return _sha256_raw(b"\x01" + left + right)


def merkle_root_and_proofs(event_hashes: Sequence[str]) -> Tuple[str, List[List[Dict[str, str]]]]:
    """Return the Merkle root and one inclusion proof per leaf, in leaf order.

    An unpaired node is promoted unchanged. A proof step names the sibling side
    and the sibling hash as ``sha256:`` plus hex.
    """
    if not event_hashes:
        raise ValueError("an event batch needs at least one event hash")
    level = [merkle_leaf_hash(item) for item in event_hashes]
    proofs: List[List[Dict[str, str]]] = [[] for _ in event_hashes]
    positions = list(range(len(event_hashes)))
    while len(level) > 1:
        for leaf_index, position in enumerate(positions):
            if position % 2 == 0 and position + 1 < len(level):
                proofs[leaf_index].append(
                    {"side": "right", "hash": "sha256:" + level[position + 1].hex()}
                )
            elif position % 2 == 1:
                proofs[leaf_index].append(
                    {"side": "left", "hash": "sha256:" + level[position - 1].hex()}
                )
        nxt: List[bytes] = []
        for start in range(0, len(level), 2):
            if start + 1 == len(level):
                nxt.append(level[start])
            else:
                nxt.append(merkle_node_hash(level[start], level[start + 1]))
        positions = [position // 2 for position in positions]
        level = nxt
    return "sha256:" + level[0].hex(), proofs


def merkle_root_from_proof(event_hash: str, proof: Sequence[Mapping[str, Any]]) -> str:
    """Recompute a Merkle root from one event hash and its inclusion proof."""
    current = merkle_leaf_hash(event_hash)
    if not isinstance(proof, list):
        raise ValueError("inclusion proof must be a list")
    for step in proof:
        if not isinstance(step, dict) or step.get("side") not in {"left", "right"}:
            raise ValueError("inclusion proof step must name side left or right")
        sibling = _event_hash_bytes(str(step.get("hash") or ""))
        if step["side"] == "left":
            current = merkle_node_hash(sibling, current)
        else:
            current = merkle_node_hash(current, sibling)
    return "sha256:" + current.hex()


def build_event_batch(
    events: Sequence[Mapping[str, Any]],
    *,
    first_seq: int,
    last_seq: int,
    timestamp: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Build one event-batch record. ``events`` must be the contiguous seq range."""
    selected = [event for event in events if first_seq <= int(event["seq"]) <= last_seq]
    if [int(event["seq"]) for event in selected] != list(range(first_seq, last_seq + 1)):
        raise ValueError("event batch range is not a contiguous sequence")
    leaves = [{"seq": int(event["seq"]), "event_hash": str(event["event_hash"])} for event in selected]
    root, proofs = merkle_root_and_proofs([leaf["event_hash"] for leaf in leaves])
    record: Dict[str, Any] = {
        "format": EVENT_BATCH_FORMAT_ID,
        "format_version": EVENT_BATCH_FORMAT_VERSION,
        "first_seq": first_seq,
        "last_seq": last_seq,
        "event_count": len(leaves),
        "merkle_root": root,
        "leaves": leaves,
        "proofs": {str(leaf["seq"]): proof for leaf, proof in zip(leaves, proofs)},
    }
    if timestamp is not None:
        record["independent_timestamp"] = dict(timestamp)
    return record


def checkpoint_timestamp_digest(checkpoint: Mapping[str, Any]) -> str:
    """Digest that a checkpoint's RFC 3161 token covers.

    The Ed25519 signature is included, so the token also shows that the signature
    existed by genTime. A signing key stolen later cannot backdate a checkpoint.
    """
    return sha256_bytes(
        canonical_json_bytes(
            {**checkpoint_signing_payload(checkpoint), "signature": checkpoint["signature"]}
        )
    )


def load_trust_anchors(path: str | Path) -> List[x509.Certificate]:
    """Load trusted TSA certificates from a PEM file. Every certificate is a trust anchor."""
    try:
        return x509.load_pem_x509_certificates(Path(path).read_bytes())
    except ValueError as exc:
        raise ValueError("No usable PEM certificate in the trusted TSA file: " + str(path)) from exc


def timestamp_token_bytes(record: Any, *, subject: str, digest: str) -> bytes:
    """Return the DER token from a stored record. Its other fields are unauthenticated hints."""
    if (
        not isinstance(record, dict)
        or record.get("format") != TIMESTAMP_FORMAT_ID
        or record.get("format_version") != TIMESTAMP_FORMAT_VERSION
    ):
        raise TimestampError("timestamp_invalid", "timestamp record is not " + TIMESTAMP_FORMAT_ID + " version 1")
    if record.get("subject") != subject or record.get("digest") != digest:
        raise TimestampError("timestamp_mismatch", "timestamp record was issued for different data")
    try:
        return base64.b64decode(record["token"], validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise TimestampError("timestamp_invalid", "timestamp record has no base64 token") from exc


def require_timestamp_support() -> None:
    """Raise TimestampError when the optional RFC 3161 dependencies are missing or too old."""
    try:
        import asn1crypto.tsp  # noqa: F401
    except ImportError as exc:
        raise TimestampError(
            "timestamp_unsupported", "checking RFC 3161 timestamps needs the asn1crypto package"
        ) from exc
    if int(cryptography.__version__.split(".")[0]) < MIN_TIMESTAMP_CRYPTOGRAPHY:
        raise TimestampError(
            "timestamp_unsupported",
            "checking RFC 3161 timestamps needs cryptography "
            + str(MIN_TIMESTAMP_CRYPTOGRAPHY)
            + " or later, found "
            + cryptography.__version__,
        )


def verify_timestamp_token(
    token: bytes,
    digest: str,
    trust_anchors: Sequence[x509.Certificate],
    *,
    nonce: Optional[int] = None,
    crls: Optional[Sequence[Any]] = None,
    fetch_revocation: bool = False,
    require_revocation_check: bool = False,
    require_anchor_crl: bool = False,
    revocation_fetcher: Optional[Any] = None,
) -> Dict[str, Any]:
    """Verify a DER RFC 3161 TimeStampToken over ``digest`` and return what it attests.

    Trust anchors are mandatory and nothing is returned until every check has
    passed, so no caller can read a time from an untrusted token. Revocation is
    checked only when the caller supplies CRLs, asks for a fetch, or requires a
    revocation check. Raises TimestampError.
    """
    require_timestamp_support()
    if len(token) > MAX_TIMESTAMP_TOKEN_BYTES:
        raise TimestampError("timestamp_invalid", "token is larger than " + str(MAX_TIMESTAMP_TOKEN_BYTES) + " bytes")
    try:
        info, signer, intermediates = _open_timestamp_token(token, trust_anchors)
        gen_time = _timestamp_gen_time(info)
        imprint = info["message_imprint"]
        covers = imprint["hash_algorithm"]["algorithm"].native + ":" + imprint["hashed_message"].native.hex()
        token_nonce = info["nonce"].native
        facts = {
            "gen_time": gen_time.isoformat().replace("+00:00", "Z"),
            "accuracy_seconds": _timestamp_accuracy(info),
            "tsa": signer.subject.rfc4514_string(),
            "policy": info["policy"].dotted,
            "serial_number": str(info["serial_number"].native),
        }
    except TimestampError:
        raise
    except InvalidSignature as exc:
        raise TimestampError("timestamp_invalid", "token signature does not verify") from exc
    except Exception as exc:
        # asn1crypto parses lazily, so malformed input can raise almost anything above.
        raise TimestampError("timestamp_invalid", "token is malformed (" + type(exc).__name__ + ")") from exc
    if covers != digest:
        raise TimestampError("timestamp_mismatch", "token is genuine but covers different data")
    if nonce is not None and token_nonce != nonce:
        raise TimestampError("timestamp_invalid", "token does not answer this request (nonce mismatch)")
    _require_trusted_tsa(signer, intermediates, trust_anchors, gen_time)
    facts["revocation"] = check_tsa_revocation(
        signer,
        intermediates,
        trust_anchors,
        gen_time,
        crls=crls,
        fetch=fetch_revocation,
        required=require_revocation_check,
        fetcher=revocation_fetcher,
        require_anchor_crl=require_anchor_crl,
    )
    return facts


def _open_timestamp_token(
    token: bytes, trust_anchors: Sequence[x509.Certificate]
) -> Tuple[Any, x509.Certificate, List[x509.Certificate]]:
    """Check the CMS signature and return (TSTInfo, signer, other embedded certificates).

    This shows only that the signer's key signed the content. Whether the signer
    is trusted is decided separately, from the same certificate object.
    """
    from asn1crypto import cms, tsp
    from asn1crypto import x509 as asn1_x509

    content_info = cms.ContentInfo.load(token, strict=True)
    if content_info["content_type"].native != "signed_data":
        raise TimestampError("timestamp_invalid", "token is not CMS SignedData")
    signed_data = content_info["content"]
    encapsulated = signed_data["encap_content_info"]
    if encapsulated["content_type"].native != "tst_info" or len(signed_data["signer_infos"]) != 1:
        raise TimestampError("timestamp_invalid", "token must hold one TSTInfo with exactly one signature")
    content = bytes(encapsulated["content"])
    signer_info = signed_data["signer_infos"][0]

    attributes: Dict[str, List[Any]] = {}
    for attribute in signer_info["signed_attrs"]:
        attributes.setdefault(attribute["type"].native, []).extend(attribute["values"])

    digest_name = signer_info["digest_algorithm"]["algorithm"].native
    algorithm = signer_info["signature_algorithm"]
    scheme = algorithm.signature_algo
    # Plain rsaEncryption names no hash of its own; CMS then uses the digest algorithm.
    signature_hash = digest_name if algorithm["algorithm"].native == "rsassa_pkcs1v15" else algorithm.hash_algo
    for name in (digest_name, signature_hash):
        if name not in TIMESTAMP_HASHES:
            raise TimestampError("timestamp_invalid", "token is signed with " + repr(name) + "; SHA-256 or stronger is required")
    if (
        _signed_attribute(attributes, "content_type").native != "tst_info"
        or _signed_attribute(attributes, "message_digest").native != hashlib.new(digest_name, content).digest()
    ):
        raise TimestampError("timestamp_invalid", "token content does not match its signed digest")

    embedded = [choice.chosen.dump() for choice in signed_data["certificates"] if choice.name == "certificate"]
    if len(embedded) > MAX_TIMESTAMP_CERTIFICATES:
        raise TimestampError("timestamp_invalid", "token embeds more than " + str(MAX_TIMESTAMP_CERTIFICATES) + " certificates")
    signer_der = _signing_certificate(
        attributes, [*embedded, *(anchor.public_bytes(Encoding.DER) for anchor in trust_anchors)]
    )
    signer_id = signer_info["sid"]
    asn1_signer = asn1_x509.Certificate.load(signer_der)
    if signer_id.name == "issuer_and_serial_number":
        identified = (
            asn1_signer.issuer == signer_id.chosen["issuer"]
            and asn1_signer.serial_number == signer_id.chosen["serial_number"].native
        )
    else:
        identified = asn1_signer.key_identifier == signer_id.chosen.native
    if not identified:
        raise TimestampError("timestamp_invalid", "token names a different signer than its signed certificate hash")

    signer = x509.load_der_x509_certificate(signer_der)
    key = signer.public_key()
    signature = signer_info["signature"].native
    # CMS signs the attributes under a SET OF tag, not the [0] tag they are sent with.
    signed_bytes = b"\x31" + signer_info["signed_attrs"].dump()[1:]
    chosen_hash = TIMESTAMP_HASHES[signature_hash]()
    if scheme == "ecdsa" and isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(signature, signed_bytes, ec.ECDSA(chosen_hash))
    elif scheme == "rsassa_pkcs1v15" and isinstance(key, rsa.RSAPublicKey):
        key.verify(signature, signed_bytes, padding.PKCS1v15(), chosen_hash)
    elif scheme == "rsassa_pss" and isinstance(key, rsa.RSAPublicKey):
        parameters = algorithm["parameters"]
        mask_hash = TIMESTAMP_HASHES[parameters["mask_gen_algorithm"]["parameters"]["algorithm"].native]()
        pss = padding.PSS(mgf=padding.MGF1(mask_hash), salt_length=parameters["salt_length"].native)
        key.verify(signature, signed_bytes, pss, chosen_hash)
    else:
        raise TimestampError("timestamp_invalid", "token uses an unsupported signature algorithm: " + scheme)

    intermediates = []
    for der in embedded:
        try:
            intermediates.append(x509.load_der_x509_certificate(der))
        except (ValueError, x509.InvalidVersion, Warning):
            continue  # Leaving out an unreadable extra certificate can only make the path harder to build.
    info = tsp.TSTInfo.load(content, strict=True)
    if info["version"].native != "v1" or any(extension["critical"].native for extension in info["extensions"]):
        raise TimestampError("timestamp_invalid", "token uses an unsupported TSTInfo version or critical extension")
    return info, signer, intermediates


def _signed_attribute(attributes: Mapping[str, Sequence[Any]], name: str) -> Any:
    values = attributes.get(name, ())
    if len(values) != 1:
        raise TimestampError("timestamp_invalid", "token must sign exactly one " + name + " attribute")
    return values[0]


def _signing_certificate(attributes: Mapping[str, Sequence[Any]], candidates: Sequence[bytes]) -> bytes:
    """Pick the signer by the ESSCertID hash, which the token's signature covers.

    The CMS signer identifier is not signed. Choosing by it alone would let an
    added decoy certificate pass the trust checks for someone else's signature.
    """
    wanted = []
    if "signing_certificate" in attributes:
        # RFC 2634 fixes SHA-1 here. It only identifies a certificate under a SHA-2 signature.
        cert_id = _signed_attribute(attributes, "signing_certificate")["certs"][0]
        wanted.append(("sha1", cert_id["cert_hash"].native))
    if "signing_certificate_v2" in attributes:
        cert_id = _signed_attribute(attributes, "signing_certificate_v2")["certs"][0]
        wanted.append((cert_id["hash_algorithm"]["algorithm"].native, cert_id["cert_hash"].native))
        if wanted[-1][0] not in TIMESTAMP_HASHES:
            raise TimestampError("timestamp_invalid", "token identifies its signer with a weak hash")
    if not wanted:
        raise TimestampError("timestamp_invalid", "token does not sign the identity of its certificate")
    for der in candidates:
        if all(hashlib.new(name, der).digest() == expected for name, expected in wanted):
            return der
    raise TimestampError("timestamp_invalid", "token does not include the certificate that signed it")


def _timestamp_gen_time(info: Any) -> datetime:
    # RFC 3161 requires UTC with seconds. asn1crypto also accepts local and truncated forms.
    if not re.fullmatch(rb"\d{14}(\.\d+)?Z", info["gen_time"].contents):
        raise TimestampError("timestamp_invalid", "token genTime is not a UTC time with seconds")
    return info["gen_time"].native


def _timestamp_accuracy(info: Any) -> Optional[float]:
    accuracy = info["accuracy"].native
    if accuracy is None:
        return None
    return (
        (accuracy["seconds"] or 0) + (accuracy["millis"] or 0) / 1000 + (accuracy["micros"] or 0) / 1_000_000
    )


def _require_trusted_tsa(
    signer: x509.Certificate,
    intermediates: Sequence[x509.Certificate],
    trust_anchors: Sequence[x509.Certificate],
    gen_time: datetime,
) -> None:
    """Require a path from the signer to a trust anchor that was valid at genTime."""
    from cryptography.x509 import verification

    def only_timestamping(_policy: Any, _cert: Any, usage: Any) -> None:
        if list(usage) != [ExtendedKeyUsageOID.TIME_STAMPING]:
            raise ValueError("certificate is not dedicated to time stamping")

    def may_sign(_policy: Any, _cert: Any, usage: Any) -> None:
        if usage is not None and not (usage.digital_signature or usage.content_commitment):
            raise ValueError("certificate may not sign data")

    def is_ca(_policy: Any, _cert: Any, constraints: Any) -> None:
        if not constraints.ca:
            raise ValueError("issuer is not a CA")

    def may_issue(_policy: Any, _cert: Any, usage: Any) -> None:
        if usage is not None and not usage.key_cert_sign:
            raise ValueError("issuer may not sign certificates")

    def may_issue_timestamping(_policy: Any, _cert: Any, usage: Any) -> None:
        if usage is not None and not {
            ExtendedKeyUsageOID.TIME_STAMPING,
            ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE,
        } & set(usage):
            raise ValueError("issuer may not issue time-stamping certificates")

    any_criticality = verification.Criticality.AGNOSTIC
    signer_policy = (
        verification.ExtensionPolicy.permit_all()
        .require_present(x509.ExtendedKeyUsage, verification.Criticality.CRITICAL, only_timestamping)
        .may_be_present(x509.KeyUsage, any_criticality, may_sign)
    )
    issuer_policy = (
        verification.ExtensionPolicy.permit_all()
        .require_present(x509.BasicConstraints, any_criticality, is_ca)
        .may_be_present(x509.KeyUsage, any_criticality, may_issue)
        .may_be_present(x509.ExtendedKeyUsage, any_criticality, may_issue_timestamping)
    )
    builder = (
        verification.PolicyBuilder()
        .store(verification.Store(list(trust_anchors)))
        .time(gen_time)
        .max_chain_depth(MAX_TIMESTAMP_CHAIN_DEPTH)
        .extension_policies(ca_policy=issuer_policy, ee_policy=signer_policy)
    )
    try:
        builder.build_client_verifier().verify(signer, list(intermediates))
    except verification.VerificationError as exc:
        raise TimestampError(
            "timestamp_untrusted",
            "TSA certificate " + repr(signer.subject.rfc4514_string())
            + " has no valid path to a trusted certificate at genTime: " + str(exc),
        ) from exc


def load_crls(paths: Sequence[str | Path]) -> List[x509.CertificateRevocationList]:
    """Load PEM or DER CRLs. Raises ValueError when a file is missing or unreadable."""
    crls: List[x509.CertificateRevocationList] = []
    for path in paths:
        data = Path(path).read_bytes()
        if len(data) > MAX_REVOCATION_BYTES * 4:
            raise ValueError("CRL file is too large: " + str(path))
        if b"-----BEGIN" in data:
            blocks = re.findall(
                rb"-----BEGIN X509 CRL-----.*?-----END X509 CRL-----",
                data,
                flags=re.S,
            )
            if not blocks:
                raise ValueError("CRL file contains no PEM CRL: " + str(path))
            crls.extend(x509.load_pem_x509_crl(block) for block in blocks)
        else:
            crls.append(x509.load_der_x509_crl(data))
    return crls


def manifest_signing_bytes(manifest: Mapping[str, Any]) -> bytes:
    """Canonical manifest bytes. The signature object itself is not covered."""
    body = {key: value for key, value in manifest.items() if key != "manifest_signature"}
    return canonical_json_bytes(body)


def load_manifest_public_key(value: str) -> Ed25519PublicKey:
    """Load an Ed25519 public key from a PEM file, raw file, hex, or ed25519: base64."""
    path = Path(value)
    if path.is_file():
        data = path.read_bytes()
        if b"-----BEGIN" in data:
            key = load_pem_public_key(data)
            if not isinstance(key, Ed25519PublicKey):
                raise ValueError("manifest public key must be Ed25519")
            return key
        text = data.decode("ascii").strip()
    else:
        text = value.strip()
    if text.startswith(ED25519_PREFIX):
        raw = base64.b64decode(text[len(ED25519_PREFIX) :], validate=True)
    else:
        try:
            raw = bytes.fromhex(text)
        except ValueError:
            raw = base64.b64decode(text, validate=True)
    if len(raw) != 32:
        raise ValueError("manifest public key must be 32 raw Ed25519 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def check_manifest_signature(
    manifest: Optional[Mapping[str, Any]],
    public_key: Optional[Ed25519PublicKey],
    required: bool,
    findings: List[Finding],
) -> str:
    """Return verified, unsigned, not_verified, or invalid. A bad signature always fails."""
    if not isinstance(manifest, dict):
        if required:
            _fail(findings, "manifest_unsigned", "a signed manifest is required")
        return "unsigned"
    record = manifest.get("manifest_signature")
    if record is None:
        if required:
            _fail(findings, "manifest_unsigned", "manifest.json is not signed")
        return "unsigned"
    if public_key is None:
        if required:
            _fail(
                findings,
                "manifest_signature_not_verified",
                "manifest is signed but no --manifest-pubkey was supplied",
            )
        return "not_verified"
    try:
        if not isinstance(record, dict):
            raise ValueError("manifest signature must be an object")
        if record.get("format") != MANIFEST_SIGNATURE_FORMAT:
            raise ValueError("unsupported manifest signature format")
        if int(record.get("format_version") or 0) != MANIFEST_SIGNATURE_VERSION:
            raise ValueError("unsupported manifest signature version")
        if record.get("algorithm") != "ed25519":
            raise ValueError("manifest signature algorithm must be ed25519")
        signature = base64.b64decode(str(record.get("signature") or ""), validate=True)
        public_key.verify(signature, manifest_signing_bytes(manifest))
    except (InvalidSignature, ValueError, TypeError, KeyError):
        _fail(findings, "manifest_signature_invalid", "manifest signature does not verify")
        return "invalid"
    return "verified"


def _certificate_path(
    signer: x509.Certificate,
    intermediates: Sequence[x509.Certificate],
    trust_anchors: Sequence[x509.Certificate],
) -> List[x509.Certificate]:
    pool = list(intermediates) + list(trust_anchors)
    chain = [signer]
    current = signer
    seen = {signer.fingerprint(hashes.SHA256())}
    anchor_prints = {anchor.fingerprint(hashes.SHA256()) for anchor in trust_anchors}
    while current.fingerprint(hashes.SHA256()) not in anchor_prints:
        issuer = None
        for candidate in pool:
            fingerprint = candidate.fingerprint(hashes.SHA256())
            if fingerprint in seen:
                continue
            try:
                current.verify_directly_issued_by(candidate)
            except Exception:
                continue
            issuer = candidate
            break
        if issuer is None:
            break
        chain.append(issuer)
        seen.add(issuer.fingerprint(hashes.SHA256()))
        current = issuer
    return chain


def _issuer_may_sign_crl(issuer: x509.Certificate) -> bool:
    try:
        usage = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return True
    return bool(usage.crl_sign)


def _crl_is_usable(crl: x509.CertificateRevocationList, issuer: x509.Certificate, gen_time: datetime, required: bool) -> bool:
    if crl.issuer != issuer.subject or not _issuer_may_sign_crl(issuer):
        return False
    if not crl.is_signature_valid(issuer.public_key()):
        return False
    try:
        crl.extensions.get_extension_for_class(x509.DeltaCRLIndicator)
        return False
    except x509.ExtensionNotFound:
        pass
    try:
        distribution = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
        if distribution.indirect_crl:
            return False
    except x509.ExtensionNotFound:
        pass
    now = datetime.now(timezone.utc)
    if crl.last_update_utc > now:
        return False
    if crl.next_update_utc is not None and crl.next_update_utc < gen_time:
        return False
    if required and crl.next_update_utc is not None and crl.next_update_utc < now:
        return False
    return True


def _crl_status(
    cert: x509.Certificate,
    issuer: x509.Certificate,
    crls: Sequence[x509.CertificateRevocationList],
    gen_time: datetime,
    required: bool,
) -> str:
    usable = [crl for crl in crls if _crl_is_usable(crl, issuer, gen_time, required)]
    if not usable:
        return "unknown"
    revoked = False
    for crl in usable:
        entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
        if entry is not None and entry.revocation_date_utc <= gen_time:
            revoked = True
    return "revoked" if revoked else "good"


def _safe_revocation_url(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise TimestampError("timestamp_revocation_unknown", "revocation URL must be http or https")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise TimestampError("timestamp_revocation_unknown", "revocation URL must not contain credentials")
    return url


class _NoRevocationRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise TimestampError("timestamp_revocation_unknown", "revocation fetch refused a redirect")


def _fetch_revocation_bytes(url: str, *, data: Optional[bytes], limit: int, content_type: str) -> bytes:
    request = urllib.request.Request(
        _safe_revocation_url(url),
        data=data,
        headers={"Accept": content_type, **({"Content-Type": content_type} if data is not None else {})},
        method="POST" if data is not None else "GET",
    )
    opener = urllib.request.build_opener(_NoRevocationRedirect)
    try:
        with opener.open(request, timeout=10) as response:
            raw = response.read(limit + 1)
    except TimestampError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise TimestampError("timestamp_revocation_unknown", "revocation fetch failed") from exc
    if len(raw) > limit:
        raise TimestampError("timestamp_revocation_unknown", "revocation response is too large")
    return raw


def _distribution_urls(cert: x509.Certificate) -> List[str]:
    urls: List[str] = []
    try:
        points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return urls
    for point in points:
        if point.full_name is None:
            continue
        for name in point.full_name:
            if isinstance(name, x509.UniformResourceIdentifier):
                urls.append(name.value)
    return urls


def _ocsp_urls(cert: x509.Certificate) -> List[str]:
    urls: List[str] = []
    try:
        access = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except x509.ExtensionNotFound:
        return urls
    for description in access:
        if description.access_method == x509.oid.AuthorityInformationAccessOID.OCSP and isinstance(
            description.access_location, x509.UniformResourceIdentifier
        ):
            urls.append(description.access_location.value)
    return urls


def _verify_ocsp_signature(response: Any, issuer: x509.Certificate) -> None:
    public_key = issuer.public_key()
    algorithm = response.signature_hash_algorithm
    if isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(response.signature, response.tbs_response_bytes, padding.PKCS1v15(), algorithm)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(response.signature, response.tbs_response_bytes, ec.ECDSA(algorithm))
    else:
        raise TimestampError("timestamp_revocation_unknown", "OCSP issuer key type is not supported")


def _ocsp_status(cert: x509.Certificate, issuer: x509.Certificate, raw: bytes) -> str:
    from cryptography.x509 import ocsp

    response = ocsp.load_der_ocsp_response(raw)
    if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        return "unknown"
    if response.serial_number != cert.serial_number:
        return "unknown"
    _verify_ocsp_signature(response, issuer)
    now = datetime.now(timezone.utc)
    if response.this_update_utc > now:
        return "unknown"
    if response.next_update_utc is not None and response.next_update_utc < now:
        return "unknown"
    if response.certificate_status == ocsp.OCSPCertStatus.GOOD:
        return "good"
    if response.certificate_status == ocsp.OCSPCertStatus.REVOKED:
        return "revoked"
    return "unknown"


def _anchor_issuer(
    anchor: x509.Certificate,
    chain: Sequence[x509.Certificate],
    trust_anchors: Sequence[x509.Certificate],
) -> Optional[x509.Certificate]:
    for candidate in list(chain) + list(trust_anchors):
        try:
            anchor.verify_directly_issued_by(candidate)
        except Exception:
            continue
        return candidate
    return None


def _anchor_has_usable_crl(
    anchor: x509.Certificate,
    chain: Sequence[x509.Certificate],
    trust_anchors: Sequence[x509.Certificate],
    crls: Sequence[x509.CertificateRevocationList],
    gen_time: datetime,
) -> bool:
    issuer = _anchor_issuer(anchor, chain, trust_anchors)
    if issuer is None:
        return False
    return any(_crl_is_usable(crl, issuer, gen_time, True) for crl in crls)


def _anchor_revoked_by_supplied_crl(
    anchor: x509.Certificate,
    chain: Sequence[x509.Certificate],
    trust_anchors: Sequence[x509.Certificate],
    crls: Sequence[x509.CertificateRevocationList],
    gen_time: datetime,
) -> bool:
    """Return True only when a supplied CRL verifies and lists this anchor as revoked by genTime."""
    candidates = list(chain) + list(trust_anchors)
    issuer = None
    for candidate in candidates:
        try:
            anchor.verify_directly_issued_by(candidate)
        except Exception:
            continue
        issuer = candidate
        break
    if issuer is None:
        return False
    for crl in crls:
        if crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key()):
            continue
        entry = crl.get_revoked_certificate_by_serial_number(anchor.serial_number)
        if entry is not None and entry.revocation_date_utc <= gen_time:
            return True
    return False


def check_tsa_revocation(
    signer: x509.Certificate,
    intermediates: Sequence[x509.Certificate],
    trust_anchors: Sequence[x509.Certificate],
    gen_time: datetime,
    *,
    crls: Optional[Sequence[x509.CertificateRevocationList]] = None,
    fetch: bool = False,
    required: bool = False,
    fetcher: Optional[Any] = None,
    require_anchor_crl: bool = False,
) -> str:
    """Return good or not_checked. Revoked and unknown raise when a check was requested."""
    supplied = list(crls or [])
    if not supplied and not fetch and not required:
        return "not_checked"
    if not supplied and not fetch:
        raise TimestampError(
            "timestamp_revocation_unknown",
            "revocation status is required and no CRL was supplied and fetching is off",
        )
    fetch_bytes = fetcher or _fetch_revocation_bytes
    chain = _certificate_path(signer, intermediates, trust_anchors)
    anchor_prints = {anchor.fingerprint(hashes.SHA256()) for anchor in trust_anchors}
    for index, cert in enumerate(chain):
        if cert.fingerprint(hashes.SHA256()) in anchor_prints:
            # A pinned trust anchor is not required to have a CRL. If a supplied
            # CRL can be verified and lists that anchor, the token is rejected.
            if _anchor_revoked_by_supplied_crl(cert, chain, trust_anchors, supplied, gen_time):
                raise TimestampError(
                    "timestamp_revoked",
                    "trust anchor " + cert.subject.rfc4514_string() + " is listed as revoked",
                )
            if require_anchor_crl and not _anchor_has_usable_crl(
                cert, chain, trust_anchors, supplied, gen_time
            ):
                raise TimestampError(
                    "timestamp_revocation_unknown",
                    "revocation status is unknown for pinned trust anchor "
                    + cert.subject.rfc4514_string(),
                )
            continue
        if index + 1 >= len(chain):
            issuer = cert if cert.issuer == cert.subject else None
        else:
            issuer = chain[index + 1]
        if issuer is None:
            if required or supplied or fetch:
                raise TimestampError(
                    "timestamp_revocation_unknown",
                    "revocation status is unknown for " + cert.subject.rfc4514_string(),
                )
            continue
        status = _crl_status(cert, issuer, supplied, gen_time, required or bool(supplied))
        if status != "good" and fetch:
            for url in _distribution_urls(cert):
                try:
                    raw = fetch_bytes(url, data=None, limit=MAX_REVOCATION_BYTES, content_type="application/pkix-crl")
                    fetched = [x509.load_der_x509_crl(raw)] if b"-----BEGIN" not in raw else [
                        x509.load_pem_x509_crl(block)
                        for block in re.findall(rb"-----BEGIN X509 CRL-----.*?-----END X509 CRL-----", raw, flags=re.S)
                    ]
                except (TimestampError, ValueError):
                    continue
                fetched_status = _crl_status(cert, issuer, fetched, gen_time, True)
                if fetched_status in {"good", "revoked"}:
                    status = fetched_status
                    break
            if status not in {"good", "revoked"}:
                for url in _ocsp_urls(cert):
                    try:
                        from cryptography.x509 import ocsp

                        request = (
                            ocsp.OCSPRequestBuilder()
                            .add_certificate(cert, issuer, hashes.SHA256())
                            .build()
                            .public_bytes(Encoding.DER)
                        )
                        raw = fetch_bytes(
                            url,
                            data=request,
                            limit=MAX_OCSP_BYTES,
                            content_type="application/ocsp-request",
                        )
                        ocsp_status = _ocsp_status(cert, issuer, raw)
                    except (TimestampError, ValueError, InvalidSignature):
                        continue
                    if ocsp_status in {"good", "revoked"}:
                        status = ocsp_status
                        break
        if status == "revoked":
            raise TimestampError(
                "timestamp_revoked",
                "certificate " + cert.subject.rfc4514_string() + " is revoked",
            )
        if status != "good":
            raise TimestampError(
                "timestamp_revocation_unknown",
                "revocation status is unknown for " + cert.subject.rfc4514_string(),
            )
    return "good"


def load_event_batches(package_dir: Path, findings: List[Finding]) -> List[Dict[str, Any]]:
    path = package_dir / EVENT_BATCH_FILE
    if not path.exists():
        return []
    if path.is_symlink() or not path.is_file():
        _fail(findings, "file_missing", EVENT_BATCH_FILE + " must be a regular file")
        return []
    try:
        loaded = _load_json(path)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        _fail(findings, "package_invalid", EVENT_BATCH_FILE + " could not be parsed: " + str(exc))
        return []
    if not isinstance(loaded, dict) or loaded.get("format") != EVENT_BATCH_FORMAT_ID:
        _fail(findings, "package_invalid", EVENT_BATCH_FILE + " must be a " + EVENT_BATCH_FORMAT_ID + " object")
        return []
    batches = loaded.get("batches")
    if not isinstance(batches, list):
        _fail(findings, "package_invalid", EVENT_BATCH_FILE + " batches must be a list")
        return []
    return [batch for batch in batches if isinstance(batch, dict)]


def verify_event_batch_proofs(
    events: Sequence[Mapping[str, Any]],
    batches: Sequence[Mapping[str, Any]],
    tokens: Sequence[Mapping[str, Any]],
    findings: List[Finding],
) -> set[int]:
    """Return seq values whose inclusion proof and batch token both verify."""
    by_seq = {int(event["seq"]): event for event in events}
    verified_roots = {
        str(token.get("digest"))
        for token in tokens
        if token.get("subject") == "event_batch" and token.get("status") == "verified"
    }
    covered: set[int] = set()
    for batch in batches:
        try:
            first_seq = int(batch["first_seq"])
            last_seq = int(batch["last_seq"])
            leaves = batch["leaves"]
            proofs = batch["proofs"]
            if batch.get("format") != EVENT_BATCH_FORMAT_ID or int(batch.get("format_version") or 0) != EVENT_BATCH_FORMAT_VERSION:
                raise ValueError("unsupported event batch format")
            if not isinstance(leaves, list) or not isinstance(proofs, dict):
                raise ValueError("event batch leaves or proofs are malformed")
            expected_seqs = list(range(first_seq, last_seq + 1))
            if [int(leaf["seq"]) for leaf in leaves] != expected_seqs:
                raise ValueError("event batch leaves do not match the declared sequence range")
            hashes = []
            for leaf in leaves:
                seq = int(leaf["seq"])
                event = by_seq.get(seq)
                if event is None or str(event.get("event_hash")) != str(leaf.get("event_hash")):
                    raise ValueError("event batch leaf does not match events.jsonl at seq " + str(seq))
                hashes.append(str(leaf["event_hash"]))
            root, expected_proofs = merkle_root_and_proofs(hashes)
            if root != batch.get("merkle_root"):
                raise ValueError("event batch merkle root does not match its leaves")
            for leaf, proof in zip(leaves, expected_proofs):
                seq = int(leaf["seq"])
                stored = proofs.get(str(seq))
                if stored != proof:
                    raise ValueError("event batch inclusion proof does not match seq " + str(seq))
                if merkle_root_from_proof(str(leaf["event_hash"]), stored) != root:
                    raise ValueError("event batch inclusion proof failed for seq " + str(seq))
                if root in verified_roots:
                    covered.add(seq)
        except (KeyError, TypeError, ValueError) as exc:
            _fail(findings, "event_timestamp_invalid", "event batch is invalid: " + str(exc))
    return covered


def load_event_timestamps(package_dir: Path, findings: List[Finding]) -> List[Dict[str, Any]]:
    path = package_dir / EVENT_TIMESTAMP_FILE
    if not path.exists():
        return []
    if path.is_symlink() or not path.is_file():
        _fail(findings, "file_missing", EVENT_TIMESTAMP_FILE + " must be a regular file")
        return []
    try:
        loaded = _load_json(path)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        _fail(findings, "package_invalid", EVENT_TIMESTAMP_FILE + " could not be parsed: " + str(exc))
        return []
    if not isinstance(loaded, dict) or loaded.get("format") != EVENT_TIMESTAMP_FORMAT_ID:
        _fail(
            findings,
            "package_invalid",
            EVENT_TIMESTAMP_FILE + " must be a " + EVENT_TIMESTAMP_FORMAT_ID + " object",
        )
        return []
    records = loaded.get("events")
    if not isinstance(records, list):
        _fail(findings, "package_invalid", EVENT_TIMESTAMP_FILE + " events must be a list")
        return []
    return [record for record in records if isinstance(record, dict)]


def verify_per_event_timestamps(
    package_dir: Path,
    events: Sequence[Mapping[str, Any]],
    tokens: Sequence[Mapping[str, Any]],
    findings: List[Finding],
) -> set[int]:
    """Return seq values whose per-event token verifies against that event hash."""
    by_seq = {int(event["seq"]): event for event in events}
    verified = {
        (int(token["seq"]), str(token.get("digest")))
        for token in tokens
        if token.get("subject") == "event" and token.get("status") == "verified" and "seq" in token
    }
    covered: set[int] = set()
    seen: set[int] = set()
    for record in load_event_timestamps(package_dir, findings):
        try:
            seq = int(record["seq"])
            event = by_seq.get(seq)
            if event is None:
                raise ValueError("per-event timestamp names missing seq " + str(seq))
            if seq in seen:
                raise ValueError("duplicate per-event timestamp for seq " + str(seq))
            seen.add(seq)
            if str(record.get("event_hash") or record.get("digest")) != str(event.get("event_hash")):
                raise ValueError("per-event timestamp does not match event hash at seq " + str(seq))
            if (seq, str(event.get("event_hash"))) in verified:
                covered.add(seq)
        except (KeyError, TypeError, ValueError) as exc:
            _fail(findings, "event_timestamp_invalid", "per-event timestamp is invalid: " + str(exc))
    return covered


def check_timestamps(
    claims: Sequence[Tuple[Dict[str, Any], str, Any]],
    trust_anchors: Optional[Sequence[x509.Certificate]],
    findings: List[Finding],
    *,
    crls: Optional[Sequence[x509.CertificateRevocationList]] = None,
    fetch_revocation: bool = False,
    require_revocation_check: bool = False,
    require_anchor_crl: bool = False,
    revocation_fetcher: Optional[Any] = None,
) -> List[Dict[str, Any]]:
    """Check stored token records. Each claim is (description, expected digest, record or None)."""
    results = []
    for description, digest, record in claims:
        if record is None:
            continue
        result = {**description, "digest": digest, "status": "not_verified"}
        try:
            token = timestamp_token_bytes(record, subject=description["subject"], digest=digest)
            if trust_anchors is not None:
                result.update(
                    verify_timestamp_token(
                        token,
                        digest,
                        trust_anchors,
                        crls=crls,
                        fetch_revocation=fetch_revocation,
                        require_revocation_check=require_revocation_check,
                        require_anchor_crl=require_anchor_crl,
                        revocation_fetcher=revocation_fetcher,
                    )
                )
                result["status"] = "verified"
        except TimestampError as exc:
            result["status"] = "invalid"
            _fail(findings, exc.code, _timestamp_label(description) + ": " + str(exc))
        results.append(result)
    return results


def _timestamp_label(description: Mapping[str, Any]) -> str:
    if description["subject"] == "checkpoint":
        return str(description["source"]) + " checkpoint " + str(description["checkpoint_id"]) + " timestamp"
    if description["subject"] == "event":
        return "event " + str(description.get("seq")) + " timestamp"
    if description["subject"] == "event_batch":
        return (
            "event batch "
            + str(description.get("first_seq"))
            + "-"
            + str(description.get("last_seq"))
            + " timestamp"
        )
    return "audit package timestamp"


def summarize_timestamps(tokens: Sequence[Mapping[str, Any]], event_count: int) -> Dict[str, Any]:
    """Describe independently attested time. Only verified tokens count."""
    verified = [token for token in tokens if token["status"] == "verified"]
    attested = max((token["event_count"] for token in verified), default=0)
    if not tokens:
        status = "no_trusted_timestamp"
        text = "No trusted timestamp. There is no RFC 3161 token, so no time here is independently attested."
    elif len(verified) < len(tokens):
        status = "invalid" if any(token["status"] == "invalid" for token in tokens) else "not_verified"
        text = "No trusted timestamp. " + (
            "An RFC 3161 token is present but failed verification."
            if status == "invalid"
            else str(len(tokens)) + " RFC 3161 token(s) present but not checked against a trusted TSA certificate."
        )
    else:
        status = "verified"
        earliest = min(
            (token for token in verified if token["event_count"] == attested),
            key=lambda token: datetime.fromisoformat(token["gen_time"]),
        )
        accuracy = earliest["accuracy_seconds"]
        text = (
            "Trusted timestamp. The first " + str(attested) + " of " + str(event_count)
            + " events existed no later than " + earliest["gen_time"] + " (RFC 3161 genTime; TSA accuracy "
            + ("not stated" if accuracy is None else format(accuracy, "g") + " s") + ")."
        )
    return {
        "independent": text,
        "status": status,
        "trusted_time": status == "verified",
        "attested_event_count": attested if status == "verified" else 0,
        "tokens": [dict(token) for token in tokens],
    }


def timestamp_notes(
    manifest: Optional[Mapping[str, Any]],
    tokens: Sequence[Mapping[str, Any]] = (),
    event_count: int = 0,
) -> Dict[str, Any]:
    exported = None
    if manifest:
        stamps = manifest.get("timestamps") or {}
        exported = stamps.get("exported_at") if isinstance(stamps, dict) else None
    return {
        "application": "Package exported_at and any unlabeled clock values are application timestamps. They are not independently trusted.",
        "signed": "Event occurred_at/recorded_at and checkpoint created_at are signed application timestamps: a signer asserted that time.",
        "exported_at": exported,
        **summarize_timestamps(tokens, event_count),
    }


def verify_package(
    package_dir: str | Path,
    *,
    anchor_checkpoint: Optional[Mapping[str, Any]] = None,
    trust_anchors: Optional[Sequence[x509.Certificate]] = None,
    require_timestamp: bool = False,
    crls: Optional[Sequence[x509.CertificateRevocationList]] = None,
    fetch_revocation: bool = False,
    require_revocation_check: bool = False,
    revocation_fetcher: Optional[Any] = None,
    manifest_public_key: Optional[Ed25519PublicKey] = None,
    require_signed_manifest: bool = False,
    require_event_timestamps: bool = False,
    require_anchor_crl: bool = False,
) -> Dict[str, Any]:
    """Verify an audit package.

    ``trust_anchors`` are the TSA certificates to check RFC 3161 tokens against.
    Without them, tokens are reported as present but not verified. With
    ``require_timestamp``, verified tokens must cover every event.
    Revocation is checked only when CRLs are supplied, fetching is requested,
    or ``require_revocation_check`` is set. A requested check that cannot
    determine status fails closed.
    """
    findings: List[Finding] = []
    root = Path(package_dir)
    if root.is_symlink():
        _fail(findings, "package_invalid", "Audit package directory must not be a symlink: " + str(root))
        return _report(findings, None, 0)
    if not root.is_dir():
        _fail(findings, "package_missing", "Audit package directory does not exist: " + str(root))
        return _report(findings, None, 0)
    allowed_names = set(REQUIRED_FILES) | set(OPTIONAL_PACKAGE_FILES) | {"manifest.json"}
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
    manifest_signature = check_manifest_signature(
        manifest, manifest_public_key, require_signed_manifest, findings
    )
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
        return _report(findings, manifest, len(events), manifest_signature=manifest_signature)

    seq_to_hash, principals = verify_events(events, public_keys, findings)
    timestamp_claims: List[Tuple[Dict[str, Any], str, Any]] = []

    def check_checkpoint(checkpoint: Mapping[str, Any], source: str) -> None:
        already_found = len(findings)
        verify_checkpoint(
            checkpoint,
            principals=principals,
            seq_to_hash=seq_to_hash,
            event_count=len(events),
            findings=findings,
            source=source,
        )
        if len(findings) > already_found:
            return  # A token on a checkpoint that fails says nothing about these events.
        description = {
            "subject": "checkpoint",
            "source": source,
            "checkpoint_id": str(checkpoint["checkpoint_id"]),
            "event_count": int(checkpoint["event_count"]),
        }
        timestamp_claims.append(
            (description, checkpoint_timestamp_digest(checkpoint), checkpoint.get("independent_timestamp"))
        )

    for checkpoint in checkpoints:
        check_checkpoint(checkpoint, "package")
    if anchor_checkpoint is not None:
        check_checkpoint(anchor_checkpoint, "anchored")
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
    if manifest and all(_is_regular_file(root / name) for name in REQUIRED_FILES):
        # Hash the files again. The manifest signature, when required, covers these hashes.
        package_names = list(REQUIRED_FILES) + [
            name for name in OPTIONAL_PACKAGE_FILES if _is_regular_file(root / name)
        ]
        actual = {name: sha256_file(root / name) for name in package_names}
        description = {"subject": "audit_package", "source": "package", "event_count": len(events)}
        timestamp_claims.append(
            (description, sha256_bytes(canonical_json_bytes(actual)), manifest.get("independent_timestamp"))
        )
    for record in load_event_timestamps(root, findings):
        timestamp_claims.append(
            (
                {
                    "subject": "event",
                    "source": "package",
                    "seq": record.get("seq"),
                    "event_count": int(record.get("seq") or 0),
                },
                str(record.get("event_hash") or record.get("digest") or ""),
                record,
            )
        )
    event_batches = load_event_batches(root, findings)
    for batch in event_batches:
        timestamp_claims.append(
            (
                {
                    "subject": "event_batch",
                    "source": "package",
                    "first_seq": batch.get("first_seq"),
                    "last_seq": batch.get("last_seq"),
                    "event_count": int(batch.get("last_seq") or 0),
                },
                str(batch.get("merkle_root") or ""),
                batch.get("independent_timestamp"),
            )
        )
    tokens = check_timestamps(
        timestamp_claims,
        trust_anchors,
        findings,
        crls=crls,
        fetch_revocation=fetch_revocation,
        require_revocation_check=require_revocation_check,
        require_anchor_crl=require_anchor_crl,
        revocation_fetcher=revocation_fetcher,
    )
    covered = verify_event_batch_proofs(events, event_batches, tokens, findings)
    covered |= verify_per_event_timestamps(root, events, tokens, findings)
    if require_event_timestamps:
        missing = [int(event["seq"]) for event in events if int(event["seq"]) not in covered]
        if missing or not events:
            _fail(
                findings,
                "event_timestamp_missing",
                "a verified per-event token or Merkle inclusion proof is required for every event; "
                + str(len(missing) if events else 0)
                + " events have neither",
            )
    if require_timestamp:
        attested = summarize_timestamps(tokens, len(events))["attested_event_count"]
        if attested < len(events) or not tokens:
            _fail(
                findings,
                "timestamp_missing",
                "a verified RFC 3161 timestamp is required for every event; "
                + str(len(events) - attested) + " of " + str(len(events)) + " events are not covered",
            )
    return _report(findings, manifest, len(events), tokens, manifest_signature)


def _report(
    findings: Sequence[Finding],
    manifest: Optional[Mapping[str, Any]],
    event_count: int,
    tokens: Sequence[Mapping[str, Any]] = (),
    manifest_signature: str = "unsigned",
) -> Dict[str, Any]:
    codes = [item.code for item in findings]
    primary = codes[0] if codes else "ok"
    return {
        "ok": not findings,
        "code": primary if findings else "ok",
        "event_count": event_count,
        "findings": [item.as_dict() for item in findings],
        "format": FORMAT_ID,
        "manifest_signature": manifest_signature,
        "timestamps": timestamp_notes(manifest, tokens, event_count),
        "error": None if not findings else findings[0].message,
    }


def format_human_report(report: Mapping[str, Any]) -> str:
    lines = [
        "FlowTroupe audit package verification",
        "format: " + str(report.get("format")),
        "result: " + ("PASS" if report.get("ok") else "FAIL"),
        "code: " + str(report.get("code")),
        "event_count: " + str(report.get("event_count")),
        "manifest_signature: " + str(report.get("manifest_signature") or "unsigned"),
        "timestamps: application clocks are not independently trusted; signed times are signer assertions only.",
    ]
    stamps = report.get("timestamps") or {}
    if isinstance(stamps, dict):
        lines.append("independent_timestamp: " + str(stamps.get("independent")))
        for token in stamps.get("tokens") or []:
            lines.append(
                "  - " + _timestamp_label(token) + " (first " + str(token.get("event_count")) + " events): "
                + str(token.get("status"))
                + (", " + token["gen_time"] + " by " + token["tsa"] if token.get("status") == "verified" else "")
                + (
                    ", revocation " + str(token.get("revocation"))
                    if token.get("status") == "verified" and token.get("revocation")
                    else ""
                )
            )
    findings = report.get("findings") or []
    if findings:
        lines.append("findings:")
        for item in findings:
            lines.append("  - [" + str(item.get("code")) + "] " + str(item.get("message")))
    else:
        lines.append("findings: none")
    return "\n".join(_printable(line) for line in lines) + "\n"


def _printable(text: str) -> str:
    """Escape control characters, so names inside a hostile package cannot drive the terminal."""
    return "".join(char if char.isprintable() else repr(char)[1:-1] for char in text)


def load_anchor(path: Optional[str]) -> Optional[Dict[str, Any]]:
    if not path:
        return None
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and "checkpoint" in data and isinstance(data["checkpoint"], dict):
        checkpoint = dict(data["checkpoint"])
        checkpoint.setdefault("independent_timestamp", data.get("independent_timestamp"))
        return checkpoint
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
    parser.add_argument(
        "--tsa-ca",
        default=None,
        metavar="PEM",
        help="Trusted TSA or CA certificates (PEM) to check RFC 3161 timestamps against",
    )
    parser.add_argument(
        "--require-timestamp",
        action="store_true",
        help="Fail unless verified RFC 3161 timestamps cover every event (needs --tsa-ca)",
    )
    parser.add_argument(
        "--tsa-crl",
        action="append",
        default=[],
        metavar="CRL",
        help="CRL file (PEM or DER) used to check TSA certificate revocation. Repeatable. Needs --tsa-ca",
    )
    parser.add_argument(
        "--fetch-revocation",
        action="store_true",
        help="Fetch a CRL or OCSP response for the TSA certificate. Off unless this flag is set. Needs --tsa-ca",
    )
    parser.add_argument(
        "--require-revocation-check",
        action="store_true",
        help="Fail closed unless TSA certificate revocation status is determined (needs --tsa-ca and --tsa-crl or --fetch-revocation)",
    )
    parser.add_argument(
        "--manifest-pubkey",
        default=None,
        metavar="KEY",
        help="Ed25519 public key file, hex, or ed25519: base64 used to verify the manifest signature",
    )
    parser.add_argument(
        "--require-signed-manifest",
        action="store_true",
        help="Fail unless manifest.json carries a valid Ed25519 signature (needs --manifest-pubkey)",
    )
    parser.add_argument(
        "--require-event-timestamps",
        action="store_true",
        help="Fail unless every event has a verified per-event token or Merkle inclusion proof (needs --tsa-ca)",
    )
    parser.add_argument(
        "--require-anchor-crl",
        action="store_true",
        help="Fail unless a usable CRL covers each pinned trust anchor (needs --tsa-ca and --tsa-crl or --fetch-revocation)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Auditor profile: require timestamp, signed manifest, revocation check, and event timestamps",
    )
    parser.add_argument(
        "--profile",
        choices=("auditor",),
        default=None,
        help="Same checks as --strict when set to auditor",
    )
    parser.add_argument("--json", action="store_true", help="Emit the machine-readable JSON report")
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.strict or args.profile == "auditor":
        args.require_timestamp = True
        args.require_signed_manifest = True
        args.require_revocation_check = True
        args.require_event_timestamps = True
    if args.require_timestamp and not args.tsa_ca:
        parser.error("--require-timestamp needs --tsa-ca")
    if args.require_event_timestamps and not args.tsa_ca:
        parser.error("--require-event-timestamps needs --tsa-ca")
    if (args.tsa_crl or args.fetch_revocation or args.require_revocation_check) and not args.tsa_ca:
        parser.error("revocation checks need --tsa-ca")
    if args.require_revocation_check and not args.tsa_crl and not args.fetch_revocation:
        parser.error("--require-revocation-check needs --tsa-crl or --fetch-revocation")
    if args.require_anchor_crl and not args.tsa_ca:
        parser.error("--require-anchor-crl needs --tsa-ca")
    if args.require_anchor_crl and not args.tsa_crl and not args.fetch_revocation:
        parser.error("--require-anchor-crl needs --tsa-crl or --fetch-revocation")
    if args.require_signed_manifest and not args.manifest_pubkey:
        parser.error("--require-signed-manifest needs --manifest-pubkey")
    try:
        anchor = load_anchor(args.anchor)
        report = verify_package(
            args.package,
            anchor_checkpoint=anchor,
            trust_anchors=load_trust_anchors(args.tsa_ca) if args.tsa_ca else None,
            require_timestamp=args.require_timestamp,
            crls=load_crls(args.tsa_crl) if args.tsa_crl else None,
            fetch_revocation=args.fetch_revocation,
            require_revocation_check=args.require_revocation_check,
            manifest_public_key=load_manifest_public_key(args.manifest_pubkey) if args.manifest_pubkey else None,
            require_signed_manifest=args.require_signed_manifest,
            require_event_timestamps=args.require_event_timestamps,
            require_anchor_crl=args.require_anchor_crl,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        report = {
            "ok": False,
            "code": "package_invalid",
            "event_count": 0,
            "findings": [{"code": "package_invalid", "message": str(exc)}],
            "format": FORMAT_ID,
            "manifest_signature": "unsigned",
            "timestamps": timestamp_notes(None),
            "error": str(exc),
        }
    sys.stdout.write(format_human_report(report))
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
