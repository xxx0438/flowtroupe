# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Pluggable external checkpoint anchoring for rollback detection.

In-database checkpoints share the ledger rollback domain. Operators who need
rollback evidence must publish signed checkpoints to a store outside that
domain. This module implements a local directory backend and defines the
interface for S3 Object Lock, GCS retention, and Azure immutable blob
backends. Those remote backends are not implemented. An RFC 3161 TSA is not a
store: it signs a digest and keeps nothing. Trusted timestamps are requested in
``flowtroupe.timestamping`` and carried in the anchor record.

Application timestamps in an anchor record are never independently trusted.
Signed checkpoint time proves only that the signer asserted that time.
"""

from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from flowtroupe.auth import Checkpoint

ANCHOR_FORMAT = "flowtroupe-anchor-v1"
ANCHOR_FORMAT_VERSION = 1

IMPLEMENTED_BACKENDS = frozenset({"none", "directory"})
DEFINED_BACKENDS = frozenset(
    {
        "none",
        "directory",
        "s3_object_lock",
        "gcs_retention",
        "azure_immutable_blob",
        "rfc3161_tsa",
    }
)


class AnchorError(ValueError):
    """Anchor backend refused a publish or could not load a required record."""


class AnchorBackendNotImplemented(AnchorError):
    """The backend name is defined, but this release does not implement it."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def timestamp_notes(independent_timestamp: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    return {
        "application": (
            "published_at and other exporter clocks are application timestamps. "
            "They are not independently trusted."
        ),
        "signed": (
            "Checkpoint created_at is a signed application timestamp: "
            "the signer asserted that time."
        ),
        "independent": (
            "No RFC 3161 token is attached."
            if independent_timestamp is None
            else "An RFC 3161 token is attached as independent_timestamp. Its time counts "
            "only after the token verifies against a TSA certificate you trust."
        ),
        "trusted_time": False,
    }


def public_key_history_from_events(events: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Rebuild public-key history from signed principal events."""
    history: Dict[str, Dict[str, Any]] = {}
    for event in events:
        payload = json.loads(event["payload_json"])
        if event["event_type"] == "principal.registered":
            history[str(event["entity_id"])] = {
                "principal_id": event["entity_id"],
                "public_key": payload.get("public_key"),
                "key_id": payload.get("key_id"),
                "kind": payload.get("kind"),
                "registered_seq": event["seq"],
                "source_event_id": event["event_id"],
            }
        elif event["event_type"] == "principal.kind_changed" and event["entity_id"] in history:
            history[str(event["entity_id"])]["kind"] = payload.get("new_kind")
            history[str(event["entity_id"])]["kind_changed_seq"] = event["seq"]
    return [history[key] for key in sorted(history)]


@dataclass(frozen=True)
class AnchorRecord:
    checkpoint: Checkpoint
    public_keys: List[Dict[str, Any]]
    published_at: str
    backend: str
    raw: Dict[str, Any]

    def as_dict(self) -> Dict[str, Any]:
        return dict(self.raw)


def build_anchor_record(
    checkpoint: Checkpoint,
    public_keys: Sequence[Mapping[str, Any]],
    *,
    backend: str,
    published_at: Optional[str] = None,
    independent_timestamp: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    published = published_at or utc_now_iso()
    return {
        "format": ANCHOR_FORMAT,
        "format_version": ANCHOR_FORMAT_VERSION,
        "backend": backend,
        "checkpoint": checkpoint.model_dump(mode="json"),
        "public_keys": [dict(row) for row in public_keys],
        "published_at": published,
        "timestamps": {
            "created_at": {
                "value": checkpoint.created_at,
                "class": "signed_application",
                "trusted": False,
            },
            "published_at": {
                "value": published,
                "class": "application",
                "trusted": False,
            },
        },
        "independent_timestamp": independent_timestamp,
        "notes": timestamp_notes(independent_timestamp),
    }


def parse_anchor_record(data: Mapping[str, Any], *, source: str) -> AnchorRecord:
    if not isinstance(data, Mapping):
        raise AnchorError(source + " is not a JSON object")
    if data.get("format") == ANCHOR_FORMAT:
        checkpoint_raw = data.get("checkpoint")
        keys = data.get("public_keys") or []
        published_at = str(data.get("published_at") or "")
        backend = str(data.get("backend") or "")
    elif "checkpoint_id" in data and "signature" in data:
        checkpoint_raw = data
        keys = []
        published_at = ""
        backend = "checkpoint_file"
    else:
        raise AnchorError(source + " is not a flowtroupe-anchor-v1 record or checkpoint JSON")
    if not isinstance(checkpoint_raw, Mapping):
        raise AnchorError(source + " is missing a checkpoint object")
    if not isinstance(keys, list):
        raise AnchorError(source + " public_keys must be a list")
    checkpoint = Checkpoint.model_validate(dict(checkpoint_raw))
    return AnchorRecord(
        checkpoint=checkpoint,
        public_keys=[dict(row) for row in keys if isinstance(row, Mapping)],
        published_at=published_at,
        backend=backend,
        raw=dict(data) if data.get("format") == ANCHOR_FORMAT else build_anchor_record(
            checkpoint, [], backend=backend or "checkpoint_file"
        ),
    )


class AnchorBackend(ABC):
    """Publish and fetch signed checkpoints outside the ledger rollback domain."""

    name: str
    implemented: bool

    @abstractmethod
    def publish(self, record: Mapping[str, Any]) -> Dict[str, Any]:
        """Persist an anchor record. Must refuse silent overwrite."""

    @abstractmethod
    def latest(self) -> Optional[AnchorRecord]:
        """Return the newest published record, or None if the store is empty."""

    @abstractmethod
    def fetch(self, checkpoint_id: str) -> AnchorRecord:
        """Return one published record by checkpoint id."""

    def list_records(self) -> List[AnchorRecord]:
        """Return every published record. Default implementations may override."""
        latest = self.latest()
        return [latest] if latest is not None else []


def _refuse_symlink(path: Path) -> None:
    if path.exists() and path.is_symlink():
        raise AnchorError("Refusing to use a symlink anchor path: " + str(path))


class DirectoryAnchorBackend(AnchorBackend):
    """Append-only local directory of anchor records.

    This backend is not write-once storage. A host administrator who can write
    the directory can still delete files. Keep the directory outside the
    database rollback domain.
    """

    name = "directory"
    implemented = True

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        _refuse_symlink(self.directory)
        if self.directory.exists() and not self.directory.is_dir():
            raise AnchorError("Anchor directory is not a directory: " + str(self.directory))
        self.directory.mkdir(parents=True, exist_ok=True)
        _refuse_symlink(self.directory)
        if not self.directory.is_dir():
            raise AnchorError("Anchor directory is not a directory: " + str(self.directory))

    def _path_for(self, checkpoint_id: str) -> Path:
        safe = "".join(ch for ch in checkpoint_id if ch.isalnum() or ch in {"_", "-"})
        if not safe or safe != checkpoint_id:
            raise AnchorError("Invalid checkpoint_id for directory anchor: " + repr(checkpoint_id))
        return self.directory / (safe + ".anchor.json")

    def publish(self, record: Mapping[str, Any]) -> Dict[str, Any]:
        parsed = parse_anchor_record(record, source="publish record")
        for existing in self.list_records():
            if parsed.checkpoint.head_seq < existing.checkpoint.head_seq:
                raise AnchorError(
                    "Refusing to publish a checkpoint behind existing anchor "
                    + existing.checkpoint.checkpoint_id
                )
            if (
                parsed.checkpoint.head_seq == existing.checkpoint.head_seq
                and parsed.checkpoint.head_hash != existing.checkpoint.head_hash
            ):
                raise AnchorError(
                    "Refusing to publish a conflicting checkpoint for head_seq="
                    + str(parsed.checkpoint.head_seq)
                )
        path = self._path_for(parsed.checkpoint.checkpoint_id)
        _refuse_symlink(path)
        payload = json.dumps(parsed.as_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        try:
            fd = os.open(str(path), flags, 0o644)
        except FileExistsError as exc:
            raise AnchorError(
                "Refusing to overwrite existing anchor " + parsed.checkpoint.checkpoint_id
            ) from exc
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            try:
                path.unlink()
            except OSError:
                pass
            raise
        return {
            "backend": self.name,
            "checkpoint_id": parsed.checkpoint.checkpoint_id,
            "path": str(path),
            "published_at": parsed.published_at,
            "timestamps": timestamp_notes(parsed.raw.get("independent_timestamp")),
        }

    def _load_file(self, path: Path) -> AnchorRecord:
        _refuse_symlink(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AnchorError("Anchor file could not be read: " + str(path) + ": " + str(exc)) from exc
        return parse_anchor_record(data, source=str(path))

    def list_records(self) -> List[AnchorRecord]:
        records: List[AnchorRecord] = []
        for path in sorted(self.directory.glob("*.anchor.json")):
            records.append(self._load_file(path))
        return records

    def latest(self) -> Optional[AnchorRecord]:
        records = self.list_records()
        if not records:
            return None
        return max(
            records,
            key=lambda item: (item.checkpoint.head_seq, item.checkpoint.event_count, item.checkpoint.checkpoint_id),
        )

    def fetch(self, checkpoint_id: str) -> AnchorRecord:
        path = self._path_for(checkpoint_id)
        if not path.is_file():
            raise AnchorError("Anchor not found: " + checkpoint_id)
        return self._load_file(path)


def _not_implemented_message(name: str) -> str:
    message = (
        name + " anchoring is defined but not implemented in this release. "
        "Use backend=directory, or leave anchoring disabled."
    )
    if name == "rfc3161_tsa":
        message += (
            " A TSA signs a digest but stores no checkpoints. For RFC 3161 timestamps, "
            "set timestamping.tsa_urls instead."
        )
    return message


class UnimplementedAnchorBackend(AnchorBackend):
    """Named backend that this release defines and does not implement."""

    implemented = False

    def __init__(self, name: str) -> None:
        if name not in DEFINED_BACKENDS or name in IMPLEMENTED_BACKENDS:
            raise AnchorError("Unknown unimplemented anchor backend: " + repr(name))
        self.name = name

    def _raise(self) -> None:
        raise AnchorBackendNotImplemented(_not_implemented_message(self.name))

    def publish(self, record: Mapping[str, Any]) -> Dict[str, Any]:
        self._raise()
        raise AssertionError("unreachable")

    def latest(self) -> Optional[AnchorRecord]:
        self._raise()
        raise AssertionError("unreachable")

    def fetch(self, checkpoint_id: str) -> AnchorRecord:
        self._raise()
        raise AssertionError("unreachable")

    def list_records(self) -> List[AnchorRecord]:
        self._raise()
        raise AssertionError("unreachable")


def backend_from_config(
    *,
    backend: str,
    directory: Optional[str] = None,
) -> Optional[AnchorBackend]:
    name = (backend or "none").strip().lower()
    if name in {"", "none"}:
        return None
    if name == "directory":
        if not directory:
            raise AnchorError("anchoring.backend=directory requires anchoring.directory")
        return DirectoryAnchorBackend(directory)
    if name in DEFINED_BACKENDS:
        return UnimplementedAnchorBackend(name)
    raise AnchorError("Unknown anchoring backend: " + repr(backend))


def attach_anchoring_from_config(ledger: Any, cfg: Any) -> None:
    """Attach a configured backend to a live ledger. Unimplemented backends fail closed."""
    anchoring = getattr(cfg, "anchoring", None)
    if anchoring is None:
        return
    backend_name = str(getattr(anchoring, "backend", "none") or "none")
    required = bool(getattr(anchoring, "required", False))
    directory = getattr(anchoring, "directory", None)
    if backend_name in {"", "none"}:
        if required:
            raise AnchorError(
                "anchoring.required is set but anchoring.backend is none; refusing to start"
            )
        ledger.require_anchored_checkpoint = False
        return
    backend = backend_from_config(backend=backend_name, directory=directory)
    if backend is None:
        return
    if not backend.implemented:
        raise AnchorBackendNotImplemented(_not_implemented_message(backend.name))
    ledger.attach_anchor_backend(backend, required=required)
