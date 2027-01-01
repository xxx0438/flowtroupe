# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Watch a directory of markdown/JSON handoff files and record signed ledger events.

Agent identity is bound to the file path (directory name or ``agent_id__``
filename). Front-matter cannot claim a different agent. Symlinks, path escape,
and oversized files are refused. External or unspecified source markers taint
the recording agent. File contents are hashed; the ledger stores the hash and a
short title, not a second copy of secrets.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml

from flowtroupe.auth import SigningKey
from flowtroupe.config import HandoffWatchConfig
from flowtroupe.models import compute_content_hash

logger = logging.getLogger("flowtroupe.handoff_watch")

_HANDOFF_SUFFIXES = {".md", ".markdown", ".json", ".txt"}
_MAX_HANDOFF_BYTES = 256 * 1024
_TRUSTED_SOURCES = frozenset({"internal", "trusted"})
_UNTRUSTED_SOURCES = frozenset({"external", "untrusted", "web", "email", "inbound"})


def parse_front_matter(text: str) -> Tuple[Dict[str, Any], str]:
    if not text.startswith("---"):
        return {}, text
    rest = text[3:]
    if rest.startswith("\n"):
        rest = rest[1:]
    end = rest.find("\n---")
    if end < 0:
        return {}, text
    raw = rest[:end]
    body = rest[end + 4 :]
    if body.startswith("\n"):
        body = body[1:]
    data = yaml.safe_load(raw) or {}
    if not isinstance(data, dict):
        return {}, text
    return data, body


def _assert_safe_handoff_path(path: Path, watch_dir: Path) -> Path:
    if watch_dir.is_symlink():
        raise ValueError(f"handoff watch_dir must not be a symlink: {watch_dir}")
    if path.is_symlink():
        raise ValueError(f"handoff file must not be a symlink: {path}")
    resolved_watch = watch_dir.resolve()
    resolved = path.resolve()
    try:
        resolved.relative_to(resolved_watch)
    except ValueError as exc:
        raise ValueError(f"handoff file escapes watch_dir: {path}") from exc
    return resolved


def load_handoff_document(path: Path, *, watch_dir: Optional[Path] = None) -> Tuple[Dict[str, Any], Any, str]:
    if watch_dir is not None:
        _assert_safe_handoff_path(path, watch_dir)
    elif path.is_symlink():
        raise ValueError(f"handoff file must not be a symlink: {path}")
    size = path.stat().st_size
    if size > _MAX_HANDOFF_BYTES:
        raise ValueError(
            f"handoff file {path} is {size} bytes; limit is {_MAX_HANDOFF_BYTES} bytes"
        )
    raw = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            meta = dict(parsed.get("front_matter") or parsed.get("meta") or {})
            for key in (
                "agent_id",
                "from",
                "to",
                "to_principal_id",
                "kind",
                "external",
                "untrusted",
                "source",
                "title",
                "goal_id",
                "task_id",
            ):
                if key in parsed and key not in meta:
                    meta[key] = parsed[key]
            content = parsed.get("content", parsed)
            return meta, content, raw
        return {}, parsed, raw
    meta, body = parse_front_matter(raw)
    return meta, body, raw


def agent_id_from_path(path: Path, watch_dir: Path, index: int = 0) -> Optional[str]:
    try:
        rel = path.resolve().relative_to(watch_dir.resolve())
    except ValueError:
        return None
    parts = list(rel.parts)
    if not parts:
        return None
    if index < len(parts) - 1:
        candidate = parts[index]
        if candidate not in {".", ".."}:
            return candidate
    stem = path.stem
    if "__" in stem:
        prefix = stem.split("__", 1)[0]
        if prefix:
            return prefix
    return None


def resolve_agent_id(
    *,
    path: Path,
    watch_dir: Path,
    meta: Dict[str, Any],
    config: HandoffWatchConfig,
) -> str:
    from_meta = str(meta.get("agent_id") or meta.get("from") or "").strip()
    from_path = agent_id_from_path(path, watch_dir, config.path_agent_index) or ""
    if from_path and from_meta and from_path != from_meta:
        raise ValueError(
            f"handoff file {path} front-matter agent {from_meta!r} does not match path identity {from_path!r}"
        )
    mode = config.agent_id_from
    if mode == "front_matter":
        agent_id = from_meta or from_path
    elif mode == "path":
        agent_id = from_path
    else:
        agent_id = from_path or from_meta
    if not agent_id:
        raise ValueError(f"Could not determine agent id for handoff file {path}")
    if not from_path:
        raise ValueError(
            f"handoff file {path} is not bound to an agent directory or agent_id__ filename"
        )
    if from_path != agent_id:
        raise ValueError(
            f"handoff file {path} claimed agent {agent_id!r} is not constrained to path identity {from_path!r}"
        )
    return agent_id


def is_external_source(meta: Dict[str, Any]) -> bool:
    if bool(meta.get("external") or meta.get("untrusted")):
        return True
    source = str(meta.get("source") or "").strip().lower()
    if source in _UNTRUSTED_SOURCES:
        return True
    if source in _TRUSTED_SOURCES:
        return False
    if meta.get("external") is False and not source:
        return False
    # Fail closed: missing or unknown source is treated as untrusted.
    return True


def iter_handoff_files(watch_dir: Path) -> Iterable[Path]:
    if watch_dir.is_symlink():
        raise ValueError(f"handoff watch_dir must not be a symlink: {watch_dir}")
    if not watch_dir.exists():
        return []
    files: List[Path] = []
    for root, dirs, filenames in os.walk(watch_dir, followlinks=False):
        dirs[:] = [name for name in dirs if not (Path(root) / name).is_symlink()]
        for name in filenames:
            path = Path(root) / name
            if path.suffix.lower() in _HANDOFF_SUFFIXES:
                files.append(path)
    return sorted(files)


class FileHandoffWatcher:
    def __init__(
        self,
        ledger: Any,
        config: HandoffWatchConfig,
        *,
        keys: Optional[Dict[str, SigningKey]] = None,
    ) -> None:
        self.ledger = ledger
        self.config = config
        self.keys = dict(keys or {})
        for agent_id, key_file in config.keys.items():
            if agent_id not in self.keys:
                self.keys[agent_id] = SigningKey.from_file(agent_id, key_file)
        self._seen: Dict[str, str] = {}

    def scan_once(self) -> List[Dict[str, Any]]:
        watch_dir = Path(self.config.watch_dir)
        recorded: List[Dict[str, Any]] = []
        for path in iter_handoff_files(watch_dir):
            try:
                recorded_item = self._record_one(path, watch_dir)
            except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError) as exc:
                # One hostile or malformed file must not abort the rest of the scan.
                logger.warning("skipping handoff file %s: %s", path, exc)
                continue
            if recorded_item is not None:
                recorded.append(recorded_item)
        return recorded

    def _record_one(self, path: Path, watch_dir: Path) -> Optional[Dict[str, Any]]:
        meta, content, raw = load_handoff_document(path, watch_dir=watch_dir)
        content_hash = compute_content_hash({"path": str(path), "raw": raw})
        key = str(path.resolve())
        if self._seen.get(key) == content_hash:
            return None
        agent_id = resolve_agent_id(
            path=path, watch_dir=watch_dir, meta=meta, config=self.config
        )
        actor = self.keys.get(agent_id)
        if actor is None:
            raise ValueError(f"No signing key configured for handoff agent {agent_id!r}")
        tainted = is_external_source(meta)
        to_id = str(meta.get("to_principal_id") or meta.get("to") or "").strip() or None
        title = str(meta.get("title") or path.name)
        result = self.ledger.record_file_handoff(
            actor=actor,
            path=str(path),
            content_hash=content_hash,
            title=title,
            to_principal_id=to_id,
            tainted=tainted,
            goal_id=str(meta.get("goal_id") or self.config.default_goal_id or "") or None,
            task_id=str(meta.get("task_id") or self.config.default_task_id or "") or None,
            metadata={
                "kind": meta.get("kind") or "handoff",
                "source": meta.get("source") or "",
                "changed": key in self._seen,
            },
        )
        self._seen[key] = content_hash
        return result

    def watch(
        self,
        *,
        once: bool = False,
        max_cycles: Optional[int] = None,
        stop_event: Optional[Any] = None,
    ) -> None:
        cycles = 0
        while True:
            if stop_event is not None and stop_event.is_set():
                return
            self.scan_once()
            cycles += 1
            if once or (max_cycles is not None and cycles >= max_cycles):
                return
            wait_s = self.config.poll_seconds
            if stop_event is not None:
                if stop_event.wait(wait_s):
                    return
            else:
                time.sleep(wait_s)
