# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Watch a directory of markdown/JSON handoff files and record signed ledger events.

Agent identity comes from YAML front-matter and/or a path convention. External
or untrusted source markers taint the recording agent. File contents are hashed;
the ledger stores the hash and a short title, not a second copy of secrets.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml

from flowtroupe.auth import SigningKey
from flowtroupe.config import HandoffWatchConfig
from flowtroupe.models import compute_content_hash

_HANDOFF_SUFFIXES = {".md", ".markdown", ".json", ".txt"}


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


def load_handoff_document(path: Path) -> Tuple[Dict[str, Any], Any, str]:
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
        rel = Path(path.name)
    parts = list(rel.parts)
    if not parts:
        return None
    if index < len(parts) - 1:
        candidate = parts[index]
        if candidate not in {".", ".."}:
            return candidate
    stem = path.stem
    if "__" in stem:
        return stem.split("__", 1)[0]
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
    mode = config.agent_id_from
    if mode == "front_matter":
        agent_id = from_meta
    elif mode == "path":
        agent_id = from_path
    else:
        agent_id = from_meta or from_path
    if not agent_id:
        raise ValueError(f"Could not determine agent id for handoff file {path}")
    return agent_id


def is_external_source(meta: Dict[str, Any]) -> bool:
    if bool(meta.get("external") or meta.get("untrusted")):
        return True
    source = str(meta.get("source") or "").strip().lower()
    return source in {"external", "untrusted", "web", "email", "inbound"}


def iter_handoff_files(watch_dir: Path) -> Iterable[Path]:
    if not watch_dir.exists():
        return []
    files: List[Path] = []
    for path in sorted(watch_dir.rglob("*")):
        if path.is_file() and path.suffix.lower() in _HANDOFF_SUFFIXES:
            files.append(path)
    return files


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
            meta, content, raw = load_handoff_document(path)
            content_hash = compute_content_hash({"path": str(path), "raw": raw})
            key = str(path.resolve())
            if self._seen.get(key) == content_hash:
                continue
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
            recorded.append(result)
        return recorded

    def watch(self, *, once: bool = False, max_cycles: Optional[int] = None) -> None:
        cycles = 0
        while True:
            self.scan_once()
            cycles += 1
            if once or (max_cycles is not None and cycles >= max_cycles):
                return
            time.sleep(self.config.poll_seconds)
