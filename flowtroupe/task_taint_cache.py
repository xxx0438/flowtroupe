# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Connection-local memoized task and ancestor taint, invalidated by SQLite changes."""

from __future__ import annotations

import json
import sqlite3
from typing import Dict, List, Optional, Set, Tuple

from flowtroupe.taint import MAX_TAINT_SUMMARY_IDS, bound_taint_source_ids


class LedgerConnection(sqlite3.Connection):
    """SQLite connection that notifies the taint cache when a transaction rolls back."""

    task_taint_cache: Optional["TaskTaintCache"] = None

    def rollback(self) -> None:
        super().rollback()
        cache = self.task_taint_cache
        if cache is not None:
            cache.rolled_back()


class TaskTaintCache:
    """Cache the bounded taint summary of each task and all of its ancestors.

    A boolean decision always retains at least one source when any task in the
    chain is tainted. Temporary triggers track inserts, updates and deletes,
    including direct database writes; other connections are detected through
    SQLite's data_version.
    """

    def __init__(self, conn: LedgerConnection) -> None:
        self.conn = conn
        self.entries: Dict[str, Tuple[Optional[str], Tuple[str, ...]]] = {}
        self.children: Dict[str, Set[str]] = {}
        self.dirty: Set[str] = set()
        self.transaction_changes: Set[str] = set()
        conn.task_taint_cache = self
        conn.create_function("flowtroupe_task_taint_changed", 1, self._changed)

        statements: List[str] = [
            """CREATE TEMP TRIGGER ft_cache_tasks_insert AFTER INSERT ON main.tasks
               BEGIN SELECT flowtroupe_task_taint_changed(NEW.task_id); END""",
            """CREATE TEMP TRIGGER ft_cache_tasks_delete AFTER DELETE ON main.tasks
               BEGIN SELECT flowtroupe_task_taint_changed(OLD.task_id); END""",
            """CREATE TEMP TRIGGER ft_cache_tasks_update AFTER UPDATE ON main.tasks
               WHEN OLD.task_id IS NOT NEW.task_id OR OLD.parent_task_id IS NOT NEW.parent_task_id
               BEGIN
                 SELECT flowtroupe_task_taint_changed(OLD.task_id);
                 SELECT flowtroupe_task_taint_changed(NEW.task_id);
               END""",
        ]
        tables = [
            ("input_provenance", "task_id", "{r}.tainted = 1"),
            ("memory_events", "task_id", "{r}.tainted = 1"),
            (
                "events",
                "entity_id",
                "CASE WHEN {r}.event_type = 'task.assigned' "
                "THEN json_extract({r}.payload_json, '$.tainted') = 1 ELSE 0 END",
            ),
        ]
        for table, col, condition in tables:
            new = condition.format(r="NEW")
            old = condition.format(r="OLD")
            statements.extend(
                [
                    f"""CREATE TEMP TRIGGER ft_cache_{table}_insert AFTER INSERT ON main.{table}
                        WHEN {new}
                        BEGIN SELECT flowtroupe_task_taint_changed(NEW.{col}); END""",
                    f"""CREATE TEMP TRIGGER ft_cache_{table}_delete AFTER DELETE ON main.{table}
                        WHEN {old}
                        BEGIN SELECT flowtroupe_task_taint_changed(OLD.{col}); END""",
                    f"""CREATE TEMP TRIGGER ft_cache_{table}_update AFTER UPDATE ON main.{table}
                        WHEN ({old}) OR ({new})
                        BEGIN
                          SELECT flowtroupe_task_taint_changed(OLD.{col});
                          SELECT flowtroupe_task_taint_changed(NEW.{col});
                        END""",
                ]
            )
        for statement in statements:
            conn.execute(statement)
        self.data_version = self._data_version()

    def _data_version(self) -> int:
        return int(self.conn.execute("PRAGMA main.data_version").fetchone()[0])

    def _changed(self, task_id: Optional[str]) -> None:
        if task_id:
            self.dirty.add(task_id)
            self.transaction_changes.add(task_id)
        return None

    def clear(self) -> None:
        self.entries.clear()
        self.children.clear()
        self.dirty.clear()

    def begin_transaction(self) -> None:
        self.transaction_changes.clear()

    def rolled_back(self) -> None:
        self.dirty.update(self.transaction_changes)
        self.transaction_changes.clear()

    def _sync(self) -> None:
        version = self._data_version()
        if version != self.data_version:
            self.clear()
            self.data_version = version
            return
        if not self.dirty:
            return
        stack = list(self.dirty)
        self.dirty.clear()
        visited: Set[str] = set()
        while stack:
            tid = stack.pop()
            if tid in visited:
                continue
            visited.add(tid)
            kids = self.children.pop(tid, None)
            if kids:
                stack.extend(kids)
            entry = self.entries.pop(tid, None)
            if entry is not None and entry[0]:
                siblings = self.children.get(entry[0])
                if siblings is not None:
                    siblings.discard(tid)

    def _own_sources(self, tid: str) -> List[str]:
        out: List[str] = []
        # Each query filters tainted rows first; limits only bound the stored summary.
        for r in self.conn.execute(
            f"SELECT input_id FROM input_provenance WHERE task_id = ? AND tainted = 1 "
            f"ORDER BY rowid ASC LIMIT {MAX_TAINT_SUMMARY_IDS}",
            (tid,),
        ):
            out.append(r[0])
        for r in self.conn.execute(
            f"SELECT memory_event_id FROM memory_events WHERE task_id = ? AND tainted = 1 "
            f"ORDER BY rowid ASC LIMIT {MAX_TAINT_SUMMARY_IDS}",
            (tid,),
        ):
            out.append(r[0])
        for r in self.conn.execute(
            "SELECT entity_id, payload_json FROM events WHERE event_type = 'task.assigned' "
            "AND entity_id = ? AND json_extract(payload_json, '$.tainted') = 1 ORDER BY seq ASC",
            (tid,),
        ):
            p = json.loads(r[1])
            srcs = bound_taint_source_ids(p.get("taint_source_ids") or [f"handoff:{r[0]}"])
            out.extend(srcs or [f"handoff:{r[0]}"])
            if len(set(s for s in out if s)) >= MAX_TAINT_SUMMARY_IDS:
                break
        return bound_taint_source_ids(out)

    def get(self, task_id: str) -> List[str]:
        """Return cached ancestor-inclusive taint; walk only uncached parts of the chain."""
        self._sync()
        if not task_id:
            return []
        hit = self.entries.get(task_id)
        if hit is not None:
            return list(hit[1])

        path: List[Tuple[str, Optional[str]]] = []
        seen: Set[str] = set()
        cur: Optional[str] = task_id
        inherited: List[str] = []
        cycle = False
        while cur:
            cached = self.entries.get(cur)
            if cached is not None:
                inherited = list(cached[1])
                break
            if cur in seen:
                cycle = True
                break
            seen.add(cur)
            row = self.conn.execute(
                "SELECT parent_task_id FROM main.tasks WHERE task_id = ?", (cur,)
            ).fetchone()
            parent = row[0] if row is not None else None
            path.append((cur, parent))
            cur = parent

        def store(tid: str, parent: Optional[str], sources: List[str]) -> None:
            self.entries[tid] = (parent, tuple(sources))
            if parent:
                self.children.setdefault(parent, set()).add(tid)

        if cycle:
            combined: List[str] = []
            unique: Set[str] = set()
            for tid, _ in path:
                for sid in self._own_sources(tid):
                    if sid not in unique:
                        unique.add(sid)
                        combined.append(sid)
                if len(combined) >= MAX_TAINT_SUMMARY_IDS:
                    combined = combined[:MAX_TAINT_SUMMARY_IDS]
                    break
            for tid, parent in path:
                store(tid, parent, combined)
        else:
            for tid, parent in reversed(path):
                own = self._own_sources(tid)
                inherited = bound_taint_source_ids(own + inherited) if own else inherited
                store(tid, parent, inherited)
        return list(self.entries[task_id][1])
