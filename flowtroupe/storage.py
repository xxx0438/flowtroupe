# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""SQLite storage and append-only hash-chained event log for FlowTroupe."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

GENESIS_HASH = "sha256:" + ("0" * 64)

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS principals (
    principal_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    platform TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS goals (
    goal_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    metadata_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    goal_id TEXT NOT NULL,
    parent_task_id TEXT,
    from_principal_id TEXT NOT NULL,
    to_principal_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    title TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    span_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_dedup
    ON tasks (goal_id, to_principal_id, idempotency_key, status);
CREATE INDEX IF NOT EXISTS idx_tasks_parent ON tasks (parent_task_id);
CREATE INDEX IF NOT EXISTS idx_tasks_trace ON tasks (trace_id);

CREATE TABLE IF NOT EXISTS handoffs (
    handoff_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    from_principal_id TEXT NOT NULL,
    to_principal_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    traceparent TEXT NOT NULL,
    tracestate TEXT,
    is_duplicate INTEGER NOT NULL,
    duplicate_of_task_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_handoffs_task ON handoffs (task_id);

CREATE TABLE IF NOT EXISTS actions (
    action_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    goal_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL,
    content_json TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_by_kind TEXT NOT NULL DEFAULT 'agent',
    action_label TEXT,
    receipt_json TEXT,
    unapproved_execution INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_task ON actions (task_id);
CREATE INDEX IF NOT EXISTS idx_actions_status ON actions (status);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    approver_id TEXT NOT NULL,
    approver_kind TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    decided_at TEXT NOT NULL,
    expires_at TEXT,
    invalidated INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_approvals_action ON approvals (action_id);

CREATE TABLE IF NOT EXISTS decisions (
    decision_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    source TEXT NOT NULL,
    choice TEXT NOT NULL,
    confidence REAL NOT NULL,
    alternatives_json TEXT NOT NULL,
    model_version TEXT NOT NULL,
    raw_ref_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decisions_task ON decisions (task_id);

CREATE TABLE IF NOT EXISTS executions (
    execution_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    source TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    sandbox_id TEXT,
    job_id TEXT,
    network_policy_version TEXT NOT NULL,
    egress_blocked INTEGER NOT NULL,
    status TEXT NOT NULL,
    exit_code INTEGER,
    estimated_cost_usd REAL,
    measured_cost_usd REAL,
    started_at TEXT,
    finished_at TEXT,
    raw_record_json TEXT NOT NULL,
    imported_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_executions_task ON executions (task_id);

CREATE TABLE IF NOT EXISTS outcomes (
    outcome_id TEXT PRIMARY KEY,
    action_id TEXT,
    task_id TEXT,
    outcome_type TEXT NOT NULL,
    source TEXT NOT NULL,
    labels_json TEXT NOT NULL,
    consented INTEGER NOT NULL,
    occurred_at TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_outcomes_action ON outcomes (action_id);
CREATE INDEX IF NOT EXISTS idx_outcomes_task ON outcomes (task_id);

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    task_id TEXT,
    goal_id TEXT,
    payload_json TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_entity ON events (entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_events_task ON events (task_id);

CREATE TABLE IF NOT EXISTS usage_costs (
    cost_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    goal_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    category TEXT NOT NULL,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    source TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_costs_goal ON usage_costs (goal_id);
CREATE INDEX IF NOT EXISTS idx_costs_task ON usage_costs (task_id);
CREATE INDEX IF NOT EXISTS idx_costs_principal ON usage_costs (principal_id);

CREATE TABLE IF NOT EXISTS goal_budgets (
    goal_id TEXT PRIMARY KEY,
    max_cost_usd REAL NOT NULL,
    warn_ratio REAL NOT NULL DEFAULT 0.8,
    max_tokens INTEGER,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS permissions (
    permission_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target_pattern TEXT,
    granted_by TEXT NOT NULL,
    granted_at TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT,
    revoked_by TEXT
);
CREATE INDEX IF NOT EXISTS idx_permissions_agent ON permissions (agent_id);
"""


def compute_event_hash(
    *,
    event_id: str,
    entity_type: str,
    entity_id: str,
    event_type: str,
    task_id: Optional[str],
    goal_id: Optional[str],
    payload_json: str,
    occurred_at: str,
    recorded_at: str,
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "event_id": event_id,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "event_type": event_type,
            "task_id": task_id,
            "goal_id": goal_id,
            "payload_json": payload_json,
            "occurred_at": occurred_at,
            "recorded_at": recorded_at,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


class SQLiteStorage:
    """SQLite persistence layer with an append-only hash-chained event table."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        # timeout: wait up to 30s for another writer instead of failing fast with
        # "database is locked" when several processes share one ledger file.
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        # Serializes writers that share this connection across threads.
        self.lock = threading.RLock()
        self.conn.executescript(SCHEMA_SQL)
        self._migrate()
        self.conn.commit()

    def _migrate(self) -> None:
        """Add columns introduced after the initial schema to older database files."""
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(approvals)").fetchall()}
        if "invalidated" not in cols:
            self.conn.execute(
                "ALTER TABLE approvals ADD COLUMN invalidated INTEGER NOT NULL DEFAULT 0"
            )
        action_cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(actions)").fetchall()}
        if "created_by_kind" not in action_cols:
            # Legacy rows predate actor-kind recording; 'agent' keeps them gated (fail closed).
            self.conn.execute(
                "ALTER TABLE actions ADD COLUMN created_by_kind TEXT NOT NULL DEFAULT 'agent'"
            )
        if "action_label" not in action_cols:
            self.conn.execute("ALTER TABLE actions ADD COLUMN action_label TEXT")

    def begin_write(self) -> None:
        """Start a write transaction (RESERVED lock) so check-then-insert sequences are atomic
        across threads and processes. No-op if a transaction is already open."""
        if not self.conn.in_transaction:
            self.conn.execute("BEGIN IMMEDIATE")

    def close(self) -> None:
        self.conn.close()

    def append_event(
        self,
        *,
        event_id: str,
        entity_type: str,
        entity_id: str,
        event_type: str,
        task_id: Optional[str],
        goal_id: Optional[str],
        payload: Dict[str, Any],
        occurred_at: Optional[datetime] = None,
    ) -> sqlite3.Row:
        now = datetime.now(timezone.utc)
        occ_iso = (occurred_at or now).isoformat()
        rec_iso = now.isoformat()
        payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False)

        row = self.conn.execute(
            "SELECT event_hash FROM events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = row["event_hash"] if row else GENESIS_HASH
        event_hash = compute_event_hash(
            event_id=event_id,
            entity_type=entity_type,
            entity_id=entity_id,
            event_type=event_type,
            task_id=task_id,
            goal_id=goal_id,
            payload_json=payload_json,
            occurred_at=occ_iso,
            recorded_at=rec_iso,
            prev_hash=prev_hash,
        )
        cur = self.conn.execute(
            """
            INSERT INTO events (
                event_id, entity_type, entity_id, event_type,
                task_id, goal_id, payload_json, occurred_at, recorded_at,
                prev_hash, event_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                entity_type,
                entity_id,
                event_type,
                task_id,
                goal_id,
                payload_json,
                occ_iso,
                rec_iso,
                prev_hash,
                event_hash,
            ),
        )
        return self.conn.execute(
            "SELECT * FROM events WHERE seq = ?", (cur.lastrowid,)
        ).fetchone()

    def verify_chain(self) -> Tuple[bool, int, Optional[str]]:
        """Verify the append-only SHA-256 hash chain across all recorded events."""
        rows = self.conn.execute("SELECT * FROM events ORDER BY seq ASC").fetchall()
        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return (
                    False,
                    len(rows),
                    f"Chain break at seq={row['seq']} ({row['event_id']}): prev_hash mismatch",
                )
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
            )
            if recomputed != row["event_hash"]:
                return (
                    False,
                    len(rows),
                    f"Tampered event at seq={row['seq']} ({row['event_id']}): event_hash mismatch",
                )
            expected_prev = row["event_hash"]
        return True, len(rows), None
