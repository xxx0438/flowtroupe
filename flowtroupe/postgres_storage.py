# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Shared multi-user / multi-host PostgreSQL storage backend for FlowTroupe.

Optional extra: pip install "flowtroupe[postgres]" (uses psycopg[binary]>=3.1).

Provides the exact same append-only, Ed25519-signed SHA-256 hash chain semantics as
SQLiteStorage, using transaction-scoped PostgreSQL advisory locks
(pg_advisory_xact_lock) so multiple processes and hosts can append concurrently
with strictly monotonic seq and unbroken prev_hash links.
"""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from flowtroupe.auth import Checkpoint, SigningKey
from flowtroupe.storage import (
    GENESIS_HASH,
    SCHEMA_SQL,
    SQLiteStorage,
    compute_event_hash,
    compute_event_signing_bytes,
)

# Deterministic 64-bit advisory lock key for FlowTroupe hash-chain serialization.
DEFAULT_PG_LOCK_KEY = 73428910531

_JSON_EXTRACT_EQ1_RE = re.compile(
    r"json_extract\(\s*([A-Za-z0-9_.]+)\s*,\s*'\$\.([A-Za-z0-9_]+)'\s*\)\s*=\s*1\b"
)
_JSON_EXTRACT_RE = re.compile(
    r"json_extract\(\s*([A-Za-z0-9_.]+)\s*,\s*'\$\.([A-Za-z0-9_]+)'\s*\)"
)


class _HybridRow(dict):
    """Row mapping that supports both row[col] and positional row[0] access."""

    def __init__(self, pairs: Sequence[Tuple[str, Any]]) -> None:
        super().__init__(pairs)
        self._values = tuple(v for _, v in pairs)

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


def translate_sqlite_sql_to_postgres(sql: str) -> str:
    """Translate FlowTroupe SQLite SQL dialect into PostgreSQL-compatible SQL."""
    stripped = sql.strip()
    if stripped.upper() == "PRAGMA MAIN.DATA_VERSION":
        return "SELECT COALESCE(MAX(seq), 0) AS data_version FROM events"
    if "sqlite_sequence" in stripped.lower():
        return "SELECT CASE WHEN is_called THEN last_value ELSE 0 END AS seq FROM events_seq_seq"

    translated = _JSON_EXTRACT_EQ1_RE.sub(
        r"((\1::jsonb ->> '\2') IN ('1', 'true'))",
        sql,
    )
    translated = _JSON_EXTRACT_RE.sub(
        r"(\1::jsonb ->> '\2')",
        translated,
    )

    out: List[str] = []
    in_single = False
    i = 0
    n = len(translated)
    while i < n:
        ch = translated[i]
        if ch == "'":
            out.append(ch)
            if in_single and i + 1 < n and translated[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single = not in_single
        elif ch == "?" and not in_single:
            out.append("%s")
        elif ch == "%" and not in_single:
            out.append("%%")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def build_postgres_schema_statements() -> List[str]:
    """Convert SCHEMA_SQL into individual PostgreSQL DDL statements + append-only triggers."""
    # Remove SQLite PRAGMA lines and SQLite CREATE TRIGGER ... END; blocks.
    ddl = re.sub(
        r"CREATE\s+TRIGGER\s+IF\s+NOT\s+EXISTS\s+.*?\bEND\s*;",
        "",
        SCHEMA_SQL,
        flags=re.IGNORECASE | re.DOTALL,
    )
    lines = [
        line
        for line in ddl.splitlines()
        if not line.strip().upper().startswith("PRAGMA ")
    ]
    ddl = "\n".join(lines)
    ddl = ddl.replace(
        "seq INTEGER PRIMARY KEY AUTOINCREMENT,",
        "seq BIGSERIAL PRIMARY KEY,",
    )
    ddl = re.sub(r"\bREAL\b", "DOUBLE PRECISION", ddl)
    stmts = [stmt.strip() for stmt in ddl.split(";") if stmt.strip()]
    stmts.extend(
        [
            "ALTER TABLE approvals ADD COLUMN IF NOT EXISTS invalidated INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE actions ADD COLUMN IF NOT EXISTS created_by_kind TEXT NOT NULL DEFAULT 'agent'",
            "ALTER TABLE actions ADD COLUMN IF NOT EXISTS action_label TEXT",
            "ALTER TABLE actions ADD COLUMN IF NOT EXISTS tainted INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE actions ADD COLUMN IF NOT EXISTS taint_source_ids_json TEXT NOT NULL DEFAULT '[]'",
            "ALTER TABLE permissions ADD COLUMN IF NOT EXISTS require_untainted INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE permissions ADD COLUMN IF NOT EXISTS max_amount_usd DOUBLE PRECISION",
            "ALTER TABLE principals ADD COLUMN IF NOT EXISTS public_key TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE principals ADD COLUMN IF NOT EXISTS key_id TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE events ADD COLUMN IF NOT EXISTS actor_id TEXT",
            "ALTER TABLE events ADD COLUMN IF NOT EXISTS key_id TEXT",
            "ALTER TABLE events ADD COLUMN IF NOT EXISTS signature TEXT",
            """CREATE TABLE IF NOT EXISTS provenance_nodes (
                node_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                ref_id TEXT NOT NULL,
                content_hash TEXT NOT NULL DEFAULT '',
                trust_level TEXT NOT NULL DEFAULT '',
                principal_id TEXT NOT NULL DEFAULT '',
                task_id TEXT,
                goal_id TEXT,
                recorded_at TEXT NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS idx_prov_nodes_ref ON provenance_nodes (kind, ref_id)",
            "CREATE INDEX IF NOT EXISTS idx_prov_nodes_task ON provenance_nodes (task_id)",
            "CREATE INDEX IF NOT EXISTS idx_prov_nodes_principal ON provenance_nodes (principal_id)",
            "CREATE INDEX IF NOT EXISTS idx_prov_nodes_goal ON provenance_nodes (goal_id)",
            """CREATE TABLE IF NOT EXISTS provenance_edges (
                edge_id TEXT PRIMARY KEY,
                src_node_id TEXT NOT NULL,
                dst_node_id TEXT NOT NULL,
                influence_type TEXT NOT NULL,
                evidence TEXT NOT NULL,
                confidence DOUBLE PRECISION NOT NULL,
                claims_llm_influence INTEGER NOT NULL DEFAULT 0,
                recorded_at TEXT NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS idx_prov_edges_src ON provenance_edges (src_node_id)",
            "CREATE INDEX IF NOT EXISTS idx_prov_edges_dst ON provenance_edges (dst_node_id)",
            "CREATE INDEX IF NOT EXISTS idx_prov_edges_type ON provenance_edges (influence_type)",
            """CREATE OR REPLACE FUNCTION flowtroupe_forbid_event_mutation()
RETURNS TRIGGER AS $ft_fn$
BEGIN
    RAISE EXCEPTION 'FlowTroupe events table is append-only: UPDATE/DELETE is forbidden';
END;
$ft_fn$ LANGUAGE plpgsql""",
            "DROP TRIGGER IF EXISTS trg_events_no_mutation ON events",
            """CREATE TRIGGER trg_events_no_mutation
BEFORE UPDATE OR DELETE ON events
FOR EACH ROW EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_events_no_truncate ON events",
            """CREATE TRIGGER trg_events_no_truncate
BEFORE TRUNCATE ON events
FOR EACH STATEMENT EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_checkpoints_no_mutation ON checkpoints",
            """CREATE TRIGGER trg_checkpoints_no_mutation
BEFORE UPDATE OR DELETE ON checkpoints
FOR EACH ROW EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_checkpoints_no_truncate ON checkpoints",
            """CREATE TRIGGER trg_checkpoints_no_truncate
BEFORE TRUNCATE ON checkpoints
FOR EACH STATEMENT EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            """CREATE TABLE IF NOT EXISTS anchor_receipts (
                checkpoint_id TEXT PRIMARY KEY,
                backend TEXT NOT NULL,
                receipt_json TEXT NOT NULL,
                published_at TEXT NOT NULL
            )""",
            "DROP TRIGGER IF EXISTS trg_anchor_receipts_no_mutation ON anchor_receipts",
            """CREATE TRIGGER trg_anchor_receipts_no_mutation
BEFORE UPDATE OR DELETE ON anchor_receipts
FOR EACH ROW EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_anchor_receipts_no_truncate ON anchor_receipts",
            """CREATE TRIGGER trg_anchor_receipts_no_truncate
BEFORE TRUNCATE ON anchor_receipts
FOR EACH STATEMENT EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_checkpoint_timestamps_no_mutation ON checkpoint_timestamps",
            """CREATE TRIGGER trg_checkpoint_timestamps_no_mutation
BEFORE UPDATE OR DELETE ON checkpoint_timestamps
FOR EACH ROW EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_checkpoint_timestamps_no_truncate ON checkpoint_timestamps",
            """CREATE TRIGGER trg_checkpoint_timestamps_no_truncate
BEFORE TRUNCATE ON checkpoint_timestamps
FOR EACH STATEMENT EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_event_batch_timestamps_no_mutation ON event_batch_timestamps",
            """CREATE TRIGGER trg_event_batch_timestamps_no_mutation
BEFORE UPDATE OR DELETE ON event_batch_timestamps
FOR EACH ROW EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_event_batch_timestamps_no_truncate ON event_batch_timestamps",
            """CREATE TRIGGER trg_event_batch_timestamps_no_truncate
BEFORE TRUNCATE ON event_batch_timestamps
FOR EACH STATEMENT EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_event_timestamps_no_mutation ON event_timestamps",
            """CREATE TRIGGER trg_event_timestamps_no_mutation
BEFORE UPDATE OR DELETE ON event_timestamps
FOR EACH ROW EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_event_timestamps_no_truncate ON event_timestamps",
            """CREATE TRIGGER trg_event_timestamps_no_truncate
BEFORE TRUNCATE ON event_timestamps
FOR EACH STATEMENT EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_user_audit_no_mutation ON user_audit_log",
            """CREATE TRIGGER trg_user_audit_no_mutation
BEFORE UPDATE OR DELETE ON user_audit_log
FOR EACH ROW EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_user_audit_no_truncate ON user_audit_log",
            """CREATE TRIGGER trg_user_audit_no_truncate
BEFORE TRUNCATE ON user_audit_log
FOR EACH STATEMENT EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_provenance_nodes_no_mutation ON provenance_nodes",
            """CREATE TRIGGER trg_provenance_nodes_no_mutation
BEFORE UPDATE OR DELETE ON provenance_nodes
FOR EACH ROW EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
            "DROP TRIGGER IF EXISTS trg_provenance_edges_no_mutation ON provenance_edges",
            """CREATE TRIGGER trg_provenance_edges_no_mutation
BEFORE UPDATE OR DELETE ON provenance_edges
FOR EACH ROW EXECUTE FUNCTION flowtroupe_forbid_event_mutation()""",
        ]
    )
    return stmts


class _PostgresCursorAdapter:
    """Minimal cursor adapter returning _HybridRow objects."""

    def __init__(self, cursor: Any) -> None:
        self._cursor = cursor

    def _wrap(self, row: Optional[Tuple[Any, ...]]) -> Optional[_HybridRow]:
        if row is None:
            return None
        cols = [d.name for d in (self._cursor.description or [])]
        return _HybridRow(list(zip(cols, row)))

    def fetchone(self) -> Optional[_HybridRow]:
        return self._wrap(self._cursor.fetchone())

    def fetchall(self) -> List[_HybridRow]:
        rows = self._cursor.fetchall()
        cols = [d.name for d in (self._cursor.description or [])]
        return [_HybridRow(list(zip(cols, r))) for r in rows]

    @property
    def rowcount(self) -> int:
        return int(self._cursor.rowcount)


class _PostgresConnAdapter:
    """SQLite-compatible connection facade over a psycopg PostgreSQL connection."""

    def __init__(self, pg_conn: Any) -> None:
        self._pg = pg_conn
        self._in_tx = False
        self._taint_cache: Optional[_PostgresTaskTaintCache] = None

    @property
    def in_transaction(self) -> bool:
        return self._in_tx

    def execute(self, sql: str, params: Sequence[Any] = ()) -> _PostgresCursorAdapter:
        pg_sql = translate_sqlite_sql_to_postgres(sql)
        cur = self._pg.cursor()
        if params:
            cur.execute(pg_sql, tuple(params))
        else:
            cur.execute(pg_sql)
        self._in_tx = True
        return _PostgresCursorAdapter(cur)

    def commit(self) -> None:
        self._pg.commit()
        self._in_tx = False
        if self._taint_cache is not None:
            self._taint_cache.on_commit()

    def rollback(self) -> None:
        self._pg.rollback()
        self._in_tx = False
        if self._taint_cache is not None:
            self._taint_cache.on_rollback()

    def close(self) -> None:
        self._pg.close()


class _PostgresTaskTaintCache:
    """Stateless pass-through taint cache for multi-host PostgreSQL (always reads fresh DB state)."""

    def begin_transaction(self) -> None:
        return None

    def on_commit(self) -> None:
        return None

    def on_rollback(self) -> None:
        return None

    def get(self, task_id: str) -> None:
        return None


class PostgresStorage:
    """PostgreSQL persistence layer for shared multi-user / multi-host ledgers.

    Uses pg_advisory_xact_lock inside each write transaction to guarantee
    strictly ordered, unbroken SHA-256 hash chains and Ed25519 signatures across
    concurrent processes and hosts.
    """

    def __init__(
        self,
        dsn: str,
        *,
        lock_key: int = DEFAULT_PG_LOCK_KEY,
    ) -> None:
        try:
            import psycopg
        except ImportError as exc:  # pragma: no cover - optional extra
            raise ImportError(
                'PostgreSQL backend requires the optional extra: pip install "flowtroupe[postgres]"'
            ) from exc

        self.db_path = dsn
        self.lock_key = int(lock_key)
        self.lock = threading.RLock()
        # Same verification caches as SQLiteStorage.verify_chain, which this class reuses.
        self._sig_ok_cache: Dict[int, Tuple[str, str]] = {}
        self._verified_event_fps: Dict[int, Tuple[Any, ...]] = {}
        self._action_hash_ok: Dict[str, Tuple[str, str, str, str]] = {}
        self._verify_snapshot: Optional[Dict[str, Any]] = None
        self._write_event_fps: Dict[int, Tuple[Any, ...]] = {}
        self._write_principals: Dict[str, Dict[str, Any]] = {}
        self._write_ever_had_human = False
        self._write_prev_hash = GENESIS_HASH
        self._write_integrity_token: Optional[Tuple[Any, ...]] = None
        pg_conn = psycopg.connect(dsn, autocommit=False)
        self.conn = _PostgresConnAdapter(pg_conn)
        try:
            self._init_schema()
            self.task_taint_cache = _PostgresTaskTaintCache()
            self.conn.commit()
        except BaseException:
            self.conn.close()
            raise

    def _init_schema(self) -> None:
        with self.lock:
            self.conn.execute("SELECT pg_advisory_xact_lock(?)", (self.lock_key,))
            for stmt in build_postgres_schema_statements():
                self.conn.execute(stmt)
            self.conn.commit()

    def begin_write(self) -> None:
        if not self.conn.in_transaction:
            self.conn.execute("SELECT pg_advisory_xact_lock(?)", (self.lock_key,))
            self.task_taint_cache.begin_transaction()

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
        signing_key: SigningKey,
        occurred_at: Optional[datetime] = None,
    ) -> _HybridRow:
        now = datetime.now(timezone.utc)
        occ_iso = (occurred_at or now).isoformat()
        rec_iso = now.isoformat()
        payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False)

        row = self.conn.execute(
            "SELECT event_hash FROM events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = row["event_hash"] if row else GENESIS_HASH

        eff_actor_id = signing_key.principal_id
        eff_key_id = signing_key.key_id
        sig_bytes = compute_event_signing_bytes(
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
            actor_id=eff_actor_id,
            key_id=eff_key_id,
        )
        eff_signature = signing_key.sign_bytes(sig_bytes)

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
            actor_id=eff_actor_id,
            key_id=eff_key_id,
            signature=eff_signature,
        )
        inserted = self.conn.execute(
            """
            INSERT INTO events (
                event_id, entity_type, entity_id, event_type,
                task_id, goal_id, payload_json, occurred_at, recorded_at,
                prev_hash, event_hash, actor_id, key_id, signature
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            RETURNING *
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
                eff_actor_id,
                eff_key_id,
                eff_signature,
            ),
        ).fetchone()
        assert inserted is not None
        return inserted

    def get_head(self) -> Tuple[int, int, str]:
        count_row = self.conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()
        count = int(count_row["c"]) if count_row else 0
        row = self.conn.execute(
            "SELECT seq, event_hash FROM events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if not row:
            return 0, 0, GENESIS_HASH
        return int(row["seq"]), count, str(row["event_hash"])

    def save_checkpoint(self, checkpoint: Checkpoint) -> None:
        self.conn.execute(
            """
            INSERT INTO checkpoints (
                checkpoint_id, head_seq, event_count, head_hash,
                created_at, signer_id, key_id, signature
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                checkpoint.checkpoint_id,
                checkpoint.head_seq,
                checkpoint.event_count,
                checkpoint.head_hash,
                checkpoint.created_at,
                checkpoint.signer_id,
                checkpoint.key_id,
                checkpoint.signature,
            ),
        )

    def list_checkpoints(self) -> List[Checkpoint]:
        rows = self.conn.execute(
            "SELECT * FROM checkpoints ORDER BY head_seq ASC, created_at ASC"
        ).fetchall()
        return [
            Checkpoint(
                checkpoint_id=r["checkpoint_id"],
                head_seq=int(r["head_seq"]),
                event_count=int(r["event_count"]),
                head_hash=r["head_hash"],
                created_at=r["created_at"],
                signer_id=r["signer_id"],
                key_id=r["key_id"],
                signature=r["signature"],
            )
            for r in rows
        ]

    def save_anchor_receipt(
        self, checkpoint_id: str, backend: str, receipt: Dict[str, Any], published_at: str
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO anchor_receipts (checkpoint_id, backend, receipt_json, published_at)
            VALUES (?, ?, ?, ?)
            """,
            (checkpoint_id, backend, json.dumps(receipt, sort_keys=True), published_at),
        )

    save_checkpoint_timestamp = SQLiteStorage.save_checkpoint_timestamp
    list_checkpoint_timestamps = SQLiteStorage.list_checkpoint_timestamps
    save_event_batch = SQLiteStorage.save_event_batch
    list_event_batches = SQLiteStorage.list_event_batches
    save_event_timestamp = SQLiteStorage.save_event_timestamp
    list_event_timestamps = SQLiteStorage.list_event_timestamps
    _reconcile_tables = SQLiteStorage._reconcile_tables
    _cached_event_signature_ok = SQLiteStorage._cached_event_signature_ok
    _verify_single_checkpoint = SQLiteStorage._verify_single_checkpoint
    verify_chain = SQLiteStorage.verify_chain
    _verify_chain_locked = SQLiteStorage._verify_chain_locked
    verify_chain_for_write = SQLiteStorage.verify_chain_for_write
    _clear_write_integrity_cache = SQLiteStorage._clear_write_integrity_cache
    _remember_write_events = SQLiteStorage._remember_write_events
    _write_integrity_state = SQLiteStorage._write_integrity_state
    checkpoint_write_integrity = SQLiteStorage.checkpoint_write_integrity
