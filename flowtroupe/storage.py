# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""SQLite storage and append-only, Ed25519-signed hash-chained event log for FlowTroupe."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from flowtroupe.fsperm import fchmod_fd
from flowtroupe.auth import (
    Checkpoint,
    SigningKey,
    canonical_json_bytes,
    verify_raw_signature,
)
from flowtroupe.models import compute_action_hash
from flowtroupe.task_taint_cache import LedgerConnection, TaskTaintCache

GENESIS_HASH = "sha256:" + ("0" * 64)


def classify_verify_failure(error: Optional[str]) -> str:
    """Map a verify_chain error string to a stable JSON code."""
    if not error:
        return "ok"
    text = error.lower()
    if "rollback" in text:
        return "rollback"
    if "truncat" in text:
        return "truncation"
    if "required but" in text and "anchor" in text:
        return "anchor_missing"
    if "signer" in text or "public-key history" in text or "public key" in text:
        return "checkpoint_signer"
    if "checkpoint" in text:
        return "checkpoint_mismatch"
    if "signature" in text or "unsigned" in text:
        return "signature_failure"
    return "modification"

HUMAN_ONLY_EVENT_TYPES = frozenset(
    {
        "principal.registered",
        "principal.kind_changed",
        "permission.granted",
        "permission.revoked",
        "permission.template_applied",
        "action.approved",
        "action.rejected",
        "checkpoint.created",
        "principal.taint_cleared",
        "budget.updated",
        "user.created",
        "user.disabled",
        "user.enabled",
        "user.role_changed",
        "user.password_reset",
        "user.login_succeeded",
        "user.token_created",
        "user.token_revoked",
        "coverage.item_registered",
        "coverage.class_asserted",
        "coverage.known_ungoverned",
    }
)

CONSOLE_AUDIT_EVENT_TYPES = frozenset(
    {
        "user.created",
        "user.disabled",
        "user.enabled",
        "user.role_changed",
        "user.password_reset",
        "user.login_succeeded",
        "user.token_created",
        "user.token_revoked",
    }
)

_ALL_REGISTERED_KINDS = frozenset({"human", "agent", "ci", "automation", "system"})

# Explicit per-event-type signer policy (NO default allow — unknown event types fail closed)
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
    "goal.created": _ALL_REGISTERED_KINDS,
    "goal.budget_set": _ALL_REGISTERED_KINDS,
    "task.assigned": _ALL_REGISTERED_KINDS,
    "task.in_progress": _ALL_REGISTERED_KINDS,
    "task.waiting": _ALL_REGISTERED_KINDS,
    "task.completed": _ALL_REGISTERED_KINDS,
    "task.failed": _ALL_REGISTERED_KINDS,
    "task.cancelled": _ALL_REGISTERED_KINDS,
    "task.status_changed": _ALL_REGISTERED_KINDS,
    "handoff.deduplicated": _ALL_REGISTERED_KINDS,
    "action.draft_registered": _ALL_REGISTERED_KINDS,
    "action.draft_updated": _ALL_REGISTERED_KINDS,
    "action.content_updated": _ALL_REGISTERED_KINDS,
    "action.status_updated": _ALL_REGISTERED_KINDS,
    "budget.updated": frozenset({"human"}),
    "action.approval_requested": _ALL_REGISTERED_KINDS,
    "action.approval_invalidated_by_taint": _ALL_REGISTERED_KINDS,
    "action.execution_blocked": _ALL_REGISTERED_KINDS,
    "action.executed": _ALL_REGISTERED_KINDS,
    "action.cancelled": _ALL_REGISTERED_KINDS,
    "action.failed": _ALL_REGISTERED_KINDS,
    "decision.attached": _ALL_REGISTERED_KINDS,
    "execution.imported": _ALL_REGISTERED_KINDS,
    "outcome.recorded": _ALL_REGISTERED_KINDS,
    "cost.recorded": _ALL_REGISTERED_KINDS,
    "metrics.recorded": _ALL_REGISTERED_KINDS,
    "input.recorded": _ALL_REGISTERED_KINDS,
    "credential.used": _ALL_REGISTERED_KINDS,
    "memory.written": _ALL_REGISTERED_KINDS,
    "memory.read": _ALL_REGISTERED_KINDS,
    "memory.rolled_back": _ALL_REGISTERED_KINDS,
    "principal.tainted": _ALL_REGISTERED_KINDS,
    "ledger.tamper_detected": _ALL_REGISTERED_KINDS,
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
    "policy.shadow_decision": _ALL_REGISTERED_KINDS,
    "handoff": _ALL_REGISTERED_KINDS,
    "step.recorded": _ALL_REGISTERED_KINDS,
    "coverage.item_registered": frozenset({"human"}),
    "coverage.class_asserted": frozenset({"human"}),
    "coverage.known_ungoverned": frozenset({"human"}),
    "coverage.adapter_reported": _ALL_REGISTERED_KINDS,
    "coverage.bypass_observed": _ALL_REGISTERED_KINDS,
    "provenance.node_recorded": _ALL_REGISTERED_KINDS,
    "provenance.edge_recorded": _ALL_REGISTERED_KINDS,
    "provenance.batch_recorded": _ALL_REGISTERED_KINDS,
}

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS principals (
    principal_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    platform TEXT NOT NULL,
    public_key TEXT NOT NULL DEFAULT '',
    key_id TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL,
    tainted INTEGER NOT NULL DEFAULT 0,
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
    tainted_at_approval INTEGER NOT NULL DEFAULT 0,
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
    event_hash TEXT NOT NULL,
    actor_id TEXT,
    key_id TEXT,
    signature TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_entity ON events (entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_events_task ON events (task_id);
CREATE INDEX IF NOT EXISTS idx_events_type_entity ON events (event_type, entity_id);

CREATE TRIGGER IF NOT EXISTS trg_events_no_update
BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe events table is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_events_no_delete
BEFORE DELETE ON events
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe events table is append-only: DELETE is forbidden');
END;

CREATE TABLE IF NOT EXISTS checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    head_seq INTEGER NOT NULL,
    event_count INTEGER NOT NULL,
    head_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    signer_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    signature TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_checkpoints_no_update
BEFORE UPDATE ON checkpoints
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe checkpoints table is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_checkpoints_no_delete
BEFORE DELETE ON checkpoints
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe checkpoints table is append-only: DELETE is forbidden');
END;

CREATE TABLE IF NOT EXISTS anchor_receipts (
    checkpoint_id TEXT PRIMARY KEY,
    backend TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    published_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_anchor_receipts_no_update
BEFORE UPDATE ON anchor_receipts
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe anchor_receipts table is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_anchor_receipts_no_delete
BEFORE DELETE ON anchor_receipts
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe anchor_receipts table is append-only: DELETE is forbidden');
END;

CREATE TABLE IF NOT EXISTS checkpoint_timestamps (
    checkpoint_id TEXT PRIMARY KEY,
    record_json TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_checkpoint_timestamps_no_update
BEFORE UPDATE ON checkpoint_timestamps
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe checkpoint_timestamps table is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_checkpoint_timestamps_no_delete
BEFORE DELETE ON checkpoint_timestamps
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe checkpoint_timestamps table is append-only: DELETE is forbidden');
END;

CREATE TABLE IF NOT EXISTS event_batch_timestamps (
    batch_id TEXT PRIMARY KEY,
    last_seq INTEGER NOT NULL,
    record_json TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_event_batch_timestamps_no_update
BEFORE UPDATE ON event_batch_timestamps
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe event_batch_timestamps table is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_event_batch_timestamps_no_delete
BEFORE DELETE ON event_batch_timestamps
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe event_batch_timestamps table is append-only: DELETE is forbidden');
END;

CREATE TABLE IF NOT EXISTS event_timestamps (
    seq INTEGER PRIMARY KEY,
    event_hash TEXT NOT NULL,
    record_json TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_event_timestamps_no_update
BEFORE UPDATE ON event_timestamps
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe event_timestamps table is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_event_timestamps_no_delete
BEFORE DELETE ON event_timestamps
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe event_timestamps table is append-only: DELETE is forbidden');
END;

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

CREATE TABLE IF NOT EXISTS step_metrics (
    metrics_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    goal_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    step_name TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER,
    input_tokens INTEGER,
    output_tokens INTEGER,
    cost_usd REAL,
    model TEXT,
    source TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_step_metrics_goal ON step_metrics (goal_id);
CREATE INDEX IF NOT EXISTS idx_step_metrics_task ON step_metrics (task_id);
CREATE INDEX IF NOT EXISTS idx_step_metrics_principal ON step_metrics (principal_id);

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
    revoked_by TEXT,
    require_untainted INTEGER NOT NULL DEFAULT 0,
    max_amount_usd REAL
);
CREATE INDEX IF NOT EXISTS idx_permissions_agent ON permissions (agent_id);

CREATE TABLE IF NOT EXISTS input_provenance (
    input_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    goal_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_label TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL,
    tainted INTEGER NOT NULL DEFAULT 0,
    recorded_by TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inputs_task ON input_provenance (task_id);
CREATE INDEX IF NOT EXISTS idx_inputs_goal ON input_provenance (goal_id);

CREATE TABLE IF NOT EXISTS credential_uses (
    use_id TEXT PRIMARY KEY,
    action_id TEXT,
    task_id TEXT,
    goal_id TEXT,
    principal_id TEXT NOT NULL,
    credential_ref TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    permission_id TEXT,
    metadata_json TEXT NOT NULL,
    used_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_creds_action ON credential_uses (action_id);
CREATE INDEX IF NOT EXISTS idx_creds_task ON credential_uses (task_id);
CREATE INDEX IF NOT EXISTS idx_creds_principal ON credential_uses (principal_id);

CREATE TABLE IF NOT EXISTS memory_events (
    memory_event_id TEXT PRIMARY KEY,
    memory_key TEXT NOT NULL,
    operation TEXT NOT NULL,
    task_id TEXT,
    goal_id TEXT,
    principal_id TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    parent_memory_event_id TEXT,
    tainted INTEGER NOT NULL DEFAULT 0,
    metadata_json TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_key ON memory_events (memory_key);
CREATE INDEX IF NOT EXISTS idx_memory_task ON memory_events (task_id);

CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    principal_id TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    encrypted_private_key TEXT NOT NULL,
    created_at TEXT NOT NULL,
    disabled_at TEXT,
    failed_login_count INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT
);

CREATE TABLE IF NOT EXISTS user_sessions (
    session_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_username ON user_sessions(username);

CREATE TABLE IF NOT EXISTS user_api_tokens (
    token_id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    label TEXT NOT NULL,
    encrypted_private_key TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT,
    last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_user_api_tokens_username ON user_api_tokens(username);

CREATE TABLE IF NOT EXISTS user_audit_log (
    audit_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    username TEXT,
    actor_username TEXT,
    client_ip TEXT,
    details_json TEXT NOT NULL,
    occurred_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_audit_occurred ON user_audit_log(occurred_at);

CREATE TABLE IF NOT EXISTS approval_open_tokens (
    token_hash TEXT PRIMARY KEY,
    action_id TEXT NOT NULL,
    approver_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_approval_open_tokens_action ON approval_open_tokens(action_id);

CREATE TABLE IF NOT EXISTS approval_view_sessions (
    session_hash TEXT PRIMARY KEY,
    action_id TEXT NOT NULL,
    approver_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approval_view_sessions_action ON approval_view_sessions(action_id);

CREATE TABLE IF NOT EXISTS coverage_inventory (
    item_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    runtime_id TEXT NOT NULL DEFAULT '',
    adapter_id TEXT NOT NULL DEFAULT '',
    wrap_declared INTEGER NOT NULL DEFAULT 0,
    execute_path_declared INTEGER NOT NULL DEFAULT 0,
    egress_enforced INTEGER NOT NULL DEFAULT 0,
    known_ungoverned INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    registered_by TEXT NOT NULL,
    registered_at TEXT NOT NULL,
    coverage_class TEXT NOT NULL DEFAULT 'unknown',
    asserted_by TEXT,
    asserted_at TEXT,
    UNIQUE(kind, name, runtime_id)
);

CREATE TABLE IF NOT EXISTS coverage_observations (
    observation_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    adapter TEXT NOT NULL DEFAULT '',
    principal_id TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    observed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS provenance_nodes (
    node_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    ref_id TEXT NOT NULL,
    content_hash TEXT NOT NULL DEFAULT '',
    trust_level TEXT NOT NULL DEFAULT '',
    principal_id TEXT NOT NULL DEFAULT '',
    task_id TEXT,
    goal_id TEXT,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prov_nodes_ref ON provenance_nodes (kind, ref_id);
CREATE INDEX IF NOT EXISTS idx_prov_nodes_task ON provenance_nodes (task_id);
CREATE INDEX IF NOT EXISTS idx_prov_nodes_principal ON provenance_nodes (principal_id);
CREATE INDEX IF NOT EXISTS idx_prov_nodes_goal ON provenance_nodes (goal_id);

CREATE TABLE IF NOT EXISTS provenance_edges (
    edge_id TEXT PRIMARY KEY,
    src_node_id TEXT NOT NULL,
    dst_node_id TEXT NOT NULL,
    influence_type TEXT NOT NULL,
    evidence TEXT NOT NULL,
    confidence REAL NOT NULL,
    claims_llm_influence INTEGER NOT NULL DEFAULT 0,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prov_edges_src ON provenance_edges (src_node_id);
CREATE INDEX IF NOT EXISTS idx_prov_edges_dst ON provenance_edges (dst_node_id);
CREATE INDEX IF NOT EXISTS idx_prov_edges_type ON provenance_edges (influence_type);

CREATE TRIGGER IF NOT EXISTS trg_user_audit_no_update
BEFORE UPDATE ON user_audit_log
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe user_audit_log table is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_user_audit_no_delete
BEFORE DELETE ON user_audit_log
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe user_audit_log table is append-only: DELETE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_provenance_nodes_no_update
BEFORE UPDATE ON provenance_nodes
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe provenance_nodes table is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_provenance_nodes_no_delete
BEFORE DELETE ON provenance_nodes
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe provenance_nodes table is append-only: DELETE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_provenance_edges_no_update
BEFORE UPDATE ON provenance_edges
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe provenance_edges table is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_provenance_edges_no_delete
BEFORE DELETE ON provenance_edges
BEGIN
    SELECT RAISE(ABORT, 'FlowTroupe provenance_edges table is append-only: DELETE is forbidden');
END;
"""


def sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _provenance_tables_diverge(
    conn: Any,
    replayed_provenance_nodes: Dict[str, Dict[str, Any]],
    replayed_provenance_edges: Dict[str, Dict[str, Any]],
) -> Optional[str]:
    """Compare materialized provenance tables to the hash-chain replay."""
    try:
        node_rows = conn.execute(
            """
            SELECT node_id, kind, ref_id, content_hash, trust_level,
                   principal_id, task_id, goal_id
            FROM provenance_nodes
            """
        ).fetchall()
    except Exception:
        if replayed_provenance_nodes:
            return "State tamper detected: provenance_nodes table is missing"
        node_rows = []
    if len(node_rows) != len(replayed_provenance_nodes):
        return "State tamper detected: provenance_nodes table diverges from hash-chained event log"
    for row in node_rows:
        expected = replayed_provenance_nodes.get(row[0])
        if expected is None:
            return "State tamper detected: provenance_nodes table diverges from hash-chained event log"
        if (
            expected.get("kind") != row[1]
            or expected.get("ref_id") != row[2]
            or (expected.get("content_hash") or "") != (row[3] or "")
            or (expected.get("trust_level") or "") != (row[4] or "")
            or (expected.get("principal_id") or "") != (row[5] or "")
            or expected.get("task_id") != row[6]
            or expected.get("goal_id") != row[7]
        ):
            return "State tamper detected: provenance_nodes table diverges from hash-chained event log"

    try:
        edge_rows = conn.execute(
            """
            SELECT edge_id, src_node_id, dst_node_id, influence_type,
                   evidence, confidence, claims_llm_influence
            FROM provenance_edges
            """
        ).fetchall()
    except Exception:
        if replayed_provenance_edges:
            return "State tamper detected: provenance_edges table is missing"
        edge_rows = []
    if len(edge_rows) != len(replayed_provenance_edges):
        return "State tamper detected: provenance_edges table diverges from hash-chained event log"
    for row in edge_rows:
        expected = replayed_provenance_edges.get(row[0])
        if expected is None:
            return "State tamper detected: provenance_edges table diverges from hash-chained event log"
        if (
            expected.get("src_node_id") != row[1]
            or expected.get("dst_node_id") != row[2]
            or expected.get("influence_type") != row[3]
            or expected.get("evidence") != row[4]
            or float(expected.get("confidence") or 0.0) != float(row[5] or 0.0)
            or int(expected.get("claims_llm_influence") or 0) != int(row[6] or 0)
        ):
            return "State tamper detected: provenance_edges table diverges from hash-chained event log"
    return None


def _replay_provenance_payload(
    payload: Dict[str, Any],
    replayed_provenance_nodes: Dict[str, Dict[str, Any]],
    replayed_provenance_edges: Dict[str, Dict[str, Any]],
) -> None:
    for node in payload.get("nodes") or []:
        replayed_provenance_nodes[str(node.get("node_id"))] = {
            "kind": node.get("kind"),
            "ref_id": node.get("ref_id"),
            "content_hash": node.get("content_hash") or "",
            "trust_level": node.get("trust_level") or "",
            "principal_id": node.get("principal_id") or "",
            "task_id": node.get("task_id"),
            "goal_id": node.get("goal_id"),
        }
    for edge in payload.get("edges") or []:
        replayed_provenance_edges[str(edge.get("edge_id"))] = {
            "src_node_id": edge.get("src_node_id"),
            "dst_node_id": edge.get("dst_node_id"),
            "influence_type": edge.get("influence_type"),
            "evidence": edge.get("evidence"),
            "confidence": float(edge.get("confidence") or 0.0),
            "claims_llm_influence": 1 if edge.get("claims_llm_influence") else 0,
        }


def compute_event_signing_bytes(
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
    actor_id: Optional[str],
    key_id: Optional[str],
) -> bytes:
    return canonical_json_bytes(
        {
            "v": 1,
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
            "actor_id": actor_id,
            "key_id": key_id,
        }
    )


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
    actor_id: Optional[str] = None,
    key_id: Optional[str] = None,
    signature: Optional[str] = None,
) -> str:
    body: Dict[str, Any] = {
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
    }
    if actor_id is not None or key_id is not None or signature is not None:
        body["actor_id"] = actor_id
        body["key_id"] = key_id
        body["signature"] = signature
    canonical = canonical_json_bytes(body)
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def _clone_replay_map(src: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Copy replayed table rows without generic deepcopy."""
    out: Dict[str, Dict[str, Any]] = {}
    for key, value in src.items():
        cloned = dict(value)
        ids = cloned.get("taint_source_ids")
        if isinstance(ids, list):
            cloned["taint_source_ids"] = list(ids)
        out[key] = cloned
    return out


def _event_row_fingerprint(row: Any) -> Tuple[Any, ...]:
    """Exact stored fields that feed the event hash and signature."""
    return (
        row["event_id"],
        row["seq"],
        row["entity_type"],
        row["entity_id"],
        row["event_type"],
        row["task_id"],
        row["goal_id"],
        row["payload_json"],
        row["occurred_at"],
        row["recorded_at"],
        row["prev_hash"],
        row["event_hash"],
        row["actor_id"],
        row["key_id"],
        row["signature"],
    )


class SQLiteStorage:
    """SQLite persistence layer with an append-only, Ed25519-signed hash-chained event table."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            p = Path(self.db_path)
            if os.path.islink(self.db_path) or p.is_symlink():
                raise ValueError(f"Refusing to open symlinked ledger database path: {self.db_path}")
            p.parent.mkdir(parents=True, exist_ok=True)
            if not p.exists():
                flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                try:
                    fd = os.open(str(p), flags, 0o600)
                except FileExistsError:
                    pass
                else:
                    try:
                        fchmod_fd(fd, 0o600)
                    finally:
                        os.close(fd)
        self.conn = LedgerConnection(self.db_path, check_same_thread=False, timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.conn.executescript(SCHEMA_SQL)
        self._migrate()
        self.conn.commit()
        self.task_taint_cache = TaskTaintCache(self.conn)
        # Successful Ed25519 checks keyed by (seq, event_hash, public_key).
        # event_hash binds payload + signature, so a cache hit still fail-closes
        # if any stored field is later tampered: the hash is recomputed first.
        self._sig_ok_cache: Dict[int, Tuple[str, str]] = {}
        self._verified_event_fps: Dict[int, Tuple[Any, ...]] = {}
        self._action_hash_ok: Dict[str, Tuple[str, str]] = {}
        self._verify_snapshot: Optional[Dict[str, Any]] = None
        self._write_event_fps: Dict[int, Tuple[Any, ...]] = {}
        self._write_principals: Dict[str, Dict[str, Any]] = {}
        self._write_ever_had_human = False
        self._write_prev_hash = GENESIS_HASH
        self._write_integrity_token: Optional[Tuple[Any, ...]] = None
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
            self.conn.execute(
                "ALTER TABLE actions ADD COLUMN created_by_kind TEXT NOT NULL DEFAULT 'agent'"
            )
        if "action_label" not in action_cols:
            self.conn.execute("ALTER TABLE actions ADD COLUMN action_label TEXT")
        if "tainted" not in action_cols:
            self.conn.execute(
                "ALTER TABLE actions ADD COLUMN tainted INTEGER NOT NULL DEFAULT 0"
            )
        if "taint_source_ids_json" not in action_cols:
            self.conn.execute(
                "ALTER TABLE actions ADD COLUMN taint_source_ids_json TEXT NOT NULL DEFAULT '[]'"
            )
        perm_cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(permissions)").fetchall()}
        if "require_untainted" not in perm_cols:
            self.conn.execute(
                "ALTER TABLE permissions ADD COLUMN require_untainted INTEGER NOT NULL DEFAULT 0"
            )
        if "max_amount_usd" not in perm_cols:
            self.conn.execute("ALTER TABLE permissions ADD COLUMN max_amount_usd REAL")

        principal_cols = {
            r["name"] for r in self.conn.execute("PRAGMA table_info(principals)").fetchall()
        }
        if "public_key" not in principal_cols:
            self.conn.execute(
                "ALTER TABLE principals ADD COLUMN public_key TEXT NOT NULL DEFAULT ''"
            )
        if "key_id" not in principal_cols:
            self.conn.execute(
                "ALTER TABLE principals ADD COLUMN key_id TEXT NOT NULL DEFAULT ''"
            )

        event_cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(events)").fetchall()}
        if "actor_id" not in event_cols:
            self.conn.execute("ALTER TABLE events ADD COLUMN actor_id TEXT")
        if "key_id" not in event_cols:
            self.conn.execute("ALTER TABLE events ADD COLUMN key_id TEXT")
        if "signature" not in event_cols:
            self.conn.execute("ALTER TABLE events ADD COLUMN signature TEXT")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS anchor_receipts (
                checkpoint_id TEXT PRIMARY KEY,
                backend TEXT NOT NULL,
                receipt_json TEXT NOT NULL,
                published_at TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS checkpoint_timestamps (
                checkpoint_id TEXT PRIMARY KEY,
                record_json TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_checkpoint_timestamps_no_update
            BEFORE UPDATE ON checkpoint_timestamps
            BEGIN
                SELECT RAISE(ABORT, 'FlowTroupe checkpoint_timestamps table is append-only: UPDATE is forbidden');
            END
            """
        )
        self.conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_checkpoint_timestamps_no_delete
            BEFORE DELETE ON checkpoint_timestamps
            BEGIN
                SELECT RAISE(ABORT, 'FlowTroupe checkpoint_timestamps table is append-only: DELETE is forbidden');
            END
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS event_batch_timestamps (
                batch_id TEXT PRIMARY KEY,
                last_seq INTEGER NOT NULL,
                record_json TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_event_batch_timestamps_no_update
            BEFORE UPDATE ON event_batch_timestamps
            BEGIN
                SELECT RAISE(ABORT, 'FlowTroupe event_batch_timestamps table is append-only: UPDATE is forbidden');
            END
            """
        )
        self.conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_event_batch_timestamps_no_delete
            BEFORE DELETE ON event_batch_timestamps
            BEGIN
                SELECT RAISE(ABORT, 'FlowTroupe event_batch_timestamps table is append-only: DELETE is forbidden');
            END
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS event_timestamps (
                seq INTEGER PRIMARY KEY,
                event_hash TEXT NOT NULL,
                record_json TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_event_timestamps_no_update
            BEFORE UPDATE ON event_timestamps
            BEGIN
                SELECT RAISE(ABORT, 'FlowTroupe event_timestamps table is append-only: UPDATE is forbidden');
            END
            """
        )
        self.conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_event_timestamps_no_delete
            BEFORE DELETE ON event_timestamps
            BEGIN
                SELECT RAISE(ABORT, 'FlowTroupe event_timestamps table is append-only: DELETE is forbidden');
            END
            """
        )

        # Additive coverage tables for databases created before the inventory schema.
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS coverage_inventory (
                item_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                name TEXT NOT NULL,
                runtime_id TEXT NOT NULL DEFAULT '',
                adapter_id TEXT NOT NULL DEFAULT '',
                wrap_declared INTEGER NOT NULL DEFAULT 0,
                execute_path_declared INTEGER NOT NULL DEFAULT 0,
                egress_enforced INTEGER NOT NULL DEFAULT 0,
                known_ungoverned INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                metadata_json TEXT NOT NULL DEFAULT '{}',
                registered_by TEXT NOT NULL,
                registered_at TEXT NOT NULL,
                coverage_class TEXT NOT NULL DEFAULT 'unknown',
                asserted_by TEXT,
                asserted_at TEXT,
                UNIQUE(kind, name, runtime_id)
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS coverage_observations (
                observation_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                name TEXT NOT NULL,
                adapter TEXT NOT NULL DEFAULT '',
                principal_id TEXT NOT NULL DEFAULT '',
                detail TEXT NOT NULL DEFAULT '',
                observed_at TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS provenance_nodes (
                node_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                ref_id TEXT NOT NULL,
                content_hash TEXT NOT NULL DEFAULT '',
                trust_level TEXT NOT NULL DEFAULT '',
                principal_id TEXT NOT NULL DEFAULT '',
                task_id TEXT,
                goal_id TEXT,
                recorded_at TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS provenance_edges (
                edge_id TEXT PRIMARY KEY,
                src_node_id TEXT NOT NULL,
                dst_node_id TEXT NOT NULL,
                influence_type TEXT NOT NULL,
                evidence TEXT NOT NULL,
                confidence REAL NOT NULL,
                claims_llm_influence INTEGER NOT NULL DEFAULT 0,
                recorded_at TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_prov_nodes_ref ON provenance_nodes (kind, ref_id)"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_prov_nodes_task ON provenance_nodes (task_id)"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_prov_nodes_principal ON provenance_nodes (principal_id)"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_prov_nodes_goal ON provenance_nodes (goal_id)"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_prov_edges_src ON provenance_edges (src_node_id)"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_prov_edges_dst ON provenance_edges (dst_node_id)"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_prov_edges_type ON provenance_edges (influence_type)"
        )
        self.conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_provenance_nodes_no_update
            BEFORE UPDATE ON provenance_nodes
            BEGIN
                SELECT RAISE(ABORT, 'FlowTroupe provenance_nodes table is append-only: UPDATE is forbidden');
            END
            """
        )
        self.conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_provenance_nodes_no_delete
            BEFORE DELETE ON provenance_nodes
            BEGIN
                SELECT RAISE(ABORT, 'FlowTroupe provenance_nodes table is append-only: DELETE is forbidden');
            END
            """
        )
        self.conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_provenance_edges_no_update
            BEFORE UPDATE ON provenance_edges
            BEGIN
                SELECT RAISE(ABORT, 'FlowTroupe provenance_edges table is append-only: UPDATE is forbidden');
            END
            """
        )
        self.conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_provenance_edges_no_delete
            BEFORE DELETE ON provenance_edges
            BEGIN
                SELECT RAISE(ABORT, 'FlowTroupe provenance_edges table is append-only: DELETE is forbidden');
            END
            """
        )

    def begin_write(self) -> None:
        if not self.conn.in_transaction:
            self.conn.execute("BEGIN IMMEDIATE")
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
    ) -> sqlite3.Row:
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
        cur = self.conn.execute(
            """
            INSERT INTO events (
                event_id, entity_type, entity_id, event_type,
                task_id, goal_id, payload_json, occurred_at, recorded_at,
                prev_hash, event_hash, actor_id, key_id, signature
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        )
        return self.conn.execute(
            "SELECT * FROM events WHERE seq = ?", (cur.lastrowid,)
        ).fetchone()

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

    def verify_chain(
        self,
        *,
        anchor_checkpoint: Optional[Checkpoint] = None,
        anchor_public_keys: Optional[List[Dict[str, Any]]] = None,
        anchor_source: str = "external",
    ) -> Tuple[bool, int, Optional[str]]:
        """Verify hash chain, mandatory Ed25519 event signatures + actor authorization,
        tail truncation checks, full state-table reconciliation, and human-signed checkpoints."""
        # Hold the storage lock for the whole read. Outbound helpers call this
        # outside a write transaction; without the lock, reconciliation can see
        # another thread's half-finished table update and report a false tamper.
        with self.lock:
            return self._verify_chain_locked(
                anchor_checkpoint=anchor_checkpoint,
                anchor_public_keys=anchor_public_keys,
                anchor_source=anchor_source,
            )

    def _verify_chain_locked(
        self,
        *,
        anchor_checkpoint: Optional[Checkpoint] = None,
        anchor_public_keys: Optional[List[Dict[str, Any]]] = None,
        anchor_source: str = "external",
    ) -> Tuple[bool, int, Optional[str]]:
        rows = self.conn.execute("SELECT * FROM events ORDER BY seq ASC").fetchall()
        expected_prev = GENESIS_HASH

        replayed_principals: Dict[str, Dict[str, Any]] = {}
        replayed_permissions: Dict[str, Dict[str, Any]] = {}
        replayed_actions: Dict[str, Dict[str, Any]] = {}
        replayed_approvals: Dict[str, Dict[str, Any]] = {}
        replayed_tasks: Dict[str, Dict[str, Any]] = {}
        replayed_handoffs: Dict[str, Dict[str, Any]] = {}
        replayed_decisions: Dict[str, Dict[str, Any]] = {}
        replayed_outcomes: Dict[str, Dict[str, Any]] = {}
        replayed_costs: Dict[str, Dict[str, Any]] = {}
        replayed_metrics: Dict[str, Dict[str, Any]] = {}
        replayed_budgets: Dict[str, Dict[str, Any]] = {}
        replayed_inputs: Dict[str, Dict[str, Any]] = {}
        replayed_credentials: Dict[str, Dict[str, Any]] = {}
        replayed_memory: Dict[str, Dict[str, Any]] = {}
        replayed_coverage: Dict[str, Dict[str, Any]] = {}
        replayed_observations: Dict[str, Dict[str, Any]] = {}
        replayed_provenance_nodes: Dict[str, Dict[str, Any]] = {}
        replayed_provenance_edges: Dict[str, Dict[str, Any]] = {}
        ever_had_human = False
        seq_to_hash: Dict[int, str] = {}
        verified_fps = getattr(self, "_verified_event_fps", None) or {}
        pending_fps: Dict[int, Tuple[Any, ...]] = {}
        prefix_intact = True
        start_at = 0
        snapshot = getattr(self, "_verify_snapshot", None)
        if snapshot and len(rows) >= int(snapshot.get("count") or 0):
            prefix_ok = True
            cached_count = int(snapshot["count"])
            cached_fps = snapshot.get("fps") or {}
            for row in rows[:cached_count]:
                seq = int(row["seq"])
                fingerprint = _event_row_fingerprint(row)
                if cached_fps.get(seq) != fingerprint:
                    prefix_ok = False
                    break
                pending_fps[seq] = fingerprint
            if prefix_ok:
                replayed_principals = _clone_replay_map(snapshot["replayed_principals"])
                replayed_permissions = _clone_replay_map(snapshot["replayed_permissions"])
                replayed_actions = _clone_replay_map(snapshot["replayed_actions"])
                replayed_approvals = _clone_replay_map(snapshot["replayed_approvals"])
                replayed_tasks = _clone_replay_map(snapshot["replayed_tasks"])
                replayed_handoffs = _clone_replay_map(snapshot["replayed_handoffs"])
                replayed_decisions = _clone_replay_map(snapshot["replayed_decisions"])
                replayed_outcomes = _clone_replay_map(snapshot["replayed_outcomes"])
                replayed_costs = _clone_replay_map(snapshot["replayed_costs"])
                replayed_metrics = _clone_replay_map(snapshot["replayed_metrics"])
                replayed_budgets = _clone_replay_map(snapshot["replayed_budgets"])
                replayed_inputs = _clone_replay_map(snapshot["replayed_inputs"])
                replayed_credentials = _clone_replay_map(snapshot["replayed_credentials"])
                replayed_memory = _clone_replay_map(snapshot["replayed_memory"])
                replayed_coverage = _clone_replay_map(snapshot.get("replayed_coverage") or {})
                replayed_observations = _clone_replay_map(snapshot.get("replayed_observations") or {})
                replayed_provenance_nodes = _clone_replay_map(
                    snapshot.get("replayed_provenance_nodes") or {}
                )
                replayed_provenance_edges = _clone_replay_map(
                    snapshot.get("replayed_provenance_edges") or {}
                )
                ever_had_human = bool(snapshot["ever_had_human"])
                seq_to_hash = dict(snapshot["seq_to_hash"])
                expected_prev = snapshot["expected_prev"]
                start_at = cached_count
            else:
                pending_fps = {}
                self._verify_snapshot = None

        for idx, row in enumerate(rows[start_at:], start=start_at + 1):
            seq = int(row["seq"])
            if row["prev_hash"] != expected_prev:
                self._verified_event_fps = {}
                self._verify_snapshot = None
                return (
                    False,
                    len(rows),
                    f"Chain break at seq={seq} ({row['event_id']}): prev_hash mismatch",
                )
            fingerprint = _event_row_fingerprint(row)
            skip_crypto = prefix_intact and verified_fps.get(seq) == fingerprint
            if not skip_crypto:
                prefix_intact = False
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
                    actor_id=row["actor_id"],
                    key_id=row["key_id"],
                    signature=row["signature"],
                )
                if recomputed != row["event_hash"]:
                    self._verified_event_fps = {}
                    self._verify_snapshot = None
                    return (
                        False,
                        len(rows),
                        f"Tampered event at seq={seq} ({row['event_id']}): event_hash mismatch",
                    )

            payload = json.loads(row["payload_json"])
            etype = row["event_type"]
            eid = row["entity_id"]

            # HIGH-1: Every event MUST carry a valid Ed25519 signature from an authorized principal.
            actor_id = row["actor_id"]
            key_id = row["key_id"]
            sig = row["signature"]
            if not actor_id or not key_id or not sig:
                self._verified_event_fps = {}
                self._verify_snapshot = None
                return (
                    False,
                    len(rows),
                    f"Unsigned event at seq={seq} ({row['event_id']}): every event must carry a valid Ed25519 signature",
                )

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
                signer_info = replayed_principals.get(actor_id)
                if not signer_info or not signer_info.get("public_key"):
                    self._verified_event_fps = {}
                    self._verify_snapshot = None
                    return (
                        False,
                        len(rows),
                        f"Event seq={seq} ({row['event_id']}) signed by unregistered principal {actor_id!r}",
                    )
                pub_key = signer_info["public_key"]
                actor_kind = signer_info["kind"]
                if key_id != signer_info.get("key_id"):
                    self._verified_event_fps = {}
                    self._verify_snapshot = None
                    return (
                        False,
                        len(rows),
                        f"Event seq={seq} ({row['event_id']}) key_id mismatch for principal {actor_id!r}",
                    )

            allowed_kinds = EVENT_ALLOWED_SIGNER_KINDS.get(etype)
            if allowed_kinds is None:
                self._verified_event_fps = {}
                self._verify_snapshot = None
                return (
                    False,
                    len(rows),
                    f"Undeclared event type at seq={seq} ({row['event_id']}): {etype!r} has no declared signer policy",
                )
            if actor_kind not in allowed_kinds:
                self._verified_event_fps = {}
                self._verify_snapshot = None
                return (
                    False,
                    len(rows),
                    f"Unauthorized signer at seq={seq} ({row['event_id']}): "
                    f"event {etype!r} requires signer in {sorted(allowed_kinds)}, got {actor_kind!r}",
                )

            if not skip_crypto and not self._cached_event_signature_ok(
                seq=seq,
                event_hash=str(row["event_hash"]),
                pub_key=pub_key,
                signature=str(sig),
                signing_fields=row,
                actor_id=str(actor_id),
                key_id=str(key_id),
            ):
                self._verified_event_fps = {}
                self._verify_snapshot = None
                return (
                    False,
                    len(rows),
                    f"Invalid Ed25519 signature at seq={seq} ({row['event_id']}) for actor {actor_id!r}",
                )

            pending_fps[seq] = fingerprint

            # Replay all materialized state tables & audit columns.
            if etype == "principal.registered":
                if str(payload.get("kind", "")) == "human":
                    ever_had_human = True
                replayed_principals[eid] = {
                    "name": str(payload.get("name", "")),
                    "kind": str(payload.get("kind", "")),
                    "public_key": str(payload.get("public_key", "")),
                    "key_id": str(payload.get("key_id", "")),
                    "tainted": 0,
                }
            elif etype == "principal.kind_changed":
                if eid in replayed_principals:
                    replayed_principals[eid]["kind"] = str(payload.get("new_kind", ""))
            elif etype == "principal.tainted":
                if eid in replayed_principals:
                    replayed_principals[eid]["tainted"] = 1
            elif etype == "principal.taint_cleared":
                if eid in replayed_principals:
                    replayed_principals[eid]["tainted"] = 0
            elif etype == "permission.granted":
                replayed_permissions[eid] = {
                    "agent_id": payload.get("agent_id"),
                    "action": payload.get("action"),
                    "target_pattern": payload.get("target_pattern"),
                    "granted_by": payload.get("granted_by"),
                    "granted_at": payload.get("granted_at"),
                    "expires_at": payload.get("expires_at"),
                    "revoked_at": None,
                    "revoked_by": None,
                    "require_untainted": 1 if payload.get("require_untainted") else 0,
                    "max_amount_usd": (
                        None
                        if payload.get("max_amount_usd") is None
                        else float(payload.get("max_amount_usd"))
                    ),
                }
            elif etype == "permission.revoked":
                if eid in replayed_permissions:
                    replayed_permissions[eid]["revoked_by"] = payload.get("revoked_by")
                    replayed_permissions[eid]["revoked_at"] = payload.get("revoked_at")
            elif etype == "action.draft_registered":
                replayed_actions[eid] = {
                    "action_type": payload.get("action_type"),
                    "target": payload.get("target", ""),
                    "content_hash": payload.get("content_hash"),
                    "content_json_sha256": payload.get("content_json_sha256"),
                    "status": payload.get("status"),
                    "created_by": payload.get("created_by"),
                    "created_by_kind": payload.get("created_by_kind"),
                    "action_label": payload.get("action_label"),
                    "unapproved_execution": 0,
                    "receipt_json_sha256": None,
                    "tainted": 1 if payload.get("tainted") else 0,
                    "taint_source_ids": list(payload.get("taint_source_ids") or []),
                }
            elif etype == "action.content_updated":
                if eid in replayed_actions:
                    replayed_actions[eid]["content_hash"] = payload.get("new_content_hash")
                    replayed_actions[eid]["content_json_sha256"] = payload.get(
                        "new_content_json_sha256"
                    )
                    replayed_actions[eid]["target"] = payload.get("new_target", "")
                    replayed_actions[eid]["status"] = payload.get("status")
                    if "tainted" in payload:
                        replayed_actions[eid]["tainted"] = 1 if payload.get("tainted") else 0
                    if "taint_source_ids" in payload:
                        replayed_actions[eid]["taint_source_ids"] = list(
                            payload.get("taint_source_ids") or []
                        )
                if payload.get("approval_invalidated"):
                    for apr in replayed_approvals.values():
                        if apr["action_id"] == eid:
                            apr["invalidated"] = 1
            elif etype == "action.approval_requested":
                if eid in replayed_actions:
                    replayed_actions[eid]["status"] = "awaiting_approval"
                if row["task_id"] and row["task_id"] in replayed_tasks:
                    replayed_tasks[row["task_id"]]["status"] = "awaiting_approval"
            elif etype == "policy.timeout_denied":
                if eid in replayed_actions:
                    replayed_actions[eid]["status"] = "rejected"
            elif etype == "policy.auto_approved":
                if eid in replayed_actions:
                    replayed_actions[eid]["status"] = "approved"
            elif etype in {"action.approved", "action.rejected"}:
                if eid in replayed_actions:
                    replayed_actions[eid]["status"] = payload.get(
                        "status", "approved" if etype == "action.approved" else "rejected"
                    )
                apr_id = payload.get("approval_id")
                if apr_id:
                    replayed_approvals[apr_id] = {
                        "action_id": eid,
                        "content_hash": payload.get("content_hash"),
                        "approver_id": payload.get("approver_id"),
                        "approver_kind": payload.get("approver_kind", "human"),
                        "decision": payload.get(
                            "decision", "approved" if etype == "action.approved" else "rejected"
                        ),
                        "reason": payload.get("reason", ""),
                        "expires_at": payload.get("expires_at"),
                        "tainted_at_approval": 1 if payload.get("tainted") else 0,
                        "invalidated": 0,
                    }
            elif etype == "action.approval_invalidated_by_taint":
                if eid in replayed_actions:
                    replayed_actions[eid]["status"] = "awaiting_approval"
                for apr in replayed_approvals.values():
                    if apr["action_id"] == eid:
                        apr["invalidated"] = 1
            elif etype == "action.executed":
                if eid in replayed_actions:
                    replayed_actions[eid]["status"] = "executed"
                    replayed_actions[eid]["unapproved_execution"] = (
                        1 if payload.get("unapproved_execution") else 0
                    )
                    replayed_actions[eid]["receipt_json_sha256"] = payload.get(
                        "receipt_json_sha256"
                    )
                    if "tainted" in payload:
                        replayed_actions[eid]["tainted"] = 1 if payload.get("tainted") else 0
                    if "taint_source_ids" in payload:
                        replayed_actions[eid]["taint_source_ids"] = list(
                            payload.get("taint_source_ids") or []
                        )
            elif etype == "action.status_updated":
                if eid in replayed_actions:
                    replayed_actions[eid]["status"] = payload.get("status")
            elif etype == "task.assigned":
                replayed_tasks[eid] = {
                    "goal_id": row["goal_id"],
                    "parent_task_id": payload.get("parent_task_id"),
                    "from_principal_id": payload.get("from"),
                    "to_principal_id": payload.get("to"),
                    "idempotency_key": payload.get("idempotency_key"),
                    "title": payload.get("title"),
                    "status": "assigned",
                }
                hid = payload.get("handoff_id")
                if hid:
                    replayed_handoffs[hid] = {
                        "task_id": eid,
                        "from_principal_id": payload.get("from"),
                        "to_principal_id": payload.get("to"),
                        "channel": payload.get("channel"),
                        "is_duplicate": 0,
                    }
            elif etype == "handoff.deduplicated":
                replayed_handoffs[eid] = {
                    "task_id": payload.get("duplicate_of_task_id") or row["task_id"],
                    "from_principal_id": payload.get("from"),
                    "to_principal_id": payload.get("to"),
                    "channel": payload.get("channel"),
                    "is_duplicate": 1,
                }
            elif row["entity_type"] == "task" and etype != "task.assigned" and etype.startswith("task."):
                if eid in replayed_tasks:
                    replayed_tasks[eid]["status"] = payload.get("status") or payload.get("new_status")
            elif etype == "decision.attached":
                replayed_decisions[eid] = {
                    "task_id": row["task_id"],
                    "source": payload.get("source"),
                    "choice": payload.get("choice"),
                    "confidence": float(payload.get("confidence", 0.0)),
                    "model_version": payload.get("model_version", ""),
                }
            elif etype == "outcome.recorded":
                replayed_outcomes[eid] = {
                    "action_id": payload.get("action_id"),
                    "task_id": row["task_id"],
                    "outcome_type": payload.get("outcome_type"),
                    "source": payload.get("source"),
                    "consented": 1 if payload.get("consented") else 0,
                }
            elif etype == "cost.recorded":
                replayed_costs[eid] = {
                    "task_id": row["task_id"],
                    "goal_id": row["goal_id"],
                    "principal_id": payload.get("principal_id"),
                    "category": payload.get("category"),
                    "input_tokens": int(payload.get("input_tokens", 0)),
                    "output_tokens": int(payload.get("output_tokens", 0)),
                    "cost_usd": float(payload.get("cost_usd", 0.0)),
                    "source": payload.get("source"),
                }
            elif etype == "metrics.recorded":
                replayed_metrics[eid] = {
                    "task_id": row["task_id"],
                    "goal_id": row["goal_id"],
                    "principal_id": payload.get("principal_id"),
                    "step_name": payload.get("step_name") or "",
                    "duration_ms": None if payload.get("duration_ms") is None else int(payload.get("duration_ms")),
                    "input_tokens": None if payload.get("input_tokens") is None else int(payload.get("input_tokens")),
                    "output_tokens": None if payload.get("output_tokens") is None else int(payload.get("output_tokens")),
                    "cost_usd": None if payload.get("cost_usd") is None else float(payload.get("cost_usd")),
                    "model": payload.get("model"),
                    "source": payload.get("source"),
                }
            elif etype == "budget.updated":
                replayed_budgets[eid] = {
                    "max_cost_usd": float(payload.get("max_cost_usd", 0.0)),
                    "warn_ratio": float(payload.get("warn_ratio", 0.8)),
                    "max_tokens": payload.get("max_tokens"),
                }
            elif etype == "input.recorded":
                replayed_inputs[eid] = {
                    "task_id": row["task_id"],
                    "goal_id": row["goal_id"],
                    "source_type": payload.get("source_type"),
                    "source_label": payload.get("source_label", ""),
                    "content_hash": payload.get("content_hash"),
                    "tainted": 1 if payload.get("tainted") else 0,
                    "recorded_by": payload.get("recorded_by"),
                    "metadata_json_sha256": payload.get("metadata_json_sha256"),
                }
            elif etype == "credential.used":
                replayed_credentials[eid] = {
                    "action_id": payload.get("action_id"),
                    "task_id": row["task_id"],
                    "goal_id": row["goal_id"],
                    "principal_id": payload.get("principal_id"),
                    "credential_ref": payload.get("credential_ref"),
                    "scope": payload.get("scope", ""),
                    "permission_id": payload.get("permission_id"),
                    "metadata_json_sha256": payload.get("metadata_json_sha256"),
                }
            elif etype in {"memory.written", "memory.read", "memory.rolled_back"}:
                replayed_memory[eid] = {
                    "memory_key": payload.get("memory_key"),
                    "operation": payload.get("operation"),
                    "task_id": row["task_id"],
                    "goal_id": row["goal_id"],
                    "principal_id": payload.get("principal_id"),
                    "content_hash": payload.get("content_hash"),
                    "parent_memory_event_id": payload.get("parent_memory_event_id"),
                    "tainted": 1 if payload.get("tainted") else 0,
                    "metadata_json_sha256": payload.get("metadata_json_sha256"),
                }
            elif etype in {
                "coverage.item_registered",
                "coverage.known_ungoverned",
            }:
                replayed_coverage[eid] = {
                    "kind": payload.get("kind"),
                    "name": payload.get("name"),
                    "runtime_id": payload.get("runtime_id") or "",
                    "adapter_id": payload.get("adapter_id") or "",
                    "wrap_declared": 1 if payload.get("wrap_declared") else 0,
                    "execute_path_declared": 1 if payload.get("execute_path_declared") else 0,
                    "egress_enforced": 1 if payload.get("egress_enforced") else 0,
                    "known_ungoverned": 1 if payload.get("known_ungoverned") else 0,
                    "coverage_class": payload.get("coverage_class") or "unknown",
                    "registered_by": payload.get("registered_by"),
                    "asserted_by": payload.get("asserted_by"),
                }
            elif etype == "coverage.adapter_reported":
                existing = replayed_coverage.get(eid)
                if existing is None:
                    replayed_coverage[eid] = {
                        "kind": payload.get("kind"),
                        "name": payload.get("name"),
                        "runtime_id": payload.get("runtime_id") or "",
                        "adapter_id": payload.get("adapter_id") or "",
                        "wrap_declared": 1 if payload.get("wrap_declared") else 0,
                        "execute_path_declared": 1 if payload.get("execute_path_declared") else 0,
                        "egress_enforced": 1 if payload.get("egress_enforced") else 0,
                        "known_ungoverned": 1 if payload.get("known_ungoverned") else 0,
                        "coverage_class": "unknown",
                        "registered_by": payload.get("registered_by"),
                        "asserted_by": None,
                    }
                else:
                    existing["wrap_declared"] = 1 if payload.get("wrap_declared") else existing["wrap_declared"]
                    existing["execute_path_declared"] = (
                        1 if payload.get("execute_path_declared") else existing["execute_path_declared"]
                    )
                    if payload.get("adapter_id"):
                        existing["adapter_id"] = payload.get("adapter_id")
            elif etype == "coverage.class_asserted":
                if eid in replayed_coverage:
                    replayed_coverage[eid]["coverage_class"] = payload.get("coverage_class") or "unknown"
                    replayed_coverage[eid]["asserted_by"] = payload.get("asserted_by")
                    replayed_coverage[eid]["wrap_declared"] = 1 if payload.get("wrap_declared") else replayed_coverage[eid]["wrap_declared"]
                    replayed_coverage[eid]["execute_path_declared"] = (
                        1 if payload.get("execute_path_declared") else replayed_coverage[eid]["execute_path_declared"]
                    )
                    replayed_coverage[eid]["egress_enforced"] = (
                        1 if payload.get("egress_enforced") else replayed_coverage[eid]["egress_enforced"]
                    )
            elif etype == "coverage.bypass_observed":
                replayed_observations[eid] = {
                    "kind": payload.get("kind"),
                    "name": payload.get("name"),
                    "adapter": payload.get("adapter") or "",
                    "principal_id": payload.get("principal_id") or "",
                    "detail": payload.get("detail") or "",
                }
            elif etype == "provenance.node_recorded":
                replayed_provenance_nodes[eid] = {
                    "kind": payload.get("kind"),
                    "ref_id": payload.get("ref_id"),
                    "content_hash": payload.get("content_hash") or "",
                    "trust_level": payload.get("trust_level") or "",
                    "principal_id": payload.get("principal_id") or "",
                    "task_id": payload.get("task_id") or row["task_id"],
                    "goal_id": payload.get("goal_id") or row["goal_id"],
                }
            elif etype == "provenance.edge_recorded":
                replayed_provenance_edges[eid] = {
                    "src_node_id": payload.get("src_node_id"),
                    "dst_node_id": payload.get("dst_node_id"),
                    "influence_type": payload.get("influence_type"),
                    "evidence": payload.get("evidence"),
                    "confidence": float(payload.get("confidence") or 0.0),
                    "claims_llm_influence": 1 if payload.get("claims_llm_influence") else 0,
                }
            elif etype == "provenance.batch_recorded":
                _replay_provenance_payload(
                    payload, replayed_provenance_nodes, replayed_provenance_edges
                )

            if etype in {
                "task.assigned",
                "input.recorded",
                "action.draft_registered",
                "action.approved",
                "action.rejected",
            }:
                _replay_provenance_payload(
                    payload.get("provenance") or {},
                    replayed_provenance_nodes,
                    replayed_provenance_edges,
                )

            seq_to_hash[seq] = row["event_hash"]
            expected_prev = row["event_hash"]

        # Local tail-truncation sanity check (external checkpoint anchoring is required for full protection).
        max_seq = int(rows[-1]["seq"]) if rows else 0
        seq_row = self.conn.execute(
            "SELECT seq FROM sqlite_sequence WHERE name = 'events'"
        ).fetchone()
        if seq_row is not None and int(seq_row["seq"]) > max_seq:
            self._verified_event_fps = {}
            self._verify_snapshot = None
            return (
                False,
                len(rows),
                f"Tail truncation detected: sqlite_sequence={seq_row['seq']} > max(events.seq)={max_seq}",
            )

        # External/anchored checkpoints are checked first so a ledger behind an
        # independent head is reported as rollback, not local truncation.
        if anchor_checkpoint is not None:
            cp_err = self._verify_single_checkpoint(
                anchor_checkpoint,
                replayed_principals=replayed_principals,
                seq_to_hash=seq_to_hash,
                event_count=len(rows),
                source=anchor_source or "external",
                anchor_public_keys=anchor_public_keys,
            )
            if cp_err is not None:
                self._verified_event_fps = {}
                self._verify_snapshot = None
                return False, len(rows), cp_err
        for cp in self.list_checkpoints():
            cp_err = self._verify_single_checkpoint(
                cp,
                replayed_principals=replayed_principals,
                seq_to_hash=seq_to_hash,
                event_count=len(rows),
                source="stored",
            )
            if cp_err is not None:
                self._verified_event_fps = {}
                self._verify_snapshot = None
                return False, len(rows), cp_err

        # Reconcile materialized tables against replayed event log.
        err = self._reconcile_tables(
            replayed_principals=replayed_principals,
            replayed_permissions=replayed_permissions,
            replayed_actions=replayed_actions,
            replayed_approvals=replayed_approvals,
            replayed_tasks=replayed_tasks,
            replayed_handoffs=replayed_handoffs,
            replayed_decisions=replayed_decisions,
            replayed_outcomes=replayed_outcomes,
            replayed_costs=replayed_costs,
            replayed_metrics=replayed_metrics,
            replayed_budgets=replayed_budgets,
            replayed_inputs=replayed_inputs,
            replayed_credentials=replayed_credentials,
            replayed_memory=replayed_memory,
            replayed_coverage=replayed_coverage,
            replayed_observations=replayed_observations,
            replayed_provenance_nodes=replayed_provenance_nodes,
            replayed_provenance_edges=replayed_provenance_edges,
        )
        if err is not None:
            self._verified_event_fps = {}
            self._verify_snapshot = None
            return False, len(rows), err

        self._verified_event_fps = pending_fps
        self._remember_write_events(rows, pending_fps, replayed_principals, ever_had_human, expected_prev)
        self._verify_snapshot = {
            "count": len(rows),
            "fps": pending_fps,
            "expected_prev": expected_prev,
            "ever_had_human": ever_had_human,
            "seq_to_hash": dict(seq_to_hash),
            "replayed_principals": replayed_principals,
            "replayed_permissions": replayed_permissions,
            "replayed_actions": replayed_actions,
            "replayed_approvals": replayed_approvals,
            "replayed_tasks": replayed_tasks,
            "replayed_handoffs": replayed_handoffs,
            "replayed_decisions": replayed_decisions,
            "replayed_outcomes": replayed_outcomes,
            "replayed_costs": replayed_costs,
            "replayed_metrics": replayed_metrics,
            "replayed_budgets": replayed_budgets,
            "replayed_inputs": replayed_inputs,
            "replayed_credentials": replayed_credentials,
            "replayed_memory": replayed_memory,
            "replayed_coverage": replayed_coverage,
            "replayed_observations": replayed_observations,
            "replayed_provenance_nodes": replayed_provenance_nodes,
            "replayed_provenance_edges": replayed_provenance_edges,
        }
        return True, len(rows), None

    def _clear_write_integrity_cache(self) -> None:
        self._write_event_fps = {}
        self._write_principals = {}
        self._write_ever_had_human = False
        self._write_prev_hash = GENESIS_HASH
        self._write_integrity_token = None

    def _write_integrity_state(self) -> Optional[Tuple[Any, ...]]:
        total_changes = getattr(self.conn, "total_changes", None)
        if total_changes is None:
            return None
        try:
            data_version = self.conn.execute("PRAGMA data_version").fetchone()
        except Exception:
            data_version = None
        version = None if data_version is None else data_version[0]
        head = self.conn.execute(
            "SELECT COUNT(*) AS n, MAX(seq) AS max_seq FROM events"
        ).fetchone()
        last = self.conn.execute(
            "SELECT event_hash FROM events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return (
            int(total_changes),
            version,
            int(head["n"] or 0),
            None if head["max_seq"] is None else int(head["max_seq"]),
            None if last is None else str(last["event_hash"]),
        )

    def checkpoint_write_integrity(self) -> None:
        """Record the post-write integrity token so the next write can skip a full scan."""
        if not self._write_event_fps:
            return
        self._write_integrity_token = self._write_integrity_state()

    def _remember_write_events(
        self,
        rows: List[Any],
        fps: Dict[int, Tuple[Any, ...]],
        principals: Dict[str, Dict[str, Any]],
        ever_had_human: bool,
        prev_hash: str,
    ) -> None:
        self._write_event_fps = dict(fps)
        self._write_principals = {
            pid: {
                "kind": str(info.get("kind") or ""),
                "public_key": str(info.get("public_key") or ""),
                "key_id": str(info.get("key_id") or ""),
            }
            for pid, info in principals.items()
        }
        self._write_ever_had_human = bool(ever_had_human)
        self._write_prev_hash = prev_hash
        if not rows:
            self._write_prev_hash = GENESIS_HASH

    def verify_chain_for_write(self) -> Tuple[bool, int, Optional[str]]:
        """Fail-closed write check. Skip a full verify only when the ledger is unchanged.

        ``total_changes`` and ``data_version`` catch same-connection and
        cross-connection tamper, including table-only edits. Any change falls
        back to ``verify_chain``.
        """
        token = self._write_integrity_state()
        if (
            token is not None
            and self._write_integrity_token == token
            and self._write_event_fps
        ):
            return True, int(token[2]), None
        ok, count, err = self.verify_chain()
        if not ok:
            self._clear_write_integrity_cache()
        else:
            self._write_integrity_token = self._write_integrity_state()
        return ok, count, err

    def _cached_event_signature_ok(
        self,
        *,
        seq: int,
        event_hash: str,
        pub_key: str,
        signature: str,
        signing_fields: Any,
        actor_id: str,
        key_id: str,
    ) -> bool:
        """Return True when this event's Ed25519 signature is valid.

        Cache hits require the same seq, recomputed event_hash, and signer public
        key. The hash is always recomputed by verify_chain before this lookup, so
        a tampered payload or signature cannot reuse a previous success.
        """
        cache = getattr(self, "_sig_ok_cache", None)
        if cache is None:
            cache = {}
            self._sig_ok_cache = cache
        cached = cache.get(seq)
        if cached == (event_hash, pub_key):
            return True
        sig_bytes = compute_event_signing_bytes(
            event_id=signing_fields["event_id"],
            entity_type=signing_fields["entity_type"],
            entity_id=signing_fields["entity_id"],
            event_type=signing_fields["event_type"],
            task_id=signing_fields["task_id"],
            goal_id=signing_fields["goal_id"],
            payload_json=signing_fields["payload_json"],
            occurred_at=signing_fields["occurred_at"],
            recorded_at=signing_fields["recorded_at"],
            prev_hash=signing_fields["prev_hash"],
            actor_id=actor_id,
            key_id=key_id,
        )
        ok = verify_raw_signature(pub_key, sig_bytes, signature)
        if ok:
            cache[seq] = (event_hash, pub_key)
        else:
            cache.pop(seq, None)
        return ok

    def _verify_single_checkpoint(
        self,
        cp: Checkpoint,
        *,
        replayed_principals: Dict[str, Dict[str, str]],
        seq_to_hash: Dict[int, str],
        event_count: int,
        source: str = "stored",
        anchor_public_keys: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[str]:
        anchored_signer = None
        if anchor_public_keys:
            for row in anchor_public_keys:
                if str(row.get("principal_id") or "") == cp.signer_id:
                    anchored_signer = {
                        "kind": str(row.get("kind") or ""),
                        "public_key": str(row.get("public_key") or ""),
                        "key_id": str(row.get("key_id") or ""),
                    }
                    break
        live_signer = replayed_principals.get(cp.signer_id)
        signer = anchored_signer or live_signer
        if not signer or not signer.get("public_key"):
            return f"Checkpoint {cp.checkpoint_id}: unknown signer {cp.signer_id!r}"
        # LOW-3: Only registered human principals may sign checkpoints.
        if signer.get("kind") != "human":
            return (
                f"Checkpoint {cp.checkpoint_id}: signer {cp.signer_id!r} has kind="
                f"{signer.get('kind')!r}, expected 'human'"
            )
        if cp.key_id and signer.get("key_id") and cp.key_id != signer.get("key_id"):
            return (
                f"Checkpoint {cp.checkpoint_id}: signer key_id does not match "
                f"public-key history for {cp.signer_id!r}"
            )
        if (
            anchored_signer
            and live_signer
            and live_signer.get("public_key")
            and live_signer.get("public_key") != anchored_signer.get("public_key")
        ):
            return (
                f"Checkpoint {cp.checkpoint_id}: live ledger public key for "
                f"{cp.signer_id!r} does not match the anchored key history"
            )
        if not verify_raw_signature(
            signer["public_key"],
            canonical_json_bytes(cp.signing_payload()),
            cp.signature,
        ):
            return f"Checkpoint {cp.checkpoint_id}: invalid Ed25519 signature"
        missing_head = event_count < cp.event_count or (
            cp.head_seq > 0 and cp.head_seq not in seq_to_hash
        )
        if missing_head:
            if source in {"external", "anchored"}:
                return (
                    f"Ledger rollback detected against anchored checkpoint {cp.checkpoint_id}: "
                    f"ledger has {event_count} events, checkpoint requires at least {cp.event_count}"
                )
            return (
                f"Tail truncation detected against checkpoint {cp.checkpoint_id}: "
                f"ledger has {event_count} events, checkpoint requires at least {cp.event_count}"
            )
        if cp.head_seq == 0:
            if cp.head_hash != GENESIS_HASH:
                return f"Checkpoint {cp.checkpoint_id}: genesis head_hash mismatch"
        else:
            actual_hash = seq_to_hash.get(cp.head_seq)
            if actual_hash != cp.head_hash:
                return (
                    f"Checkpoint {cp.checkpoint_id} mismatch at seq={cp.head_seq}: "
                    f"expected {cp.head_hash}, found {actual_hash}"
                )
        return None

    def save_anchor_receipt(self, checkpoint_id: str, backend: str, receipt: Dict[str, Any], published_at: str) -> None:
        self.conn.execute(
            """
            INSERT INTO anchor_receipts (checkpoint_id, backend, receipt_json, published_at)
            VALUES (?, ?, ?, ?)
            """,
            (checkpoint_id, backend, json.dumps(receipt, sort_keys=True), published_at),
        )

    def save_checkpoint_timestamp(self, checkpoint_id: str, record: Dict[str, Any]) -> None:
        self.conn.execute(
            "INSERT INTO checkpoint_timestamps (checkpoint_id, record_json) VALUES (?, ?)",
            (checkpoint_id, json.dumps(record, sort_keys=True)),
        )

    def save_event_batch(self, batch_id: str, last_seq: int, record: Dict[str, Any]) -> None:
        self.conn.execute(
            "INSERT INTO event_batch_timestamps (batch_id, last_seq, record_json) VALUES (?, ?, ?)",
            (batch_id, last_seq, json.dumps(record, sort_keys=True)),
        )

    def save_event_timestamp(self, seq: int, event_hash: str, record: Dict[str, Any]) -> None:
        self.conn.execute(
            "INSERT INTO event_timestamps (seq, event_hash, record_json) VALUES (?, ?, ?)",
            (seq, event_hash, json.dumps(record, sort_keys=True)),
        )

    def list_event_timestamps(self) -> Dict[int, Dict[str, Any]]:
        """Per-event RFC 3161 records by sequence. Nothing here is verified."""
        rows = self.conn.execute(
            "SELECT seq, event_hash, record_json FROM event_timestamps ORDER BY seq ASC"
        ).fetchall()
        records = {}
        for row in rows:
            record = json.loads(row["record_json"])
            record.setdefault("seq", int(row["seq"]))
            record.setdefault("event_hash", row["event_hash"])
            records[int(row["seq"])] = record
        return records

    def list_event_batches(self) -> List[Dict[str, Any]]:
        """Stored event-batch records, oldest first. Nothing here is verified."""
        rows = self.conn.execute(
            "SELECT record_json FROM event_batch_timestamps ORDER BY last_seq ASC"
        ).fetchall()
        return [json.loads(row["record_json"]) for row in rows]

    def list_checkpoint_timestamps(self) -> Dict[str, Dict[str, Any]]:
        """RFC 3161 token records by checkpoint id. Nothing here is verified."""
        rows = self.conn.execute(
            "SELECT checkpoint_id, record_json FROM checkpoint_timestamps"
        ).fetchall()
        return {row["checkpoint_id"]: json.loads(row["record_json"]) for row in rows}

    def _reconcile_tables(
        self,
        *,
        replayed_principals: Dict[str, Dict[str, str]],
        replayed_permissions: Dict[str, Dict[str, Any]],
        replayed_actions: Dict[str, Dict[str, Any]],
        replayed_approvals: Dict[str, Dict[str, Any]],
        replayed_tasks: Dict[str, Dict[str, Any]],
        replayed_handoffs: Dict[str, Dict[str, Any]],
        replayed_decisions: Dict[str, Dict[str, Any]],
        replayed_outcomes: Dict[str, Dict[str, Any]],
        replayed_costs: Dict[str, Dict[str, Any]],
        replayed_metrics: Dict[str, Dict[str, Any]],
        replayed_budgets: Dict[str, Dict[str, Any]],
        replayed_inputs: Dict[str, Dict[str, Any]],
        replayed_credentials: Dict[str, Dict[str, Any]],
        replayed_memory: Dict[str, Dict[str, Any]],
        replayed_coverage: Optional[Dict[str, Dict[str, Any]]] = None,
        replayed_observations: Optional[Dict[str, Dict[str, Any]]] = None,
        replayed_provenance_nodes: Optional[Dict[str, Dict[str, Any]]] = None,
        replayed_provenance_edges: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> Optional[str]:
        # Principals (including name, kind, public_key, key_id, tainted)
        db_principals = {
            r["principal_id"]: {
                "name": r["name"],
                "kind": r["kind"],
                "public_key": r["public_key"],
                "key_id": r["key_id"],
                "tainted": int(r["tainted"]),
            }
            for r in self.conn.execute(
                "SELECT principal_id, name, kind, public_key, key_id, tainted FROM principals"
            ).fetchall()
        }
        if db_principals != replayed_principals:
            return "State tamper detected: principals table diverges from hash-chained event log"

        # Permissions (including granted_at, expires_at, revoked_at, revoked_by)
        db_permissions = {
            r["permission_id"]: {
                "agent_id": r["agent_id"],
                "action": r["action"],
                "target_pattern": r["target_pattern"],
                "granted_by": r["granted_by"],
                "granted_at": r["granted_at"],
                "expires_at": r["expires_at"],
                "revoked_at": r["revoked_at"],
                "revoked_by": r["revoked_by"],
                "require_untainted": int(r["require_untainted"]),
                "max_amount_usd": (
                    None
                    if ("max_amount_usd" not in r.keys() or r["max_amount_usd"] is None)
                    else float(r["max_amount_usd"])
                ),
            }
            for r in self.conn.execute(
                """
                SELECT permission_id, agent_id, action, target_pattern,
                       granted_by, granted_at, expires_at, revoked_at, revoked_by,
                       require_untainted, max_amount_usd
                FROM permissions
                """
            ).fetchall()
        }
        if db_permissions != replayed_permissions:
            return "State tamper detected: permissions table diverges from hash-chained event log"

        # Actions (including content_json hash and recomputed binding hash)
        db_actions: Dict[str, Dict[str, Any]] = {}
        for r in self.conn.execute(
            """
            SELECT action_id, action_type, target, content_json, content_hash, status,
                   created_by, created_by_kind, action_label, unapproved_execution, receipt_json,
                   tainted, taint_source_ids_json
            FROM actions
            """
        ).fetchall():
            cached_action = (getattr(self, "_action_hash_ok", None) or {}).get(str(r["action_id"]))
            if cached_action == (r["content_json"], r["content_hash"], r["action_type"], r["target"]):
                expected_hash = r["content_hash"]
            else:
                try:
                    parsed_content = json.loads(r["content_json"])
                    expected_hash = compute_action_hash(r["action_type"], r["target"], parsed_content)
                except Exception:
                    return f"State tamper detected: corrupted content_json on action {r['action_id']}"
                if expected_hash != r["content_hash"]:
                    return (
                        f"State tamper detected: actions.content_json does not match content_hash "
                        f"for action {r['action_id']}"
                    )
                if not hasattr(self, "_action_hash_ok") or self._action_hash_ok is None:
                    self._action_hash_ok = {}
                self._action_hash_ok[str(r["action_id"])] = (
                    r["content_json"],
                    r["content_hash"],
                    r["action_type"],
                    r["target"],
                )
            db_actions[r["action_id"]] = {
                "action_type": r["action_type"],
                "target": r["target"],
                "content_hash": r["content_hash"],
                "content_json_sha256": sha256_text(r["content_json"]),
                "status": r["status"],
                "created_by": r["created_by"],
                "created_by_kind": r["created_by_kind"],
                "action_label": r["action_label"],
                "unapproved_execution": int(r["unapproved_execution"]),
                "receipt_json_sha256": (
                    sha256_text(r["receipt_json"]) if r["receipt_json"] is not None else None
                ),
                "tainted": int(r["tainted"]),
                "taint_source_ids": json.loads(r["taint_source_ids_json"] or "[]"),
            }
        if db_actions != replayed_actions:
            return "State tamper detected: actions table diverges from hash-chained event log"

        # Approvals (including expires_at and invalidated)
        db_approvals = {
            r["approval_id"]: {
                "action_id": r["action_id"],
                "content_hash": r["content_hash"],
                "approver_id": r["approver_id"],
                "approver_kind": r["approver_kind"],
                "decision": r["decision"],
                "reason": r["reason"] or "",
                "expires_at": r["expires_at"],
                "tainted_at_approval": int(r["tainted_at_approval"]),
                "invalidated": int(r["invalidated"]),
            }
            for r in self.conn.execute(
                """
                SELECT approval_id, action_id, content_hash, approver_id,
                       approver_kind, decision, reason, expires_at, tainted_at_approval, invalidated
                FROM approvals
                """
            ).fetchall()
        }
        if db_approvals != replayed_approvals:
            return "State tamper detected: approvals table diverges from hash-chained event log"

        # Tasks
        db_tasks = {
            r["task_id"]: {
                "goal_id": r["goal_id"],
                "parent_task_id": r["parent_task_id"],
                "from_principal_id": r["from_principal_id"],
                "to_principal_id": r["to_principal_id"],
                "idempotency_key": r["idempotency_key"],
                "title": r["title"],
                "status": r["status"],
            }
            for r in self.conn.execute(
                """
                SELECT task_id, goal_id, parent_task_id, from_principal_id,
                       to_principal_id, idempotency_key, title, status
                FROM tasks
                """
            ).fetchall()
        }
        if db_tasks != replayed_tasks:
            return "State tamper detected: tasks table diverges from hash-chained event log"

        # Handoffs
        db_handoffs = {
            r["handoff_id"]: {
                "task_id": r["task_id"],
                "from_principal_id": r["from_principal_id"],
                "to_principal_id": r["to_principal_id"],
                "channel": r["channel"],
                "is_duplicate": int(r["is_duplicate"]),
            }
            for r in self.conn.execute(
                "SELECT handoff_id, task_id, from_principal_id, to_principal_id, channel, is_duplicate FROM handoffs"
            ).fetchall()
        }
        if db_handoffs != replayed_handoffs:
            return "State tamper detected: handoffs table diverges from hash-chained event log"

        # Decisions
        db_decisions = {
            r["decision_id"]: {
                "task_id": r["task_id"],
                "source": r["source"],
                "choice": r["choice"],
                "confidence": float(r["confidence"]),
                "model_version": r["model_version"] or "",
            }
            for r in self.conn.execute(
                "SELECT decision_id, task_id, source, choice, confidence, model_version FROM decisions"
            ).fetchall()
        }
        if db_decisions != replayed_decisions:
            return "State tamper detected: decisions table diverges from hash-chained event log"

        # Outcomes
        db_outcomes = {
            r["outcome_id"]: {
                "action_id": r["action_id"],
                "task_id": r["task_id"],
                "outcome_type": r["outcome_type"],
                "source": r["source"],
                "consented": int(r["consented"]),
            }
            for r in self.conn.execute(
                "SELECT outcome_id, action_id, task_id, outcome_type, source, consented FROM outcomes"
            ).fetchall()
        }
        if db_outcomes != replayed_outcomes:
            return "State tamper detected: outcomes table diverges from hash-chained event log"

        # Usage costs
        db_costs = {
            r["cost_id"]: {
                "task_id": r["task_id"],
                "goal_id": r["goal_id"],
                "principal_id": r["principal_id"],
                "category": r["category"],
                "input_tokens": int(r["input_tokens"]),
                "output_tokens": int(r["output_tokens"]),
                "cost_usd": float(r["cost_usd"]),
                "source": r["source"],
            }
            for r in self.conn.execute(
                """
                SELECT cost_id, task_id, goal_id, principal_id, category,
                       input_tokens, output_tokens, cost_usd, source
                FROM usage_costs
                """
            ).fetchall()
        }
        if db_costs != replayed_costs:
            return "State tamper detected: usage_costs table diverges from hash-chained event log"

        # Step metrics (optional NULLs stay NULL; never coerced to zero)
        db_metrics = {
            r["metrics_id"]: {
                "task_id": r["task_id"],
                "goal_id": r["goal_id"],
                "principal_id": r["principal_id"],
                "step_name": r["step_name"] or "",
                "duration_ms": None if r["duration_ms"] is None else int(r["duration_ms"]),
                "input_tokens": None if r["input_tokens"] is None else int(r["input_tokens"]),
                "output_tokens": None if r["output_tokens"] is None else int(r["output_tokens"]),
                "cost_usd": None if r["cost_usd"] is None else float(r["cost_usd"]),
                "model": r["model"],
                "source": r["source"],
            }
            for r in self.conn.execute(
                """
                SELECT metrics_id, task_id, goal_id, principal_id, step_name,
                       duration_ms, input_tokens, output_tokens, cost_usd, model, source
                FROM step_metrics
                """
            ).fetchall()
        }
        if db_metrics != replayed_metrics:
            return "State tamper detected: step_metrics table diverges from hash-chained event log"

        # Goal budgets
        db_budgets = {
            r["goal_id"]: {
                "max_cost_usd": float(r["max_cost_usd"]),
                "warn_ratio": float(r["warn_ratio"]),
                "max_tokens": r["max_tokens"],
            }
            for r in self.conn.execute(
                "SELECT goal_id, max_cost_usd, warn_ratio, max_tokens FROM goal_budgets"
            ).fetchall()
        }
        if db_budgets != replayed_budgets:
            return "State tamper detected: goal_budgets table diverges from hash-chained event log"

        # Input provenance
        db_inputs = {
            r["input_id"]: {
                "task_id": r["task_id"],
                "goal_id": r["goal_id"],
                "source_type": r["source_type"],
                "source_label": r["source_label"] or "",
                "content_hash": r["content_hash"],
                "tainted": int(r["tainted"]),
                "recorded_by": r["recorded_by"],
                "metadata_json_sha256": sha256_text(r["metadata_json"]),
            }
            for r in self.conn.execute(
                """
                SELECT input_id, task_id, goal_id, source_type, source_label,
                       content_hash, tainted, recorded_by, metadata_json
                FROM input_provenance
                """
            ).fetchall()
        }
        if db_inputs != replayed_inputs:
            return "State tamper detected: input_provenance table diverges from hash-chained event log"

        # Credential uses
        db_creds = {
            r["use_id"]: {
                "action_id": r["action_id"],
                "task_id": r["task_id"],
                "goal_id": r["goal_id"],
                "principal_id": r["principal_id"],
                "credential_ref": r["credential_ref"],
                "scope": r["scope"] or "",
                "permission_id": r["permission_id"],
                "metadata_json_sha256": sha256_text(r["metadata_json"]),
            }
            for r in self.conn.execute(
                """
                SELECT use_id, action_id, task_id, goal_id, principal_id,
                       credential_ref, scope, permission_id, metadata_json
                FROM credential_uses
                """
            ).fetchall()
        }
        if db_creds != replayed_credentials:
            return "State tamper detected: credential_uses table diverges from hash-chained event log"

        # Shared memory provenance
        db_memory = {
            r["memory_event_id"]: {
                "memory_key": r["memory_key"],
                "operation": r["operation"],
                "task_id": r["task_id"],
                "goal_id": r["goal_id"],
                "principal_id": r["principal_id"],
                "content_hash": r["content_hash"],
                "parent_memory_event_id": r["parent_memory_event_id"],
                "tainted": int(r["tainted"]),
                "metadata_json_sha256": sha256_text(r["metadata_json"]),
            }
            for r in self.conn.execute(
                """
                SELECT memory_event_id, memory_key, operation, task_id, goal_id,
                       principal_id, content_hash, parent_memory_event_id, tainted, metadata_json
                FROM memory_events
                """
            ).fetchall()
        }
        if db_memory != replayed_memory:
            return "State tamper detected: memory_events table diverges from hash-chained event log"

        replayed_coverage = replayed_coverage or {}
        replayed_observations = replayed_observations or {}
        try:
            db_coverage = {
                r["item_id"]: {
                    "kind": r["kind"],
                    "name": r["name"],
                    "runtime_id": r["runtime_id"] or "",
                    "adapter_id": r["adapter_id"] or "",
                    "wrap_declared": int(r["wrap_declared"]),
                    "execute_path_declared": int(r["execute_path_declared"]),
                    "egress_enforced": int(r["egress_enforced"]),
                    "known_ungoverned": int(r["known_ungoverned"]),
                    "coverage_class": r["coverage_class"],
                    "registered_by": r["registered_by"],
                    "asserted_by": r["asserted_by"],
                }
                for r in self.conn.execute(
                    """
                    SELECT item_id, kind, name, runtime_id, adapter_id, wrap_declared,
                           execute_path_declared, egress_enforced, known_ungoverned,
                           coverage_class, registered_by, asserted_by
                    FROM coverage_inventory
                    """
                ).fetchall()
            }
        except Exception:
            db_coverage = {}
            if replayed_coverage:
                return "State tamper detected: coverage_inventory table is missing"
        if db_coverage != replayed_coverage:
            return "State tamper detected: coverage_inventory table diverges from hash-chained event log"

        try:
            db_observations = {
                r["observation_id"]: {
                    "kind": r["kind"],
                    "name": r["name"],
                    "adapter": r["adapter"] or "",
                    "principal_id": r["principal_id"] or "",
                    "detail": r["detail"] or "",
                }
                for r in self.conn.execute(
                    """
                    SELECT observation_id, kind, name, adapter, principal_id, detail
                    FROM coverage_observations
                    """
                ).fetchall()
            }
        except Exception:
            db_observations = {}
            if replayed_observations:
                return "State tamper detected: coverage_observations table is missing"
        if db_observations != replayed_observations:
            return "State tamper detected: coverage_observations table diverges from hash-chained event log"

        replayed_provenance_nodes = replayed_provenance_nodes or {}
        replayed_provenance_edges = replayed_provenance_edges or {}
        provenance_err = _provenance_tables_diverge(
            self.conn, replayed_provenance_nodes, replayed_provenance_edges
        )
        if provenance_err:
            return provenance_err

        return None
