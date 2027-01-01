# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Core Pydantic data models for FlowTroupe."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _canonicalize_for_hash(value: Any) -> Any:
    """Recursively canonicalize values with strict type separation.

    - Distinguishes tuples from lists, str from dict/int/bool, and rejects non-str dict keys
      so {1: 'a'} vs {'1': 'a'} or mixed bool/str keys never collide or raise inconsistently.
    """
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
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(
                    f"Canonical content hash requires string dict keys, got {type(k).__name__}"
                )
            items.append((k, _canonicalize_for_hash(v)))
        items.sort(key=lambda kv: kv[0])
        return ["dict", items]
    raise TypeError(f"Unsupported type for canonical content hash: {type(value).__name__}")


def compute_content_hash(content: Any) -> str:
    """Compute a deterministic, type-tagged SHA-256 hash prefixed with 'sha256:'.

    Prevents str/dict, tuple/list, bool/int, and int-key/str-key collisions.
    """
    tagged = _canonicalize_for_hash(content)
    canonical = json.dumps(
        tagged, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def compute_action_hash(
    action_type: "ActionType | str",
    target: str,
    content: Any,
) -> str:
    """Compute the approval-binding SHA-256 hash covering action_type, target, and content."""
    atype = ActionType(action_type).value
    envelope = {
        "v": 1,
        "action_type": atype,
        "target": target,
        "content": content,
    }
    return compute_content_hash(envelope)


class PrincipalKind(str, Enum):
    AGENT = "agent"
    HUMAN = "human"
    SYSTEM = "system"
    AUTOMATION = "automation"


UNGATED_ACTOR_KINDS = frozenset(
    {PrincipalKind.HUMAN, PrincipalKind.AUTOMATION, PrincipalKind.SYSTEM}
)


def normalize_principal_kind(kind: "PrincipalKind | str") -> PrincipalKind:
    """Parse a principal kind; 'ci' is accepted as an alias for 'automation'."""
    if isinstance(kind, str) and kind.strip().lower() == "ci":
        return PrincipalKind.AUTOMATION
    return PrincipalKind(kind)


class TaskStatus(str, Enum):
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class HandoffChannel(str, Enum):
    MCP = "mcp"
    A2A = "a2a"
    QUEUE = "queue"
    SCHEDULE = "schedule"
    HUMAN = "human"
    DIRECT = "direct"
    FILE = "file"


class ActionType(str, Enum):
    EMAIL = "email"
    POST = "post"
    COMMENT = "comment"
    DM = "dm"
    TICKET = "ticket"
    WEBHOOK = "webhook"
    API_WRITE = "api_write"
    OTHER = "other"


class ActionStatus(str, Enum):
    DRAFT = "draft"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    EXECUTED = "executed"
    REJECTED = "rejected"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ApprovalDecision(str, Enum):
    APPROVED = "approved"
    REJECTED = "rejected"


class GateMode(str, Enum):
    BLOCK = "block"
    RECORD_ONLY = "record_only"


class PolicyMode(str, Enum):
    """Live enforcement mode. Shadow evaluates and logs without blocking."""

    ENFORCE = "enforce"
    SHADOW = "shadow"


class Principal(BaseModel):
    principal_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=200)
    kind: PrincipalKind
    platform: str = "generic"
    public_key: str = ""
    key_id: str = ""
    metadata: Dict[str, Any] = Field(default_factory=dict)
    tainted: bool = False
    created_at: datetime = Field(default_factory=utc_now)


class Goal(BaseModel):
    goal_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=200)
    owner: str = ""
    started_at: datetime = Field(default_factory=utc_now)
    ended_at: Optional[datetime] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class Task(BaseModel):
    task_id: str
    goal_id: str
    parent_task_id: Optional[str] = None
    from_principal_id: str
    to_principal_id: str
    idempotency_key: str
    title: str
    payload: Dict[str, Any] = Field(default_factory=dict)
    status: TaskStatus = TaskStatus.ASSIGNED
    trace_id: str
    span_id: str
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class Handoff(BaseModel):
    handoff_id: str
    task_id: str
    from_principal_id: str
    to_principal_id: str
    channel: HandoffChannel = HandoffChannel.MCP
    traceparent: str
    tracestate: Optional[str] = None
    is_duplicate: bool = False
    duplicate_of_task_id: Optional[str] = None
    created_at: datetime = Field(default_factory=utc_now)


class Action(BaseModel):
    action_id: str
    task_id: str
    goal_id: str
    action_type: ActionType
    target: str = ""
    content: Any
    content_hash: str
    status: ActionStatus = ActionStatus.DRAFT
    created_by: str
    created_by_kind: str = "agent"
    action_label: Optional[str] = None
    receipt: Optional[Dict[str, Any]] = None
    unapproved_execution: bool = False
    tainted: bool = False
    taint_source_ids: List[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class Approval(BaseModel):
    approval_id: str
    action_id: str
    content_hash: str
    approver_id: str
    approver_kind: PrincipalKind = PrincipalKind.HUMAN
    decision: ApprovalDecision
    reason: str = ""
    decided_at: datetime = Field(default_factory=utc_now)
    expires_at: Optional[datetime] = None
    tainted_at_approval: bool = False
    invalidated: bool = False


class DecisionRef(BaseModel):
    decision_id: str
    task_id: str
    source: str = "jev"
    choice: str
    confidence: float = Field(ge=0.0, le=1.0)
    alternatives_summary: List[str] = Field(default_factory=list)
    model_version: str = ""
    raw_ref: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)


class ExecutionRecord(BaseModel):
    execution_id: str
    task_id: str
    source: str = "boxrouter"
    provider_id: str = ""
    sandbox_id: Optional[str] = None
    job_id: Optional[str] = None
    network_policy_version: str = "default"
    egress_blocked: bool = False
    status: str = "unknown"
    exit_code: Optional[int] = None
    estimated_cost_usd: Optional[float] = None
    measured_cost_usd: Optional[float] = None
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    raw_record: Dict[str, Any] = Field(default_factory=dict)
    imported_at: datetime = Field(default_factory=utc_now)


class Outcome(BaseModel):
    outcome_id: str
    action_id: Optional[str] = None
    task_id: Optional[str] = None
    outcome_type: str
    source: str = "human"
    labels: Dict[str, Any] = Field(default_factory=dict)
    consented: bool = False
    occurred_at: datetime = Field(default_factory=utc_now)
    recorded_at: datetime = Field(default_factory=utc_now)


class LedgerEvent(BaseModel):
    event_id: str
    seq: int
    entity_type: str
    entity_id: str
    event_type: str
    task_id: Optional[str] = None
    goal_id: Optional[str] = None
    payload: Dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime = Field(default_factory=utc_now)
    recorded_at: datetime = Field(default_factory=utc_now)
    prev_hash: str
    event_hash: str
    actor_id: Optional[str] = None
    key_id: Optional[str] = None
    signature: Optional[str] = None


class InputSourceType(str, Enum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class InputProvenance(BaseModel):
    input_id: str
    task_id: str
    goal_id: str
    source_type: InputSourceType
    source_label: str = ""
    content_hash: str
    tainted: bool = False
    recorded_by: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    recorded_at: datetime = Field(default_factory=utc_now)


class CredentialUse(BaseModel):
    use_id: str
    action_id: Optional[str] = None
    task_id: Optional[str] = None
    goal_id: Optional[str] = None
    principal_id: str
    credential_ref: str
    scope: str = ""
    permission_id: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    used_at: datetime = Field(default_factory=utc_now)


class MemoryOperation(str, Enum):
    WRITE = "write"
    READ = "read"
    ROLLBACK = "rollback"


class MemoryEvent(BaseModel):
    memory_event_id: str
    memory_key: str
    operation: MemoryOperation
    task_id: Optional[str] = None
    goal_id: Optional[str] = None
    principal_id: str
    content_hash: str
    parent_memory_event_id: Optional[str] = None
    tainted: bool = False
    metadata: Dict[str, Any] = Field(default_factory=dict)
    recorded_at: datetime = Field(default_factory=utc_now)
