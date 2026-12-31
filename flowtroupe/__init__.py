# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""FlowTroupe: cross-framework multi-agent orchestration control layer."""

from flowtroupe.a2a import A2AClient, A2AHttpAdapter, build_a2a_http_server
from flowtroupe.auth import Checkpoint, SignatureEnvelope, SigningKey
from flowtroupe.costs import BudgetAlert, CostCategory, CostEntry, GoalBudget
from flowtroupe.errors import (
    ApprovalRequiredError,
    ApproverNotAllowedError,
    AuthenticationError,
    AuthorizationError,
    ContentHashMismatchError,
    HumanApprovalOnlyError,
    InvalidStateTransitionError,
    LedgerError,
    LedgerIntegrityError,
    NotFoundError,
    PrincipalKindImmutableError,
)
from flowtroupe.faults import FaultFinding, FaultKind, FaultSeverity
from flowtroupe.ledger import RunLedger
from flowtroupe.mcp_server import AdminMCPServer, LedgerMCPServer
from flowtroupe.models import (
    Action,
    ActionStatus,
    ActionType,
    Approval,
    ApprovalDecision,
    CredentialUse,
    DecisionRef,
    InputProvenance,
    InputSourceType,
    MemoryEvent,
    MemoryOperation,
    ExecutionRecord,
    GateMode,
    Goal,
    Handoff,
    HandoffChannel,
    LedgerEvent,
    Outcome,
    Principal,
    PrincipalKind,
    Task,
    TaskStatus,
    compute_action_hash,
    compute_content_hash,
    normalize_principal_kind,
)
from flowtroupe.otel import push_otlp_http, redact_headers, validate_otlp_endpoint
from flowtroupe.permissions import Permission
from flowtroupe.policy import Policy

__version__ = "0.3.1"

__all__ = [
    "__version__",
    "A2AClient",
    "A2AHttpAdapter",
    "Action",
    "ActionStatus",
    "ActionType",
    "AdminMCPServer",
    "Approval",
    "ApprovalDecision",
    "ApprovalRequiredError",
    "ApproverNotAllowedError",
    "AuthenticationError",
    "AuthorizationError",
    "BudgetAlert",
    "Checkpoint",
    "ContentHashMismatchError",
    "CostCategory",
    "CostEntry",
    "CredentialUse",
    "DecisionRef",
    "InputProvenance",
    "InputSourceType",
    "MemoryEvent",
    "MemoryOperation",
    "export_ocsf_jsonl",
    "replay_incident_timeline",
    "ExecutionRecord",
    "FaultFinding",
    "FaultKind",
    "FaultSeverity",
    "GateMode",
    "Goal",
    "GoalBudget",
    "Handoff",
    "HandoffChannel",
    "HumanApprovalOnlyError",
    "InvalidStateTransitionError",
    "LedgerError",
    "LedgerEvent",
    "LedgerIntegrityError",
    "LedgerMCPServer",
    "NotFoundError",
    "Outcome",
    "Permission",
    "Policy",
    "Principal",
    "PrincipalKind",
    "PrincipalKindImmutableError",
    "RunLedger",
    "SignatureEnvelope",
    "SigningKey",
    "Task",
    "TaskStatus",
    "build_a2a_http_server",
    "compute_action_hash",
    "compute_content_hash",
    "normalize_principal_kind",
    "push_otlp_http",
    "redact_headers",
    "validate_otlp_endpoint",
]
