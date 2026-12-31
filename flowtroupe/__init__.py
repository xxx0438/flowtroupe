# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""FlowTroupe: cross-framework multi-agent orchestration control layer."""

from flowtroupe.errors import (
    ApprovalRequiredError,
    ApproverNotAllowedError,
    ContentHashMismatchError,
    HumanApprovalOnlyError,
    InvalidStateTransitionError,
    LedgerError,
    NotFoundError,
)
from flowtroupe.ledger import RunLedger
from flowtroupe.models import (
    Action,
    ActionStatus,
    ActionType,
    Approval,
    ApprovalDecision,
    DecisionRef,
    ExecutionRecord,
    GateMode,
    Goal,
    Handoff,
    HandoffChannel,
    LedgerEvent,
    Outcome,
    Principal,
    PrincipalKind,
    normalize_principal_kind,
    Task,
    TaskStatus,
    compute_content_hash,
)
from flowtroupe.costs import BudgetAlert, CostCategory, CostEntry, GoalBudget
from flowtroupe.faults import FaultFinding, FaultKind, FaultSeverity
from flowtroupe.a2a import A2AClient, A2AHttpAdapter, build_a2a_http_server
from flowtroupe.otel import push_otlp_http, redact_headers
from flowtroupe.permissions import Permission
from flowtroupe.policy import Policy

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "A2AClient",
    "A2AHttpAdapter",
    "Action",
    "ActionStatus",
    "ActionType",
    "Approval",
    "ApprovalDecision",
    "ApprovalRequiredError",
    "ApproverNotAllowedError",
    "ContentHashMismatchError",
    "DecisionRef",
    "ExecutionRecord",
    "GateMode",
    "Goal",
    "Handoff",
    "HandoffChannel",
    "HumanApprovalOnlyError",
    "InvalidStateTransitionError",
    "LedgerError",
    "LedgerEvent",
    "NotFoundError",
    "Outcome",
    "Permission",
    "Policy",
    "Principal",
    "PrincipalKind",
    "normalize_principal_kind",
    "RunLedger",
    "Task",
    "BudgetAlert",
    "CostCategory",
    "CostEntry",
    "FaultFinding",
    "FaultKind",
    "FaultSeverity",
    "GoalBudget",
    "TaskStatus",
    "build_a2a_http_server",
    "compute_content_hash",
    "push_otlp_http",
    "redact_headers",
]
