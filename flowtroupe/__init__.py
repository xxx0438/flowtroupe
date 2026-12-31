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
    Task,
    TaskStatus,
    compute_content_hash,
)
from flowtroupe.costs import BudgetAlert, CostCategory, CostEntry, GoalBudget
from flowtroupe.faults import FaultFinding, FaultKind, FaultSeverity
from flowtroupe.policy import Policy

__version__ = "0.1.0"

__all__ = [
    "__version__",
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
    "Policy",
    "Principal",
    "PrincipalKind",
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
    "compute_content_hash",
]
