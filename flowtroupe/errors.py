# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Exceptions for FlowTroupe."""

from __future__ import annotations


class LedgerError(Exception):
    """Base error for FlowTroupe operations."""


class NotFoundError(LedgerError):
    """Raised when a referenced entity does not exist."""


class HumanApprovalOnlyError(LedgerError):
    """Raised when a non-human principal attempts to approve or reject an action."""


class ApproverNotAllowedError(LedgerError):
    """Raised when a human approver is not permitted by the active policy."""


class ApprovalRequiredError(LedgerError):
    """Raised when an external side-effect action is blocked by the approval gate."""


class ContentHashMismatchError(LedgerError):
    """Raised when an approval's content hash does not match the current action content."""


class InvalidStateTransitionError(LedgerError):
    """Raised when an action or task transition is not allowed."""
