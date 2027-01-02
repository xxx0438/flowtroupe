# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Exceptions for FlowTroupe."""

from __future__ import annotations


class LedgerError(Exception):
    """Base error for FlowTroupe operations."""


class NotFoundError(LedgerError):
    """Raised when a referenced entity does not exist."""


class AuthenticationError(LedgerError):
    """Raised when a caller fails cryptographic principal authentication."""


class AuthorizationError(LedgerError):
    """Raised when an authenticated principal is not authorized for an operation."""


class HumanApprovalOnlyError(AuthorizationError):
    """Raised when a non-human principal attempts a human-only operation."""


class ApproverNotAllowedError(AuthorizationError):
    """Raised when a human approver is not permitted by the active policy."""


class ApprovalRequiredError(LedgerError):
    """Raised when an external side-effect action is blocked by the approval gate."""


class ContentHashMismatchError(LedgerError):
    """Raised when an approval's content hash does not match the current action content."""


class InvalidStateTransitionError(LedgerError):
    """Raised when an action, task, or principal transition is not allowed."""


class PrincipalKindImmutableError(InvalidStateTransitionError):
    """Raised when register_principal attempts to silently change an existing principal's kind."""


class LedgerIntegrityError(LedgerError):
    """Raised when ledger tamper detection or checkpoint verification fails."""


class TimestampUnavailableError(LedgerError):
    """Raised when timestamping.required is set and no TSA returned a token that verifies."""
