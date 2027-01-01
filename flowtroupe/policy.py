# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Minimal policy engine for FlowTroupe approval gating and deduplication."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import yaml
from pydantic import BaseModel, Field

from flowtroupe.models import (
    UNGATED_ACTOR_KINDS,
    GateMode,
    PolicyMode,
    PrincipalKind,
    TaskStatus,
    normalize_principal_kind,
)

DEFAULT_DEDUP_ACTIVE_STATUSES: List[TaskStatus] = [
    TaskStatus.ASSIGNED,
    TaskStatus.IN_PROGRESS,
    TaskStatus.AWAITING_APPROVAL,
]


class Policy(BaseModel):
    """Minimal policy: the gate distinguishes only agent vs. non-agent actors.

    Actions initiated by agents require a human approval in block mode. Actions
    initiated by humans or by non-agent automation (CI pipelines, schedulers, system
    jobs) are never blocked, but are still recorded with their actor kind.
    """

    gate_mode: GateMode = GateMode.BLOCK
    mode: PolicyMode = PolicyMode.ENFORCE
    allowed_approvers: Optional[List[str]] = None
    approval_ttl_seconds: Optional[int] = Field(default=None, ge=1)
    fail_closed_on_tamper: bool = True
    require_anchored_checkpoint: bool = False
    dedup_active_statuses: List[TaskStatus] = Field(
        default_factory=lambda: list(DEFAULT_DEDUP_ACTIVE_STATUSES)
    )

    def is_shadow(self) -> bool:
        return self.mode == PolicyMode.SHADOW

    def blocks_unapproved(self) -> bool:
        """Return True when an unapproved agent action must be stopped."""
        if self.is_shadow():
            return False
        return self.gate_mode == GateMode.BLOCK

    def requires_approval(self, actor_kind: PrincipalKind | str) -> bool:
        """Return True only when the initiating actor is an agent (or unknown)."""
        try:
            kind = normalize_principal_kind(actor_kind)
        except ValueError:
            return True  # unknown actor kinds are treated as agents (fail closed)
        return kind not in UNGATED_ACTOR_KINDS

    def is_approver_allowed(self, approver_id: str) -> bool:
        if self.allowed_approvers is None:
            return True
        return approver_id in set(self.allowed_approvers)

    def active_dedup_set(self) -> Set[TaskStatus]:
        return set(self.dedup_active_statuses)

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        p = Path(path)
        raw_text = p.read_text(encoding="utf-8")
        if p.suffix.lower() in {".yaml", ".yml"}:
            data: Dict[str, Any] = yaml.safe_load(raw_text) or {}
        else:
            data = json.loads(raw_text)
        return cls.model_validate(data)
