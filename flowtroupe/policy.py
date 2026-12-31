# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Minimal policy engine for FlowTroupe approval gating and deduplication."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import yaml
from pydantic import BaseModel, Field

from flowtroupe.models import ActionType, GateMode, TaskStatus

DEFAULT_EXTERNAL_ACTION_TYPES: List[ActionType] = [
    ActionType.EMAIL,
    ActionType.POST,
    ActionType.COMMENT,
    ActionType.DM,
    ActionType.TICKET,
    ActionType.WEBHOOK,
    ActionType.API_WRITE,
    ActionType.OTHER,
]

DEFAULT_DEDUP_ACTIVE_STATUSES: List[TaskStatus] = [
    TaskStatus.ASSIGNED,
    TaskStatus.IN_PROGRESS,
    TaskStatus.AWAITING_APPROVAL,
]


class Policy(BaseModel):
    """Controls which actions require human approval, who may approve, and gate enforcement."""

    gate_mode: GateMode = GateMode.BLOCK
    external_action_types: List[ActionType] = Field(
        default_factory=lambda: list(DEFAULT_EXTERNAL_ACTION_TYPES)
    )
    allowed_approvers: Optional[List[str]] = None
    approval_ttl_seconds: Optional[int] = Field(default=None, ge=1)
    dedup_active_statuses: List[TaskStatus] = Field(
        default_factory=lambda: list(DEFAULT_DEDUP_ACTIVE_STATUSES)
    )

    def requires_approval(self, action_type: ActionType) -> bool:
        return action_type in set(self.external_action_types)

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
