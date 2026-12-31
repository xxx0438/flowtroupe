# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Human-granted agent permissions used by the FlowTroupe approval gate.

A permission is simply (agent, action, optional target pattern, optional expiry).
There is no policy language: a permission matches an action when the action name is
equal and, if a target pattern is set, the action target matches the pattern.
"""

from __future__ import annotations

import fnmatch
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field

from flowtroupe.models import utc_now

def normalize_action_name(name: str) -> str:
    return name.strip().lower()


def target_matches(pattern: Optional[str], target: str) -> bool:
    """Match a target against an optional pattern.

    - no pattern: any target matches
    - glob characters (* ? [): shell-style, case-insensitive match
    - bare domain such as example.com: matches that domain and anything@example.com
    - otherwise: case-insensitive exact match
    """
    if pattern is None or pattern == "":
        return True
    p = pattern.strip().lower()
    t = (target or "").strip().lower()
    if any(ch in p for ch in "*?["):
        return fnmatch.fnmatchcase(t, p)
    if "@" not in p:
        return t == p or t.endswith("@" + p)
    return t == p


class Permission(BaseModel):
    permission_id: str
    agent_id: str
    action: str
    target_pattern: Optional[str] = None
    granted_by: str
    granted_at: datetime = Field(default_factory=utc_now)
    expires_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    revoked_by: Optional[str] = None

    def is_active(self, now: datetime) -> bool:
        if self.revoked_at is not None:
            return False
        if self.expires_at is not None and self.expires_at <= now:
            return False
        return True

    def matches(self, action_type: str, action_label: Optional[str], target: str) -> bool:
        wanted = normalize_action_name(self.action)
        candidates = {normalize_action_name(action_type)}
        if action_label:
            candidates.add(normalize_action_name(action_label))
        if wanted not in candidates:
            return False
        return target_matches(self.target_pattern, target)
