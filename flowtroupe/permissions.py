# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Human-granted agent permissions used by the FlowTroupe approval gate.

A permission is simply (agent, action, optional target pattern, optional expiry).
There is no policy language: a permission must match the action's real action_type.
An optional action_label may only narrow a permission (e.g. 'email:newsletter' or a
custom label when action_type == 'other'); it can never substitute for a different
action_type.
"""

from __future__ import annotations

import fnmatch
import re
from datetime import datetime
from typing import Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from flowtroupe.models import ActionType, utc_now

_KNOWN_ACTION_TYPES = frozenset(t.value for t in ActionType)
_FORBIDDEN_TARGET_CHARS = re.compile(r"[\s,;]")
_DOMAIN_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def normalize_action_name(name: str) -> str:
    return name.strip().lower()


def _extract_email_domain(target: str) -> Optional[str]:
    """Strictly parse a single local@domain email address and return its domain, or None."""
    if _FORBIDDEN_TARGET_CHARS.search(target):
        return None
    if "://" in target or target.count("@") != 1:
        return None
    local, domain = target.split("@", 1)
    if not local or not domain:
        return None
    if any(ch in local for ch in "/\\?#"):
        return None
    if any(ch in domain for ch in "/\\?#:"):
        return None
    if not _DOMAIN_LABEL_RE.match(domain):
        return None
    return domain


def _extract_url_hostname(target: str) -> Optional[str]:
    """Strictly parse an http(s) URL and return its lowercased hostname, or None."""
    if _FORBIDDEN_TARGET_CHARS.search(target):
        return None
    if "://" not in target:
        return None
    parsed = urlsplit(target)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    return parsed.hostname.lower()


def target_matches(pattern: Optional[str], target: str) -> bool:
    """Match a target against an optional pattern.

    - no pattern: any target matches
    - glob characters (* ? [): shell-style, case-insensitive match
    - bare domain such as example.com: matches exact domain, a strictly parsed
      'local@example.com' email address, or an 'http(s)://example.com/...' URL host
    - otherwise: case-insensitive exact match
    """
    if pattern is None or pattern == "":
        return True
    p = pattern.strip().lower()
    t = (target or "").strip().lower()
    if not t:
        return False
    if any(ch in p for ch in "*?["):
        return fnmatch.fnmatchcase(t, p)
    if "@" not in p and "://" not in p and "/" not in p:
        if t == p:
            return True
        email_domain = _extract_email_domain(t)
        if email_domain is not None:
            return email_domain == p
        url_host = _extract_url_hostname(t)
        if url_host is not None:
            return url_host == p
        return False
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
        """Match strictly against the real action_type; action_label may only narrow.

        - action='email' matches only action_type == 'email'.
        - action='email:newsletter' matches only action_type == 'email' AND
          action_label == 'newsletter'.
        - Custom non-ActionType permission names (e.g. action='read_crm') match only
          when action_type == 'other' AND action_label == 'read_crm'.
        """
        wanted = normalize_action_name(self.action)
        real_type = normalize_action_name(action_type)
        label = normalize_action_name(action_label) if action_label else None

        if ":" in wanted:
            perm_type, perm_label = wanted.split(":", 1)
            if real_type != perm_type or label != perm_label:
                return False
        elif wanted in _KNOWN_ACTION_TYPES:
            if real_type != wanted:
                return False
        else:
            if real_type != ActionType.OTHER.value or label != wanted:
                return False

        return target_matches(self.target_pattern, target)
