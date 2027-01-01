# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Human-granted agent permissions used by the FlowTroupe approval gate.

A permission is simply (agent, action, optional target pattern, optional expiry).
- A permission must match the action's real action_type; action_label may only narrow.
- Target matching fails closed on backslashes, control characters, userinfo in URLs,
  whitespace, commas, semicolons, and ambiguous authority strings.
- Domain/host patterns (exact or glob) match only the parsed host or email domain,
  never URL paths or query strings.
"""

from __future__ import annotations

import fnmatch
import re
from datetime import datetime
from typing import Any, Optional, Tuple
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from flowtroupe.models import ActionType, utc_now

_KNOWN_ACTION_TYPES = frozenset(t.value for t in ActionType)
_AMOUNT_KEYS = (
    "amount_usd",
    "spend_usd",
    "cost_usd",
    "total_usd",
    "amount",
    "total",
    "spend",
)
_FORBIDDEN_TARGET_CHARS = re.compile(r"[\s,;\\\x00-\x1f\x7f]")
_DOMAIN_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def normalize_action_name(name: str) -> str:
    return name.strip().lower()


def extract_amount_usd(content: Any) -> Optional[float]:
    """Read a non-negative USD amount from action content, or None if absent/invalid."""
    if not isinstance(content, dict):
        return None
    for key in _AMOUNT_KEYS:
        if key not in content:
            continue
        raw = content[key]
        if isinstance(raw, bool) or raw is None:
            return None
        try:
            value = float(raw)
        except (TypeError, ValueError):
            return None
        if value != value or value < 0 or value == float("inf"):
            return None
        return value
    return None


def _has_forbidden_chars(target: str) -> bool:
    return bool(_FORBIDDEN_TARGET_CHARS.search(target))


def _parse_email(target: str) -> Optional[Tuple[str, str]]:
    """Strictly parse a single local@domain email address, or return None."""
    if _has_forbidden_chars(target):
        return None
    if "://" in target or target.count("@") != 1:
        return None
    local, domain = target.split("@", 1)
    if not local or not domain:
        return None
    if any(ch in local for ch in "/?#"):
        return None
    if any(ch in domain for ch in "/?#:"):
        return None
    if not _DOMAIN_LABEL_RE.match(domain):
        return None
    return local, domain


def _extract_email_domain(target: str) -> Optional[str]:
    parsed = _parse_email(target)
    return parsed[1] if parsed is not None else None


def _extract_url_hostname(target: str) -> Optional[str]:
    """Strictly parse an http(s) URL (rejecting backslashes, userinfo, control chars)."""
    if _has_forbidden_chars(target):
        return None
    if "://" not in target:
        return None
    try:
        parsed = urlsplit(target)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"}:
        return None
    # Fail closed on any userinfo (@ in authority) to prevent parser differentials
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None
    host = (parsed.hostname or "").lower()
    if not host or not _DOMAIN_LABEL_RE.match(host):
        return None
    return host


def _extract_host_or_domain(target: str) -> Optional[str]:
    """Extract a canonical host/domain from a bare domain, email, or http(s) URL."""
    if _has_forbidden_chars(target):
        return None
    if "://" in target:
        return _extract_url_hostname(target)
    if "@" in target:
        return _extract_email_domain(target)
    if _DOMAIN_LABEL_RE.match(target):
        return target
    return None


def _match_host_glob(pattern: str, host: str) -> bool:
    """Match a host/domain against a glob pattern with strict label-boundary semantics."""
    # For '*.example.com', require an actual subdomain (not 'example.com' or 'evilexample.com')
    if pattern.startswith("*.") and not any(ch in pattern[2:] for ch in "*?["):
        suffix = pattern[1:]  # '.example.com'
        return host.endswith(suffix) and len(host) > len(suffix)
    return fnmatch.fnmatchcase(host, pattern)


def target_matches(pattern: Optional[str], target: str) -> bool:
    """Match a target against an optional pattern (fail-closed on ambiguous inputs).

    - no pattern: any target matches
    - targets containing backslashes, control chars, whitespace, commas, or semicolons
      never match a non-empty pattern
    - glob patterns (* ? [):
      - email glob (contains '@'): strictly parses local@domain and matches both parts
      - domain/host glob (contains '.' and no '/'): matches ONLY the extracted host/email domain
      - otherwise (e.g. 'repo-*'): matches the target string if it is not a URL/email
    - bare domain (e.g. 'example.com'): matches exact domain, email domain, or http(s) URL host
    - otherwise: case-insensitive exact match
    """
    if pattern is None or pattern == "":
        return True
    p = pattern.strip().lower()
    t = (target or "").strip().lower()
    if not t or _has_forbidden_chars(t):
        return False

    if any(ch in p for ch in "*?["):
        if "@" in p and "://" not in p:
            if p.count("@") != 1:
                return False
            p_local, p_dom = p.split("@", 1)
            parsed_email = _parse_email(t)
            if parsed_email is None:
                return False
            t_local, t_dom = parsed_email
            return fnmatch.fnmatchcase(t_local, p_local) and _match_host_glob(p_dom, t_dom)
        if "." in p and "://" not in p and "/" not in p:
            host = _extract_host_or_domain(t)
            if host is None:
                return False
            return _match_host_glob(p, host)
        # Non-host glob (e.g. 'repo-*'): never match URLs or email addresses;
        # email patterns must explicitly specify local@domain.
        if "://" in t or "@" in t or _parse_email(t) is not None:
            return False
        return fnmatch.fnmatchcase(t, p)

    if "." in p and "@" not in p and "://" not in p and "/" not in p:
        host = _extract_host_or_domain(t)
        return host == p if host is not None else False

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
    require_untainted: bool = False
    max_amount_usd: Optional[float] = Field(default=None, ge=0)

    def is_active(self, now: datetime) -> bool:
        if self.revoked_at is not None or self.revoked_by is not None:
            return False
        if self.expires_at is not None and self.expires_at <= now:
            return False
        return True

    def matches(
        self,
        action_type: str,
        action_label: Optional[str],
        target: str,
        *,
        tainted: bool = False,
        amount_usd: Optional[float] = None,
    ) -> bool:
        """Match strictly against the real action_type; action_label may only narrow."""
        if self.require_untainted and tainted:
            return False
        if self.max_amount_usd is not None:
            if amount_usd is None or amount_usd > self.max_amount_usd:
                return False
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
