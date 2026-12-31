# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Unified secret detection, credential-reference validation, and output redaction.

Used by:
- RunLedger credential-ref, scope, and metadata validation
- SIEM OCSF JSONL export
- Incident timeline replay
- Counterfactual replay
- OpenTelemetry OTLP/JSON export & HTTP push
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

ALLOWED_CREDENTIAL_SCHEMES = frozenset(
    {
        "env",
        "vault",
        "1password",
        "aws-sm",
        "aws-kms",
        "gcp-sm",
        "azure-kv",
        "k8s-secret",
        "ssm",
        "arn",
    }
)

_CREDENTIAL_REF_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{1,23}:(?://)?[A-Za-z0-9_./:-]{1,160}$")

# Secret-like key names in dicts/headers/metadata
_SECRET_KEY_RE = re.compile(
    r"(?:^|[._-])(?:authorization|auth|token|secret|password|passwd|pwd|api[_-]?key|"
    r"credential|private[_-]?key|cookie|set-cookie|session[_-]?id|access[_-]?key|"
    r"client[_-]?secret|bearer)(?:$|[._-])",
    re.IGNORECASE,
)

# Known raw secret patterns (used for both credential-ref rejection AND free-text redaction)
_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]+-----", re.IGNORECASE),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{6,})*"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Za-z]{12,}", re.IGNORECASE),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"ya29\.[0-9A-Za-z_-]{10,}"),
    re.compile(r"glpat-[A-Za-z0-9_-]{10,}", re.IGNORECASE),
    re.compile(r"(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}", re.IGNORECASE),
    re.compile(r"hf_[A-Za-z0-9]{10,}"),
    re.compile(r"npm_[A-Za-z0-9]{10,}"),
    re.compile(r"pypi-[A-Za-z0-9_-]{10,}", re.IGNORECASE),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{6,}", re.IGNORECASE),
    re.compile(r"sk-proj-[A-Za-z0-9_-]{3,}", re.IGNORECASE),
    re.compile(r"sk-[A-Za-z0-9_-]{8,}", re.IGNORECASE),
    re.compile(r"xai-[A-Za-z0-9_-]{8,}", re.IGNORECASE),
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{8,}", re.IGNORECASE),
    re.compile(r"github_pat_[A-Za-z0-9_]{8,}", re.IGNORECASE),
    re.compile(r"xox[abprs]-[A-Za-z0-9-]+", re.IGNORECASE),
    re.compile(r"xapp-[A-Za-z0-9-]+", re.IGNORECASE),
    re.compile(r"SG\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"(?:AC|SK)[0-9a-fA-F]{32}"),
    re.compile(r"bot[0-9]{5,}:[A-Za-z0-9_-]{6,}", re.IGNORECASE),
    re.compile(r"(?:Bearer|Basic)[\s:-]+[A-Za-z0-9+/=._-]{4,}", re.IGNORECASE),
    re.compile(r"://[^/\s]+:[^/\s]+@"),
)

# Inline key=value secret assignments in free text (reasons, notes, scopes)
_INLINE_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|token|access_token|refresh_token|api[_-]?key|"
    r"""secret|client_secret|private_key|sig|sid|session_id|auth)(\s*=\s*)([^\s&;#"']+)"""
)

_URL_RE = re.compile(r"""https?://[^\s"'<>]+""", re.IGNORECASE)
_MATRIX_PARAM_RE = re.compile(r"(;[^/;=]+=)([^/;]+)")
_HEX_32_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_PASSWORD_LIKE_RE = re.compile(r"(?:password|passwd|hunter2)", re.IGNORECASE)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def contains_secret_material(text: str) -> bool:
    """Return True if text contains any known raw secret pattern or inline secret assignment."""
    if not text:
        return False
    for pat in _SECRET_PATTERNS:
        if pat.search(text):
            return True
    if _INLINE_KV_SECRET_RE.search(text):
        return True
    return False


def validate_credential_ref(credential_ref: str) -> str:
    """Validate that credential_ref matches the strict reference allowlist and carries no raw secret."""
    if not isinstance(credential_ref, str):
        raise ValueError("credential_ref must be a string")
    if not credential_ref.isascii() or any(
        ord(ch) < 32 or ch in (" ", "\t", "\r", "\n", "@", "=", "%")
        for ch in credential_ref
    ):
        raise ValueError(
            "credential_ref must be an ASCII reference identifier (e.g. 'vault://smtp/outreach' or 'env:SMTP_KEY'), never a raw secret value"
        )
    ref = credential_ref.strip()
    if not ref or len(ref) > 192 or not _CREDENTIAL_REF_RE.match(ref):
        raise ValueError(
            "credential_ref must match strict reference format '<scheme>:<identifier>' using [A-Za-z0-9_./:-]"
        )
    scheme, body = ref.split(":", 1)
    if scheme not in ALLOWED_CREDENTIAL_SCHEMES:
        raise ValueError(
            f"credential_ref scheme {scheme!r} is not in the allowed schemes {sorted(ALLOWED_CREDENTIAL_SCHEMES)}"
        )
    if contains_secret_material(ref) or _PASSWORD_LIKE_RE.search(body):
        raise ValueError(
            "credential_ref appears to contain raw secret material; pass a reference identifier instead"
        )

    clean_body = body.lstrip("/")
    is_arn = scheme == "arn" or clean_body.startswith("arn:")
    if not is_arn:
        # Catch 40-char AWS secret keys split by dots/slashes/underscores and raw hex/random tokens
        collapsed = re.sub(r"[./_-]", "", clean_body)
        if len(collapsed) >= 32 and shannon_entropy(collapsed) >= 4.0:
            raise ValueError(
                "credential_ref contains high-entropy secret-like material; pass a reference identifier instead"
            )
        if _HEX_32_RE.match(clean_body) or _HEX_32_RE.match(collapsed):
            raise ValueError(
                "credential_ref looks like a raw hex secret; pass a reference identifier instead"
            )
        for seg in re.split(r"[/:-]", clean_body):
            if len(seg) >= 32 and shannon_entropy(seg) >= 3.6:
                raise ValueError(
                    "credential_ref contains a high-entropy token segment; pass a reference identifier instead"
                )
    return ref


def validate_credential_metadata_and_scope(
    *, scope: str = "", metadata: Dict[str, Any] | None = None
) -> None:
    """Reject raw secrets or inline secret assignments in credential scope or metadata."""
    if scope and contains_secret_material(scope):
        raise ValueError("credential scope must not contain raw secret values")

    def _walk(val: Any) -> None:
        if isinstance(val, str):
            if contains_secret_material(val):
                raise ValueError("credential metadata must not contain raw secret values")
        elif isinstance(val, dict):
            for k, v in val.items():
                ks = str(k)
                if contains_secret_material(ks):
                    raise ValueError("credential metadata keys must not contain raw secret values")
                _walk(v)
        elif isinstance(val, (list, tuple)):
            for item in val:
                _walk(item)

    if metadata:
        _walk(metadata)


def _redact_path_segment(seg: str) -> str:
    if not seg:
        return seg
    # Redact matrix parameters like ;token=LEAKSEMI5 -> ;token=[REDACTED]
    seg = _MATRIX_PARAM_RE.sub(rf"\1{REDACTED}", seg)
    base = seg.split(";", 1)[0]
    suffix = seg[len(base):]
    if ":" in base or contains_secret_material(base):
        return f"{REDACTED}{suffix}"
    if len(base) >= 24 and (shannon_entropy(base) >= 3.8 or _HEX_32_RE.match(base)):
        return f"{REDACTED}{suffix}"
    return seg


def redact_url(url: str) -> str:
    """Scrub userinfo, path tokens, matrix params, query values, and fragments from a URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return REDACTED
    if not parts.scheme or not parts.netloc:
        return url
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port is not None else host
    if parts.username is not None or parts.password is not None:
        netloc = f"{REDACTED}@{netloc}"

    path = "/".join(_redact_path_segment(seg) for seg in parts.path.split("/"))
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        query = urlencode([(k, REDACTED) for k, _ in pairs])
    fragment = REDACTED if parts.fragment else ""
    return urlunsplit((parts.scheme, netloc, path, query, fragment))


def redact_string(text: str) -> str:
    """Scrub URLs, known secret patterns, and inline key=value secret assignments from text."""
    scrubbed = _URL_RE.sub(lambda m: redact_url(m.group(0)), text)
    for pat in _SECRET_PATTERNS:
        scrubbed = pat.sub(REDACTED, scrubbed)
    scrubbed = _INLINE_KV_SECRET_RE.sub(rf"\1\2{REDACTED}", scrubbed)
    return scrubbed


def redact_value(value: Any) -> Any:
    """Recursively redact secret keys, URLs, and inline secrets from any JSON-like structure."""
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            if _SECRET_KEY_RE.search(ks):
                out[ks] = REDACTED
            else:
                out[ks] = redact_value(v)
        return out
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_string(value)
    return value
