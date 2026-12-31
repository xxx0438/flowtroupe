# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Unified secret detection, strict credential-ref/scope validation, and default-deny export redaction."""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any, Dict, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

# Strict fixed scheme allowlist (MEDIUM-2)
ALLOWED_CREDENTIAL_SCHEMES = frozenset(
    {
        "env",
        "vault",
        "1password",
        "aws-sm",
        "gcp-sm",
        "azure-kv",
        "k8s-secret",
        "file",
    }
)

# Strict credential ref grammar: scheme:name (or scheme://name) with [A-Za-z0-9_./-], max 128 chars for name
_CREDENTIAL_NAME_RE = re.compile(r"^[A-Za-z0-9_./-]{1,128}$")
# Strict scope vocabulary / pattern (e.g. "", "email", "crm:read", "smtp:send", "aws:kms:decrypt")
_CREDENTIAL_SCOPE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}(?::[a-z][a-z0-9_-]{0,31}){0,2}$")

# Secret-like key names in dicts/headers/metadata (covers camelCase and short forms)
_SECRET_KEY_RE = re.compile(
    r"(?:^|[._-])(?:authorization|auth|token|secret|password|passwd|pass|pwd|"
    r"api[_-]?key|credential|credentials|private[_-]?key|cookie|set-cookie|"
    r"session|session[_-]?id|access[_-]?key|client[_-]?secret|bearer|sig|key)(?:$|[._-])"
    r"|(?:apiKey|privateKey|accessKey|secretAccessKey|clientSecret|authToken)",
    re.IGNORECASE,
)

# Known raw secret patterns (vendor prefixes + structural tokens)
_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z0-9 ]+-----", re.IGNORECASE),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{6,})*"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Za-z]{12,}", re.IGNORECASE),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"ya29\.[0-9A-Za-z_-]{5,}"),
    re.compile(r"glpat-[A-Za-z0-9_-]{8,}", re.IGNORECASE),
    re.compile(r"(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{3,}", re.IGNORECASE),
    re.compile(r"hf_[A-Za-z0-9]{8,}"),
    re.compile(r"npm_[A-Za-z0-9]{8,}"),
    re.compile(r"pypi-[A-Za-z0-9_-]{8,}", re.IGNORECASE),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{4,}", re.IGNORECASE),
    re.compile(r"sk-proj-[A-Za-z0-9_-]{3,}", re.IGNORECASE),
    re.compile(r"sk-[A-Za-z0-9_-]{8,}", re.IGNORECASE),
    re.compile(r"xai-[A-Za-z0-9_-]{8,}", re.IGNORECASE),
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{8,}", re.IGNORECASE),
    re.compile(r"github_pat_[A-Za-z0-9_]{8,}", re.IGNORECASE),
    re.compile(r"xox[abprs]-[A-Za-z0-9-]+", re.IGNORECASE),
    re.compile(r"xapp-[A-Za-z0-9-]+", re.IGNORECASE),
    re.compile(r"SG\.[A-Za-z0-9_-]{3,}(?:\.[A-Za-z0-9_-]{3,})?"),
    re.compile(r"(?:AC|SK)[0-9a-fA-F]{32}"),
    re.compile(r"sq0(?:atp|csp)-[A-Za-z0-9_-]{8,}"),
    re.compile(r"EAA[A-Za-z0-9]{10,}"),
    re.compile(r"xkeysib-[A-Za-z0-9_-]{8,}", re.IGNORECASE),
    re.compile(r"dop_v1_[0-9a-fA-F]{16,}"),
    re.compile(r"shpat_[0-9a-fA-F]{16,}"),
    re.compile(r"ATATT[A-Za-z0-9_-]{10,}"),
    re.compile(r"lin_api_[A-Za-z0-9_-]{10,}"),
    re.compile(r"bot[0-9]{5,}:[A-Za-z0-9_-]{6,}", re.IGNORECASE),
    re.compile(r"(?:Bearer|Basic)[\s:-]+[A-Za-z0-9+/=._-]{4,}", re.IGNORECASE),
    re.compile(r"://[^/\s]+:[^/\s]+@"),
)

# Inline secret assignments: =, :=, :, space, fullwidth ＝, JSON "key": "val", headers X-Api-Key: val
_INLINE_KV_SECRET_RE = re.compile(
    r"""(?i)(?:"|')?(password|passwd|pass|pwd|token|access_token|refresh_token|"""
    r"""api[_-]?key|x-api-key|secret|secret_key|client_secret|private_key|"""
    r"""aws_secret_access_key|sig|sid|session|session_id|auth)(?:"|')?"""
    r"""(\s*(?:[:=＝]|%3D)\s*|\s+)(?:"|')?([^\s&;#"'}\]\,]+)(?:"|')?"""
)

_URL_RE = re.compile(r"""https?://[^\s"'<>]+""", re.IGNORECASE)
_MATRIX_PARAM_RE = re.compile(r"(;[^/;=]+=)([^/;]+)")
_HEX_32_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_PASSWORD_LIKE_RE = re.compile(r"(?:^|[_./-])(?:password|passwd|hunter2)(?:$|[_./-])", re.IGNORECASE)
_PASSPHRASE_RE = re.compile(r"^[a-z]{20,}$")
_WEBHOOK_PATH_RE = re.compile(r"(/(?:services|webhooks)/[^\s?#]+)", re.IGNORECASE)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _strip_invisible(text: str) -> str:
    return re.sub(r"[\u200b\u200c\u200d\ufeff]", "", text)


def contains_secret_material(text: str) -> bool:
    """Return True if text contains any known raw secret pattern or inline secret assignment."""
    if not text:
        return False
    cleaned = _strip_invisible(text)
    for pat in _SECRET_PATTERNS:
        if pat.search(cleaned):
            return True
    if _INLINE_KV_SECRET_RE.search(cleaned):
        return True
    return False


def validate_credential_ref(credential_ref: str) -> str:
    """Validate strict '<scheme>:<name>' credential reference format and reject raw secrets."""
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
    if ":" not in ref:
        raise ValueError(
            f"credential_ref must use '<scheme>:<name>' with scheme in {sorted(ALLOWED_CREDENTIAL_SCHEMES)}"
        )
    scheme, raw_body = ref.split(":", 1)
    if scheme not in ALLOWED_CREDENTIAL_SCHEMES:
        raise ValueError(
            f"credential_ref scheme {scheme!r} is not in the allowed schemes {sorted(ALLOWED_CREDENTIAL_SCHEMES)}"
        )
    body = raw_body[2:] if raw_body.startswith("//") else raw_body
    if not body or not _CREDENTIAL_NAME_RE.match(body):
        raise ValueError(
            "credential_ref name must match [A-Za-z0-9_./-]{1,128} (no colons, whitespace, or special characters)"
        )
    if contains_secret_material(body) or _PASSWORD_LIKE_RE.search(body) or _PASSPHRASE_RE.match(body):
        raise ValueError(
            "credential_ref appears to contain raw secret material; pass a reference identifier instead"
        )
    collapsed = re.sub(r"[./_-]", "", body)
    if _HEX_32_RE.match(body) or _HEX_32_RE.match(collapsed):
        raise ValueError(
            "credential_ref looks like a raw hex secret; pass a reference identifier instead"
        )
    if len(collapsed) >= 16 and shannon_entropy(collapsed) >= 3.85 and any(c.islower() for c in collapsed) and any(c.isupper() for c in collapsed):
        raise ValueError(
            "credential_ref contains high-entropy secret-like material; pass a reference identifier instead"
        )
    if len(collapsed) >= 24 and shannon_entropy(collapsed) >= 3.7:
        raise ValueError(
            "credential_ref contains high-entropy secret-like material; pass a reference identifier instead"
        )
    for seg in re.split(r"[/.-]", body):
        if len(seg) >= 20 and shannon_entropy(seg) >= 3.7:
            raise ValueError(
                "credential_ref contains a high-entropy token segment; pass a reference identifier instead"
            )
    return ref


def validate_credential_metadata_and_scope(
    *, scope: str = "", metadata: Optional[Dict[str, Any]] = None
) -> None:
    """Enforce strict scope vocabulary/pattern and reject raw secrets in credential metadata."""
    if not isinstance(scope, str):
        raise ValueError("credential scope must be a string")
    if scope:
        if not _CREDENTIAL_SCOPE_RE.match(scope):
            raise ValueError(
                "credential scope must match strict pattern '^[a-z][a-z0-9_-]{0,31}(:[a-z][a-z0-9_-]{0,31}){0,2}$' (e.g. 'email', 'crm:read')"
            )
        if contains_secret_material(scope):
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


def hash_text_summary(value: Any) -> Dict[str, Any]:
    """Return a default-deny SHA-256 + length summary for free-text / payload / metadata fields."""
    if isinstance(value, str):
        serialized = value
    else:
        serialized = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    return {"sha256": digest, "length": len(serialized)}


def redact_target_host_only(target: str) -> str:
    """Default-deny target formatter: host only for URLs (no path/query/fragment/userinfo), safe domain for emails."""
    if not target:
        return ""
    t = target.strip()
    if "://" in t:
        try:
            parts = urlsplit(t)
        except ValueError:
            return REDACTED
        if parts.scheme and parts.hostname:
            host = parts.hostname
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            netloc = f"{host}:{parts.port}" if parts.port is not None else host
            return f"{parts.scheme.lower()}://{netloc}"
        return REDACTED
    if "@" in t and " " not in t:
        _, dom = t.rsplit("@", 1)
        return f"{REDACTED}@{dom.lower()}" if dom else REDACTED
    if contains_secret_material(t):
        return REDACTED
    return t


def _redact_path_segment(seg: str) -> str:
    if not seg:
        return seg
    seg = _MATRIX_PARAM_RE.sub(rf"\1{REDACTED}", seg)
    base = seg.split(";", 1)[0]
    suffix = seg[len(base):]
    if ":" in base or "%" in base or contains_secret_material(base):
        return f"{REDACTED}{suffix}"
    if len(base) >= 16 and (shannon_entropy(base) >= 3.7 or _HEX_32_RE.match(base)):
        return f"{REDACTED}{suffix}"
    return seg


def redact_url(url: str) -> str:
    """Second-layer URL redactor for opted-in raw outputs."""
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

    path = _WEBHOOK_PATH_RE.sub(f"/{REDACTED}", parts.path)
    path = "/".join(_redact_path_segment(seg) for seg in path.split("/"))
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        query = urlencode([(REDACTED if "%3d" in k.lower() or "=" in k else k, REDACTED) for k, _ in pairs])
    fragment = REDACTED if parts.fragment else ""
    return urlunsplit((parts.scheme, netloc, path, query, fragment))


def redact_string(text: str) -> str:
    """Second-layer free-text redactor for opted-in raw outputs."""
    scrubbed = _strip_invisible(text)
    scrubbed = _URL_RE.sub(lambda m: redact_url(m.group(0)), scrubbed)
    for pat in _SECRET_PATTERNS:
        scrubbed = pat.sub(REDACTED, scrubbed)
    scrubbed = _INLINE_KV_SECRET_RE.sub(rf"\1\2{REDACTED}", scrubbed)
    return scrubbed


def redact_value(value: Any) -> Any:
    """Second-layer recursive dict/list/string redactor for opted-in raw outputs."""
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
