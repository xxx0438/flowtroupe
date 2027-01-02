# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Operator config for approval notifications, file handoffs, outbound helpers, anchoring, optional RFC 3161 timestamping, and optional audit-package manifest signing.

Secrets never belong in this file: SMTP passwords and webhook HMAC secrets are
read only from environment variables named in the config. Config loaders reject
inline password/secret fields.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

_SECRET_FIELD_NAMES = frozenset(
    {
        "password",
        "passwd",
        "smtp_password",
        "secret",
        "hmac_secret",
        "webhook_secret",
        "token",
        "api_key",
        "private_key",
    }
)


def _reject_inline_secrets(data: Any, *, path: str = "config") -> None:
    if isinstance(data, dict):
        for key, value in data.items():
            lowered = str(key).strip().lower()
            if lowered in _SECRET_FIELD_NAMES:
                raise ValueError(
                    f"{path}.{key} is not allowed; put secrets in environment variables only"
                )
            _reject_inline_secrets(value, path=f"{path}.{key}")
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            _reject_inline_secrets(item, path=f"{path}[{idx}]")


def validate_console_base_url(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        raise ValueError("console_base_url must be a non-empty http(s) URL")
    parsed = urlsplit(raw)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("console_base_url must use http or https")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise ValueError("console_base_url must not contain credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("console_base_url must not contain a query string or fragment")
    if not parsed.hostname:
        raise ValueError("console_base_url must include a host")
    return raw.rstrip("/")


def approval_page_url(console_base_url: str, action_id: Optional[str] = None) -> str:
    """Build a console approval-page URL with no secrets or tokens."""
    base = validate_console_base_url(console_base_url)
    url = f"{base}/approvals"
    if action_id:
        # action_id is a ledger identifier, not a credential.
        safe = "".join(ch for ch in action_id if ch.isalnum() or ch in {"_", "-"})
        if safe:
            url = f"{url}?action_id={safe}"
    return url


def mobile_approval_page_url(
    console_base_url: str,
    action_id: Optional[str] = None,
    *,
    open_token: Optional[str] = None,
    lang: Optional[str] = None,
) -> str:
    """Build a mobile approval-page URL. An open token only authorizes viewing."""
    from flowtroupe.mobile_approval import mobile_approval_page_url as _mobile_url

    return _mobile_url(console_base_url, action_id, open_token=open_token, lang=lang)


class SmtpNotifierConfig(BaseModel):
    type: Literal["smtp"] = "smtp"
    host: str = Field(min_length=1)
    port: int = Field(default=587, ge=1, le=65535)
    username: str = ""
    from_addr: str = Field(min_length=3)
    password_env: str = "FLOWTROUPE_SMTP_PASSWORD"
    starttls: bool = True
    timeout_seconds: float = Field(default=10.0, gt=0)


class WebhookNotifierConfig(BaseModel):
    type: Literal["webhook"] = "webhook"
    url: str = Field(min_length=8)
    secret_env: str = "FLOWTROUPE_WEBHOOK_SECRET"
    max_retries: int = Field(default=3, ge=0, le=10)
    backoff_seconds: float = Field(default=0.5, ge=0)
    timeout_seconds: float = Field(default=10.0, gt=0)
    signature_header: str = "X-FlowTroupe-Signature"

    @field_validator("url")
    @classmethod
    def _http_url(cls, value: str) -> str:
        parsed = urlsplit(value.strip())
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("webhook url must use http or https")
        if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
            raise ValueError("webhook url must not contain credentials")
        if not parsed.hostname:
            raise ValueError("webhook url must include a host")
        return value.strip()


class StdoutNotifierConfig(BaseModel):
    type: Literal["stdout"] = "stdout"


NotifierConfig = SmtpNotifierConfig | WebhookNotifierConfig | StdoutNotifierConfig


class DigestConfig(BaseModel):
    enabled: bool = False
    interval_seconds: int = Field(default=3600, ge=1)


class ApproverContact(BaseModel):
    email: str = ""
    display_name: str = ""


class NotificationConfig(BaseModel):
    enabled: bool = False
    signer_principal_id: str = "system_notifier"
    signer_key_file: Optional[str] = None
    timeout_seconds: int = Field(default=3600, ge=1)
    escalation: List[str] = Field(default_factory=list)
    final_action: Literal["deny", "auto_approve"] = "deny"
    auto_approve_tools: List[str] = Field(default_factory=list)
    digest: DigestConfig = Field(default_factory=DigestConfig)
    approvers: Dict[str, ApproverContact] = Field(default_factory=dict)
    notifiers: List[Dict[str, Any]] = Field(default_factory=lambda: [{"type": "stdout"}])
    open_token_ttl_seconds: int = Field(default=900, ge=60, le=3600)

    @model_validator(mode="after")
    def _auto_approve_requires_tools(self) -> "NotificationConfig":
        if self.final_action == "auto_approve" and not self.auto_approve_tools:
            raise ValueError(
                "final_action=auto_approve requires a non-empty auto_approve_tools list; "
                "FlowTroupe never auto-approves by default"
            )
        return self

    def parsed_notifiers(self) -> List[NotifierConfig]:
        out: List[NotifierConfig] = []
        for raw in self.notifiers:
            kind = str(raw.get("type") or "").strip().lower()
            if kind == "smtp":
                out.append(SmtpNotifierConfig.model_validate(raw))
            elif kind == "webhook":
                out.append(WebhookNotifierConfig.model_validate(raw))
            elif kind in {"stdout", "log"}:
                out.append(StdoutNotifierConfig())
            else:
                raise ValueError(f"Unknown notifier type: {kind!r}")
        return out


class OutboundSmtpConfig(BaseModel):
    host: str = ""
    port: int = Field(default=587, ge=1, le=65535)
    username: str = ""
    from_addr: str = ""
    password_env: str = "FLOWTROUPE_OUTBOUND_SMTP_PASSWORD"
    starttls: bool = True
    timeout_seconds: float = Field(default=10.0, gt=0)


class OutboundXConfig(BaseModel):
    endpoint: str = ""
    timeout_seconds: float = Field(default=10.0, gt=0)

    @field_validator("endpoint")
    @classmethod
    def _http_endpoint(cls, value: str) -> str:
        raw = (value or "").strip()
        if not raw:
            return ""
        parsed = urlsplit(raw)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("outbound X endpoint must use http or https")
        if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
            raise ValueError("outbound X endpoint must not contain credentials")
        if not parsed.hostname:
            raise ValueError("outbound X endpoint must include a host")
        return raw


class OutboundConfig(BaseModel):
    smtp: OutboundSmtpConfig = Field(default_factory=OutboundSmtpConfig)
    x: OutboundXConfig = Field(default_factory=OutboundXConfig)


class HandoffWatchConfig(BaseModel):
    watch_dir: str = "./handoffs"
    agent_id_from: Literal["front_matter", "path", "front_matter_then_path"] = (
        "front_matter_then_path"
    )
    path_agent_index: int = 0
    keys: Dict[str, str] = Field(default_factory=dict)
    poll_seconds: float = Field(default=2.0, gt=0)
    default_goal_id: Optional[str] = None
    default_task_id: Optional[str] = None


class AgentReportConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = Field(default=8791, ge=1, le=65535)
    keys: Dict[str, str] = Field(default_factory=dict)


class ConsoleBindConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1, le=65535)


class AnchoringConfig(BaseModel):
    """Optional external checkpoint anchoring. Remote backends are defined, not implemented."""

    backend: Literal[
        "none",
        "directory",
        "s3_object_lock",
        "gcs_retention",
        "azure_immutable_blob",
        "rfc3161_tsa",
    ] = "none"
    directory: Optional[str] = None
    required: bool = False

    @model_validator(mode="after")
    def _directory_required_for_directory_backend(self) -> "AnchoringConfig":
        if self.backend == "directory" and not (self.directory or "").strip():
            raise ValueError("anchoring.backend=directory requires anchoring.directory")
        if self.required and self.backend in {"", "none"}:
            raise ValueError("anchoring.required needs a configured backend")
        return self


class TimestampingConfig(BaseModel):
    """Optional RFC 3161 trusted timestamps. Off until tsa_urls is set."""

    tsa_urls: List[str] = Field(default_factory=list)
    ca_file: str = ""
    crl_file: str = ""
    event_batches: bool = False
    per_event: bool = False
    required: bool = False
    timeout_seconds: float = Field(default=10.0, gt=0)

    @field_validator("tsa_urls")
    @classmethod
    def _http_urls(cls, value: List[str]) -> List[str]:
        urls = [item.strip() for item in value]
        for url in urls:
            parsed = urlsplit(url)
            if parsed.scheme not in {"http", "https"}:
                raise ValueError("timestamping.tsa_urls must use http or https")
            if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
                raise ValueError("timestamping.tsa_urls must not contain credentials")
            if not parsed.hostname:
                raise ValueError("timestamping.tsa_urls must include a host")
        return urls

    @model_validator(mode="after")
    def _needs_urls_and_trust_anchors(self) -> "TimestampingConfig":
        if self.tsa_urls and not self.ca_file.strip():
            raise ValueError(
                "timestamping.tsa_urls needs timestamping.ca_file, a PEM file with the TSA or CA "
                "certificates that responses must chain to"
            )
        if self.required and not self.tsa_urls:
            raise ValueError("timestamping.required needs at least one timestamping.tsa_urls entry")
        if self.crl_file.strip() and not self.tsa_urls:
            raise ValueError("timestamping.crl_file needs timestamping.tsa_urls")
        if self.event_batches and not self.tsa_urls:
            raise ValueError("timestamping.event_batches needs timestamping.tsa_urls")
        if self.per_event and not self.tsa_urls:
            raise ValueError("timestamping.per_event needs timestamping.tsa_urls")
        return self


class AuditPackageConfig(BaseModel):
    """Optional audit-package settings. The signing key is a file path, never the key itself."""

    manifest_signing_key_file: str = ""
    compliance_warnings: bool = False


class FlowTroupeConfig(BaseModel):
    console_base_url: str = "http://127.0.0.1:8765"
    team_name: str = ""
    db: str = "./flowtroupe.db"
    policy: str = "./policy.yaml"
    keys_dir: str = "./keys"
    console: ConsoleBindConfig = Field(default_factory=ConsoleBindConfig)
    notifications: NotificationConfig = Field(default_factory=NotificationConfig)
    handoffs: HandoffWatchConfig = Field(default_factory=HandoffWatchConfig)
    outbound: OutboundConfig = Field(default_factory=OutboundConfig)
    agent_report: AgentReportConfig = Field(default_factory=AgentReportConfig)
    anchoring: AnchoringConfig = Field(default_factory=AnchoringConfig)
    timestamping: TimestampingConfig = Field(default_factory=TimestampingConfig)
    audit_package: AuditPackageConfig = Field(default_factory=AuditPackageConfig)

    @field_validator("console_base_url")
    @classmethod
    def _base_url(cls, value: str) -> str:
        return validate_console_base_url(value)

    @classmethod
    def from_mapping(cls, data: Dict[str, Any]) -> "FlowTroupeConfig":
        _reject_inline_secrets(data)
        return cls.model_validate(data)

    @classmethod
    def from_file(cls, path: str | Path) -> "FlowTroupeConfig":
        p = Path(path)
        raw_text = p.read_text(encoding="utf-8")
        if p.suffix.lower() in {".yaml", ".yml"}:
            data = yaml.safe_load(raw_text) or {}
        else:
            data = json.loads(raw_text)
        if not isinstance(data, dict):
            raise ValueError("FlowTroupe config must be a mapping")
        return cls.from_mapping(data)


def load_config(path: Optional[str | Path] = None) -> Optional[FlowTroupeConfig]:
    candidate = path or os.environ.get("FLOWTROUPE_CONFIG")
    if not candidate:
        return None
    return FlowTroupeConfig.from_file(candidate)


def read_env_secret(env_name: str) -> str:
    """Read a secret from the environment. The value is never logged by callers."""
    name = (env_name or "").strip()
    if not name:
        raise ValueError("secret environment variable name is empty")
    value = os.environ.get(name)
    if value is None or value == "":
        raise ValueError(f"environment variable {name} is not set")
    return value
