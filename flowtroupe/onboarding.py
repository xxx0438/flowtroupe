# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Interactive and non-interactive project onboarding for FlowTroupe.

`flowtroupe init` generates principal keys, registers humans and agents, writes
policy and operator config, and creates a console admin. Secret values are never
written to config, logs, or the ledger. Private keys are stored with mode 0600
inside a 0700 keys directory.
"""

from __future__ import annotations

import os
import re
import secrets
import stat
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, TextIO

import yaml

from flowtroupe.auth import SigningKey
from flowtroupe.config import FlowTroupeConfig
from flowtroupe.fsperm import chmod_nofollow, fchmod_fd, unix_private_bits_ok
from flowtroupe.ledger import RunLedger
from flowtroupe.models import GateMode, PrincipalKind
from flowtroupe.policy import Policy
from flowtroupe.users import UserManager, validate_password_policy, validate_username

TEMPLATES = ("marketing-team", "support", "research", "blank")
_TEMPLATE_FILES = {
    "marketing-team": "marketing_team.yaml",
    "support": "support.yaml",
    "research": "research.yaml",
    "blank": "blank.yaml",
}
_PRINCIPAL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,62}$")
_RESERVED_PRINCIPAL_IDS = frozenset({"system_notifier"})
_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_CAPABILITY_ACTIONS = {
    "draft": "other:draft",
    "research": "other:research",
    "email": "email",
    "x": "post",
    "publish": "post:publish",
    "webhook": "webhook",
    "post": "post",
    "comment": "comment",
}
_OUTBOUND_ACTIONS = {
    "email": ("email",),
    "x": ("post", "comment", "post:post_x", "comment:reply_x"),
    "publish": ("post:publish", "post"),
}
_PROJECT_FILES = (
    "policy.yaml",
    "flowtroupe.yaml",
    "permissions.yaml",
    ".env.example",
)
PromptFn = Callable[[str, Optional[str]], str]


class InitError(ValueError):
    """Onboarding refused or could not complete safely."""


@dataclass
class HumanSpec:
    id: str
    display_name: str
    email: str = ""
    role: str = "approver"


@dataclass
class AgentSpec:
    id: str
    display_name: str
    capabilities: List[str] = field(default_factory=list)
    permission_template: str = ""


@dataclass
class InitAnswers:
    project_dir: Path
    team_name: str
    humans: List[HumanSpec]
    agents: List[AgentSpec]
    outbound_approval: List[str]
    notifier: str = "stdout"
    handoff_dir: str = "./handoffs"
    console_port: int = 8765
    db_path: str = "./flowtroupe.db"
    smtp_host: str = ""
    smtp_from: str = ""
    smtp_username: str = ""
    smtp_password_env: str = "FLOWTROUPE_SMTP_PASSWORD"
    webhook_url: str = ""
    webhook_secret_env: str = "FLOWTROUPE_WEBHOOK_SECRET"
    admin_username: str = ""
    template: str = "blank"
    permission_template: str = ""


@dataclass
class InitResult:
    project_dir: Path
    db_path: Path
    keys_dir: Path
    admin_username: str
    generated_password: Optional[str]
    extra_passwords: Dict[str, str]
    env_names: List[str]
    created_files: List[str]
    backups: List[str]


def templates_dir() -> Path:
    return Path(__file__).resolve().parent / "templates"


def load_template(name: str) -> Dict[str, Any]:
    key = (name or "blank").strip().lower()
    if key not in _TEMPLATE_FILES:
        raise InitError(f"Unknown template {name!r}. Expected one of: {', '.join(TEMPLATES)}")
    path = templates_dir() / _TEMPLATE_FILES[key]
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise InitError(f"Template {name!r} must be a mapping")
    data["template"] = key
    return data


def validate_principal_id(value: str, *, kind: str) -> str:
    pid = str(value or "").strip()
    if not _PRINCIPAL_RE.match(pid):
        raise InitError(
            f"{kind} id {value!r} must start with a letter and contain only letters, digits, '_' or '-'"
        )
    if pid in {".", ".."} or "/" in pid or "\\" in pid:
        raise InitError(f"{kind} id {value!r} is not a safe identifier")
    if pid in _RESERVED_PRINCIPAL_IDS:
        raise InitError(f"{kind} id {value!r} is reserved")
    return pid


def validate_env_name(value: str) -> str:
    name = str(value or "").strip()
    if not _ENV_NAME_RE.match(name):
        raise InitError(f"Environment variable name {value!r} is invalid; store names only, never secret values")
    return name


def resolve_project_dir(raw: str | Path) -> Path:
    path = Path(raw).expanduser()
    if path.exists() and path.is_symlink():
        raise InitError(f"Refusing to initialize a symlinked project dir: {path}")
    resolved = path.resolve()
    if resolved.exists() and not resolved.is_dir():
        raise InitError(f"Project path is not a directory: {resolved}")
    return resolved


def _refuse_symlink_chain(root: Path, candidate: Path) -> None:
    """Refuse candidate or any ancestor under root that is a symlink."""
    root_r = root.resolve()
    probe = candidate
    while True:
        if probe.is_symlink():
            raise InitError(f"Refusing symlink path: {probe}")
        if probe == root_r or probe.parent == probe:
            break
        try:
            probe.relative_to(root_r)
        except ValueError:
            break
        probe = probe.parent


def safe_under(root: Path, relative: str | Path) -> Path:
    """Join a relative path under root and refuse escape or symlink destinations."""
    root_r = root.resolve()
    rel = Path(relative)
    if rel.is_absolute():
        candidate = rel
    else:
        candidate = root_r / rel
    _refuse_symlink_chain(root_r, candidate)
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root_r)
    except ValueError as exc:
        raise InitError(f"Path {relative!r} escapes project dir {root_r}") from exc
    return resolved


def generate_console_password(username: str) -> str:
    for _ in range(16):
        password = "Ft-" + secrets.token_urlsafe(18)
        try:
            validate_password_policy(password, username=username)
            return password
        except ValueError:
            continue
    raise InitError("Could not generate a password that satisfies console policy")


def _ensure_private_dir(path: Path, mode: int = 0o700) -> None:
    """Create a directory at the final mode so keys never sit in a umask window."""
    if path.is_symlink():
        raise InitError(f"Refusing symlink directory: {path}")
    if path.exists():
        if not path.is_dir():
            raise InitError(f"Expected directory: {path}")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.mkdir(path, mode)
        except FileExistsError:
            if path.is_symlink() or not path.is_dir():
                raise InitError(f"Refusing symlink directory: {path}")
    chmod_nofollow(path, mode)


def _unique_backup_path(path: Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = path.with_name(path.name + f".bak.{stamp}")
    suffix = 0
    while backup.exists() or backup.is_symlink():
        suffix += 1
        backup = path.with_name(path.name + f".bak.{stamp}-{suffix}")
    return backup


def _backup_existing(path: Path, backups: List[str], *, mode: Optional[int] = None) -> Path:
    """Copy an existing file to a unique backup without following symlinks."""
    if path.is_symlink():
        raise InitError(f"Refusing to back up symlink: {path}")
    if not path.is_file():
        raise InitError(f"Cannot back up missing file: {path}")
    backup = _unique_backup_path(path)
    src_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    dst_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        src_fd = os.open(str(path), src_flags)
    except OSError as exc:
        raise InitError(f"Refusing to back up {path}: {exc}") from exc
    try:
        src_mode = stat.S_IMODE(os.fstat(src_fd).st_mode)
        dst_mode = src_mode if mode is None else mode
        try:
            dst_fd = os.open(str(backup), dst_flags, dst_mode)
        except OSError as exc:
            raise InitError(f"Refusing backup path {backup}: {exc}") from exc
        try:
            fchmod_fd(dst_fd, dst_mode)
            while True:
                chunk = os.read(src_fd, 65536)
                if not chunk:
                    break
                os.write(dst_fd, chunk)
        finally:
            os.close(dst_fd)
    finally:
        os.close(src_fd)
    backups.append(str(backup))
    return backup


def _write_file(path: Path, content: str, *, mode: int = 0o644, force: bool, backups: List[str]) -> None:
    if path.exists() or path.is_symlink():
        if path.is_symlink():
            raise InitError(f"Refusing to overwrite symlink: {path}")
        if not force:
            raise InitError(f"Refusing to overwrite existing file {path} (pass --force to replace with backups)")
        _backup_existing(path, backups, mode=mode)
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, mode)
    try:
        fchmod_fd(fd, mode)
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)


def _existing_project_files(project_dir: Path) -> List[Path]:
    found: List[Path] = []
    for name in _PROJECT_FILES:
        path = project_dir / name
        if path.exists() or path.is_symlink():
            found.append(path)
    db = project_dir / "flowtroupe.db"
    if db.exists() or db.is_symlink():
        found.append(db)
    keys = project_dir / "keys"
    if keys.exists() or keys.is_symlink():
        found.append(keys)
    return found


def _capability_list(raw: Any) -> List[str]:
    if raw is None or raw == "":
        return []
    if not isinstance(raw, list):
        raise InitError("agent capabilities must be a list")
    return [str(c).strip().lower() for c in raw if str(c).strip()]


def _mapping_list(data: Mapping[str, Any], key: str) -> List[Mapping[str, Any]]:
    raw = data.get(key) or []
    if not isinstance(raw, list):
        raise InitError(f"{key} must be a list of mappings")
    items: List[Mapping[str, Any]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise InitError(f"{key}[{idx}] must be a mapping")
        items.append(item)
    return items


def answers_from_mapping(data: Mapping[str, Any], *, project_dir: Optional[Path] = None) -> InitAnswers:
    humans = [
        HumanSpec(
            id=validate_principal_id(str(item.get("id") or ""), kind="human"),
            display_name=str(item.get("display_name") or item.get("id") or "").strip(),
            email=str(item.get("email") or "").strip(),
            role=str(item.get("role") or "approver").strip().lower(),
        )
        for item in _mapping_list(data, "humans")
    ]
    default_permission_template = str(data.get("permission_template") or "").strip()
    agents = [
        AgentSpec(
            id=validate_principal_id(str(item.get("id") or ""), kind="agent"),
            display_name=str(item.get("display_name") or item.get("id") or "").strip(),
            capabilities=_capability_list(item.get("capabilities")),
            permission_template=str(item.get("permission_template") or default_permission_template).strip(),
        )
        for item in _mapping_list(data, "agents")
    ]
    if not humans:
        raise InitError("At least one human is required")
    for human in humans:
        if human.role not in {"admin", "approver", "operator", "viewer"}:
            raise InitError(f"Unsupported human role {human.role!r}")
        if not human.display_name:
            raise InitError(f"Human {human.id} needs a display name")
    ids = [h.id for h in humans] + [a.id for a in agents]
    if len(ids) != len(set(ids)):
        raise InitError("Principal ids must be unique")
    outbound = [str(x).strip().lower() for x in (data.get("outbound_approval") or []) if str(x).strip()]
    notifier = str(data.get("notifier") or "stdout").strip().lower()
    if notifier not in {"stdout", "smtp", "webhook"}:
        raise InitError("notifier must be stdout, smtp, or webhook")
    port = int(data.get("console_port") or 8765)
    if port < 1 or port > 65535:
        raise InitError("console_port must be between 1 and 65535")
    proj = resolve_project_dir(data.get("project_dir") or project_dir or ".")
    smtp_env = validate_env_name(str(data.get("smtp_password_env") or "FLOWTROUPE_SMTP_PASSWORD"))
    hook_env = validate_env_name(str(data.get("webhook_secret_env") or "FLOWTROUPE_WEBHOOK_SECRET"))
    admin_username = str(data.get("admin_username") or "").strip()
    return InitAnswers(
        project_dir=proj,
        team_name=str(data.get("team_name") or "FlowTroupe team").strip() or "FlowTroupe team",
        humans=humans,
        agents=agents,
        outbound_approval=outbound,
        notifier=notifier,
        handoff_dir=str(data.get("handoff_dir") or "./handoffs"),
        console_port=port,
        db_path=str(data.get("db_path") or "./flowtroupe.db"),
        smtp_host=str(data.get("smtp_host") or "").strip(),
        smtp_from=str(data.get("smtp_from") or "").strip(),
        smtp_username=str(data.get("smtp_username") or "").strip(),
        smtp_password_env=smtp_env,
        webhook_url=str(data.get("webhook_url") or "").strip(),
        webhook_secret_env=hook_env,
        admin_username=admin_username,
        template=str(data.get("template") or "blank"),
        permission_template=default_permission_template,
    )


def load_answers_file(path: str | Path) -> Dict[str, Any]:
    p = Path(path)
    if p.is_symlink():
        raise InitError(f"Refusing symlink answers file: {p}")
    raw = p.read_text(encoding="utf-8")
    data = yaml.safe_load(raw) or {}
    if not isinstance(data, dict):
        raise InitError("Answers file must be a YAML mapping")
    return data


def merge_template_and_overrides(template: str, overrides: Mapping[str, Any]) -> Dict[str, Any]:
    data = load_template(template)
    for key, value in overrides.items():
        if value is None or value == "" or value == []:
            continue
        data[key] = value
    return data


def _ask(prompt_fn: PromptFn, label: str, default: Optional[str] = None) -> str:
    value = prompt_fn(label, default)
    if value is None:
        return default or ""
    text = str(value).strip()
    return text if text else (default or "")


def collect_interactive_answers(
    *,
    template: str,
    project_dir: Optional[str],
    prompt_fn: PromptFn,
    stdout: TextIO,
) -> InitAnswers:
    data = load_template(template)
    stdout.write("FlowTroupe init — answer the prompts, or press Enter to keep the default.\n")
    data["project_dir"] = _ask(prompt_fn, "Project directory", project_dir or str(data.get("project_dir") or "."))
    data["team_name"] = _ask(prompt_fn, "Team name", str(data.get("team_name") or "FlowTroupe team"))
    humans: List[Dict[str, Any]] = []
    stdout.write("Humans (blank id or '-' finishes). Role is admin, approver, operator, or viewer.\n")
    default_humans = list(data.get("humans") or [])
    idx = 0
    while True:
        default = default_humans[idx] if idx < len(default_humans) else None
        hid = _ask(prompt_fn, f"Human {idx + 1} id", None if default is None else str(default.get("id")))
        if not hid or hid == "-":
            break
        humans.append(
            {
                "id": hid,
                "display_name": _ask(
                    prompt_fn,
                    f"Display name for {hid}",
                    None if default is None else str(default.get("display_name") or hid),
                ),
                "email": _ask(
                    prompt_fn,
                    f"Email for {hid}",
                    None if default is None else str(default.get("email") or ""),
                ),
                "role": _ask(
                    prompt_fn,
                    f"Role for {hid}",
                    None if default is None else str(default.get("role") or "approver"),
                ),
            }
        )
        idx += 1
        if default is None and idx > 12:
            break
    if humans:
        data["humans"] = humans
    agents: List[Dict[str, Any]] = []
    stdout.write("Agents (blank id or '-' finishes). Capabilities example: draft,research\n")
    default_agents = list(data.get("agents") or [])
    idx = 0
    while True:
        default = default_agents[idx] if idx < len(default_agents) else None
        aid = _ask(prompt_fn, f"Agent {idx + 1} id", None if default is None else str(default.get("id")))
        if not aid or aid == "-":
            break
        caps_default = ",".join(default.get("capabilities") or []) if default else "draft,research"
        caps = _ask(prompt_fn, f"Capabilities for {aid}", caps_default)
        tmpl_default = str(
            (default or {}).get("permission_template")
            or data.get("permission_template")
            or "none"
        )
        permission_template = _ask(
            prompt_fn,
            f"Permission template for {aid} (researcher/content-drafter/outbound-sender/code-agent/finance-procurement/admin/none)",
            tmpl_default,
        )
        agents.append(
            {
                "id": aid,
                "display_name": _ask(
                    prompt_fn,
                    f"Display name for {aid}",
                    None if default is None else str(default.get("display_name") or aid),
                ),
                "capabilities": [c.strip() for c in caps.split(",") if c.strip()],
                "permission_template": "" if permission_template.lower() in {"", "none", "-"} else permission_template,
            }
        )
        idx += 1
    data["agents"] = agents
    outbound_default = ",".join(data.get("outbound_approval") or ["email", "x", "publish"])
    outbound = _ask(prompt_fn, "Outbound actions that need approval (email,x,publish,custom)", outbound_default)
    data["outbound_approval"] = [x.strip() for x in outbound.split(",") if x.strip()]
    data["notifier"] = _ask(prompt_fn, "Notifier (stdout/smtp/webhook)", str(data.get("notifier") or "stdout"))
    if data["notifier"] == "smtp":
        data["smtp_host"] = _ask(prompt_fn, "SMTP host", str(data.get("smtp_host") or "smtp.example.invalid"))
        data["smtp_from"] = _ask(prompt_fn, "SMTP from address", str(data.get("smtp_from") or "notify@example.invalid"))
        data["smtp_username"] = _ask(prompt_fn, "SMTP username", str(data.get("smtp_username") or ""))
        data["smtp_password_env"] = _ask(
            prompt_fn, "SMTP password env var NAME (not the password)", "FLOWTROUPE_SMTP_PASSWORD"
        )
    if data["notifier"] == "webhook":
        data["webhook_url"] = _ask(prompt_fn, "Webhook URL", str(data.get("webhook_url") or "http://127.0.0.1:8799/flowtroupe-approvals"))
        data["webhook_secret_env"] = _ask(
            prompt_fn, "Webhook HMAC secret env var NAME (not the secret)", "FLOWTROUPE_WEBHOOK_SECRET"
        )
    data["handoff_dir"] = _ask(prompt_fn, "Handoff directory", str(data.get("handoff_dir") or "./handoffs"))
    data["console_port"] = int(_ask(prompt_fn, "Console port", str(data.get("console_port") or 8765)))
    return answers_from_mapping(data)


def _capability_action(name: str) -> str:
    key = name.strip().lower()
    return _CAPABILITY_ACTIONS.get(key, key if ":" in key else f"other:{key}")


def _gated_actions(outbound: Sequence[str]) -> List[str]:
    gated: List[str] = []
    for item in outbound:
        mapped = _OUTBOUND_ACTIONS.get(item, (item,))
        for action in mapped:
            if action not in gated:
                gated.append(action)
    return gated


def _admin_human(answers: InitAnswers) -> HumanSpec:
    for human in answers.humans:
        if human.role == "admin":
            return human
    return answers.humans[0]


def _console_username(human: HumanSpec) -> str:
    raw = human.id
    if raw.startswith("human_"):
        raw = raw[len("human_") :]
    raw = re.sub(r"[^a-zA-Z0-9._-]", "_", raw)
    if not raw or not raw[0].isalnum():
        raw = "u" + raw
    if len(raw) < 2:
        raw = (raw + "x")[:2]
    return validate_username(raw[:63])


def _build_policy(answers: InitAnswers) -> Dict[str, Any]:
    approvers = [h.id for h in answers.humans if h.role in {"admin", "approver"}]
    if not approvers:
        approvers = [answers.humans[0].id]
    return {
        "gate_mode": "block",
        "allowed_approvers": approvers,
        "approval_ttl_seconds": 86400,
        "fail_closed_on_tamper": True,
    }


def _build_permissions(answers: InitAnswers) -> Dict[str, Any]:
    from flowtroupe.permission_templates import PermissionTemplateError, grants_for_agent

    gated = set(_gated_actions(answers.outbound_approval))
    grants = []
    for agent in answers.agents:
        template_id = (agent.permission_template or answers.permission_template or "").strip()
        if template_id and template_id.lower() not in {"none", "-"}:
            try:
                grants.extend(grants_for_agent(template_id, agent.id))
            except PermissionTemplateError as exc:
                raise InitError(str(exc)) from exc
            continue
        for cap in agent.capabilities:
            action = _capability_action(cap)
            if action in gated or cap in answers.outbound_approval:
                continue
            grants.append({"agent_id": agent.id, "action": action})
    return {"grants": grants}


def apply_permission_template_to_answers(answers: InitAnswers, template_id: str) -> InitAnswers:
    chosen = str(template_id or "").strip()
    answers.permission_template = chosen
    for agent in answers.agents:
        if not agent.permission_template:
            agent.permission_template = chosen
    return answers


def _notifier_block(answers: InitAnswers) -> List[Dict[str, Any]]:
    if answers.notifier == "smtp":
        if not answers.smtp_host or not answers.smtp_from:
            raise InitError("SMTP notifier requires smtp_host and smtp_from")
        return [
            {
                "type": "smtp",
                "host": answers.smtp_host,
                "port": 587,
                "username": answers.smtp_username,
                "from_addr": answers.smtp_from,
                "password_env": answers.smtp_password_env,
                "starttls": True,
            }
        ]
    if answers.notifier == "webhook":
        if not answers.webhook_url:
            raise InitError("Webhook notifier requires webhook_url")
        return [
            {
                "type": "webhook",
                "url": answers.webhook_url,
                "secret_env": answers.webhook_secret_env,
            }
        ]
    return [{"type": "stdout"}]


def _build_config(answers: InitAnswers, keys_rel: str) -> Dict[str, Any]:
    key_map = {agent.id: f"{keys_rel}/{agent.id}.pem" for agent in answers.agents}
    approvers = {
        human.id: {"email": human.email, "display_name": human.display_name}
        for human in answers.humans
        if human.role in {"admin", "approver"}
    }
    escalation = [h.id for h in answers.humans if h.role in {"admin", "approver"}]
    cfg = {
        "team_name": answers.team_name,
        "db": answers.db_path,
        "policy": "./policy.yaml",
        "keys_dir": "./keys",
        "console_base_url": f"http://127.0.0.1:{answers.console_port}",
        "console": {"host": "127.0.0.1", "port": answers.console_port},
        "notifications": {
            "enabled": True,
            "signer_principal_id": "system_notifier",
            "signer_key_file": f"{keys_rel}/system_notifier.pem",
            "timeout_seconds": 3600,
            "escalation": escalation,
            "final_action": "deny",
            "auto_approve_tools": [],
            "digest": {"enabled": False, "interval_seconds": 3600},
            "approvers": approvers,
            "notifiers": _notifier_block(answers),
        },
        "handoffs": {
            "watch_dir": answers.handoff_dir,
            "agent_id_from": "front_matter_then_path",
            "keys": key_map,
            "poll_seconds": 2.0,
        },
        "outbound": {
            "smtp": {
                "host": answers.smtp_host,
                "port": 587,
                "username": answers.smtp_username,
                "from_addr": answers.smtp_from,
                "password_env": "FLOWTROUPE_OUTBOUND_SMTP_PASSWORD",
                "starttls": True,
            },
            "x": {"endpoint": "", "timeout_seconds": 10},
        },
        "agent_report": {
            "host": "127.0.0.1",
            "port": 8791 if answers.console_port != 8791 else 8792,
            "keys": key_map,
        },
    }
    FlowTroupeConfig.from_mapping(cfg)
    return cfg


def _env_example(answers: InitAnswers) -> str:
    names = ["FLOWTROUPE_DB", "FLOWTROUPE_CONFIG", "FLOWTROUPE_POLICY"]
    if answers.notifier == "smtp":
        names.append(answers.smtp_password_env)
    if answers.notifier == "webhook":
        names.append(answers.webhook_secret_env)
    if "email" in answers.outbound_approval:
        names.append("FLOWTROUPE_OUTBOUND_SMTP_PASSWORD")
    lines = [
        "# Copy to .env and fill values locally. Never commit secret values.",
        "# FlowTroupe reads secrets only from these environment variable NAMES.",
        "",
    ]
    for name in names:
        lines.append(f"{name}=")
    lines.append("")
    return "\n".join(lines)


def _copy_template_handoffs(answers: InitAnswers, handoff_dir: Path) -> None:
    if answers.template != "marketing-team":
        return
    src_root = templates_dir() / "marketing_handoffs"
    if not src_root.is_dir():
        return
    for src in src_root.rglob("*"):
        if not src.is_file():
            continue
        rel = src.relative_to(src_root)
        dest = safe_under(handoff_dir, rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists() or dest.is_symlink():
            continue
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(dest), flags, 0o644)
        try:
            os.write(fd, src.read_text(encoding="utf-8").encode("utf-8"))
        finally:
            os.close(fd)


def run_init(
    answers: InitAnswers,
    *,
    force: bool = False,
    admin_password: Optional[str] = None,
    show_password: bool = True,
) -> InitResult:
    project_dir = resolve_project_dir(answers.project_dir)
    project_dir.mkdir(parents=True, exist_ok=True)
    existing = _existing_project_files(project_dir)
    db_path = safe_under(project_dir, answers.db_path)
    if (db_path.exists() or existing) and not force:
        names = ", ".join(str(p.relative_to(project_dir)) if p.is_relative_to(project_dir) else str(p) for p in existing or [db_path])
        raise InitError(
            f"Project already initialized ({names}). Re-run with --force to overwrite after backups."
        )

    backups: List[str] = []
    created: List[str] = []
    keys_dir = safe_under(project_dir, "./keys")
    _ensure_private_dir(keys_dir, 0o700)
    handoff_dir = safe_under(project_dir, answers.handoff_dir)
    if Path(answers.db_path).is_absolute():
        raise InitError("db_path must be relative to the project directory")
    if Path(answers.handoff_dir).is_absolute():
        raise InitError("handoff_dir must be relative to the project directory")
    handoff_dir.mkdir(parents=True, exist_ok=True)

    policy = _build_policy(answers)
    permissions = _build_permissions(answers)
    config = _build_config(answers, "./keys")

    _write_file(project_dir / "policy.yaml", yaml.safe_dump(policy, sort_keys=False), force=force, backups=backups)
    _write_file(project_dir / "permissions.yaml", yaml.safe_dump(permissions, sort_keys=False), force=force, backups=backups)
    _write_file(project_dir / "flowtroupe.yaml", yaml.safe_dump(config, sort_keys=False), force=force, backups=backups)
    env_text = _env_example(answers)
    _write_file(project_dir / ".env.example", env_text, force=force, backups=backups)
    created.extend(["policy.yaml", "permissions.yaml", "flowtroupe.yaml", ".env.example"])

    if force and (db_path.exists() or db_path.is_symlink()):
        if db_path.is_symlink():
            raise InitError(f"Refusing to overwrite symlink ledger: {db_path}")
        _backup_existing(db_path, backups, mode=0o600)
        db_path.unlink()

    admin = _admin_human(answers)
    admin_username = answers.admin_username or _console_username(admin)
    validate_username(admin_username)
    generated: Optional[str] = None
    password = admin_password
    if not password:
        password = generate_console_password(admin_username)
        generated = password
        show_password = True
    try:
        validate_password_policy(password, username=admin_username)
    except ValueError as exc:
        raise InitError(str(exc)) from exc

    policy_obj = Policy(
        gate_mode=GateMode.BLOCK,
        allowed_approvers=policy["allowed_approvers"],
        approval_ttl_seconds=86400,
        fail_closed_on_tamper=True,
    )
    keys: Dict[str, SigningKey] = {}
    extra_passwords: Dict[str, str] = {}
    try:
        _populate_ledger(answers, db_path, policy, policy_obj, permissions, keys, extra_passwords, admin, admin_username, password)
    except InitError:
        raise
    except Exception as exc:
        raise InitError(str(exc)) from exc
    policy_path = project_dir / "policy.yaml"
    if policy_path.is_symlink():
        raise InitError(f"Refusing to overwrite symlink: {policy_path}")
    flags = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(policy_path), flags, 0o644)
    try:
        fchmod_fd(fd, 0o644)
        os.write(fd, yaml.safe_dump(policy, sort_keys=False).encode("utf-8"))
    finally:
        os.close(fd)

    for pid, key in keys.items():
        path = keys_dir / f"{pid}.pem"
        if path.exists() and not force:
            raise InitError(f"Refusing to overwrite existing key {path}")
        if path.is_symlink():
            raise InitError(f"Refusing to overwrite symlink key {path}")
        if path.exists() and force:
            _backup_existing(path, backups, mode=0o600)
        key.save(path)
        chmod_nofollow(path, 0o600)
    chmod_nofollow(keys_dir, 0o700)
    _copy_template_handoffs(answers, handoff_dir)

    env_names = [line.split("=", 1)[0] for line in env_text.splitlines() if line and not line.startswith("#") and "=" in line]
    return InitResult(
        project_dir=project_dir,
        db_path=db_path,
        keys_dir=keys_dir,
        admin_username=admin_username,
        generated_password=generated if show_password else None,
        extra_passwords=extra_passwords if show_password else {},
        env_names=env_names,
        created_files=created,
        backups=backups,
    )


def _populate_ledger(
    answers: InitAnswers,
    db_path: Path,
    policy: Dict[str, Any],
    policy_obj: Policy,
    permissions: Dict[str, Any],
    keys: Dict[str, SigningKey],
    extra_passwords: Dict[str, str],
    admin: HumanSpec,
    admin_username: str,
    password: str,
) -> None:
    with RunLedger(str(db_path), policy=policy_obj) as ledger:
        bootstrap = SigningKey.generate(admin.id)
        keys[admin.id] = bootstrap
        ledger.register_principal(
            principal_id=admin.id,
            name=admin.display_name,
            kind=PrincipalKind.HUMAN,
            actor=bootstrap,
        )
        notifier_key = SigningKey.generate("system_notifier")
        keys["system_notifier"] = notifier_key
        ledger.register_principal(
            principal_id="system_notifier",
            name="FlowTroupe notifier (system)",
            kind=PrincipalKind.SYSTEM,
            public_key=notifier_key.public_key,
            actor=bootstrap,
        )
        for human in answers.humans:
            if human.id == admin.id:
                continue
            key = SigningKey.generate(human.id)
            keys[human.id] = key
            ledger.register_principal(
                principal_id=human.id,
                name=human.display_name,
                kind=PrincipalKind.HUMAN,
                public_key=key.public_key,
                actor=bootstrap,
            )
        for agent in answers.agents:
            key = SigningKey.generate(agent.id)
            keys[agent.id] = key
            ledger.register_principal(
                principal_id=agent.id,
                name=agent.display_name,
                kind=PrincipalKind.AGENT,
                public_key=key.public_key,
                actor=bootstrap,
            )
        for grant in permissions["grants"]:
            ledger.grant_permission(
                agent_id=grant["agent_id"],
                action=grant["action"],
                actor=bootstrap,
                target_pattern=grant.get("target_pattern"),
                require_untainted=bool(grant.get("require_untainted", False)),
                max_amount_usd=grant.get("max_amount_usd"),
            )

        um = UserManager(ledger)
        um.create_user(
            username=admin_username,
            display_name=admin.display_name,
            role="admin",
            password=password,
            acting_admin_key=bootstrap,
            actor_username=admin_username,
        )
        for human in answers.humans:
            uname = _console_username(human)
            if uname == admin_username:
                continue
            human_pw = generate_console_password(uname)
            um.create_user(
                username=uname,
                display_name=human.display_name,
                role=human.role if human.role != "admin" else "approver",
                password=human_pw,
                acting_admin_key=bootstrap,
                actor_username=admin_username,
            )
            extra_passwords[uname] = human_pw
        _include_console_approvers(ledger, um, policy, policy_obj)


def _include_console_approvers(
    ledger: RunLedger,
    um: UserManager,
    policy: Dict[str, Any],
    policy_obj: Policy,
) -> None:
    """Allow console admin/approver principals to approve.

    Init registers humans such as ``human_admin`` and then creates console users
    whose signing principal is ``user_<username>``. The seeded policy must list
    those console principals. Agent principals are never added.
    """
    approvers = [str(item) for item in (policy.get("allowed_approvers") or [])]
    seen = set(approvers)
    for user in um.list_users():
        if user.get("disabled"):
            continue
        if str(user.get("role") or "") not in {"admin", "approver"}:
            continue
        pid = str(user.get("principal_id") or "")
        principal = ledger.get_principal(pid) if pid else None
        if principal is None or principal.kind != PrincipalKind.HUMAN:
            continue
        if pid not in seen:
            approvers.append(pid)
            seen.add(pid)
    policy["allowed_approvers"] = approvers
    policy_obj.allowed_approvers = approvers


def format_next_steps(result: InitResult) -> str:
    lines = [
        f"Initialized FlowTroupe project at {result.project_dir}",
        f"Ledger: {result.db_path}",
        f"Keys directory (0700): {result.keys_dir}",
        f"Console admin username: {result.admin_username}",
    ]
    if result.generated_password:
        lines.append("Console admin password (shown once, not stored in plaintext):")
        lines.append(f"  {result.generated_password}")
    if result.extra_passwords:
        lines.append("Other console passwords (shown once, not stored in plaintext):")
        for username, password in result.extra_passwords.items():
            lines.append(f"  {username}: {password}")
    if result.env_names:
        lines.append("Required environment variable names (see .env.example):")
        for name in result.env_names:
            lines.append(f"  {name}")
    if result.backups:
        lines.append("Backups:")
        for item in result.backups:
            lines.append(f"  {item}")
    lines.extend(
        [
            "Next steps:",
            "  1. Copy .env.example to .env and set any SMTP/webhook secrets in the environment.",
            "  2. flowtroupe up",
            "  3. Open the console URL printed by flowtroupe up and sign in as the admin.",
        ]
    )
    return "\n".join(lines)


def key_mode_ok(path: Path) -> bool:
    return unix_private_bits_ok(path)
