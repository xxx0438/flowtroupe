# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Built-in permission templates mapped onto existing agent grants.

Templates are starting points. Humans still grant agent permissions first.
Only agent operations outside those grants are blocked or escalated. The gate
distinguishes humans and CI/automation from agents; automation is never blocked.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from flowtroupe.auth import SigningKey
from flowtroupe.ledger import RunLedger
from flowtroupe.permissions import Permission, normalize_action_name

TEMPLATE_IDS = (
    "researcher",
    "content-drafter",
    "outbound-sender",
    "code-agent",
    "finance-procurement",
    "admin",
)
_TEMPLATE_FILES = {
    "researcher": "researcher.yaml",
    "content-drafter": "content_drafter.yaml",
    "outbound-sender": "outbound_sender.yaml",
    "code-agent": "code_agent.yaml",
    "finance-procurement": "finance_procurement.yaml",
    "admin": "admin.yaml",
}


class PermissionTemplateError(ValueError):
    """Unknown template or unsafe apply request."""


def permissions_template_dir() -> Path:
    return Path(__file__).resolve().parent / "templates" / "permissions"


def _normalize_template_id(name: str) -> str:
    key = str(name or "").strip().lower().replace("_", "-")
    aliases = {
        "read-only-researcher": "researcher",
        "drafter": "content-drafter",
        "content": "content-drafter",
        "outbound": "outbound-sender",
        "sender": "outbound-sender",
        "code": "code-agent",
        "finance": "finance-procurement",
        "procurement": "finance-procurement",
    }
    return aliases.get(key, key)


def load_permission_template(name: str) -> Dict[str, Any]:
    key = _normalize_template_id(name)
    if key not in _TEMPLATE_FILES:
        raise PermissionTemplateError(
            f"Unknown permission template {name!r}. Expected one of: {', '.join(TEMPLATE_IDS)}"
        )
    path = permissions_template_dir() / _TEMPLATE_FILES[key]
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise PermissionTemplateError(f"Permission template {name!r} must be a mapping")
    data["id"] = key
    grants = data.get("grants") or []
    if not isinstance(grants, list):
        raise PermissionTemplateError(f"Permission template {name!r} grants must be a list")
    clean: List[Dict[str, Any]] = []
    for item in grants:
        if not isinstance(item, dict) or not str(item.get("action") or "").strip():
            raise PermissionTemplateError(f"Permission template {name!r} has an invalid grant")
        grant = {
            "action": str(item["action"]).strip(),
            "target_pattern": item.get("target_pattern"),
            "require_untainted": bool(item.get("require_untainted", False)),
            "max_amount_usd": item.get("max_amount_usd"),
        }
        clean.append(grant)
    data["grants"] = clean
    data["gated"] = [str(x) for x in (data.get("gated") or [])]
    data["notes"] = [str(x) for x in (data.get("notes") or [])]
    return data


def list_permission_templates() -> List[Dict[str, Any]]:
    out = []
    for tid in TEMPLATE_IDS:
        data = load_permission_template(tid)
        out.append(
            {
                "id": data["id"],
                "title": data.get("title"),
                "title_zh": data.get("title_zh"),
                "summary": data.get("summary"),
                "summary_zh": data.get("summary_zh"),
                "grant_count": len(data["grants"]),
            }
        )
    return out


def _grant_key(action: str, target_pattern: Optional[str], require_untainted: bool, max_amount_usd: Optional[float]) -> tuple:
    pattern = (target_pattern or "").strip() or None
    amount = None if max_amount_usd is None else float(max_amount_usd)
    return (normalize_action_name(action), pattern, bool(require_untainted), amount)


def _perm_key(perm: Permission) -> tuple:
    return _grant_key(perm.action, perm.target_pattern, perm.require_untainted, perm.max_amount_usd)


def preview_permission_template(
    ledger: RunLedger,
    template_id: str,
    agent_id: str,
    *,
    replace: bool = False,
) -> Dict[str, Any]:
    """Return a grant/revoke diff for applying a template. Does not write."""
    if not agent_id or not str(agent_id).strip():
        raise PermissionTemplateError("agent_id must be a non-empty string")
    template = load_permission_template(template_id)
    agent_id = agent_id.strip()
    current = ledger.list_permissions(agent_id=agent_id, include_inactive=False)
    current_keys = {_perm_key(p): p for p in current}
    desired_keys = {}
    to_grant: List[Dict[str, Any]] = []
    already: List[Dict[str, Any]] = []
    for grant in template["grants"]:
        key = _grant_key(
            grant["action"],
            grant.get("target_pattern"),
            bool(grant.get("require_untainted")),
            grant.get("max_amount_usd"),
        )
        desired_keys[key] = grant
        row = {
            "action": grant["action"],
            "target_pattern": grant.get("target_pattern"),
            "require_untainted": bool(grant.get("require_untainted")),
            "max_amount_usd": grant.get("max_amount_usd"),
        }
        if key in current_keys:
            already.append({**row, "permission_id": current_keys[key].permission_id})
        else:
            to_grant.append(row)
    extras = []
    to_revoke: List[Dict[str, Any]] = []
    for perm in current:
        if _perm_key(perm) in desired_keys:
            continue
        row = {
            "permission_id": perm.permission_id,
            "action": perm.action,
            "target_pattern": perm.target_pattern,
            "require_untainted": perm.require_untainted,
            "max_amount_usd": perm.max_amount_usd,
        }
        extras.append(row)
        if replace:
            to_revoke.append(row)
    return {
        "template_id": template["id"],
        "title": template.get("title"),
        "agent_id": agent_id,
        "replace": bool(replace),
        "to_grant": to_grant,
        "already_present": already,
        "extra_active": extras,
        "to_revoke": to_revoke,
        "gated": template.get("gated") or [],
        "notes": template.get("notes") or [],
        "fictional_defaults": template.get("fictional_defaults") or {},
        "summary": template.get("summary"),
    }


def format_permission_template_diff(diff: Dict[str, Any]) -> str:
    lines = [
        f"Permission template {diff['template_id']} for agent {diff['agent_id']}",
        str(diff.get("summary") or ""),
        "Diff (no changes until apply):",
    ]
    if diff["to_grant"]:
        lines.append("  grant:")
        for row in diff["to_grant"]:
            extra = ""
            if row.get("max_amount_usd") is not None:
                extra = f" max_amount_usd={row['max_amount_usd']}"
            lines.append(f"    + {row['action']}{extra}")
    else:
        lines.append("  grant: (none)")
    if diff["already_present"]:
        lines.append("  already present:")
        for row in diff["already_present"]:
            lines.append(f"    = {row['action']} ({row['permission_id']})")
    if diff["to_revoke"]:
        lines.append("  revoke:")
        for row in diff["to_revoke"]:
            lines.append(f"    - {row['action']} ({row['permission_id']})")
    elif diff["extra_active"]:
        lines.append("  extra active grants left unchanged (pass --replace to revoke):")
        for row in diff["extra_active"]:
            lines.append(f"    ~ {row['action']} ({row['permission_id']})")
    if diff.get("gated"):
        lines.append("  still gated / needs approval:")
        for action in diff["gated"]:
            lines.append(f"    ! {action}")
    for note in diff.get("notes") or []:
        lines.append(f"  note: {note}")
    return "\n".join(line for line in lines if line is not None)


def apply_permission_template(
    ledger: RunLedger,
    template_id: str,
    agent_id: str,
    *,
    actor: SigningKey,
    replace: bool = False,
) -> Dict[str, Any]:
    """Apply a template after computing the diff. Writes signed ledger events."""
    diff = preview_permission_template(ledger, template_id, agent_id, replace=replace)
    granted: List[Dict[str, Any]] = []
    revoked: List[Dict[str, Any]] = []
    for row in diff["to_revoke"]:
        perm = ledger.revoke_permission(row["permission_id"], actor=actor)
        revoked.append(perm.model_dump(mode="json"))
    for row in diff["to_grant"]:
        perm = ledger.grant_permission(
            agent_id=diff["agent_id"],
            action=row["action"],
            actor=actor,
            target_pattern=row.get("target_pattern"),
            require_untainted=bool(row.get("require_untainted")),
            max_amount_usd=row.get("max_amount_usd"),
        )
        granted.append(perm.model_dump(mode="json"))
    event = ledger.record_permission_template_applied(
        actor=actor,
        agent_id=diff["agent_id"],
        template_id=diff["template_id"],
        granted_permission_ids=[g["permission_id"] for g in granted],
        revoked_permission_ids=[r["permission_id"] for r in revoked],
        replace=replace,
        diff=diff,
    )
    return {
        "diff": diff,
        "granted": granted,
        "revoked": revoked,
        "event_id": event,
    }


def grants_for_agent(template_id: str, agent_id: str) -> List[Dict[str, Any]]:
    template = load_permission_template(template_id)
    grants = []
    for grant in template["grants"]:
        item = {"agent_id": agent_id, "action": grant["action"]}
        if grant.get("target_pattern"):
            item["target_pattern"] = grant["target_pattern"]
        if grant.get("require_untainted"):
            item["require_untainted"] = True
        if grant.get("max_amount_usd") is not None:
            item["max_amount_usd"] = grant["max_amount_usd"]
        grants.append(item)
    return grants
