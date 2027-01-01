# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Replay recorded ledger operations against a candidate policy with no writes."""

from __future__ import annotations

import html
import json
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import yaml

from flowtroupe.ledger import RunLedger
from flowtroupe.models import Action, ActionStatus, ApprovalDecision, utc_now
from flowtroupe.permissions import Permission
from flowtroupe.policy import Policy


def _parse_since(value: Optional[str]) -> Optional[datetime]:
    if value is None or not str(value).strip():
        return None
    raw = str(value).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    parsed = datetime.fromisoformat(raw)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def load_candidate_policy(path: str | Path) -> tuple[Policy, Optional[List[Dict[str, Any]]]]:
    p = Path(path)
    raw_text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in {".yaml", ".yml"}:
        data: Dict[str, Any] = yaml.safe_load(raw_text) or {}
    else:
        data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError("Candidate policy must be a mapping")
    grants = None
    perms = data.get("permissions")
    if isinstance(perms, dict) and "grants" in perms:
        grants = list(perms.get("grants") or [])
    elif isinstance(data.get("grants"), list):
        grants = list(data.get("grants") or [])
    policy_data = {
        key: value
        for key, value in data.items()
        if key not in {"permissions", "grants"}
    }
    return Policy.model_validate(policy_data), grants


def _hypothetical_permissions(grants: List[Dict[str, Any]]) -> List[Permission]:
    now = utc_now()
    out: List[Permission] = []
    for idx, grant in enumerate(grants):
        if not isinstance(grant, dict):
            raise ValueError("Candidate permission grants must be mappings")
        agent_id = str(grant.get("agent_id") or "").strip()
        action = str(grant.get("action") or "").strip()
        if not agent_id or not action:
            raise ValueError("Each candidate grant needs agent_id and action")
        out.append(
            Permission(
                permission_id=str(grant.get("permission_id") or f"dryrun_{idx}"),
                agent_id=agent_id,
                action=action,
                target_pattern=grant.get("target_pattern"),
                granted_by=str(grant.get("granted_by") or "dry-run"),
                granted_at=now,
                require_untainted=bool(grant.get("require_untainted", False)),
                max_amount_usd=grant.get("max_amount_usd"),
            )
        )
    return out


@contextmanager
def _override_evaluation(
    ledger: RunLedger,
    policy: Policy,
    permissions: Optional[List[Permission]],
) -> Iterator[None]:
    old_policy = ledger.policy
    old_list = ledger.list_permissions
    ledger.policy = policy
    if permissions is not None:
        snapshot = list(permissions)

        def _list(
            *,
            agent_id: Optional[str] = None,
            include_inactive: bool = True,
            now: Optional[datetime] = None,
        ) -> List[Permission]:
            rows = snapshot
            if agent_id is not None:
                rows = [p for p in rows if p.agent_id == agent_id]
            if include_inactive:
                return list(rows)
            ref = now or utc_now()
            return [p for p in rows if p.is_active(ref)]

        ledger.list_permissions = _list  # type: ignore[method-assign]
    try:
        yield
    finally:
        ledger.policy = old_policy
        ledger.list_permissions = old_list  # type: ignore[method-assign]


def _classify_would_be(gate: Dict[str, Any], policy: Policy, rejected: bool) -> str:
    if rejected:
        return "denied"
    if not gate["unapproved"]:
        return "allowed"
    if policy.blocks_unapproved() or policy.is_shadow():
        return "need_approval"
    return "need_approval"


def _actual_outcome(ledger: RunLedger, action: Action) -> str:
    if action.status == ActionStatus.REJECTED:
        return "denied"
    if action.status == ActionStatus.EXECUTED:
        return "allowed"
    if action.status == ActionStatus.AWAITING_APPROVAL:
        return "need_approval"
    events = ledger.list_events(task_id=action.task_id)
    blocked = any(
        ev.event_type == "action.execution_blocked" and ev.entity_id == action.action_id
        for ev in events
    )
    if blocked:
        return "need_approval"
    approvals = ledger.list_approvals(action_id=action.action_id)
    if approvals and approvals[-1].decision == ApprovalDecision.REJECTED:
        return "denied"
    if action.status in {ActionStatus.DRAFT, ActionStatus.APPROVED}:
        return "pending"
    return action.status.value


def _action_actor(ledger: RunLedger, action: Action) -> tuple[str, str]:
    events = [
        ev
        for ev in ledger.list_events(task_id=action.task_id)
        if ev.entity_id == action.action_id
        and ev.event_type in {"action.executed", "action.execution_blocked", "policy.shadow_decision"}
    ]
    if events:
        last = events[-1]
        actor_id = str(last.payload.get("actor_id") or last.payload.get("executed_by") or action.created_by)
        actor_kind = str(last.payload.get("actor_kind") or action.created_by_kind or "agent")
        return actor_id, actor_kind
    return action.created_by, action.created_by_kind or "agent"


def dry_run_policy(
    ledger: RunLedger,
    policy: Policy,
    *,
    permission_grants: Optional[List[Dict[str, Any]]] = None,
    since: Optional[str] = None,
) -> Dict[str, Any]:
    """Replay recorded actions against a candidate policy. Never writes the ledger."""
    before_events = ledger.storage.conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
    since_dt = _parse_since(since)
    hypothetical = _hypothetical_permissions(permission_grants) if permission_grants is not None else None
    rows: List[Dict[str, Any]] = []
    counts = {
        "allowed": 0,
        "need_approval": 0,
        "denied": 0,
        "changed": 0,
        "unchanged": 0,
        "skipped": 0,
    }
    with _override_evaluation(ledger, policy, hypothetical):
        for action in ledger.list_actions():
            stamp = action.updated_at or action.created_at
            if since_dt is not None and stamp < since_dt:
                counts["skipped"] += 1
                continue
            actor_id, actor_kind = _action_actor(ledger, action)
            now = action.updated_at or utc_now()
            gate = ledger.evaluate_action_gate(
                action, actor_id=actor_id, actor_kind=actor_kind, now=now
            )
            approvals = ledger.list_approvals(action_id=action.action_id)
            rejected = bool(approvals and approvals[-1].decision == ApprovalDecision.REJECTED)
            would_be = _classify_would_be(gate, policy, rejected)
            actual = _actual_outcome(ledger, action)
            comparable_actual = actual if actual != "pending" else would_be
            changed = actual != "pending" and would_be != comparable_actual
            counts[would_be] = counts.get(would_be, 0) + 1
            if actual == "pending":
                counts["skipped"] += 0
            if changed:
                counts["changed"] += 1
            elif actual != "pending":
                counts["unchanged"] += 1
            rows.append(
                {
                    "action_id": action.action_id,
                    "task_id": action.task_id,
                    "goal_id": action.goal_id,
                    "action_type": action.action_type.value,
                    "action_label": action.action_label,
                    "target": action.target,
                    "actor_id": actor_id,
                    "actor_kind": actor_kind,
                    "actual": actual,
                    "would_be": would_be,
                    "changed": changed,
                    "gate_decision": gate["gate_decision"],
                    "status": action.status.value,
                }
            )
    after_events = ledger.storage.conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
    if after_events != before_events:
        raise RuntimeError("dry-run wrote ledger events; this is a bug")
    return {
        "policy": policy.model_dump(mode="json"),
        "used_candidate_permissions": permission_grants is not None,
        "since": since,
        "counts": counts,
        "rows": rows,
        "side_effects": False,
        "ledger_writes": False,
    }


def render_dry_run_html(report: Dict[str, Any], *, title: str = "FlowTroupe policy dry-run") -> str:
    counts = report.get("counts") or {}
    rows_html = []
    for row in report.get("rows") or []:
        cls = "changed" if row.get("changed") else "same"
        rows_html.append(
            "<tr class='{cls}'>"
            "<td>{action_id}</td><td>{actor}</td><td>{atype}</td><td>{target}</td>"
            "<td>{actual}</td><td>{would}</td><td>{gate}</td><td>{changed}</td>"
            "</tr>".format(
                cls=html.escape(cls),
                action_id=html.escape(str(row.get("action_id") or "")),
                actor=html.escape(str(row.get("actor_id") or "")),
                atype=html.escape(str(row.get("action_type") or "")),
                target=html.escape(str(row.get("target") or "")),
                actual=html.escape(str(row.get("actual") or "")),
                would=html.escape(str(row.get("would_be") or "")),
                gate=html.escape(str(row.get("gate_decision") or "")),
                changed="yes" if row.get("changed") else "no",
            )
        )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <title>{html.escape(title)}</title>
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 24px; color: #1b2030; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ border: 1px solid #e3e6ef; padding: 8px; text-align: left; font-size: 14px; }}
    tr.changed {{ background: #fff5e6; }}
    .note {{ color: #667085; }}
  </style>
</head>
<body>
  <h1>{html.escape(title)}</h1>
  <p class="note">Read-only replay of recorded ledger operations. No ledger writes. Example data in docs is fictional.</p>
  <p>Allowed: {int(counts.get("allowed") or 0)} · Need approval: {int(counts.get("need_approval") or 0)} · Denied: {int(counts.get("denied") or 0)} · Changed vs actual: {int(counts.get("changed") or 0)}</p>
  <table>
    <thead><tr><th>Action</th><th>Actor</th><th>Type</th><th>Target</th><th>Actual</th><th>Would be</th><th>Gate</th><th>Changed</th></tr></thead>
    <tbody>
      {''.join(rows_html)}
    </tbody>
  </table>
</body>
</html>
"""


def render_dry_run_console(report: Dict[str, Any]) -> Dict[str, Any]:
    """JSON payload for the web console comparison view."""
    return {
        "counts": report.get("counts") or {},
        "rows": report.get("rows") or [],
        "policy": report.get("policy") or {},
        "html": render_dry_run_html(report),
        "side_effects": False,
        "ledger_writes": False,
    }
