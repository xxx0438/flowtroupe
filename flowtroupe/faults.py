# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Coordination-fault detectors over the FlowTroupe run ledger."""

from __future__ import annotations

import secrets
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from flowtroupe.models import ActionStatus, TaskStatus, utc_now

if TYPE_CHECKING:
    from flowtroupe.ledger import RunLedger


class FaultKind(str, Enum):
    DUPLICATE_SIDE_EFFECT = "duplicate_side_effect"
    DUPLICATE_HANDOFF = "duplicate_handoff"
    HANDOFF_LOOP = "handoff_loop"
    MUTUAL_WAIT_DEADLOCK = "mutual_wait_deadlock"
    APPROVAL_STUCK = "approval_stuck"
    CONFLICTING_INSTRUCTIONS = "conflicting_instructions"
    STALE_TASK = "stale_task"


class FaultSeverity(str, Enum):
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class FaultFinding(BaseModel):
    fault_id: str = Field(default_factory=lambda: f"flt_{secrets.token_hex(6)}")
    kind: FaultKind
    severity: FaultSeverity
    goal_id: Optional[str] = None
    task_ids: List[str] = Field(default_factory=list)
    action_ids: List[str] = Field(default_factory=list)
    principal_ids: List[str] = Field(default_factory=list)
    summary: str
    details: Dict[str, Any] = Field(default_factory=dict)
    detected_at: datetime = Field(default_factory=utc_now)


_ACTIVE_TASK_STATUSES: Set[TaskStatus] = {
    TaskStatus.ASSIGNED,
    TaskStatus.IN_PROGRESS,
    TaskStatus.AWAITING_APPROVAL,
}


def _find_cycles(edges: Dict[str, Set[str]]) -> List[List[str]]:
    """Return canonical simple cycles in a directed graph."""
    visited: Set[str] = set()
    in_stack: Set[str] = set()
    stack: List[str] = []
    seen_canonical: Set[Tuple[str, ...]] = set()
    cycles: List[List[str]] = []

    def dfs(node: str) -> None:
        visited.add(node)
        in_stack.add(node)
        stack.append(node)
        for nxt in sorted(edges.get(node, set())):
            if nxt not in visited:
                dfs(nxt)
            elif nxt in in_stack:
                idx = stack.index(nxt)
                cyc = stack[idx:]
                # Canonicalize rotation so A->B->A and B->A->B deduplicate
                min_i = cyc.index(min(cyc))
                rot = tuple(cyc[min_i:] + cyc[:min_i])
                if rot not in seen_canonical:
                    seen_canonical.add(rot)
                    cycles.append(list(rot) + [rot[0]])
        stack.pop()
        in_stack.remove(node)

    for start in sorted(edges.keys()):
        if start not in visited:
            dfs(start)
    return cycles


def detect_faults(
    ledger: "RunLedger",
    *,
    goal_id: Optional[str] = None,
    stale_threshold_seconds: int = 3600,
    approval_wait_threshold_seconds: int = 1800,
    now: Optional[datetime] = None,
) -> List[FaultFinding]:
    """Run all coordination-fault detectors over the ledger and return structured findings."""
    ref_now = now or datetime.now(timezone.utc)
    findings: List[FaultFinding] = []

    tasks = ledger.list_tasks(goal_id=goal_id)
    task_map = {t.task_id: t for t in tasks}
    task_ids = set(task_map.keys())
    actions = ledger.list_actions(goal_id=goal_id)
    handoffs = [h for h in ledger.list_handoffs() if goal_id is None or h.task_id in task_ids]

    # 1. Duplicate side-effect execution: same (goal_id, action_type, target, content_hash) executed > 1
    exec_groups: Dict[Tuple[str, str, str, str], List[Any]] = defaultdict(list)
    for act in actions:
        if act.status == ActionStatus.EXECUTED:
            key = (act.goal_id, act.action_type.value, act.target, act.content_hash)
            exec_groups[key].append(act)
    for (g_id, a_type, target, c_hash), group in exec_groups.items():
        if len(group) > 1:
            findings.append(
                FaultFinding(
                    kind=FaultKind.DUPLICATE_SIDE_EFFECT,
                    severity=FaultSeverity.CRITICAL,
                    goal_id=g_id,
                    task_ids=sorted({a.task_id for a in group}),
                    action_ids=[a.action_id for a in group],
                    principal_ids=sorted({a.created_by for a in group}),
                    summary=(
                        f"Duplicate executed {a_type} side effect to {target!r} "
                        f"({len(group)} executions with identical content_hash)"
                    ),
                    details={
                        "action_type": a_type,
                        "target": target,
                        "content_hash": c_hash,
                        "execution_count": len(group),
                    },
                )
            )

    # 2. Duplicate handoff attempts (caught by idempotency dedup)
    dup_by_task: Dict[str, List[Any]] = defaultdict(list)
    for h in handoffs:
        if h.is_duplicate:
            dup_by_task[h.task_id].append(h)
    for t_id, dups in dup_by_task.items():
        task = task_map.get(t_id)
        findings.append(
            FaultFinding(
                kind=FaultKind.DUPLICATE_HANDOFF,
                severity=FaultSeverity.WARNING,
                goal_id=task.goal_id if task else goal_id,
                task_ids=[t_id],
                principal_ids=sorted(
                    {d.from_principal_id for d in dups} | {d.to_principal_id for d in dups}
                ),
                summary=(
                    f"Duplicate assignment attempted {len(dups)} time(s) for task {t_id} "
                    f"(prevented by idempotency key)"
                ),
                details={
                    "handoff_ids": [d.handoff_id for d in dups],
                    "idempotency_key": task.idempotency_key if task else None,
                    "duplicate_count": len(dups),
                },
            )
        )

    # 3. Handoff loops / cycles (per goal, directed edges from_principal -> to_principal on non-duplicate handoffs)
    edges_by_goal: Dict[str, Dict[str, Set[str]]] = defaultdict(lambda: defaultdict(set))
    tasks_by_edge: Dict[Tuple[str, str, str], List[str]] = defaultdict(list)
    for h in handoffs:
        if h.is_duplicate:
            continue
        t = task_map.get(h.task_id)
        g_id = t.goal_id if t else (goal_id or "unknown")
        edges_by_goal[g_id][h.from_principal_id].add(h.to_principal_id)
        tasks_by_edge[(g_id, h.from_principal_id, h.to_principal_id)].append(h.task_id)

    for g_id, graph in edges_by_goal.items():
        for cycle in _find_cycles(graph):
            involved_tasks: Set[str] = set()
            for i in range(len(cycle) - 1):
                involved_tasks.update(tasks_by_edge.get((g_id, cycle[i], cycle[i + 1]), []))
            findings.append(
                FaultFinding(
                    kind=FaultKind.HANDOFF_LOOP,
                    severity=FaultSeverity.ERROR,
                    goal_id=g_id,
                    task_ids=sorted(involved_tasks),
                    principal_ids=sorted(set(cycle)),
                    summary=f"Handoff cycle detected: {' -> '.join(cycle)}",
                    details={"cycle": cycle},
                )
            )

    # 4a. Mutual waiting / deadlock via task payload.depends_on_task_id (or depends_on_task_ids)
    wait_edges: Dict[str, Set[str]] = defaultdict(set)
    for t in tasks:
        if t.status not in _ACTIVE_TASK_STATUSES:
            continue
        deps: List[str] = []
        if isinstance(t.payload.get("depends_on_task_id"), str):
            deps.append(t.payload["depends_on_task_id"])
        if isinstance(t.payload.get("depends_on_task_ids"), list):
            deps.extend(str(d) for d in t.payload["depends_on_task_ids"])
        for dep_id in deps:
            if dep_id in task_map and task_map[dep_id].status in _ACTIVE_TASK_STATUSES:
                wait_edges[t.task_id].add(dep_id)

    for cycle in _find_cycles(wait_edges):
        cyc_tasks = sorted(set(cycle))
        first_task = task_map.get(cyc_tasks[0])
        findings.append(
            FaultFinding(
                kind=FaultKind.MUTUAL_WAIT_DEADLOCK,
                severity=FaultSeverity.CRITICAL,
                goal_id=first_task.goal_id if first_task else goal_id,
                task_ids=cyc_tasks,
                principal_ids=sorted(
                    {task_map[tid].to_principal_id for tid in cyc_tasks if tid in task_map}
                ),
                summary=f"Mutual waiting deadlock across tasks: {' -> '.join(cycle)}",
                details={"wait_cycle": cycle},
            )
        )

    # 4b. Actions/tasks stuck awaiting approval beyond approval_wait_threshold_seconds
    approval_cutoff = ref_now - timedelta(seconds=approval_wait_threshold_seconds)
    for act in actions:
        if act.status == ActionStatus.AWAITING_APPROVAL and act.updated_at <= approval_cutoff:
            waited_sec = int((ref_now - act.updated_at).total_seconds())
            findings.append(
                FaultFinding(
                    kind=FaultKind.APPROVAL_STUCK,
                    severity=FaultSeverity.WARNING,
                    goal_id=act.goal_id,
                    task_ids=[act.task_id],
                    action_ids=[act.action_id],
                    principal_ids=[act.created_by],
                    summary=(
                        f"Action {act.action_id} ({act.action_type.value}) stuck awaiting human approval "
                        f"for {waited_sec}s (threshold: {approval_wait_threshold_seconds}s)"
                    ),
                    details={
                        "waited_seconds": waited_sec,
                        "threshold_seconds": approval_wait_threshold_seconds,
                        "target": act.target,
                    },
                )
            )

    # 5. Conflicting instructions to the same principal within the same goal
    # Detected when active tasks for (goal_id, to_principal_id) share a conflict_key/topic/target
    # with distinct directive/stance values.
    instr_groups: Dict[Tuple[str, str, str], List[Tuple[str, str]]] = defaultdict(list)
    for t in tasks:
        if t.status not in _ACTIVE_TASK_STATUSES:
            continue
        topic = (
            t.payload.get("conflict_key")
            or t.payload.get("topic")
            or t.payload.get("target")
        )
        directive = t.payload.get("directive") or t.payload.get("stance") or t.payload.get("instruction")
        if topic and directive:
            instr_groups[(t.goal_id, t.to_principal_id, str(topic))].append(
                (t.task_id, str(directive))
            )

    for (g_id, principal_id, topic), entries in instr_groups.items():
        distinct_directives = sorted({d for _, d in entries})
        if len(distinct_directives) > 1:
            findings.append(
                FaultFinding(
                    kind=FaultKind.CONFLICTING_INSTRUCTIONS,
                    severity=FaultSeverity.ERROR,
                    goal_id=g_id,
                    task_ids=[tid for tid, _ in entries],
                    principal_ids=[principal_id],
                    summary=(
                        f"Conflicting instructions to {principal_id!r} on {topic!r}: "
                        f"{', '.join(distinct_directives)}"
                    ),
                    details={
                        "topic": topic,
                        "directives": {tid: d for tid, d in entries},
                    },
                )
            )

    # 6. Stale / abandoned active tasks
    stale_cutoff = ref_now - timedelta(seconds=stale_threshold_seconds)
    for t in tasks:
        if t.status in _ACTIVE_TASK_STATUSES and t.updated_at <= stale_cutoff:
            age_sec = int((ref_now - t.updated_at).total_seconds())
            findings.append(
                FaultFinding(
                    kind=FaultKind.STALE_TASK,
                    severity=FaultSeverity.WARNING,
                    goal_id=t.goal_id,
                    task_ids=[t.task_id],
                    principal_ids=[t.to_principal_id],
                    summary=(
                        f"Task {t.task_id} ({t.title!r}) in status {t.status.value} has had no update "
                        f"for {age_sec}s (threshold: {stale_threshold_seconds}s)"
                    ),
                    details={
                        "status": t.status.value,
                        "age_seconds": age_sec,
                        "threshold_seconds": stale_threshold_seconds,
                    },
                )
            )

    return findings
