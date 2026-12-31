# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Single shared taint-propagation engine and write choke point for FlowTroupe.

Every agent write path calls TaintEngine.for_write(...) and every gate/approval
evaluation (live and counterfactual) uses TaintEngine.for_action_eval(...) /
compute_action_taint(...).

Taint propagates across three dimensions:
1. Explicit provenance sources (input_ids / memory_refs / sticky draft taint)
2. Task + ancestor-task scope (untrusted inputs, tainted memory events, tainted handoffs)
3. Principal-level (agent session) taint derived strictly from verified signed events
   (principal.tainted / principal.taint_cleared).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from flowtroupe.errors import AuthorizationError, NotFoundError
from flowtroupe.models import Principal, PrincipalKind, Task

MAX_TAINT_SUMMARY_IDS = 16


def summarize_taint_sources(source_ids: Sequence[str]) -> Dict[str, Any]:
    """Return a bounded O(1) taint summary: count, first MAX_TAINT_SUMMARY_IDS ids, and SHA-256."""
    ordered: List[str] = []
    seen: Set[str] = set()
    for sid in source_ids:
        if sid and sid not in seen:
            seen.add(sid)
            ordered.append(sid)
    digest = hashlib.sha256(
        json.dumps(ordered, ensure_ascii=False).encode('utf-8')
    ).hexdigest()
    return {
        "count": len(ordered),
        "sample_ids": ordered[:MAX_TAINT_SUMMARY_IDS],
        "sha256": f"sha256:{digest}",
    }


def bound_taint_source_ids(source_ids: Sequence[str]) -> List[str]:
    """Return deduplicated, bounded taint source IDs (at most MAX_TAINT_SUMMARY_IDS)."""
    ordered: List[str] = []
    seen: Set[str] = set()
    for sid in source_ids:
        if sid and sid not in seen:
            seen.add(sid)
            ordered.append(sid)
            if len(ordered) >= MAX_TAINT_SUMMARY_IDS:
                break
    return ordered


def ancestor_task_chain(
    task_id: Optional[str],
    task_parent_map: Mapping[str, Optional[str]],
) -> List[str]:
    """Return [task_id, parent_task_id, ...] without cycles."""
    chain: List[str] = []
    seen: Set[str] = set()
    cur = task_id
    while cur and cur not in seen:
        seen.add(cur)
        chain.append(cur)
        cur = task_parent_map.get(cur)
    return chain


def compute_action_taint(
    *,
    task_id: Optional[str],
    explicit_source_ids: Sequence[str],
    task_parent_map: Mapping[str, Optional[str]],
    tainted_source_ids: Set[str],
    task_tainted_sources: Mapping[str, Sequence[str]],
    actor_id: Optional[str] = None,
    tainted_principals: Optional[Mapping[str, Sequence[str]]] = None,
    extra_actor_ids: Sequence[str] = (),
    prior_tainted: bool = False,
) -> Tuple[bool, List[str]]:
    """Compute (is_tainted, bounded_taint_source_ids) identically for live gate and counterfactual replay."""
    ordered: List[str] = []
    seen: Set[str] = set()

    def _add(sid: str) -> None:
        if sid and sid not in seen:
            seen.add(sid)
            if len(ordered) < MAX_TAINT_SUMMARY_IDS:
                ordered.append(sid)

    for sid in explicit_source_ids:
        if (
            sid in tainted_source_ids
            or sid.startswith("principal:")
            or sid.startswith("handoff:")
            or sid.startswith("draft:")
        ):
            _add(sid)

    for tid in ancestor_task_chain(task_id, task_parent_map):
        for sid in task_tainted_sources.get(tid, ()):
            _add(sid)

    if tainted_principals:
        check_actors: List[str] = []
        if actor_id:
            check_actors.append(actor_id)
        for ea in extra_actor_ids:
            if ea and ea not in check_actors:
                check_actors.append(ea)
        for pid in check_actors:
            for sid in tainted_principals.get(pid, ()):
                _add(sid)

    if prior_tainted and not ordered:
        _add("draft:tainted")

    return bool(prior_tainted or ordered), ordered


def compute_memory_write_taint(
    *,
    is_human: bool,
    clear_taint: bool,
    head_tainted: bool,
    parent_tainted: bool,
    source_taint_ids: Iterable[str],
    writer_tainted: bool = False,
) -> bool:
    """Compute taint for a shared-memory write (sticky across overwrites, task scope, and principal session)."""
    if is_human and clear_taint:
        return False
    return bool(
        head_tainted
        or parent_tainted
        or writer_tainted
        or any(True for _ in source_taint_ids)
    )


@dataclass(frozen=True)
class TaintWriteDecision:
    """Result returned by TaintEngine.for_write(...) for every agent write path."""

    tainted: bool
    taint_source_ids: List[str]
    taint_summary: Dict[str, Any]
    task: Optional[Task]
    goal_id: Optional[str]


class TaintEngine:
    """Single mandatory choke point for all agent write paths and action gate evaluations."""

    @staticmethod
    def assert_agent_task_assignment(
        actor: Principal,
        *,
        task_id: Optional[str],
        get_task: Callable[[str], Optional[Task]],
        kind: str,
        require_task_for_agent: bool = True,
        check_assignment: bool = True,
    ) -> Optional[Task]:
        """Enforce that agent principals provide a valid task_id assigned to them."""
        if actor.kind == PrincipalKind.AGENT and require_task_for_agent:
            if not (task_id and str(task_id).strip()):
                raise ValueError(
                    f"Agent principals must specify task_id for {kind}"
                )
        if task_id is None:
            return None
        task = get_task(task_id)
        if task is None:
            raise NotFoundError(f"Task not found: {task_id}")
        if check_assignment and actor.kind == PrincipalKind.AGENT and (
            task.to_principal_id != actor.principal_id
            and task.from_principal_id != actor.principal_id
        ):
            raise AuthorizationError(
                f"Agent {actor.principal_id!r} is not assigned to task {task_id!r} "
                f"and may not perform {kind} on its behalf"
            )
        return task

    @staticmethod
    def for_write(
        actor: Principal,
        *,
        task_id: Optional[str],
        goal_id: Optional[str],
        input_ids: Sequence[str],
        memory_refs: Sequence[str],
        kind: str,
        get_task: Callable[[str], Optional[Task]],
        resolve_sources: Callable[..., List[str]],
        require_task_for_agent: bool = True,
        check_assignment: bool = True,
        prior_tainted: bool = False,
    ) -> TaintWriteDecision:
        """Single choke point called by every agent write path."""
        task = TaintEngine.assert_agent_task_assignment(
            actor,
            task_id=task_id,
            get_task=get_task,
            kind=kind,
            require_task_for_agent=require_task_for_agent,
            check_assignment=check_assignment,
        )
        resolved_goal = goal_id or (task.goal_id if task is not None else None)
        all_explicit: List[str] = list(input_ids) + [
            m for m in memory_refs if m not in input_ids
        ]
        sources = resolve_sources(
            all_explicit,
            task_id=task.task_id if task is not None else task_id,
            goal_id=resolved_goal,
            actor_id=actor.principal_id if actor.kind == PrincipalKind.AGENT else None,
            prior_tainted=prior_tainted,
        )
        bounded = bound_taint_source_ids(sources)
        summary = summarize_taint_sources(sources)
        is_tainted = bool(prior_tainted or bounded)
        return TaintWriteDecision(
            tainted=is_tainted,
            taint_source_ids=bounded,
            taint_summary=summary,
            task=task,
            goal_id=resolved_goal,
        )

    @staticmethod
    def for_action_eval(
        *,
        task_id: Optional[str],
        goal_id: Optional[str],
        action_tainted: bool,
        action_taint_source_ids: Sequence[str],
        drafter_id: Optional[str],
        drafter_kind: Optional[str],
        executor_id: Optional[str],
        executor_kind: Optional[str],
        resolve_sources: Callable[..., List[str]],
    ) -> Tuple[bool, List[str], Dict[str, Any]]:
        """Evaluate action taint at approval/execution time across drafter, executor, task, and sticky draft taint."""
        agent_actors: List[str] = []
        if drafter_id and drafter_kind == PrincipalKind.AGENT.value:
            agent_actors.append(drafter_id)
        if (
            executor_id
            and executor_kind == PrincipalKind.AGENT.value
            and executor_id not in agent_actors
        ):
            agent_actors.append(executor_id)
        primary_actor = agent_actors[0] if agent_actors else None
        extra_actors = agent_actors[1:] if len(agent_actors) > 1 else []
        sources = resolve_sources(
            list(action_taint_source_ids),
            task_id=task_id,
            goal_id=goal_id,
            actor_id=primary_actor,
            extra_actor_ids=extra_actors,
            prior_tainted=action_tainted,
        )
        bounded = bound_taint_source_ids(sources)
        summary = summarize_taint_sources(sources)
        return bool(action_tainted or bounded), bounded, summary
