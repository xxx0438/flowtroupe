# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Shared pure taint-propagation engine used by both the live gate and counterfactual replay.

Taint propagates across three dimensions:
1. Explicit provenance sources (input_ids / memory_event_ids)
2. Task + ancestor-task scope (untrusted inputs, tainted memory events, tainted handoffs)
3. Principal-level (agent session) taint: once an agent records or reads untrusted/tainted
   material, the agent principal is tainted until a registered human explicitly clears it.
"""

from __future__ import annotations

from typing import Iterable, List, Mapping, Optional, Sequence, Set, Tuple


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
) -> Tuple[bool, List[str]]:
    """Compute (is_tainted, ordered_taint_source_ids) identically for live gate and counterfactual replay."""
    ordered: List[str] = []
    seen: Set[str] = set()

    def _add(sid: str) -> None:
        if sid and sid not in seen:
            seen.add(sid)
            ordered.append(sid)

    for sid in explicit_source_ids:
        if sid in tainted_source_ids:
            _add(sid)

    for tid in ancestor_task_chain(task_id, task_parent_map):
        for sid in task_tainted_sources.get(tid, ()):
            _add(sid)

    if actor_id and tainted_principals:
        for sid in tainted_principals.get(actor_id, ()):
            _add(sid)

    return bool(ordered), ordered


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
    return bool(head_tainted or parent_tainted or writer_tainted or any(True for _ in source_taint_ids))
