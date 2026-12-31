# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Shared pure taint-propagation engine used by both the live gate and counterfactual replay.

Keeping live execution and read-only counterfactual replay on the exact same taint
computation guarantees they can never disagree on whether an action is tainted.
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple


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
) -> Tuple[bool, List[str]]:
    """Compute (is_tainted, ordered_taint_source_ids) for an action at draft, approval, or execution time.

    An action is tainted if ANY of its explicitly cited source IDs are tainted OR ANY
    untrusted input or tainted memory event has been recorded on its task or any ancestor
    task up to the evaluation point.
    """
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

    return bool(ordered), ordered


def compute_memory_write_taint(
    *,
    is_human: bool,
    clear_taint: bool,
    head_tainted: bool,
    parent_tainted: bool,
    source_taint_ids: Iterable[str],
) -> bool:
    """Compute taint for a shared-memory write.

    Taint is sticky across overwrites and branches for all non-human principals:
    tainted = head_tainted OR parent_tainted OR any source/task taint.
    Only a registered human with explicit clear_taint=True clears taint.
    """
    if is_human and clear_taint:
        return False
    return bool(head_tainted or parent_tainted or any(True for _ in source_taint_ids))
