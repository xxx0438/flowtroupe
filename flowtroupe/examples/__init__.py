# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Built-in fictional examples shipped inside the FlowTroupe package.

Run from any install (PyPI wheel or repo checkout):
    flowtroupe examples list
    flowtroupe examples run 01 --db ./support_refund.db
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Tuple

from flowtroupe.examples import (
    procurement_budget_guard,
    research_handoff_memory_rollback,
    support_refund_gate,
)

EXAMPLES: Dict[str, Tuple[str, str, Callable[[str], Dict[str, Any]]]] = {
    "01": (
        "support_refund_gate",
        "Customer-support agent out-of-scope refund blocked by the gate (fictional)",
        support_refund_gate.run_example,
    ),
    "02": (
        "procurement_budget_guard",
        "Procurement agent exceeding budget and contacting unapproved vendor (fictional)",
        procurement_budget_guard.run_example,
    ),
    "03": (
        "research_handoff_memory_rollback",
        "Multi-agent research handoff with tainted shared-memory rollback (fictional)",
        research_handoff_memory_rollback.run_example,
    ),
}


def fresh_db_path(db_path: str) -> str:
    """Return db_path, or a new timestamped path if it already holds a ledger."""
    p = Path(db_path)
    if db_path == ":memory:" or not p.exists() or p.stat().st_size == 0:
        return db_path
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    candidate = p.with_name(p.stem + "-" + stamp + p.suffix)
    n = 1
    while candidate.exists():
        candidate = p.with_name(p.stem + "-" + stamp + "-" + str(n) + p.suffix)
        n += 1
    print(f"{db_path} already exists; writing this run to a fresh ledger: {candidate}")
    return str(candidate)


def run_named_example(key: str, db_path: str = ":memory:") -> Dict[str, Any]:
    norm = key.strip().lower()
    if norm in ("1", "01", "support", "support_refund_gate"):
        return support_refund_gate.run_example(db_path)
    if norm in ("2", "02", "procurement", "procurement_budget_guard"):
        return procurement_budget_guard.run_example(db_path)
    if norm in ("3", "03", "research", "research_handoff_memory_rollback"):
        return research_handoff_memory_rollback.run_example(db_path)
    raise ValueError(f"Unknown example {key!r}. Choose one of: 01, 02, 03.")


__all__ = [
    "EXAMPLES",
    "fresh_db_path",
    "run_named_example",
    "support_refund_gate",
    "procurement_budget_guard",
    "research_handoff_memory_rollback",
]
