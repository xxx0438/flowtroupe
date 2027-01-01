# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Bootstrap a fictional Northwind Kiln Co. marketing ledger.

All names, mailboxes, and companies in this script are fictional.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Dict, List, Tuple

import yaml

from flowtroupe import GateMode, Policy, PrincipalKind, RunLedger, SigningKey

TEAM: List[Tuple[str, str, str]] = [
    ("human_riley", "Riley Okonkwo (fictional approver)", "human"),
    ("human_samira", "Samira Holt (fictional backup approver)", "human"),
    ("system_notifier", "FlowTroupe notifier (system)", "system"),
    ("agent_director", "Cycle Director (fictional)", "agent"),
    ("agent_prospecting", "Prospecting assistant (fictional)", "agent"),
    ("agent_cold_email", "Cold email assistant (fictional)", "agent"),
    ("agent_x_company", "Company X assistant (fictional)", "agent"),
    ("agent_x_personal", "Personal X assistant (fictional)", "agent"),
    ("agent_linkedin", "LinkedIn assistant (fictional)", "agent"),
    ("agent_youtube", "YouTube assistant (fictional)", "agent"),
    ("agent_cn_platforms", "Chinese platforms assistant (fictional)", "agent"),
    ("agent_copy", "Creative copy assistant (fictional)", "agent"),
    ("agent_analytics", "Analytics assistant (fictional)", "agent"),
]


def bootstrap(db_path: str, keys_dir: Path, permissions_path: Path) -> Dict[str, str]:
    keys_dir.mkdir(parents=True, exist_ok=True)
    policy = Policy(gate_mode=GateMode.BLOCK, allowed_approvers=["human_riley", "human_samira"])
    generated: Dict[str, str] = {}
    with RunLedger(db_path, policy=policy) as ledger:
        keys: Dict[str, SigningKey] = {}
        riley = SigningKey.generate("human_riley")
        keys["human_riley"] = riley
        ledger.register_principal(
            principal_id="human_riley",
            name="Riley Okonkwo (fictional approver)",
            kind=PrincipalKind.HUMAN,
            actor=riley,
        )
        for pid, name, kind in TEAM:
            if pid == "human_riley":
                continue
            key = SigningKey.generate(pid)
            keys[pid] = key
            ledger.register_principal(
                principal_id=pid,
                name=name,
                kind=kind,
                public_key=key.public_key,
                actor=riley,
            )
        for pid, key in keys.items():
            path = key.save(keys_dir / f"{pid}.pem")
            generated[pid] = str(path)
        ledger.create_goal(
            goal_id="goal_northwind_cycle",
            name="Northwind Kiln Co. (fictional) 12h marketing cycle",
            owner="human_riley",
            actor=riley,
        )
        root, _, _ = ledger.assign_task(
            goal_id="goal_northwind_cycle",
            from_principal_id="human_riley",
            to_principal_id="agent_director",
            idempotency_key="cycle-bootstrap",
            title="Assign 12-hour marketing cycle",
            channel="schedule",
            actor=riley,
        )
        grants = yaml.safe_load(permissions_path.read_text(encoding="utf-8")) or {}
        for grant in grants.get("grants") or []:
            ledger.grant_permission(
                agent_id=grant["agent_id"],
                action=grant["action"],
                actor=riley,
            )
        director = keys["agent_director"]
        for pid, name, kind in TEAM:
            if kind != "agent" or pid == "agent_director":
                continue
            ledger.assign_task(
                goal_id="goal_northwind_cycle",
                parent_task_id=root.task_id,
                from_principal_id="agent_director",
                to_principal_id=pid,
                idempotency_key=f"cycle-{pid}",
                title=f"Cycle work for {name}",
                actor=director,
            )
    return generated


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="./northwind_marketing.db")
    parser.add_argument("--keys-dir", default="./keys")
    parser.add_argument(
        "--permissions",
        default=str(Path(__file__).with_name("permissions.yaml")),
    )
    args = parser.parse_args()
    generated = bootstrap(args.db, Path(args.keys_dir), Path(args.permissions))
    print("Bootstrapped fictional marketing ledger at", args.db)
    print("Wrote per-principal keys:")
    for pid, path in generated.items():
        print(f"  {pid}: {path}")


if __name__ == "__main__":
    main()
