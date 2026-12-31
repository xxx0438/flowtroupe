# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Shared helpers for FlowTroupe tests (all data is fictional)."""

from __future__ import annotations

from typing import Any, Dict, Tuple

from flowtroupe import PrincipalKind, RunLedger, SigningKey


def register_keys(ledger: RunLedger) -> Dict[str, SigningKey]:
    """Bootstrap standard fictional principals with Ed25519 keys on a ledger."""
    keys = {
        "human_alex": SigningKey.generate("human_alex"),
        "agent_lead": SigningKey.generate("agent_lead"),
        "agent_mail": SigningKey.generate("agent_mail"),
        "ci_pipeline": SigningKey.generate("ci_pipeline"),
        "system_cron": SigningKey.generate("system_cron"),
    }
    ledger.register_principal(
        principal_id="human_alex",
        name="Alex (fictional)",
        kind=PrincipalKind.HUMAN,
        actor=keys["human_alex"],
    )
    ledger.register_principal(
        principal_id="agent_lead",
        name="Lead (fictional)",
        kind=PrincipalKind.AGENT,
        public_key=keys["agent_lead"].public_key,
        actor=keys["human_alex"],
    )
    ledger.register_principal(
        principal_id="agent_mail",
        name="Mail (fictional)",
        kind=PrincipalKind.AGENT,
        public_key=keys["agent_mail"].public_key,
        actor=keys["human_alex"],
    )
    ledger.register_principal(
        principal_id="ci_pipeline",
        name="CI (fictional)",
        kind="ci",
        public_key=keys["ci_pipeline"].public_key,
        actor=keys["human_alex"],
    )
    ledger.register_principal(
        principal_id="system_cron",
        name="Cron (fictional)",
        kind=PrincipalKind.SYSTEM,
        public_key=keys["system_cron"].public_key,
        actor=keys["human_alex"],
    )
    return keys


def seeded_ledger(policy: Any = None, db: str = ":memory:") -> Tuple[RunLedger, str, Dict[str, SigningKey]]:
    """Ledger with one fictional human, two agents, two automation principals, keys, and one task."""
    ledger = RunLedger(db, policy=policy)
    keys = register_keys(ledger)
    goal = ledger.create_goal(
        goal_id="goal_test", name="Fictional goal", owner="human_alex", actor=keys["human_alex"]
    )
    task, _, _ = ledger.assign_task(
        goal_id=goal.goal_id,
        from_principal_id="agent_lead",
        to_principal_id="agent_mail",
        idempotency_key="seed-task",
        title="Seed task",
        actor=keys["agent_lead"],
    )
    return ledger, task.task_id, keys


def draft(
    ledger: RunLedger,
    task_id: str,
    keys: Dict[str, SigningKey],
    content: Any = "Hello",
    *,
    created_by: str = "agent_mail",
    target: str = "buyer@example.com",
    action_type: str = "email",
    submit: bool = True,
    **kw: Any,
):
    return ledger.register_action_draft(
        task_id=task_id,
        action_type=action_type,
        content=content,
        actor=keys[created_by],
        target=target,
        submit_for_approval=submit,
        **kw,
    )


def approve(
    ledger: RunLedger,
    action_id: str,
    keys: Dict[str, SigningKey],
    approver: str = "human_alex",
):
    return ledger.record_approval(
        action_id=action_id, actor=keys[approver], decision="approved"
    )


def call_tool(
    server: Any,
    name: str,
    arguments: Dict[str, Any] | None = None,
    meta: Dict[str, Any] | None = None,
):
    params: Dict[str, Any] = {"name": name, "arguments": arguments or {}}
    if meta is not None:
        params["_meta"] = meta
    resp = server.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    )
    assert resp is not None
    return resp["result"]
