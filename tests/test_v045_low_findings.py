# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""v0.4.5 regressions for counterfactual hypotheses, write authorization, and deep-chain caching."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from flowtroupe.errors import ApprovalRequiredError, AuthorizationError
from flowtroupe.ledger import RunLedger
from tests.helpers import seeded_ledger


@pytest.fixture
def seeded(tmp_path: Path):
    db = tmp_path / "ledger.db"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    try:
        yield ledger, task_id, keys, db
    finally:
        ledger.close()


def _execute(ledger, action_id, actor):
    try:
        ledger.execute_action(action_id, actor=actor)
    except ApprovalRequiredError:
        pass


def test_counterfactual_applies_all_grant_overrides(seeded) -> None:
    ledger, task_id, keys, _ = seeded
    human = keys["human_alex"]
    perm = ledger.grant_permission(
        agent_id="agent_mail", action="email", target_pattern="*@example.com", actor=human
    )
    action = ledger.register_action_draft(
        task_id=task_id, action_type="email", target="b@example.com", content="hello", actor=keys["agent_mail"]
    )
    _execute(ledger, action.action_id, keys["agent_mail"])

    def decision(**override):
        result = ledger.replay_counterfactual(grant_overrides={perm.permission_id: override})
        return result["evaluations"][0]["counterfactual_decision"]

    before = [e.event_hash for e in ledger.list_events()]
    assert decision(agent_id="agent_mail") == "allowed"
    assert decision(agent_id="agent_lead") == "blocked_needs_approval"
    assert decision(action="webhook") == "blocked_needs_approval"
    assert decision(action="email") == "allowed"
    assert decision(target_pattern="*@other.example") == "blocked_needs_approval"
    assert decision(expires_at="2000-01-01T00:00:00+00:00") == "blocked_needs_approval"
    assert decision(revoked=True) == "blocked_needs_approval"
    assert before == [e.event_hash for e in ledger.list_events()]

    ledger.revoke_permission(perm.permission_id, actor=human)
    second = ledger.register_action_draft(
        task_id=task_id, action_type="email", target="b@example.com", content="again", actor=keys["agent_mail"]
    )
    _execute(ledger, second.action_id, keys["agent_mail"])
    baseline = ledger.replay_counterfactual()
    restored = ledger.replay_counterfactual(grant_overrides={perm.permission_id: {"revoked": False}})
    assert baseline["evaluations"][-1]["counterfactual_decision"] == "blocked_needs_approval"
    assert restored["evaluations"][-1]["counterfactual_decision"] == "allowed"


def test_counterfactual_rejects_unknown_hypotheses(seeded) -> None:
    ledger, task_id, keys, _ = seeded
    human = keys["human_alex"]
    perm = ledger.grant_permission(agent_id="agent_mail", action="email", actor=human)
    inp = ledger.record_input(task_id=task_id, source_type="trusted", content="clean", actor=human)
    mem = ledger.record_memory_write(memory_key="shared", content="value", task_id=task_id, actor=human)

    for kwargs in (
        {"grant_overrides": {"prm_missing": {"require_untainted": True}}},
        {"grant_overrides": {perm.permission_id: {"unsupported": True}}},
        {"grant_overrides": {perm.permission_id: {"revoked": "yes"}}},
        {"grant_overrides": {perm.permission_id: {"revoked": False}}, "revoke_permission_ids": [perm.permission_id]},
        {"revoke_permission_ids": ["prm_missing"]},
        {"deny_action_ids": ["act_missing"]},
        {"mark_inputs_untrusted": ["inp_missing"]},
        {"mark_memory_tainted": ["mem_missing"]},
    ):
        with pytest.raises(ValueError):
            ledger.replay_counterfactual(**kwargs)

    for memory_id in (mem.memory_event_id, "shared"):
        result = ledger.replay_counterfactual(
            mark_inputs_untrusted=[inp.input_id],
            mark_memory_tainted=[memory_id],
            revoke_permission_ids=[perm.permission_id],
        )
        assert result["read_only"] is True


def _call(ledger, name, task_id, action_id, actor, **extra):
    if name == "cost":
        return ledger.record_cost(task_id=task_id, cost_usd=1.0, actor=actor, **extra)
    if name == "outcome":
        return ledger.record_outcome(outcome_type="sale", task_id=task_id, actor=actor)
    if name == "outcome_action":
        return ledger.record_outcome(outcome_type="sale", action_id=action_id, actor=actor)
    if name == "credential":
        return ledger.record_credential_use(credential_ref="env:SMTP_KEY", task_id=task_id, actor=actor)
    if name == "credential_action":
        return ledger.record_credential_use(credential_ref="env:SMTP_KEY", action_id=action_id, actor=actor)
    if name == "boxrouter":
        return ledger.import_boxrouter_execution(task_id=task_id, record={"status": "completed"}, actor=actor)
    if name == "decision":
        return ledger.attach_decision_ref(task_id=task_id, choice="continue", confidence=0.9, actor=actor)
    raise AssertionError(name)


@pytest.mark.parametrize(
    "name", ["cost", "outcome", "outcome_action", "credential", "credential_action", "boxrouter", "decision"]
)
def test_auxiliary_writes_enforce_agent_task_assignment(seeded, name: str) -> None:
    ledger, task_id, keys, _ = seeded
    human = keys["human_alex"]
    goal_id = ledger.get_task(task_id).goal_id
    other, _, _ = ledger.assign_task(
        goal_id=goal_id,
        from_principal_id="human_alex",
        to_principal_id="agent_mail",
        idempotency_key="other",
        title="other",
        actor=human,
    )
    action = ledger.register_action_draft(
        task_id=other.task_id, action_type="email", target="b@example.com", content="hello", actor=human
    )
    before = len(ledger.list_events())
    with pytest.raises(AuthorizationError):
        _call(ledger, name, other.task_id, action.action_id, keys["agent_lead"])
    assert len(ledger.list_events()) == before

    _call(ledger, name, other.task_id, action.action_id, keys["agent_mail"])
    _call(ledger, name, other.task_id, action.action_id, human)
    _call(ledger, name, other.task_id, action.action_id, keys["ci_pipeline"])
    assert ledger.verify_chain()[0] is True

    if name == "credential_action":
        with pytest.raises(AuthorizationError):
            ledger.record_credential_use(
                credential_ref="env:SMTP_KEY",
                task_id=task_id,
                action_id=action.action_id,
                actor=keys["agent_lead"],
            )


def test_record_cost_agent_attribution(seeded) -> None:
    ledger, task_id, keys, _ = seeded
    agent = keys["agent_mail"]
    assert ledger.record_cost(task_id=task_id, cost_usd=1.0, actor=agent).principal_id == "agent_mail"
    assert (
        ledger.record_cost(task_id=task_id, cost_usd=1.0, principal_id="agent_mail", actor=agent).principal_id
        == "agent_mail"
    )
    before = len(ledger.list_events())
    with pytest.raises(AuthorizationError):
        ledger.record_cost(task_id=task_id, cost_usd=1.0, principal_id="human_alex", actor=agent)
    assert len(ledger.list_events()) == before
    recorded = ledger.record_cost(
        task_id=task_id, cost_usd=2.0, principal_id="agent_mail", actor=keys["human_alex"]
    )
    assert recorded.principal_id == "agent_mail"
    assert ledger.verify_chain()[0] is True


def _child(ledger, task_id, keys, key):
    goal_id = ledger.get_task(task_id).goal_id
    child, _, _ = ledger.assign_task(
        goal_id=goal_id,
        from_principal_id="human_alex",
        to_principal_id="agent_mail",
        parent_task_id=task_id,
        idempotency_key=key,
        title=key,
        actor=keys["human_alex"],
    )
    return child.task_id


@pytest.mark.parametrize("source", ["input", "memory"])
def test_task_taint_cache_sees_late_ancestor_taint(seeded, source: str) -> None:
    ledger, root, keys, _ = seeded
    child = _child(ledger, root, keys, "child")
    leaf = _child(ledger, child, keys, "leaf")
    assert ledger._resolve_taint_sources([], task_id=leaf) == []
    if source == "input":
        recorded = ledger.record_input(
            task_id=root, source_type="untrusted", content="late", actor=keys["human_alex"]
        )
        source_id = recorded.input_id
    else:
        ledger.record_input(task_id=root, source_type="untrusted", content="late", actor=keys["human_alex"])
        mem = ledger.record_memory_write(memory_key="late", content="x", task_id=root, actor=keys["human_alex"])
        source_id = mem.memory_event_id
        # Human memory writes may be explicitly tainted through input provenance.
    sources = ledger._resolve_taint_sources([], task_id=leaf)
    assert sources
    if source == "input":
        assert source_id in sources


def test_task_taint_cache_memory_and_tainted_handoff(seeded) -> None:
    ledger, root, keys, _ = seeded
    child = _child(ledger, root, keys, "child")
    assert ledger._resolve_taint_sources([], task_id=child) == []
    ledger.record_input(task_id=root, source_type="untrusted", content="x", actor=keys["agent_mail"])
    mem = ledger.record_memory_write(memory_key="m", content="x", task_id=root, actor=keys["agent_mail"])
    assert mem.memory_event_id in ledger._resolve_taint_sources([], task_id=child)

    clean, _, _ = ledger.assign_task(
        goal_id=ledger.get_task(root).goal_id,
        from_principal_id="human_alex",
        to_principal_id="agent_mail",
        idempotency_key="clean",
        title="clean",
        actor=keys["human_alex"],
    )
    handoff, _, _ = ledger.assign_task(
        goal_id=clean.goal_id,
        from_principal_id="agent_mail",
        to_principal_id="agent_lead",
        parent_task_id=clean.task_id,
        idempotency_key="tainted-handoff",
        title="handoff",
        actor=keys["agent_mail"],
    )
    assert ledger._resolve_taint_sources([], task_id=handoff.task_id)


def test_task_taint_cache_rollback_other_connection_and_cycles(seeded) -> None:
    ledger, root, keys, db = seeded
    child = _child(ledger, root, keys, "child")
    inp = ledger.record_input(task_id=root, source_type="untrusted", content="x", actor=keys["human_alex"])
    assert ledger._resolve_taint_sources([], task_id=child) == [inp.input_id]

    # A rolled-back change must not remain in the cache.
    ledger.storage.begin_write()
    ledger.storage.conn.execute("UPDATE input_provenance SET tainted = 0 WHERE input_id = ?", (inp.input_id,))
    assert ledger._resolve_taint_sources([], task_id=child) == []
    ledger.storage.conn.rollback()
    assert ledger._resolve_taint_sources([], task_id=child) == [inp.input_id]

    other = RunLedger(db)
    try:
        second = other.record_input(
            task_id=root, source_type="untrusted", content="from another connection", actor=keys["human_alex"]
        )
    finally:
        other.close()
    assert set(ledger._resolve_taint_sources([], task_id=child)) == {inp.input_id, second.input_id}

    ledger.storage.conn.execute("UPDATE tasks SET parent_task_id = ? WHERE task_id = ?", (child, root))
    ledger.storage.conn.commit()
    assert set(ledger._resolve_taint_sources([], task_id=child)) == {inp.input_id, second.input_id}
    assert ledger.verify_chain()[0] is False


def test_deep_task_chain_build_and_counterfactual_performance() -> None:
    ledger, root, keys = seeded_ledger()
    try:
        human = keys["human_alex"]
        agent = keys["agent_mail"]
        goal_id = ledger.get_task(root).goal_id
        ledger.record_input(task_id=root, source_type="untrusted", content="root taint", actor=human)
        ledger.grant_permission(
            agent_id="agent_mail", action="email", require_untainted=True, actor=human
        )
        parent = root
        start = time.perf_counter()
        for i in range(1500):
            task, _, _ = ledger.assign_task(
                goal_id=goal_id,
                from_principal_id="agent_mail",
                to_principal_id="agent_mail",
                parent_task_id=parent,
                idempotency_key=f"deep-{i}",
                title=f"deep-{i}",
                actor=agent,
            )
            parent = task.task_id
        build_seconds = time.perf_counter() - start

        action = ledger.register_action_draft(
            task_id=parent, action_type="email", target="b@example.com", content="hello", actor=agent
        )
        assert action.tainted is True
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(action.action_id, actor=agent)

        start = time.perf_counter()
        result = ledger.replay_counterfactual()
        replay_seconds = time.perf_counter() - start
        assert result["summary"]["changed_count"] == 0
        assert result["evaluations"][0]["counterfactual_tainted"] is True
        assert build_seconds < 30.0
        assert replay_seconds < 30.0
    finally:
        ledger.close()


def test_changelog_compare_links() -> None:
    text = (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text(encoding="utf-8")
    base = "https://github.com/xxx0438/flowtroupe/compare/"
    assert f"[Unreleased]: {base}v0.14.0...HEAD" in text
    for previous, version in (("0.4.2", "0.4.3"), ("0.4.3", "0.4.4"), ("0.4.4", "0.4.5"), ("0.4.5", "0.5.0"), ("0.5.0", "0.6.0"), ("0.6.0", "0.7.0"), ("0.7.0", "0.8.0"), ("0.8.0", "0.9.0"), ("0.9.0", "0.9.1"), ("0.9.1", "0.10.0"), ("0.10.0", "0.11.0"), ("0.11.0", "0.12.0"), ("0.12.0", "0.13.0"), ("0.13.0", "0.14.0")):
        assert f"[{version}]: {base}v{previous}...v{version}" in text
