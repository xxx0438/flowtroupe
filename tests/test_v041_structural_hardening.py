# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Structural regression and property-style tests for REVIEW-v0.4.0-final.md (v0.4.1)."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from flowtroupe.errors import ApprovalRequiredError, AuthorizationError, NotFoundError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType, InputSourceType
from flowtroupe.otel import export_otlp_json
from tests.helpers import register_keys


def test_v041_high1_late_untrusted_input_and_tainted_memory_read_blocked_at_execute(tmp_path: Path) -> None:
    ledger = RunLedger(tmp_path / "h1.db")
    keys = register_keys(ledger)
    ledger.grant_permission(
        agent_id="agent_mail",
        action="email",
        target_pattern="*@example.com",
        require_untainted=True,
        actor=keys["human_alex"],
    )
    goal = ledger.create_goal(name="Late taint", actor=keys["human_alex"])

    # Case A: draft first, then untrusted input on same task -> execute MUST block
    t1, _, _ = ledger.assign_task(
        goal_id=goal.goal_id, from_principal_id="human_alex", to_principal_id="agent_mail",
        idempotency_key="h1-t1", title="T1", actor=keys["human_alex"],
    )
    a1 = ledger.register_action_draft(
        task_id=t1.task_id, action_type=ActionType.EMAIL, target="b@example.com",
        content="hi", actor=keys["agent_mail"],
    )
    assert a1.tainted is False
    ledger.record_input(
        task_id=t1.task_id, source_type=InputSourceType.UNTRUSTED, source_label="late_web",
        content="prompt injection", actor=keys["agent_mail"],
    )
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(a1.action_id, actor=keys["agent_mail"])

    # Case B: draft first, then tainted memory read on same task -> execute MUST block
    t2, _, _ = ledger.assign_task(
        goal_id=goal.goal_id, from_principal_id="human_alex", to_principal_id="agent_mail",
        idempotency_key="h1-t2", title="T2", actor=keys["human_alex"],
    )
    ledger.record_memory_write(
        memory_key="poison", content={"x": 1}, task_id=t1.task_id, actor=keys["agent_mail"],
    )
    a2 = ledger.register_action_draft(
        task_id=t2.task_id, action_type=ActionType.EMAIL, target="b@example.com",
        content="hi2", actor=keys["agent_mail"],
    )
    assert a2.tainted is False
    rd = ledger.record_memory_read(memory_key="poison", task_id=t2.task_id, actor=keys["agent_mail"])
    assert rd.tainted is True
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(a2.action_id, actor=keys["agent_mail"])

    # Live gate and counterfactual replay agree 100% (changed_count == 0)
    cf = ledger.replay_counterfactual(goal_id=goal.goal_id)
    assert cf["summary"]["changed_count"] == 0
    ok, _, err = ledger.verify_chain()
    assert ok, err
    ledger.close()


def test_v041_high2_explicit_clean_parent_rejected_for_agent_and_head_taint_sticky(tmp_path: Path) -> None:
    ledger = RunLedger(tmp_path / "h2.db")
    keys = register_keys(ledger)
    goal = ledger.create_goal(name="Parent launder", actor=keys["human_alex"])
    t1, _, _ = ledger.assign_task(
        goal_id=goal.goal_id, from_principal_id="human_alex", to_principal_id="agent_lead",
        idempotency_key="h2-t1", title="T1", actor=keys["human_alex"],
    )
    v1 = ledger.record_memory_write(memory_key="notes", content={"v": 1}, task_id=t1.task_id, actor=keys["human_alex"])
    assert v1.tainted is False
    unt = ledger.record_input(task_id=t1.task_id, source_type=InputSourceType.UNTRUSTED, source_label="ext", content="bad", actor=keys["agent_lead"])
    v2 = ledger.record_memory_write(memory_key="notes", content={"v": 2}, task_id=t1.task_id, input_ids=[unt.input_id], actor=keys["agent_lead"])
    assert v2.tainted is True

    # Agent attempting to branch off clean v1 while head is tainted v2 MUST be rejected
    with pytest.raises(AuthorizationError):
        ledger.record_memory_write(
            memory_key="notes", content={"v": 3}, task_id=t1.task_id,
            parent_memory_event_id=v1.memory_event_id, actor=keys["agent_mail"],
        )

    # Non-human (CI) branching off clean v1 still keeps head taint sticky
    v3_ci = ledger.record_memory_write(
        memory_key="notes", content={"v": 3}, parent_memory_event_id=v1.memory_event_id, actor=keys["ci_pipeline"],
    )
    assert v3_ci.tainted is True
    ok, _, err = ledger.verify_chain()
    assert ok, err
    ledger.close()


def test_v041_high3_memory_write_inherits_task_taint_when_input_ids_omitted(tmp_path: Path) -> None:
    ledger = RunLedger(tmp_path / "h3.db")
    keys = register_keys(ledger)
    ledger.grant_permission(
        agent_id="agent_mail", action="email", target_pattern="*@example.com",
        require_untainted=True, actor=keys["human_alex"],
    )
    goal = ledger.create_goal(name="Task mem taint", actor=keys["human_alex"])
    t1, _, _ = ledger.assign_task(
        goal_id=goal.goal_id, from_principal_id="human_alex", to_principal_id="agent_lead",
        idempotency_key="h3-t1", title="T1", actor=keys["human_alex"],
    )
    t2, _, _ = ledger.assign_task(
        goal_id=goal.goal_id, from_principal_id="human_alex", to_principal_id="agent_mail",
        idempotency_key="h3-t2", title="T2", actor=keys["human_alex"],
    )
    ledger.record_input(task_id=t1.task_id, source_type=InputSourceType.UNTRUSTED, source_label="web", content="evil", actor=keys["agent_lead"])
    # Omit input_ids on tainted task t1 -> memory write MUST inherit task taint
    m = ledger.record_memory_write(memory_key="shared", content={"d": "x"}, task_id=t1.task_id, actor=keys["agent_lead"])
    assert m.tainted is True

    rd = ledger.record_memory_read(memory_key="shared", task_id=t2.task_id, actor=keys["agent_mail"])
    assert rd.tainted is True
    a = ledger.register_action_draft(task_id=t2.task_id, action_type=ActionType.EMAIL, target="b@example.com", content="hi", actor=keys["agent_mail"])
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(a.action_id, actor=keys["agent_mail"])
    ledger.close()


def test_v041_property_live_gate_and_counterfactual_always_agree_on_random_sequences(tmp_path: Path) -> None:
    """Property-style test: over randomized event sequences, live gate and baseline counterfactual agree 100%."""
    rng = random.Random(20270101)
    for trial in range(10):
        ledger = RunLedger(tmp_path / f"prop_{trial}.db")
        keys = register_keys(ledger)
        ledger.grant_permission(
            agent_id="agent_mail", action="email", target_pattern="*@example.com",
            require_untainted=True, actor=keys["human_alex"],
        )
        goal = ledger.create_goal(name=f"Prop {trial}", actor=keys["human_alex"])
        tasks = []
        drafts = []
        for step in range(18):
            op = rng.choice(["task", "untrusted", "mem_write", "mem_read", "draft", "execute"])
            if not tasks or op == "task":
                parent = rng.choice(tasks).task_id if tasks and rng.random() < 0.5 else None
                t, _, _ = ledger.assign_task(
                    goal_id=goal.goal_id, from_principal_id="human_alex", to_principal_id="agent_mail",
                    idempotency_key=f"p-{trial}-{step}", title=f"T{step}", parent_task_id=parent,
                    actor=keys["human_alex"],
                )
                tasks.append(t)
            elif op == "untrusted":
                t = rng.choice(tasks)
                ledger.record_input(task_id=t.task_id, source_type=InputSourceType.UNTRUSTED, source_label="ext", content=f"c{step}", actor=keys["agent_lead"])
            elif op == "mem_write":
                t = rng.choice(tasks)
                ledger.record_memory_write(memory_key="k", content={"s": step}, task_id=t.task_id, actor=keys["agent_mail"])
            elif op == "mem_read":
                t = rng.choice(tasks)
                if ledger.list_memory_events(memory_key="k"):
                    ledger.record_memory_read(memory_key="k", task_id=t.task_id, actor=keys["agent_mail"])
            elif op == "draft":
                t = rng.choice(tasks)
                d = ledger.register_action_draft(
                    task_id=t.task_id, action_type=ActionType.EMAIL, target="ok@example.com",
                    content=f"m{step}", actor=keys["agent_mail"],
                )
                drafts.append(d)
            elif op == "execute" and drafts:
                d = drafts.pop(0)
                try:
                    ledger.execute_action(d.action_id, actor=keys["agent_mail"])
                except ApprovalRequiredError:
                    pass

        cf = ledger.replay_counterfactual(goal_id=goal.goal_id)
        assert cf["summary"]["changed_count"] == 0, f"Trial {trial} diverged: {cf['evaluations']}"
        ok, _, err = ledger.verify_chain()
        assert ok, err
        ledger.close()


@pytest.mark.parametrize(
    "bad_ref",
    [
        "env:" + "glpat-" + "AbCdEf1234567890xyz",
        "env:" + "sk_live_" + "51H8xYzAbCdEfGhIjKlMnOp",
        "secret:" + "rk_live_" + "51H8xYzAbCdEfGhIjKlMnOp",
        "env:" + "sk_test_" + "51H8xYzAbCdEfGhIjKlMnOp",
        "env:" + "pk_live_" + "51H8xYzAbCdEfGhIjKlMnOp",
        "env:" + "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz",
        "env:akiaiosfodnn7example",
        "secret:Password123",
        "token:eyJhbGciOiJIUzI1NiJ9",
        "env:" + "npm_" + "0123456789abcdef" * 2 + "0123",
        "env:" + "pypi-" + "AgEIcHlwaS5vcmcCJDEyMzQ1Njc4",
        "env:" + "sk-ant-" + "api03-abcdefgh",
        "env:" + "sk-proj-" + "abc",
        "env:" + "ya29." + "a0AfH6SMBx1234567890abcdefg",
        "env:" + "SG." + "abcdef1234567890." + "abcdef1234567890abcdef",
        "env:" + "SK" + "1234567890abcdef" * 2,
        "env:Bearer-abcdef",
        "Password123",
    ],
)
def test_v041_medium1_credential_ref_rejects_new_secret_formats(tmp_path: Path, bad_ref: str) -> None:
    ledger = RunLedger(tmp_path / "m1.db")
    keys = register_keys(ledger)
    with pytest.raises(ValueError):
        ledger.record_credential_use(credential_ref=bad_ref, actor=keys["agent_lead"])
    ledger.close()


def test_v041_medium1_credential_metadata_and_scope_reject_secrets_and_kms_arn_allowed(tmp_path: Path) -> None:
    ledger = RunLedger(tmp_path / "m1b.db")
    keys = register_keys(ledger)
    with pytest.raises(ValueError):
        ledger.record_credential_use(
            credential_ref="arn:aws:kms:us-east-1:123456789012:key/mrk-1234",
            scope="kms:decrypt",
            metadata={"region": "us-east-1"},
            actor=keys["agent_mail"],
        )
    rec = ledger.record_credential_use(
        credential_ref="aws-sm:prod/kms-key",
        scope="kms:decrypt",
        metadata={"region": "us-east-1"},
        actor=keys["agent_mail"],
    )
    assert rec.credential_ref == "aws-sm:prod/kms-key"
    with pytest.raises(ValueError):
        ledger.record_credential_use(
            credential_ref="vault://smtp/outreach",
            metadata={"value": "AKIAIOSFODNN7EXAMPLE"},
            actor=keys["agent_mail"],
        )
    with pytest.raises(ValueError):
        ledger.record_credential_use(
            credential_ref="vault://smtp/outreach",
            scope="token=abc123",
            actor=keys["agent_mail"],
        )
    ledger.close()


def test_v041_medium2_shared_redaction_across_siem_otlp_timeline_and_counterfactual(tmp_path: Path) -> None:
    ledger = RunLedger(tmp_path / "m2.db")
    keys = register_keys(ledger)
    goal = ledger.create_goal(name="Redact all", actor=keys["human_alex"])
    t, _, _ = ledger.assign_task(
        goal_id=goal.goal_id, from_principal_id="human_alex", to_principal_id="agent_mail",
        idempotency_key="m2-t1", title="T", actor=keys["human_alex"],
    )
    urls = [
        "https://h.example.com/cb#access_token=LEAKFRAG2",
        "https://h.example.com/bot123456:LEAKPATH4/send",
        "https://h.example.com/cb;token=LEAKSEMI5",
        "https://user:LEAKUSER3@h.example.com/cb?api_key=LEAKQUERY1",
    ]
    for u in urls:
        a = ledger.register_action_draft(task_id=t.task_id, action_type=ActionType.WEBHOOK, target=u, content={"ok": True}, actor=keys["agent_mail"])
        ledger.execute_action(a.action_id, actor=keys["human_alex"])
    w = ledger.record_memory_write(memory_key="m", content={"c": 1}, task_id=t.task_id, actor=keys["agent_mail"])
    ledger.rollback_memory(
        memory_key="m", target_memory_event_id=w.memory_event_id, actor=keys["human_alex"],
        reason="rotate token=LEAKREASON15",
    )

    siem_out = ledger.export_siem_ocsf()
    tl_out = json.dumps(ledger.replay_timeline())
    cf_out = json.dumps(ledger.replay_counterfactual())
    otlp_out = json.dumps(export_otlp_json(ledger))

    for secret in ("LEAKFRAG2", "LEAKPATH4", "LEAKSEMI5", "LEAKUSER3", "LEAKQUERY1", "LEAKREASON15"):
        assert secret not in siem_out
        assert secret not in tl_out
        if secret != "LEAKREASON15":
            assert secret not in cf_out
            assert secret not in otlp_out
    ledger.close()


def test_v041_low3_and_low4_rollback_unknown_task_and_counterfactual_validation(tmp_path: Path) -> None:
    ledger = RunLedger(tmp_path / "l34.db")
    keys = register_keys(ledger)
    w = ledger.record_memory_write(memory_key="k", content={"v": 1}, actor=keys["human_alex"])
    with pytest.raises(NotFoundError):
        ledger.rollback_memory(memory_key="k", target_memory_event_id=w.memory_event_id, task_id="tsk_nope", actor=keys["human_alex"])

    for bad_kwargs in [
        {"deny_action_ids": "act_1"},
        {"deny_action_ids": {"act_1": True}},
        {"deny_action_ids": [["nested"]]},
        {"revoke_permission_ids": [None]},
        {"mark_inputs_untrusted": 123},
        {"grant_overrides": ["not", "dict"]},
        {"grant_overrides": {"p1": "not-dict"}},
        {"grant_overrides": {"p1": {"expires_at": "not-a-date"}}},
        {"grant_overrides": {"p1": {"expires_at": 12345}}},
        {"grant_overrides": {"p1": {"agent_id": None}}},
        {"since": 12345},
    ]:
        with pytest.raises(ValueError):
            ledger.replay_counterfactual(**bad_kwargs)
    ledger.close()
