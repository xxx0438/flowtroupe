# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for the human-only approval gate, block vs record_only modes, content-hash binding, and TTL."""

from __future__ import annotations

import time
import pytest

from flowtroupe import (
    ActionStatus,
    ApprovalRequiredError,
    ApproverNotAllowedError,
    ContentHashMismatchError,
    GateMode,
    HumanApprovalOnlyError,
    InvalidStateTransitionError,
    Policy,
    PrincipalKind,
    RunLedger,
    SigningKey,
)
from tests.helpers import register_keys


def _setup_action(ledger: RunLedger):
    keys = register_keys(ledger)
    goal = ledger.create_goal(name="Approval Test", owner="human_alex", actor=keys["human_alex"])
    task, _, _ = ledger.assign_task(
        goal_id=goal.goal_id,
        from_principal_id="agent_lead",
        to_principal_id="agent_mail",
        idempotency_key="mail-1",
        title="Send partner email",
        actor=keys["agent_lead"],
    )
    action = ledger.register_action_draft(
        task_id=task.task_id,
        action_type="email",
        target="buyer@partner.example",
        content={"subject": "Q1 Spec", "body": "Hello partner"},
        actor=keys["agent_mail"],
        submit_for_approval=True,
    )
    return action.action_id, keys


def test_block_mode_enforces_human_approval_and_content_hash() -> None:
    policy = Policy(gate_mode=GateMode.BLOCK, allowed_approvers=["human_alex"])
    with RunLedger(":memory:", policy=policy) as ledger:
        action_id, keys = _setup_action(ledger)

        # Unapproved execution is blocked
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(action_id, actor=keys["agent_mail"])

        # Agent cannot approve
        with pytest.raises(HumanApprovalOnlyError):
            ledger.record_approval(action_id=action_id, actor=keys["agent_lead"], decision="approved")

        # Registered human not in allowed_approvers is rejected
        k_bob = SigningKey.generate("human_bob")
        ledger.register_principal(
            principal_id="human_bob",
            name="Bob",
            kind=PrincipalKind.HUMAN,
            public_key=k_bob.public_key,
            actor=keys["human_alex"],
        )
        with pytest.raises(ApproverNotAllowedError):
            ledger.record_approval(action_id=action_id, actor=k_bob, decision="approved")

        # Wrong content_hash is rejected
        with pytest.raises(ContentHashMismatchError):
            ledger.record_approval(
                action_id=action_id,
                actor=keys["human_alex"],
                decision="approved",
                content_hash="sha256:0000",
            )

        # Valid human approval succeeds
        act = ledger.get_action(action_id)
        assert act is not None
        ledger.record_approval(
            action_id=action_id,
            actor=keys["human_alex"],
            decision="approved",
            content_hash=act.content_hash,
        )

        # Editing content after approval invalidates prior approval and resets to DRAFT
        updated = ledger.update_action_draft(
            action_id,
            content={"subject": "Q1 Spec", "body": "Edited after approval!"},
            actor=keys["agent_mail"],
        )
        assert updated.status == ActionStatus.DRAFT
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(action_id, actor=keys["agent_mail"])

        # Re-request approval and approve the new hash -> execution succeeds
        ledger.request_approval(action_id, actor=keys["agent_mail"])
        ledger.record_approval(
            action_id=action_id,
            actor=keys["human_alex"],
            decision="approved",
            content_hash=updated.content_hash,
        )
        done = ledger.execute_action(
            action_id, actor=keys["agent_mail"], receipt={"msg_id": "m_1"}
        )
        assert done.status == ActionStatus.EXECUTED
        assert done.unapproved_execution is False


def test_record_only_mode_allows_and_flags_unapproved_execution() -> None:
    policy = Policy(gate_mode=GateMode.RECORD_ONLY)
    with RunLedger(":memory:", policy=policy) as ledger:
        action_id, keys = _setup_action(ledger)
        done = ledger.execute_action(
            action_id, actor=keys["agent_mail"], receipt={"msg_id": "m_unapproved"}
        )
        assert done.status == ActionStatus.EXECUTED
        assert done.unapproved_execution is True
        summary = ledger.get_summary()
        assert summary["unapproved_executions"] == 1


def test_expired_approval_is_blocked() -> None:
    policy = Policy(gate_mode=GateMode.BLOCK)
    with RunLedger(":memory:", policy=policy) as ledger:
        action_id, keys = _setup_action(ledger)
        ledger.record_approval(
            action_id=action_id,
            actor=keys["human_alex"],
            decision="approved",
            expires_in_seconds=1,
        )
        time.sleep(1.1)
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(action_id, actor=keys["agent_mail"])


def test_rejection_blocks_execution_and_policy_from_yaml(tmp_path) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "gate_mode: block\nallowed_approvers: [human_alex]\n",
        encoding="utf-8",
    )
    policy = Policy.from_file(policy_file)
    with RunLedger(":memory:", policy=policy) as ledger:
        action_id, keys = _setup_action(ledger)
        _, rej = ledger.record_approval(
            action_id=action_id,
            actor=keys["human_alex"],
            decision="rejected",
            reason="Needs revision",
        )
        assert rej.status == ActionStatus.REJECTED
        # Rejected actions are terminal and can never be executed
        with pytest.raises(InvalidStateTransitionError):
            ledger.execute_action(action_id, actor=keys["agent_mail"])

        # Agent-created comment is gated too
        tasks = ledger.list_tasks()
        comment_act = ledger.register_action_draft(
            task_id=tasks[0].task_id,
            action_type="comment",
            content="Agent comment",
            actor=keys["agent_mail"],
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(comment_act.action_id, actor=keys["agent_mail"])
