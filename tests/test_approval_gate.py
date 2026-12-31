# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for side-effect lifecycle, human-only approval gate, content-hash binding, and policy."""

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
    Policy,
    PrincipalKind,
    RunLedger,
)


def _setup_action(ledger: RunLedger) -> str:
    ledger.register_principal(principal_id="human_alex", name="Alex", kind=PrincipalKind.HUMAN)
    ledger.register_principal(principal_id="agent_lead", name="Lead", kind=PrincipalKind.AGENT)
    ledger.register_principal(principal_id="agent_mail", name="Mail", kind=PrincipalKind.AGENT)
    goal = ledger.create_goal(goal_id="g1", name="Fictional Outreach", owner="human_alex")
    task, _, _ = ledger.assign_task(
        goal_id=goal.goal_id,
        from_principal_id="agent_lead",
        to_principal_id="agent_mail",
        idempotency_key="mail-1",
        title="Send intro",
    )
    act = ledger.register_action_draft(
        task_id=task.task_id,
        action_type="email",
        target="buyer@example.com",
        content={"subject": "Hi", "body": "Draft v1"},
        created_by="agent_mail",
    )
    return act.action_id


def test_block_mode_enforces_human_approval_and_content_hash() -> None:
    policy = Policy(gate_mode=GateMode.BLOCK, allowed_approvers=["human_alex"])
    with RunLedger(":memory:", policy=policy) as ledger:
        action_id = _setup_action(ledger)
        act = ledger.request_approval(action_id)
        assert act.status == ActionStatus.AWAITING_APPROVAL

        # Unapproved execution is blocked
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(action_id, executed_by="agent_mail")

        # Non-human approver_kind is rejected
        with pytest.raises(HumanApprovalOnlyError):
            ledger.record_approval(
                action_id=action_id,
                approver_id="agent_lead",
                approver_kind="agent",
                decision="approved",
            )

        # Registered agent spoofing approver_kind='human' is ALSO rejected
        with pytest.raises(HumanApprovalOnlyError):
            ledger.record_approval(
                action_id=action_id,
                approver_id="agent_lead",
                approver_kind="human",
                decision="approved",
            )

        # Unlisted human approver rejected by policy.allowed_approvers
        with pytest.raises(ApproverNotAllowedError):
            ledger.record_approval(
                action_id=action_id,
                approver_id="human_other",
                approver_kind="human",
                decision="approved",
            )

        # Wrong content hash rejected
        with pytest.raises(ContentHashMismatchError):
            ledger.record_approval(
                action_id=action_id,
                approver_id="human_alex",
                approver_kind="human",
                decision="approved",
                content_hash="sha256:0000",
            )

        # Valid human approval succeeds
        _, approved = ledger.record_approval(
            action_id=action_id,
            approver_id="human_alex",
            approver_kind="human",
            decision="approved",
            content_hash=act.content_hash,
        )
        assert approved.status == ActionStatus.APPROVED

        # Editing content after approval invalidates approval and resets to draft!
        edited = ledger.update_action_draft(
            action_id, content={"subject": "Hi", "body": "Draft v2 (edited)"}
        )
        assert edited.status == ActionStatus.DRAFT
        assert edited.content_hash != act.content_hash

        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(action_id, executed_by="agent_mail")

        # Re-approve new hash -> execution succeeds
        ledger.record_approval(
            action_id=action_id,
            approver_id="human_alex",
            approver_kind="human",
            decision="approved",
            content_hash=edited.content_hash,
        )
        executed = ledger.execute_action(
            action_id, executed_by="agent_mail", receipt={"message_id": "m_123"}
        )
        assert executed.status == ActionStatus.EXECUTED
        assert executed.unapproved_execution is False
        assert executed.receipt == {"message_id": "m_123", "executed_by": "agent_mail"}


def test_record_only_mode_allows_and_flags_unapproved_execution() -> None:
    policy = Policy(gate_mode=GateMode.RECORD_ONLY)
    with RunLedger(":memory:", policy=policy) as ledger:
        action_id = _setup_action(ledger)
        executed = ledger.execute_action(
            action_id, executed_by="agent_mail", receipt={"message_id": "m_unapproved"}
        )
        assert executed.status == ActionStatus.EXECUTED
        assert executed.unapproved_execution is True
        summary = ledger.get_summary()
        assert summary["unapproved_executions"] == 1


def test_expired_approval_is_blocked() -> None:
    policy = Policy(gate_mode=GateMode.BLOCK)
    with RunLedger(":memory:", policy=policy) as ledger:
        action_id = _setup_action(ledger)
        ledger.record_approval(
            action_id=action_id,
            approver_id="human_alex",
            approver_kind="human",
            decision="approved",
            expires_in_seconds=1,
        )
        time.sleep(1.1)
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(action_id, executed_by="agent_mail")


def test_rejection_blocks_execution_and_policy_from_yaml(tmp_path) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "gate_mode: block\n"
        "external_action_types: [email]\n"
        "allowed_approvers: [human_alex]\n",
        encoding="utf-8",
    )
    policy = Policy.from_file(policy_file)
    with RunLedger(":memory:", policy=policy) as ledger:
        action_id = _setup_action(ledger)
        ledger.request_approval(action_id)
        _, rej = ledger.record_approval(
            action_id=action_id,
            approver_id="human_alex",
            approver_kind="human",
            decision="rejected",
            reason="Needs revision",
        )
        assert rej.status == ActionStatus.REJECTED
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(action_id, executed_by="agent_mail")

        # Non-external action type ('comment' not in policy.external_action_types) executes without approval
        tasks = ledger.list_tasks()
        comment_act = ledger.register_action_draft(
            task_id=tasks[0].task_id,
            action_type="comment",
            content="Internal note",
            created_by="agent_mail",
        )
        done = ledger.execute_action(comment_act.action_id, executed_by="agent_mail")
        assert done.status == ActionStatus.EXECUTED
        assert done.unapproved_execution is False
