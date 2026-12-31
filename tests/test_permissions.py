# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Permission-based approval gate: human grants, in-permission agent actions, spoofing."""

from __future__ import annotations

import time

import pytest
from click.testing import CliRunner

from flowtroupe import (
    ApprovalRequiredError,
    GateMode,
    HumanApprovalOnlyError,
    Policy,
    PrincipalKind,
    RunLedger,
)
from flowtroupe.cli import main
from flowtroupe.mcp_server import LedgerMCPServer
from flowtroupe.permissions import target_matches
from tests.helpers import draft, seeded_ledger


def _events(ledger: RunLedger, event_type: str):
    return [e for e in ledger.list_events() if e.event_type == event_type]


def test_agent_without_permission_is_blocked() -> None:
    ledger, task_id = seeded_ledger()
    act = draft(ledger, task_id)
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(act.action_id, executed_by="agent_mail")
    blocked = _events(ledger, "action.execution_blocked")
    assert blocked and blocked[-1].payload["gate_decision"] == "outside_permissions"


def test_agent_inside_granted_permission_executes_without_approval() -> None:
    ledger, task_id = seeded_ledger()
    perm = ledger.grant_permission(
        agent_id="agent_mail",
        action="email",
        granted_by="human_alex",
        target_pattern="example.com",
    )
    act = draft(ledger, task_id, target="buyer@example.com")
    done = ledger.execute_action(act.action_id, executed_by="agent_mail")
    assert done.status.value == "executed"
    assert done.unapproved_execution is False
    executed = _events(ledger, "action.executed")[-1]
    assert executed.payload["gate_decision"] == "allowed_by_permission"
    assert executed.payload["permission_id"] == perm.permission_id
    granted = _events(ledger, "permission.granted")
    assert len(granted) == 1
    assert granted[0].payload["granted_by"]["kind"] == "human"


def test_permission_target_mismatch_is_outside_permissions() -> None:
    ledger, task_id = seeded_ledger()
    ledger.grant_permission(
        agent_id="agent_mail",
        action="send_email",
        granted_by="human_alex",
        target_pattern="example.com",
    )
    act = draft(ledger, task_id, target="buyer@other.test", action_type="email")
    act = ledger.register_action_draft(
        task_id=task_id,
        action_type="email",
        content="other",
        created_by="agent_mail",
        target="buyer@other.test",
        action_label="send_email",
    )
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(act.action_id, executed_by="agent_mail")


def test_action_label_matches_specific_permission() -> None:
    ledger, task_id = seeded_ledger()
    ledger.grant_permission(agent_id="agent_mail", action="git_push", granted_by="human_alex", target_pattern="repo-y")
    act = ledger.register_action_draft(
        task_id=task_id,
        action_type="other",
        content="push",
        created_by="agent_mail",
        target="repo-y",
        action_label="git_push",
    )
    done = ledger.execute_action(act.action_id, executed_by="agent_mail")
    assert done.status.value == "executed"
    other = ledger.register_action_draft(
        task_id=task_id,
        action_type="other",
        content="push2",
        created_by="agent_mail",
        target="repo-z",
        action_label="git_push",
    )
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(other.action_id, executed_by="agent_mail")


def test_permission_is_per_agent() -> None:
    ledger, task_id = seeded_ledger()
    ledger.grant_permission(agent_id="agent_lead", action="email", granted_by="human_alex")
    act = draft(ledger, task_id, created_by="agent_mail")
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(act.action_id, executed_by="agent_mail")


def test_revoked_and_expired_permissions_do_not_allow() -> None:
    ledger, task_id = seeded_ledger()
    perm = ledger.grant_permission(agent_id="agent_mail", action="email", granted_by="human_alex")
    ledger.revoke_permission(perm.permission_id, revoked_by="human_alex")
    assert _events(ledger, "permission.revoked")
    act = draft(ledger, task_id, content="after revoke")
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(act.action_id, executed_by="agent_mail")

    ledger.grant_permission(
        agent_id="agent_mail", action="email", granted_by="human_alex", expires_in_seconds=1
    )
    time.sleep(1.1)
    act2 = draft(ledger, task_id, content="after expiry")
    with pytest.raises(ApprovalRequiredError):
        ledger.execute_action(act2.action_id, executed_by="agent_mail")
    active = ledger.list_permissions(agent_id="agent_mail", include_inactive=False)
    assert active == []


def test_record_only_flags_agent_outside_permissions() -> None:
    ledger, task_id = seeded_ledger(policy=Policy(gate_mode=GateMode.RECORD_ONLY))
    act = draft(ledger, task_id)
    done = ledger.execute_action(act.action_id, executed_by="agent_mail")
    assert done.unapproved_execution is True
    assert _events(ledger, "action.executed")[-1].payload["gate_decision"] == "outside_permissions"


def test_humans_and_ci_are_not_gated_without_permissions() -> None:
    ledger, task_id = seeded_ledger()
    human_act = draft(ledger, task_id, created_by="human_alex", content="human send")
    done = ledger.execute_action(human_act.action_id, executed_by="human_alex")
    assert done.unapproved_execution is False
    assert _events(ledger, "action.executed")[-1].payload["gate_decision"] == "not_gated_non_agent_actor"

    ci_act = draft(ledger, task_id, created_by="ci_pipeline", content="ci send")
    done_ci = ledger.execute_action(ci_act.action_id, executed_by="ci_pipeline")
    assert done_ci.unapproved_execution is False
    assert done_ci.created_by_kind == PrincipalKind.AUTOMATION.value


@pytest.mark.parametrize(
    "granter,kind",
    [
        ("agent_mail", "agent"),
        ("agent_mail", "human"),  # spoof: agent claims to be human
        ("agent_lead", "human"),
        ("ci_pipeline", "human"),
        ("ghost", "human"),  # unregistered caller claiming human
        ("human_alex", "agent"),
    ],
)
def test_only_registered_human_can_grant_or_revoke(granter: str, kind: str) -> None:
    ledger, _ = seeded_ledger()
    with pytest.raises(HumanApprovalOnlyError):
        ledger.grant_permission(
            agent_id="agent_mail",
            action="email",
            granted_by=granter,
            granted_by_kind=kind,
        )
    perm = ledger.grant_permission(agent_id="agent_mail", action="email", granted_by="human_alex")
    with pytest.raises(HumanApprovalOnlyError):
        ledger.revoke_permission(perm.permission_id, revoked_by=granter, revoked_by_kind=kind)
    assert ledger.get_permission(perm.permission_id).revoked_at is None


def test_cannot_grant_permission_to_non_agent() -> None:
    ledger, _ = seeded_ledger()
    with pytest.raises(ValueError):
        ledger.grant_permission(agent_id="human_alex", action="email", granted_by="human_alex")
    with pytest.raises(ValueError):
        ledger.grant_permission(agent_id="agent_mail", action="  ", granted_by="human_alex")


def test_human_approval_still_allows_outside_permission() -> None:
    ledger, task_id = seeded_ledger()
    act = draft(ledger, task_id)
    ledger.record_approval(
        action_id=act.action_id,
        approver_id="human_alex",
        approver_kind="human",
        decision="approved",
    )
    done = ledger.execute_action(act.action_id, executed_by="agent_mail")
    assert done.unapproved_execution is False
    assert _events(ledger, "action.executed")[-1].payload["gate_decision"] == "allowed_by_human_approval"


def test_target_pattern_rules() -> None:
    assert target_matches(None, "anything")
    assert target_matches("example.com", "buyer@example.com")
    assert target_matches("example.com", "example.com")
    assert not target_matches("example.com", "buyer@notexample.com")
    assert target_matches("*@example.com", "a@example.com")
    assert target_matches("repo-*", "repo-y")
    assert not target_matches("repo-y", "repo-z")


def _call(server: LedgerMCPServer, name: str, args: dict):
    return server.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}
    )


def test_mcp_grant_rejects_non_human_and_lists_permissions() -> None:
    ledger, _ = seeded_ledger()
    server = LedgerMCPServer(ledger)
    denied = _call(
        server,
        "ledger_grant_permission",
        {
            "agent_id": "agent_lead",
            "action": "email",
            "granted_by": "agent_mail",
            "granted_by_kind": "human",
        },
    )
    assert denied["result"]["isError"] is True
    missing_kind = _call(
        server,
        "ledger_grant_permission",
        {"agent_id": "agent_mail", "action": "email", "granted_by": "human_alex"},
    )
    assert missing_kind["result"]["isError"] is True

    ok = _call(
        server,
        "ledger_grant_permission",
        {
            "agent_id": "agent_mail",
            "action": "post_x",
            "granted_by": "human_alex",
            "granted_by_kind": "human",
            "target_pattern": "@brand",
        },
    )
    assert ok["result"].get("isError") is not True
    listed = _call(server, "ledger_list_permissions", {"agent_id": "agent_mail"})
    import json
    body = json.loads(listed["result"]["content"][0]["text"])
    assert len(body["permissions"]) == 1
    pid = body["permissions"][0]["permission_id"]
    revoked_bad = _call(
        server,
        "ledger_revoke_permission",
        {"permission_id": pid, "revoked_by": "agent_mail", "revoked_by_kind": "agent"},
    )
    assert revoked_bad["result"]["isError"] is True
    revoked = _call(
        server,
        "ledger_revoke_permission",
        {"permission_id": pid, "revoked_by": "human_alex", "revoked_by_kind": "human"},
    )
    assert revoked["result"].get("isError") is not True


def test_cli_grant_revoke_list(tmp_path) -> None:
    db = str(tmp_path / "perm.db")
    with RunLedger(db) as ledger:
        ledger.register_principal(principal_id="human_alex", name="Alex", kind="human")
        ledger.register_principal(principal_id="agent_mail", name="Mail", kind="agent")
    runner = CliRunner()
    granted = runner.invoke(
        main,
        ["--db", db, "grant-permission", "agent_mail", "--action", "email", "--granted-by", "human_alex", "--target-pattern", "example.com"],
    )
    assert granted.exit_code == 0, granted.output
    listed = runner.invoke(main, ["--db", db, "permissions", "--agent-id", "agent_mail"])
    assert listed.exit_code == 0
    assert "email" in listed.output
    import json
    pid = json.loads(granted.output)["permission_id"]
    denied = runner.invoke(
        main,
        ["--db", db, "revoke-permission", pid, "--revoked-by", "agent_mail"],
    )
    assert denied.exit_code != 0
    revoked = runner.invoke(
        main,
        ["--db", db, "revoke-permission", pid, "--revoked-by", "human_alex"],
    )
    assert revoked.exit_code == 0, revoked.output
