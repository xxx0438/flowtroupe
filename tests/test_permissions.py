# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Permission-based approval gate: human grants, in-permission agent actions, Ed25519 auth."""

from __future__ import annotations

import json
import time

import pytest
from click.testing import CliRunner

from flowtroupe import (
    AdminMCPServer,
    ApprovalRequiredError,
    AuthenticationError,
    GateMode,
    HumanApprovalOnlyError,
    LedgerMCPServer,
    Policy,
    PrincipalKind,
    RunLedger,
    SigningKey,
)
from flowtroupe.cli import main
from flowtroupe.permissions import target_matches
from tests.helpers import draft, seeded_ledger


def _events(ledger: RunLedger, event_type: str):
    return [e for e in ledger.list_events() if e.event_type == event_type]


def test_agent_without_permission_is_blocked() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        act = draft(ledger, task_id, keys)
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(act.action_id, actor=keys["agent_mail"])
        blocked = _events(ledger, "action.execution_blocked")
        assert blocked and blocked[-1].payload["gate_decision"] == "outside_permissions"


def test_agent_inside_granted_permission_executes_without_approval() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        perm = ledger.grant_permission(
            agent_id="agent_mail",
            action="email",
            actor=keys["human_alex"],
            target_pattern="example.com",
        )
        act = draft(ledger, task_id, keys, target="buyer@example.com")
        done = ledger.execute_action(act.action_id, actor=keys["agent_mail"])
        assert done.status.value == "executed"
        assert done.unapproved_execution is False
        executed = _events(ledger, "action.executed")[-1]
        assert executed.payload["gate_decision"] == "allowed_by_permission"
        assert executed.payload["permission_id"] == perm.permission_id
        granted = _events(ledger, "permission.granted")
        assert len(granted) == 1
        assert granted[0].payload["granted_by"] == "human_alex"


def test_permission_target_mismatch_is_outside_permissions() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        ledger.grant_permission(
            agent_id="agent_mail",
            action="email",
            actor=keys["human_alex"],
            target_pattern="example.com",
        )
        act = ledger.register_action_draft(
            task_id=task_id,
            action_type="email",
            content="other",
            actor=keys["agent_mail"],
            target="buyer@other.test",
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(act.action_id, actor=keys["agent_mail"])


def test_action_label_narrows_permission_on_other_or_colon() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        ledger.grant_permission(
            agent_id="agent_mail", action="git_push", actor=keys["human_alex"], target_pattern="repo-y"
        )
        act = ledger.register_action_draft(
            task_id=task_id,
            action_type="other",
            content="push",
            actor=keys["agent_mail"],
            target="repo-y",
            action_label="git_push",
        )
        done = ledger.execute_action(act.action_id, actor=keys["agent_mail"])
        assert done.status.value == "executed"
        other = ledger.register_action_draft(
            task_id=task_id,
            action_type="other",
            content="push2",
            actor=keys["agent_mail"],
            target="repo-z",
            action_label="git_push",
        )
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(other.action_id, actor=keys["agent_mail"])


def test_permission_is_per_agent() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        ledger.grant_permission(agent_id="agent_lead", action="email", actor=keys["human_alex"])
        act = draft(ledger, task_id, keys, created_by="agent_mail")
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(act.action_id, actor=keys["agent_mail"])


def test_revoked_and_expired_permissions_do_not_allow() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        perm = ledger.grant_permission(agent_id="agent_mail", action="email", actor=keys["human_alex"])
        ledger.revoke_permission(perm.permission_id, actor=keys["human_alex"])
        assert _events(ledger, "permission.revoked")
        act = draft(ledger, task_id, keys, content="after revoke")
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(act.action_id, actor=keys["agent_mail"])

        ledger.grant_permission(
            agent_id="agent_mail", action="email", actor=keys["human_alex"], expires_in_seconds=1
        )
        time.sleep(1.1)
        act2 = draft(ledger, task_id, keys, content="after expiry")
        with pytest.raises(ApprovalRequiredError):
            ledger.execute_action(act2.action_id, actor=keys["agent_mail"])
        active = ledger.list_permissions(agent_id="agent_mail", include_inactive=False)
        assert active == []


def test_record_only_flags_agent_outside_permissions() -> None:
    ledger, task_id, keys = seeded_ledger(policy=Policy(gate_mode=GateMode.RECORD_ONLY))
    with ledger:
        act = draft(ledger, task_id, keys)
        done = ledger.execute_action(act.action_id, actor=keys["agent_mail"])
        assert done.unapproved_execution is True
        assert _events(ledger, "action.executed")[-1].payload["gate_decision"] == "outside_permissions"


def test_humans_and_ci_are_not_gated_without_permissions() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        human_act = draft(ledger, task_id, keys, created_by="human_alex", content="human send")
        done = ledger.execute_action(human_act.action_id, actor=keys["human_alex"])
        assert done.unapproved_execution is False
        assert _events(ledger, "action.executed")[-1].payload["gate_decision"] == "not_gated_non_agent_actor"

        ci_act = draft(ledger, task_id, keys, created_by="ci_pipeline", content="ci send")
        done_ci = ledger.execute_action(ci_act.action_id, actor=keys["ci_pipeline"])
        assert done_ci.unapproved_execution is False
        assert done_ci.created_by_kind == PrincipalKind.AUTOMATION.value


@pytest.mark.parametrize("actor_name", ["agent_mail", "agent_lead", "ci_pipeline", "system_cron"])
def test_only_registered_human_can_grant_or_revoke(actor_name: str) -> None:
    ledger, _, keys = seeded_ledger()
    with ledger:
        with pytest.raises(HumanApprovalOnlyError):
            ledger.grant_permission(
                agent_id="agent_mail",
                action="email",
                actor=keys[actor_name],
            )
        perm = ledger.grant_permission(agent_id="agent_mail", action="email", actor=keys["human_alex"])
        with pytest.raises(HumanApprovalOnlyError):
            ledger.revoke_permission(perm.permission_id, actor=keys[actor_name])
        assert ledger.get_permission(perm.permission_id).revoked_at is None


def test_unregistered_key_cannot_grant_or_revoke() -> None:
    ledger, _, keys = seeded_ledger()
    with ledger:
        ghost = SigningKey.generate("ghost_human")
        with pytest.raises(AuthenticationError):
            ledger.grant_permission(agent_id="agent_mail", action="email", actor=ghost)
        perm = ledger.grant_permission(agent_id="agent_mail", action="email", actor=keys["human_alex"])
        with pytest.raises(AuthenticationError):
            ledger.revoke_permission(perm.permission_id, actor=ghost)


def test_cannot_grant_permission_to_non_agent() -> None:
    ledger, _, keys = seeded_ledger()
    with ledger:
        with pytest.raises(ValueError):
            ledger.grant_permission(agent_id="human_alex", action="email", actor=keys["human_alex"])
        with pytest.raises(ValueError):
            ledger.grant_permission(agent_id="agent_mail", action="  ", actor=keys["human_alex"])


def test_human_approval_still_allows_outside_permission() -> None:
    ledger, task_id, keys = seeded_ledger()
    with ledger:
        act = draft(ledger, task_id, keys)
        ledger.record_approval(
            action_id=act.action_id,
            actor=keys["human_alex"],
            decision="approved",
        )
        done = ledger.execute_action(act.action_id, actor=keys["agent_mail"])
        assert done.unapproved_execution is False
        assert _events(ledger, "action.executed")[-1].payload["gate_decision"] == "allowed_by_human_approval"


def test_target_pattern_rules() -> None:
    assert target_matches(None, "anything")
    assert target_matches("example.com", "buyer@example.com")
    assert target_matches("example.com", "example.com")
    assert target_matches("example.com", "https://example.com/api")
    assert not target_matches("example.com", "buyer@notexample.com")
    assert target_matches("*@example.com", "a@example.com")
    assert target_matches("repo-*", "repo-y")
    assert not target_matches("repo-y", "repo-z")


def _call(server, name: str, args: dict):
    return server.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}
    )


def test_admin_mcp_grants_and_agent_mcp_lists_permissions() -> None:
    ledger, _, keys = seeded_ledger()
    with ledger:
        # Agent cannot instantiate AdminMCPServer
        with pytest.raises(HumanApprovalOnlyError):
            AdminMCPServer(ledger, keys["agent_mail"])

        admin_srv = AdminMCPServer(ledger, keys["human_alex"])
        agent_srv = LedgerMCPServer(ledger, keys["agent_mail"])

        # Agent server has no grant/revoke tools
        denied = _call(agent_srv, "ledger_grant_permission", {"agent_id": "agent_mail", "action": "email"})
        assert denied["result"]["isError"] is True

        ok = _call(
            admin_srv,
            "admin_grant_permission",
            {"agent_id": "agent_mail", "action": "email", "target_pattern": "example.com"},
        )
        assert ok["result"]["isError"] is False

        listed = _call(agent_srv, "ledger_list_permissions", {"agent_id": "agent_mail"})
        body = json.loads(listed["result"]["content"][0]["text"])
        assert len(body["permissions"]) == 1
        pid = body["permissions"][0]["permission_id"]

        revoked = _call(admin_srv, "admin_revoke_permission", {"permission_id": pid})
        assert revoked["result"]["isError"] is False


def test_cli_grant_revoke_list(tmp_path) -> None:
    db = str(tmp_path / "perm.db")
    alex_key_path = tmp_path / "alex.pem"
    mail_key_path = tmp_path / "mail.pem"
    with RunLedger(db) as ledger:
        k_alex = SigningKey.generate("human_alex")
        k_mail = SigningKey.generate("agent_mail")
        k_alex.save(alex_key_path)
        k_mail.save(mail_key_path)
        ledger.register_principal(principal_id="human_alex", name="Alex", kind="human", actor=k_alex)
        ledger.register_principal(
            principal_id="agent_mail", name="Mail", kind="agent", public_key=k_mail.public_key, actor=k_alex
        )
    runner = CliRunner()
    granted = runner.invoke(
        main,
        [
            "--db", db, "grant-permission", "agent_mail",
            "--action", "email",
            "--granted-by", "human_alex",
            "--key-file", str(alex_key_path),
            "--target-pattern", "example.com",
        ],
    )
    assert granted.exit_code == 0, granted.output
    listed = runner.invoke(main, ["--db", db, "permissions", "--agent-id", "agent_mail"])
    assert listed.exit_code == 0
    assert "email" in listed.output
    pid = json.loads(granted.output)["permission_id"]
    denied = runner.invoke(
        main,
        ["--db", db, "revoke-permission", pid, "--revoked-by", "agent_mail", "--key-file", str(mail_key_path)],
    )
    assert denied.exit_code != 0
    revoked = runner.invoke(
        main,
        ["--db", db, "revoke-permission", pid, "--revoked-by", "human_alex", "--key-file", str(alex_key_path)],
    )
    assert revoked.exit_code == 0, revoked.output
