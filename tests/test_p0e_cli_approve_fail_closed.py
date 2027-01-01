# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""P0-E: CLI approve/reject halt on ledger tamper, matching HumanOps."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from click.testing import CliRunner

from flowtroupe.cli import main as cli_main
from flowtroupe.errors import LedgerIntegrityError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionStatus
from flowtroupe.policy import Policy
from tests.helpers import draft, seeded_ledger


def _tamper_event_payload(db_file: str, seq: int = 2) -> None:
    conn = sqlite3.connect(db_file)
    conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
    conn.execute("UPDATE events SET payload_json = ? WHERE seq = ?", ('{"tampered":true}', seq))
    conn.commit()
    conn.close()


def _pending_cli_ledger(tmp_path: Path) -> tuple[str, str, str, Path]:
    db_file = str(tmp_path / "approve.db")
    key_file = tmp_path / "human_alex.pem"
    ledger, task_id, keys = seeded_ledger(db=db_file)
    with ledger:
        action = draft(ledger, task_id, keys)
        keys["human_alex"].save(key_file)
        action_id = action.action_id
        content_hash = action.content_hash
    return db_file, action_id, content_hash, key_file


def test_cli_approve_and_reject_succeed_on_intact_ledger(tmp_path: Path) -> None:
    db_file, action_id, content_hash, key_file = _pending_cli_ledger(tmp_path)
    runner = CliRunner()
    approve = runner.invoke(
        cli_main,
        [
            "--db",
            db_file,
            "approve",
            action_id,
            "--approver",
            "human_alex",
            "--key-file",
            str(key_file),
            "--content-hash",
            content_hash,
            "--reason",
            "ok",
        ],
    )
    assert approve.exit_code == 0, approve.output
    payload = json.loads(approve.output)
    assert payload["action"]["status"] == "approved"

    reject_dir = tmp_path / "reject-ok"
    reject_dir.mkdir()
    db_file2, action_id2, _hash2, key_file2 = _pending_cli_ledger(reject_dir)
    reject = runner.invoke(
        cli_main,
        [
            "--db",
            db_file2,
            "reject",
            action_id2,
            "--approver",
            "human_alex",
            "--key-file",
            str(key_file2),
            "--reason",
            "no",
        ],
    )
    assert reject.exit_code == 0, reject.output
    assert json.loads(reject.output)["action"]["status"] == "rejected"


def test_cli_approve_halts_on_tamper(tmp_path: Path) -> None:
    db_file, action_id, content_hash, key_file = _pending_cli_ledger(tmp_path)
    _tamper_event_payload(db_file)
    runner = CliRunner()
    result = runner.invoke(
        cli_main,
        [
            "--db",
            db_file,
            "approve",
            action_id,
            "--approver",
            "human_alex",
            "--key-file",
            str(key_file),
            "--content-hash",
            content_hash,
        ],
    )
    assert result.exit_code != 0
    assert "fail closed" in result.output.lower() or "tamper" in result.output.lower()
    with RunLedger(db_file) as ledger:
        action = ledger.get_action(action_id)
        assert action is not None
        assert action.status == ActionStatus.AWAITING_APPROVAL
        assert ledger.list_approvals(action_id=action_id) == []


def test_cli_reject_halts_on_tamper(tmp_path: Path) -> None:
    db_file, action_id, _content_hash, key_file = _pending_cli_ledger(tmp_path)
    _tamper_event_payload(db_file)
    runner = CliRunner()
    result = runner.invoke(
        cli_main,
        [
            "--db",
            db_file,
            "reject",
            action_id,
            "--approver",
            "human_alex",
            "--key-file",
            str(key_file),
        ],
    )
    assert result.exit_code != 0
    assert "fail closed" in result.output.lower() or "tamper" in result.output.lower()
    with RunLedger(db_file) as ledger:
        action = ledger.get_action(action_id)
        assert action is not None
        assert action.status == ActionStatus.AWAITING_APPROVAL


def test_record_approval_library_halts_on_tamper(tmp_path: Path) -> None:
    db_file = str(tmp_path / "lib.db")
    ledger, task_id, keys = seeded_ledger(db=db_file)
    with ledger:
        action = draft(ledger, task_id, keys)
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        ledger.storage.conn.execute(
            "UPDATE events SET payload_json = ? WHERE seq = 2", ('{"tampered":true}',)
        )
        ledger.storage.conn.commit()
        with pytest.raises(LedgerIntegrityError, match="fail-closed"):
            ledger.record_approval(
                action_id=action.action_id,
                actor=keys["human_alex"],
                decision="approved",
            )
        stored = ledger.get_action(action.action_id)
        assert stored is not None
        assert stored.status == ActionStatus.AWAITING_APPROVAL


def test_record_approval_fail_open_still_records_when_configured(tmp_path: Path) -> None:
    db_file = str(tmp_path / "fail-open.db")
    ledger, task_id, keys = seeded_ledger(
        db=db_file, policy=Policy(fail_closed_on_tamper=False)
    )
    with ledger:
        action = draft(ledger, task_id, keys)
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        ledger.storage.conn.execute(
            "UPDATE events SET payload_json = ? WHERE seq = 2", ('{"tampered":true}',)
        )
        ledger.storage.conn.commit()
        approval, updated = ledger.record_approval(
            action_id=action.action_id,
            actor=keys["human_alex"],
            decision="approved",
        )
        assert approval.decision.value == "approved"
        assert updated.status == ActionStatus.APPROVED
