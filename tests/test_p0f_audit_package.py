# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""P0-F: offline audit package export and standalone verification."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from flowtroupe.audit_package import export_audit_package
from flowtroupe.cli import main as cli_main
from flowtroupe.errors import LedgerIntegrityError
from flowtroupe.ledger import RunLedger
from flowtroupe_verify import main as verify_main
from flowtroupe_verify import verify_package
from tests.helpers import approve, draft, seeded_ledger

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "tools" / "flowtroupe_audit_verify.py"


def _export_seeded(tmp_path: Path, *, include_content: bool = False) -> tuple[Path, str]:
    db = str(tmp_path / "ledger.db")
    package = tmp_path / "audit-package"
    ledger, task_id, keys = seeded_ledger(db=db)
    with ledger:
        action = draft(ledger, task_id, keys, content={"subject": "fictional"})
        approve(ledger, action.action_id, keys)
        ledger.create_checkpoint(actor=keys["human_alex"])
        export_audit_package(ledger, package, include_action_content=include_content)
        action_id = action.action_id
    return package, action_id


def test_export_then_standalone_verify_succeeds(tmp_path: Path) -> None:
    package, _action_id = _export_seeded(tmp_path)
    report = verify_package(package)
    assert report["ok"] is True, report
    assert report["code"] == "ok"
    assert report["timestamps"]["trusted_time"] is False
    manifest = json.loads((package / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["format"] == "flowtroupe-audit-v1"
    assert manifest["timestamps"]["exported_at"]["class"] == "application"
    assert manifest["timestamps"]["exported_at"]["trusted"] is False
    actions = json.loads((package / "actions.json").read_text(encoding="utf-8"))
    assert actions["include_action_content"] is False
    assert "content" not in actions["actions"][0]
    keys = json.loads((package / "public_keys.json").read_text(encoding="utf-8"))
    assert {row["principal_id"] for row in keys["keys"]} >= {"human_alex", "agent_mail"}
    events = (package / "events.jsonl").read_text(encoding="utf-8")
    assert "BEGIN PRIVATE KEY" not in events
    assert "password_hash" not in events


def test_include_action_content_recomputes_hash(tmp_path: Path) -> None:
    package, _action_id = _export_seeded(tmp_path, include_content=True)
    report = verify_package(package)
    assert report["ok"] is True, report
    actions = json.loads((package / "actions.json").read_text(encoding="utf-8"))
    assert actions["actions"][0]["content"] == {"subject": "fictional"}


def test_tampered_event_and_manifest_are_detected(tmp_path: Path) -> None:
    package, _action_id = _export_seeded(tmp_path)
    events_path = package / "events.jsonl"
    lines = events_path.read_text(encoding="utf-8").splitlines()
    event = json.loads(lines[1])
    event["payload_json"] = '{"tampered":true}'
    lines[1] = json.dumps(event, sort_keys=True)
    events_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = verify_package(package)
    assert report["ok"] is False
    codes = {item["code"] for item in report["findings"]}
    assert "manifest_mismatch" in codes or "modified_event" in codes


def test_missing_duplicated_and_reordered_events_are_detected(tmp_path: Path) -> None:
    package, _action_id = _export_seeded(tmp_path)
    original = (package / "events.jsonl").read_text(encoding="utf-8").splitlines()

    missing = tmp_path / "missing"
    missing.mkdir()
    for name in ("manifest.json", "public_keys.json", "checkpoints.json", "approvals.json", "actions.json"):
        (missing / name).write_text((package / name).read_text(encoding="utf-8"), encoding="utf-8")
    (missing / "events.jsonl").write_text("\n".join(original[:1] + original[2:]) + "\n", encoding="utf-8")
    missing_report = verify_package(missing)
    assert missing_report["ok"] is False
    assert any(item["code"] in {"missing_event", "reordered_event", "modified_event", "manifest_mismatch"} for item in missing_report["findings"])

    duplicated = tmp_path / "duplicated"
    duplicated.mkdir()
    for name in ("manifest.json", "public_keys.json", "checkpoints.json", "approvals.json", "actions.json"):
        (duplicated / name).write_text((package / name).read_text(encoding="utf-8"), encoding="utf-8")
    (duplicated / "events.jsonl").write_text("\n".join(original + [original[-1]]) + "\n", encoding="utf-8")
    dup_report = verify_package(duplicated)
    assert dup_report["ok"] is False
    assert any(item["code"] == "duplicate_event" for item in dup_report["findings"])

    reordered = tmp_path / "reordered"
    reordered.mkdir()
    for name in ("manifest.json", "public_keys.json", "checkpoints.json", "approvals.json", "actions.json"):
        (reordered / name).write_text((package / name).read_text(encoding="utf-8"), encoding="utf-8")
    swapped = list(original)
    swapped[1], swapped[2] = swapped[2], swapped[1]
    (reordered / "events.jsonl").write_text("\n".join(swapped) + "\n", encoding="utf-8")
    re_report = verify_package(reordered)
    assert re_report["ok"] is False
    assert any(item["code"] in {"reordered_event", "modified_event", "manifest_mismatch"} for item in re_report["findings"])


def test_approval_hash_mismatch_detected(tmp_path: Path) -> None:
    package, _action_id = _export_seeded(tmp_path, include_content=True)
    actions_path = package / "actions.json"
    data = json.loads(actions_path.read_text(encoding="utf-8"))
    data["actions"][0]["content"] = {"subject": "swapped"}
    actions_path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report = verify_package(package)
    assert report["ok"] is False
    assert any(item["code"] in {"approval_hash_mismatch", "manifest_mismatch"} for item in report["findings"])


def test_anchor_behind_package_is_rollback(tmp_path: Path) -> None:
    db = str(tmp_path / "ledger.db")
    early_package = tmp_path / "early-package"
    ledger, task_id, keys = seeded_ledger(db=db)
    with ledger:
        action = draft(ledger, task_id, keys, content={"subject": "fictional"})
        approve(ledger, action.action_id, keys)
        ledger.create_checkpoint(actor=keys["human_alex"])
        export_audit_package(ledger, early_package)
        draft(ledger, task_id, keys, content={"subject": "later"})
        later = ledger.create_checkpoint(actor=keys["human_alex"])
    report = verify_package(early_package, anchor_checkpoint=later.model_dump(mode="json"))
    assert report["ok"] is False
    assert any(item["code"] == "rollback" for item in report["findings"])
    matching = verify_package(early_package)
    assert matching["ok"] is True, matching


def test_export_fails_closed_on_tampered_ledger(tmp_path: Path) -> None:
    db = str(tmp_path / "tamper.db")
    ledger, task_id, keys = seeded_ledger(db=db)
    with ledger:
        draft(ledger, task_id, keys)
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        ledger.storage.conn.execute("UPDATE events SET payload_json = ? WHERE seq = 2", ('{"tampered":true}',))
        ledger.storage.conn.commit()
        with pytest.raises(LedgerIntegrityError, match="fail-closed"):
            export_audit_package(ledger, tmp_path / "nope")


def test_cli_export_and_verify_and_reference_script(tmp_path: Path) -> None:
    db = str(tmp_path / "cli.db")
    package = tmp_path / "pkg"
    ledger, task_id, keys = seeded_ledger(db=db)
    with ledger:
        action = draft(ledger, task_id, keys)
        approve(ledger, action.action_id, keys)
    runner = CliRunner()
    exported = runner.invoke(cli_main, ["--db", db, "audit", "export", "--out", str(package)])
    assert exported.exit_code == 0, exported.output
    verified = runner.invoke(cli_main, ["audit", "verify", str(package), "--json"])
    assert verified.exit_code == 0, verified.output
    assert "PASS" in verified.output
    proc = subprocess.run(
        [sys.executable, str(REFERENCE), str(package), "--json"],
        check=False,
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert verify_main([str(package), "--json"]) == 0


def test_cli_verify_exits_nonzero_on_failure(tmp_path: Path) -> None:
    package, _action_id = _export_seeded(tmp_path)
    (package / "events.jsonl").write_text("", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(cli_main, ["audit", "verify", str(package)])
    assert result.exit_code != 0
    assert verify_main([str(package)]) == 1


def test_reference_verifier_does_not_import_ledger() -> None:
    source = REFERENCE.read_text(encoding="utf-8")
    assert "flowtroupe.ledger" not in source
    assert "sqlite3" not in source
    module = (ROOT / "flowtroupe_verify.py").read_text(encoding="utf-8")
    assert "flowtroupe.ledger" not in module
    marker = '"""Standalone FlowTroupe audit-package verifier.'
    assert module[module.find(marker) :] == source[source.find(marker) :]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    proc = subprocess.run(
        [sys.executable, "-c", "import flowtroupe_verify, cryptography; print(flowtroupe_verify.FORMAT_ID)"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    assert "flowtroupe-audit-v1" in proc.stdout


def test_export_refuses_symlink_destination(tmp_path: Path) -> None:
    db = str(tmp_path / "ledger.db")
    ledger, task_id, keys = seeded_ledger(db=db)
    target = tmp_path / "real-package"
    target.mkdir()
    link = tmp_path / "link-package"
    link.symlink_to(target)
    with ledger:
        draft(ledger, task_id, keys)
        with pytest.raises(ValueError, match="symlink"):
            export_audit_package(ledger, link)


def test_kind_changed_is_exported_in_public_key_history(tmp_path: Path) -> None:
    db = str(tmp_path / "ledger.db")
    package = tmp_path / "kind-package"
    ledger, _task_id, keys = seeded_ledger(db=db)
    with ledger:
        ledger.change_principal_kind(
            principal_id="agent_mail",
            new_kind="automation",
            actor=keys["human_alex"],
        )
        export_audit_package(ledger, package)
    keys_doc = json.loads((package / "public_keys.json").read_text(encoding="utf-8"))
    mail = next(row for row in keys_doc["keys"] if row["principal_id"] == "agent_mail")
    assert mail["kind"] == "automation"
    report = verify_package(package)
    assert report["ok"] is True, report


def test_postgres_audit_export_roundtrip(tmp_path: Path) -> None:
    dsn = os.environ.get("FLOWTROUPE_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("FLOWTROUPE_TEST_POSTGRES_DSN is not set")
    package = tmp_path / "pg-package"
    with RunLedger(dsn) as ledger:
        ok, _count, err = ledger.verify_chain()
        assert ok, err
        export_audit_package(ledger, package)
    report = verify_package(package)
    assert report["ok"] is True, report
