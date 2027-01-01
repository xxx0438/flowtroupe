# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""v0.13.0 challenge-review regressions for audit packages, anchors, and provenance."""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from click.testing import CliRunner

from flowtroupe.adapters.base import AdapterBridge
from flowtroupe.anchoring import AnchorError, DirectoryAnchorBackend
from flowtroupe.audit_package import export_audit_package
from flowtroupe.cli import main as cli_main
from flowtroupe.errors import LedgerIntegrityError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import InputSourceType
from flowtroupe.policy import Policy
from flowtroupe.storage import EVENT_ALLOWED_SIGNER_KINDS
from flowtroupe.ui_ops import HumanOps
from flowtroupe_verify import (
    EVENT_ALLOWED_SIGNER_KINDS as VERIFY_SIGNER_KINDS,
    REQUIRED_FILES,
    canonical_json_bytes,
    sha256_bytes,
    sha256_file,
    verify_package,
)
from tests.helpers import approve, draft, seeded_ledger
from tests.test_p0g_rollback_anchor import _restore_sqlite, _snapshot_sqlite


def _rehash_package(package: Path) -> None:
    manifest_path = package / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = {}
    for name in REQUIRED_FILES:
        path = package / name
        files[name] = {"sha256": sha256_file(path), "bytes": path.stat().st_size}
    manifest["files"] = files
    declared = {name: meta["sha256"] for name, meta in files.items()}
    manifest["package_sha256"] = sha256_bytes(canonical_json_bytes(declared))
    events = [
        json.loads(line)
        for line in (package / "events.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if events:
        last = events[-1]
        manifest["ledger_head"] = {
            "head_seq": last["seq"],
            "event_count": len(events),
            "head_hash": last["event_hash"],
        }
    else:
        manifest["ledger_head"] = {
            "head_seq": 0,
            "event_count": 0,
            "head_hash": "sha256:" + ("0" * 64),
        }
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _export_seeded(tmp_path: Path) -> Path:
    db = str(tmp_path / "ledger.db")
    package = tmp_path / "audit-package"
    ledger, task_id, keys = seeded_ledger(db=db)
    with ledger:
        action = draft(ledger, task_id, keys, content={"subject": "fictional"})
        approve(ledger, action.action_id, keys)
        ledger.create_checkpoint(actor=keys["human_alex"])
        export_audit_package(ledger, package)
    return package


def test_verifier_signer_policy_matches_live_storage() -> None:
    assert VERIFY_SIGNER_KINDS == EVENT_ALLOWED_SIGNER_KINDS


def test_adapter_coverage_and_provenance_packages_verify(tmp_path: Path) -> None:
    db = str(tmp_path / "prov.db")
    package = tmp_path / "prov-package"
    ledger, task_id, keys = seeded_ledger(db=db)
    with ledger:
        ledger.report_adapter_coverage(
            adapter_name="langgraph",
            tool_names=["send_email"],
            actor=keys["agent_mail"],
        )
        bridge = AdapterBridge(
            ledger,
            actor=keys["agent_mail"],
            goal_id="goal_test",
            task_id=task_id,
        )
        bridge.record_tool_result("fetch_page", "fictional untrusted page")
        export_audit_package(ledger, package)
    events = (package / "events.jsonl").read_text(encoding="utf-8")
    assert "coverage.adapter_reported" in events
    assert "provenance." in events or "input.recorded" in events
    report = verify_package(package)
    assert report["ok"] is True, report


def test_empty_events_cannot_skip_public_key_history(tmp_path: Path) -> None:
    package = _export_seeded(tmp_path)
    (package / "events.jsonl").write_text("", encoding="utf-8")
    (package / "checkpoints.json").write_text('{"checkpoints":[]}\n', encoding="utf-8")
    (package / "approvals.json").write_text('{"approvals":[]}\n', encoding="utf-8")
    (package / "actions.json").write_text(
        '{"actions":[],"include_action_content":false}\n', encoding="utf-8"
    )
    _rehash_package(package)
    report = verify_package(package)
    assert report["ok"] is False
    assert any(item["code"] == "key_history_mismatch" for item in report["findings"])


def test_verifier_refuses_symlink_package_files(tmp_path: Path) -> None:
    package = _export_seeded(tmp_path)
    real = tmp_path / "events-real.jsonl"
    shutil.copyfile(package / "events.jsonl", real)
    (package / "events.jsonl").unlink()
    (package / "events.jsonl").symlink_to(real)
    report = verify_package(package)
    assert report["ok"] is False
    assert any("symlink" in item["message"] for item in report["findings"])


def test_omitted_approvals_and_actions_fail_closed(tmp_path: Path) -> None:
    package = _export_seeded(tmp_path)
    (package / "approvals.json").write_text('{"approvals":[]}\n', encoding="utf-8")
    _rehash_package(package)
    omitted_approvals = verify_package(package)
    assert omitted_approvals["ok"] is False
    assert any(item["code"] == "approval_hash_mismatch" for item in omitted_approvals["findings"])

    actions_case = tmp_path / "actions-case"
    actions_case.mkdir()
    package = _export_seeded(actions_case)
    (package / "actions.json").write_text(
        '{"actions":[],"include_action_content":false}\n', encoding="utf-8"
    )
    (package / "approvals.json").write_text('{"approvals":[]}\n', encoding="utf-8")
    _rehash_package(package)
    omitted_actions = verify_package(package)
    assert omitted_actions["ok"] is False
    assert any(item["code"] == "approval_hash_mismatch" for item in omitted_actions["findings"])


def test_manifest_rejects_path_traversal_and_byte_mismatch(tmp_path: Path) -> None:
    package = _export_seeded(tmp_path)
    manifest = json.loads((package / "manifest.json").read_text(encoding="utf-8"))
    manifest["files"]["../secret"] = {"sha256": "sha256:" + ("0" * 64), "bytes": 1}
    declared = {
        name: (meta.get("sha256") if isinstance(meta, dict) else meta)
        for name, meta in manifest["files"].items()
    }
    manifest["package_sha256"] = sha256_bytes(canonical_json_bytes(declared))
    (package / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    traversal = verify_package(package)
    assert traversal["ok"] is False
    assert any(item["code"] == "manifest_invalid" for item in traversal["findings"])

    bytes_case = tmp_path / "bytes-case"
    bytes_case.mkdir()
    package = _export_seeded(bytes_case)
    manifest = json.loads((package / "manifest.json").read_text(encoding="utf-8"))
    manifest["files"]["events.jsonl"]["bytes"] = 1
    (package / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    sized = verify_package(package)
    assert sized["ok"] is False
    assert any(item["code"] == "manifest_mismatch" for item in sized["findings"])


def test_rewritten_chain_cannot_erase_rollback_with_new_checkpoint(tmp_path: Path) -> None:
    db = tmp_path / "ledger.db"
    snapshot = tmp_path / "snapshot.db"
    anchors = tmp_path / "anchors"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    with ledger:
        ledger.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=False)
        action = draft(ledger, task_id, keys)
        approve(ledger, action.action_id, keys)
        first = ledger.create_checkpoint(actor=keys["human_alex"])
    _snapshot_sqlite(db, snapshot)

    with RunLedger(str(db)) as live:
        live.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=True)
        draft(live, task_id, keys, content={"subject": "later"})
        later = live.create_checkpoint(actor=keys["human_alex"])
        anchored_count = later.event_count

    _restore_sqlite(snapshot, db)
    with RunLedger(str(db)) as restored:
        restored.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=True)
        report = restored.verify_chain_report()
        assert report["code"] == "rollback"
        with pytest.raises(LedgerIntegrityError, match="fail-closed"):
            draft(restored, task_id, keys, content={"subject": "rewrite"})

    with RunLedger(str(db)) as rewritten:
        while True:
            _ok, count, _err = rewritten.storage.verify_chain()
            if count >= anchored_count:
                break
            draft(rewritten, task_id, keys, content={"subject": "rewrite"})
        rewritten.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=True)
        mismatch = rewritten.verify_chain_report()
        assert mismatch["ok"] is False
        assert mismatch["code"] in {"checkpoint_mismatch", "rollback"}
        with pytest.raises(LedgerIntegrityError, match="fail-closed"):
            rewritten.create_checkpoint(actor=keys["human_alex"])
        still = rewritten.verify_chain_report()
        assert still["ok"] is False
        assert first.checkpoint_id
        published = DirectoryAnchorBackend(anchors).list_records()
        assert {item.checkpoint.checkpoint_id for item in published} >= {
            first.checkpoint_id,
            later.checkpoint_id,
        }


def test_directory_backend_refuses_behind_and_conflicting_publish(tmp_path: Path) -> None:
    anchors = tmp_path / "anchors"
    backend = DirectoryAnchorBackend(anchors)
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "pub.db"))
    with ledger:
        ledger.attach_anchor_backend(backend)
        first = ledger.create_checkpoint(actor=keys["human_alex"])
        draft(ledger, task_id, keys)
        second = ledger.create_checkpoint(actor=keys["human_alex"])
        first_record = backend.fetch(first.checkpoint_id)
        behind = dict(first_record.raw)
        behind_cp = dict(behind["checkpoint"])
        behind_cp["checkpoint_id"] = "chk_behind"
        behind["checkpoint"] = behind_cp
        with pytest.raises(AnchorError, match="behind"):
            backend.publish(behind)
        conflict = dict(backend.fetch(second.checkpoint_id).raw)
        conflict_cp = dict(conflict["checkpoint"])
        conflict_cp["checkpoint_id"] = "chk_conflict"
        conflict_cp["head_hash"] = "sha256:" + ("a" * 64)
        conflict["checkpoint"] = conflict_cp
        with pytest.raises(AnchorError, match="conflicting"):
            backend.publish(conflict)


def test_required_anchor_halts_drafts_until_first_checkpoint(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "boot.db"))
    with ledger:
        ledger.attach_anchor_backend(DirectoryAnchorBackend(tmp_path / "empty"), required=True)
        with pytest.raises(LedgerIntegrityError, match="fail-closed"):
            draft(ledger, task_id, keys)
        cp = ledger.create_checkpoint(actor=keys["human_alex"])
        assert cp.checkpoint_id
        action = draft(ledger, task_id, keys)
        assert action.action_id


def test_required_anchor_halts_grant_and_draft_after_rollback(tmp_path: Path) -> None:
    db = tmp_path / "halt.db"
    snapshot = tmp_path / "halt-snapshot.db"
    anchors = tmp_path / "halt-anchors"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    with ledger:
        ledger.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=False)
        ledger.create_checkpoint(actor=keys["human_alex"])
    _snapshot_sqlite(db, snapshot)
    with RunLedger(str(db)) as live:
        live.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=True)
        draft(live, task_id, keys, content={"subject": "after"})
        live.create_checkpoint(actor=keys["human_alex"])
    _restore_sqlite(snapshot, db)
    with RunLedger(str(db), policy=Policy(require_anchored_checkpoint=True, fail_closed_on_tamper=False)) as restored:
        restored.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=True)
        with pytest.raises(LedgerIntegrityError, match="fail-closed"):
            draft(restored, task_id, keys)
        with pytest.raises(LedgerIntegrityError, match="fail-closed"):
            restored.grant_permission(
                agent_id="agent_mail",
                action="email",
                actor=keys["human_alex"],
            )
        ops = HumanOps(restored, keys["human_alex"])
        with pytest.raises(LedgerIntegrityError, match="fail closed"):
            ops.run_raw(
                "grant_permission",
                {"agent_id": "agent_mail", "action": "email"},
            )


def test_default_fail_closed_halts_draft_grant_and_input_after_tamper(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "tamper-writes.db"))
    with ledger:
        draft(ledger, task_id, keys)
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        ledger.storage.conn.execute(
            "UPDATE events SET payload_json = ? WHERE seq = 2", ('{"tampered":true}',)
        )
        ledger.storage.conn.commit()
        with pytest.raises(LedgerIntegrityError, match="fail-closed"):
            draft(ledger, task_id, keys, content={"subject": "after tamper"})
        with pytest.raises(LedgerIntegrityError, match="fail-closed"):
            ledger.grant_permission(
                agent_id="agent_mail",
                action="email",
                actor=keys["human_alex"],
            )
        with pytest.raises(LedgerIntegrityError, match="fail-closed"):
            ledger.record_input(
                task_id=task_id,
                source_type="untrusted",
                content="after tamper",
                actor=keys["agent_mail"],
            )


def test_forensic_query_does_not_attribute_sibling_task_input(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "sib.db"))
    with ledger:
        sibling, _, _ = ledger.assign_task(
            goal_id="goal_test",
            from_principal_id="agent_lead",
            to_principal_id="agent_lead",
            idempotency_key="sibling-task",
            title="Sibling",
            actor=keys["agent_lead"],
        )
        sibling_input = ledger.record_input(
            task_id=sibling.task_id,
            source_type=InputSourceType.UNTRUSTED,
            content="sibling untrusted fixture",
            actor=keys["agent_lead"],
        )
        action = draft(
            ledger,
            task_id,
            keys,
            content={"subject": "unrelated mail"},
            submit=False,
        )
        assert action.tainted is False
        trace = ledger.trace_provenance(action_id=action.action_id)
        reaching = {
            row["input_id"] for row in trace["answer"]["untrusted_inputs_reaching_action"]
        }
        assert sibling_input.input_id not in reaching
        assert trace["claims_llm_influence"] is False
        assert ledger.verify_chain()[0] is True


def test_unexpected_package_files_fail_closed(tmp_path: Path) -> None:
    package = _export_seeded(tmp_path)
    (package / "notes.txt").write_text("extra\n", encoding="utf-8")
    report = verify_package(package)
    assert report["ok"] is False
    assert any(item["code"] == "package_invalid" for item in report["findings"])


def test_required_anchor_halts_reads_when_tamper_fail_closed_is_off(tmp_path: Path) -> None:
    db = tmp_path / "reads.db"
    snapshot = tmp_path / "reads-snapshot.db"
    anchors = tmp_path / "reads-anchors"
    policy_path = tmp_path / "policy.yaml"
    config_path = tmp_path / "config.yaml"
    policy_path.write_text(
        "fail_closed_on_tamper: false\nrequire_anchored_checkpoint: true\n",
        encoding="utf-8",
    )
    config_path.write_text(
        "anchoring:\n  backend: directory\n  directory: "
        + str(anchors)
        + "\n  required: true\n",
        encoding="utf-8",
    )
    ledger, task_id, keys = seeded_ledger(db=str(db))
    with ledger:
        ledger.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=False)
        action = draft(ledger, task_id, keys)
        approve(ledger, action.action_id, keys)
        ledger.create_checkpoint(actor=keys["human_alex"])
    _snapshot_sqlite(db, snapshot)
    with RunLedger(str(db)) as live:
        live.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=True)
        draft(live, task_id, keys, content={"subject": "after"})
        live.create_checkpoint(actor=keys["human_alex"])
    _restore_sqlite(snapshot, db)
    with RunLedger(
        str(db),
        policy=Policy(require_anchored_checkpoint=True, fail_closed_on_tamper=False),
    ) as restored:
        restored.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=True)
        with pytest.raises(LedgerIntegrityError, match="fail closed"):
            restored.trace_provenance(action_id=action.action_id)
        with pytest.raises(LedgerIntegrityError, match="fail closed"):
            restored.export_provenance_graph(action_id=action.action_id)

    runner = CliRunner()
    listed = runner.invoke(
        cli_main,
        [
            "--db",
            str(db),
            "--policy",
            str(policy_path),
            "--config",
            str(config_path),
            "coverage",
            "list",
        ],
    )
    assert listed.exit_code != 0
    traced = runner.invoke(
        cli_main,
        [
            "--db",
            str(db),
            "--policy",
            str(policy_path),
            "--config",
            str(config_path),
            "provenance",
            "trace",
            "--action",
            action.action_id,
        ],
    )
    assert traced.exit_code != 0
    verified = runner.invoke(
        cli_main,
        [
            "--db",
            str(db),
            "--policy",
            str(policy_path),
            "--config",
            str(config_path),
            "verify",
        ],
    )
    assert verified.exit_code != 0
    assert "rollback" in verified.output
