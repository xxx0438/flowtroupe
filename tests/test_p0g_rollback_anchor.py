# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""P0-G: rollback, truncation, and modification are distinct verify results."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from pathlib import Path

import pytest
from click.testing import CliRunner

from flowtroupe.anchoring import (
    AnchorBackendNotImplemented,
    AnchorError,
    DirectoryAnchorBackend,
    UnimplementedAnchorBackend,
    attach_anchoring_from_config,
    backend_from_config,
    parse_anchor_record,
)
from flowtroupe.cli import main as cli_main
from flowtroupe.config import FlowTroupeConfig
from flowtroupe.errors import LedgerIntegrityError
from flowtroupe.ledger import RunLedger
from flowtroupe.policy import Policy
from flowtroupe.storage import classify_verify_failure
from tests.helpers import approve, draft, register_keys, seeded_ledger


def _snapshot_sqlite(db: Path, snapshot: Path) -> None:
    src = sqlite3.connect(str(db))
    dst = sqlite3.connect(str(snapshot))
    src.backup(dst)
    dst.close()
    src.close()


def _restore_sqlite(snapshot: Path, db: Path) -> None:
    for suffix in ("-wal", "-shm"):
        leftover = Path(str(db) + suffix)
        if leftover.exists():
            leftover.unlink()
    shutil.copyfile(snapshot, db)


def test_snapshot_rollback_detected_only_with_external_anchor(tmp_path: Path) -> None:
    db = tmp_path / "ledger.db"
    snapshot = tmp_path / "snapshot.db"
    anchors = tmp_path / "anchors"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    with ledger:
        backend = DirectoryAnchorBackend(anchors)
        ledger.attach_anchor_backend(backend, required=False)
        action = draft(ledger, task_id, keys)
        approve(ledger, action.action_id, keys)
        ledger.create_checkpoint(actor=keys["human_alex"])
    _snapshot_sqlite(db, snapshot)

    with RunLedger(str(db)) as live:
        live.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=True)
        draft(live, task_id, keys, content={"subject": "later"})
        live.create_checkpoint(actor=keys["human_alex"])
        assert live.verify_chain()[0] is True

    _restore_sqlite(snapshot, db)
    with RunLedger(str(db)) as restored:
        ok, _count, err = restored.verify_chain()
        assert ok is True, err
        restored.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=True)
        report = restored.verify_chain_report()
        assert report["ok"] is False
        assert report["code"] == "rollback"
        assert "rollback" in str(report["error"]).lower()
        assert report["timestamps"]["trusted_time"] is False


def test_tail_truncation_stays_distinct_from_rollback(tmp_path: Path) -> None:
    db = tmp_path / "trunc.db"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    with ledger:
        ledger.create_checkpoint(actor=keys["human_alex"])
        ledger.update_task_status(task_id, "completed", actor=keys["agent_mail"])
        ledger.storage.conn.execute("DROP TRIGGER trg_events_no_delete")
        ledger.storage.conn.execute("DELETE FROM events WHERE seq = (SELECT MAX(seq) FROM events)")
        ledger.storage.conn.commit()
        report = ledger.verify_chain_report()
        assert report["ok"] is False
        assert report["code"] == "truncation"


def test_payload_modification_is_not_rollback(tmp_path: Path) -> None:
    db = tmp_path / "mod.db"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    with ledger:
        draft(ledger, task_id, keys)
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        ledger.storage.conn.execute(
            "UPDATE events SET payload_json = ? WHERE seq = 2", ('{"tampered":true}',)
        )
        ledger.storage.conn.commit()
        report = ledger.verify_chain_report()
        assert report["ok"] is False
        assert report["code"] == "modification"


def test_required_anchor_halts_execute_after_rollback(tmp_path: Path) -> None:
    db = tmp_path / "exec.db"
    snapshot = tmp_path / "exec-snapshot.db"
    anchors = tmp_path / "exec-anchors"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    with ledger:
        ledger.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=False)
        action = draft(ledger, task_id, keys)
        approve(ledger, action.action_id, keys)
        ledger.create_checkpoint(actor=keys["human_alex"])
        ledger.require_anchored_checkpoint = True
        action_id = action.action_id
    _snapshot_sqlite(db, snapshot)

    with RunLedger(str(db)) as live:
        live.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=True)
        draft(live, task_id, keys, content={"subject": "after"})
        live.create_checkpoint(actor=keys["human_alex"])

    _restore_sqlite(snapshot, db)
    with RunLedger(str(db), policy=Policy(require_anchored_checkpoint=True)) as restored:
        restored.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=True)
        with pytest.raises(LedgerIntegrityError, match="fail-closed"):
            restored.execute_action(action_id, actor=keys["agent_mail"])


def test_required_anchor_missing_fails_closed(tmp_path: Path) -> None:
    ledger, _task_id, _keys = seeded_ledger(db=str(tmp_path / "missing.db"))
    with ledger:
        ledger.attach_anchor_backend(DirectoryAnchorBackend(tmp_path / "empty-anchors"), required=True)
        report = ledger.verify_chain_report()
        assert report["ok"] is False
        assert report["code"] == "anchor_missing"


def test_directory_backend_refuses_overwrite_and_symlink(tmp_path: Path) -> None:
    anchors = tmp_path / "dir-anchors"
    backend = DirectoryAnchorBackend(anchors)
    ledger, _task_id, keys = seeded_ledger(db=str(tmp_path / "pub.db"))
    with ledger:
        ledger.attach_anchor_backend(backend)
        cp = ledger.create_checkpoint(actor=keys["human_alex"])
        record = backend.fetch(cp.checkpoint_id)
        assert record.checkpoint.checkpoint_id == cp.checkpoint_id
        assert record.public_keys
        assert record.raw["timestamps"]["published_at"]["trusted"] is False
        assert record.raw["timestamps"]["created_at"]["class"] == "signed_application"
        with pytest.raises(Exception, match="overwrite"):
            backend.publish(record.raw)

    target = tmp_path / "real-dir"
    target.mkdir()
    link = tmp_path / "link-dir"
    link.symlink_to(target)
    with pytest.raises(Exception, match="symlink"):
        DirectoryAnchorBackend(link)


def test_unimplemented_backends_are_defined_not_claimed() -> None:
    for name in ("s3_object_lock", "gcs_retention", "azure_immutable_blob", "rfc3161_tsa"):
        backend = backend_from_config(backend=name)
        assert isinstance(backend, UnimplementedAnchorBackend)
        assert backend.implemented is False
        with pytest.raises(AnchorBackendNotImplemented, match="not implemented"):
            backend.latest()
        ledger = RunLedger(":memory:")
        with ledger:
            with pytest.raises(ValueError, match="not implemented"):
                ledger.attach_anchor_backend(backend)


def test_checkpoint_signer_identity_uses_anchored_key_history(tmp_path: Path) -> None:
    db = tmp_path / "signer.db"
    anchors = tmp_path / "signer-anchors"
    ledger, _task_id, keys = seeded_ledger(db=str(db))
    with ledger:
        backend = DirectoryAnchorBackend(anchors)
        ledger.attach_anchor_backend(backend)
        cp = ledger.create_checkpoint(actor=keys["human_alex"])
        latest = backend.latest()
        assert latest is not None
        forged = dict(latest.raw)
        forged_keys = [dict(row) for row in latest.public_keys]
        for row in forged_keys:
            if row["principal_id"] == "human_alex":
                row["public_key"] = keys["agent_mail"].public_key
                row["key_id"] = keys["agent_mail"].key_id
        forged["public_keys"] = forged_keys
        path = anchors / (cp.checkpoint_id + ".anchor.json")
        path.write_text(json.dumps(forged), encoding="utf-8")
        report = ledger.verify_chain_report()
        assert report["ok"] is False
        assert report["code"] in {"checkpoint_signer", "signature_failure"}


def test_cli_verify_reports_rollback_code(tmp_path: Path) -> None:
    db = tmp_path / "cli.db"
    snapshot = tmp_path / "cli-snapshot.db"
    anchors = tmp_path / "cli-anchors"
    cfg = tmp_path / "flowtroupe.yaml"
    cfg.write_text(
        "anchoring:\n  backend: directory\n  directory: "
        + str(anchors)
        + "\n  required: true\n",
        encoding="utf-8",
    )
    ledger, task_id, keys = seeded_ledger(db=str(db))
    with ledger:
        attach_anchoring_from_config(
            ledger, FlowTroupeConfig.from_file(cfg)
        )
        ledger.require_anchored_checkpoint = False
        ledger.create_checkpoint(actor=keys["human_alex"])
        ledger.require_anchored_checkpoint = True
    _snapshot_sqlite(db, snapshot)
    with RunLedger(str(db)) as live:
        attach_anchoring_from_config(live, FlowTroupeConfig.from_file(cfg))
        draft(live, task_id, keys)
        live.create_checkpoint(actor=keys["human_alex"])
    _restore_sqlite(snapshot, db)
    runner = CliRunner()
    result = runner.invoke(
        cli_main, ["--db", str(db), "--config", str(cfg), "verify"]
    )
    assert result.exit_code != 0
    payload = json.loads(result.output)
    assert payload["ok"] is False
    assert payload["code"] == "rollback"
    assert payload["timestamps"]["trusted_time"] is False


def test_legacy_checkpoint_file_still_detects_rollback(tmp_path: Path) -> None:
    db = tmp_path / "legacy.db"
    checkpoint_file = tmp_path / "checkpoint.json"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    with ledger:
        draft(ledger, task_id, keys)
        cp = ledger.create_checkpoint(actor=keys["human_alex"])
        checkpoint_file.write_text(json.dumps(cp.model_dump(mode="json")), encoding="utf-8")
    runner = CliRunner()
    intact = runner.invoke(
        cli_main,
        ["--db", str(db), "verify", "--checkpoint-file", str(checkpoint_file)],
    )
    assert intact.exit_code == 0, intact.output

    conn = sqlite3.connect(str(db))
    conn.execute("DROP TRIGGER IF EXISTS trg_events_no_delete")
    conn.execute("DELETE FROM events WHERE seq >= ?", (cp.head_seq,))
    conn.execute(
        "UPDATE sqlite_sequence SET seq = (SELECT MAX(seq) FROM events) WHERE name = 'events'"
    )
    conn.commit()
    conn.close()
    rolled = runner.invoke(
        cli_main,
        ["--db", str(db), "verify", "--checkpoint-file", str(checkpoint_file)],
    )
    assert rolled.exit_code != 0
    payload = json.loads(rolled.output)
    assert payload["code"] == "rollback"


def test_sqlite_and_postgres_anchor_receipts_migrate(tmp_path: Path) -> None:
    db = tmp_path / "migrate.db"
    conn = sqlite3.connect(str(db))
    conn.executescript(
        """
        CREATE TABLE approvals (
            approval_id TEXT PRIMARY KEY, action_id TEXT NOT NULL, content_hash TEXT NOT NULL,
            approver_id TEXT NOT NULL, approver_kind TEXT NOT NULL, decision TEXT NOT NULL,
            reason TEXT NOT NULL, decided_at TEXT NOT NULL, expires_at TEXT
        );
        CREATE TABLE actions (
            action_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, goal_id TEXT NOT NULL,
            action_type TEXT NOT NULL, target TEXT NOT NULL, content_json TEXT NOT NULL,
            content_hash TEXT NOT NULL, status TEXT NOT NULL, created_by TEXT NOT NULL,
            receipt_json TEXT, unapproved_execution INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE principals (
            principal_id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
            platform TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
            entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, event_type TEXT NOT NULL,
            task_id TEXT, goal_id TEXT, payload_json TEXT NOT NULL,
            occurred_at TEXT NOT NULL, recorded_at TEXT NOT NULL,
            prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()
    with RunLedger(str(db)) as ledger:
        tables = {
            row["name"]
            for row in ledger.storage.conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert "anchor_receipts" in tables

    dsn = os.environ.get("FLOWTROUPE_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("FLOWTROUPE_TEST_POSTGRES_DSN is not set")
    import uuid

    import psycopg

    schema = "ft_anchor_" + uuid.uuid4().hex[:8]
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    schema_db = dsn + ("&" if "?" in dsn else "?") + f"options=-csearch_path%3D{schema}"
    with RunLedger(schema_db) as ledger:
        row = ledger.storage.conn.execute(
            "SELECT to_regclass('anchor_receipts') AS name"
        ).fetchone()
        assert row is not None
        assert row["name"] == "anchor_receipts"
        keys = register_keys(ledger)
        ledger.create_goal(goal_id="g-pg-anchor", name="PG anchor", actor=keys["human_alex"])
        anchors = tmp_path / "pg-anchors"
        ledger.attach_anchor_backend(DirectoryAnchorBackend(anchors), required=True)
        cp = ledger.create_checkpoint(actor=keys["human_alex"])
        receipt = ledger.storage.conn.execute(
            "SELECT checkpoint_id, backend FROM anchor_receipts WHERE checkpoint_id = ?",
            (cp.checkpoint_id,),
        ).fetchone()
        assert receipt is not None
        assert receipt["backend"] == "directory"
        report = ledger.verify_chain_report()
        assert report["ok"] is True, report
        assert report["code"] == "ok"
        ledger.storage.conn.execute("DROP TABLE IF EXISTS anchor_receipts")
        ledger.storage.conn.commit()
    with RunLedger(schema_db) as migrated:
        row = migrated.storage.conn.execute(
            "SELECT to_regclass('anchor_receipts') AS name"
        ).fetchone()
        assert row is not None
        assert row["name"] == "anchor_receipts"


def test_classify_verify_failure_codes() -> None:
    assert classify_verify_failure(None) == "ok"
    assert classify_verify_failure("Ledger rollback detected against anchored checkpoint x") == "rollback"
    assert classify_verify_failure("Tail truncation detected: sqlite_sequence=3") == "truncation"
    assert classify_verify_failure("Tampered event at seq=2") == "modification"


def test_anchor_backend_fail_closed_paths(tmp_path: Path) -> None:
    with pytest.raises(AnchorError, match="not a JSON object"):
        parse_anchor_record("nope", source="bad")  # type: ignore[arg-type]
    with pytest.raises(AnchorError, match="not a flowtroupe-anchor-v1"):
        parse_anchor_record({"hello": "world"}, source="bad")
    with pytest.raises(AnchorError, match="missing a checkpoint"):
        parse_anchor_record({"format": "flowtroupe-anchor-v1", "checkpoint": "x"}, source="bad")
    with pytest.raises(AnchorError, match="public_keys must be a list"):
        parse_anchor_record(
            {"format": "flowtroupe-anchor-v1", "checkpoint": {}, "public_keys": "x"},
            source="bad",
        )

    backend = DirectoryAnchorBackend(tmp_path / "ok-anchors")
    with pytest.raises(AnchorError, match="Invalid checkpoint_id"):
        backend.fetch("../escape")
    with pytest.raises(AnchorError, match="not found"):
        backend.fetch("chk_missing")

    not_dir = tmp_path / "not-a-dir"
    not_dir.write_text("file", encoding="utf-8")
    with pytest.raises(AnchorError, match="not a directory"):
        DirectoryAnchorBackend(not_dir)

    with pytest.raises(AnchorError, match="requires anchoring.directory"):
        backend_from_config(backend="directory")
    with pytest.raises(AnchorError, match="Unknown anchoring backend"):
        backend_from_config(backend="not-a-backend")
    assert backend_from_config(backend="none") is None

    unimplemented = UnimplementedAnchorBackend("s3_object_lock")
    with pytest.raises(AnchorBackendNotImplemented):
        unimplemented.publish({})
    with pytest.raises(AnchorBackendNotImplemented):
        unimplemented.fetch("chk_x")
    with pytest.raises(AnchorError, match="Unknown unimplemented"):
        UnimplementedAnchorBackend("directory")

    ledger = RunLedger(":memory:")
    with ledger:
        attach_anchoring_from_config(ledger, object())
        cfg = FlowTroupeConfig()
        attach_anchoring_from_config(ledger, cfg)
        assert ledger.require_anchored_checkpoint is False
        with pytest.raises(AnchorError, match="backend is none"):
            attach_anchoring_from_config(
                ledger,
                FlowTroupeConfig.model_construct(
                    anchoring=type("A", (), {"backend": "none", "required": True, "directory": None})()
                ),
            )
        with pytest.raises(AnchorBackendNotImplemented, match="not implemented"):
            attach_anchoring_from_config(
                ledger,
                FlowTroupeConfig.model_construct(
                    anchoring=type(
                        "A",
                        (),
                        {"backend": "s3_object_lock", "required": False, "directory": None},
                    )()
                ),
            )
