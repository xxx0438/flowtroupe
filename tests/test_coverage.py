# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Enforcement coverage model, inventory, reports, migrations, and human-only assertions."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from click.testing import CliRunner

from flowtroupe.cli import main as cli_main
from flowtroupe.coverage import (
    COVERAGE_REPORT_FORMAT,
    COVERAGE_SCHEMA_VERSION,
    CoverageClass,
    CoverageItemKind,
    build_coverage_report,
    classify_item,
    coverage_report_json,
    inventory_names,
    overall_coverage_class,
    parse_coverage_class,
    parse_item_kind,
    render_coverage_html,
    render_coverage_text,
    validate_coverage_report,
)
from flowtroupe.errors import HumanApprovalOnlyError
from flowtroupe.ledger import RunLedger
from tests.helpers import register_keys, seeded_ledger


def test_empty_inventory_report_is_unknown_and_never_universal() -> None:
    with RunLedger(":memory:") as ledger:
        register_keys(ledger)
        report = ledger.build_coverage_report()
        validate_coverage_report(report)
        assert report["format"] == COVERAGE_REPORT_FORMAT
        assert report["schema_version"] == COVERAGE_SCHEMA_VERSION
        assert report["overall_class"] == CoverageClass.UNKNOWN.value
        assert report["inventory_empty"] is True
        assert report["universal_enforcement"] is False
        assert report["visibility_limits"]
        assert any("socket" in item.lower() or "unwrapped" in item.lower() for item in report["visibility_limits"])
        text = render_coverage_text(report)
        html = render_coverage_html(report)
        assert "universal_enforcement: false" in text
        assert "Visibility limits" in html
        assert "unknown" in text


def test_schema_round_trip_and_reject_universal_claim() -> None:
    report = build_coverage_report(
        generated_at="2027-01-01T00:00:00+00:00",
        inventory=[],
        findings=[],
    )
    encoded = json.loads(json.dumps(report))
    validate_coverage_report(encoded)
    encoded["universal_enforcement"] = True
    with pytest.raises(ValueError, match="universal_enforcement"):
        validate_coverage_report(encoded)
    encoded["universal_enforcement"] = False
    encoded["overall_class"] = "fully_governed"
    with pytest.raises(ValueError, match="empty inventory"):
        validate_coverage_report(encoded)


def test_coverage_aliases_classification_and_invalid_reports() -> None:
    assert parse_coverage_class(CoverageClass.UNKNOWN) is CoverageClass.UNKNOWN
    assert parse_coverage_class("partial") is CoverageClass.PARTIALLY_GOVERNED
    assert parse_item_kind(CoverageItemKind.TOOL) is CoverageItemKind.TOOL
    assert parse_item_kind("execution_path") is CoverageItemKind.EXTERNAL_PATH
    assert classify_item({"coverage_class": "not-a-class"}) == "unknown"
    assert classify_item(
        {
            "coverage_class": "fully_governed",
            "wrap_declared": True,
            "execute_path_declared": False,
            "egress_enforced": True,
        }
    ) == "unknown"
    assert classify_item({"coverage_class": "partially_governed", "wrap_declared": False}) == "unknown"
    assert (
        overall_coverage_class(
            [
                {
                    "coverage_class": "fully_governed",
                    "wrap_declared": True,
                    "execute_path_declared": True,
                    "egress_enforced": True,
                }
            ],
            findings=[{"kind": "uninventoried_runtime_tool", "name": "x", "detail": "seen"}],
        )
        == "partially_governed"
    )
    report = build_coverage_report(
        generated_at="2027-01-01T00:00:00+00:00",
        inventory=[
            {
                "item_id": "cov_1",
                "kind": "tool",
                "name": "send_email",
                "coverage_class": "partially_governed",
                "wrap_declared": True,
                "execute_path_declared": True,
                "egress_enforced": False,
                "known_ungoverned": False,
            }
        ],
        findings=[{"kind": "helper_without_claim", "name": "send_email", "detail": "no claim"}],
    )
    text = render_coverage_text(report)
    html = render_coverage_html(report)
    assert "helper_without_claim" in text
    assert "helper_without_claim" in html
    assert "flowtroupe-coverage-v1" in coverage_report_json(report)
    assert inventory_names(report["inventory"], kind="tool") == {"send_email"}
    with pytest.raises(ValueError, match="must be an object"):
        validate_coverage_report([])  # type: ignore[arg-type]
    bad = dict(report)
    bad["format"] = "other"
    with pytest.raises(ValueError, match="format"):
        validate_coverage_report(bad)
    bad = dict(report)
    bad["schema_version"] = 99
    with pytest.raises(ValueError, match="schema_version"):
        validate_coverage_report(bad)
    bad = dict(report)
    bad["overall_class"] = "nope"
    with pytest.raises(ValueError, match="overall_class"):
        validate_coverage_report(bad)
    bad = dict(report)
    bad["visibility_limits"] = []
    with pytest.raises(ValueError, match="visibility_limits"):
        validate_coverage_report(bad)
    bad = dict(report)
    bad["inventory"] = "nope"
    with pytest.raises(ValueError, match="inventory and findings"):
        validate_coverage_report(bad)
    bad = dict(report)
    bad["counts"] = []
    with pytest.raises(ValueError, match="counts must be an object"):
        validate_coverage_report(bad)
    bad = dict(report)
    bad["counts"] = {name: -1 for name in ("fully_governed", "partially_governed", "ungoverned", "unknown")}
    with pytest.raises(ValueError, match="non-negative"):
        validate_coverage_report(bad)
    bad = dict(report)
    bad["inventory"] = ["row"]
    with pytest.raises(ValueError, match="inventory rows"):
        validate_coverage_report(bad)
    bad = dict(report)
    bad["inventory"] = [dict(report["inventory"][0], kind="planet")]
    with pytest.raises(ValueError, match="invalid inventory kind"):
        validate_coverage_report(bad)
    bad = dict(report)
    bad["findings"] = ["x"]
    with pytest.raises(ValueError, match="findings must be objects"):
        validate_coverage_report(bad)
    bad = dict(report)
    bad["findings"] = [{"kind": "", "name": ""}]
    with pytest.raises(ValueError, match="findings require"):
        validate_coverage_report(bad)
    missing = dict(report)
    del missing["notes"]
    # notes is optional; dropping a required field fails.
    del missing["counts"]
    with pytest.raises(ValueError, match="missing fields"):
        validate_coverage_report(missing)


def test_human_registers_inventory_agent_cannot_assert_or_self_cover() -> None:
    ledger, _task_id, keys = seeded_ledger()
    try:
        item = ledger.register_coverage_item(
            kind="tool",
            name="send_email",
            actor=keys["human_alex"],
            wrap_declared=True,
            execute_path_declared=True,
        )
        assert item["coverage_class"] == "unknown"
        listed = ledger.list_coverage_inventory()
        assert listed[0]["name"] == "send_email"
        with pytest.raises(HumanApprovalOnlyError):
            ledger.register_coverage_item(
                kind="tool", name="wire_transfer", actor=keys["agent_mail"]
            )
        with pytest.raises(HumanApprovalOnlyError):
            ledger.assert_coverage_class(
                item_id=item["item_id"],
                coverage_class="fully_governed",
                actor=keys["agent_mail"],
                wrap_declared=True,
                execute_path_declared=True,
                egress_enforced=True,
            )
        with pytest.raises(ValueError, match="fully_governed requires"):
            ledger.assert_coverage_class(
                item_id=item["item_id"],
                coverage_class="fully_governed",
                actor=keys["human_alex"],
            )
        partial = ledger.assert_coverage_class(
            item_id=item["item_id"],
            coverage_class="partially_governed",
            actor=keys["human_alex"],
        )
        assert partial["coverage_class"] == "partially_governed"
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()


def test_known_ungoverned_and_mixed_classes_in_report() -> None:
    ledger, _task_id, keys = seeded_ledger()
    try:
        wrapped = ledger.register_coverage_item(
            kind="tool",
            name="send_email",
            actor=keys["human_alex"],
            wrap_declared=True,
            execute_path_declared=True,
        )
        ledger.assert_coverage_class(
            item_id=wrapped["item_id"],
            coverage_class="partially_governed",
            actor=keys["human_alex"],
        )
        ledger.register_coverage_item(
            kind="external_path",
            name="requests.post",
            actor=keys["human_alex"],
            known_ungoverned=True,
        )
        unknown = ledger.register_coverage_item(
            kind="runtime",
            name="research-runtime",
            actor=keys["human_alex"],
        )
        assert unknown["coverage_class"] == "unknown"
        full = ledger.register_coverage_item(
            kind="connector",
            name="smtp-helper",
            actor=keys["human_alex"],
            wrap_declared=True,
            execute_path_declared=True,
            egress_enforced=True,
        )
        ledger.assert_coverage_class(
            item_id=full["item_id"],
            coverage_class="fully_governed",
            actor=keys["human_alex"],
        )
        report = ledger.build_coverage_report()
        classes = {row["coverage_class"] for row in report["inventory"]}
        assert classes == {
            "fully_governed",
            "partially_governed",
            "ungoverned",
            "unknown",
        }
        assert report["overall_class"] == "unknown"
        unwrapped = next(row for row in report["inventory"] if row["name"] == "requests.post")
        assert unwrapped["coverage_class"] == "ungoverned"
        assert unwrapped["coverage_class"] != "fully_governed"
    finally:
        ledger.close()


def test_adapter_auto_report_does_not_mark_covered_and_survives_restart(tmp_path: Path) -> None:
    db = str(tmp_path / "coverage.db")
    ledger, _task_id, keys = seeded_ledger(db=db)
    try:
        reported = ledger.report_adapter_coverage(
            adapter_name="langchain",
            tool_names=["send_email", "lookup"],
            actor=keys["agent_mail"],
        )
        assert reported
        assert all(row["coverage_class"] == "unknown" for row in reported)
        with pytest.raises(HumanApprovalOnlyError):
            ledger.assert_coverage_class(
                item_id=reported[0]["item_id"],
                coverage_class="fully_governed",
                actor=keys["agent_mail"],
            )
    finally:
        ledger.close()
    with RunLedger(db) as reopened:
        names = {row["name"] for row in reopened.list_coverage_inventory()}
        assert "langchain" in names
        assert "send_email" in names
        assert reopened.build_coverage_report()["overall_class"] == "unknown"
        assert reopened.verify_chain()[0] is True


def test_runtime_tool_missing_from_human_inventory_is_detected() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        ledger.register_coverage_item(
            kind="tool",
            name="send_email",
            actor=keys["human_alex"],
            wrap_declared=True,
        )
        finding = ledger.observe_execution_attempt(
            name="wire_transfer",
            actor=keys["agent_mail"],
            adapter="langchain",
        )
        assert finding is not None
        assert finding["kind"] == "uninventoried_runtime_tool"
        report = ledger.build_coverage_report()
        assert report["findings"]
        helper = ledger.observe_execution_attempt(
            name="send_email",
            actor=keys["agent_mail"],
            claimed=False,
        )
        assert helper is not None
        assert helper["kind"] == "helper_without_claim"
        assert ledger.verify_chain()[0] is True
        _ = task_id
    finally:
        ledger.close()


def test_cli_coverage_register_list_and_report(tmp_path: Path) -> None:
    db = str(tmp_path / "cli-coverage.db")
    ledger, _task_id, keys = seeded_ledger(db=db)
    key_path = tmp_path / "human.pem"
    keys["human_alex"].save(key_path)
    agent_path = tmp_path / "agent.pem"
    keys["agent_mail"].save(agent_path)
    ledger.close()
    runner = CliRunner()
    empty = runner.invoke(cli_main, ["--db", db, "coverage", "report", "--format", "json"])
    assert empty.exit_code == 0, empty.output
    payload = json.loads(empty.output)
    assert payload["overall_class"] == "unknown"
    registered = runner.invoke(
        cli_main,
        [
            "--db",
            db,
            "coverage",
            "register",
            "--kind",
            "tool",
            "--name",
            "send_email",
            "--wrap",
            "--execute-path",
            "--principal-id",
            "human_alex",
            "--key-file",
            str(key_path),
        ],
    )
    assert registered.exit_code == 0, registered.output
    listed = runner.invoke(cli_main, ["--db", db, "coverage", "list"])
    assert listed.exit_code == 0, listed.output
    assert "send_email" in listed.output
    text = runner.invoke(cli_main, ["--db", db, "coverage", "report", "--format", "text"])
    assert text.exit_code == 0, text.output
    assert "visibility" in text.output.lower() or "Visibility" in text.output
    html = runner.invoke(cli_main, ["--db", db, "coverage", "report", "--format", "html"])
    assert html.exit_code == 0, html.output
    assert "universal enforcement" in html.output.lower() or "Universal enforcement" in html.output
    agent_reg = runner.invoke(
        cli_main,
        [
            "--db",
            db,
            "coverage",
            "register",
            "--kind",
            "tool",
            "--name",
            "exfiltrate",
            "--principal-id",
            "agent_mail",
            "--key-file",
            str(agent_path),
        ],
    )
    assert agent_reg.exit_code != 0
    item_id = json.loads(registered.output)["item_id"]
    asserted = runner.invoke(
        cli_main,
        [
            "--db",
            db,
            "coverage",
            "assert",
            "--item-id",
            item_id,
            "--class",
            "partially_governed",
            "--principal-id",
            "human_alex",
            "--key-file",
            str(key_path),
        ],
    )
    assert asserted.exit_code == 0, asserted.output
    assert "partially_governed" in asserted.output
    out_path = tmp_path / "coverage.json"
    written = runner.invoke(
        cli_main,
        ["--db", db, "coverage", "report", "--format", "json", "--out", str(out_path)],
    )
    assert written.exit_code == 0, written.output
    assert json.loads(out_path.read_text(encoding="utf-8"))["universal_enforcement"] is False
    refused = runner.invoke(
        cli_main,
        [
            "--db",
            db,
            "coverage",
            "assert",
            "--item-id",
            item_id,
            "--class",
            "fully_governed",
            "--principal-id",
            "human_alex",
            "--key-file",
            str(key_path),
        ],
    )
    assert refused.exit_code != 0


def test_legacy_database_without_coverage_tables_is_migrated(tmp_path: Path) -> None:
    db = str(tmp_path / "legacy-coverage.db")
    conn = sqlite3.connect(db)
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
    with RunLedger(db) as ledger:
        tables = {
            r["name"]
            for r in ledger.storage.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert "coverage_inventory" in tables
        assert "coverage_observations" in tables
        report = ledger.build_coverage_report()
        assert report["overall_class"] == "unknown"


def test_coverage_table_tamper_fails_verify() -> None:
    ledger, _task_id, keys = seeded_ledger()
    try:
        item = ledger.register_coverage_item(
            kind="tool", name="send_email", actor=keys["human_alex"], wrap_declared=True
        )
        ledger.storage.conn.execute(
            "UPDATE coverage_inventory SET coverage_class = 'fully_governed' WHERE item_id = ?",
            (item["item_id"],),
        )
        ledger.storage.conn.commit()
        ok, _n, err = ledger.verify_chain()
        assert ok is False
        assert err and "coverage_inventory" in err
    finally:
        ledger.close()


@pytest.mark.skipif(
    not __import__("os").environ.get("FLOWTROUPE_TEST_POSTGRES_DSN"),
    reason="FLOWTROUPE_TEST_POSTGRES_DSN not set",
)
def test_postgres_coverage_inventory_round_trip() -> None:
    import os
    import uuid

    import psycopg

    dsn = os.environ["FLOWTROUPE_TEST_POSTGRES_DSN"]
    schema = "ft_cov_" + uuid.uuid4().hex[:8]
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    schema_db = dsn + ("&" if "?" in dsn else "?") + f"options=-csearch_path%3D{schema}"
    with RunLedger(schema_db) as ledger:
        keys = register_keys(ledger)
        name = "pg-tool-" + uuid.uuid4().hex[:8]
        item = ledger.register_coverage_item(
            kind="tool",
            name=name,
            actor=keys["human_alex"],
            wrap_declared=True,
            execute_path_declared=True,
        )
        ledger.assert_coverage_class(
            item_id=item["item_id"],
            coverage_class="partially_governed",
            actor=keys["human_alex"],
        )
        report = ledger.build_coverage_report()
        assert any(row["name"] == name for row in report["inventory"])
        assert ledger.verify_chain()[0] is True


@pytest.mark.skipif(
    not __import__("os").environ.get("FLOWTROUPE_TEST_POSTGRES_DSN"),
    reason="FLOWTROUPE_TEST_POSTGRES_DSN not set",
)
def test_postgres_legacy_database_without_coverage_tables_is_migrated() -> None:
    import os
    import uuid

    import psycopg

    dsn = os.environ["FLOWTROUPE_TEST_POSTGRES_DSN"]
    schema = "ft_cov_mig_" + uuid.uuid4().hex[:8]
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    schema_db = dsn + ("&" if "?" in dsn else "?") + f"options=-csearch_path%3D{schema}"
    with RunLedger(schema_db) as ledger:
        register_keys(ledger)
        ledger.storage.conn.execute("DROP TABLE IF EXISTS coverage_observations")
        ledger.storage.conn.execute("DROP TABLE IF EXISTS coverage_inventory")
        ledger.storage.conn.commit()
    with RunLedger(schema_db) as reopened:
        tables = {
            r["table_name"]
            for r in reopened.storage.conn.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()"
            ).fetchall()
        }
        assert "coverage_inventory" in tables
        assert "coverage_observations" in tables
        report = reopened.build_coverage_report()
        assert report["overall_class"] == "unknown"
        assert reopened.verify_chain()[0] is True


def test_console_and_admin_mcp_coverage_report_fail_closed_on_tamper() -> None:
    import json
    import threading
    import urllib.error
    import urllib.request

    from flowtroupe.mcp_server import AdminMCPServer
    from flowtroupe.ui import build_ui_server

    ledger, _task_id, keys = seeded_ledger()
    try:
        item = ledger.register_coverage_item(
            kind="tool", name="send_email", actor=keys["human_alex"], wrap_declared=True
        )
        admin = AdminMCPServer(ledger, keys["human_alex"])
        listed = admin._dispatch_tool("admin_list_coverage", {}, {})
        assert listed["inventory"][0]["name"] == "send_email"
        report = admin._dispatch_tool("admin_coverage_report", {}, {})
        assert report["universal_enforcement"] is False
        assert report["visibility_limits"]
        registered = admin._dispatch_tool(
            "admin_register_coverage_item",
            {"kind": "external_path", "name": "requests.post", "known_ungoverned": True},
            {},
        )
        assert registered["item"]["coverage_class"] == "ungoverned"
        asserted = admin._dispatch_tool(
            "admin_assert_coverage",
            {
                "item_id": item["item_id"],
                "coverage_class": "partially_governed",
            },
            {},
        )
        assert asserted["item"]["coverage_class"] == "partially_governed"

        server = build_ui_server(
            ledger, host="127.0.0.1", port=0, signer=keys["human_alex"], token="cov-tok"
        )
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        headers = {"Authorization": "Bearer cov-tok"}
        try:
            req = urllib.request.Request(f"{base}/coverage", headers=headers)
            with urllib.request.urlopen(req, timeout=5) as resp:
                html = resp.read().decode("utf-8")
            assert 'data-view="coverage"' in html
            req = urllib.request.Request(f"{base}/api/coverage", headers=headers)
            with urllib.request.urlopen(req, timeout=5) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            req = urllib.request.Request(f"{base}/api/coverage?format=html", headers=headers)
            with urllib.request.urlopen(req, timeout=5) as resp:
                html_report = resp.read().decode("utf-8")
            assert "Visibility limits" in html_report
            req = urllib.request.Request(f"{base}/api/coverage?format=text", headers=headers)
            with urllib.request.urlopen(req, timeout=5) as resp:
                text_report = resp.read().decode("utf-8")
            assert "universal_enforcement: false" in text_report
            assert payload["overall_class"] in {
                "fully_governed",
                "partially_governed",
                "ungoverned",
                "unknown",
            }
            assert payload["universal_enforcement"] is False
            assert payload["visibility_limits"]
            ledger.storage.conn.execute(
                "UPDATE coverage_inventory SET coverage_class = 'fully_governed' WHERE item_id = ?",
                (item["item_id"],),
            )
            ledger.storage.conn.commit()
            req = urllib.request.Request(f"{base}/api/coverage", headers=headers)
            try:
                urllib.request.urlopen(req, timeout=5)
                raise AssertionError("tampered coverage report must fail closed")
            except urllib.error.HTTPError as exc:
                assert exc.code == 409
            with pytest.raises(Exception):
                admin._dispatch_tool("admin_coverage_report", {}, {})
            with pytest.raises(Exception):
                admin._dispatch_tool("admin_list_coverage", {}, {})
        finally:
            server.shutdown()
            server.server_close()
    finally:
        ledger.close()


def test_empty_human_inventory_still_records_uninventoried_runtime_tool() -> None:
    ledger, _task_id, keys = seeded_ledger()
    try:
        finding = ledger.observe_execution_attempt(
            name="wire_transfer",
            actor=keys["agent_mail"],
            adapter="langchain",
        )
        assert finding is not None
        assert finding["kind"] == "uninventoried_runtime_tool"
        report = ledger.build_coverage_report()
        assert report["findings"]
        assert report["universal_enforcement"] is False
    finally:
        ledger.close()


def test_cli_coverage_list_fails_closed_after_tamper(tmp_path: Path) -> None:
    db = str(tmp_path / "cli-coverage-tamper.db")
    ledger, _task_id, keys = seeded_ledger(db=db)
    try:
        item = ledger.register_coverage_item(
            kind="tool", name="send_email", actor=keys["human_alex"], wrap_declared=True
        )
        ledger.storage.conn.execute(
            "UPDATE coverage_inventory SET coverage_class = 'fully_governed' WHERE item_id = ?",
            (item["item_id"],),
        )
        ledger.storage.conn.commit()
    finally:
        ledger.close()
    listed = CliRunner().invoke(cli_main, ["--db", db, "coverage", "list"])
    assert listed.exit_code != 0
    assert "fail closed" in listed.output
    assert "fully_governed" not in listed.output
