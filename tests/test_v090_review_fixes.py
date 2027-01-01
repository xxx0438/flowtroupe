# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Regression tests for the v0.9.0 challenge-review findings."""

from __future__ import annotations

import os
import socket
import stat
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from flowtroupe.auth import SigningKey
from flowtroupe.cli import main as cli_main
from flowtroupe.flowchart import build_flow_model, render_svg
from flowtroupe.ledger import RunLedger
from flowtroupe.models import PrincipalKind
from flowtroupe.onboarding import (
    InitError,
    answers_from_mapping,
    load_template,
    run_init,
    safe_under,
    validate_principal_id,
)
from flowtroupe.runtime import (
    ProjectRuntimeError,
    Supervisor,
    format_doctor,
    resolve_project,
    run_doctor,
)
from tests.helpers import register_keys, seeded_ledger


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def _init(path: Path, **extra):
    data = {**load_template("blank"), "project_dir": str(path), "console_port": extra.pop("port", _free_port())}
    data.update(extra)
    answers = answers_from_mapping(data, project_dir=path)
    return run_init(answers, admin_password="CorrectHorseBattery1!")


def test_force_backup_refuses_symlink_and_does_not_clobber(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    _init(proj)
    victim = tmp_path / "victim.txt"
    victim.write_text("ORIGINAL_VICTIM\n", encoding="utf-8")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    planted = proj / f"policy.yaml.bak.{stamp}"
    planted.symlink_to(victim)
    answers = answers_from_mapping(
        {**load_template("blank"), "project_dir": str(proj), "console_port": _free_port()},
        project_dir=proj,
    )
    result = run_init(answers, force=True, admin_password="CorrectHorseBattery1!")
    assert victim.read_text(encoding="utf-8") == "ORIGINAL_VICTIM\n"
    assert planted.is_symlink()
    assert result.backups
    assert all(not Path(item).is_symlink() for item in result.backups)

    keep = tmp_path / "keep"
    keep.mkdir()
    _init(keep)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    existing = keep / f"policy.yaml.bak.{stamp}"
    existing.write_text("KEEP_ME\n", encoding="utf-8")
    answers = answers_from_mapping(
        {**load_template("blank"), "project_dir": str(keep), "console_port": _free_port()},
        project_dir=keep,
    )
    run_init(answers, force=True, admin_password="CorrectHorseBattery1!")
    assert existing.read_text(encoding="utf-8") == "KEEP_ME\n"


def test_force_key_backup_does_not_write_private_key_through_symlink(tmp_path: Path) -> None:
    proj = tmp_path / "keysproj"
    proj.mkdir()
    _init(proj)
    victim = tmp_path / "key-victim.pem"
    victim.write_text("ORIGINAL_KEY_VICTIM\n", encoding="utf-8")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    planted = proj / "keys" / f"human_admin.pem.bak.{stamp}"
    planted.symlink_to(victim)
    answers = answers_from_mapping(
        {**load_template("blank"), "project_dir": str(proj), "console_port": _free_port()},
        project_dir=proj,
    )
    run_init(answers, force=True, admin_password="CorrectHorseBattery1!")
    text = victim.read_text(encoding="utf-8")
    assert text == "ORIGINAL_KEY_VICTIM\n"
    assert "BEGIN PRIVATE KEY" not in text
    pem = proj / "keys" / "human_admin.pem"
    assert stat.S_IMODE(pem.stat().st_mode) == 0o600


def test_keys_dir_created_0700_with_permissive_umask(tmp_path: Path) -> None:
    proj = tmp_path / "umask"
    proj.mkdir()
    old = os.umask(0)
    try:
        _init(proj)
    finally:
        os.umask(old)
    keys = proj / "keys"
    assert stat.S_IMODE(keys.stat().st_mode) == 0o700
    for pem in keys.glob("*.pem"):
        assert stat.S_IMODE(pem.stat().st_mode) == 0o600


def test_safe_under_refuses_symlink_parent(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "handoffs").symlink_to(outside)
    with pytest.raises(InitError, match="symlink"):
        safe_under(root, "handoffs/agent_copy/file.md")


def test_answers_yaml_type_errors_and_reserved_ids(tmp_path: Path) -> None:
    with pytest.raises(InitError, match="list of mappings"):
        answers_from_mapping({"humans": "not-a-list", "project_dir": str(tmp_path)})
    with pytest.raises(InitError, match="must be a mapping"):
        answers_from_mapping(
            {
                "project_dir": str(tmp_path),
                "humans": ["human_admin"],
            }
        )
    with pytest.raises(InitError, match="reserved"):
        validate_principal_id("system_notifier", kind="agent")
    with pytest.raises(InitError, match="capabilities must be a list"):
        answers_from_mapping(
            {
                "project_dir": str(tmp_path),
                "humans": [{"id": "human_admin", "display_name": "Admin", "role": "admin"}],
                "agents": [{"id": "agent_bot", "display_name": "Bot", "capabilities": "draft"}],
            }
        )


def test_doctor_and_up_refuse_symlink_keys_dir(tmp_path: Path) -> None:
    proj = tmp_path / "symkeys"
    proj.mkdir()
    _init(proj)
    real = tmp_path / "moved-keys"
    (proj / "keys").rename(real)
    (proj / "keys").symlink_to(real)
    with pytest.raises(ProjectRuntimeError, match="symlink keys dir"):
        resolve_project(project_dir=str(proj))
    runner = CliRunner()
    doctor = runner.invoke(cli_main, ["doctor", "--project-dir", str(proj)])
    assert doctor.exit_code != 0
    assert "symlink" in doctor.output.lower()


def test_up_preflight_refuses_occupied_console_port(tmp_path: Path) -> None:
    proj = tmp_path / "busy"
    proj.mkdir()
    port = _free_port()
    _init(proj, port=port)
    occupier = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    occupier.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    occupier.bind(("127.0.0.1", port))
    occupier.listen(1)
    try:
        paths = resolve_project(project_dir=str(proj))
        supervisor = Supervisor(paths, components=["console"], restart=True)
        with pytest.raises(ProjectRuntimeError, match="already in use"):
            supervisor.start()
        runner = CliRunner()
        up = runner.invoke(cli_main, ["up", "--project-dir", str(proj), "--only", "console"])
        assert up.exit_code != 0
        assert "already in use" in up.output
    finally:
        occupier.close()


def test_cached_verify_detects_sqlite_tamper_after_warmup() -> None:
    ledger, _, _ = seeded_ledger()
    try:
        assert ledger.verify_chain()[0] is True
        assert ledger.verify_chain()[0] is True
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        ledger.storage.conn.execute("UPDATE events SET payload_json = '{\"tampered\":true}' WHERE seq = 2")
        ledger.storage.conn.commit()
        ok, _, err = ledger.verify_chain()
        assert ok is False
        assert err is not None
    finally:
        ledger.close()

    ledger, _, _ = seeded_ledger()
    try:
        assert ledger.verify_chain()[0] is True
        ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update")
        ledger.storage.conn.execute("UPDATE events SET signature = 'ed25519:AAAA' WHERE seq = 2")
        ledger.storage.conn.commit()
        ok, _, err = ledger.verify_chain()
        assert ok is False
        assert err is not None
    finally:
        ledger.close()

    ledger, _, _ = seeded_ledger()
    try:
        assert ledger.verify_chain()[0] is True
        ledger.storage.conn.execute("UPDATE principals SET name = 'tampered-name'")
        ledger.storage.conn.commit()
        ok, _, err = ledger.verify_chain()
        assert ok is False
        assert "principals table diverges" in (err or "")
    finally:
        ledger.close()


@pytest.mark.skipif(
    not os.environ.get("FLOWTROUPE_TEST_POSTGRES_DSN"),
    reason="Set FLOWTROUPE_TEST_POSTGRES_DSN to run PostgreSQL tamper-cache tests",
)
def test_cached_verify_detects_postgres_tamper_after_warmup() -> None:
    import uuid

    import psycopg

    dsn = os.environ["FLOWTROUPE_TEST_POSTGRES_DSN"]
    schema = "ft_v090_" + uuid.uuid4().hex[:8]
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    scoped = dsn + ("&" if "?" in dsn else "?") + f"options=-csearch_path%3D{schema}"
    try:
        with RunLedger(scoped) as ledger:
            human = SigningKey.generate("human_admin")
            ledger.register_principal(
                principal_id="human_admin",
                name="Admin",
                kind=PrincipalKind.HUMAN,
                actor=human,
            )
            assert ledger.verify_chain()[0] is True
            assert ledger.verify_chain()[0] is True
            ledger.storage.conn.execute("DROP TRIGGER IF EXISTS trg_events_no_mutation ON events")
            ledger.storage.conn.execute(
                "UPDATE events SET payload_json = ? WHERE seq = 1",
                ('{"tampered":true}',),
            )
            ledger.storage.conn.commit()
            ok, _, err = ledger.verify_chain()
            assert ok is False
            assert err is not None

        schema2 = "ft_v090_" + uuid.uuid4().hex[:8]
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(f"CREATE SCHEMA {schema2}")
        scoped2 = dsn + ("&" if "?" in dsn else "?") + f"options=-csearch_path%3D{schema2}"
        with RunLedger(scoped2) as ledger:
            human = SigningKey.generate("human_admin")
            ledger.register_principal(
                principal_id="human_admin",
                name="Admin",
                kind=PrincipalKind.HUMAN,
                actor=human,
            )
            assert ledger.verify_chain()[0] is True
            ledger.storage.conn.execute("UPDATE principals SET name = 'tampered-name'")
            ledger.storage.conn.commit()
            ok, _, err = ledger.verify_chain()
            assert ok is False
            assert err is not None
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA IF EXISTS {schema2} CASCADE")
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")


def test_flowchart_goal_filter_and_svg_escape_after_perf_change(tmp_path: Path) -> None:
    db = tmp_path / "flow.db"
    with RunLedger(str(db)) as ledger:
        keys = register_keys(ledger)
        goal_one = ledger.create_goal(name="Goal One", owner="human_alex", actor=keys["human_alex"])
        goal_two = ledger.create_goal(
            name='Goal Two <script>alert(1)</script>',
            owner="human_alex",
            actor=keys["human_alex"],
        )
        ledger.assign_task(
            goal_id=goal_one.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_lead",
            idempotency_key="g1",
            title='Task <script>alert(1)</script> & "quotes"',
            actor=keys["human_alex"],
        )
        ledger.assign_task(
            goal_id=goal_two.goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="g2",
            title="Other goal task",
            actor=keys["human_alex"],
        )
        model = build_flow_model(ledger, goal_id=goal_one.goal_id, lang="en")
        svg = render_svg(model)
        texts = " ".join(str(step.get("text") or "") for step in model.get("steps") or [])
        assert "Other goal task" not in texts
        assert "<script>alert(1)</script>" not in svg
        assert "&lt;script&gt;" in svg
        full = build_flow_model(ledger, goal_id=None, lang="en")
        full_text = " ".join(str(step.get("text") or "") for step in full.get("steps") or [])
        assert "Other goal task" in full_text


def test_doctor_redacts_dsn_password_and_omits_env_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = tmp_path / "doc"
    proj.mkdir()
    _init(
        proj,
        notifier="smtp",
        smtp_host="smtp.example.invalid",
        smtp_from="notify@example.invalid",
        smtp_username="notify",
        smtp_password_env="FLOWTROUPE_SMTP_PASSWORD",
    )
    monkeypatch.setenv("FLOWTROUPE_SMTP_PASSWORD", "SuperSecretSmtpPassword!")
    report = run_doctor(resolve_project(project_dir=str(proj)), check_ports=False)
    text = format_doctor(report)
    assert "SuperSecretSmtpPassword!" not in text
    paths = resolve_project(
        project_dir=str(proj),
        db="postgresql://flowtroupe:SuperDbPass@127.0.0.1:1/none",
    )
    leaked = format_doctor(run_doctor(paths, check_ports=False))
    assert "SuperDbPass" not in leaked
