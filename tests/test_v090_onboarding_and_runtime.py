# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for v0.9.0 init wizard, supervised up, doctor/status, and chain-verify cache."""

from __future__ import annotations

import os
import socket
import stat
import threading
import time
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from flowtroupe.cli import main as cli_main
from flowtroupe.flowchart import build_flow_model, render_svg
from flowtroupe.ledger import RunLedger
from flowtroupe.onboarding import (
    InitError,
    answers_from_mapping,
    collect_interactive_answers,
    format_next_steps,
    key_mode_ok,
    load_answers_file,
    load_template,
    merge_template_and_overrides,
    resolve_project_dir,
    run_init,
    safe_under,
    validate_env_name,
    validate_principal_id,
)
from flowtroupe.runtime import (
    ProjectRuntimeError,
    Supervisor,
    format_doctor,
    parse_component_list,
    resolve_project,
    run_doctor,
    selected_components,
)
from tests.helpers import seeded_ledger
from tests.test_v060_flowchart import _large_batch_ledger

ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def test_init_noninteractive_blank_writes_safe_project(tmp_path: Path) -> None:
    port = _free_port()
    answers = answers_from_mapping(
        {
            **load_template("blank"),
            "project_dir": str(tmp_path),
            "console_port": port,
        },
        project_dir=tmp_path,
    )
    result = run_init(answers, admin_password="CorrectHorseBattery1!")
    assert result.admin_username == "admin"
    assert (tmp_path / "policy.yaml").is_file()
    assert (tmp_path / "flowtroupe.yaml").is_file()
    assert (tmp_path / ".env.example").is_file()
    env_text = (tmp_path / ".env.example").read_text(encoding="utf-8")
    assert "FLOWTROUPE_CONFIG=" in env_text
    assert "CorrectHorseBattery1!" not in env_text
    cfg = yaml.safe_load((tmp_path / "flowtroupe.yaml").read_text(encoding="utf-8"))
    dumped = yaml.safe_dump(cfg)
    assert "CorrectHorseBattery1!" not in dumped
    assert "password:" not in dumped
    keys_dir = tmp_path / "keys"
    assert stat.S_IMODE(keys_dir.stat().st_mode) == 0o700
    pem = keys_dir / "human_admin.pem"
    assert pem.is_file()
    assert stat.S_IMODE(pem.stat().st_mode) == 0o600
    with RunLedger(str(tmp_path / "flowtroupe.db")) as ledger:
        assert ledger.get_principal("human_admin") is not None
        ok, _, err = ledger.verify_chain()
        assert ok, err
        events = " ".join(str(e.payload) for e in ledger.list_events())
        assert "CorrectHorseBattery1!" not in events
    # Password is not written anywhere in the project tree.
    for path in tmp_path.rglob("*"):
        if path.is_file() and path.suffix != ".pem":
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert "CorrectHorseBattery1!" not in text


def test_init_refuses_overwrite_unless_force_with_backups(tmp_path: Path) -> None:
    answers = answers_from_mapping(
        {**load_template("support"), "project_dir": str(tmp_path), "console_port": _free_port()},
        project_dir=tmp_path,
    )
    run_init(answers, admin_password="CorrectHorseBattery1!")
    with pytest.raises(InitError, match="already initialized"):
        run_init(answers, admin_password="CorrectHorseBattery1!")
    result = run_init(answers, force=True, admin_password="CorrectHorseBattery1!")
    assert result.backups
    assert any(item.endswith(".bak." + item.split(".bak.")[-1]) or ".bak." in item for item in result.backups)


def test_init_rejects_path_escape_and_bad_ids(tmp_path: Path) -> None:
    with pytest.raises(InitError):
        validate_principal_id("../etc/passwd", kind="agent")
    with pytest.raises(InitError):
        safe_under(tmp_path, "../outside")
    link = tmp_path / "linkdir"
    real = tmp_path / "real"
    real.mkdir()
    link.symlink_to(real)
    with pytest.raises(InitError, match="symlink"):
        resolve_project_dir(link)


def test_cli_init_marketing_template_and_answers(tmp_path: Path) -> None:
    runner = CliRunner()
    port = _free_port()
    answers = tmp_path / "answers.yaml"
    answers.write_text(
        yaml.safe_dump(
            {
                "project_dir": str(tmp_path / "proj"),
                "console_port": port,
                "notifier": "stdout",
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "proj").mkdir()
    res = runner.invoke(
        cli_main,
        [
            "init",
            "--non-interactive",
            "--template",
            "marketing-team",
            "--answers",
            str(answers),
            "--project-dir",
            str(tmp_path / "proj"),
            "--generate-admin-password",
        ],
    )
    assert res.exit_code == 0, res.output
    cfg_text = (tmp_path / "proj" / "flowtroupe.yaml").read_text(encoding="utf-8")
    assert "human_riley" in cfg_text
    policy = yaml.safe_load((tmp_path / "proj" / "policy.yaml").read_text(encoding="utf-8"))
    assert "human_riley" in policy["allowed_approvers"]
    assert (tmp_path / "proj" / "handoffs" / "agent_copy" / "linkedin-draft.md").is_file()
    assert "shown once" in res.output
    # Generated password must not land in config.
    assert "password:" not in cfg_text


def test_cli_init_requires_noninteractive_without_tty(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(cli_main, ["init", "--project-dir", str(tmp_path)])
    assert res.exit_code != 0
    assert "non-interactive" in res.output or "TTY" in res.output


def test_doctor_status_and_up_lifecycle(tmp_path: Path) -> None:
    port = _free_port()
    report_port = _free_port()
    answers = answers_from_mapping(
        {
            **load_template("research"),
            "project_dir": str(tmp_path),
            "console_port": port,
        },
        project_dir=tmp_path,
    )
    run_init(answers, admin_password="CorrectHorseBattery1!")
    cfg_path = tmp_path / "flowtroupe.yaml"
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    cfg["agent_report"]["port"] = report_port
    cfg_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")

    paths = resolve_project(project_dir=str(tmp_path))
    report = run_doctor(paths)
    text = format_doctor(report)
    assert "FLOWTROUPE_SMTP_PASSWORD" not in text or "missing" in text or report.ok
    assert "CorrectHorseBattery1!" not in text
    assert report.ok, text

    runner = CliRunner()
    status = runner.invoke(cli_main, ["status", "--project-dir", str(tmp_path)])
    assert status.exit_code == 0, status.output
    doctor = runner.invoke(cli_main, ["doctor", "--project-dir", str(tmp_path)])
    assert doctor.exit_code == 0, doctor.output

    supervisor = Supervisor(paths, components=["console", "notifier", "handoffs", "report"], restart=False)
    supervisor.start()
    deadline = time.time() + 8
    up = False
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                up = True
                break
        except OSError:
            time.sleep(0.1)
    assert up, "console did not start"
    supervisor.shutdown()

    busy = run_doctor(paths)
    # After shutdown ports should be free again.
    assert busy.ok, format_doctor(busy)


def test_selected_components_only_and_skip() -> None:
    assert selected_components("console,report", None) == ["console", "report"]
    assert selected_components(None, "notifier") == ["console", "handoffs", "report"]
    with pytest.raises(ProjectRuntimeError):
        selected_components("nope", None)
    with pytest.raises(ProjectRuntimeError):
        selected_components("console", "console")


def test_verify_cache_still_detects_tamper_and_large_flowchart_is_fast() -> None:
    ledger, _, _ = seeded_ledger()
    try:
        assert ledger.verify_chain()[0] is True
        assert ledger.verify_chain()[0] is True
        ledger.storage.conn.execute("DROP TRIGGER trg_events_no_update")
        ledger.storage.conn.execute("UPDATE events SET goal_id = 'tampered' WHERE seq = 2")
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
        assert err is not None
    finally:
        ledger.close()

    t0 = time.perf_counter()
    for n_tasks, min_events in ((110, 300), (340, 900)):
        big, goal_id = _large_batch_ledger(n_tasks)
        try:
            assert len(big.list_events()) >= min_events
            model = build_flow_model(big, goal_id=goal_id, lang="en")
            svg = render_svg(model)
            assert model["summarized"] is True
            assert "PHASE" in svg
        finally:
            big.close()
    elapsed = time.perf_counter() - t0
    assert elapsed < 10.0, f"large flowchart runs took {elapsed:.2f}s"


def test_readme_quickstart_and_version_090() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "mcp-name: io.github.xxx0438/flowtroupe" in readme
    assert "flowtroupe init" in readme
    assert "flowtroupe up" in readme
    zh = readme.split("中文说明", 1)[1]
    assert "flowtroupe init" in zh
    assert "flowtroupe up" in zh
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [0.9.0]" in changelog
    from flowtroupe import __version__

    assert __version__ == "0.9.0"


def test_init_smtp_and_webhook_store_env_names_only(tmp_path: Path) -> None:
    smtp_dir = tmp_path / "smtp"
    smtp_dir.mkdir()
    answers = answers_from_mapping(
        {
            **load_template("blank"),
            "project_dir": str(smtp_dir),
            "console_port": _free_port(),
            "notifier": "smtp",
            "smtp_host": "smtp.example.invalid",
            "smtp_from": "notify@example.invalid",
            "smtp_username": "notify",
            "smtp_password_env": "FLOWTROUPE_SMTP_PASSWORD",
        },
        project_dir=smtp_dir,
    )
    result = run_init(answers, admin_password="CorrectHorseBattery1!")
    cfg_text = (smtp_dir / "flowtroupe.yaml").read_text(encoding="utf-8")
    env_text = (smtp_dir / ".env.example").read_text(encoding="utf-8")
    assert "FLOWTROUPE_SMTP_PASSWORD" in cfg_text
    assert "FLOWTROUPE_SMTP_PASSWORD=" in env_text
    assert "super-secret-smtp" not in cfg_text
    assert "password:" not in cfg_text
    assert "FLOWTROUPE_SMTP_PASSWORD" in result.env_names
    paths = resolve_project(project_dir=str(smtp_dir))
    report = run_doctor(paths)
    text = format_doctor(report)
    assert "FLOWTROUPE_SMTP_PASSWORD" in text
    assert "super-secret-smtp" not in text
    assert report.ok is False

    hook_dir = tmp_path / "hook"
    hook_dir.mkdir()
    hook_answers = answers_from_mapping(
        {
            **load_template("blank"),
            "project_dir": str(hook_dir),
            "console_port": _free_port(),
            "notifier": "webhook",
            "webhook_url": "http://127.0.0.1:8799/flowtroupe-approvals",
            "webhook_secret_env": "FLOWTROUPE_WEBHOOK_SECRET",
        },
        project_dir=hook_dir,
    )
    run_init(hook_answers, admin_password="CorrectHorseBattery1!")
    hook_cfg = (hook_dir / "flowtroupe.yaml").read_text(encoding="utf-8")
    assert "FLOWTROUPE_WEBHOOK_SECRET" in hook_cfg
    assert "hmac-secret-value" not in hook_cfg


def test_cli_init_flags_answers_project_dir_and_password_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    answers = tmp_path / "answers.yaml"
    answers.write_text(
        yaml.safe_dump(
            {
                "project_dir": str(tmp_path / "from-answers"),
                "team_name": "Answers Team",
                "console_port": _free_port(),
                "humans": [
                    {
                        "id": "human_lead",
                        "display_name": "Lead",
                        "email": "lead@example.invalid",
                        "role": "admin",
                    }
                ],
                "agents": [{"id": "agent_bot", "display_name": "Bot", "capabilities": ["draft"]}],
            }
        ),
        encoding="utf-8",
    )
    res = runner.invoke(
        cli_main,
        ["init", "--answers", str(answers), "--non-interactive", "--generate-admin-password"],
    )
    assert res.exit_code == 0, res.output
    assert (tmp_path / "from-answers" / "flowtroupe.yaml").is_file()
    assert "shown once" in res.output

    flag_dir = tmp_path / "flags"
    monkeypatch.setenv("FT_ADMIN_PW", "CorrectHorseBattery1!")
    flagged = runner.invoke(
        cli_main,
        [
            "init",
            "--non-interactive",
            "--project-dir",
            str(flag_dir),
            "--team-name",
            "Flag Team",
            "--human",
            "human_pat:Pat Lee:pat@example.invalid:admin",
            "--agent",
            "agent_writer:Writer:draft,research",
            "--outbound",
            "email,publish,custom",
            "--console-port",
            str(_free_port()),
            "--admin-password-env",
            "FT_ADMIN_PW",
        ],
    )
    assert flagged.exit_code == 0, flagged.output
    cfg = yaml.safe_load((flag_dir / "flowtroupe.yaml").read_text(encoding="utf-8"))
    assert cfg["team_name"] == "Flag Team"
    policy = yaml.safe_load((flag_dir / "policy.yaml").read_text(encoding="utf-8"))
    assert "human_pat" in policy["allowed_approvers"]
    perms = yaml.safe_load((flag_dir / "permissions.yaml").read_text(encoding="utf-8"))
    actions = {g["action"] for g in perms["grants"]}
    assert "other:draft" in actions
    assert "email" not in actions


def test_interactive_collector_and_validation_errors(tmp_path: Path) -> None:
    prompts = {
        "Project directory": str(tmp_path),
        "Team name": "Interactive Team",
        "Human 1 id": "human_ivy",
        "Display name for human_ivy": "Ivy",
        "Email for human_ivy": "ivy@example.invalid",
        "Role for human_ivy": "admin",
        "Human 2 id": "-",
        "Agent 1 id": "agent_notes",
        "Capabilities for agent_notes": "research",
        "Display name for agent_notes": "Notes",
        "Agent 2 id": "",
        "Outbound actions that need approval (email,x,publish,custom)": "publish",
        "Notifier (stdout/smtp/webhook)": "stdout",
        "Handoff directory": "./handoffs",
        "Console port": "8765",
    }

    def prompt_fn(label: str, default: Optional[str] = None) -> str:
        return prompts.get(label, default or "")

    answers = collect_interactive_answers(
        template="blank",
        project_dir=str(tmp_path),
        prompt_fn=prompt_fn,
        stdout=__import__("io").StringIO(),
    )
    assert answers.team_name == "Interactive Team"
    assert answers.humans[0].id == "human_ivy"
    assert answers.agents[0].capabilities == ["research"]

    with pytest.raises(InitError, match="Unknown template"):
        load_template("nope")
    with pytest.raises(InitError, match="invalid"):
        validate_env_name("not a name")
    with pytest.raises(InitError, match="At least one human"):
        answers_from_mapping({"humans": [], "project_dir": str(tmp_path)})
    with pytest.raises(InitError, match="Unsupported human role"):
        answers_from_mapping(
            {
                "project_dir": str(tmp_path),
                "humans": [{"id": "human_a", "display_name": "A", "role": "root"}],
            }
        )
    with pytest.raises(InitError, match="unique"):
        answers_from_mapping(
            {
                "project_dir": str(tmp_path),
                "humans": [{"id": "human_a", "display_name": "A", "role": "admin"}],
                "agents": [{"id": "human_a", "display_name": "A", "capabilities": []}],
            }
        )
    with pytest.raises(InitError, match="notifier"):
        answers_from_mapping(
            {
                "project_dir": str(tmp_path),
                "humans": [{"id": "human_a", "display_name": "A", "role": "admin"}],
                "notifier": "carrier-pigeon",
            }
        )
    with pytest.raises(InitError, match="console_port"):
        answers_from_mapping(
            {
                "project_dir": str(tmp_path),
                "humans": [{"id": "human_a", "display_name": "A", "role": "admin"}],
                "console_port": 99999,
            }
        )
    bad_answers = tmp_path / "bad.yaml"
    bad_answers.write_text("- just a list\n", encoding="utf-8")
    with pytest.raises(InitError, match="mapping"):
        load_answers_file(bad_answers)
    link = tmp_path / "answers-link.yaml"
    link.symlink_to(bad_answers)
    with pytest.raises(InitError, match="symlink"):
        load_answers_file(link)
    merged = merge_template_and_overrides("blank", {"team_name": "Merged", "notifier": None})
    assert merged["team_name"] == "Merged"

    file_path = tmp_path / "not-a-dir"
    file_path.write_text("x", encoding="utf-8")
    with pytest.raises(InitError, match="not a directory"):
        resolve_project_dir(file_path)

    answers_ok = answers_from_mapping(
        {**load_template("blank"), "project_dir": str(tmp_path / "escape"), "db_path": "../outside.db"},
        project_dir=tmp_path / "escape",
    )
    (tmp_path / "escape").mkdir()
    with pytest.raises(InitError, match="escapes"):
        run_init(answers_ok, admin_password="CorrectHorseBattery1!")


def test_generated_password_shown_once_and_key_mode(tmp_path: Path) -> None:
    answers = answers_from_mapping(
        {**load_template("support"), "project_dir": str(tmp_path), "console_port": _free_port()},
        project_dir=tmp_path,
    )
    result = run_init(answers)
    text = format_next_steps(result)
    assert result.generated_password
    assert result.generated_password in text
    assert result.extra_passwords
    pem = tmp_path / "keys" / "human_ops_lead.pem"
    assert key_mode_ok(pem)
    for path in tmp_path.rglob("*"):
        if path.is_file() and path.suffix != ".pem":
            body = path.read_text(encoding="utf-8", errors="ignore")
            assert result.generated_password not in body


def test_doctor_detects_bad_key_perms_and_missing_config(tmp_path: Path) -> None:
    answers = answers_from_mapping(
        {**load_template("blank"), "project_dir": str(tmp_path), "console_port": _free_port()},
        project_dir=tmp_path,
    )
    run_init(answers, admin_password="CorrectHorseBattery1!")
    pem = tmp_path / "keys" / "human_admin.pem"
    os.chmod(pem, 0o644)
    report = run_doctor(resolve_project(project_dir=str(tmp_path)))
    assert report.ok is False
    assert "0600" in format_doctor(report) or "mode" in format_doctor(report)

    runner = CliRunner()
    missing = runner.invoke(cli_main, ["doctor", "--project-dir", str(tmp_path / "missing")])
    assert missing.exit_code != 0
    status = runner.invoke(cli_main, ["status", "--project-dir", str(tmp_path)])
    assert status.exit_code != 0

    with pytest.raises(ProjectRuntimeError):
        parse_component_list("console,nope")
    assert parse_component_list(None) == []


def test_supervisor_only_console_restores_cwd(tmp_path: Path) -> None:
    port = _free_port()
    answers = answers_from_mapping(
        {**load_template("blank"), "project_dir": str(tmp_path), "console_port": port},
        project_dir=tmp_path,
    )
    run_init(answers, admin_password="CorrectHorseBattery1!")
    before = os.getcwd()
    paths = resolve_project(project_dir=str(tmp_path))
    supervisor = Supervisor(paths, components=["console"], restart=False)
    supervisor.start()
    deadline = time.time() + 8
    up = False
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                up = True
                break
        except OSError:
            time.sleep(0.1)
    supervisor.shutdown()
    assert up
    assert os.getcwd() == before


def test_cli_init_smtp_requires_host_and_bad_human_flag(tmp_path: Path) -> None:
    runner = CliRunner()
    bad = runner.invoke(
        cli_main,
        ["init", "--non-interactive", "--project-dir", str(tmp_path), "--human", "nocolon"],
    )
    assert bad.exit_code != 0
    smtp = runner.invoke(
        cli_main,
        [
            "init",
            "--non-interactive",
            "--template",
            "blank",
            "--project-dir",
            str(tmp_path / "smtp"),
            "--notifier",
            "smtp",
            "--generate-admin-password",
        ],
    )
    assert smtp.exit_code != 0
    assert "SMTP" in smtp.output or "smtp" in smtp.output.lower()

