# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for v0.12.0 one-line install, quickstart, and installer scripts."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import pytest
import yaml
from click.testing import CliRunner

from flowtroupe.auth import SigningKey
from flowtroupe.cli import main as cli_main
from flowtroupe.errors import HumanApprovalOnlyError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionStatus, PrincipalKind
from flowtroupe.policy import Policy
from flowtroupe.quickstart import (
    DEMO_AGENT_ID,
    DEMO_GOAL_ID,
    QuickstartError,
    can_open_browser,
    console_healthy,
    default_console_port,
    default_home,
    format_quickstart_banner,
    in_docker,
    prepare_quickstart,
    project_initialized,
    resolve_home,
    run_quickstart,
    wait_for_console,
)

ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def test_prepare_quickstart_creates_private_home_and_demo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    monkeypatch.setenv("FLOWTROUPE_HOME", str(home))
    port = _free_port()
    result = prepare_quickstart(port=port, demo=True)
    assert result.reused is False
    assert result.generated_password
    assert result.admin_username == "admin"
    assert result.demo_blocked is True
    assert result.demo_approved is True
    assert result.chain_ok is True
    assert result.console_url.endswith(f":{port}")
    assert (home / "flowtroupe.yaml").is_file()
    assert (home / "flowtroupe.db").is_file()
    assert stat.S_IMODE(home.stat().st_mode) == 0o700
    assert stat.S_IMODE((home / "keys").stat().st_mode) == 0o700
    pem = home / "keys" / f"{DEMO_AGENT_ID}.pem"
    assert pem.is_file()
    assert stat.S_IMODE(pem.stat().st_mode) == 0o600
    cfg = yaml.safe_load((home / "flowtroupe.yaml").read_text(encoding="utf-8"))
    dumped = yaml.safe_dump(cfg)
    assert result.generated_password not in dumped
    assert "postgresql://" not in dumped
    with RunLedger(str(home / "flowtroupe.db")) as ledger:
        assert ledger.get_principal(DEMO_AGENT_ID) is not None
        assert ledger.get_goal(DEMO_GOAL_ID) is not None
        agent = ledger.get_principal(DEMO_AGENT_ID)
        assert agent is not None
        assert "fictional" in agent.name.lower() or "example data" in agent.name.lower()
        ok, _, err = ledger.verify_chain()
        assert ok, err
        events = " ".join(str(e.payload) for e in ledger.list_events())
        assert result.generated_password not in events
    for path in home.rglob("*"):
        if path.is_file() and path.suffix != ".pem":
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert result.generated_password not in text
    assert "mcpServers" in result.mcp_snippet
    assert "flowtroupe-mcp" in result.mcp_snippet
    assert "--install" not in result.mcp_command


def test_second_quickstart_reuses_state_without_reprinting_password(tmp_path: Path) -> None:
    home = tmp_path / "reuse"
    first = prepare_quickstart(home=home, port=_free_port(), demo=True)
    password = first.generated_password
    second = prepare_quickstart(home=home, demo=True)
    assert second.reused is True
    assert second.generated_password is None
    banner = format_quickstart_banner(second)
    assert password not in banner
    assert "not printed again" in banner
    with RunLedger(str(home / "flowtroupe.db")) as ledger:
        assert ledger.get_goal(DEMO_GOAL_ID) is not None
        ok, _, err = ledger.verify_chain()
        assert ok, err


def test_no_demo_skips_demo_goal(tmp_path: Path) -> None:
    home = tmp_path / "nodemo"
    result = prepare_quickstart(home=home, port=_free_port(), demo=False)
    assert result.demo_enabled is False
    with RunLedger(str(home / "flowtroupe.db")) as ledger:
        assert ledger.get_goal(DEMO_GOAL_ID) is None
        assert ledger.get_principal(DEMO_AGENT_ID) is not None
        ok, _, err = ledger.verify_chain()
        assert ok, err


def test_quickstart_refuses_symlink_home(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(QuickstartError, match="symlink"):
        resolve_home(link)


def test_cli_quickstart_no_serve_and_help(tmp_path: Path) -> None:
    runner = CliRunner()
    help_result = runner.invoke(cli_main, ["quickstart", "--help"])
    assert help_result.exit_code == 0, help_result.output
    assert "--no-browser" in help_result.output
    assert "--demo" in help_result.output
    home = tmp_path / "cli-home"
    port = _free_port()
    result = runner.invoke(
        cli_main,
        ["quickstart", "--home", str(home), "--port", str(port), "--no-browser", "--no-serve"],
    )
    assert result.exit_code == 0, result.output
    assert "Console:" in result.output
    assert "Admin password" in result.output
    assert "mcp-config" in result.output
    assert "dry-run" in result.output.lower() or "Dry-run" in result.output
    assert project_initialized(home)
    reused = runner.invoke(
        cli_main,
        ["quickstart", "--home", str(home), "--no-browser", "--no-serve"],
    )
    assert reused.exit_code == 0, reused.output
    assert "Admin password (shown once" not in reused.output


def test_quickstart_serve_reaches_healthy_console(tmp_path: Path) -> None:
    home = tmp_path / "serve"
    port = _free_port()
    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "from flowtroupe.cli import main; raise SystemExit(main())",
            "quickstart",
            "--home",
            str(home),
            "--port",
            str(port),
            "--no-browser",
            "--serve-seconds",
            "6",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**os.environ, "FLOWTROUPE_HOME": str(home)},
    )
    url = f"http://127.0.0.1:{port}"
    stdout = ""
    stderr = ""
    try:
        healthy = wait_for_console(url, timeout_s=20.0)
        if not healthy:
            proc.kill()
            fail_out, fail_err = proc.communicate(timeout=5)
            raise AssertionError(
                "console did not become healthy\nstdout:\n%s\nstderr:\n%s" % (fail_out, fail_err)
            )
        assert console_healthy(url)
        with RunLedger(str(home / "flowtroupe.db")) as ledger:
            ok, count, err = ledger.verify_chain()
            assert ok, err
            assert count >= 1
            assert ledger.get_goal(DEMO_GOAL_ID) is not None
        stdout, stderr = proc.communicate(timeout=15)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()
    assert proc.returncode == 0, stderr
    assert "Console ready in" in stdout
    assert "MCP is ready" in stdout


def test_install_scripts_and_hashes() -> None:
    sh = (ROOT / "site" / "install.sh").read_text(encoding="utf-8")
    ps1 = (ROOT / "site" / "install.ps1").read_text(encoding="utf-8")
    assert sh.startswith("#!/bin/sh")
    assert "flowtroupe quickstart" in sh
    assert "uv tool install" in sh
    assert "pipx install" in sh
    assert "python3 -m venv" in sh or "-m venv" in sh
    assert "sudo " not in sh
    assert "astral.sh" not in sh
    assert "| sh" not in sh
    assert "flowtroupe quickstart" in ps1
    assert "uv tool install" in ps1
    assert "pipx install" in ps1
    assert "-m venv" in ps1
    assert "iex" not in ps1
    assert "astral.sh" not in ps1
    assert "sudo" not in ps1.lower()
    sh_hash = hashlib.sha256((ROOT / "site" / "install.sh").read_bytes()).hexdigest()
    ps_hash = hashlib.sha256((ROOT / "site" / "install.ps1").read_bytes()).hexdigest()
    assert sh_hash in (ROOT / "site" / "install.sh.sha256").read_text(encoding="utf-8")
    assert ps_hash in (ROOT / "site" / "install.ps1.sha256").read_text(encoding="utf-8")
    sh_check = subprocess.run(["sh", "-n", str(ROOT / "site" / "install.sh")], capture_output=True, text=True)
    assert sh_check.returncode == 0, sh_check.stderr
    runner = (ROOT / "scripts" / "ci_quickstart_run.py").read_text(encoding="utf-8")
    assert "did not exit within" in runner
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "timeout-minutes: 3" in workflow
    assert "ci_quickstart_run.py" in workflow


def test_docs_readme_pages_and_version_012() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "mcp-name: io.github.xxx0438/flowtroupe" in readme
    english = readme.split("## English", 1)[1].split("## 中文说明", 1)[0]
    chinese = readme.split("## 中文说明", 1)[1]
    en_first = english.split("```", 2)[1]
    zh_first = chinese.split("```", 2)[1]
    assert "install.sh" in en_first
    assert "quickstart" in en_first or "install.sh" in en_first
    assert "install.sh" in zh_first
    assert "uvx flowtroupe quickstart" in readme
    assert "pipx run flowtroupe quickstart" in readme
    assert "pip install flowtroupe && flowtroupe quickstart" in readme
    assert "ghcr.io/xxx0438/flowtroupe quickstart" in readme
    assert "127.0.0.1:8080:8080" in readme
    assert "curl --proto '=https' --tlsv1.2" in readme
    assert "irm https://xxx0438.github.io/flowtroupe/install.ps1" in readme
    assert "install.ps1.sha256" in readme
    assert "docs/quickstart.md" in readme
    docs = (ROOT / "docs" / "quickstart.md").read_text(encoding="utf-8")
    assert "quickstart" in docs
    assert "MCP" in docs
    site = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
    assert "install.sh" in site
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [0.12.0]" in changelog
    assert "## [0.13.0]" in changelog
    assert "## [0.14.0]" in changelog
    from flowtroupe import __version__
    from flowtroupe.mcp_server import __version__ as mcp_version

    assert __version__ == "0.14.0"
    assert mcp_version == "0.14.0"
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.14.0"' in pyproject
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert server["version"] == "0.14.0"
    assert server["packages"][0]["version"] == "0.14.0"
    assert len(server["description"]) <= 100
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "quickstart" in dockerfile
    ghcr = (ROOT / ".github" / "workflows" / "ghcr.yml").read_text(encoding="utf-8")
    assert "ghcr.io" in ghcr
    assert "packages: write" in ghcr


def test_default_home_and_docker_helpers(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("FLOWTROUPE_HOME", raising=False)
    monkeypatch.delenv("FLOWTROUPE_DATA_DIR", raising=False)
    monkeypatch.delenv("FLOWTROUPE_IN_DOCKER", raising=False)
    home = default_home()
    assert home.name == ".flowtroupe"
    monkeypatch.setenv("FLOWTROUPE_HOME", str(tmp_path / "custom"))
    assert default_home() == tmp_path / "custom"
    monkeypatch.setenv("FLOWTROUPE_IN_DOCKER", "1")
    assert in_docker() is True
    assert default_console_port() == 8080
    monkeypatch.setenv("CI", "1")
    assert can_open_browser(no_browser=False) is False
    assert can_open_browser(no_browser=True) is False


def test_run_quickstart_no_serve_api(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = tmp_path / "api"
    result = run_quickstart(home=home, port=_free_port(), demo=True, no_browser=True, serve=False)
    captured = capsys.readouterr()
    assert result.chain_ok
    assert "Console:" in captured.out
    assert result.generated_password in captured.out


def test_quickstart_error_paths_and_docker_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    file_home = tmp_path / "not-a-dir"
    file_home.write_text("x", encoding="utf-8")
    with pytest.raises(QuickstartError, match="not a directory"):
        prepare_quickstart(home=file_home, demo=False)

    home = tmp_path / "bad-port"
    prepare_quickstart(home=home, port=_free_port(), demo=False)
    with pytest.raises(QuickstartError, match="port"):
        prepare_quickstart(home=home, port=0, demo=False)

    (home / "quickstart.json").write_text("{not-json", encoding="utf-8")
    reused = prepare_quickstart(home=home, demo=False)
    assert reused.reused is True

    monkeypatch.setenv("FLOWTROUPE_IN_DOCKER", "1")
    monkeypatch.setenv("FLOWTROUPE_DATA_DIR", str(tmp_path / "data-home"))
    monkeypatch.delenv("FLOWTROUPE_HOME", raising=False)
    assert default_home() == tmp_path / "data-home"
    docker_home = tmp_path / "docker-home"
    docker = prepare_quickstart(home=docker_home, demo=False)
    cfg = yaml.safe_load((docker_home / "flowtroupe.yaml").read_text(encoding="utf-8"))
    assert cfg["console"]["host"] == "0.0.0.0"
    assert docker.console_url.startswith("http://127.0.0.1:")

    runner = CliRunner()
    link = tmp_path / "link-home"
    real = tmp_path / "real-home"
    real.mkdir()
    link.symlink_to(real)
    failed = runner.invoke(cli_main, ["quickstart", "--home", str(link), "--no-serve", "--no-browser"])
    assert failed.exit_code != 0


def test_install_mcp_writes_only_with_explicit_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "mcp-home"
    prepare_quickstart(home=home, port=_free_port(), demo=False)
    monkeypatch.chdir(tmp_path)
    result = run_quickstart(
        home=home,
        demo=False,
        no_browser=True,
        serve=False,
        install_mcp="vscode",
    )
    written = tmp_path / ".vscode" / "mcp.json"
    assert written.is_file()
    assert any("Wrote MCP config" in note for note in result.notes)
    payload = json.loads(written.read_text(encoding="utf-8"))
    assert "flowtroupe" in json.dumps(payload)


def test_serve_quickstart_api_and_already_running(tmp_path: Path) -> None:
    home = tmp_path / "serve-api"
    port = _free_port()
    result = run_quickstart(
        home=home,
        port=port,
        demo=True,
        no_browser=True,
        serve=True,
        serve_seconds=2.5,
    )
    assert result.chain_ok
    assert result.elapsed_to_console_s is not None
    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "from flowtroupe.cli import main; raise SystemExit(main())",
            "quickstart",
            "--home",
            str(home),
            "--port",
            str(port),
            "--no-browser",
            "--serve-seconds",
            "8",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert wait_for_console(f"http://127.0.0.1:{port}", timeout_s=20.0)
        reused = run_quickstart(home=home, port=port, demo=True, no_browser=True, serve=True)
        assert reused.already_running is True
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_wait_for_console_times_out() -> None:
    assert wait_for_console("http://127.0.0.1:1", timeout_s=0.3) is False
    assert console_healthy("http://127.0.0.1:1", timeout=0.2) is False


def test_ci_quickstart_run_fails_fast_when_command_hangs(tmp_path: Path) -> None:
    home = tmp_path / "hang-home"
    home.mkdir()
    started = time.perf_counter()
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ci_quickstart_run.py"),
            "--home",
            str(home),
            "--port",
            "1",
            "--smoke-timeout",
            "1",
            "--exit-timeout",
            "2",
            "--",
            sys.executable,
            "-c",
            "import time; time.sleep(30)",
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    elapsed = time.perf_counter() - started
    assert proc.returncode != 0
    assert elapsed < 12
    assert "smoke failed" in proc.stderr or "did not become healthy" in proc.stderr or "smoke timed out" in proc.stderr


def test_ci_quickstart_run_fails_fast_when_command_exits(tmp_path: Path) -> None:
    home = tmp_path / "exit-home"
    home.mkdir()
    started = time.perf_counter()
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ci_quickstart_run.py"),
            "--home",
            str(home),
            "--port",
            "1",
            "--smoke-timeout",
            "20",
            "--exit-timeout",
            "2",
            "--",
            sys.executable,
            "-c",
            "raise SystemExit(3)",
        ],
        capture_output=True,
        text=True,
        timeout=12,
    )
    elapsed = time.perf_counter() - started
    assert proc.returncode != 0
    assert elapsed < 8
    assert "before the console became healthy" in proc.stderr


def test_supervisor_shutdown_does_not_block_on_stuck_server() -> None:
    from flowtroupe.runtime import ProjectPaths, Supervisor

    class StuckServer:
        def shutdown(self) -> None:
            time.sleep(30)

        def server_close(self) -> None:
            return None

    paths = ProjectPaths(
        project_dir=Path("."),
        db=":memory:",
        policy=None,
        config=Path("flowtroupe.yaml"),
        keys_dir=Path("keys"),
    )
    supervisor = Supervisor(paths, components=[])
    supervisor._servers["console"] = StuckServer()
    started = time.perf_counter()
    supervisor.shutdown()
    assert time.perf_counter() - started < 5


def test_http_bind_skips_reverse_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    from flowtroupe.ledger import RunLedger
    from flowtroupe.ui import build_ui_server

    def boom(host: str) -> str:
        raise AssertionError(f"reverse DNS lookup for {host}")

    monkeypatch.setattr(socket, "getfqdn", boom)
    with RunLedger(":memory:") as ledger:
        server = build_ui_server(ledger, host="127.0.0.1", port=0)
        try:
            assert server.server_address[0] == "127.0.0.1"
            assert server.server_name == "127.0.0.1"
        finally:
            server.server_close()


def test_chmod_helpers_survive_missing_follow_symlinks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from flowtroupe.fsperm import chmod_nofollow, fchmod_fd, unix_private_bits_ok

    target = tmp_path / "private"
    target.mkdir()
    real_chmod = os.chmod

    def chmod_without_nofollow(path, mode, *, dir_fd=None, follow_symlinks=True):  # noqa: ANN001
        if follow_symlinks is False:
            raise NotImplementedError("chmod: follow_symlinks unavailable on this platform")
        return real_chmod(path, mode)

    monkeypatch.setattr(os, "chmod", chmod_without_nofollow)
    chmod_nofollow(target, 0o700)
    if os.name != "nt":
        assert unix_private_bits_ok(target)

    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(OSError, match="symlink"):
        chmod_nofollow(link, 0o700)

    fd = os.open(str(tmp_path / "file.txt"), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fchmod_fd(fd, 0o600)
        monkeypatch.delattr(os, "fchmod", raising=False)
        fchmod_fd(fd, 0o600)
    finally:
        os.close(fd)


def test_prepare_quickstart_when_chmod_nofollow_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_chmod = os.chmod

    def chmod_without_nofollow(path, mode, *, dir_fd=None, follow_symlinks=True):  # noqa: ANN001
        if follow_symlinks is False:
            raise NotImplementedError("chmod: follow_symlinks unavailable on this platform")
        return real_chmod(path, mode)

    monkeypatch.setattr(os, "chmod", chmod_without_nofollow)
    home = tmp_path / "win-home"
    result = prepare_quickstart(home=home, port=_free_port(), demo=True)
    assert result.chain_ok
    assert result.demo_blocked
    assert (home / "keys" / f"{DEMO_AGENT_ID}.pem").is_file()


def test_quickstart_prints_password_before_console_bind_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "bind-fail"
    port = _free_port()
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    holder.bind(("127.0.0.1", port))
    holder.listen(1)
    password = None
    try:
        with pytest.raises(QuickstartError):
            run_quickstart(home=home, port=port, demo=False, no_browser=True, serve=True)
        captured = capsys.readouterr()
        assert "Admin password (shown once, not stored in plaintext):" in captured.out
        lines = [line.strip() for line in captured.out.splitlines() if line.startswith("  ")]
        assert lines, captured.out
        password = lines[0]
        assert password
        for path in home.rglob("*"):
            if path.is_file() and path.suffix != ".pem":
                text = path.read_text(encoding="utf-8", errors="ignore")
                assert password not in text
    finally:
        holder.close()
    reused = run_quickstart(home=home, port=_free_port(), demo=False, no_browser=True, serve=False)
    captured = capsys.readouterr()
    assert reused.reused is True
    assert reused.generated_password is None
    assert password not in captured.out
    assert "shown on the first start" in captured.out


def _http(
    url: str,
    *,
    method: str = "GET",
    body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str], Any]:
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            parsed: Any = json.loads(raw) if raw.startswith("{") or raw.startswith("[") else {"_raw": raw}
            return resp.status, {k: v for k, v in resp.headers.items()}, parsed
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"_raw": raw}
        return exc.code, {k: v for k, v in exc.headers.items()}, parsed


def test_quickstart_console_admin_can_approve_demo_email(tmp_path: Path) -> None:
    from flowtroupe.ui import build_ui_server

    home = tmp_path / "approve-home"
    result = prepare_quickstart(home=home, port=_free_port(), demo=True)
    assert result.generated_password
    policy = yaml.safe_load((home / "policy.yaml").read_text(encoding="utf-8"))
    assert "human_admin" in policy["allowed_approvers"]
    assert "user_admin" in policy["allowed_approvers"]
    assert DEMO_AGENT_ID not in policy["allowed_approvers"]

    with RunLedger(str(home / "flowtroupe.db"), policy=Policy.from_file(home / "policy.yaml")) as ledger:
        pending = [
            action
            for action in ledger.list_actions()
            if action.status == ActionStatus.AWAITING_APPROVAL
        ]
        assert pending, "quickstart demo should leave a blocked email awaiting approval"
        action = pending[0]
        agent_key = SigningKey.from_file(DEMO_AGENT_ID, str(home / "keys" / f"{DEMO_AGENT_ID}.pem"))
        with pytest.raises(HumanApprovalOnlyError):
            ledger.record_approval(
                action_id=action.action_id,
                actor=agent_key,
                decision="approved",
                content_hash=action.content_hash,
            )
        assert ledger.get_principal(DEMO_AGENT_ID).kind == PrincipalKind.AGENT

        server = build_ui_server(ledger, host="127.0.0.1", port=0, multi_user=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            st, hdrs, data = _http(
                f"{base}/api/session",
                method="POST",
                body={"username": "admin", "password": result.generated_password},
            )
            assert st == 200, data
            cookie = (hdrs.get("Set-Cookie") or "").split(";")[0]
            csrf = str(data["csrf"])
            st, _hdrs, approved = _http(
                f"{base}/api/ops/approve",
                method="POST",
                body={
                    "action_id": action.action_id,
                    "content_hash": action.content_hash,
                    "reason": "Approved fictional demo email (example data).",
                },
                headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": base},
            )
            assert st == 200, approved
            assert ledger.get_action(action.action_id).status == ActionStatus.APPROVED
        finally:
            server.shutdown()
            server.server_close()
