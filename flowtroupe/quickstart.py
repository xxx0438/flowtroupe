# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Zero-prompt first-run setup for FlowTroupe.

`flowtroupe quickstart` creates a private home directory, a SQLite ledger,
signing keys, a console admin, and a clearly labeled fictional demo agent.
It then starts the existing `up` supervisor. Secret values are printed once
and never written to config files.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, TextIO
from urllib.parse import urlparse

import yaml

from flowtroupe.auth import SigningKey
from flowtroupe.config import FlowTroupeConfig
from flowtroupe.fsperm import chmod_nofollow, fchmod_fd, unix_private_bits_ok
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ActionType, ApprovalDecision, PrincipalKind
from flowtroupe.onboarding import (
    InitError,
    answers_from_mapping,
    resolve_project_dir,
    run_init,
)
from flowtroupe.permission_templates import apply_permission_template
from flowtroupe.policy import Policy
from flowtroupe.runtime import (
    ProjectRuntimeError,
    Supervisor,
    install_signal_handlers,
    resolve_project,
)

DEFAULT_HOME_DIRNAME = ".flowtroupe"
DEFAULT_CONSOLE_PORT = 8765
DOCKER_CONSOLE_PORT = 8080
ADMIN_PRINCIPAL_ID = "human_admin"
ADMIN_USERNAME = "admin"
DEMO_AGENT_ID = "agent_demo_drafter"
DEMO_AGENT_NAME = "Fictional Demo Drafter (example data)"
DEMO_GOAL_ID = "goal_quickstart_demo_fictional"
DEMO_TEMPLATE_ID = "content-drafter"
STATE_FILENAME = "quickstart.json"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class QuickstartError(ValueError):
    """Quickstart refused or could not complete safely."""


@dataclass
class QuickstartResult:
    home: Path
    db_path: Path
    config_path: Path
    console_url: str
    admin_username: str
    generated_password: Optional[str]
    reused: bool
    demo_enabled: bool
    demo_goal_id: Optional[str]
    demo_blocked: bool
    demo_approved: bool
    chain_ok: bool
    event_count: int
    mcp_snippet: str
    mcp_command: str
    elapsed_to_console_s: Optional[float] = None
    already_running: bool = False
    notes: List[str] = field(default_factory=list)


def in_docker() -> bool:
    if os.environ.get("FLOWTROUPE_IN_DOCKER", "").strip() in {"1", "true", "yes"}:
        return True
    return Path("/.dockerenv").exists()


def default_home() -> Path:
    raw = (os.environ.get("FLOWTROUPE_HOME") or "").strip()
    if raw:
        return Path(raw).expanduser()
    data_dir = (os.environ.get("FLOWTROUPE_DATA_DIR") or "").strip()
    if data_dir and in_docker():
        return Path(data_dir).expanduser()
    return Path.home() / DEFAULT_HOME_DIRNAME


def default_console_port() -> int:
    return DOCKER_CONSOLE_PORT if in_docker() else DEFAULT_CONSOLE_PORT


def default_console_host() -> str:
    return "0.0.0.0" if in_docker() else "127.0.0.1"


def resolve_home(home: Optional[str | Path] = None) -> Path:
    raw = Path(home).expanduser() if home else default_home()
    if raw.exists() and raw.is_symlink():
        raise QuickstartError(f"Refusing symlink FlowTroupe home: {raw}")
    try:
        resolved = resolve_project_dir(raw)
    except InitError as exc:
        raise QuickstartError(str(exc)) from exc
    return resolved


def _ensure_home_dir(home: Path) -> None:
    if home.is_symlink():
        raise QuickstartError(f"Refusing symlink FlowTroupe home: {home}")
    if home.exists():
        if not home.is_dir():
            raise QuickstartError(f"FlowTroupe home is not a directory: {home}")
    else:
        home.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.mkdir(home, 0o700)
        except FileExistsError:
            if home.is_symlink() or not home.is_dir():
                raise QuickstartError(f"Refusing symlink FlowTroupe home: {home}")
    chmod_nofollow(home, 0o700)


def project_initialized(home: Path) -> bool:
    cfg = home / "flowtroupe.yaml"
    db = home / "flowtroupe.db"
    keys = home / "keys"
    return cfg.is_file() and not cfg.is_symlink() and db.is_file() and keys.is_dir()


def _load_state(home: Path) -> Dict[str, Any]:
    path = home / STATE_FILENAME
    if path.is_symlink() or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_state(home: Path, data: Dict[str, Any]) -> None:
    path = home / STATE_FILENAME
    if path.is_symlink():
        raise QuickstartError(f"Refusing symlink state file: {path}")
    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        fchmod_fd(fd, 0o600)
        os.write(fd, payload.encode("utf-8"))
    finally:
        os.close(fd)


def _read_yaml(path: Path) -> Dict[str, Any]:
    if path.is_symlink():
        raise QuickstartError(f"Refusing symlink config: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise QuickstartError(f"Config must be a mapping: {path}")
    return data


def _write_yaml(path: Path, data: Dict[str, Any]) -> None:
    if path.is_symlink():
        raise QuickstartError(f"Refusing symlink config: {path}")
    text = yaml.safe_dump(data, sort_keys=False)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o644)
    try:
        fchmod_fd(fd, 0o644)
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def apply_bind_overrides(home: Path, *, port: Optional[int], host: Optional[str]) -> FlowTroupeConfig:
    cfg_path = home / "flowtroupe.yaml"
    data = _read_yaml(cfg_path)
    console = dict(data.get("console") or {})
    report = dict(data.get("agent_report") or {})
    changed = False
    if host:
        if console.get("host") != host:
            console["host"] = host
            changed = True
    if port is not None:
        if int(port) < 1 or int(port) > 65535:
            raise QuickstartError("console port must be between 1 and 65535")
        if int(console.get("port") or 0) != int(port):
            console["port"] = int(port)
            changed = True
        data["console_base_url"] = f"http://127.0.0.1:{int(port)}"
        report_port = int(report.get("port") or 8791)
        if report_port == int(port):
            report["port"] = 8792 if int(port) != 8792 else 8793
            data["agent_report"] = report
            changed = True
        changed = True
    if changed:
        data["console"] = console
        _write_yaml(cfg_path, data)
    return FlowTroupeConfig.from_file(cfg_path)


def _quickstart_answers(home: Path, port: int) -> Any:
    return answers_from_mapping(
        {
            "project_dir": str(home),
            "team_name": "FlowTroupe quickstart",
            "template": "blank",
            "console_port": port,
            "handoff_dir": "./handoffs",
            "notifier": "stdout",
            "outbound_approval": ["email", "x", "publish"],
            "permission_template": DEMO_TEMPLATE_ID,
            "admin_username": ADMIN_USERNAME,
            "humans": [
                {
                    "id": ADMIN_PRINCIPAL_ID,
                    "display_name": "Quickstart admin",
                    "email": "admin@example.invalid",
                    "role": "admin",
                }
            ],
            "agents": [
                {
                    "id": DEMO_AGENT_ID,
                    "display_name": DEMO_AGENT_NAME,
                    "capabilities": ["draft", "research"],
                    "permission_template": DEMO_TEMPLATE_ID,
                }
            ],
        },
        project_dir=home,
    )


def _load_key(home: Path, principal_id: str) -> SigningKey:
    path = home / "keys" / f"{principal_id}.pem"
    if path.is_symlink() or not path.is_file():
        raise QuickstartError(f"Missing signing key for {principal_id}")
    if not unix_private_bits_ok(path):
        raise QuickstartError(f"Signing key {path} must be mode 0600")
    return SigningKey.from_file(principal_id, str(path))


def _open_home_ledger(home: Path) -> RunLedger:
    cfg = FlowTroupeConfig.from_file(home / "flowtroupe.yaml")
    policy_path = home / "policy.yaml"
    policy = Policy.from_file(policy_path) if policy_path.is_file() else Policy()
    db = cfg.db or "./flowtroupe.db"
    db_path = Path(db)
    if not db_path.is_absolute():
        db_path = home / db_path
    return RunLedger(str(db_path), policy=policy)


def apply_demo_templates(home: Path) -> None:
    human = _load_key(home, ADMIN_PRINCIPAL_ID)
    with _open_home_ledger(home) as ledger:
        if ledger.get_principal(DEMO_AGENT_ID) is None:
            return
        apply_permission_template(ledger, DEMO_TEMPLATE_ID, DEMO_AGENT_ID, actor=human)


def seed_demo_flow(home: Path) -> Dict[str, Any]:
    """Write a fictional blocked-and-approved demo run. Idempotent."""
    human = _load_key(home, ADMIN_PRINCIPAL_ID)
    agent = _load_key(home, DEMO_AGENT_ID)
    with _open_home_ledger(home) as ledger:
        existing = ledger.get_goal(DEMO_GOAL_ID)
        if existing is not None:
            ok, count, err = ledger.verify_chain()
            pending = [
                action
                for action in ledger.list_actions()
                if action.status.value in {"awaiting_approval", "draft"}
            ]
            approved = [
                action
                for action in ledger.list_actions()
                if action.status.value in {"approved", "executed"}
            ]
            return {
                "goal_id": DEMO_GOAL_ID,
                "blocked": bool(pending),
                "approved": bool(approved),
                "chain_ok": ok,
                "event_count": count,
                "error": err,
                "reused": True,
            }

        if ledger.get_principal(DEMO_AGENT_ID) is None:
            ledger.register_principal(
                principal_id=DEMO_AGENT_ID,
                name=DEMO_AGENT_NAME,
                kind=PrincipalKind.AGENT,
                public_key=agent.public_key,
                actor=human,
            )
        apply_permission_template(ledger, DEMO_TEMPLATE_ID, DEMO_AGENT_ID, actor=human)
        goal = ledger.create_goal(
            goal_id=DEMO_GOAL_ID,
            name="Fictional quickstart demo (example data)",
            owner=ADMIN_PRINCIPAL_ID,
            actor=human,
            metadata={"example_data": True, "fictional": True},
        )
        task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id=ADMIN_PRINCIPAL_ID,
            to_principal_id=DEMO_AGENT_ID,
            idempotency_key="quickstart-demo-draft",
            title="Draft a fictional welcome note (example data)",
            actor=human,
        )
        draft = ledger.register_action_draft(
            task_id=task.task_id,
            action_type=ActionType.OTHER,
            action_label="draft",
            target="local://drafts/fictional-welcome",
            content={
                "title": "Fictional welcome draft",
                "body": "Example data only. This draft stays inside the ledger.",
                "example_data": True,
            },
            actor=agent,
        )
        ledger.execute_action(draft.action_id, actor=agent, receipt={"stored": "ledger-only"})

        blocked_task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id=DEMO_AGENT_ID,
            to_principal_id=DEMO_AGENT_ID,
            parent_task_id=task.task_id,
            idempotency_key="quickstart-demo-email",
            title="Propose a fictional outbound email (example data)",
            actor=agent,
        )
        email = ledger.register_action_draft(
            task_id=blocked_task.task_id,
            action_type=ActionType.EMAIL,
            target="demo.recipient@example.invalid",
            content={
                "subject": "Fictional demo email",
                "body": "Example data only. This send stays blocked until a human approves.",
                "example_data": True,
            },
            submit_for_approval=True,
            actor=agent,
        )
        blocked = False
        try:
            ledger.execute_action(email.action_id, actor=agent)
        except ApprovalRequiredError:
            blocked = True

        approved_task, _, _ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id=ADMIN_PRINCIPAL_ID,
            to_principal_id=DEMO_AGENT_ID,
            parent_task_id=task.task_id,
            idempotency_key="quickstart-demo-ticket",
            title="Record a fictional approved ticket (example data)",
            actor=human,
        )
        ticket = ledger.register_action_draft(
            task_id=approved_task.task_id,
            action_type=ActionType.TICKET,
            target="helpdesk://tickets/quickstart-demo",
            content={
                "note": "Fictional approved ticket so the console shows a completed human decision.",
                "example_data": True,
            },
            submit_for_approval=True,
            actor=agent,
        )
        ledger.record_approval(
            action_id=ticket.action_id,
            actor=human,
            decision=ApprovalDecision.APPROVED,
            content_hash=ticket.content_hash,
            reason="Approved fictional demo ticket (example data).",
        )
        ledger.execute_action(ticket.action_id, actor=agent, receipt={"ticket_id": "quickstart-demo"})
        ok, count, err = ledger.verify_chain()
        return {
            "goal_id": goal.goal_id,
            "blocked": blocked,
            "approved": True,
            "pending_action_id": email.action_id,
            "approved_action_id": ticket.action_id,
            "chain_ok": ok,
            "event_count": count,
            "error": err,
            "reused": False,
        }


def mcp_paths(home: Path) -> Dict[str, str]:
    cfg = FlowTroupeConfig.from_file(home / "flowtroupe.yaml")
    db = cfg.db or "./flowtroupe.db"
    db_path = Path(db)
    if not db_path.is_absolute():
        db_path = (home / db_path).resolve()
    return {
        "agent_principal_id": DEMO_AGENT_ID,
        "agent_key_file": str((home / "keys" / f"{DEMO_AGENT_ID}.pem").resolve()),
        "admin_principal_id": ADMIN_PRINCIPAL_ID,
        "admin_key_file": str((home / "keys" / f"{ADMIN_PRINCIPAL_ID}.pem").resolve()),
        "db": str(db_path),
    }


def render_quickstart_mcp_snippet(home: Path) -> str:
    from flowtroupe.mcp_config import render_mcp_config

    paths = mcp_paths(home)
    text, _written, _backup = render_mcp_config(
        client="generic",
        agent_principal_id=paths["agent_principal_id"],
        agent_key_file=paths["agent_key_file"],
        admin_principal_id=paths["admin_principal_id"],
        admin_key_file=paths["admin_key_file"],
        db=paths["db"],
        install=False,
    )
    return text


def mcp_config_command(home: Path) -> str:
    paths = mcp_paths(home)
    return (
        "flowtroupe --db {db} mcp-config --client cursor "
        "--agent-principal-id {agent} --agent-key-file {agent_key} "
        "--admin-principal-id {admin} --admin-key-file {admin_key}"
    ).format(
        db=paths["db"],
        agent=paths["agent_principal_id"],
        agent_key=paths["agent_key_file"],
        admin=paths["admin_principal_id"],
        admin_key=paths["admin_key_file"],
    )


def maybe_install_mcp(home: Path, client: Optional[str]) -> Optional[str]:
    if not client:
        return None
    from flowtroupe.mcp_config import render_mcp_config

    paths = mcp_paths(home)
    _text, written, backup = render_mcp_config(
        client=client,
        agent_principal_id=paths["agent_principal_id"],
        agent_key_file=paths["agent_key_file"],
        admin_principal_id=paths["admin_principal_id"],
        admin_key_file=paths["admin_key_file"],
        db=paths["db"],
        install=True,
    )
    note = f"Wrote MCP config to {written}"
    if backup:
        note += f" (backup {backup})"
    return note


def console_url_for(cfg: FlowTroupeConfig) -> str:
    host = cfg.console.host
    display = "127.0.0.1" if host in {"0.0.0.0", "::"} else host
    return f"http://{display}:{cfg.console.port}"


def port_open(host: str, port: int, timeout: float = 0.3) -> bool:
    probe = "127.0.0.1" if host in {"0.0.0.0", "::"} else host
    try:
        with socket.create_connection((probe, port), timeout=timeout):
            return True
    except OSError:
        return False


def console_healthy(url: str, timeout: float = 1.0) -> bool:
    parsed = urlparse(url)
    target = url.rstrip("/") + "/"
    req = urllib.request.Request(target, method="GET", headers={"Host": parsed.hostname or "127.0.0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(4096).decode("utf-8", errors="replace")
            return int(resp.status) == 200 and "FlowTroupe" in body
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return False


def wait_for_console(url: str, *, timeout_s: float = 20.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if console_healthy(url):
            return True
        time.sleep(0.1)
    return False


def can_open_browser(*, no_browser: bool) -> bool:
    if no_browser or in_docker():
        return False
    if os.environ.get("CI"):
        return False
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    return True


def prepare_quickstart(
    *,
    home: Optional[str | Path] = None,
    port: Optional[int] = None,
    demo: bool = True,
    host: Optional[str] = None,
) -> QuickstartResult:
    started = time.perf_counter()
    root = resolve_home(home)
    _ensure_home_dir(root)
    bind_host = host or default_console_host()
    reused = project_initialized(root)
    generated_password: Optional[str] = None
    notes: List[str] = []

    if not reused:
        chosen_port = int(port or default_console_port())
        try:
            init_result = run_init(_quickstart_answers(root, chosen_port), admin_password=None, show_password=True)
        except InitError as exc:
            raise QuickstartError(str(exc)) from exc
        generated_password = init_result.generated_password
        apply_bind_overrides(root, port=chosen_port, host=bind_host)
        apply_demo_templates(root)
    else:
        apply_bind_overrides(root, port=port, host=bind_host if in_docker() or host else None)
        notes.append("Reused existing FlowTroupe home; the admin password is not printed again.")

    demo_info: Dict[str, Any] = {
        "goal_id": None,
        "blocked": False,
        "approved": False,
        "chain_ok": False,
        "event_count": 0,
    }
    if demo:
        demo_info = seed_demo_flow(root)
        if not demo_info.get("chain_ok"):
            raise QuickstartError(f"Demo ledger failed verification: {demo_info.get('error')}")
        if not demo_info.get("reused") and not demo_info.get("blocked"):
            raise QuickstartError("Demo flow did not record a blocked action")
    else:
        with _open_home_ledger(root) as ledger:
            ok, count, err = ledger.verify_chain()
            demo_info = {"goal_id": None, "blocked": False, "approved": False, "chain_ok": ok, "event_count": count, "error": err}
            if not ok:
                raise QuickstartError(f"Ledger failed verification: {err}")

    cfg = FlowTroupeConfig.from_file(root / "flowtroupe.yaml")
    db_path = Path(cfg.db)
    if not db_path.is_absolute():
        db_path = (root / db_path).resolve()
    state = _load_state(root)
    state.update(
        {
            "admin_username": ADMIN_USERNAME,
            "demo_goal_id": demo_info.get("goal_id"),
            "password_printed": bool(state.get("password_printed")),
            "home": str(root),
        }
    )
    _write_state(root, state)
    url = console_url_for(cfg)
    snippet = render_quickstart_mcp_snippet(root)
    result = QuickstartResult(
        home=root,
        db_path=db_path,
        config_path=root / "flowtroupe.yaml",
        console_url=url,
        admin_username=ADMIN_USERNAME,
        generated_password=generated_password,
        reused=reused,
        demo_enabled=demo,
        demo_goal_id=demo_info.get("goal_id"),
        demo_blocked=bool(demo_info.get("blocked")),
        demo_approved=bool(demo_info.get("approved")),
        chain_ok=bool(demo_info.get("chain_ok")),
        event_count=int(demo_info.get("event_count") or 0),
        mcp_snippet=snippet,
        mcp_command=mcp_config_command(root),
        notes=notes,
    )
    result.elapsed_to_console_s = time.perf_counter() - started
    return result


def password_was_printed(home: Path) -> bool:
    return bool(_load_state(home).get("password_printed"))


def mark_password_printed(home: Path) -> None:
    state = _load_state(home)
    state["password_printed"] = True
    state.setdefault("admin_username", ADMIN_USERNAME)
    state.setdefault("home", str(home))
    _write_state(home, state)


def format_quickstart_banner(
    result: QuickstartResult,
    *,
    stop_hint: str = "Ctrl+C",
    include_password: bool = True,
) -> str:
    lines = [
        "FlowTroupe quickstart",
        f"Home: {result.home}",
        f"Ledger (SQLite): {result.db_path}",
        f"Console: {result.console_url}",
        f"Admin username: {result.admin_username}",
    ]
    if include_password and result.generated_password:
        lines.append("Admin password (shown once, not stored in plaintext):")
        lines.append(f"  {result.generated_password}")
    elif result.generated_password and not include_password:
        lines.append("Admin password was printed above. It is shown once and is not stored in plaintext.")
    elif result.reused:
        if password_was_printed(result.home):
            lines.append("Admin password was shown on the first start. Reset it with:")
        else:
            lines.append(
                "Admin password was generated on the first start but was not printed. Reset it with the admin key file:"
            )
        lines.append(
            f"  flowtroupe --db {result.db_path} users reset-password {result.admin_username} "
            f"--admin-principal-id {ADMIN_PRINCIPAL_ID} --admin-key-file {result.home / 'keys' / (ADMIN_PRINCIPAL_ID + '.pem')}"
        )
    if result.demo_enabled:
        lines.append(
            "Demo: fictional agent "
            f"{DEMO_AGENT_NAME} has a blocked email waiting for approval and an approved ticket."
        )
        lines.append(f"Demo goal: {result.demo_goal_id}")
    lines.append(f"Stop: {stop_hint}")
    lines.append("MCP is ready. Dry-run config (no client files written):")
    lines.append(result.mcp_command)
    lines.append(result.mcp_snippet.rstrip())
    lines.append("To write a client config later, re-run mcp-config with --install.")
    for note in result.notes:
        lines.append(note)
    return "\n".join(lines)


def serve_quickstart(
    result: QuickstartResult,
    *,
    no_browser: bool = False,
    serve_seconds: Optional[float] = None,
    stdout: Optional[TextIO] = None,
    open_browser: Optional[Callable[[str], Any]] = None,
    started_at: Optional[float] = None,
    password_already_printed: bool = False,
) -> QuickstartResult:
    out = stdout or sys.stdout
    cfg = FlowTroupeConfig.from_file(result.config_path)
    if port_open(cfg.console.host, cfg.console.port) and console_healthy(result.console_url):
        result.already_running = True
        result.notes.append("Console is already running; reused the existing process.")
        out.write(format_quickstart_banner(result, include_password=not password_already_printed) + "\n")
        out.flush()
        if result.generated_password and not password_already_printed:
            mark_password_printed(result.home)
        return result

    paths = resolve_project(project_dir=str(result.home))
    supervisor = Supervisor(paths, components=["console", "notifier", "handoffs", "report"])
    install_signal_handlers(supervisor)
    t0 = started_at if started_at is not None else time.perf_counter()
    try:
        supervisor.start()
    except ProjectRuntimeError as exc:
        raise QuickstartError(str(exc)) from exc
    if not wait_for_console(result.console_url, timeout_s=25.0):
        supervisor.shutdown()
        raise QuickstartError(f"Console did not become healthy at {result.console_url}")
    result.elapsed_to_console_s = time.perf_counter() - t0
    banner = format_quickstart_banner(result, include_password=not password_already_printed)
    banner += f"\nConsole ready in {result.elapsed_to_console_s:.2f}s"
    out.write(banner + "\n")
    out.flush()
    if result.generated_password and not password_already_printed:
        mark_password_printed(result.home)
    if can_open_browser(no_browser=no_browser):
        opener = open_browser or webbrowser.open
        try:
            opener(result.console_url)
        except Exception:
            pass
    deadline = None if serve_seconds is None else (time.time() + max(0.0, float(serve_seconds)))
    try:
        while not supervisor.stop_event.wait(0.5):
            if deadline is not None and time.time() >= deadline:
                break
    except KeyboardInterrupt:
        pass
    finally:
        supervisor.shutdown()
    return result


def run_quickstart(
    *,
    home: Optional[str | Path] = None,
    port: Optional[int] = None,
    demo: bool = True,
    no_browser: bool = False,
    serve: bool = True,
    serve_seconds: Optional[float] = None,
    install_mcp: Optional[str] = None,
    stdout: Optional[TextIO] = None,
) -> QuickstartResult:
    started = time.perf_counter()
    result = prepare_quickstart(home=home, port=port, demo=demo)
    if install_mcp:
        note = maybe_install_mcp(result.home, install_mcp)
        if note:
            result.notes.append(note)
    out = stdout or sys.stdout
    password_already_printed = False
    if result.generated_password and not password_was_printed(result.home):
        # Print the one-time credential before the console bind so a later
        # start failure cannot hide the only copy of the admin password.
        out.write("Admin password (shown once, not stored in plaintext):\n")
        out.write(f"  {result.generated_password}\n")
        out.flush()
        mark_password_printed(result.home)
        password_already_printed = True
    if not serve:
        result.elapsed_to_console_s = time.perf_counter() - started
        out.write(
            format_quickstart_banner(
                result,
                stop_hint="console was not started (--no-serve)",
                include_password=not password_already_printed,
            )
            + "\n"
        )
        out.flush()
        return result
    served = serve_quickstart(
        result,
        no_browser=no_browser,
        serve_seconds=serve_seconds,
        stdout=stdout,
        started_at=started,
        password_already_printed=password_already_printed,
    )
    return served
