# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Supervised `flowtroupe up` runtime plus `status` / `doctor` checks.

One process starts the multi-user console, approval notifier, handoff watcher,
and agent-report server from project config. Components restart with backoff
after a crash. Logs are prefixed with the component name. Secret values are
never printed.
"""

from __future__ import annotations

import os
import signal
import socket
import stat
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, TextIO

from flowtroupe.config import FlowTroupeConfig, load_config
from flowtroupe.ledger import RunLedger
from flowtroupe.policy import Policy
from flowtroupe.redaction import redact_string

COMPONENTS = ("console", "notifier", "handoffs", "report")
_BACKOFF_START = 0.5
_BACKOFF_MAX = 8.0


class ProjectRuntimeError(RuntimeError):
    """Project runtime could not start or a health check failed."""


@dataclass
class ProjectPaths:
    project_dir: Path
    db: str
    policy: Optional[Path]
    config: Path
    keys_dir: Path


@dataclass
class CheckResult:
    name: str
    ok: bool
    detail: str


@dataclass
class DoctorReport:
    checks: List[CheckResult] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(item.ok for item in self.checks)


def resolve_project(
    *,
    project_dir: Optional[str] = None,
    db: Optional[str] = None,
    policy: Optional[str] = None,
    config: Optional[str] = None,
) -> ProjectPaths:
    raw_root = Path(project_dir or ".").expanduser()
    if raw_root.exists() and raw_root.is_symlink():
        raise ProjectRuntimeError(f"Refusing symlink project dir: {raw_root}")
    root = raw_root.resolve()
    cfg_path = Path(config).expanduser() if config else (root / "flowtroupe.yaml")
    if cfg_path.is_symlink():
        raise ProjectRuntimeError(f"Refusing symlink operator config: {cfg_path}")
    if not cfg_path.is_file():
        raise ProjectRuntimeError(f"Missing operator config: {cfg_path}")
    loaded = FlowTroupeConfig.from_file(cfg_path)
    db_value = db if db and db != "flowtroupe.db" else (loaded.db or db or str(root / "flowtroupe.db"))
    if db_value and not str(db_value).startswith(("postgresql://", "postgres://")):
        db_path = Path(db_value)
        if not db_path.is_absolute():
            db_path = (root / db_path).resolve()
        db_value = str(db_path)
    policy_value = policy or loaded.policy
    policy_path = None
    if policy_value:
        p = Path(policy_value)
        policy_path = p if p.is_absolute() else (root / p)
    keys_dir = Path(loaded.keys_dir)
    if not keys_dir.is_absolute():
        keys_dir = root / keys_dir
    if keys_dir.is_symlink():
        raise ProjectRuntimeError(f"Refusing symlink keys dir: {keys_dir}")
    return ProjectPaths(
        project_dir=root,
        db=str(db_value),
        policy=policy_path,
        config=cfg_path if cfg_path.is_absolute() else cfg_path.resolve(),
        keys_dir=keys_dir,
    )


def parse_component_list(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    items = [part.strip().lower() for part in raw.split(",") if part.strip()]
    unknown = [item for item in items if item not in COMPONENTS]
    if unknown:
        raise ProjectRuntimeError(f"Unknown component(s): {', '.join(unknown)}. Expected {', '.join(COMPONENTS)}")
    return items


def selected_components(only: Optional[str], skip: Optional[str]) -> List[str]:
    chosen = parse_component_list(only) or list(COMPONENTS)
    skipped = set(parse_component_list(skip))
    out = [name for name in chosen if name not in skipped]
    if not out:
        raise ProjectRuntimeError("No components selected")
    return out


def _port_free(host: str, port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def _fatal_component_error(exc: BaseException) -> bool:
    if isinstance(exc, ValueError) and "non-loopback" in str(exc).lower():
        return True
    err_no = getattr(exc, "errno", None)
    if isinstance(exc, OSError) and err_no in {48, 98, 10048}:
        return True
    text = str(exc).lower()
    return "address already in use" in text or "non-loopback" in text


def preflight_ports(paths: ProjectPaths, components: Sequence[str]) -> None:
    cfg = FlowTroupeConfig.from_file(paths.config)
    if "console" in components and not _port_free(cfg.console.host, cfg.console.port):
        raise ProjectRuntimeError(
            f"Console port {cfg.console.host}:{cfg.console.port} is already in use"
        )
    if "report" in components and not _port_free(cfg.agent_report.host, cfg.agent_report.port):
        raise ProjectRuntimeError(
            f"Report port {cfg.agent_report.host}:{cfg.agent_report.port} is already in use"
        )


def collect_secret_env_names(cfg: FlowTroupeConfig) -> List[str]:
    names: List[str] = []
    for raw in cfg.notifications.notifiers:
        kind = str(raw.get("type") or "").strip().lower()
        if kind == "smtp":
            names.append(str(raw.get("password_env") or "FLOWTROUPE_SMTP_PASSWORD"))
        elif kind == "webhook":
            names.append(str(raw.get("secret_env") or "FLOWTROUPE_WEBHOOK_SECRET"))
    if cfg.outbound.smtp.host:
        names.append(cfg.outbound.smtp.password_env or "FLOWTROUPE_OUTBOUND_SMTP_PASSWORD")
    out: List[str] = []
    for name in names:
        if name and name not in out:
            out.append(name)
    return out


def run_doctor(paths: ProjectPaths, *, check_ports: bool = True) -> DoctorReport:
    report = DoctorReport()
    try:
        cfg = FlowTroupeConfig.from_file(paths.config)
        report.checks.append(CheckResult("config", True, f"loaded {paths.config}"))
    except Exception as exc:
        report.checks.append(CheckResult("config", False, f"config error: {exc}"))
        return report

    if paths.policy is None or not paths.policy.is_file():
        report.checks.append(CheckResult("policy", False, "policy.yaml is missing"))
    else:
        try:
            Policy.from_file(paths.policy)
            report.checks.append(CheckResult("policy", True, f"loaded {paths.policy}"))
        except Exception as exc:
            report.checks.append(CheckResult("policy", False, f"policy error: {exc}"))

    keys_dir = paths.keys_dir
    if keys_dir.is_symlink():
        report.checks.append(CheckResult("keys_dir", False, f"{keys_dir} is a symlink"))
    elif not keys_dir.is_dir():
        report.checks.append(CheckResult("keys_dir", False, f"missing keys dir {keys_dir}"))
    else:
        from flowtroupe.fsperm import unix_private_bits_ok

        mode = _mode(keys_dir)
        ok = unix_private_bits_ok(keys_dir)
        report.checks.append(
            CheckResult("keys_dir", ok, f"{keys_dir} mode {oct(mode)}" + ("" if ok else " (expected 0700)"))
        )
        bad_keys = []
        pems = sorted(p for p in keys_dir.glob("*.pem") if ".bak." not in p.name)
        for pem in pems:
            if pem.is_symlink():
                bad_keys.append(f"{pem.name} is a symlink")
                continue
            kmode = _mode(pem)
            if not unix_private_bits_ok(pem):
                bad_keys.append(f"{pem.name} mode {oct(kmode)}")
        report.checks.append(
            CheckResult("key_files", not bad_keys, "all keys 0600" if not bad_keys else "; ".join(bad_keys))
        )

    missing_env = [name for name in collect_secret_env_names(cfg) if not os.environ.get(name)]
    if missing_env:
        report.checks.append(
            CheckResult("env", False, "missing env vars: " + ", ".join(missing_env))
        )
    else:
        present = collect_secret_env_names(cfg)
        report.checks.append(
            CheckResult("env", True, "required env vars present" if present else "no secret env vars required")
        )

    if cfg.timestamping.tsa_urls:
        from flowtroupe_verify import load_trust_anchors, require_timestamp_support

        # Local checks only: doctor does not contact the TSA.
        try:
            require_timestamp_support()
            count = len(load_trust_anchors(paths.project_dir / cfg.timestamping.ca_file))
            report.checks.append(CheckResult("timestamping", True, f"{count} trusted TSA certificate(s) loaded"))
        except (OSError, ValueError) as exc:
            report.checks.append(CheckResult("timestamping", False, str(exc)))

    try:
        policy = Policy.from_file(paths.policy) if paths.policy and paths.policy.is_file() else Policy()
        with RunLedger(paths.db, policy=policy) as ledger:
            from flowtroupe.anchoring import attach_anchoring_from_config

            attach_anchoring_from_config(ledger, cfg)
            ok, count, err = ledger.verify_chain()
            report.checks.append(CheckResult("db", True, "ledger reachable"))
            report.checks.append(
                CheckResult("ledger", ok, f"chain ok ({count} events)" if ok else f"chain failed: {err}")
            )
    except Exception as exc:
        report.checks.append(CheckResult("db", False, f"ledger unreachable: {redact_string(str(exc))}"))

    if check_ports:
        console_free = _port_free(cfg.console.host, cfg.console.port)
        report.checks.append(
            CheckResult(
                "console_port",
                console_free,
                f"{cfg.console.host}:{cfg.console.port} " + ("free" if console_free else "in use"),
            )
        )
        report_free = _port_free(cfg.agent_report.host, cfg.agent_report.port)
        report.checks.append(
            CheckResult(
                "report_port",
                report_free,
                f"{cfg.agent_report.host}:{cfg.agent_report.port} " + ("free" if report_free else "in use"),
            )
        )
    return report


def format_doctor(report: DoctorReport) -> str:
    lines = []
    for item in report.checks:
        mark = "ok" if item.ok else "FAIL"
        lines.append(f"[{mark}] {item.name}: {item.detail}")
    lines.append("doctor: " + ("healthy" if report.ok else "problems found"))
    return "\n".join(lines)


class _PrefixedLog:
    def __init__(self, stream: TextIO) -> None:
        self.stream = stream
        self._lock = threading.Lock()

    def write(self, component: str, message: str) -> None:
        line = f"[{component}] {redact_string(message.rstrip())}\n"
        with self._lock:
            self.stream.write(line)
            self.stream.flush()


class Supervisor:
    """Run selected FlowTroupe components in one process with restart/backoff."""

    def __init__(
        self,
        paths: ProjectPaths,
        *,
        components: Sequence[str],
        log: Optional[TextIO] = None,
        restart: bool = True,
    ) -> None:
        self.paths = paths
        self.components = list(components)
        self.log = _PrefixedLog(log or sys.stderr)
        self.restart = restart
        self.stop_event = threading.Event()
        self._threads: Dict[str, threading.Thread] = {}
        self._servers: Dict[str, Any] = {}
        self._lock = threading.Lock()
        self._prev_cwd: Optional[str] = None

    def _abs_path(self, raw: str) -> str:
        path = Path(raw)
        if path.is_absolute():
            return str(path)
        return str((self.paths.project_dir / path).resolve())

    def start(self) -> None:
        preflight_ports(self.paths, self.components)
        self._prev_cwd = os.getcwd()
        os.chdir(self.paths.project_dir)
        for name in self.components:
            self._spawn(name)

    def _spawn(self, name: str) -> None:
        thread = threading.Thread(target=self._run_component, args=(name,), name=f"ft-{name}", daemon=True)
        self._threads[name] = thread
        thread.start()

    def _run_component(self, name: str) -> None:
        delay = _BACKOFF_START
        while not self.stop_event.is_set():
            try:
                self.log.write(name, "starting")
                self._serve(name)
                if self.stop_event.is_set() or not self.restart:
                    return
                self.log.write(name, "exited; restarting")
            except Exception as exc:
                if self.stop_event.is_set():
                    return
                self.log.write(name, f"crashed: {exc}")
                if _fatal_component_error(exc) or not self.restart:
                    if _fatal_component_error(exc):
                        self.stop_event.set()
                    return
            if self.stop_event.wait(delay):
                return
            delay = min(delay * 2, _BACKOFF_MAX)

    def _open_ledger(self) -> RunLedger:
        policy = Policy.from_file(self.paths.policy) if self.paths.policy and self.paths.policy.is_file() else Policy()
        ledger = RunLedger(self.paths.db, policy=policy)
        cfg = load_config(self.paths.config)
        if cfg is not None and cfg.notifications.enabled:
            from flowtroupe.notify import attach_notifications_from_config

            key_file = cfg.notifications.signer_key_file
            if key_file:
                cfg = cfg.model_copy(
                    update={
                        "notifications": cfg.notifications.model_copy(
                            update={"signer_key_file": self._abs_path(key_file)}
                        )
                    }
                )
            attach_notifications_from_config(ledger, cfg)
        if cfg is not None:
            from flowtroupe.anchoring import attach_anchoring_from_config
            from flowtroupe.timestamping import attach_timestamping_from_config

            attach_anchoring_from_config(ledger, cfg)
            attach_timestamping_from_config(ledger, cfg)
        return ledger

    def _serve(self, name: str) -> None:
        cfg = FlowTroupeConfig.from_file(self.paths.config)
        if name == "console":
            self._serve_console(cfg)
        elif name == "notifier":
            self._serve_notifier(cfg)
        elif name == "handoffs":
            self._serve_handoffs(cfg)
        elif name == "report":
            self._serve_report(cfg)
        else:
            raise ProjectRuntimeError(f"unknown component {name}")

    def _serve_console(self, cfg: FlowTroupeConfig) -> None:
        from flowtroupe.ui import build_ui_server

        ledger = self._open_ledger()
        server = None
        try:
            bind_host = str(cfg.console.host).strip().lower()
            allow_remote = bind_host not in {"127.0.0.1", "localhost", "::1"}
            server = build_ui_server(
                ledger,
                host=cfg.console.host,
                port=cfg.console.port,
                multi_user=True,
                allow_remote=allow_remote,
            )
            with self._lock:
                self._servers["console"] = server
            host, port = server.server_address[:2]
            self.log.write("console", f"listening on http://{host}:{port}")
            server.serve_forever()
        finally:
            if server is not None:
                try:
                    server.server_close()
                except Exception:
                    pass
            ledger.close()

    def _serve_notifier(self, cfg: FlowTroupeConfig) -> None:
        ledger = self._open_ledger()
        try:
            service = getattr(ledger, "_notification_service", None)
            if service is None:
                self.log.write("notifier", "notifications disabled; idle")
                self.stop_event.wait()
                return
            self.log.write("notifier", "watching pending approvals")
            while not self.stop_event.wait(5.0):
                service.tick()
        finally:
            ledger.close()

    def _serve_handoffs(self, cfg: FlowTroupeConfig) -> None:
        from flowtroupe.handoff_watch import FileHandoffWatcher

        ledger = self._open_ledger()
        try:
            watch_cfg = cfg.handoffs.model_copy(
                update={
                    "watch_dir": self._abs_path(cfg.handoffs.watch_dir),
                    "keys": {agent_id: self._abs_path(key_file) for agent_id, key_file in cfg.handoffs.keys.items()},
                }
            )
            watcher = FileHandoffWatcher(ledger, watch_cfg)
            self.log.write("handoffs", f"watching {watch_cfg.watch_dir}")
            watcher.watch(stop_event=self.stop_event)
        finally:
            ledger.close()

    def _serve_report(self, cfg: FlowTroupeConfig) -> None:
        from flowtroupe.agent_report import AgentReportServer
        from flowtroupe.auth import SigningKey

        keys = {
            agent_id: SigningKey.from_file(agent_id, self._abs_path(key_file))
            for agent_id, key_file in cfg.agent_report.keys.items()
        }
        ledger = self._open_ledger()
        server = None
        try:
            server = AgentReportServer(
                (cfg.agent_report.host, cfg.agent_report.port),
                ledger,
                keys,
            )
            with self._lock:
                self._servers["report"] = server
            self.log.write(
                "report",
                f"listening on http://{cfg.agent_report.host}:{cfg.agent_report.port}/v1/record",
            )
            server.serve_forever()
        finally:
            if server is not None:
                server.server_close()
            ledger.close()

    def shutdown(self) -> None:
        self.stop_event.set()
        with self._lock:
            servers = list(self._servers.values())
        for server in servers:
            stopper = threading.Thread(target=server.shutdown, name="ft-server-shutdown", daemon=True)
            stopper.start()
            stopper.join(timeout=2.0)
            try:
                server.server_close()
            except Exception:
                pass
        for thread in list(self._threads.values()):
            thread.join(timeout=5.0)
        if self._prev_cwd:
            try:
                os.chdir(self._prev_cwd)
            except OSError:
                pass
        self.log.write("up", "stopped")

    def serve_forever(self) -> None:
        self.start()
        try:
            while not self.stop_event.wait(0.5):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            self.shutdown()


def install_signal_handlers(supervisor: Supervisor) -> None:
    def _handle(signum: int, _frame: Any) -> None:
        supervisor.log.write("up", f"received signal {signum}; shutting down")
        supervisor.stop_event.set()

    signal.signal(signal.SIGINT, _handle)
    signal.signal(signal.SIGTERM, _handle)


def run_up(
    paths: ProjectPaths,
    *,
    only: Optional[str] = None,
    skip: Optional[str] = None,
) -> None:
    os.chdir(paths.project_dir)
    components = selected_components(only, skip)
    preflight_ports(paths, components)
    supervisor = Supervisor(paths, components=components)
    install_signal_handlers(supervisor)
    supervisor.log.write("up", "starting " + ", ".join(components))
    supervisor.serve_forever()
