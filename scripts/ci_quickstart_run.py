# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Run one quickstart command, require a healthy console, and fail fast if it hangs."""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parent.parent


def _popen(command: List[str], log) -> subprocess.Popen[str]:
    kwargs = {
        "stdout": log,
        "stderr": subprocess.STDOUT,
        "stdin": subprocess.DEVNULL,
        "text": True,
        "env": os.environ.copy(),
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(command, **kwargs)


def _terminate(proc: subprocess.Popen[str], pgid: int) -> None:
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    else:
        # Parent exited; still signal the group so leftover children release the port.
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass


def _dump_log(log_path: Path) -> None:
    if log_path.is_file():
        print(log_path.read_text(encoding="utf-8", errors="replace"), file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--home", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--smoke-timeout", type=float, default=40.0)
    parser.add_argument("--exit-timeout", type=float, default=30.0)
    parser.add_argument("--log", default="")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("ci_quickstart_run.py: missing command after --", file=sys.stderr)
        return 2

    log_path = Path(args.log) if args.log else Path(args.home) / "quickstart-ci.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    with log_path.open("w", encoding="utf-8") as log:
        proc = _popen(command, log)
    pgid = proc.pid
    smoke_cmd = [
        sys.executable,
        str(ROOT / "scripts" / "ci_quickstart_smoke.py"),
        "--url",
        f"http://127.0.0.1:{args.port}",
        "--home",
        args.home,
        "--timeout",
        str(args.smoke_timeout),
    ]
    smoke: Optional[subprocess.Popen[str]] = None
    try:
        smoke = subprocess.Popen(smoke_cmd, stdin=subprocess.DEVNULL)
        smoke_deadline = time.time() + float(args.smoke_timeout) + 15.0
        while smoke.poll() is None:
            if proc.poll() is not None:
                try:
                    smoke.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    smoke.terminate()
                    try:
                        smoke.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        smoke.kill()
                        smoke.wait(timeout=5)
                if smoke.returncode == 0:
                    break
                _terminate(proc, pgid)
                _dump_log(log_path)
                print(
                    f"quickstart exited {proc.returncode} before the console became healthy; "
                    f"command: {' '.join(command)}; log: {log_path}",
                    file=sys.stderr,
                )
                return proc.returncode or 1
            if time.time() >= smoke_deadline:
                smoke.kill()
                smoke.wait(timeout=5)
                _terminate(proc, pgid)
                _dump_log(log_path)
                print(
                    f"quickstart smoke timed out after {args.smoke_timeout:.0f}s; "
                    f"command: {' '.join(command)}; log: {log_path}",
                    file=sys.stderr,
                )
                return 1
            time.sleep(0.1)
        if smoke.returncode != 0:
            _terminate(proc, pgid)
            _dump_log(log_path)
            print(
                f"quickstart smoke failed for {' '.join(command)} "
                f"(exit {smoke.returncode}); see {log_path}",
                file=sys.stderr,
            )
            return smoke.returncode or 1
        try:
            returncode = proc.wait(timeout=args.exit_timeout)
        except subprocess.TimeoutExpired:
            _terminate(proc, pgid)
            _dump_log(log_path)
            print(
                f"quickstart did not exit within {args.exit_timeout:.0f}s after the console became healthy; "
                f"command: {' '.join(command)}; log: {log_path}",
                file=sys.stderr,
            )
            return 1
        if returncode != 0:
            _dump_log(log_path)
            print(
                f"quickstart exited {returncode} after a healthy console; command: {' '.join(command)}",
                file=sys.stderr,
            )
            return returncode
    except Exception:
        if smoke is not None and smoke.poll() is None:
            smoke.kill()
        _terminate(proc, pgid)
        raise
    elapsed = time.perf_counter() - started
    print(f"quickstart_run_s={elapsed:.3f}")
    print(log_path.read_text(encoding="utf-8", errors="replace"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
