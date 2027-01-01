# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""CI helper: wait for a quickstart console and verify the demo ledger."""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from flowtroupe.ledger import RunLedger
from flowtroupe.quickstart import DEMO_GOAL_ID, console_healthy


def wait_for_console(url: str, timeout_s: float) -> float:
    started = time.perf_counter()
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if console_healthy(url):
            return time.perf_counter() - started
        time.sleep(0.1)
    raise SystemExit(f"console did not become healthy at {url}")


def verify_home(home: Path, *, expect_demo: bool) -> dict:
    db = home / "flowtroupe.db"
    if not db.is_file():
        raise SystemExit(f"missing ledger: {db}")
    with RunLedger(str(db)) as ledger:
        ok, count, err = ledger.verify_chain()
        if not ok:
            raise SystemExit(f"ledger verification failed: {err}")
        demo = ledger.get_goal(DEMO_GOAL_ID) is not None
        if expect_demo and not demo:
            raise SystemExit("demo goal missing from ledger")
        pending = [
            action.action_id
            for action in ledger.list_actions()
            if action.status.value == "awaiting_approval"
        ]
        executed = [
            action.action_id
            for action in ledger.list_actions()
            if action.status.value == "executed"
        ]
        if expect_demo and not pending:
            raise SystemExit("demo flow has no blocked/pending action")
        if expect_demo and not executed:
            raise SystemExit("demo flow has no approved/executed action")
        return {
            "chain_ok": ok,
            "event_count": count,
            "demo_goal": demo,
            "pending": len(pending),
            "executed": len(executed),
        }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--home", required=True)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--expect-demo", action="store_true", default=True)
    parser.add_argument("--no-expect-demo", action="store_false", dest="expect_demo")
    args = parser.parse_args()
    elapsed = wait_for_console(args.url, args.timeout)
    report = verify_home(Path(args.home), expect_demo=args.expect_demo)
    report["console_wait_s"] = round(elapsed, 3)
    report["url"] = args.url
    print(json.dumps(report, indent=2))
    # Touch the login page as a second health check.
    try:
        with urllib.request.urlopen(args.url.rstrip("/") + "/", timeout=5) as resp:
            if int(resp.status) != 200:
                raise SystemExit(f"console HTTP {resp.status}")
    except urllib.error.URLError as exc:
        raise SystemExit(f"console GET failed: {exc}") from exc


if __name__ == "__main__":
    main()
    sys.exit(0)
