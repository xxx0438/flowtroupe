# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Build static demo JSON/SVG from a fictional seeded ledger (example data only)."""

from __future__ import annotations

import json
from pathlib import Path

from flowtroupe.demo import seed_demo_console
from flowtroupe.export_run import collect_run_report
from flowtroupe.flowchart import build_flow_model, render_svg
from flowtroupe.ledger import RunLedger
from flowtroupe.metrics import build_run_metrics
from flowtroupe.ui_story import build_story_payload

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
DATA = SITE / "data"


def main() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    db = SITE / "data" / "_demo.db"
    if db.exists():
        db.unlink()
    info = seed_demo_console(str(db), include_large_run=False)
    with RunLedger(str(db)) as ledger:
        goal_id = info["goal_id"]
        payload = {
            "example_data": True,
            "label_en": "Example data — fictional sample run, not a live ledger.",
            "label_zh": "示例数据——虚构样例运行，并非真实账本。",
            "goal_id": goal_id,
            "story_en": build_story_payload(ledger, goal_id=goal_id, lang="en"),
            "story_zh": build_story_payload(ledger, goal_id=goal_id, lang="zh"),
            "flow_en": build_flow_model(ledger, goal_id=goal_id, lang="en"),
            "flow_zh": build_flow_model(ledger, goal_id=goal_id, lang="zh"),
            "metrics_en": build_run_metrics(ledger, goal_id=goal_id, lang="en"),
            "metrics_zh": build_run_metrics(ledger, goal_id=goal_id, lang="zh"),
            "report_en": {
                k: v
                for k, v in collect_run_report(ledger, goal_id=goal_id, lang="en").items()
                if k != "svg"
            },
        }
        (DATA / "run.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
        (DATA / "flow-en.svg").write_text(render_svg(payload["flow_en"]), encoding="utf-8")
        (DATA / "flow-zh.svg").write_text(render_svg(payload["flow_zh"]), encoding="utf-8")
    db.unlink(missing_ok=True)
    wal = Path(str(db) + "-wal")
    shm = Path(str(db) + "-shm")
    wal.unlink(missing_ok=True)
    shm.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
