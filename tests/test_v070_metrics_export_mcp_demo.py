# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for FlowTroupe v0.7.0: per-agent metrics, run export, MCP client config, demo site."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from flowtroupe.adapters import wrap_langgraph
from flowtroupe.cli import main as cli_main
from flowtroupe.demo import seed_demo_console
from flowtroupe.errors import AuthorizationError
from flowtroupe.export_run import PDF_EXTRA_HINT, PdfExportUnavailable, export_run, render_run_html, collect_run_report
from flowtroupe.flowchart import build_flow_model, render_json, render_mermaid, render_svg
from flowtroupe.ledger import RunLedger
from flowtroupe.mcp_config import render_mcp_config
from flowtroupe.metrics import (
    MetricsConfig,
    ModelPrice,
    build_run_metrics,
    estimate_cost_usd,
    extract_token_usage,
    format_metrics_line,
    load_metrics_config,
)
from flowtroupe.ui import build_ui_server
from flowtroupe.ui_story import build_story_payload
from tests.helpers import seeded_ledger

ROOT = Path(__file__).resolve().parent.parent


def test_missing_metrics_stay_unknown_and_are_never_invented() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        metrics = build_run_metrics(ledger, lang="en")
        run = metrics["run"]
        # Duration may be derived from event timestamps; tokens and cost must stay unknown.
        assert run["input_tokens"] is None
        assert run["output_tokens"] is None
        assert run["cost_usd"] is None
        assert "unknown" in run["label"]
        zh = build_run_metrics(ledger, lang="zh")
        assert "未知" in zh["run"]["label"]
        assert extract_token_usage({"text": "no usage here"}) == {}
        assert estimate_cost_usd(model="gpt", input_tokens=10, output_tokens=2, config=MetricsConfig()) is None
        assert estimate_cost_usd(model=None, input_tokens=10, output_tokens=2) is None
    finally:
        ledger.close()


def test_record_step_metrics_optional_fields_and_verify_chain() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        row = ledger.record_step_metrics(
            task_id=task_id,
            actor=keys["agent_mail"],
            step_name="draft",
            duration_ms=1500,
            input_tokens=80,
            output_tokens=12,
        )
        assert row.cost_usd is None
        assert row.input_tokens == 80
        listed = ledger.list_step_metrics(task_id=task_id)
        assert len(listed) == 1
        ok, _, err = ledger.verify_chain()
        assert ok is True and err is None
        packed = build_run_metrics(ledger, goal_id=ledger.get_task(task_id).goal_id)
        agent = next(a for a in packed["agents"] if a["principal_id"] == "agent_mail")
        assert agent["duration_ms"] == 1500
        assert agent["input_tokens"] == 80
        assert agent["cost_usd"] is None
    finally:
        ledger.close()


def test_cost_per_model_config_computes_only_when_complete(tmp_path: Path) -> None:
    cfg_path = tmp_path / "prices.yaml"
    cfg_path.write_text(
        "models:\n  demo-model:\n    input_usd_per_million: 1.0\n    output_usd_per_million: 2.0\n",
        encoding="utf-8",
    )
    cfg = load_metrics_config(str(cfg_path))
    assert estimate_cost_usd(model="demo-model", input_tokens=1_000_000, output_tokens=500_000, config=cfg) == 2.0
    ledger, task_id, keys = seeded_ledger()
    try:
        row = ledger.record_step_metrics(
            task_id=task_id,
            actor=keys["agent_mail"],
            step_name="llm",
            input_tokens=1_000_000,
            output_tokens=500_000,
            model="demo-model",
            metrics_config=cfg,
        )
        assert row.cost_usd == 2.0
        missing = ledger.record_step_metrics(
            task_id=task_id,
            actor=keys["agent_mail"],
            step_name="llm-unknown-model",
            input_tokens=10,
            output_tokens=2,
            model="other-model",
            metrics_config=cfg,
        )
        assert missing.cost_usd is None
    finally:
        ledger.close()


def test_agent_cannot_attribute_metrics_to_another_principal() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        with pytest.raises(AuthorizationError):
            ledger.record_step_metrics(
                task_id=task_id,
                actor=keys["agent_mail"],
                principal_id="agent_lead",
                duration_ms=10,
            )
    finally:
        ledger.close()


def test_langgraph_adapter_captures_exposed_usage_only() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        cb = wrap_langgraph(ledger, actor=keys["agent_mail"], goal_id=goal_id, task_id=task_id)
        cb.on_llm_start({"name": "writer"}, ["hi"], run_id="llm1")
        cb.on_llm_end(
            SimpleNamespace(
                llm_output={"token_usage": {"prompt_tokens": 11, "completion_tokens": 7}, "model_name": "demo-model"}
            ),
            run_id="llm1",
            name="writer",
        )
        rows = ledger.list_step_metrics(task_id=task_id)
        assert rows
        assert rows[-1].input_tokens == 11
        assert rows[-1].output_tokens == 7
        assert rows[-1].cost_usd is None
        cb.on_chain_start({"name": "node"}, {}, run_id="c1")
        cb.on_chain_end({"ok": True}, run_id="c1", name="node")
        later = ledger.list_step_metrics(task_id=task_id)
        assert later[-1].duration_ms is not None
        assert later[-1].input_tokens is None
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()


def test_flowchart_story_and_cli_include_metrics(tmp_path: Path) -> None:
    db = tmp_path / "metrics.db"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    try:
        goal_id = ledger.get_task(task_id).goal_id
        ledger.record_step_metrics(
            task_id=task_id,
            actor=keys["agent_mail"],
            step_name="draft",
            duration_ms=2200,
            input_tokens=40,
            output_tokens=9,
            cost_usd=0.0012,
        )
        model = build_flow_model(ledger, goal_id=goal_id, lang="en")
        assert model["metrics"]["run"]["input_tokens"] == 40
        svg = render_svg(model)
        mermaid = render_mermaid(model)
        js = render_json(model)
        assert "40" in svg or "tokens" in svg
        assert "40 in / 9 out tokens" in mermaid or "tokens" in mermaid
        assert '"metrics"' in js
        story = build_story_payload(ledger, goal_id=goal_id, lang="en")
        assert "Run metrics:" in " ".join(story["summary"])
        assert story["metrics"]["run"]["cost_usd"] == 0.0012
        zh_story = build_story_payload(ledger, goal_id=goal_id, lang="zh")
        assert "运行指标：" in " ".join(zh_story["summary"])
    finally:
        ledger.close()

    runner = CliRunner()
    res = runner.invoke(cli_main, ["--db", str(db), "metrics", "--goal", goal_id])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    assert payload["run"]["input_tokens"] == 40
    flow = runner.invoke(cli_main, ["--db", str(db), "flow", "--goal", goal_id, "--format", "json"])
    assert flow.exit_code == 0
    assert "metrics" in flow.output


def test_html_export_escapes_content_and_includes_audit_sections(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        ledger.record_step_metrics(
            task_id=task_id,
            actor=keys["agent_mail"],
            step_name='<img src=x onerror=alert(1)>',
            duration_ms=5,
        )
        report = collect_run_report(ledger, lang="en")
        html = render_run_html(report)
        assert "<img src=x" not in html
        assert "&lt;img src=x" in html
        assert "Ledger chain verified" in html
        assert "Approvals" in html
        assert "Timeline" in html
        assert "Metrics" in html
        raw = export_run(ledger, fmt="html", lang="zh")
        assert "账本校验通过".encode("utf-8") in raw
    finally:
        ledger.close()


def test_pdf_export_fallback_and_optional_success(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        try:
            import reportlab  # noqa: F401
        except ImportError:
            with pytest.raises(PdfExportUnavailable) as exc:
                export_run(ledger, fmt="pdf")
            assert "flowtroupe[pdf]" in str(exc.value)
            assert "HTML export" in PDF_EXTRA_HINT
        else:
            pdf = export_run(ledger, fmt="pdf", lang="en")
            assert pdf.startswith(b"%PDF")
    finally:
        ledger.close()

    runner = CliRunner()
    db = tmp_path / "export.db"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    goal_id = ledger.get_task(task_id).goal_id
    ledger.close()
    html_out = tmp_path / "run.html"
    res = runner.invoke(cli_main, ["--db", str(db), "export", goal_id, "--format", "html", "-o", str(html_out)])
    assert res.exit_code == 0, res.output
    assert html_out.is_file()
    pdf_res = runner.invoke(cli_main, ["--db", str(db), "export", goal_id, "--format", "pdf"])
    try:
        import reportlab  # noqa: F401
    except ImportError:
        assert pdf_res.exit_code != 0
        assert "flowtroupe[pdf]" in pdf_res.output
    else:
        # PDF without -o is rejected because the payload is binary.
        assert pdf_res.exit_code != 0


def test_console_export_allows_viewer_and_refuses_anonymous(tmp_path: Path) -> None:
    db = tmp_path / "console.db"
    info = seed_demo_console(str(db), include_large_run=False)
    ledger = RunLedger(str(db))
    srv = build_ui_server(ledger, host="127.0.0.1", port=0, multi_user=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        req = urllib.request.Request(base + "/api/run-export?format=html")
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=10)
        assert exc.value.code == 401

        login = urllib.request.Request(
            base + "/api/session",
            data=json.dumps({"username": "demo-viewer", "password": "DemoViewer!2027"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(login, timeout=10) as resp:
            cookie = resp.headers.get("Set-Cookie", "").split(";", 1)[0]
        export_req = urllib.request.Request(
            base + "/api/run-export?goal_id=" + info["goal_id"] + "&format=html",
            headers={"Cookie": cookie},
        )
        with urllib.request.urlopen(export_req, timeout=10) as resp:
            body = resp.read().decode("utf-8")
            assert resp.status == 200
            assert "FlowTroupe" in body
            assert "Ledger chain verified" in body or "账本校验通过" in body
        story_req = urllib.request.Request(
            base + "/api/story?goal_id=" + info["goal_id"],
            headers={"Cookie": cookie},
        )
        with urllib.request.urlopen(story_req, timeout=10) as resp:
            story = json.loads(resp.read().decode("utf-8"))
        assert story["metrics"]["agents"]
        billing = next(a for a in story["metrics"]["agents"] if a["principal_id"] == "agent_billing")
        assert billing["input_tokens"] is None
        assert billing["cost_usd"] is None
    finally:
        srv.shutdown()
        srv.server_close()
        ledger.close()


def test_mcp_config_dry_run_install_backup_and_clients(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    existing = home / ".cursor" / "mcp.json"
    existing.parent.mkdir(parents=True)
    existing.write_text(json.dumps({"mcpServers": {"other": {"command": "echo"}}}), encoding="utf-8")

    text, written, backup = render_mcp_config(
        client="cursor",
        agent_principal_id="agent_lead",
        agent_key_file="./agent.pem",
        admin_principal_id="human_ops",
        admin_key_file="./human.pem",
        db="./ledger.db",
        install=False,
        home=home,
        cwd=cwd,
    )
    assert written is None
    data = json.loads(text)
    assert "flowtroupe" in data["mcpServers"]
    assert "flowtroupe-admin" in data["mcpServers"]
    assert "other" in data["mcpServers"]
    assert existing.read_text(encoding="utf-8").startswith("{")

    text2, written2, backup2 = render_mcp_config(
        client="cursor",
        agent_principal_id="agent_lead",
        agent_key_file="./agent.pem",
        admin_principal_id="human_ops",
        admin_key_file="./human.pem",
        db="./ledger.db",
        install=True,
        home=home,
        cwd=cwd,
    )
    assert written2 == existing
    assert backup2 is not None and backup2.is_file()
    installed = json.loads(existing.read_text(encoding="utf-8"))
    assert installed["mcpServers"]["flowtroupe"]["command"] == "flowtroupe-mcp"
    assert installed["mcpServers"]["other"]["command"] == "echo"

    vscode, _, _ = render_mcp_config(
        client="vscode",
        agent_principal_id="a",
        agent_key_file="a.pem",
        admin_principal_id="h",
        admin_key_file="h.pem",
        db="db",
        home=home,
        cwd=cwd,
    )
    vs = json.loads(vscode)
    assert vs["servers"]["flowtroupe"]["type"] == "stdio"

    runner = CliRunner()
    dry = runner.invoke(
        cli_main,
        [
            "--db",
            str(tmp_path / "x.db"),
            "mcp-config",
            "--client",
            "generic",
            "--agent-principal-id",
            "agent_lead",
            "--agent-key-file",
            "./a.pem",
            "--admin-principal-id",
            "human_ops",
            "--admin-key-file",
            "./h.pem",
        ],
    )
    assert dry.exit_code == 0, dry.output
    assert "dry-run" in dry.output
    assert "flowtroupe-admin-mcp" in dry.output


def test_demo_site_files_are_labeled_example_data_and_bilingual() -> None:
    index = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
    console = (ROOT / "site" / "console.html").read_text(encoding="utf-8")
    assert "example data" in index.lower() or "示例数据" in index
    assert "LangSmith" in index
    assert "AgentOps" in index
    assert "permissions" in index.lower() or "权限" in index
    assert "console.html" in index
    assert "example" in console.lower() or "示例" in console
    data = json.loads((ROOT / "site" / "data" / "run.json").read_text(encoding="utf-8"))
    assert data["example_data"] is True
    assert data["story_en"]["metrics"]["agents"]
    workflow = (ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    assert "actions/deploy-pages" in workflow
    assert "site" in workflow


def test_format_metrics_line_unknown() -> None:
    assert "unknown" in format_metrics_line({}, "en")
    assert "未知" in format_metrics_line({}, "zh")
