# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for FlowTroupe v0.7.0: per-agent metrics, run export, MCP client config, demo site."""

from __future__ import annotations

import asyncio
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from flowtroupe.adapters import FlowTroupeCrewAIAdapter, autogen_intervention, openai_agents_hooks, wrap_langgraph
from flowtroupe.cli import main as cli_main
from flowtroupe.demo import seed_demo_console
from flowtroupe.errors import AuthorizationError
from flowtroupe.export_run import PDF_EXTRA_HINT, PdfExportUnavailable, export_run, render_run_html, collect_run_report
from flowtroupe.flowchart import build_flow_model, render_json, render_mermaid, render_svg
from flowtroupe.ledger import RunLedger
from flowtroupe.mcp_config import default_config_path, render_mcp_config
from flowtroupe.metrics import (
    MetricsConfig,
    ModelPrice,
    _as_float,
    _as_int,
    build_run_metrics,
    duration_ms_between,
    estimate_cost_usd,
    extract_token_usage,
    format_duration,
    format_metrics_line,
    load_metrics_config,
    parse_iso,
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
        assert "No cost recorded" not in " ".join(story["summary"])
        assert "Total cost $0.0012" in " ".join(story["summary"])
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
        assert html.count("Run metrics:") == 1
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
        try:
            assert exc.value.code == 401
        finally:
            exc.value.close()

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
            assert "partners@northstar.example" not in body
            assert "[REDACTED]@northstar.example" in body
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
    assert "contents: read" in workflow
    assert "pages: write" in workflow
    assert "id-token: write" in workflow
    for line in workflow.splitlines():
        stripped = line.strip()
        if stripped.startswith("- uses:") or stripped.startswith("uses:"):
            ref = stripped.split("uses:", 1)[1].strip().split()[0]
            assert "@" in ref and len(ref.split("@", 1)[1].split()[0]) == 40
    assert 'Content-Security-Policy' in index
    console_html = (ROOT / "site" / "console.html").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in console_html


def test_format_metrics_line_unknown() -> None:
    assert "unknown" in format_metrics_line({}, "en")
    assert "未知" in format_metrics_line({}, "zh")


def test_metrics_helpers_never_invent_and_cover_config_edges(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _as_int(True) is None
    assert _as_int(-1) is None
    assert _as_int(3.0) == 3
    assert _as_int("12") == 12
    assert _as_int("nope") is None
    assert _as_float(True) is None
    assert _as_float("1.5") == 1.5
    assert _as_float("bad") is None
    assert _as_float(-0.1) is None
    assert _as_float(float("inf")) is None
    assert _as_float(float("nan")) is None
    assert parse_iso(None) is None
    assert parse_iso("") is None
    assert parse_iso("not-a-date") is None
    naive = parse_iso("2027-01-01T00:00:00")
    assert naive is not None and naive.tzinfo is not None
    assert duration_ms_between("2027-01-01T00:00:01Z", "2027-01-01T00:00:00Z") is None
    assert "ms" in format_duration(12, "en")
    assert "s" in format_duration(1500, "en")
    assert "s" in format_duration(12000, "en")
    assert "min" in format_duration(125000, "en")
    assert "分" in format_duration(125000, "zh")
    usage = extract_token_usage(
        SimpleNamespace(
            usage_metadata={"input_tokens": 4, "output_tokens": 2},
            response_metadata={"model_name": "AttrModel"},
            generations=[[SimpleNamespace(usage={"prompt_tokens": 9})]],
        )
    )
    assert usage["input_tokens"] == 4
    assert usage["output_tokens"] == 2
    assert usage["model"] == "AttrModel"
    nested = extract_token_usage({"llm_output": {"token_usage": {"prompt_tokens": 5, "completion_tokens": 1}}})
    assert nested["input_tokens"] == 5
    generated = extract_token_usage({"generations": [[{"usage_metadata": {"input_tokens": 7, "output_tokens": 1}}]]})
    assert generated["input_tokens"] == 7

    missing = tmp_path / "missing.yaml"
    with pytest.raises(FileNotFoundError):
        load_metrics_config(str(missing))
    bad = tmp_path / "bad.json"
    bad.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(ValueError):
        load_metrics_config(str(bad))
    bare = tmp_path / "bare.json"
    bare.write_text(json.dumps({"Demo-Model": {"input_usd_per_million": 1, "output_usd_per_million": 2}}), encoding="utf-8")
    cfg = load_metrics_config(str(bare))
    assert cfg.price_for("demo-model") is not None
    monkeypatch.setenv("FLOWTROUPE_METRICS_CONFIG", str(bare))
    assert load_metrics_config().price_for("DEMO-MODEL") is not None
    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    assert load_metrics_config(str(empty)).models == {}


def test_cost_rows_and_negative_metrics_and_tamper_detection() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        ledger.record_cost(
            task_id=task_id,
            cost_usd=0.02,
            actor=keys["agent_mail"],
            input_tokens=10,
            output_tokens=4,
            metadata={"model": "demo-model", "step_name": "legacy-cost"},
        )
        packed = build_run_metrics(ledger, goal_id=ledger.get_task(task_id).goal_id)
        assert packed["run"]["input_tokens"] == 10
        assert packed["run"]["cost_usd"] == 0.02
        with pytest.raises(ValueError):
            ledger.record_step_metrics(task_id=task_id, actor=keys["agent_mail"], duration_ms=-1)
        with pytest.raises(ValueError):
            ledger.record_step_metrics(task_id=task_id, actor=keys["agent_mail"], input_tokens=-2)
        with pytest.raises(ValueError):
            ledger.record_step_metrics(task_id=task_id, actor=keys["agent_mail"], output_tokens=-3)
        with pytest.raises(ValueError):
            ledger.record_step_metrics(task_id=task_id, actor=keys["agent_mail"], cost_usd=-0.1)
        row = ledger.record_step_metrics(
            task_id=task_id,
            actor=keys["human_alex"],
            principal_id="agent_lead",
            step_name="human-attributed",
            duration_ms=9,
        )
        assert row.principal_id == "agent_lead"
        ledger.storage.conn.execute("UPDATE step_metrics SET duration_ms = 999 WHERE metrics_id = ?", (row.metrics_id,))
        ledger.storage.conn.commit()
        ok, _, err = ledger.verify_chain()
        assert ok is False
        assert err is not None and "step_metrics" in err
    finally:
        ledger.close()


def test_adapters_capture_framework_usage_when_exposed() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        adapter = FlowTroupeCrewAIAdapter(
            ledger,
            actor=keys["agent_mail"],
            goal_id=goal_id,
            task_id=task_id,
            read_only_tools=["lookup"],
        )
        ctx = SimpleNamespace(
            tool_name="lookup",
            tool_input={},
            tool_result="ok",
            usage_metrics={"prompt_tokens": 6, "completion_tokens": 2},
            model="crew-model",
        )
        assert adapter.before_tool_call(ctx) is None
        assert adapter.after_tool_call(ctx) is None
        crew_rows = [r for r in ledger.list_step_metrics(task_id=task_id) if r.source == "crewai"]
        assert crew_rows and crew_rows[-1].input_tokens == 6

        hooks = openai_agents_hooks(ledger, actor=keys["agent_mail"], goal_id=goal_id, task_id=task_id)

        async def _openai() -> None:
            agent = SimpleNamespace(name="MailAgent")
            ctx = SimpleNamespace(usage={"input_tokens": 8, "output_tokens": 3}, context={})
            await hooks.on_agent_start(ctx, agent)
            await hooks.on_agent_end(ctx, agent, "done")

        asyncio.run(_openai())
        openai_rows = [r for r in ledger.list_step_metrics(task_id=task_id) if r.source == "openai-agents"]
        assert openai_rows and openai_rows[-1].output_tokens == 3

        handler = autogen_intervention(ledger, actor=keys["agent_mail"], goal_id=goal_id, task_id=task_id)

        async def _autogen() -> None:
            msg = SimpleNamespace(models_usage={"prompt_tokens": 14, "completion_tokens": 5}, content="hi")
            sender = SimpleNamespace(type="writer")
            assert await handler.on_response(msg, sender=sender, recipient=sender) is msg

        asyncio.run(_autogen())
        auto_rows = [r for r in ledger.list_step_metrics(task_id=task_id) if r.source == "autogen"]
        assert auto_rows and auto_rows[-1].input_tokens == 14
        bare = SimpleNamespace(content="no usage")
        asyncio.run(handler.on_response(bare, sender=SimpleNamespace(type="writer"), recipient=SimpleNamespace(type="writer")))
        later = [r for r in ledger.list_step_metrics(task_id=task_id) if r.source == "autogen"]
        assert len(later) == len(auto_rows)
        assert later[-1].input_tokens == 14
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()


def test_mcp_config_client_paths_and_cli_install(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    assert default_config_path("generic", home=home, cwd=cwd) is None
    assert default_config_path("claude-desktop", home=home, cwd=cwd) is not None
    assert default_config_path("windsurf", home=home, cwd=cwd).name == "mcp_config.json"
    with pytest.raises(ValueError):
        default_config_path("nope", home=home, cwd=cwd)
    with pytest.raises(ValueError):
        render_mcp_config(
            client="generic",
            agent_principal_id="a",
            agent_key_file="a.pem",
            admin_principal_id="h",
            admin_key_file="h.pem",
            db="db",
            install=True,
            home=home,
            cwd=cwd,
        )
    bad = tmp_path / "bad.json"
    bad.write_text("[1]", encoding="utf-8")
    with pytest.raises(ValueError):
        render_mcp_config(
            client="cursor",
            agent_principal_id="a",
            agent_key_file="a.pem",
            admin_principal_id="h",
            admin_key_file="h.pem",
            db="db",
            config_path=str(bad),
            home=home,
            cwd=cwd,
        )
    empty = tmp_path / "empty.json"
    empty.write_text("  ", encoding="utf-8")
    text, written, backup = render_mcp_config(
        client="windsurf",
        agent_principal_id="a",
        agent_key_file="a.pem",
        admin_principal_id="h",
        admin_key_file="h.pem",
        db="db",
        install=True,
        config_path=str(empty),
        home=home,
        cwd=cwd,
    )
    assert written == empty
    assert backup is not None
    assert "flowtroupe-admin" in json.loads(text)["mcpServers"]

    runner = CliRunner()
    dest = tmp_path / "cursor-mcp.json"
    installed = runner.invoke(
        cli_main,
        [
            "--db",
            str(tmp_path / "ledger.db"),
            "mcp-config",
            "--client",
            "cursor",
            "--install",
            "--config-path",
            str(dest),
        ],
    )
    assert installed.exit_code == 0, installed.output
    assert dest.is_file()
    fail = runner.invoke(cli_main, ["mcp-config", "--client", "generic", "--install"])
    assert fail.exit_code != 0


def test_export_pdf_file_html_svg_and_console_pdf(tmp_path: Path) -> None:
    db = tmp_path / "export2.db"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    goal_id = ledger.get_task(task_id).goal_id
    html = export_run(ledger, goal_id=goal_id, fmt="html", lang="en").decode("utf-8")
    assert "<svg" in html
    assert "Flowchart" in html
    with pytest.raises(ValueError):
        export_run(ledger, fmt="xml")
    try:
        import reportlab  # noqa: F401
    except ImportError:
        pdf_ok = False
    else:
        pdf_ok = True
        pdf = export_run(ledger, goal_id=goal_id, fmt="pdf", lang="zh")
        assert pdf.startswith(b"%PDF")
    ledger.close()

    runner = CliRunner()
    zh = runner.invoke(cli_main, ["--db", str(db), "metrics", "--goal", goal_id, "--lang", "zh"])
    assert zh.exit_code == 0
    assert "未知" in zh.output or "耗时" in zh.output
    html_out = tmp_path / "stdout-check.html"
    html_cli = runner.invoke(cli_main, ["--db", str(db), "export", goal_id, "--format", "html", "-o", str(html_out)])
    assert html_cli.exit_code == 0
    if pdf_ok:
        pdf_out = tmp_path / "run.pdf"
        pdf_cli = runner.invoke(
            cli_main, ["--db", str(db), "export", goal_id, "--format", "pdf", "--lang", "zh", "-o", str(pdf_out)]
        )
        assert pdf_cli.exit_code == 0, pdf_cli.output
        assert pdf_out.read_bytes().startswith(b"%PDF")

    info = seed_demo_console(str(tmp_path / "console2.db"), include_large_run=False)
    ledger = RunLedger(str(tmp_path / "console2.db"))
    from flowtroupe.ui import build_ui_server

    srv = build_ui_server(ledger, host="127.0.0.1", port=0, multi_user=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        login = urllib.request.Request(
            base + "/api/session",
            data=json.dumps({"username": "demo-viewer", "password": "DemoViewer!2027"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(login, timeout=10) as resp:
            cookie = resp.headers.get("Set-Cookie", "").split(";", 1)[0]
        bad = urllib.request.Request(
            base + "/api/run-export?format=xml",
            headers={"Cookie": cookie},
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(bad, timeout=10)
        try:
            assert exc.value.code == 400
        finally:
            exc.value.close()
        pdf_req = urllib.request.Request(
            base + "/api/run-export?goal_id=" + info["goal_id"] + "&format=pdf",
            headers={"Cookie": cookie},
        )
        if pdf_ok:
            with urllib.request.urlopen(pdf_req, timeout=20) as resp:
                assert resp.read().startswith(b"%PDF")
        else:
            with pytest.raises(urllib.error.HTTPError) as pdf_exc:
                urllib.request.urlopen(pdf_req, timeout=10)
            try:
                assert pdf_exc.value.code == 501
            finally:
                pdf_exc.value.close()
        flow_req = urllib.request.Request(
            base + "/api/flow?goal_id=" + info["goal_id"] + "&format=json",
            headers={"Cookie": cookie},
        )
        with urllib.request.urlopen(flow_req, timeout=10) as resp:
            model = json.loads(resp.read().decode("utf-8"))
        assert model["metrics"]["agents"]
        assert any((lane.get("metrics") or {}).get("label") for lane in model.get("lanes") or [])
    finally:
        srv.shutdown()
        srv.server_close()
        ledger.close()


def test_large_demo_seed_and_failed_export_banner(tmp_path: Path) -> None:
    db = tmp_path / "large.db"
    info = seed_demo_console(str(db), include_large_run=True)
    ledger = RunLedger(str(db))
    try:
        assert info["large_goal_id"]
        packed = build_run_metrics(ledger, goal_id=info["goal_id"], lang="en")
        billing = next(a for a in packed["agents"] if a["principal_id"] == "agent_billing")
        assert billing["input_tokens"] is None
        assert billing["cost_usd"] is None
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()

    html = render_run_html(
        {
            "lang": "en",
            "title": "Tampered",
            "verification": {"ok": False, "events": 1, "error": "broken"},
            "story": {"summary": []},
            "metrics": {"run": {}, "agents": []},
            "svg": "<svg><script>alert(1)</script></svg>",
            "approvals": [],
            "timeline": [],
        }
    )
    assert "Ledger verification failed" in html
    assert "<script>" not in html
    zh_html = render_run_html(
        {
            "lang": "zh",
            "title": None,
            "verification": {"ok": False, "events": 0, "error": "坏了"},
            "story": {"summary": ["摘要"]},
            "metrics": {"run": {}, "agents": []},
            "svg": "",
            "approvals": [],
            "timeline": [
                {
                    "seq": 1,
                    "event_id": "e1",
                    "occurred_at": "t",
                    "event_type": "x",
                    "signature_valid": False,
                }
            ],
        }
    )
    assert "账本校验失败" in zh_html
    assert extract_token_usage(None) == {}
    assert extract_token_usage({"generations": [{"prompt_tokens": 3}]})["input_tokens"] == 3

    ledger, task_id, keys = seeded_ledger()
    try:
        from flowtroupe.adapters.base import AdapterBridge

        bridge = AdapterBridge(
            ledger,
            actor=keys["agent_mail"],
            goal_id=ledger.get_task(task_id).goal_id,
            task_id=task_id,
        )
        bridge.record_usage({"cost_usd": "not-a-number"}, step_name="bad-cost", duration_ms=4)
        bridge.record_usage({"cost_usd": 0.01, "model": "demo-model"}, step_name="explicit-cost")
        rows = ledger.list_step_metrics(task_id=task_id)
        assert rows[-1].cost_usd == 0.01
        assert ledger.verify_chain()[0] is True
    finally:
        ledger.close()


def test_metrics_partial_tokens_linked_costs_and_pdf_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from flowtroupe.metrics import _add_optional_float, _add_optional_int, _empty_bucket, _finalize_bucket, _observe_sample

    bucket = _empty_bucket()
    _add_optional_int(bucket, "duration_ms", None)
    _add_optional_float(bucket, "cost_usd", None)
    assert bucket["partial"] is True
    observed = _empty_bucket()
    _observe_sample(observed, {"duration_ms": None, "input_tokens": 4, "output_tokens": None, "cost_usd": None})
    packed = _finalize_bucket(observed, any_samples=True)
    assert packed["duration_ms"] is None
    assert packed["partial"] is True

    ledger, task_id, keys = seeded_ledger()
    try:
        cost = ledger.record_cost(task_id=task_id, cost_usd=0.03, actor=keys["agent_mail"], input_tokens=2, output_tokens=1)
        ledger.record_step_metrics(
            task_id=task_id,
            actor=keys["agent_mail"],
            step_name="linked",
            duration_ms=11,
            metadata={"cost_id": cost.cost_id},
        )
        metrics = build_run_metrics(ledger, goal_id=ledger.get_task(task_id).goal_id)
        assert metrics["run"]["duration_ms"] == 11
        from flowtroupe.export_run import render_run_pdf

        report = {
            "lang": "en",
            "title": "Broken",
            "verification": {"ok": False, "error": "nope", "events": 0},
            "story": {"summary": []},
            "metrics": {"run": {}, "agents": []},
            "flow": {"lanes": [], "steps": []},
            "approvals": [],
            "timeline": [],
        }
        try:
            import reportlab  # noqa: F401
        except ImportError:
            with pytest.raises(PdfExportUnavailable):
                render_run_pdf(report)
        else:
            raw = render_run_pdf(report)
            assert raw.startswith(b"%PDF")
    finally:
        ledger.close()

    with pytest.raises(ValueError):
        render_mcp_config(
            client="nope",
            agent_principal_id="a",
            agent_key_file="a.pem",
            admin_principal_id="h",
            admin_key_file="h.pem",
            db="db",
        )

    import builtins
    import sys

    real_import = builtins.__import__

    def _blocked(name, *args, **kwargs):
        if name == "reportlab" or name.startswith("reportlab."):
            raise ImportError("blocked")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _blocked)
    for mod in list(sys.modules):
        if mod == "reportlab" or mod.startswith("reportlab."):
            monkeypatch.delitem(sys.modules, mod, raising=False)
    from flowtroupe.export_run import render_run_pdf as render_pdf_again

    with pytest.raises(PdfExportUnavailable):
        render_pdf_again({"lang": "en"})

    db = tmp_path / "stdout.db"
    ledger, task_id, keys = seeded_ledger(db=str(db))
    goal_id = ledger.get_task(task_id).goal_id
    ledger.close()
    runner = CliRunner()
    html_cli = runner.invoke(cli_main, ["--db", str(db), "export", goal_id, "--format", "html"])
    assert html_cli.exit_code == 0, html_cli.output
    assert "FlowTroupe" in html_cli.output or html_cli.stdout_bytes.startswith(b"<!DOCTYPE html>")


def test_demo_console_js_parses_svg_without_innerhtml() -> None:
    js = (ROOT / "site" / "console.js").read_text(encoding="utf-8")
    assert "DOMParser" in js
    assert "innerHTML" not in js
    assert "flowtroupe-demo-lang" in js
    index_html = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
    assert "console.html?lang=" in index_html
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "https://xxx0438.github.io/flowtroupe/" in readme
    assert "与仅做追踪的工具如何区分" in readme
    assert "23" in readme and "11" in readme
