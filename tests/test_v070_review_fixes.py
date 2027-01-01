# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Regression tests for the FlowTroupe v0.7.0 challenge review."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from flowtroupe.errors import AuthorizationError, LedgerIntegrityError
from flowtroupe.export_run import export_run, render_run_html
from flowtroupe.ledger import RunLedger
from flowtroupe.mcp_config import render_mcp_config
from flowtroupe.metrics import MetricsConfig, ModelPrice, estimate_cost_usd
from flowtroupe.ui import _mask_target
from flowtroupe.ui_story import mask_target
from tests.helpers import seeded_ledger


def test_export_redacts_url_credentials_query_and_secret_targets() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        secret_url = "https://alice:SuperSecretPass@api.example.com/v1/pay?token=abc123"
        action = ledger.register_action_draft(
            task_id=task_id,
            action_type="webhook",
            target=secret_url,
            content={"Authorization": "Bearer SUPERSECRET", "api_key": "sk-live-LEAKME"},
            submit_for_approval=True,
            actor=keys["agent_mail"],
        )
        ledger.record_approval(
            action_id=action.action_id,
            decision="approved",
            content_hash=action.content_hash,
            reason="ok",
            actor=keys["human_alex"],
        )
        html = export_run(ledger, fmt="html").decode("utf-8")
        assert "SuperSecretPass" not in html
        assert "abc123" not in html
        assert "SUPERSECRET" not in html
        assert "sk-live-LEAKME" not in html
        assert "https://api.example.com" in html
        assert "Content-Security-Policy" in html
        assert "<script>" not in html
        key_action = ledger.register_action_draft(
            task_id=task_id,
            action_type="other",
            target="sk-live-THISISASECRETKEYVALUE",
            content={"note": "fictional"},
            submit_for_approval=True,
            actor=keys["agent_mail"],
        )
        html2 = export_run(ledger, fmt="html").decode("utf-8")
        assert "sk-live-THISISASECRETKEYVALUE" not in html2
        assert "[REDACTED]" in html2
        assert key_action.action_id
    finally:
        ledger.close()


def test_mask_helpers_use_default_deny_host_only_redaction() -> None:
    leaked = "https://alice:SuperSecretPass@api.example.com/v1/pay?token=abc123"
    assert _mask_target(leaked) == "https://api.example.com"
    assert mask_target(leaked) == "https://api.example.com"
    assert mask_target("partners@northstar.example") == "[REDACTED]@northstar.example"
    assert mask_target("sk-live-THISISASECRETKEYVALUE") == "[REDACTED]"
    assert mask_target("https://a.example.com") == "https://a.example.com"


def test_metrics_and_cost_writes_fail_closed_on_tamper() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        row = ledger.record_step_metrics(
            task_id=task_id, actor=keys["agent_mail"], duration_ms=4, input_tokens=2, output_tokens=1
        )
        ledger.storage.conn.execute(
            "UPDATE step_metrics SET duration_ms = 999 WHERE metrics_id = ?", (row.metrics_id,)
        )
        ledger.storage.conn.commit()
        assert ledger.verify_chain()[0] is False
        with pytest.raises(LedgerIntegrityError):
            ledger.record_step_metrics(task_id=task_id, actor=keys["agent_mail"], duration_ms=5)
        with pytest.raises(LedgerIntegrityError):
            ledger.record_cost(task_id=task_id, cost_usd=0.01, actor=keys["agent_mail"])
        html = export_run(ledger, fmt="html")
        assert b"Ledger verification failed" in html
    finally:
        ledger.close()


def test_non_human_cannot_attribute_metrics_or_cost_to_another_principal() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        with pytest.raises(AuthorizationError):
            ledger.record_step_metrics(
                task_id=task_id,
                actor=keys["ci_pipeline"],
                principal_id="agent_mail",
                duration_ms=3,
                cost_usd=9.99,
            )
        with pytest.raises(AuthorizationError):
            ledger.record_step_metrics(
                task_id=task_id,
                actor=keys["system_cron"],
                principal_id="agent_lead",
                duration_ms=3,
            )
        with pytest.raises(AuthorizationError):
            ledger.record_cost(
                task_id=task_id,
                actor=keys["ci_pipeline"],
                principal_id="agent_mail",
                cost_usd=1.0,
            )
        row = ledger.record_step_metrics(
            task_id=task_id,
            actor=keys["human_alex"],
            principal_id="agent_lead",
            duration_ms=9,
        )
        assert row.principal_id == "agent_lead"
    finally:
        ledger.close()


def test_non_finite_cost_is_rejected_and_never_invented() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        with pytest.raises(ValueError):
            ledger.record_step_metrics(task_id=task_id, actor=keys["agent_mail"], cost_usd=float("inf"))
        with pytest.raises(ValueError):
            ledger.record_cost(task_id=task_id, cost_usd=float("inf"), actor=keys["agent_mail"])
        with pytest.raises(ValueError):
            ledger.record_cost(task_id=task_id, cost_usd=-0.01, actor=keys["agent_mail"])
        huge = MetricsConfig(
            models={"m": ModelPrice(input_usd_per_million=1e308, output_usd_per_million=1e308)}
        )
        estimated = estimate_cost_usd(
            model="m", input_tokens=10**18, output_tokens=10**18, config=huge
        )
        assert estimated is None or math.isfinite(estimated)
        assert estimate_cost_usd(model="m", input_tokens=1, output_tokens=None, config=huge) is None
    finally:
        ledger.close()


def test_mcp_config_refuses_symlink_destination_and_parent(tmp_path: Path) -> None:
    target = tmp_path / "real.json"
    target.write_text('{"mcpServers":{"other":{"command":"echo"}}}\n', encoding="utf-8")
    link = tmp_path / "mcp.json"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        render_mcp_config(
            client="cursor",
            agent_principal_id="a",
            agent_key_file="a.pem",
            admin_principal_id="h",
            admin_key_file="h.pem",
            db="db",
            install=True,
            config_path=str(link),
        )
    assert "flowtroupe" not in target.read_text(encoding="utf-8")

    real_dir = tmp_path / "real-dir"
    real_dir.mkdir()
    link_dir = tmp_path / "link-dir"
    link_dir.symlink_to(real_dir)
    with pytest.raises(ValueError, match="symlink"):
        render_mcp_config(
            client="cursor",
            agent_principal_id="a",
            agent_key_file="a.pem",
            admin_principal_id="h",
            admin_key_file="h.pem",
            db="db",
            install=True,
            config_path=str(link_dir / "mcp.json"),
        )


def test_mcp_config_backup_does_not_clobber_existing_backup(tmp_path: Path) -> None:
    dest = tmp_path / "mcp.json"
    dest.write_text('{"mcpServers":{}}\n', encoding="utf-8")
    text, written, backup = render_mcp_config(
        client="cursor",
        agent_principal_id="a",
        agent_key_file="./agent.pem",
        admin_principal_id="h",
        admin_key_file="./human.pem",
        db="./ledger.db",
        install=True,
        config_path=str(dest),
    )
    assert written == dest
    assert backup is not None and backup.is_file()
    first_backup = backup.read_text(encoding="utf-8")
    dest.write_text(text, encoding="utf-8")
    _, _, backup2 = render_mcp_config(
        client="cursor",
        agent_principal_id="a",
        agent_key_file="./agent.pem",
        admin_principal_id="h",
        admin_key_file="./human.pem",
        db="./ledger.db",
        install=True,
        config_path=str(dest),
    )
    assert backup2 is not None and backup2.is_file()
    assert backup.read_text(encoding="utf-8") == first_backup
    installed = json.loads(dest.read_text(encoding="utf-8"))
    assert installed["mcpServers"]["flowtroupe"]["env"]["FLOWTROUPE_KEY_FILE"] == "./agent.pem"
    assert "BEGIN" not in dest.read_text(encoding="utf-8")


def test_mcp_config_dry_run_redacts_existing_secrets(tmp_path: Path) -> None:
    dest = tmp_path / "mcp.json"
    dest.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "other": {
                        "command": "other-mcp",
                        "env": {"OPENAI_API_KEY": "sk-live-THISISASECRETKEYVALUE", "SAFE_FLAG": "1"},
                    }
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )
    text, written, backup = render_mcp_config(
        client="cursor",
        agent_principal_id="a",
        agent_key_file="./agent.pem",
        admin_principal_id="h",
        admin_key_file="./human.pem",
        db="./ledger.db",
        install=False,
        config_path=str(dest),
    )
    assert written is None and backup is None
    assert "sk-live-THISISASECRETKEYVALUE" not in text
    printed = json.loads(text)
    assert printed["mcpServers"]["other"]["env"]["OPENAI_API_KEY"] == "[REDACTED]"
    assert printed["mcpServers"]["other"]["env"]["SAFE_FLAG"] == "1"
    assert printed["mcpServers"]["flowtroupe"]["env"]["FLOWTROUPE_KEY_FILE"] == "./agent.pem"
    _, written, _ = render_mcp_config(
        client="cursor",
        agent_principal_id="a",
        agent_key_file="./agent.pem",
        admin_principal_id="h",
        admin_key_file="./human.pem",
        db="./ledger.db",
        install=True,
        config_path=str(dest),
    )
    assert written == dest
    installed = json.loads(dest.read_text(encoding="utf-8"))
    assert installed["mcpServers"]["other"]["env"]["OPENAI_API_KEY"] == "sk-live-THISISASECRETKEYVALUE"


def test_svg_onload_payload_is_stripped_from_html_export() -> None:
    html = render_run_html(
        {
            "lang": "en",
            "title": "Tampered",
            "verification": {"ok": True, "events": 1, "error": None},
            "story": {"summary": []},
            "metrics": {"run": {}, "agents": []},
            "svg": '<svg onload="alert(1)"><text>x</text></svg>',
            "approvals": [],
            "timeline": [],
        }
    )
    assert "onload" not in html
    assert "<svg" not in html


def test_pdf_extra_requires_patched_reportlab() -> None:
    text = Path(__file__).resolve().parent.parent.joinpath("pyproject.toml").read_text(encoding="utf-8")
    assert 'pdf = ["reportlab>=5.1.3"]' in text
