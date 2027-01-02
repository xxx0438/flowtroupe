# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for realistic fictional examples and version consistency."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from flowtroupe import __version__
from flowtroupe.mcp_server import __version__ as mcp_version

ROOT = Path(__file__).resolve().parent.parent


def _load_example(filename: str):
    path = ROOT / "examples" / filename
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_example_01_customer_support_refund_gate(tmp_path: Path) -> None:
    mod = _load_example("01_customer_support_refund_gate.py")
    res = mod.run_example(str(tmp_path / "ex01.db"))
    assert res["refund_blocked"] is True
    assert res["escalation_executed"] is True
    assert res["chain_verified"] is True


def test_example_02_procurement_budget_guard(tmp_path: Path) -> None:
    mod = _load_example("02_procurement_budget_guard.py")
    res = mod.run_example(str(tmp_path / "ex02.db"))
    assert res["budget_exceeded"] is True
    assert res["unapproved_vendor_blocked"] is True
    assert res["chain_verified"] is True


def test_example_03_research_handoff_memory_rollback(tmp_path: Path) -> None:
    mod = _load_example("03_research_handoff_memory_rollback.py")
    res = mod.run_example(str(tmp_path / "ex03.db"))
    assert res["tainted_publish_blocked"] is True
    assert res["clean_publish_executed"] is True
    assert res["chain_verified"] is True


def test_version_050_consistent_across_manifests() -> None:
    assert __version__ == "0.14.0"
    assert mcp_version == "0.14.0"
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.14.0"' in pyproject
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert server["version"] == "0.14.0"
    assert server["packages"][0]["version"] == "0.14.0"
    assert len(server["description"]) <= 100
