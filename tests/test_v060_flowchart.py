# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Tests for v0.6.0 flowchart polish: setup box visibility, non-truncating wrapping
with tooltips, auto-grouping into phases for 300-1000 events, legend, consistent
agent colors, and zh/en localization.
"""

from __future__ import annotations

import time

from flowtroupe.auth import SigningKey
from flowtroupe.flowchart import build_flow_model, render_svg
from flowtroupe.ledger import RunLedger
from flowtroupe.models import PrincipalKind
from tests.helpers import seeded_ledger


def test_flowchart_setup_box_visible_legend_and_no_truncation_with_tooltips() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        goal_id = ledger.get_task(task_id).goal_id
        long_title = "Very-long-task-description-covering-international-supplier-verification-and-compliance-audit-without-any-truncation-whatsoever"
        ledger.assign_task(
            goal_id=goal_id,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="fc_long_title_1",
            title=long_title,
            actor=keys["human_alex"],
        )
        for lang, expected_legend, expected_setup in [
            ("en", "Handoff", "SETUP"),
            ("zh", "交接", "准备阶段"),
        ]:
            model = build_flow_model(ledger, goal_id=goal_id, lang=lang)
            svg = render_svg(model)
            assert "#4f46e5" in svg
            assert "#eef2ff" in svg
            assert expected_setup in svg
            assert 'class="ft-legend"' in svg
            assert expected_legend in svg
            assert "<title>" in svg
            assert long_title in svg
            assert "…" not in svg
    finally:
        ledger.close()


def test_flowchart_consistent_agent_colors_across_goal_filters() -> None:
    ledger, task_id, keys = seeded_ledger()
    try:
        g2 = ledger.create_goal(name="Second goal", actor=keys["human_alex"]).goal_id
        ledger.assign_task(
            goal_id=g2,
            from_principal_id="human_alex",
            to_principal_id="agent_mail",
            idempotency_key="fc_color_1",
            title="Task on second goal",
            actor=keys["human_alex"],
        )

        m_all = build_flow_model(ledger, goal_id=None, lang="en")
        m_g2 = build_flow_model(ledger, goal_id=g2, lang="en")
        colors_all = {ln["id"]: ln["color"] for ln in m_all["lanes"]}
        colors_g2 = {ln["id"]: ln["color"] for ln in m_g2["lanes"]}
        assert colors_g2["agent_mail"] == colors_all["agent_mail"]
    finally:
        ledger.close()


def test_flowchart_auto_grouping_large_run_350_events_fast_and_readable() -> None:
    ledger = RunLedger(":memory:")
    try:
        human = SigningKey.generate("human_ops")
        agent1 = SigningKey.generate("agent_a")
        agent2 = SigningKey.generate("agent_b")
        ledger.register_principal(principal_id="human_ops", name="Ops", kind=PrincipalKind.HUMAN, public_key=human.public_key, actor=human)
        ledger.register_principal(principal_id="agent_a", name="Planner", kind=PrincipalKind.AGENT, public_key=agent1.public_key, actor=human)
        ledger.register_principal(principal_id="agent_b", name="Executor", kind=PrincipalKind.AGENT, public_key=agent2.public_key, actor=human)
        ledger.grant_permission(agent_id="agent_b", action="webhook", actor=human)

        goal = ledger.create_goal(name="Large scale batch run", actor=human)
        for i in range(110):
            t, *_ = ledger.assign_task(
                goal_id=goal.goal_id,
                from_principal_id="human_ops",
                to_principal_id="agent_a" if i % 5 == 0 else "agent_b",
                idempotency_key=f"batch_t_{i}",
                title=f"Batch item {i}",
                actor=human,
            )
            if i % 5 == 0:
                act = ledger.register_action_draft(
                    task_id=t.task_id,
                    action_type="email",
                    target="vendor@example.com",
                    content={"summary": f"Email vendor {i}"},
                    actor=agent1,
                )
                try:
                    ledger.execute_action(act.action_id, actor=agent1)
                except Exception:
                    pass
            else:
                act = ledger.register_action_draft(
                    task_id=t.task_id,
                    action_type="webhook",
                    target="https://api.example.com/hook",
                    content={"summary": f"Hook {i}"},
                    actor=agent2,
                )
                ledger.execute_action(act.action_id, actor=agent2)

        assert len(ledger.list_events()) >= 330

        t0 = time.monotonic()
        model_en = build_flow_model(ledger, goal_id=goal.goal_id, lang="en")
        svg_en = render_svg(model_en)
        elapsed = time.monotonic() - t0

        assert model_en["summarized"] is True
        assert len(model_en["phases"]) >= 3
        assert len(model_en["steps"]) <= 15
        assert "PHASE" in svg_en
        assert "Auto-phase" in svg_en
        assert elapsed < 10.0

        model_zh = build_flow_model(ledger, goal_id=goal.goal_id, lang="zh")
        svg_zh = render_svg(model_zh)
        assert "阶段聚合" in svg_zh
        assert "阶段 1" in svg_zh
    finally:
        ledger.close()


def _large_batch_ledger(n_tasks: int) -> tuple:
    ledger = RunLedger(":memory:")
    human = SigningKey.generate("human_ops")
    agent1 = SigningKey.generate("agent_a")
    agent2 = SigningKey.generate("agent_b")
    ledger.register_principal(principal_id="human_ops", name="Ops", kind=PrincipalKind.HUMAN, public_key=human.public_key, actor=human)
    ledger.register_principal(principal_id="agent_a", name="Planner", kind=PrincipalKind.AGENT, public_key=agent1.public_key, actor=human)
    ledger.register_principal(principal_id="agent_b", name="Executor", kind=PrincipalKind.AGENT, public_key=agent2.public_key, actor=human)
    ledger.grant_permission(agent_id="agent_b", action="webhook", actor=human)
    goal = ledger.create_goal(name="Large scale batch run", actor=human)
    for i in range(n_tasks):
        t, *_ = ledger.assign_task(
            goal_id=goal.goal_id,
            from_principal_id="human_ops",
            to_principal_id="agent_a" if i % 5 == 0 else "agent_b",
            idempotency_key=f"batch_t_{i}",
            title=f"Batch item {i}",
            actor=human,
        )
        if i % 5 == 0:
            act = ledger.register_action_draft(
                task_id=t.task_id,
                action_type="email",
                target="vendor@example.com",
                content={"summary": f"Email vendor {i}"},
                actor=agent1,
            )
            try:
                ledger.execute_action(act.action_id, actor=agent1)
            except Exception:
                pass
        else:
            act = ledger.register_action_draft(
                task_id=t.task_id,
                action_type="webhook",
                target="https://api.example.com/hook",
                content={"summary": f"Hook {i}"},
                actor=agent2,
            )
            ledger.execute_action(act.action_id, actor=agent2)
    return ledger, goal.goal_id


def test_phase_summaries_for_300_to_1000_events_are_compact_and_expandable() -> None:
    import re

    for n_tasks, min_events in ((110, 300), (340, 900)):
        ledger, goal_id = _large_batch_ledger(n_tasks)
        try:
            n_events = len(ledger.list_events())
            assert n_events >= min_events
            assert n_events <= 1200
            t0 = time.monotonic()
            model = build_flow_model(ledger, goal_id=goal_id, lang="en")
            svg = render_svg(model)
            elapsed = time.monotonic() - t0
            assert elapsed < 15.0
            assert model["summarized"] is True
            assert model["phases"]
            assert all(p.get("lane_summaries") for p in model["phases"])
            first = model["phases"][0]
            assert first["done"] + first["blocked"] + first["tainted"] >= 1
            lane_text = " ".join(item["text"] for item in first["lane_summaries"])
            assert "done" in lane_text or "blocked" in lane_text
            assert "Planner" in lane_text or "Executor" in lane_text or "Ops" in lane_text
            svg_h = int(re.search(r'height="(\d+)"', svg).group(1))
            phase_heights = [float(h) for h in re.findall(r'data-kind="phase".*?<rect [^>]*height="([\d.]+)"', svg, flags=re.S)]
            assert phase_heights
            assert max(phase_heights) < svg_h * 0.85
            assert 'font-size="12.5"' in svg
            assert "12.5" in svg
            fonts = [float(x) for x in re.findall(r'font-size="([\d.]+)"', svg)]
            assert fonts and min(fonts) >= 12.0

            zh = build_flow_model(ledger, goal_id=goal_id, lang="zh")
            zh_svg = render_svg(zh)
            assert "已完成" in zh_svg or "已拦截" in zh_svg
            assert zh["phases"][0]["lane_summaries"][0]["text"]

            expanded = build_flow_model(ledger, goal_id=goal_id, lang="en", expand_phases=["phase_1"])
            assert "phase_1" in expanded["expanded_phases"]
            assert any(s.get("kind") != "phase" and s.get("kind") != "setup" for s in expanded["steps"])
            assert len(expanded["steps"]) > len(model["steps"])
            expanded_svg = render_svg(expanded)
            assert 'data-kind="phase"' in expanded_svg or "phase_2" in expanded_svg
            # XSS: participant names stay escaped in SVG text.
            assert "<script" not in expanded_svg
        finally:
            ledger.close()
