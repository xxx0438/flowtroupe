# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Simplified run flowchart for FlowTroupe.

Turns a goal's ledger events into a simplified flow model: numbered participant
lanes with consistent per-principal colors (for example "Agent 01 · SupportBot"),
plain-language step boxes that wrap long labels without truncation (plus full
tooltips), a clearly visible setup box, auto-grouped phases for large runs
(300-1000+ events), a localized legend (en/zh), handoff and causal arrows, and
blocked/tainted markers. Renderers produce inline SVG (used by the web UI),
Mermaid text, and JSON. Everything is deterministic and read-only.
"""

from __future__ import annotations

import json
import math
from typing import Any, Dict, List, Optional, Set, Tuple
from xml.sax.saxutils import escape as _xml_escape

from flowtroupe.ledger import RunLedger
from flowtroupe.metrics import build_run_metrics, format_metrics_line, metrics_for_principal, metrics_for_task
from flowtroupe.ui_story import _Ctx, describe_event

SETUP_TYPES = frozenset({"principal.registered", "budget.updated", "goal.budget_set", "checkpoint.created"})
KEY_TYPES = frozenset(
    {
        "goal.created",
        "task.assigned",
        "input.recorded",
        "action.execution_blocked",
        "action.executed",
        "action.approved",
        "action.rejected",
        "memory.written",
        "memory.rolled_back",
        "principal.taint_cleared",
        "ledger.tamper_detected",
        "permission.granted",
        "permission.revoked",
        "permission.template_applied",
        "policy.shadow_decision",
    }
)
MAX_STEPS_DEFAULT = 30
TARGET_PHASE_COUNT = 10
MIN_READABLE_FONT_PX = 12
STEP_FONT_PX = 12.5

LANE_COLORS = [
    "#4f6bed",
    "#0f9d8a",
    "#d97706",
    "#b0418e",
    "#2f855a",
    "#c2410c",
    "#5b6b8c",
    "#7c3aed",
    "#0e7490",
    "#a16207",
]


def _lane_label(index: int, kind: str, name: str, lang: str) -> str:
    num = format(index, "02d")
    if kind == "agent":
        prefix = "智能体 " if lang == "zh" else "Agent "
    elif kind == "human":
        prefix = "人员 " if lang == "zh" else "Person "
    else:
        prefix = "自动化 " if lang == "zh" else "Automation "
    return prefix + num + " · " + name


def _stable_principal_color(pid: str, all_principal_ids: List[str]) -> str:
    """Return a deterministic color for a principal across all goal filters."""
    try:
        idx = all_principal_ids.index(pid)
    except ValueError:
        idx = sum(ord(ch) for ch in pid)
    return LANE_COLORS[idx % len(LANE_COLORS)]


def _count_phrase(done_n: int, blocked_n: int, tainted_n: int, tamper_n: int, lang: str) -> str:
    """Plain-language done / blocked / tainted counts for a phase or lane."""
    parts: List[str] = []
    if lang == "zh":
        if done_n:
            parts.append(f"已完成 {done_n}")
        if blocked_n:
            parts.append(f"已拦截 {blocked_n}")
        if tainted_n:
            parts.append(f"受污染 {tainted_n}")
        if tamper_n:
            parts.append(f"篡改 {tamper_n}")
        return "，".join(parts) if parts else "常规步骤"
    if done_n:
        parts.append(f"{done_n} done")
    if blocked_n:
        parts.append(f"{blocked_n} blocked")
    if tainted_n:
        parts.append(f"{tainted_n} tainted")
    if tamper_n:
        parts.append(f"{tamper_n} tamper")
    return ", ".join(parts) if parts else "routine steps"


def _phase_metrics_from_group(grp: List[Dict[str, Any]], lang: str) -> Dict[str, Any]:
    """Roll up known step metrics inside a phase; missing fields stay unknown."""
    duration = None
    inp = None
    out = None
    cost = None
    partial = False
    saw = False
    seen_tasks: Set[str] = set()
    for st in grp:
        tid = str(st.get("task_id") or "")
        if tid and tid in seen_tasks:
            continue
        if tid:
            seen_tasks.add(tid)
        m = st.get("metrics") or {}
        if not m:
            continue
        saw = True
        if m.get("duration_ms") is None:
            partial = True
        else:
            duration = int(m["duration_ms"]) if duration is None else duration + int(m["duration_ms"])
        if m.get("input_tokens") is None and m.get("output_tokens") is None:
            partial = True
        else:
            if m.get("input_tokens") is not None:
                inp = int(m["input_tokens"]) if inp is None else inp + int(m["input_tokens"])
            if m.get("output_tokens") is not None:
                out = int(m["output_tokens"]) if out is None else out + int(m["output_tokens"])
        if m.get("cost_usd") is None:
            partial = True
        else:
            cost = float(m["cost_usd"]) if cost is None else round(cost + float(m["cost_usd"]), 8)
        if m.get("partial"):
            partial = True
    packed = {
        "duration_ms": duration,
        "input_tokens": inp,
        "output_tokens": out,
        "cost_usd": cost,
        "partial": bool(partial and saw),
    }
    packed["label"] = format_metrics_line(packed, lang)
    return packed


def _lane_summaries_for_group(
    grp: List[Dict[str, Any]],
    lanes: List[Dict[str, Any]],
    lang: str,
) -> List[Dict[str, Any]]:
    """Per-lane done / blocked / tainted counts in lane order."""
    by_lane: Dict[Optional[str], List[Dict[str, Any]]] = {}
    for st in grp:
        by_lane.setdefault(st.get("lane"), []).append(st)
    lane_by_id = {ln["id"]: ln for ln in lanes}
    ordered_ids: List[Optional[str]] = [ln["id"] for ln in lanes if ln["id"] in by_lane]
    if None in by_lane:
        ordered_ids.append(None)
    out: List[Dict[str, Any]] = []
    for lid in ordered_ids:
        items = by_lane.get(lid) or []
        done_n = sum(1 for s in items if s.get("kind") == "done")
        blocked_n = sum(1 for s in items if s.get("kind") == "blocked")
        tainted_n = sum(1 for s in items if "tainted" in (s.get("markers") or []))
        tamper_n = sum(1 for s in items if s.get("kind") == "tamper")
        lane = lane_by_id.get(lid or "")
        if lane:
            label = str(lane.get("name") or lane.get("label") or lid)
        else:
            label = "其他参与者" if lang == "zh" else "Other participants"
        counts = _count_phrase(done_n, blocked_n, tainted_n, tamper_n, lang)
        n = len(items)
        lane_metrics = None
        if lane and lane.get("metrics"):
            lane_metrics = lane.get("metrics")
        elif items:
            lane_metrics = items[0].get("metrics")
        metrics_suffix = ""
        if lane_metrics:
            metrics_suffix = " · " + format_metrics_line(lane_metrics, lang)
        if lang == "zh":
            text = f"{label}：{counts}" if (done_n or blocked_n or tainted_n or tamper_n) else f"{label}：{n} 步"
        else:
            step_word = "step" if n == 1 else "steps"
            text = f"{label}: {counts}" if (done_n or blocked_n or tainted_n or tamper_n) else f"{label}: {n} {step_word}"
        text = text + metrics_suffix
        out.append(
            {
                "lane": lid,
                "label": label,
                "step_count": len(items),
                "done": done_n,
                "blocked": blocked_n,
                "tainted": tainted_n,
                "tamper": tamper_n,
                "text": text,
                "metrics": lane_metrics,
            }
        )
    return out


def _child_step_view(st: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": st.get("id"),
        "kind": st.get("kind"),
        "lane": st.get("lane"),
        "lane_label": st.get("lane_label"),
        "text": st.get("text"),
        "seq": st.get("seq"),
        "markers": list(st.get("markers") or []),
    }


def _rewire_edges(
    steps: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    id_map: Dict[str, str],
) -> List[Dict[str, Any]]:
    kept_ids = {s["id"] for s in steps}
    seen_edges: Set[Tuple[str, str, str]] = set()
    new_edges: List[Dict[str, Any]] = []
    for ed in edges:
        f = id_map.get(ed["from"], ed["from"])
        t = id_map.get(ed["to"], ed["to"])
        kind = str(ed.get("kind") or "sequence")
        if f != t and f in kept_ids and t in kept_ids:
            key = (f, t, kind)
            if key not in seen_edges:
                seen_edges.add(key)
                new_edges.append({"from": f, "to": t, "kind": kind})
    for i in range(len(steps) - 1):
        f = steps[i]["id"]
        t = steps[i + 1]["id"]
        if not any(e["from"] == f and e["to"] == t for e in new_edges):
            new_edges.append({"from": f, "to": t, "kind": "sequence"})
    return new_edges


def _group_into_phases(
    steps: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    *,
    lang: str,
    max_steps: int,
    lanes: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Auto-group large step sequences into readable phase summary nodes."""
    setup_steps = [s for s in steps if s.get("kind") == "setup"]
    body = [s for s in steps if s.get("kind") != "setup"]
    if not body:
        return steps, edges, []

    target_phases = max(1, min(TARGET_PHASE_COUNT, max(1, max_steps - len(setup_steps))))
    lane_list = list(lanes or [])

    raw_groups: List[List[Dict[str, Any]]] = []
    for st in body:
        tid = st.get("task_id")
        if raw_groups and tid and raw_groups[-1][0].get("task_id") == tid:
            raw_groups[-1].append(st)
        else:
            raw_groups.append([st])

    if len(raw_groups) > target_phases or (len(raw_groups) == 1 and len(body) > max_steps):
        chunk_size = math.ceil(len(body) / target_phases)
        groups = [body[i : i + chunk_size] for i in range(0, len(body), chunk_size)]
    else:
        groups = raw_groups

    phase_steps: List[Dict[str, Any]] = []
    phases_meta: List[Dict[str, Any]] = []
    old_to_phase: Dict[str, str] = {}

    for idx, grp in enumerate(groups, start=1):
        pid = "phase_" + str(idx)
        seqs: List[Any] = []
        blocked_n = 0
        done_n = 0
        tainted_n = 0
        tamper_n = 0
        lane_counts: Dict[str, int] = {}
        markers: List[str] = []
        for s in grp:
            old_to_phase[s["id"]] = pid
            seqs.extend(s.get("seqs") or ([s.get("seq")] if s.get("seq") is not None else []))
            k = s.get("kind")
            if k == "blocked":
                blocked_n += 1
            elif k == "done":
                done_n += 1
            elif k == "tamper":
                tamper_n += 1
            if "tainted" in (s.get("markers") or []):
                tainted_n += 1
            if s.get("lane"):
                ln = str(s["lane"])
                lane_counts[ln] = lane_counts.get(ln, 0) + 1

        if tamper_n:
            markers.append("tamper")
        if blocked_n:
            markers.append("blocked")
        if tainted_n:
            markers.append("tainted")
        if done_n and not blocked_n and not tamper_n:
            markers.append("done")

        phase_lane = next(iter(lane_counts)) if len(lane_counts) == 1 else None
        seq_min = min((x for x in seqs if x is not None), default=None)
        seq_max = max((x for x in seqs if x is not None), default=None)
        seq_range = f"#{seq_min}–#{seq_max}" if seq_min is not None and seq_max is not None else ""
        lane_summaries = _lane_summaries_for_group(grp, lane_list, lang)
        detail_str = _count_phrase(done_n, blocked_n, tainted_n, tamper_n, lang)
        phase_metrics = _phase_metrics_from_group(grp, lang)

        if lang == "zh":
            header = f"阶段 {idx} · {len(grp)} 步：{detail_str}"
        else:
            header = f"Phase {idx} · {len(grp)} steps: {detail_str}"
        lane_lines = [str(item["text"]) for item in lane_summaries]
        metrics_line = format_metrics_line(phase_metrics, lang)
        text = header + "\n" + metrics_line + (("\n" + "\n".join(lane_lines)) if lane_lines else "")

        sample_texts = [str(s.get("text") or "") for s in grp[:3] if s.get("text")]
        tooltip = text + ("\n• " + "\n• ".join(sample_texts) if sample_texts else "")
        children = [_child_step_view(s) for s in grp]

        phase_steps.append(
            {
                "id": pid,
                "kind": "phase",
                "lane": phase_lane,
                "text": text,
                "tooltip": tooltip,
                "seqs": seqs,
                "seq": seq_min,
                "step_count": len(grp),
                "blocked_count": blocked_n,
                "done_count": done_n,
                "tainted_count": tainted_n,
                "markers": markers,
                "lane_summaries": lane_summaries,
                "child_steps": children,
                "metrics": phase_metrics,
            }
        )
        phases_meta.append(
            {
                "id": pid,
                "index": idx,
                "step_count": len(grp),
                "seq_start": seq_min,
                "seq_end": seq_max,
                "blocked": blocked_n,
                "done": done_n,
                "tainted": tainted_n,
                "lane_summaries": lane_summaries,
                "child_steps": children,
                "text": header,
                "metrics": phase_metrics,
            }
        )

    out_steps = setup_steps + phase_steps
    new_edges = _rewire_edges(out_steps, edges, old_to_phase)
    return out_steps, new_edges, phases_meta


def _expand_phase_steps(
    grouped_steps: List[Dict[str, Any]],
    original_steps: List[Dict[str, Any]],
    original_edges: List[Dict[str, Any]],
    phases: List[Dict[str, Any]],
    expand_ids: Set[str],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Replace selected phase summary nodes with the original steps they contain."""
    by_id = {s["id"]: s for s in original_steps}
    children_of = {p["id"]: [c["id"] for c in (p.get("child_steps") or [])] for p in phases}
    out: List[Dict[str, Any]] = []
    id_map: Dict[str, str] = {}
    visible_ids: Set[str] = set()
    for st in grouped_steps:
        sid = str(st["id"])
        if st.get("kind") == "phase" and sid in expand_ids:
            for cid in children_of.get(sid, []):
                child = by_id.get(cid)
                if child is not None:
                    out.append(child)
                    id_map[cid] = cid
                    visible_ids.add(cid)
        else:
            out.append(st)
            id_map[sid] = sid
            visible_ids.add(sid)
            if st.get("kind") == "phase":
                for cid in children_of.get(sid, []):
                    id_map[cid] = sid
    for st in original_steps:
        if st["id"] not in id_map:
            id_map[st["id"]] = st["id"] if st["id"] in visible_ids else st["id"]
    return out, _rewire_edges(out, original_edges, id_map)


def _normalize_expand_phases(expand_phases: Optional[Any]) -> Set[str]:
    if not expand_phases:
        return set()
    if isinstance(expand_phases, str):
        raw = [p.strip() for p in expand_phases.split(",")]
    else:
        raw = []
        for item in expand_phases:
            raw.extend(str(item).split(","))
        raw = [p.strip() for p in raw]
    out: Set[str] = set()
    for pid in raw:
        if pid.startswith("phase_") and pid[6:].isdigit():
            out.add(pid)
    return out


def build_flow_model(
    ledger: RunLedger,
    *,
    goal_id: Optional[str] = None,
    lang: str = "en",
    include_raw: bool = False,
    max_steps: int = MAX_STEPS_DEFAULT,
    expand_phases: Optional[Any] = None,
) -> Dict[str, Any]:
    """Build a deterministic simplified flow model for one goal (or the whole ledger)."""
    from flowtroupe.ui import build_timeline_payload
    from flowtroupe.ui_story import assign_numbers

    lang = "zh" if str(lang).lower().startswith("zh") else "en"
    ctx = _Ctx(ledger, include_raw)
    all_principal_ids = list(ctx.principals.keys())
    run_metrics = build_run_metrics(ledger, goal_id=goal_id, lang=lang)

    # One timeline replay is enough: goal filtering happens below, and setup
    # principal.registered rows are kept even when they have no goal_id.
    tl = build_timeline_payload(ledger, goal_id=None, include_raw=include_raw).get("timeline", [])
    flags = {}
    for item in tl:
        if goal_id is None or item.get("goal_id") == goal_id or item.get("event_type") == "principal.registered":
            flags[item.get("event_id")] = item

    events = []
    for e in ledger.list_events():
        if e.event_id not in flags:
            continue
        item = e.model_dump(mode="json")
        f = flags[e.event_id]
        for k in ("signature_valid", "chain_valid", "action_meta", "tainted"):
            if k in f:
                item[k] = f[k]
        events.append(item)
    events.sort(key=lambda item: item.get("seq") or 0)

    order: List[str] = []
    order_set: Set[str] = set()
    for ev in events:
        payload = ev.get("payload") or {}
        for pid in (
            ev.get("actor_id"),
            payload.get("to"),
            payload.get("agent_id"),
            ev.get("entity_id") if ev.get("entity_type") == "principal" else None,
        ):
            if pid and pid in ctx.principals and pid not in order_set:
                order.append(pid)
                order_set.add(pid)
    if goal_id is None:
        for pid in sorted(ctx.principals):
            if pid not in order_set:
                order.append(pid)
                order_set.add(pid)

    lanes: List[Dict[str, Any]] = []
    lane_of: Dict[str, Dict[str, Any]] = {}
    buckets: Dict[str, str] = {}
    for pid in order:
        kind = ctx.principals[pid].get("kind") or "agent"
        buckets[pid] = "agent" if kind == "agent" else ("human" if kind == "human" else "automation")
    assigned = assign_numbers(ctx, order, buckets)
    for pid in order:
        info = ctx.principals[pid]
        kind = info.get("kind") or "agent"
        number = assigned[pid]
        lane = {
            "id": pid,
            "name": info.get("name") or pid,
            "kind": kind,
            "number": number,
            "label": _lane_label(number, kind, info.get("name") or pid, lang),
            "color": _stable_principal_color(pid, all_principal_ids),
            "metrics": metrics_for_principal(run_metrics, pid),
        }
        lanes.append(lane)
        lane_of[pid] = lane

    setup = [ev for ev in events if ev.get("event_type") in SETUP_TYPES]
    steps: List[Dict[str, Any]] = []
    if setup:
        names = [
            lane_of[str(ev.get("entity_id"))]["label"]
            for ev in setup
            if ev.get("event_type") == "principal.registered" and str(ev.get("entity_id")) in lane_of
        ]
        if lang == "zh":
            text = f"准备阶段：{len(setup)} 条初始化记录（{len(names)} 位参与者）" if names else f"准备阶段：{len(setup)} 条设置记录已折叠"
        else:
            text = f"Setup: {len(setup)} setup records ({len(names)} participants)" if names else f"Setup: {len(setup)} setup records collapsed"
        tooltip = text + ("\n" + ", ".join(names) if names else "")
        steps.append(
            {
                "id": "setup",
                "kind": "setup",
                "lane": None,
                "text": text,
                "tooltip": tooltip,
                "seqs": [ev.get("seq") for ev in setup],
                "seq": setup[0].get("seq"),
                "event_id": setup[0].get("event_id"),
                "occurred_at": setup[0].get("occurred_at"),
                "markers": [],
                "participants": names,
            }
        )

    task_step: Dict[str, str] = {}
    action_step: Dict[str, str] = {}
    edges: List[Dict[str, Any]] = []
    prev_step_id: Optional[str] = steps[0]["id"] if steps else None
    collapsed_minor = 0

    for ev in events:
        etype = str(ev.get("event_type") or "")
        if etype in SETUP_TYPES:
            continue
        if etype not in KEY_TYPES:
            collapsed_minor += 1
            continue
        payload = ev.get("payload") or {}
        if etype == "input.recorded" and payload.get("source_type") != "untrusted":
            collapsed_minor += 1
            continue
        if etype == "memory.written" and not payload.get("tainted"):
            collapsed_minor += 1
            continue
        sid = "s" + str(ev.get("seq"))
        actor = str(ev.get("actor_id") or "")
        lane = lane_of.get(actor)
        if etype == "task.assigned" and str(payload.get("to") or "") in lane_of:
            lane = lane_of[str(payload.get("to"))]
        markers: List[str] = []
        kind = "step"
        if etype in ("action.execution_blocked", "action.rejected"):
            kind = "blocked"
            markers.append("blocked")
        elif etype == "action.executed":
            kind = "done"
            markers.append("done")
        elif etype == "ledger.tamper_detected":
            kind = "tamper"
            markers.append("tamper")
        if etype == "input.recorded" or payload.get("tainted") is True or etype == "principal.tainted":
            markers.append("tainted")
        if etype == "task.assigned":
            kind = (
                "handoff"
                if (payload.get("parent_task_id") or ctx.principals.get(str(payload.get("from") or ""), {}).get("kind") == "agent")
                else "task"
            )
        desc = describe_event(ev, ctx, lang)
        steps.append(
            {
                "id": sid,
                "kind": kind,
                "lane": lane["id"] if lane else None,
                "lane_label": lane["label"] if lane else None,
                "text": desc,
                "tooltip": f"#{ev.get('seq')} · {desc}",
                "seq": ev.get("seq"),
                "seqs": [ev.get("seq")],
                "event_id": ev.get("event_id"),
                "event_type": etype,
                "occurred_at": ev.get("occurred_at"),
                "task_id": ev.get("task_id"),
                "markers": markers,
                "metrics": metrics_for_task(run_metrics, ev.get("task_id")),
            }
        )
        if etype == "task.assigned":
            task_step[str(ev.get("entity_id"))] = sid
            parent = payload.get("parent_task_id")
            if parent and str(parent) in task_step:
                edges.append({"from": task_step[str(parent)], "to": sid, "kind": "handoff"})
            elif prev_step_id:
                edges.append({"from": prev_step_id, "to": sid, "kind": "sequence"})
        elif etype.startswith("action."):
            aid = str(ev.get("entity_id"))
            if aid in action_step:
                edges.append({"from": action_step[aid], "to": sid, "kind": "causal"})
            elif ev.get("task_id") and str(ev.get("task_id")) in task_step:
                edges.append({"from": task_step[str(ev.get("task_id"))], "to": sid, "kind": "causal"})
            elif prev_step_id:
                edges.append({"from": prev_step_id, "to": sid, "kind": "sequence"})
            action_step[aid] = sid
        elif prev_step_id:
            edges.append({"from": prev_step_id, "to": sid, "kind": "sequence"})
        prev_step_id = sid

    summarized = False
    phases: List[Dict[str, Any]] = []
    original_steps = list(steps)
    original_edges = list(edges)
    expand_ids = _normalize_expand_phases(expand_phases)
    if len(steps) > max_steps:
        summarized = True
        grouped_steps, grouped_edges, phases = _group_into_phases(
            steps, edges, lang=lang, max_steps=max_steps, lanes=lanes
        )
        if expand_ids:
            known = {p["id"] for p in phases}
            expand_ids = {pid for pid in expand_ids if pid in known}
            steps, edges = _expand_phase_steps(grouped_steps, original_steps, original_edges, phases, expand_ids)
        else:
            steps, edges = grouped_steps, grouped_edges
        for phase in phases:
            phase["expanded"] = phase["id"] in expand_ids

    used_lanes = {s.get("lane") for s in original_steps if s.get("lane")}
    if not used_lanes:
        used_lanes = {s.get("lane") for s in steps if s.get("lane")}
    lanes_out = [ln for ln in lanes if ln["id"] in used_lanes] or lanes
    goal = ctx.goals.get(goal_id or "")
    title = goal.name if goal else ("全部运行" if lang == "zh" else "All runs")
    return {
        "lang": lang,
        "goal_id": goal_id,
        "title": title,
        "lanes": lanes_out,
        "steps": steps,
        "edges": edges,
        "phases": phases,
        "collapsed_minor_events": collapsed_minor,
        "summarized": summarized,
        "expanded_phases": sorted(expand_ids) if summarized else [],
        "min_readable_font_px": MIN_READABLE_FONT_PX,
        "read_only": True,
        "metrics": run_metrics,
    }


def _char_w(ch: str) -> int:
    return 2 if ord(ch) > 0x2E80 else 1


def _wrap(text: str, width: int, max_lines: Optional[int] = None) -> List[str]:
    """Wrap text by visual width (CJK chars count double) without truncating by default."""
    if width < 4:
        width = 4
    lines: List[str] = []
    cur = ""
    cur_w = 0
    tokens: List[str] = []
    buf = ""
    for ch in text:
        if ch == "\n":
            if buf:
                tokens.append(buf)
                buf = ""
            tokens.append("\n")
        elif ord(ch) > 0x2E80:
            if buf:
                tokens.append(buf)
                buf = ""
            tokens.append(ch)
        elif ch == " ":
            buf += ch
            tokens.append(buf)
            buf = ""
        else:
            buf += ch
    if buf:
        tokens.append(buf)

    for tok in tokens:
        if tok == "\n":
            lines.append(cur.rstrip())
            cur = ""
            cur_w = 0
            continue
        w = sum(_char_w(c) for c in tok)
        if w > width:
            if cur.strip():
                lines.append(cur.rstrip())
                cur = ""
                cur_w = 0
            piece = ""
            pw = 0
            for ch in tok.lstrip():
                cw = _char_w(ch)
                if piece and pw + cw > width:
                    lines.append(piece)
                    piece = ch
                    pw = cw
                else:
                    piece += ch
                    pw += cw
            cur = piece
            cur_w = pw
        elif cur and cur_w + w > width:
            lines.append(cur.rstrip())
            cur = tok.lstrip()
            cur_w = sum(_char_w(c) for c in cur)
        else:
            cur += tok
            cur_w += w
    if cur.strip():
        lines.append(cur.rstrip())
    if max_lines is not None and len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = (lines[-1][:-1] if len(lines[-1]) > 1 else lines[-1]) + "…"
    return lines or [""]


def _render_legend_svg(lang: str, has_phases: bool, y: float) -> str:
    """Render a compact localized legend bar explaining node states and edge types."""
    e = _xml_escape
    items = (
        [
            ("setup", "#eef2ff", "#4f46e5", "准备阶段" if lang == "zh" else "Setup"),
            ("done", "#f0fdf4", "#16a34a", "✓ 已执行" if lang == "zh" else "✓ Executed"),
            ("blocked", "#fef2f2", "#dc2626", "⛔ 已拦截" if lang == "zh" else "⛔ Blocked"),
            ("tainted", "#fffbeb", "#d97706", "⚠ 污染" if lang == "zh" else "⚠ Tainted"),
        ]
        + (
            [("phase", "#f1f5f9", "#475569", "阶段聚合" if lang == "zh" else "Auto-phase")]
            if has_phases
            else []
        )
    )
    parts: List[str] = ['<g class="ft-legend" aria-label="Legend">']
    x = 20.0
    for _cls, fill, stroke, label in items:
        pill_w = max(78, sum(_char_w(c) for c in label) * 7 + 26)
        parts.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{pill_w:.1f}" height="22" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>'
        )
        parts.append(
            f'<text x="{x + pill_w / 2:.1f}" y="{y + 15:.1f}" font-size="12" font-weight="600" fill="#1e293b" text-anchor="middle">{e(label)}</text>'
        )
        x += pill_w + 10
    edge_items = [
        ("#4f6bed", "", "交接" if lang == "zh" else "Handoff"),
        ("#64748b", "", "因果" if lang == "zh" else "Causal"),
        ("#94a3b8", ' stroke-dasharray="4 3"', "顺序" if lang == "zh" else "Sequence"),
    ]
    x += 6
    for stroke, dash, label in edge_items:
        parts.append(
            f'<line x1="{x:.1f}" y1="{y + 11:.1f}" x2="{x + 22:.1f}" y2="{y + 11:.1f}" stroke="{stroke}" stroke-width="2"{dash}/>'
        )
        parts.append(
            f'<text x="{x + 28:.1f}" y="{y + 15:.1f}" font-size="12" fill="#475569">{e(label)}</text>'
        )
        x += 28 + sum(_char_w(c) for c in label) * 7 + 14
    parts.append("</g>")
    return "".join(parts)


def render_svg(model: Dict[str, Any]) -> str:
    """Render the flow model as a self-contained inline SVG (all text escaped)."""
    lang = model.get("lang", "en")
    lanes = model.get("lanes", [])
    steps = model.get("steps", [])
    has_phases = bool(model.get("phases")) or any(st.get("kind") == "phase" for st in steps)
    lane_index = {ln["id"]: i for i, ln in enumerate(lanes)}

    label_w = 250
    has_phase_cards = any(st.get("kind") == "phase" for st in steps)
    col_w = 280 if has_phase_cards else 248
    box_w = 248 if has_phase_cards else 216
    line_h = 16
    min_lane_h = 72 if has_phase_cards else 112
    top = 92
    e = _xml_escape

    wrapped_lines: Dict[str, List[str]] = {}
    step_req_h: Dict[str, int] = {}
    lane_heights: List[int] = [min_lane_h for _ in range(max(1, len(lanes)))]
    spanning_h = 0

    for st in steps:
        kind = st.get("kind")
        wrap_w = 30 if kind in ("setup", "summary", "phase") else 28
        lines = _wrap(str(st.get("text") or ""), wrap_w, max_lines=None)
        wrapped_lines[st["id"]] = lines
        badge_extra = 22 if kind in ("setup", "phase") else 0
        req_h = max(72, len(lines) * line_h + 28 + badge_extra)
        step_req_h[st["id"]] = req_h
        lane_id = st.get("lane")
        if lane_id in lane_index:
            li = lane_index[lane_id]
            lane_heights[li] = max(lane_heights[li], req_h + 28)
        elif kind in ("setup", "phase", "summary"):
            spanning_h = max(spanning_h, req_h)

    lane_label_lines: List[List[str]] = []
    for i, ln in enumerate(lanes):
        label = str(ln["label"])
        metrics = ln.get("metrics") or {}
        if metrics.get("label"):
            label = label + "\n" + str(metrics.get("label"))
        ll = _wrap(label, 28, max_lines=None)
        lane_label_lines.append(ll)
        lane_heights[i] = max(lane_heights[i], len(ll) * 18 + 32)

    lane_ys: List[int] = []
    cur_y = top
    for lh in lane_heights:
        lane_ys.append(cur_y)
        cur_y += lh
    total_lanes_h = cur_y - top
    if spanning_h:
        # Spanning setup/phase cards sit at the top and must fit without stretching
        # to the full lane stack.
        height_needed = top + spanning_h + 24
        if height_needed > cur_y + 24:
            extra = height_needed - (cur_y + 24)
            if lane_heights:
                lane_heights[-1] += extra
                cur_y += extra
                total_lanes_h = cur_y - top

    n_cols = max(1, len(steps))
    width = max(760, label_w + n_cols * col_w + 28)
    height = cur_y + 24

    out: List[str] = []
    out.append(
        '<svg xmlns="http://www.w3.org/2000/svg" class="ft-flow" role="img" width="'
        + str(width)
        + '" height="'
        + str(height)
        + '" viewBox="0 0 '
        + str(width)
        + " "
        + str(height)
        + '" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif">'
    )
    out.append("<title>" + e(str(model.get("title", ""))) + "</title>")
    out.append(
        '<defs><marker id="ft-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b"/></marker>'
        '<marker id="ft-arrow-h" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#4f6bed"/></marker></defs>'
    )
    out.append('<rect x="0" y="0" width="' + str(width) + '" height="' + str(height) + '" class="ft-flow-bg" fill="#ffffff"/>')
    # Title is already shown in the page heading; keep a short chart caption only when standalone SVG is opened.
    out.append('<text x="20" y="34" font-size="17" font-weight="700" fill="#0f172a" class="ft-flow-title">' + e(str(model.get("title", ""))) + "</text>")
    out.append(_render_legend_svg(lang, has_phases, 50))

    for i, ln in enumerate(lanes):
        y = lane_ys[i]
        lh = lane_heights[i]
        bg = "#f8fafc" if i % 2 == 0 else "#f1f5f9"
        out.append('<rect x="0" y="' + str(y) + '" width="' + str(width) + '" height="' + str(lh) + '" fill="' + bg + '" class="ft-lane-bg"/>')
        out.append('<rect x="0" y="' + str(y) + '" width="7" height="' + str(lh) + '" fill="' + ln["color"] + '"/>')
        out.append('<g class="ft-lane-header"><title>' + e(str(ln["label"])) + "</title>")
        ll = lane_label_lines[i]
        ly = y + lh / 2 + 5 - (len(ll) - 1) * 9
        for li, line in enumerate(ll):
            out.append(
                '<text x="20" y="'
                + format(ly + li * 18, ".1f")
                + '" font-size="13.5" font-weight="600" fill="#1e293b" class="ft-lane-label">'
                + e(line)
                + "</text>"
            )
        out.append("</g>")

    pos: Dict[str, Tuple[float, float, float, float]] = {}
    for col, st in enumerate(steps):
        x = label_w + col * col_w + (col_w - box_w) / 2
        lane_id = st.get("lane")
        kind = st.get("kind")
        h = float(step_req_h[st["id"]])
        if lane_id in lane_index and kind not in ("setup", "phase"):
            li = lane_index[lane_id]
            lh = lane_heights[li]
            y = lane_ys[li] + max(10.0, (lh - h) / 2)
        elif lane_id in lane_index and kind == "phase":
            li = lane_index[lane_id]
            y = lane_ys[li] + 10
        else:
            y = top + 12
        pos[st["id"]] = (x, y, float(box_w), h)

    for ed in model.get("edges", []):
        a = pos.get(ed["from"])
        b = pos.get(ed["to"])
        if not a or not b:
            continue
        x1 = a[0] + a[2]
        y1 = a[1] + a[3] / 2
        x2 = b[0]
        y2 = b[1] + b[3] / 2
        if ed.get("kind") == "handoff":
            stroke, marker, dash = "#4f6bed", "ft-arrow-h", ""
        elif ed.get("kind") == "causal":
            stroke, marker, dash = "#64748b", "ft-arrow", ""
        else:
            stroke, marker, dash = "#94a3b8", "ft-arrow", ' stroke-dasharray="4 4"'
        mx = (x1 + x2) / 2
        out.append(
            '<path d="M '
            + format(x1, ".1f")
            + " "
            + format(y1, ".1f")
            + " C "
            + format(mx, ".1f")
            + " "
            + format(y1, ".1f")
            + ", "
            + format(mx, ".1f")
            + " "
            + format(y2, ".1f")
            + ", "
            + format(x2 - 2, ".1f")
            + " "
            + format(y2, ".1f")
            + '" fill="none" stroke="'
            + stroke
            + '" stroke-width="1.8"'
            + dash
            + ' marker-end="url(#'
            + marker
            + ')"/>'
        )

    for st in steps:
        x, y, w, h = pos[st["id"]]
        kind = st.get("kind")
        markers = st.get("markers") or []
        if kind == "blocked":
            fill, stroke, txt, sw = "#fef2f2", "#dc2626", "#7f1d1d", "1.8"
        elif kind == "done":
            fill, stroke, txt, sw = "#f0fdf4", "#16a34a", "#14532d", "1.8"
        elif kind == "tamper":
            fill, stroke, txt, sw = "#fef2f2", "#991b1b", "#7f1d1d", "2.0"
        elif kind == "setup":
            fill, stroke, txt, sw = "#eef2ff", "#4f46e5", "#1e1b4b", "2.0"
        elif kind == "phase":
            if "blocked" in markers or "tamper" in markers:
                fill, stroke, txt, sw = "#fff7ed", "#c2410c", "#7c2d12", "2.0"
            elif "tainted" in markers:
                fill, stroke, txt, sw = "#fffbeb", "#d97706", "#78350f", "2.0"
            else:
                fill, stroke, txt, sw = "#f1f5f9", "#475569", "#0f172a", "1.9"
        elif kind == "summary":
            fill, stroke, txt, sw = "#f1f5f9", "#475569", "#0f172a", "1.8"
        elif "tainted" in markers:
            fill, stroke, txt, sw = "#fffbeb", "#d97706", "#78350f", "1.8"
        else:
            fill, stroke, txt, sw = "#ffffff", "#94a3b8", "#0f172a", "1.6"

        lane = next((ln for ln in lanes if ln["id"] == st.get("lane")), None)
        accent = lane["color"] if lane else ("#4f46e5" if kind == "setup" else "#475569")
        seq_attr = "" if st.get("seq") is None else ' data-seq="' + e(str(st.get("seq"))) + '"'
        tooltip_text = str(st.get("tooltip") or st.get("text") or "")
        out.append(
            '<g class="ft-step ft-step-'
            + e(str(kind))
            + '" data-step="'
            + e(str(st["id"]))
            + '" data-kind="'
            + e(str(kind or "step"))
            + '"'
            + seq_attr
            + ' tabindex="0" role="button">'
        )
        out.append("<title>" + e(tooltip_text) + "</title>")
        dash = ' stroke-dasharray="6 4"' if kind == "summary" else ""
        out.append(
            '<rect x="'
            + format(x, ".1f")
            + '" y="'
            + format(y, ".1f")
            + '" width="'
            + str(w)
            + '" height="'
            + format(h, ".1f")
            + '" rx="10" fill="'
            + fill
            + '" stroke="'
            + stroke
            + '" stroke-width="'
            + sw
            + '"'
            + dash
            + "/>"
        )
        if kind not in ("setup", "summary"):
            out.append(
                '<rect x="'
                + format(x, ".1f")
                + '" y="'
                + format(y + 10, ".1f")
                + '" width="5" height="'
                + format(max(12.0, h - 20), ".1f")
                + '" rx="2.5" fill="'
                + accent
                + '"/>'
            )

        icon = ""
        if kind == "blocked":
            icon = "⛔ "
        elif kind == "done":
            icon = "✓ "
        elif "tainted" in markers:
            icon = "⚠ "

        lines = wrapped_lines[st["id"]]
        badge_offset = 0.0
        if kind in ("setup", "phase"):
            badge_label = ("准备阶段" if lang == "zh" else "SETUP") if kind == "setup" else ("阶段聚合" if lang == "zh" else "PHASE")
            badge_fill = "#4f46e5" if kind == "setup" else stroke
            out.append(
                '<rect x="'
                + format(x + w / 2 - 42, ".1f")
                + '" y="'
                + format(y + 10, ".1f")
                + '" width="84" height="18" rx="9" fill="'
                + badge_fill
                + '"/>'
            )
            out.append(
                '<text x="'
                + format(x + w / 2, ".1f")
                + '" y="'
                + format(y + 22.5, ".1f")
                + '" font-size="12" font-weight="700" fill="#ffffff" text-anchor="middle">'
                + e(badge_label)
                + "</text>"
            )
            badge_offset = 14.0

        total_h = line_h * len(lines)
        start_y = y + badge_offset + (h - badge_offset) / 2 - total_h / 2 + 12
        centered = kind in ("setup", "summary", "phase")
        for i, line in enumerate(lines):
            prefix = icon if i == 0 else ""
            anchor_x = x + w / 2 if centered else x + 15
            anchor = ' text-anchor="middle"' if centered else ""
            weight = ' font-weight="600"' if kind in ("setup", "phase") and i == 0 else ""
            out.append(
                '<text x="'
                + format(anchor_x, ".1f")
                + '" y="'
                + format(start_y + i * line_h, ".1f")
                + '" font-size="'
                + str(STEP_FONT_PX)
                + '" fill="'
                + txt
                + '"'
                + weight
                + anchor
                + ">"
                + e(prefix + line)
                + "</text>"
            )
        out.append("</g>")
    out.append("</svg>")
    return "".join(out)


def _mermaid_text(text: str) -> str:
    return (
        str(text)
        .replace("&", "#38;")
        .replace('"', "#quot;")
        .replace("<", "#60;")
        .replace(">", "#62;")
        .replace("[", "#91;")
        .replace("]", "#93;")
        .replace("(", "#40;")
        .replace(")", "#41;")
        .replace("{", "#123;")
        .replace("}", "#125;")
        .replace("`", "#96;")
        .replace("|", "#124;")
        .replace("\n", " ")
        .replace("\r", " ")
        .replace("\t", " ")
    )


def render_mermaid(model: Dict[str, Any]) -> str:
    """Render the flow model as Mermaid flowchart text grouped by lane."""
    lines = ["flowchart LR"]
    lanes = model.get("lanes", [])
    steps = model.get("steps", [])
    by_lane: Dict[Optional[str], List[Dict[str, Any]]] = {}
    for st in steps:
        by_lane.setdefault(st.get("lane"), []).append(st)
    shared = by_lane.get(None, [])
    for st in shared:
        lines.append("  " + st["id"] + '(["' + _mermaid_text(st["text"]) + '"])')
    for ln in lanes:
        lane_title = str(ln["label"])
        metrics_label = (ln.get("metrics") or {}).get("label")
        if metrics_label:
            lane_title = lane_title + " | " + str(metrics_label)
        lines.append('  subgraph lane_' + _mermaid_text(ln["id"]) + '["' + _mermaid_text(lane_title) + '"]')
        for st in by_lane.get(ln["id"], []):
            label = _mermaid_text(st["text"])
            if st.get("kind") == "blocked":
                lines.append("    " + st["id"] + '{{"' + label + '"}}')
            else:
                lines.append("    " + st["id"] + '["' + label + '"]')
        lines.append("  end")
    for ed in model.get("edges", []):
        arrow = "==>" if ed.get("kind") == "handoff" else ("-.->" if ed.get("kind") == "sequence" else "-->")
        lines.append("  " + ed["from"] + " " + arrow + " " + ed["to"])
    blocked = [st["id"] for st in steps if st.get("kind") == "blocked"]
    if blocked:
        lines.append("  classDef blocked fill:#fef2f2,stroke:#dc2626,color:#7f1d1d")
        lines.append("  class " + ",".join(blocked) + " blocked")
    return "\n".join(lines) + "\n"


def render_json(model: Dict[str, Any]) -> str:
    return json.dumps(model, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def render_flow(model: Dict[str, Any], fmt: str) -> str:
    if fmt == "svg":
        return render_svg(model)
    if fmt == "mermaid":
        return render_mermaid(model)
    if fmt == "json":
        return render_json(model)
    raise ValueError("Unsupported flow format: " + str(fmt))
