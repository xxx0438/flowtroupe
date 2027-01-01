# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Simplified run flowchart for FlowTroupe.

Turns a goal's ledger events into a simplified flow model: numbered participant
lanes (for example "Agent 01 · SupportBot"), plain-language step boxes, handoff
and causal arrows, blocked/tainted markers, routine setup collapsed into one
step, and long runs summarized. Renderers produce inline SVG (used by the web
UI), Mermaid text, and JSON. Everything is deterministic and read-only.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape as _xml_escape

from flowtroupe.ledger import RunLedger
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
    }
)
MAX_STEPS_DEFAULT = 40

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


def build_flow_model(
    ledger: RunLedger,
    *,
    goal_id: Optional[str] = None,
    lang: str = "en",
    include_raw: bool = False,
    max_steps: int = MAX_STEPS_DEFAULT,
) -> Dict[str, Any]:
    """Build a deterministic simplified flow model for one goal (or the whole ledger)."""
    from flowtroupe.ui import build_timeline_payload

    lang = "zh" if str(lang).lower().startswith("zh") else "en"
    ctx = _Ctx(ledger, include_raw)
    # Use the stored payloads directly so names and titles stay readable; targets are
    # masked by the story layer unless include_raw is set. Verification flags come
    # from the timeline report.
    tl = build_timeline_payload(ledger, goal_id=goal_id, include_raw=include_raw).get("timeline", [])
    flags = {item.get("event_id"): item for item in tl}
    if goal_id is not None:
        for item in build_timeline_payload(ledger, goal_id=None, include_raw=include_raw).get("timeline", []):
            if item.get("event_type") == "principal.registered" and item.get("event_id") not in flags:
                flags[item.get("event_id")] = item
    events = []
    for e in ledger.list_events():
        if e.event_id not in flags:
            continue
        item = e.model_dump(mode="json")
        for k in ("signature_valid", "chain_valid", "action_meta", "tainted"):
            if k in flags[e.event_id]:
                item[k] = flags[e.event_id][k]
        events.append(item)
    events.sort(key=lambda item: item.get("seq") or 0)

    # Stable numbering: order of first appearance in the ledger, agents and people counted separately.
    order: List[str] = []
    for ev in events:
        payload = ev.get("payload") or {}
        for pid in (ev.get("actor_id"), payload.get("to"), payload.get("agent_id"), ev.get("entity_id") if ev.get("entity_type") == "principal" else None):
            if pid and pid in ctx.principals and pid not in order:
                order.append(pid)
    for pid in sorted(ctx.principals):
        if pid not in order and goal_id is None:
            order.append(pid)
    lanes: List[Dict[str, Any]] = []
    lane_of: Dict[str, Dict[str, Any]] = {}
    buckets: Dict[str, str] = {}
    for pid in order:
        kind = ctx.principals[pid].get("kind") or "agent"
        buckets[pid] = "agent" if kind == "agent" else ("human" if kind == "human" else "automation")
    from flowtroupe.ui_story import assign_numbers
    assigned = assign_numbers(ctx, order, buckets)
    for pid in order:
        info = ctx.principals[pid]
        kind = info.get("kind") or "agent"
        bucket = buckets[pid]
        number = assigned[pid]
        lane = {
            "id": pid,
            "name": info.get("name") or pid,
            "kind": kind,
            "number": number,
            "label": _lane_label(number, kind, info.get("name") or pid, lang),
            "color": LANE_COLORS[len(lanes) % len(LANE_COLORS)],
        }
        lanes.append(lane)
        lane_of[pid] = lane

    setup = [ev for ev in events if ev.get("event_type") in SETUP_TYPES]
    steps: List[Dict[str, Any]] = []
    if setup:
        names = [lane_of[str(ev.get("entity_id"))]["label"] for ev in setup if ev.get("event_type") == "principal.registered" and str(ev.get("entity_id")) in lane_of]
        if lang == "zh":
            text = "准备阶段：" + str(len(setup)) + " 条设置记录已折叠"
        else:
            text = "Setup: " + str(len(setup)) + " setup records collapsed"
        steps.append(
            {
                "id": "setup",
                "kind": "setup",
                "lane": None,
                "text": text,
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
        if etype == "input.recorded" and (ev.get("payload") or {}).get("source_type") != "untrusted":
            collapsed_minor += 1
            continue
        if etype == "memory.written" and not (ev.get("payload") or {}).get("tainted"):
            collapsed_minor += 1
            continue
        sid = "s" + str(ev.get("seq"))
        payload = ev.get("payload") or {}
        actor = str(ev.get("actor_id") or "")
        lane = lane_of.get(actor)
        if etype == "task.assigned" and str(payload.get("to") or "") in lane_of:
            # A task box sits in the lane of the participant who received it.
            lane = lane_of[str(payload.get("to"))]
        markers: List[str] = []
        kind = "step"
        if etype == "action.execution_blocked" or etype == "action.rejected":
            kind = "blocked"
            markers.append("blocked")
        elif etype == "action.executed":
            kind = "done"
            markers.append("done")
        elif etype == "ledger.tamper_detected":
            kind = "tamper"
            markers.append("tamper")
        payload = ev.get("payload") or {}
        if etype == "input.recorded" or payload.get("tainted") is True or etype == "principal.tainted":
            markers.append("tainted")
        if etype == "task.assigned":
            kind = "handoff" if (payload.get("parent_task_id") or ctx.principals.get(str(payload.get("from") or ""), {}).get("kind") == "agent") else "task"
        steps.append(
            {
                "id": sid,
                "kind": kind,
                "lane": lane["id"] if lane else None,
                "lane_label": lane["label"] if lane else None,
                "text": describe_event(ev, ctx, lang),
                "seq": ev.get("seq"),
                "seqs": [ev.get("seq")],
                "event_id": ev.get("event_id"),
                "event_type": etype,
                "occurred_at": ev.get("occurred_at"),
                "task_id": ev.get("task_id"),
                "markers": markers,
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
    if len(steps) > max_steps:
        summarized = True
        keep_head = max_steps // 2
        keep_tail = max_steps - keep_head - 1
        hidden = steps[keep_head : len(steps) - keep_tail]
        summary_step = {
            "id": "summary",
            "kind": "summary",
            "lane": None,
            "text": (
                ("中间 " + str(len(hidden)) + " 个步骤已折叠") if lang == "zh" else (str(len(hidden)) + " steps in between collapsed")
            ),
            "seqs": [s.get("seq") for s in hidden],
            "seq": hidden[0].get("seq") if hidden else None,
            "markers": [],
        }
        kept_ids = {s["id"] for s in steps[:keep_head] + steps[len(steps) - keep_tail :]}
        hidden_ids = {s["id"] for s in hidden}
        steps = steps[:keep_head] + [summary_step] + steps[len(steps) - keep_tail :]
        new_edges = []
        for e in edges:
            f = "summary" if e["from"] in hidden_ids else e["from"]
            t = "summary" if e["to"] in hidden_ids else e["to"]
            if f != t and (f in kept_ids or f == "summary") and (t in kept_ids or t == "summary"):
                if {"from": f, "to": t, "kind": e["kind"]} not in new_edges:
                    new_edges.append({"from": f, "to": t, "kind": e["kind"]})
        edges = new_edges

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
        "collapsed_minor_events": collapsed_minor,
        "summarized": summarized,
        "read_only": True,
    }


def _wrap(text: str, width: int, max_lines: int = 3) -> List[str]:
    """Wrap text by visual width (CJK chars count double)."""
    lines: List[str] = []
    cur = ""
    cur_w = 0
    tokens: List[str] = []
    buf = ""
    for ch in text:
        if ord(ch) > 0x2E80:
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
        w = sum(2 if ord(c) > 0x2E80 else 1 for c in tok)
        if cur and cur_w + w > width:
            lines.append(cur.rstrip())
            cur = tok.lstrip()
            cur_w = w
        else:
            cur += tok
            cur_w += w
    if cur.strip():
        lines.append(cur.rstrip())
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = lines[-1][:-1] + "…"
    return lines or [""]


def render_svg(model: Dict[str, Any]) -> str:
    """Render the flow model as a self-contained inline SVG (all text escaped)."""
    lang = model.get("lang", "en")
    lanes = model.get("lanes", [])
    steps = model.get("steps", [])
    lane_index = {ln["id"]: i for i, ln in enumerate(lanes)}
    label_w = 250
    col_w = 230
    box_w = 196
    lane_h = 118
    top = 64
    n_cols = max(1, len(steps))
    width = label_w + n_cols * col_w + 24
    height = top + max(1, len(lanes)) * lane_h + 20
    e = _xml_escape

    out: List[str] = []
    out.append(
        '<svg xmlns="http://www.w3.org/2000/svg" class="ft-flow" role="img" width="' + str(width) + '" height="' + str(height)
        + '" viewBox="0 0 ' + str(width) + " " + str(height) + '" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif">'
    )
    out.append("<title>" + e(str(model.get("title", ""))) + "</title>")
    out.append(
        '<defs><marker id="ft-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#94a3b8"/></marker>'
        '<marker id="ft-arrow-h" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#4f6bed"/></marker></defs>'
    )
    out.append('<rect x="0" y="0" width="' + str(width) + '" height="' + str(height) + '" class="ft-flow-bg" fill="#ffffff"/>')
    out.append('<text x="20" y="38" font-size="17" font-weight="650" fill="#0f172a" class="ft-flow-title">' + e(str(model.get("title", ""))) + "</text>")

    for i, ln in enumerate(lanes):
        y = top + i * lane_h
        bg = "#f8fafc" if i % 2 == 0 else "#f1f5f9"
        out.append('<rect x="0" y="' + str(y) + '" width="' + str(width) + '" height="' + str(lane_h) + '" fill="' + bg + '" class="ft-lane-bg"/>')
        out.append('<rect x="0" y="' + str(y) + '" width="6" height="' + str(lane_h) + '" fill="' + ln["color"] + '"/>')
        label_lines = _wrap(str(ln["label"]), 30, 3)
        ly = y + lane_h / 2 + 5 - (len(label_lines) - 1) * 9
        for li, line in enumerate(label_lines):
            out.append('<text x="20" y="' + str(ly + li * 18) + '" font-size="13.5" font-weight="600" fill="#1e293b" class="ft-lane-label">' + e(line) + "</text>")

    pos: Dict[str, Tuple[float, float, float, float]] = {}
    for col, st in enumerate(steps):
        x = label_w + col * col_w + (col_w - box_w) / 2
        lane_id = st.get("lane")
        if lane_id in lane_index:
            li = lane_index[lane_id]
            y = top + li * lane_h + 16
            h = lane_h - 32
        else:
            y = top + 10
            h = max(1, len(lanes)) * lane_h - 20
        pos[st["id"]] = (x, y, box_w, h)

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
            stroke, marker, dash = "#94a3b8", "ft-arrow", ""
        else:
            stroke, marker, dash = "#cbd5e1", "ft-arrow", ' stroke-dasharray="4 4"'
        mx = (x1 + x2) / 2
        out.append(
            '<path d="M ' + format(x1, ".1f") + " " + format(y1, ".1f") + " C " + format(mx, ".1f") + " " + format(y1, ".1f")
            + ", " + format(mx, ".1f") + " " + format(y2, ".1f") + ", " + format(x2 - 2, ".1f") + " " + format(y2, ".1f")
            + '" fill="none" stroke="' + stroke + '" stroke-width="1.8"' + dash + ' marker-end="url(#' + marker + ')"/>'
        )

    for st in steps:
        x, y, w, h = pos[st["id"]]
        kind = st.get("kind")
        if kind == "blocked":
            fill, stroke, txt = "#fef2f2", "#dc2626", "#7f1d1d"
        elif kind == "done":
            fill, stroke, txt = "#f0fdf4", "#16a34a", "#14532d"
        elif kind == "tamper":
            fill, stroke, txt = "#fef2f2", "#991b1b", "#7f1d1d"
        elif kind in ("setup", "summary"):
            fill, stroke, txt = "#f8fafc", "#cbd5e1", "#475569"
        elif "tainted" in (st.get("markers") or []):
            fill, stroke, txt = "#fffbeb", "#d97706", "#78350f"
        else:
            fill, stroke, txt = "#ffffff", "#cbd5e1", "#0f172a"
        lane = next((ln for ln in lanes if ln["id"] == st.get("lane")), None)
        accent = lane["color"] if lane else "#94a3b8"
        seq_attr = "" if st.get("seq") is None else ' data-seq="' + e(str(st.get("seq"))) + '"'
        out.append('<g class="ft-step ft-step-' + e(str(kind)) + '" data-step="' + e(str(st["id"])) + '"' + seq_attr + ' tabindex="0" role="button">')
        dash = ' stroke-dasharray="5 4"' if kind in ("setup", "summary") else ""
        out.append('<rect x="' + format(x, ".1f") + '" y="' + format(y, ".1f") + '" width="' + str(w) + '" height="' + format(h, ".1f") + '" rx="10" fill="' + fill + '" stroke="' + stroke + '" stroke-width="1.6"' + dash + "/>")
        if kind not in ("setup", "summary"):
            out.append('<rect x="' + format(x, ".1f") + '" y="' + format(y + 10, ".1f") + '" width="4" height="' + format(h - 20, ".1f") + '" rx="2" fill="' + accent + '"/>')
        icon = ""
        if kind == "blocked":
            icon = "⛔ "
        elif kind == "done":
            icon = "✓ "
        elif "tainted" in (st.get("markers") or []):
            icon = "⚠ "
        text = str(st.get("text") or "")
        lines = _wrap(text, 26 if kind not in ("setup", "summary") else 16, 4 if kind in ("setup", "summary") else 3)
        line_h = 16
        total_h = line_h * len(lines)
        start_y = y + h / 2 - total_h / 2 + 12
        for i, line in enumerate(lines):
            prefix = icon if i == 0 else ""
            anchor_x = x + w / 2 if kind in ("setup", "summary") else x + 14
            anchor = ' text-anchor="middle"' if kind in ("setup", "summary") else ""
            out.append(
                '<text x="' + format(anchor_x, ".1f") + '" y="' + format(start_y + i * line_h, ".1f") + '" font-size="12.5" fill="' + txt + '"' + anchor + ">"
                + e(prefix + line) + "</text>"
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
        lines.append('  ' + st["id"] + '(["' + _mermaid_text(st["text"]) + '"])')
    for ln in lanes:
        lines.append('  subgraph lane_' + _mermaid_text(ln["id"]) + '["' + _mermaid_text(ln["label"]) + '"]')
        for st in by_lane.get(ln["id"], []):
            label = _mermaid_text(st["text"])
            if st.get("kind") == "blocked":
                lines.append("    " + st["id"] + '{{"' + label + '"}}')
            else:
                lines.append('    ' + st["id"] + '["' + label + '"]')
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
