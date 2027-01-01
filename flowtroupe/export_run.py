# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Self-contained HTML (and optional PDF) audit report for one run.

Every ledger-derived string is escaped. PDF generation is an optional extra;
when the extra is missing the caller gets a clear fallback message.
"""

from __future__ import annotations

import html
import re
from typing import Any, Dict, List, Optional

from flowtroupe.flowchart import build_flow_model, render_svg
from flowtroupe.ledger import RunLedger
from flowtroupe.metrics import build_run_metrics, format_metrics_line, unknown_label
from flowtroupe.ui import _mask_target, build_timeline_payload
from flowtroupe.ui_story import build_story_payload

PDF_EXTRA_HINT = (
    "PDF export requires the optional extra: pip install 'flowtroupe[pdf]'. "
    "HTML export is available now with --format html."
)

_EXPORT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
_SVG_UNSAFE_RE = re.compile(
    r"<\s*script|javascript:|<\s*foreignobject|<\s*iframe|\bxlink:href\s*=|\son[a-z]+\s*=",
    re.IGNORECASE,
)


class PdfExportUnavailable(RuntimeError):
    """Raised when PDF export is requested but the optional extra is not installed."""


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _safe_svg(svg: str) -> str:
    """Return SVG only when it looks like FlowTroupe output and has no active content."""
    text = str(svg or "")
    lowered = text.lower()
    if not lowered.lstrip().startswith("<svg"):
        return ""
    if _SVG_UNSAFE_RE.search(text):
        return ""
    return text


def _unknown(lang: str) -> str:
    return unknown_label(lang)


def _metric_cell(value: Any, lang: str, *, kind: str = "text") -> str:
    if value is None:
        return '<span class="unknown">' + _e(_unknown(lang)) + "</span>"
    if kind == "cost":
        return _e(f"${float(value):.4f}")
    if kind == "duration":
        ms = int(value)
        if ms < 1000:
            return _e(f"{ms} ms")
        return _e(f"{ms / 1000.0:.1f} s")
    return _e(value)


def collect_run_report(
    ledger: RunLedger,
    *,
    goal_id: Optional[str] = None,
    lang: str = "en",
) -> Dict[str, Any]:
    lang = "zh" if str(lang).lower().startswith("zh") else "en"
    ok, event_count, err = ledger.verify_chain()
    story = build_story_payload(ledger, goal_id=goal_id, lang=lang)
    timeline = build_timeline_payload(ledger, goal_id=goal_id, include_raw=False).get("timeline", [])
    flow = build_flow_model(ledger, goal_id=goal_id, lang=lang)
    metrics = build_run_metrics(ledger, goal_id=goal_id, lang=lang)
    approvals: List[Dict[str, Any]] = []
    tasks = [t for t in ledger.list_tasks() if goal_id is None or t.goal_id == goal_id]
    task_ids = {t.task_id for t in tasks}
    for action in ledger.list_actions(goal_id=goal_id):
        for appr in ledger.list_approvals(action_id=action.action_id):
            signer = ledger.get_principal(appr.approver_id)
            approvals.append(
                {
                    "action_id": action.action_id,
                    "action_type": action.action_type.value if hasattr(action.action_type, "value") else str(action.action_type),
                    "target": _mask_target(action.target) or "",
                    "decision": appr.decision.value if hasattr(appr.decision, "value") else str(appr.decision),
                    "approver_id": appr.approver_id,
                    "approver_name": signer.name if signer is not None else appr.approver_id,
                    "reason": appr.reason,
                    "decided_at": appr.decided_at.isoformat() if getattr(appr, "decided_at", None) else None,
                    "content_hash": appr.content_hash,
                }
            )
    return {
        "lang": lang,
        "goal_id": goal_id,
        "title": story.get("title"),
        "verification": {"ok": bool(ok), "events": event_count, "error": None if ok else str(err)},
        "story": story,
        "timeline": timeline,
        "flow": flow,
        "metrics": metrics,
        "approvals": approvals,
        "svg": render_svg(flow),
    }


def render_run_html(report: Dict[str, Any]) -> str:
    lang = report.get("lang") or "en"
    zh = lang == "zh"
    title = report.get("title") or ("运行审计报告" if zh else "Run audit report")
    ver = report.get("verification") or {}
    metrics = report.get("metrics") or {}
    run_m = metrics.get("run") or {}
    parts: List[str] = []
    parts.append("<!DOCTYPE html><html lang=\"" + _e(lang) + "\"><head><meta charset=\"utf-8\">")
    parts.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    parts.append("<meta http-equiv=\"Content-Security-Policy\" content=\"" + _e(_EXPORT_CSP) + "\">")
    parts.append("<meta name=\"referrer\" content=\"no-referrer\">")
    parts.append("<title>" + _e(title) + " — FlowTroupe</title>")
    parts.append(
        "<style>"
        "body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;margin:0;background:#f6f7fb;color:#1b2030;line-height:1.5}"
        "main{max-width:1100px;margin:0 auto;padding:28px 20px 60px}"
        "h1{margin:0 0 8px} h2{margin:28px 0 10px;font-size:18px}"
        ".banner{padding:10px 14px;border-radius:10px;margin:12px 0;font-weight:600}"
        ".ok{background:#e8f7ee;color:#15803d}.bad{background:#fdecea;color:#b42318}"
        "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e3e6ef}"
        "th,td{text-align:left;padding:8px;border-bottom:1px solid #e3e6ef;vertical-align:top;font-size:13.5px}"
        ".unknown{color:#667085;font-style:italic} .card{background:#fff;border:1px solid #e3e6ef;border-radius:14px;padding:16px 18px;margin:12px 0}"
        ".muted{color:#667085} svg{max-width:100%;height:auto;background:#fff;border:1px solid #e3e6ef;border-radius:12px}"
        "</style></head><body><main>"
    )
    parts.append("<h1>" + _e(title) + "</h1>")
    parts.append("<p class=\"muted\">FlowTroupe " + ("运行审计报告" if zh else "run audit report") + "</p>")
    if ver.get("ok"):
        parts.append(
            '<div class="banner ok">'
            + _e(("账本校验通过" if zh else "Ledger chain verified") + " · " + str(ver.get("events") or 0) + (" 条事件" if zh else " events"))
            + "</div>"
        )
    else:
        parts.append(
            '<div class="banner bad">'
            + _e(("账本校验失败：" if zh else "Ledger verification failed: ") + str(ver.get("error") or ""))
            + "</div>"
        )

    parts.append("<h2>" + ("摘要" if zh else "Summary") + "</h2><div class=\"card\">")
    for sentence in (report.get("story") or {}).get("summary") or []:
        parts.append("<p>" + _e(sentence) + "</p>")
    parts.append("</div>")

    parts.append("<h2>" + ("指标" if zh else "Metrics") + "</h2>")
    parts.append("<table><thead><tr>")
    headers = (
        ["参与者", "耗时", "输入 tokens", "输出 tokens", "成本"]
        if zh
        else ["Participant", "Duration", "Input tokens", "Output tokens", "Cost"]
    )
    for h in headers:
        parts.append("<th>" + _e(h) + "</th>")
    parts.append("</tr></thead><tbody>")
    for agent in metrics.get("agents") or []:
        parts.append("<tr>")
        parts.append("<td>" + _e(agent.get("name") or agent.get("principal_id")) + "</td>")
        parts.append("<td>" + _metric_cell(agent.get("duration_ms"), lang, kind="duration") + "</td>")
        parts.append("<td>" + _metric_cell(agent.get("input_tokens"), lang) + "</td>")
        parts.append("<td>" + _metric_cell(agent.get("output_tokens"), lang) + "</td>")
        parts.append("<td>" + _metric_cell(agent.get("cost_usd"), lang, kind="cost") + "</td>")
        parts.append("</tr>")
    if not (metrics.get("agents") or []):
        parts.append("<tr><td colspan=\"5\" class=\"unknown\">" + _e(_unknown(lang)) + "</td></tr>")
    parts.append("</tbody></table>")

    parts.append("<h2>" + ("流程图" if zh else "Flowchart") + "</h2>")
    parts.append(_safe_svg(str(report.get("svg") or "")))

    parts.append("<h2>" + ("审批" if zh else "Approvals") + "</h2>")
    parts.append("<table><thead><tr>")
    ahead = (
        ["动作", "类型", "决定", "签名人", "理由"]
        if zh
        else ["Action", "Type", "Decision", "Signer", "Reason"]
    )
    for h in ahead:
        parts.append("<th>" + _e(h) + "</th>")
    parts.append("</tr></thead><tbody>")
    approvals = report.get("approvals") or []
    if not approvals:
        parts.append("<tr><td colspan=\"5\" class=\"muted\">" + _e("没有审批记录" if zh else "No approvals recorded") + "</td></tr>")
    for item in approvals:
        parts.append("<tr>")
        parts.append("<td>" + _e(item.get("action_id")) + "</td>")
        parts.append("<td>" + _e(item.get("action_type")) + " · " + _e(item.get("target")) + "</td>")
        parts.append("<td>" + _e(item.get("decision")) + "</td>")
        parts.append("<td>" + _e(item.get("approver_name")) + " (" + _e(item.get("approver_id")) + ")</td>")
        parts.append("<td>" + _e(item.get("reason") or "") + "</td>")
        parts.append("</tr>")
    parts.append("</tbody></table>")

    parts.append("<h2>" + ("时间线" if zh else "Timeline") + "</h2>")
    parts.append("<table><thead><tr>")
    thead = ["#", "时间 (UTC)", "事件", "操作者", "校验"] if zh else ["#", "Time (UTC)", "Event", "Actor", "Verify"]
    for h in thead:
        parts.append("<th>" + _e(h) + "</th>")
    parts.append("</tr></thead><tbody>")
    story_events = {(ev.get("event_id")): ev for ev in ((report.get("story") or {}).get("events") or [])}
    for ev in report.get("timeline") or []:
        sentence = ""
        sev = story_events.get(ev.get("event_id"))
        if sev:
            sentence = sev.get("sentence_zh") if zh else sev.get("sentence_en")
        verify = "FAIL" if (ev.get("signature_valid") is False or ev.get("chain_valid") is False) else "ok"
        parts.append("<tr>")
        parts.append("<td>" + _e(ev.get("seq")) + "</td>")
        parts.append("<td>" + _e(ev.get("occurred_at")) + "</td>")
        parts.append("<td>" + _e(sentence or ev.get("event_type")) + "</td>")
        parts.append("<td>" + _e(ev.get("actor_id") or "") + "</td>")
        parts.append("<td>" + _e(verify) + "</td>")
        parts.append("</tr>")
    parts.append("</tbody></table>")
    parts.append("</main></body></html>")
    return "".join(parts)


def render_run_pdf(report: Dict[str, Any]) -> bytes:
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.cidfonts import UnicodeCIDFont
        from reportlab.pdfgen import canvas
    except ImportError as exc:
        raise PdfExportUnavailable(PDF_EXTRA_HINT) from exc

    lang = report.get("lang") or "en"
    zh = lang == "zh"
    font = "Helvetica"
    if zh:
        pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))
        font = "STSong-Light"

    from io import BytesIO

    buf = BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    width, height = A4
    y = height - 48
    def _line(text: str, *, size: int = 11, gap: int = 16) -> None:
        nonlocal y
        if y < 56:
            c.showPage()
            y = height - 48
            c.setFont(font, size)
        c.setFont(font, size)
        # Keep each line within a conservative width; wrap on character count.
        raw = str(text)
        limit = 42 if zh else 90
        while raw:
            chunk = raw[:limit]
            raw = raw[limit:]
            c.drawString(40, y, chunk)
            y -= gap

    title = report.get("title") or ("运行审计报告" if zh else "Run audit report")
    _line("FlowTroupe — " + str(title), size=16, gap=22)
    ver = report.get("verification") or {}
    if ver.get("ok"):
        _line(("账本校验通过" if zh else "Ledger chain verified") + f" · {ver.get('events') or 0}")
    else:
        _line(("账本校验失败：" if zh else "Ledger verification failed: ") + str(ver.get("error") or ""))
    _line("")
    _line("摘要" if zh else "Summary", size=13, gap=18)
    for sentence in (report.get("story") or {}).get("summary") or []:
        _line(str(sentence))
    metrics = report.get("metrics") or {}
    _line("")
    _line("指标" if zh else "Metrics", size=13, gap=18)
    for agent in metrics.get("agents") or []:
        duration = agent.get("duration_ms")
        duration_s = _unknown(lang) if duration is None else f"{duration} ms"
        inp = agent.get("input_tokens")
        out = agent.get("output_tokens")
        cost = agent.get("cost_usd")
        _line(
            f"{agent.get('name') or agent.get('principal_id')}: "
            f"{duration_s} · "
            f"{_unknown(lang) if inp is None else inp} / {_unknown(lang) if out is None else out} · "
            f"{_unknown(lang) if cost is None else ('$' + format(float(cost), '.4f'))}"
        )
    _line("")
    _line("流程图" if zh else "Flowchart", size=13, gap=18)
    flow = report.get("flow") or {}
    lanes = {str(ln.get("id")): ln for ln in (flow.get("lanes") or [])}
    steps = flow.get("steps") or []
    if not steps:
        _line("没有流程图步骤" if zh else "No flowchart steps")
    for step in steps:
        lane = lanes.get(str(step.get("lane") or ""))
        lane_name = ""
        if lane:
            lane_name = str(lane.get("name") or lane.get("label") or lane.get("id") or "")
        metrics_label = ((step.get("metrics") or {}).get("label")) or ""
        text = str(step.get("text") or step.get("id") or "")
        prefix = (lane_name + " · ") if lane_name else ""
        suffix = (" · " + metrics_label) if metrics_label else ""
        _line(prefix + text + suffix)
    _line("")
    _line("审批" if zh else "Approvals", size=13, gap=18)
    approvals = report.get("approvals") or []
    if not approvals:
        _line("没有审批记录" if zh else "No approvals recorded")
    for item in approvals:
        _line(
            f"{item.get('decision')} · {item.get('approver_name')} ({item.get('approver_id')}) · "
            f"{item.get('action_type')} · {item.get('reason') or ''}"
        )
    _line("")
    _line("时间线" if zh else "Timeline", size=13, gap=18)
    story_events = {(ev.get("event_id")): ev for ev in ((report.get("story") or {}).get("events") or [])}
    for ev in report.get("timeline") or []:
        sev = story_events.get(ev.get("event_id"))
        sentence = ""
        if sev:
            sentence = sev.get("sentence_zh") if zh else sev.get("sentence_en")
        _line(f"#{ev.get('seq')} {sentence or ev.get('event_type')} · {ev.get('actor_id') or ''}")
    c.save()
    return buf.getvalue()


def export_run(
    ledger: RunLedger,
    *,
    goal_id: Optional[str] = None,
    fmt: str = "html",
    lang: str = "en",
) -> bytes:
    report = collect_run_report(ledger, goal_id=goal_id, lang=lang)
    if fmt == "html":
        return render_run_html(report).encode("utf-8")
    if fmt == "pdf":
        return render_run_pdf(report)
    raise ValueError("Unsupported export format: " + str(fmt))
