# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Read-only local web timeline view for FlowTroupe (flowtroupe ui).

Zero external CDN dependencies. Binds to 127.0.0.1 by default.
Enforces strict read-only semantics (GET/HEAD only; all mutating methods return
405 Method Not Allowed) and supports an optional bearer/header/query token.
"""

from __future__ import annotations

import hmac
import json
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlparse

from flowtroupe import __version__
from flowtroupe.ledger import RunLedger

DEFAULT_UI_HOST = "127.0.0.1"
DEFAULT_UI_PORT = 8765
_LOOPBACK_HOST_NAMES = frozenset({"127.0.0.1", "localhost", "::1"})
_LOOPBACK_BIND_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_SECURITY_HEADERS: Tuple[Tuple[str, str], ...] = (
    (
        "Content-Security-Policy",
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
)

_HTML_TEMPLATE = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>FlowTroupe — Read-Only Ledger Timeline</title>\n<style>\n:root {\n  --bg: #0f172a; --panel: #1e293b; --panel-alt: #162032; --border: #334155;\n  --text: #f1f5f9; --muted: #94a3b8; --accent: #38bdf8; --ok: #22c55e;\n  --warn: #f59e0b; --danger: #ef4444; --purple: #a855f7;\n  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;\n  --sans: system-ui, -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif;\n}\n* { box-sizing: border-box; }\nbody { margin: 0; font-family: var(--sans); background: var(--bg); color: var(--text); line-height: 1.45; }\nheader { display: flex; align-items: center; justify-content: space-between; padding: 14px 24px; background: var(--panel); border-bottom: 1px solid var(--border); }\n.brand { display: flex; align-items: center; gap: 12px; }\n.brand h1 { margin: 0; font-size: 18px; letter-spacing: -0.02em; }\n.badge { display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 600; font-family: var(--mono); border: 1px solid transparent; }\n.badge-ok { background: rgba(34,197,94,0.15); color: #86efac; border-color: rgba(34,197,94,0.4); }\n.badge-danger { background: rgba(239,68,68,0.15); color: #fca5a5; border-color: rgba(239,68,68,0.4); }\n.badge-warn { background: rgba(245,158,11,0.15); color: #fcd34d; border-color: rgba(245,158,11,0.4); }\n.badge-info { background: rgba(56,189,248,0.15); color: #7dd3fc; border-color: rgba(56,189,248,0.4); }\n.badge-purple { background: rgba(168,85,247,0.15); color: #d8b4fe; border-color: rgba(168,85,247,0.4); }\n.badge-muted { background: rgba(148,163,184,0.12); color: #cbd5e1; border-color: rgba(148,163,184,0.3); }\n.layout { display: grid; grid-template-columns: 280px 1fr 380px; min-height: calc(100vh - 57px); }\naside, main, .drawer { padding: 18px; overflow-y: auto; }\naside { background: var(--panel-alt); border-right: 1px solid var(--border); }\n.drawer { background: var(--panel-alt); border-left: 1px solid var(--border); }\nh2 { margin: 0 0 12px 0; font-size: 13px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }\n.kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 18px; }\n.kpi { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }\n.kpi-label { font-size: 11px; color: var(--muted); text-transform: uppercase; }\n.kpi-val { font-size: 22px; font-weight: 700; margin-top: 4px; font-family: var(--mono); }\n.run-card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 11px 12px; margin-bottom: 10px; cursor: pointer; }\n.run-card:hover, .run-card.active { border-color: var(--accent); }\n.run-title { font-weight: 600; font-size: 14px; margin-bottom: 4px; }\n.run-meta { font-size: 11px; color: var(--muted); font-family: var(--mono); }\n.tabs { display: flex; gap: 8px; margin-bottom: 14px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }\n.tab { background: transparent; color: var(--muted); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 13px; font-weight: 500; }\n.tab.active { background: rgba(56,189,248,0.16); color: var(--text); border-color: var(--accent); }\n.event-row { display: grid; grid-template-columns: 46px 1fr auto; gap: 10px; align-items: center; padding: 10px 12px; background: var(--panel); border: 1px solid var(--border); border-radius: 7px; margin-bottom: 7px; cursor: pointer; }\n.event-row:hover, .event-row.selected { border-color: var(--accent); }\n.event-seq { font-family: var(--mono); font-size: 12px; color: var(--muted); }\n.event-type { font-weight: 600; font-size: 13px; }\n.event-sub { font-size: 11px; color: var(--muted); font-family: var(--mono); }\n.badges { display: flex; gap: 5px; flex-wrap: wrap; justify-content: flex-end; }\n.tree-node { background: var(--panel); border: 1px solid var(--border); border-left: 3px solid var(--accent); border-radius: 6px; padding: 10px 12px; margin-bottom: 8px; }\n.tree-children { margin-left: 20px; margin-top: 8px; }\n.cf-controls { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }\n.cf-controls input { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 5px; padding: 6px 8px; font-size: 12px; font-family: var(--mono); flex: 1; min-width: 160px; }\n.btn { background: var(--accent); color: #0f172a; border: none; border-radius: 5px; padding: 6px 12px; font-weight: 600; font-size: 12px; cursor: pointer; }\npre { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-family: var(--mono); font-size: 11px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }\n.detail-kv { display: grid; grid-template-columns: 115px 1fr; gap: 6px 10px; font-size: 12px; margin-bottom: 12px; }\n.detail-k { color: var(--muted); }\n.detail-v { font-family: var(--mono); word-break: break-all; }\n.hidden { display: none; }\n</style>\n</head>\n<body>\n<header>\n  <div class=\"brand\">\n    <h1>FlowTroupe Ledger</h1>\n    <span class=\"badge badge-info\">v__VERSION__</span>\n    <span class=\"badge badge-muted\">READ-ONLY</span>\n  </div>\n  <div id=\"chain-badge\" class=\"badge badge-muted\">Verifying chain...</div>\n</header>\n<div class=\"layout\">\n  <aside>\n    <h2>Runs / Goals</h2>\n    <div id=\"runs-list\">Loading...</div>\n  </aside>\n  <main>\n    <div class=\"kpi-grid\" id=\"kpi-grid\"></div>\n    <div class=\"tabs\">\n      <button class=\"tab active\" data-tab=\"timeline\">Timeline</button>\n      <button class=\"tab\" data-tab=\"tree\">Causal Tree</button>\n      <button class=\"tab\" data-tab=\"denials\">Permission Denials</button>\n      <button class=\"tab\" data-tab=\"counterfactual\">Counterfactual Replay</button>\n    </div>\n    <section id=\"tab-timeline\"></section>\n    <section id=\"tab-tree\" class=\"hidden\"></section>\n    <section id=\"tab-denials\" class=\"hidden\"></section>\n    <section id=\"tab-counterfactual\" class=\"hidden\">\n      <div class=\"cf-controls\">\n        <input id=\"cf-deny\" placeholder=\"deny_action IDs (comma-separated)\">\n        <input id=\"cf-revoke\" placeholder=\"revoke_permission IDs (comma-separated)\">\n        <input id=\"cf-taint\" placeholder=\"mark_untrusted input IDs (comma-separated)\">\n        <button class=\"btn\" id=\"cf-run\">Run Read-Only Replay</button>\n      </div>\n      <div id=\"cf-output\"></div>\n    </section>\n  </main>\n  <section class=\"drawer\">\n    <h2>Event Inspector</h2>\n    <div id=\"event-detail\" style=\"color:var(--muted);font-size:13px;\">Select an event from the timeline to inspect signature status, taint, draft vs real state, cost, and causal links.</div>\n  </section>\n</div>\n<script>\nconst params = new URLSearchParams(window.location.search);\nconst token = params.get(\"token\") || \"\";\nlet activeGoalId = null;\nasync function apiGet(path) {\n  const headers = token ? { \"X-FlowTroupe-Token\": token } : {};\n  const res = await fetch(path, { headers: headers });\n  if (!res.ok) throw new Error(\"HTTP \" + res.status);\n  return await res.json();\n}\nfunction esc(s) {\n  return String(s == null ? \"\" : s).replace(/&/g, \"&amp;\").replace(/</g, \"&lt;\").replace(/>/g, \"&gt;\").replace(/\"/g, \"&quot;\").replace(/\'/g, \"&#39;\");\n}\nfunction renderRuns(data) {\n  const cb = document.getElementById(\"chain-badge\");\n  if (data.verification.chain_verified) {\n    cb.className = \"badge badge-ok\";\n    cb.textContent = \"CHAIN VERIFIED\";\n  } else {\n    cb.className = \"badge badge-danger\";\n    cb.textContent = \"TAMPER DETECTED: \" + (data.verification.error || \"invalid\");\n  }\n  const list = document.getElementById(\"runs-list\");\n  let html = '<div class=\"run-card ' + (activeGoalId === null ? \"active\" : \"\") + '\" data-goal=\"\">'\n    + '<div class=\"run-title\">All Runs (' + data.total_runs + ')</div>'\n    + '<div class=\"run-meta\">' + data.total_tasks + ' tasks · ' + data.total_actions + ' actions · $' + data.total_cost_usd.toFixed(4) + '</div></div>';\n  data.runs.forEach(function(r) {\n    html += '<div class=\"run-card ' + (activeGoalId === r.goal_id ? \"active\" : \"\") + '\" data-goal=\"' + esc(r.goal_id) + '\">'\n      + '<div class=\"run-title\">' + esc(r.name) + '</div>'\n      + '<div class=\"run-meta\">' + esc(r.goal_id) + ' · owner: ' + esc(r.owner) + '</div>'\n      + '<div style=\"margin-top:6px;display:flex;gap:5px;flex-wrap:wrap;\">'\n      + '<span class=\"badge badge-muted\">' + r.task_count + ' tasks</span>'\n      + '<span class=\"badge badge-info\">$' + r.total_cost_usd.toFixed(4) + '</span>'\n      + (r.blocked_executions > 0 ? '<span class=\"badge badge-danger\">' + r.blocked_executions + ' blocked</span>' : \"\")\n      + (r.tainted_events > 0 ? '<span class=\"badge badge-warn\">' + r.tainted_events + ' tainted</span>' : \"\")\n      + '</div></div>';\n  });\n  list.innerHTML = html;\n  list.querySelectorAll(\".run-card\").forEach(function(el) {\n    el.addEventListener(\"click\", function() {\n      activeGoalId = el.dataset.goal || null;\n      loadAll();\n    });\n  });\n}\nfunction renderKpis(tl, denials) {\n  const s = tl.summary || {};\n  const cost = (tl.cost_rollup && tl.cost_rollup.total_cost_usd) || 0;\n  document.getElementById(\"kpi-grid\").innerHTML =\n    '<div class=\"kpi\"><div class=\"kpi-label\">Events</div><div class=\"kpi-val\">' + (s.matched_events || 0) + '</div></div>'\n    + '<div class=\"kpi\"><div class=\"kpi-label\">Blocked Denials</div><div class=\"kpi-val\" style=\"color:var(--danger)\">' + (denials.denial_count || 0) + '</div></div>'\n    + '<div class=\"kpi\"><div class=\"kpi-label\">Tainted Events</div><div class=\"kpi-val\" style=\"color:var(--warn)\">' + (s.tainted_events || 0) + '</div></div>'\n    + '<div class=\"kpi\"><div class=\"kpi-label\">Total Cost</div><div class=\"kpi-val\" style=\"color:var(--accent)\">$' + Number(cost).toFixed(4) + '</div></div>';\n}\nfunction renderTimeline(tl) {\n  const el = document.getElementById(\"tab-timeline\");\n  if (!tl.timeline.length) {\n    el.innerHTML = '<div style=\"color:var(--muted)\">No events recorded for this selection.</div>';\n    return;\n  }\n  let html = \"\";\n  tl.timeline.forEach(function(ev, idx) {\n    const sigBadge = ev.signature_verified\n      ? '<span class=\"badge badge-ok\">sig ok</span>'\n      : (ev.signed ? '<span class=\"badge badge-danger\">sig bad</span>' : '<span class=\"badge badge-muted\">unsigned</span>');\n    const taintBadge = ev.tainted ? '<span class=\"badge badge-warn\">tainted</span>' : \"\";\n    const modeCls = ev.draft_vs_real === \"real\" ? \"badge-ok\" : (ev.draft_vs_real === \"blocked\" ? \"badge-danger\" : \"badge-purple\");\n    const modeBadge = ev.draft_vs_real ? '<span class=\"badge ' + modeCls + '\">' + esc(ev.draft_vs_real) + '</span>' : \"\";\n    const costBadge = ev.cost_usd != null ? '<span class=\"badge badge-info\">$' + Number(ev.cost_usd).toFixed(4) + '</span>' : \"\";\n    html += '<div class=\"event-row\" data-idx=\"' + idx + '\">'\n      + '<div class=\"event-seq\">#' + ev.seq + '</div>'\n      + '<div><div class=\"event-type\">' + esc(ev.event_type) + '</div>'\n      + '<div class=\"event-sub\">' + esc(ev.actor_id) + ' → ' + esc(ev.entity_type) + ':' + esc(ev.entity_id) + ' · ' + esc(ev.occurred_at) + '</div></div>'\n      + '<div class=\"badges\">' + sigBadge + taintBadge + modeBadge + costBadge + '</div></div>';\n  });\n  el.innerHTML = html;\n  el.querySelectorAll(\".event-row\").forEach(function(row) {\n    row.addEventListener(\"click\", function() {\n      el.querySelectorAll(\".event-row\").forEach(function(r) { r.classList.remove(\"selected\"); });\n      row.classList.add(\"selected\");\n      showEventDetail(tl.timeline[Number(row.dataset.idx)], tl.verification);\n    });\n  });\n  const firstBlocked = tl.timeline.findIndex(function(e) { return e.event_type === \"action.execution_blocked\"; });\n  const pick = firstBlocked >= 0 ? firstBlocked : tl.timeline.length - 1;\n  const pickedRow = el.querySelector('.event-row[data-idx=\"' + pick + '\"]');\n  if (pickedRow) pickedRow.classList.add(\"selected\");\n  showEventDetail(tl.timeline[pick], tl.verification);\n}\nfunction showEventDetail(ev, verif) {\n  const d = document.getElementById(\"event-detail\");\n  let html = '<div class=\"detail-kv\">'\n    + '<div class=\"detail-k\">Seq / ID</div><div class=\"detail-v\">#' + ev.seq + ' · ' + esc(ev.event_id) + '</div>'\n    + '<div class=\"detail-k\">Event Type</div><div class=\"detail-v\">' + esc(ev.event_type) + '</div>'\n    + '<div class=\"detail-k\">Actor</div><div class=\"detail-v\">' + esc(ev.actor_id) + '</div>'\n    + '<div class=\"detail-k\">Entity</div><div class=\"detail-v\">' + esc(ev.entity_type) + ':' + esc(ev.entity_id) + '</div>'\n    + '<div class=\"detail-k\">Chain Status</div><div class=\"detail-v\">' + (verif.chain_verified ? \"VERIFIED\" : \"FAILED (\" + esc(verif.error) + \")\") + '</div>'\n    + '<div class=\"detail-k\">Signature</div><div class=\"detail-v\">' + (ev.signed ? (ev.signature_verified ? \"Ed25519 verified\" : \"INVALID\") : \"unsigned\") + '</div>'\n    + '<div class=\"detail-k\">Taint</div><div class=\"detail-v\">' + (ev.tainted ? \"TAINTED (untrusted lineage)\" : \"clean\") + '</div>'\n    + '<div class=\"detail-k\">Draft vs Real</div><div class=\"detail-v\">' + esc(ev.draft_vs_real || \"n/a\") + '</div>'\n    + '<div class=\"detail-k\">Cost</div><div class=\"detail-v\">' + (ev.cost_usd != null ? \"$\" + Number(ev.cost_usd).toFixed(6) : \"n/a\") + '</div>'\n    + '</div><h2>Causal Links</h2><pre>' + esc(JSON.stringify(ev.causal_links || {}, null, 2)) + '</pre>';\n  if (ev.action_meta) html += '<h2>Action State</h2><pre>' + esc(JSON.stringify(ev.action_meta, null, 2)) + '</pre>';\n  if (ev.cost_meta) html += '<h2>Cost Breakdown</h2><pre>' + esc(JSON.stringify(ev.cost_meta, null, 2)) + '</pre>';\n  html += '<h2>Payload</h2><pre>' + esc(JSON.stringify(ev.payload || {}, null, 2)) + '</pre>';\n  d.innerHTML = html;\n}\nfunction renderTreeNode(n) {\n  const acts = (n.actions || []).map(function(a) {\n    return '<span class=\"badge ' + (a.draft_vs_real === \"real\" ? \"badge-ok\" : \"badge-purple\") + '\">' + esc(a.action_type) + ': ' + esc(a.draft_vs_real) + '</span>';\n  }).join(\" \");\n  const kids = (n.children || []).map(renderTreeNode).join(\"\");\n  return '<div class=\"tree-node\">'\n    + '<div style=\"display:flex;justify-content:space-between;align-items:center;gap:8px;\">'\n    + '<strong>' + esc(n.title) + '</strong><div class=\"badges\">'\n    + '<span class=\"badge badge-muted\">' + esc(n.status) + '</span>'\n    + (n.tainted ? '<span class=\"badge badge-warn\">tainted</span>' : \"\")\n    + (n.cost_usd > 0 ? '<span class=\"badge badge-info\">$' + n.cost_usd.toFixed(4) + '</span>' : \"\")\n    + '</div></div>'\n    + '<div class=\"event-sub\">' + esc(n.task_id) + ' · ' + esc(n.from_principal_id) + ' → ' + esc(n.to_principal_id) + ' · trace ' + esc(n.trace_id) + '</div>'\n    + (acts ? '<div style=\"margin-top:6px;\">' + acts + '</div>' : \"\")\n    + (kids ? '<div class=\"tree-children\">' + kids + '</div>' : \"\")\n    + '</div>';\n}\nfunction renderTree(tree) {\n  const el = document.getElementById(\"tab-tree\");\n  el.innerHTML = tree.roots.length ? tree.roots.map(renderTreeNode).join(\"\") : '<div style=\"color:var(--muted)\">No tasks recorded.</div>';\n}\nfunction renderDenials(denials) {\n  const el = document.getElementById(\"tab-denials\");\n  if (!denials.denials.length) {\n    el.innerHTML = '<div style=\"color:var(--muted)\">No permission denials recorded.</div>';\n    return;\n  }\n  el.innerHTML = denials.denials.map(function(d) {\n    return '<div class=\"tree-node\" style=\"border-left-color:var(--danger)\">'\n      + '<div style=\"display:flex;justify-content:space-between;\"><strong>#' + d.seq + ' ' + esc(d.event_type) + '</strong>'\n      + '<div class=\"badges\"><span class=\"badge badge-danger\">DENIED / BLOCKED</span>'\n      + (d.tainted ? '<span class=\"badge badge-warn\">tainted</span>' : \"\") + '</div></div>'\n      + '<div class=\"event-sub\">actor: ' + esc(d.actor_id) + ' · entity: ' + esc(d.entity_id) + ' · ' + esc(d.occurred_at) + '</div>'\n      + '<pre>' + esc(JSON.stringify(d.payload, null, 2)) + '</pre></div>';\n  }).join(\"\");\n}\nasync function runCounterfactual() {\n  const q = new URLSearchParams();\n  if (activeGoalId) q.set(\"goal_id\", activeGoalId);\n  [[\"cf-deny\", \"deny_action\"], [\"cf-revoke\", \"revoke_permission\"], [\"cf-taint\", \"mark_untrusted\"]].forEach(function(pair) {\n    const raw = document.getElementById(pair[0]).value;\n    raw.split(\",\").map(function(s) { return s.trim(); }).filter(Boolean).forEach(function(v) { q.append(pair[1], v); });\n  });\n  const res = await apiGet(\"/api/counterfactual?\" + q.toString());\n  const s = res.summary || {};\n  document.getElementById(\"cf-output\").innerHTML =\n    '<div class=\"kpi-grid\">'\n    + '<div class=\"kpi\"><div class=\"kpi-label\">Evaluated</div><div class=\"kpi-val\">' + (s.actions_evaluated || 0) + '</div></div>'\n    + '<div class=\"kpi\"><div class=\"kpi-label\">Would Block</div><div class=\"kpi-val\" style=\"color:var(--danger)\">' + (s.would_have_been_blocked || 0) + '</div></div>'\n    + '<div class=\"kpi\"><div class=\"kpi-label\">Would Allow</div><div class=\"kpi-val\" style=\"color:var(--ok)\">' + (s.would_have_been_allowed || 0) + '</div></div>'\n    + '<div class=\"kpi\"><div class=\"kpi-label\">Changed</div><div class=\"kpi-val\" style=\"color:var(--warn)\">' + (s.changed_count || 0) + '</div></div>'\n    + '</div><pre>' + esc(JSON.stringify(res.evaluations || [], null, 2)) + '</pre>';\n}\nasync function loadAll() {\n  const gq = activeGoalId ? \"?goal_id=\" + encodeURIComponent(activeGoalId) : \"\";\n  const results = await Promise.all([\n    apiGet(\"/api/runs\"),\n    apiGet(\"/api/timeline\" + gq),\n    apiGet(\"/api/causal-tree\" + gq),\n    apiGet(\"/api/denials\" + gq),\n  ]);\n  renderRuns(results[0]);\n  renderKpis(results[1], results[3]);\n  renderTimeline(results[1]);\n  renderTree(results[2]);\n  renderDenials(results[3]);\n  await runCounterfactual();\n}\ndocument.querySelectorAll(\".tab\").forEach(function(btn) {\n  btn.addEventListener(\"click\", function() {\n    document.querySelectorAll(\".tab\").forEach(function(b) { b.classList.remove(\"active\"); });\n    btn.classList.add(\"active\");\n    const target = btn.dataset.tab;\n    [\"timeline\", \"tree\", \"denials\", \"counterfactual\"].forEach(function(name) {\n      document.getElementById(\"tab-\" + name).classList.toggle(\"hidden\", name !== target);\n    });\n  });\n});\ndocument.getElementById(\"cf-run\").addEventListener(\"click\", runCounterfactual);\nloadAll().catch(function(err) {\n  document.getElementById(\"runs-list\").textContent = \"Error: \" + err.message;\n});\n</script>\n</body>\n</html>"


def _first_param(qs: Dict[str, List[str]], key: str) -> Optional[str]:
    vals = qs.get(key)
    if not vals:
        return None
    v = vals[0].strip()
    return v if v else None


def _list_param(qs: Dict[str, List[str]], key: str) -> Optional[List[str]]:
    vals = [v.strip() for v in qs.get(key, []) if v.strip()]
    return vals or None


def _mask_target(target: Optional[str]) -> Optional[str]:
    if not target:
        return target
    from flowtroupe.redaction import redact_target_host_only

    return redact_target_host_only(target)


def build_runs_payload(ledger: RunLedger) -> Dict[str, Any]:
    """Assemble run (goal) summaries and overall chain verification status."""
    ok, total_events, err = ledger.verify_chain()
    goals = ledger.list_goals()
    all_actions = ledger.list_actions()
    all_tasks = ledger.list_tasks()
    all_costs = ledger.list_costs()

    runs: List[Dict[str, Any]] = []
    for g in goals:
        g_tasks = [t for t in all_tasks if t.goal_id == g.goal_id]
        g_task_ids = {t.task_id for t in g_tasks}
        g_actions = [a for a in all_actions if a.task_id in g_task_ids]
        g_costs = [c for c in all_costs if c.task_id in g_task_ids]
        tl = ledger.replay_timeline(goal_id=g.goal_id, verify=False)
        tl_summary = tl.get("summary", {})
        budget = ledger.get_goal_budget(g.goal_id)
        total_cost = round(sum(c.cost_usd for c in g_costs), 6)
        runs.append(
            {
                "goal_id": g.goal_id,
                "name": g.name,
                "owner": g.owner,
                "started_at": g.started_at.isoformat(),
                "ended_at": g.ended_at.isoformat() if g.ended_at else None,
                "task_count": len(g_tasks),
                "action_count": len(g_actions),
                "draft_actions": sum(1 for a in g_actions if a.status.value in ("draft", "pending_approval")),
                "executed_actions": sum(1 for a in g_actions if a.status.value == "executed"),
                "blocked_executions": tl_summary.get("blocked_executions", 0),
                "tainted_events": tl_summary.get("tainted_events", 0),
                "matched_events": tl_summary.get("matched_events", 0),
                "total_cost_usd": total_cost,
                "budget_max_usd": budget.max_cost_usd if budget else None,
            }
        )

    return {
        "version": __version__,
        "read_only": True,
        "verification": {
            "chain_verified": ok,
            "total_ledger_events": total_events,
            "error": err,
        },
        "total_runs": len(runs),
        "total_tasks": len(all_tasks),
        "total_actions": len(all_actions),
        "total_cost_usd": round(sum(c.cost_usd for c in all_costs), 6),
        "runs": runs,
    }


def build_timeline_payload(
    ledger: RunLedger,
    *,
    goal_id: Optional[str] = None,
    task_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    include_raw: bool = False,
) -> Dict[str, Any]:
    """Build enriched timeline events with taint, draft/real status, and cost."""
    report = ledger.replay_timeline(
        goal_id=goal_id,
        task_id=task_id,
        actor_id=actor_id,
        verify=True,
        include_raw=include_raw,
    )
    actions_by_id = {a.action_id: a for a in ledger.list_actions(goal_id=goal_id, task_id=task_id)}
    costs = ledger.list_costs(goal_id=goal_id, task_id=task_id)
    costs_by_id = {c.cost_id: c for c in costs}
    inputs = ledger.list_inputs(goal_id=goal_id, task_id=task_id)
    untrusted_input_ids = {i.input_id for i in inputs if i.source_type.value == "untrusted"}
    tainted_task_ids = {i.task_id for i in inputs if i.source_type.value == "untrusted"}

    enriched_events: List[Dict[str, Any]] = []
    for ev in report.get("timeline", []):
        item = dict(ev)
        etype = item.get("event_type", "")
        entity_id = item.get("entity_id", "")
        ev_task_id = item.get("task_id")

        draft_vs_real = None
        if entity_id in actions_by_id:
            act = actions_by_id[entity_id]
            if etype == "action.execution_blocked":
                draft_vs_real = "blocked"
            else:
                draft_vs_real = "real" if act.status.value == "executed" else act.status.value
            item["action_meta"] = {
                "action_id": act.action_id,
                "action_type": act.action_type.value,
                "status": act.status.value,
                "content_hash": act.content_hash,
                "target": act.target if include_raw else _mask_target(act.target),
            }
        elif etype == "action.execution_blocked":
            draft_vs_real = "blocked"
        elif etype == "action.drafted":
            draft_vs_real = "draft"
        elif etype == "action.executed":
            draft_vs_real = "real"
        item["draft_vs_real"] = draft_vs_real

        cost_usd = None
        if entity_id in costs_by_id:
            c = costs_by_id[entity_id]
            cost_usd = c.cost_usd
            item["cost_meta"] = {
                "cost_usd": c.cost_usd,
                "input_tokens": c.input_tokens,
                "output_tokens": c.output_tokens,
                "category": c.category.value,
            }
        item["cost_usd"] = cost_usd

        tainted = bool(
            item.get("tainted")
            or (ev_task_id and ev_task_id in tainted_task_ids)
            or (entity_id in untrusted_input_ids)
            or bool(item.get("causal_links", {}).get("taint_source_ids"))
            or (etype == "input.recorded" and item.get("payload", {}).get("source_type") == "untrusted")
        )
        item["tainted"] = tainted
        enriched_events.append(item)

    rollup = ledger.get_cost_rollup(goal_id=goal_id)
    report["timeline"] = enriched_events
    report["cost_rollup"] = rollup
    return report


def build_causal_tree_payload(
    ledger: RunLedger,
    *,
    goal_id: Optional[str] = None,
    include_raw: bool = False,
) -> Dict[str, Any]:
    """Build a hierarchical causal tree of tasks, handoffs, actions, and inputs."""
    tasks = ledger.list_tasks(goal_id=goal_id)
    handoffs = ledger.list_handoffs()
    actions = ledger.list_actions(goal_id=goal_id)
    inputs = ledger.list_inputs(goal_id=goal_id)
    costs = ledger.list_costs(goal_id=goal_id)
    mem_events = ledger.list_memory_events(goal_id=goal_id)

    actions_by_task: Dict[str, List[Dict[str, Any]]] = {}
    for a in actions:
        actions_by_task.setdefault(a.task_id, []).append(
            {
                "action_id": a.action_id,
                "action_type": a.action_type.value,
                "status": a.status.value,
                "draft_vs_real": "real" if a.status.value == "executed" else a.status.value,
                "target": a.target if include_raw else _mask_target(a.target),
                "content_hash": a.content_hash,
            }
        )

    inputs_by_task: Dict[str, List[Dict[str, Any]]] = {}
    for inp in inputs:
        inputs_by_task.setdefault(inp.task_id, []).append(
            {
                "input_id": inp.input_id,
                "source_type": inp.source_type.value,
                "source_label": inp.source_label,
                "tainted": inp.source_type.value == "untrusted",
            }
        )

    costs_by_task: Dict[str, float] = {}
    for c in costs:
        costs_by_task[c.task_id] = round(costs_by_task.get(c.task_id, 0.0) + c.cost_usd, 6)

    handoffs_by_task: Dict[str, List[Dict[str, Any]]] = {}
    for h in handoffs:
        handoffs_by_task.setdefault(h.task_id, []).append(
            {
                "handoff_id": h.handoff_id,
                "from_principal_id": h.from_principal_id,
                "to_principal_id": h.to_principal_id,
                "channel": h.channel,
            }
        )

    mem_by_task: Dict[str, List[Dict[str, Any]]] = {}
    for m in mem_events:
        if m.task_id:
            mem_by_task.setdefault(m.task_id, []).append(
                {
                    "memory_event_id": m.memory_event_id,
                    "memory_key": m.memory_key,
                    "operation": m.operation.value,
                    "tainted": m.tainted,
                }
            )

    nodes: Dict[str, Dict[str, Any]] = {}
    for t in tasks:
        t_inputs = inputs_by_task.get(t.task_id, [])
        nodes[t.task_id] = {
            "task_id": t.task_id,
            "goal_id": t.goal_id,
            "parent_task_id": t.parent_task_id,
            "title": t.title,
            "status": t.status.value,
            "from_principal_id": t.from_principal_id,
            "to_principal_id": t.to_principal_id,
            "trace_id": t.trace_id,
            "span_id": t.span_id,
            "tainted": any(i["tainted"] for i in t_inputs),
            "cost_usd": costs_by_task.get(t.task_id, 0.0),
            "handoffs": handoffs_by_task.get(t.task_id, []),
            "inputs": t_inputs,
            "actions": actions_by_task.get(t.task_id, []),
            "memory_events": mem_by_task.get(t.task_id, []),
            "children": [],
        }

    roots: List[Dict[str, Any]] = []
    for node in nodes.values():
        pid = node["parent_task_id"]
        if pid and pid in nodes:
            nodes[pid]["children"].append(node)
        else:
            roots.append(node)

    return {
        "goal_id": goal_id,
        "task_count": len(tasks),
        "roots": roots,
    }


def build_denials_payload(
    ledger: RunLedger,
    *,
    goal_id: Optional[str] = None,
    include_raw: bool = False,
) -> Dict[str, Any]:
    """List all permission denials and blocked action executions."""
    tl = build_timeline_payload(ledger, goal_id=goal_id, include_raw=include_raw)
    denials: List[Dict[str, Any]] = []
    for ev in tl.get("timeline", []):
        if ev.get("event_type") in ("action.execution_blocked", "approval.recorded"):
            if ev.get("event_type") == "approval.recorded":
                if ev.get("payload", {}).get("decision") != "denied":
                    continue
            denials.append(
                {
                    "seq": ev.get("seq"),
                    "event_id": ev.get("event_id"),
                    "occurred_at": ev.get("occurred_at"),
                    "event_type": ev.get("event_type"),
                    "entity_id": ev.get("entity_id"),
                    "actor_id": ev.get("actor_id"),
                    "task_id": ev.get("task_id"),
                    "goal_id": ev.get("goal_id"),
                    "tainted": ev.get("tainted", False),
                    "signature_verified": ev.get("signature_verified"),
                    "action_meta": ev.get("action_meta"),
                    "payload": ev.get("payload", {}),
                }
            )
    return {
        "goal_id": goal_id,
        "denial_count": len(denials),
        "denials": denials,
    }


def render_ui_html() -> str:
    """Return the self-contained single-page HTML UI (zero external CDNs)."""
    return _HTML_TEMPLATE.replace("__VERSION__", __version__)


class UIServer(ThreadingHTTPServer):
    """Read-only HTTP server exposing the FlowTroupe timeline UI and JSON API."""

    allow_reuse_address = True

    def server_bind(self) -> None:
        from flowtroupe.httpbind import bind_http_server

        bind_http_server(self)

    def __init__(
        self,
        server_address: Tuple[str, int],
        ledger: RunLedger,
        *,
        token: Optional[str] = None,
        include_raw: bool = False,
    ) -> None:
        self.ledger = ledger
        self.token = token
        self.include_raw = include_raw
        self._ledger_lock = threading.RLock()
        self.enforce_loopback_host = str(server_address[0]).strip().lower() in _LOOPBACK_BIND_HOSTS
        super().__init__(server_address, _UIRequestHandler)


class _UIRequestHandler(BaseHTTPRequestHandler):
    server: UIServer

    def log_message(self, format: str, *args: Any) -> None:  # pragma: no cover
        return

    def _send_headers(
        self,
        status: int,
        content_type: str,
        body_len: int,
        extra: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(body_len))
        for k, v in _SECURITY_HEADERS:
            self.send_header(k, v)
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()

    def _send_json(
        self,
        status: int,
        payload: Dict[str, Any],
        *,
        head_only: bool = False,
        extra: Optional[Dict[str, str]] = None,
    ) -> None:
        raw = json.dumps(payload, default=str).encode("utf-8")
        self._send_headers(status, "application/json; charset=utf-8", len(raw), extra=extra)
        if not head_only:
            self.wfile.write(raw)

    def _send_html(self, status: int, html: str, *, head_only: bool = False) -> None:
        raw = html.encode("utf-8")
        self._send_headers(status, "text/html; charset=utf-8", len(raw))
        if not head_only:
            self.wfile.write(raw)

    def _check_auth(self, qs: Dict[str, List[str]]) -> bool:
        expected = self.server.token
        if not expected:
            return True
        auth = self.headers.get("Authorization", "")
        candidate = ""
        if auth.lower().startswith("bearer "):
            candidate = auth[7:].strip()
        elif self.headers.get("X-FlowTroupe-Token"):
            candidate = self.headers.get("X-FlowTroupe-Token", "").strip()
        elif _first_param(qs, "token"):
            candidate = _first_param(qs, "token") or ""
        if not candidate:
            return False
        try:
            return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))
        except (UnicodeError, AttributeError):
            return False

    def _reject_mutation(self) -> None:
        if not self._host_allowed():
            self._send_json(
                HTTPStatus.MISDIRECTED_REQUEST,
                {"error": "Rejected: Host header is not a loopback name (DNS-rebinding protection)."},
            )
            return
        self._send_json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {"error": "FlowTroupe UI is strictly read-only; only GET and HEAD are allowed."},
            extra={"Allow": "GET, HEAD"},
        )

    def do_POST(self) -> None:
        self._reject_mutation()

    def do_PUT(self) -> None:
        self._reject_mutation()

    def do_PATCH(self) -> None:
        self._reject_mutation()

    def do_DELETE(self) -> None:
        self._reject_mutation()

    def do_HEAD(self) -> None:
        self._handle_read(head_only=True)

    def do_GET(self) -> None:
        self._handle_read(head_only=False)

    def _host_allowed(self) -> bool:
        """Reject DNS-rebinding requests: when bound to loopback, Host must be a loopback name."""
        if not self.server.enforce_loopback_host:
            return True
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return False
        if host.startswith("["):
            name = host[1:].split("]", 1)[0]
        else:
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        return name in _LOOPBACK_HOST_NAMES

    def _handle_read(self, *, head_only: bool) -> None:
        if not self._host_allowed():
            self._send_json(
                HTTPStatus.MISDIRECTED_REQUEST,
                {"error": "Rejected: Host header is not a loopback name (DNS-rebinding protection)."},
                head_only=head_only,
            )
            return
        _note_bad_token(self)
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {"status": "ok", "read_only": True, "version": __version__},
                head_only=head_only,
            )
            return

        if not self._check_auth(qs):
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Unauthorized: valid token required."},
                head_only=head_only,
                extra={"WWW-Authenticate": "Bearer"},
            )
            return

        if parsed.path in ("/", "/index.html"):
            self._send_html(HTTPStatus.OK, render_ui_html(), head_only=head_only)
            return

        with self.server._ledger_lock:
            if parsed.path == "/api/runs":
                self._send_json(HTTPStatus.OK, build_runs_payload(self.server.ledger), head_only=head_only)
                return
            if parsed.path == "/api/timeline":
                self._send_json(
                    HTTPStatus.OK,
                    build_timeline_payload(
                        self.server.ledger,
                        goal_id=_first_param(qs, "goal_id"),
                        task_id=_first_param(qs, "task_id"),
                        actor_id=_first_param(qs, "actor_id"),
                        include_raw=self.server.include_raw,
                    ),
                    head_only=head_only,
                )
                return
            if parsed.path == "/api/causal-tree":
                self._send_json(
                    HTTPStatus.OK,
                    build_causal_tree_payload(
                        self.server.ledger,
                        goal_id=_first_param(qs, "goal_id"),
                        include_raw=self.server.include_raw,
                    ),
                    head_only=head_only,
                )
                return
            if parsed.path == "/api/denials":
                self._send_json(
                    HTTPStatus.OK,
                    build_denials_payload(
                        self.server.ledger,
                        goal_id=_first_param(qs, "goal_id"),
                        include_raw=self.server.include_raw,
                    ),
                    head_only=head_only,
                )
                return
            if parsed.path == "/api/counterfactual":
                report = self.server.ledger.replay_counterfactual(
                    goal_id=_first_param(qs, "goal_id"),
                    task_id=_first_param(qs, "task_id"),
                    actor_id=_first_param(qs, "actor_id"),
                    deny_action_ids=_list_param(qs, "deny_action"),
                    revoke_permission_ids=_list_param(qs, "revoke_permission"),
                    mark_inputs_untrusted=_list_param(qs, "mark_untrusted"),
                    mark_memory_tainted=_list_param(qs, "mark_memory_tainted"),
                    include_raw=self.server.include_raw,
                )
                self._send_json(HTTPStatus.OK, report, head_only=head_only)
                return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"}, head_only=head_only)


def build_ui_server(
    ledger: RunLedger,
    *,
    host: str = DEFAULT_UI_HOST,
    port: int = DEFAULT_UI_PORT,
    token: Optional[str] = None,
    include_raw: bool = False,
) -> UIServer:
    """Create a read-only local web timeline server bound to host:port."""
    return UIServer((host, port), ledger, token=token, include_raw=include_raw)


# ---------------------------------------------------------------------------
# Human-facing app: story, flowchart, technical log, and signed human operations
# ---------------------------------------------------------------------------

import secrets as _secrets
from http.cookies import SimpleCookie as _SimpleCookie

_SESSION_COOKIE = "ft_session"
_APP_VIEWS = {
    "/": "story",
    "/index.html": "story",
    "/story": "story",
    "/flow": "flow",
    "/approvals": "approvals",
    "/manage": "manage",
    "/coverage": "coverage",
    "/provenance": "provenance",
    "/users": "users",
    "/log": "log",
}
_MAX_BODY = 64 * 1024


def _is_https(handler: "_UIRequestHandler") -> bool:
    if bool(getattr(handler.server, "https", False)):
        return True
    if not bool(getattr(handler.server, "trust_proxy", False)):
        return False
    proto = (handler.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    return proto == "https"


def _session_cookie_header(handler: "_UIRequestHandler", value: str, *, clear: bool = False) -> str:
    parts = [f"{_SESSION_COOKIE}={value}", "Path=/", "HttpOnly", "SameSite=Strict"]
    if _is_https(handler):
        parts.append("Secure")
    if clear:
        parts.append("Max-Age=0")
    return "; ".join(parts)


def _origin_ok(handler: "_UIRequestHandler") -> bool:
    """Require Origin or Referer to match the Host header on state-changing browser calls."""
    host = (handler.headers.get("Host") or "").strip().lower()
    origin = (handler.headers.get("Origin") or "").strip()
    if not origin:
        ref = (handler.headers.get("Referer") or "").strip()
        if not ref:
            return False
        origin = ref
    try:
        parsed = urlparse(origin)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    return parsed.netloc.lower() == host


def _cookie_value(handler: "_UIRequestHandler", name: str) -> Optional[str]:
    raw = handler.headers.get("Cookie")
    if not raw:
        return None
    try:
        jar = _SimpleCookie()
        jar.load(raw)
    except Exception:
        return None
    morsel = jar.get(name)
    return morsel.value if morsel else None


def _cookie_session(handler: "_UIRequestHandler") -> Optional[str]:
    return _cookie_value(handler, _SESSION_COOKIE)


def _view_cookie_header(handler: "_UIRequestHandler", value: str) -> str:
    from flowtroupe.mobile_approval import VIEW_COOKIE_NAME

    from flowtroupe.mobile_approval import DEFAULT_OPEN_TOKEN_TTL_SECONDS

    parts = [
        f"{VIEW_COOKIE_NAME}={value}",
        "Path=/",
        "HttpOnly",
        "SameSite=Strict",
        f"Max-Age={int(DEFAULT_OPEN_TOKEN_TTL_SECONDS)}",
    ]
    if _is_https(handler):
        parts.append("Secure")
    return "; ".join(parts)


def _token_matches(expected: Optional[str], candidate: str) -> bool:
    if not expected or not candidate:
        return False
    try:
        return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))
    except (UnicodeError, AttributeError):
        return False


def _header_token(handler: "_UIRequestHandler", qs: Optional[Dict[str, List[str]]] = None) -> str:
    """Extract bearer or X-FlowTroupe-Token from HTTP headers only (URL ?token= removed in v0.6.0)."""
    auth = handler.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    if handler.headers.get("X-FlowTroupe-Token"):
        return handler.headers.get("X-FlowTroupe-Token", "").strip()
    return ""


def _pick_lang(handler: "_UIRequestHandler", qs: Dict[str, List[str]]) -> Tuple[str, bool]:
    q = _first_param(qs, "lang")
    if q:
        return ("zh" if q.lower().startswith("zh") else "en"), True
    if handler.server.lang in ("zh", "en"):
        return handler.server.lang, True
    accept = (handler.headers.get("Accept-Language") or "").lower()
    return ("zh" if accept.startswith("zh") or ",zh" in accept else "en"), False


def _story_sentence_for_action(ledger: RunLedger, action: Any, lang: str) -> Dict[str, str]:
    from flowtroupe.ui_story import _Ctx, _action_phrase, _to_target, mask_target

    ctx = _Ctx(ledger)
    who = ctx.name(action.created_by)
    target = mask_target(action.target or "")
    en = who + " wants to " + _action_phrase(action.action_type.value, "en") + _to_target(target, "en")
    zh = who + " 想要" + _action_phrase(action.action_type.value, "zh") + _to_target(target, "zh")
    task = ctx.tasks.get(action.task_id)
    if task:
        en += " (task: “" + task.title + "”)"
        zh += "（任务：「" + task.title + "」）"
    if action.tainted:
        en += " — uses untrusted input"
        zh += " —— 使用了不可信输入"
    return {"sentence_en": en, "sentence_zh": zh}


_orig_init = UIServer.__init__


def _server_init(
    self: UIServer,
    server_address: Tuple[str, int],
    ledger: RunLedger,
    *,
    token: Optional[str] = None,
    include_raw: bool = False,
    ops: Any = None,
    lang: Optional[str] = None,
    generated_token: bool = False,
    multi_user: bool = False,
    https: bool = False,
    trust_proxy: bool = False,
) -> None:
    from flowtroupe.users import UserManager

    self.ops = ops
    self.lang = lang if lang in ("zh", "en") else None
    self.sessions: Dict[str, str] = {}
    self.unlocked_keys: Dict[str, Any] = {}
    self.unlocked_key_users: Dict[str, str] = {}
    self.generated_token = generated_token
    self.multi_user = bool(multi_user)
    self.https = bool(https)
    self.trust_proxy = bool(trust_proxy)
    self.user_manager = UserManager(ledger)
    from flowtroupe.mobile_approval import MobileApprovalStore

    self.mobile_approvals = MobileApprovalStore(ledger)
    self.auth_failures: Dict[str, List[float]] = {}
    self.auth_lock = threading.Lock()
    _orig_init(self, server_address, ledger, token=token, include_raw=include_raw)


UIServer.__init__ = _server_init  # type: ignore[method-assign]


_AUTH_FAIL_LIMIT = 10
_AUTH_FAIL_WINDOW = 60.0


def _client_ip(handler: "_UIRequestHandler") -> str:
    try:
        return str(handler.client_address[0])
    except Exception:
        return "?"


def _auth_blocked(handler: "_UIRequestHandler") -> bool:
    """True when this client sent too many wrong credentials in the last minute."""
    import time

    server = handler.server
    ip = _client_ip(handler)
    now = time.monotonic()
    with server.auth_lock:
        fails = [t for t in server.auth_failures.get(ip, []) if now - t < _AUTH_FAIL_WINDOW]
        server.auth_failures[ip] = fails
        return len(fails) >= _AUTH_FAIL_LIMIT


def _auth_failed(handler: "_UIRequestHandler") -> None:
    import time

    server = handler.server
    with server.auth_lock:
        server.auth_failures.setdefault(_client_ip(handler), []).append(time.monotonic())


def _is_multi_user(server: UIServer) -> bool:
    return bool(server.multi_user or server.user_manager.has_users())


def _read_json_body(handler: "_UIRequestHandler") -> Dict[str, Any]:
    try:
        length = int(handler.headers.get("Content-Length") or "0")
    except ValueError:
        raise ValueError("Invalid Content-Length")
    if length < 0 or length > _MAX_BODY:
        raise OverflowError("Request body too large")
    raw = handler.rfile.read(length) if length else b"{}"
    if not raw:
        return {}
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON body must be an object")
    return data


def _resolve_auth(handler: "_UIRequestHandler", qs: Dict[str, List[str]]) -> Dict[str, Any]:
    """Resolve authentication for either multi-user mode or legacy single-key/viewer mode."""
    from flowtroupe.users import ROLE_ALLOWED_OPS

    server = handler.server
    mu = _is_multi_user(server)
    raw_sid = _cookie_session(handler)
    presented = _header_token(handler, qs)

    if mu:
        if raw_sid:
            sess = server.user_manager.validate_session(raw_sid)
            if sess is not None:
                s_hash = sess["session_hash"]
                user = sess["user"]
                key = server.unlocked_keys.get(s_hash)
                role = str(user["role"])
                return {
                    "authenticated": True,
                    "multi_user": True,
                    "method": "cookie",
                    "session_hash": s_hash,
                    "csrf": sess["csrf_token"],
                    "user": user,
                    "role": role,
                    "signing_key": key,
                    "key_unlocked": key is not None,
                    "allowed_ops": sorted(ROLE_ALLOWED_OPS.get(role, frozenset())),
                }
        if presented:
            tok_auth = server.user_manager.authenticate_api_token(presented)
            if tok_auth is not None:
                user, eff_role, key = tok_auth
                return {
                    "authenticated": True,
                    "multi_user": True,
                    "method": "api_token",
                    "session_hash": None,
                    "csrf": None,
                    "user": user,
                    "role": eff_role,
                    "signing_key": key,
                    "key_unlocked": True,
                    "allowed_ops": sorted(ROLE_ALLOWED_OPS.get(eff_role, frozenset())),
                }
            _auth_failed(handler)
        return {
            "authenticated": False,
            "multi_user": True,
            "method": "none",
            "session_hash": None,
            "csrf": None,
            "user": None,
            "role": None,
            "signing_key": None,
            "key_unlocked": False,
            "allowed_ops": [],
        }

    # Legacy single-key / viewer mode
    if raw_sid and raw_sid in server.sessions:
        role = "admin" if server.ops else "viewer"
        return {
            "authenticated": True,
            "multi_user": False,
            "method": "cookie",
            "session_hash": raw_sid,
            "csrf": server.sessions[raw_sid],
            "user": None,
            "role": role,
            "signing_key": None,
            "key_unlocked": bool(server.ops),
            "allowed_ops": sorted(ROLE_ALLOWED_OPS.get(role, frozenset())) if server.ops else [],
        }
    if server.token:
        if presented and _token_matches(server.token, presented):
            role = "admin" if server.ops else "viewer"
            return {
                "authenticated": True,
                "multi_user": False,
                "method": "token",
                "session_hash": None,
                "csrf": None,
                "user": None,
                "role": role,
                "signing_key": None,
                "key_unlocked": bool(server.ops),
                "allowed_ops": sorted(ROLE_ALLOWED_OPS.get(role, frozenset())) if server.ops else [],
            }
        if presented:
            _auth_failed(handler)
        return {
            "authenticated": False,
            "multi_user": False,
            "method": "none",
            "session_hash": None,
            "csrf": None,
            "user": None,
            "role": None,
            "signing_key": None,
            "key_unlocked": False,
            "allowed_ops": [],
        }
    if raw_sid:
        return {
            "authenticated": False,
            "multi_user": False,
            "method": "none",
            "session_hash": None,
            "csrf": None,
            "user": None,
            "role": None,
            "signing_key": None,
            "key_unlocked": False,
            "allowed_ops": [],
        }
    return {
        "authenticated": True,
        "multi_user": False,
        "method": "open",
        "session_hash": None,
        "csrf": None,
        "user": None,
        "role": "viewer",
        "signing_key": None,
        "key_unlocked": False,
        "allowed_ops": [],
    }


def _check_csrf_if_cookie(handler: "_UIRequestHandler", auth: Dict[str, Any]) -> bool:
    if auth["method"] != "cookie":
        return True
    sent = handler.headers.get("X-CSRF-Token") or ""
    expected = auth.get("csrf") or ""
    if not sent or not expected:
        return False
    return hmac.compare_digest(sent.encode("utf-8"), expected.encode("utf-8"))


def _evict_user_unlocked_keys(server: UIServer, username: str) -> None:
    to_drop = [sh for sh, u in server.unlocked_key_users.items() if u == username]
    for sh in to_drop:
        server.unlocked_keys.pop(sh, None)
        server.unlocked_key_users.pop(sh, None)


def _handle_post(self: "_UIRequestHandler") -> None:
    from flowtroupe.errors import AuthenticationError, AuthorizationError
    from flowtroupe.ui_ops import HumanOps, OperationError
    from flowtroupe.users import ROLE_ALLOWED_OPS, role_can_op

    server = self.server
    if not self._host_allowed():
        self._send_json(
            HTTPStatus.MISDIRECTED_REQUEST,
            {"error": "Rejected: Host header is not a loopback name (DNS-rebinding protection)."},
        )
        return
    parsed = urlparse(self.path)
    qs = parse_qs(parsed.query)
    mu = _is_multi_user(server)
    auth = _resolve_auth(self, qs)

    if (
        (mu or server.token)
        and _auth_blocked(self)
        and parsed.path != "/api/session"
        and not auth["authenticated"]
    ):
        self._send_json(
            HTTPStatus.TOO_MANY_REQUESTS,
            {"error": "Too many failed sign-in attempts. Try again in a minute."},
            extra={"Retry-After": "60"},
        )
        return

    if not mu and server.ops is None and parsed.path not in (
        "/api/session",
        "/api/session/logout",
        "/api/mobile/open",
    ):
        self._send_json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {"error": "Operations are disabled: the UI is in viewer mode. Create an admin user with 'flowtroupe users create --admin <name>' or pass --as/--key-file."},
            extra={"Allow": "GET, HEAD"},
        )
        return

    if not _origin_ok(self):
        no_origin = self.headers.get("Origin") is None and self.headers.get("Referer") is None
        login = parsed.path in ("/api/session", "/api/mobile/open")
        csrf_hdr = bool(self.headers.get("X-CSRF-Token"))
        if not (no_origin and (login or csrf_hdr or auth["method"] in ("token", "api_token"))):
            if no_origin and not auth["authenticated"]:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized: valid credentials or session required."})
                return
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Rejected: cross-site request (Origin does not match Host)."})
            return

    ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    if ctype != "application/json":
        self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "Content-Type must be application/json."})
        return
    try:
        body = _read_json_body(self)
    except OverflowError:
        self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Request body too large."})
        return
    except (ValueError, UnicodeError):
        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body."})
        return

    # --- Login ---
    if parsed.path == "/api/session":
        if mu:
            if _auth_blocked(self):
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"error": "Too many failed sign-in attempts. Try again in a minute."},
                    extra={"Retry-After": "60"},
                )
                return
            username = str(body.get("username") or "").strip()
            password = str(body.get("password") or "")
            try:
                user, key = server.user_manager.authenticate_password(
                    username, password, client_ip=_client_ip(self)
                )
            except AuthenticationError as exc:
                _auth_failed(self)
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
                return
            raw_sid, s_hash, csrf, exp = server.user_manager.create_session(user["username"])
            with server._ledger_lock:
                server.unlocked_keys[s_hash] = key
                server.unlocked_key_users[s_hash] = user["username"]
            role = str(user["role"])
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "multi_user": True,
                    "csrf": csrf,
                    "user": user,
                    "role": role,
                    "mode": "viewer" if role == "viewer" else "write",
                    "human_id": user["principal_id"],
                    "human_name": user["display_name"],
                    "key_unlocked": True,
                    "expires_at": exp,
                    "allowed_ops": sorted(ROLE_ALLOWED_OPS.get(role, frozenset())),
                },
                extra={"Set-Cookie": _session_cookie_header(self, raw_sid)},
            )
            return

        if _auth_blocked(self) and not (server.token and _token_matches(server.token, str(body.get("token") or ""))):
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": "Too many failed sign-in attempts. Try again in a minute."},
                extra={"Retry-After": "60"},
            )
            return
        if not server.token:
            self._send_json(HTTPStatus.OK, {"ok": True, "multi_user": False, "mode": "write" if server.ops else "viewer"})
            return
        if not _token_matches(server.token, str(body.get("token") or "")):
            _auth_failed(self)
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized: invalid token."})
            return
        sid = _secrets.token_urlsafe(32)
        csrf = _secrets.token_urlsafe(32)
        with server._ledger_lock:
            if len(server.sessions) > 200:
                server.sessions.clear()
            server.sessions[sid] = csrf
        self._send_json(
            HTTPStatus.OK,
            {"ok": True, "multi_user": False, "csrf": csrf, "mode": "write" if server.ops else "viewer"},
            extra={"Set-Cookie": _session_cookie_header(self, sid)},
        )
        return

    # --- Logout ---
    if parsed.path == "/api/session/logout":
        if auth["authenticated"] and not _check_csrf_if_cookie(self, auth):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Rejected: missing or invalid CSRF token."})
            return
        raw_sid = _cookie_session(self)
        if mu and raw_sid:
            server.user_manager.revoke_session(raw_sid)
            if auth.get("session_hash"):
                server.unlocked_keys.pop(auth["session_hash"], None)
                server.unlocked_key_users.pop(auth["session_hash"], None)
        elif raw_sid:
            server.sessions.pop(raw_sid, None)
        self._send_json(
            HTTPStatus.OK,
            {"ok": True},
            extra={"Set-Cookie": _session_cookie_header(self, "", clear=True)},
        )
        return

    # --- Unlock signing key after server restart ---
    if parsed.path == "/api/session/unlock":
        if _auth_blocked(self):
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": "Too many failed sign-in attempts. Try again in a minute."},
                extra={"Retry-After": "60"},
            )
            return
        if not mu or not auth["authenticated"] or auth["method"] != "cookie":
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized: active session required."})
            return
        if not _check_csrf_if_cookie(self, auth):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Rejected: missing or invalid CSRF token."})
            return
        pw = str(body.get("password") or "")
        try:
            _u, key = server.user_manager.authenticate_password(
                auth["user"]["username"], pw, client_ip=_client_ip(self)
            )
        except AuthenticationError as exc:
            _auth_failed(self)
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
            return
        with server._ledger_lock:
            server.unlocked_keys[auth["session_hash"]] = key
            server.unlocked_key_users[auth["session_hash"]] = auth["user"]["username"]
        self._send_json(HTTPStatus.OK, {"ok": True, "key_unlocked": True})
        return

    # --- Mobile open token: viewing only, never a decision ---
    if parsed.path == "/api/mobile/open":
        if _auth_blocked(self):
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": "Too many failed sign-in attempts. Try again in a minute."},
                extra={"Retry-After": "60"},
            )
            return
        from flowtroupe.mobile_approval import sanitize_action_id

        action_id = sanitize_action_id(str(body.get("action_id") or ""))
        raw_open = str(body.get("open") or "")
        try:
            view_raw, meta = server.mobile_approvals.consume_open_token(
                action_id=action_id,
                raw_token=raw_open,
                client_ip=_client_ip(self),
            )
        except PermissionError:
            _auth_failed(self)
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid or expired open token."})
            return
        self._send_json(
            HTTPStatus.OK,
            {"ok": True, "view_only": True, "action_id": meta["action_id"]},
            extra={"Set-Cookie": _view_cookie_header(self, view_raw)},
        )
        return

    # --- Everything below requires authentication + CSRF (for cookie sessions) ---
    if not auth["authenticated"] or auth["method"] == "open":
        self._send_json(
            HTTPStatus.UNAUTHORIZED,
            {"error": "Unauthorized: valid credentials or session required."},
            extra={"WWW-Authenticate": "Bearer"},
        )
        return
    if not _check_csrf_if_cookie(self, auth):
        self._send_json(HTTPStatus.FORBIDDEN, {"error": "Rejected: missing or invalid CSRF token."})
        return

    # --- User & token management routes ---
    if parsed.path.startswith("/api/users/"):
        if not mu:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "User management requires multi-user mode."})
            return
        if getattr(server.ledger.policy, "fail_closed_on_tamper", True):
            ok, _count, reason = server.ledger.verify_chain()
            if not ok:
                self._send_json(
                    HTTPStatus.CONFLICT,
                    {
                        "ok": False,
                        "error": "LedgerIntegrityError: ledger verification failed; operations are blocked until the ledger is restored (fail closed).",
                    },
                )
                return
        action = parsed.path[len("/api/users/"):]
        actor_user = auth["user"]
        actor_role = auth["role"]
        actor_key = auth["signing_key"]

        if action == "tokens/create":
            if actor_key is None:
                self._send_json(HTTPStatus.LOCKED, {"error": "Signing key locked after server restart; please unlock.", "needs_unlock": True})
                return
            try:
                raw_tok, rec = server.user_manager.create_api_token(
                    username=actor_user["username"],
                    signing_key=actor_key,
                    label=str(body.get("label") or "automation"),
                    role=body.get("role"),
                    expires_in_seconds=body.get("expires_in_seconds"),
                    acting_admin_key=actor_key,
                    actor_username=actor_user["username"],
                )
            except (ValueError, AuthorizationError) as exc:
                st = HTTPStatus.FORBIDDEN if isinstance(exc, AuthorizationError) else HTTPStatus.BAD_REQUEST
                self._send_json(st, {"ok": False, "error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "token": raw_tok, "record": rec})
            return

        if action == "tokens/revoke":
            tid = str(body.get("token_id") or "")
            if actor_key is None:
                self._send_json(HTTPStatus.LOCKED, {"ok": False, "error": "Signing key locked after server restart; please unlock.", "needs_unlock": True})
                return
            if actor_role != "admin":
                owned = {t["token_id"] for t in server.user_manager.list_api_tokens(actor_user["username"])}
                if tid not in owned:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden: may only revoke your own tokens."})
                    return
            try:
                server.user_manager.revoke_api_token(tid, acting_admin_key=actor_key, actor_username=actor_user["username"])
            except ValueError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "token_id": tid})
            return

        # All other /api/users/* routes are admin-only
        if actor_role != "admin":
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden: admin role required."})
            return
        if actor_key is None:
            self._send_json(HTTPStatus.LOCKED, {"ok": False, "error": "Signing key locked after server restart; please unlock.", "needs_unlock": True})
            return

        try:
            if action == "create":
                created = server.user_manager.create_user(
                    username=str(body.get("username") or ""),
                    display_name=str(body.get("display_name") or ""),
                    role=str(body.get("role") or "viewer"),
                    password=str(body.get("password") or ""),
                    acting_admin_key=actor_key,
                    actor_username=actor_user["username"],
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "user": created})
                return
            if action == "disable":
                target = str(body.get("username") or "")
                if target == actor_user["username"]:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Cannot disable your own active admin account."})
                    return
                updated = server.user_manager.disable_user(target, acting_admin_key=actor_key, actor_username=actor_user["username"])
                _evict_user_unlocked_keys(server, target)
                self._send_json(HTTPStatus.OK, {"ok": True, "user": updated})
                return
            if action == "enable":
                target = str(body.get("username") or "")
                updated = server.user_manager.enable_user(target, acting_admin_key=actor_key, actor_username=actor_user["username"])
                self._send_json(HTTPStatus.OK, {"ok": True, "user": updated})
                return
            if action == "set-role":
                target = str(body.get("username") or "")
                new_role = str(body.get("role") or "")
                if target == actor_user["username"] and new_role.lower() != "admin":
                    active_admins = [u for u in server.user_manager.list_users() if u["role"] == "admin" and not u["disabled"]]
                    if len(active_admins) <= 1:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Cannot demote the last active admin."})
                        return
                updated = server.user_manager.set_role(target, new_role, acting_admin_key=actor_key, actor_username=actor_user["username"])
                self._send_json(HTTPStatus.OK, {"ok": True, "user": updated})
                return
            if action == "reset-password":
                target = str(body.get("username") or "")
                new_pw = str(body.get("new_password") or "")
                updated = server.user_manager.reset_password(
                    target,
                    new_pw,
                    acting_admin_key=actor_key,
                    actor_username=actor_user["username"],
                )
                _evict_user_unlocked_keys(server, target)
                self._send_json(HTTPStatus.OK, {"ok": True, "user": updated})
                return
        except (ValueError, AuthenticationError, AuthorizationError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return
        except Exception as exc:
            from flowtroupe.errors import LedgerIntegrityError

            if isinstance(exc, LedgerIntegrityError):
                self._send_json(
                    HTTPStatus.CONFLICT,
                    {"ok": False, "error": "LedgerIntegrityError: ledger verification failed; operations are blocked until the ledger is restored (fail closed)."},
                )
                return
            raise

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
        return

    # --- Mobile approve / deny: signed over action_id + payload hash shown ---
    if parsed.path == "/api/mobile/decide":
        if _auth_blocked(self):
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": "Too many failed attempts. Try again in a minute."},
                extra={"Retry-After": "60"},
            )
            return
        from flowtroupe.errors import (
            ContentHashMismatchError,
            InvalidStateTransitionError,
            NotFoundError,
        )
        from flowtroupe.mobile_approval import sanitize_action_id
        from flowtroupe.ui_ops import HumanOps, OperationError

        action_id = sanitize_action_id(str(body.get("action_id") or ""))
        decision = str(body.get("decision") or "").strip().lower()
        shown_hash = str(body.get("content_hash") or "").strip()
        if not action_id or decision not in {"approved", "rejected", "approve", "deny"} or not shown_hash:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "action_id, decision, and content_hash are required."},
            )
            return
        op = "approve" if decision in {"approved", "approve"} else "deny"
        if mu:
            if auth["method"] != "cookie":
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": "Unauthorized: signed-in approver session required."},
                )
                return
            role = str(auth["role"] or "viewer")
            if not role_can_op(role, op):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": f"Forbidden: role '{role}' is not permitted to perform '{op}'."},
                )
                return
            if auth["signing_key"] is None:
                self._send_json(
                    HTTPStatus.LOCKED,
                    {
                        "ok": False,
                        "error": "Signing key locked after server restart; please re-enter password to unlock.",
                        "needs_unlock": True,
                    },
                )
                return
            ops = HumanOps(server.ledger, auth["signing_key"])
        else:
            if server.ops is None:
                self._send_json(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    {"error": "Operations are disabled: the UI is in viewer mode."},
                )
                return
            ops = server.ops
        current = server.ledger.get_action(action_id)
        if current is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Action not found"})
            return
        if shown_hash != current.content_hash:
            server.user_manager._record_audit(
                "approval.mobile_rejected_toctou",
                username=(auth.get("user") or {}).get("username") if mu else None,
                client_ip=_client_ip(self),
                details={"action_id": action_id, "shown_hash": shown_hash},
            )
            self._send_json(
                HTTPStatus.CONFLICT,
                {
                    "ok": False,
                    "error": "Payload changed since this page was loaded. Reload and review the new hash.",
                },
            )
            return
        try:
            result = ops.run(op, {"action_id": action_id, "content_hash": shown_hash, "reason": str(body.get("reason") or "")})
        except OperationError as exc:
            status = HTTPStatus.CONFLICT if "ContentHashMismatch" in str(exc) else exc.status
            self._send_json(status, {"ok": False, "error": str(exc)})
            return
        except ContentHashMismatchError as exc:
            self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error": str(exc)})
            return
        except (NotFoundError, InvalidStateTransitionError) as exc:
            self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error": str(exc)})
            return
        server.user_manager._record_audit(
            "approval.mobile_decided",
            username=(auth.get("user") or {}).get("username") if mu else None,
            actor_username=(auth.get("user") or {}).get("username") if mu else None,
            client_ip=_client_ip(self),
            details={"action_id": action_id, "decision": op, "content_hash": shown_hash},
        )
        self._send_json(HTTPStatus.OK, result)
        return

    # --- Operations routes ---
    if not parsed.path.startswith("/api/ops/"):
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
        return

    op = parsed.path[len("/api/ops/"):]
    op = {"mark_untrusted": "record_input", "feedback": "record_outcome"}.get(op, op)
    if mu:
        role = str(auth["role"] or "viewer")
        if not role_can_op(role, op):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": f"Forbidden: role '{role}' is not permitted to perform '{op}'."},
            )
            return
        if auth["signing_key"] is None:
            self._send_json(
                HTTPStatus.LOCKED,
                {"ok": False, "error": "Signing key locked after server restart; please re-enter password to unlock.", "needs_unlock": True},
            )
            return
        ops = HumanOps(server.ledger, auth["signing_key"])
    else:
        if server.ops is None:
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"error": "Operations are disabled: the UI is in viewer mode."},
                extra={"Allow": "GET, HEAD"},
            )
            return
        ops = server.ops

    try:
        result = ops.run(op, body)
    except OperationError as exc:
        self._send_json(exc.status, {"ok": False, "error": str(exc)})
        return
    self._send_json(HTTPStatus.OK, result)


def _handle_other_mutation(self: "_UIRequestHandler") -> None:
    if not self._host_allowed():
        self._send_json(HTTPStatus.MISDIRECTED_REQUEST, {"error": "Rejected: Host header is not a loopback name (DNS-rebinding protection)."})
        return
    self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "Use POST /api/ops/<operation> with a JSON body."}, extra={"Allow": "GET, HEAD, POST"})


def _send_bytes(self: "_UIRequestHandler", status: int, ctype: str, raw: bytes, *, head_only: bool = False, extra: Optional[Dict[str, str]] = None) -> None:
    self._send_headers(status, ctype, len(raw), extra=extra)
    if not head_only:
        self.wfile.write(raw)


def _handle_read_app(self: "_UIRequestHandler", head_only: bool = False) -> None:
    server = self.server
    ledger = server.ledger
    if not self._host_allowed():
        self._send_json(HTTPStatus.MISDIRECTED_REQUEST, {"error": "Rejected: Host header is not a loopback name (DNS-rebinding protection)."}, head_only=head_only)
        return
    parsed = urlparse(self.path)
    qs = parse_qs(parsed.query)
    path = parsed.path
    mu = _is_multi_user(server)

    auth = _resolve_auth(self, qs)

    if path == "/api/health":
        if (server.token or mu) and not auth["authenticated"]:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized: valid token required."}, head_only=head_only, extra={"WWW-Authenticate": "Bearer"})
            return
        self._send_json(HTTPStatus.OK, {"status": "ok", "multi_user": mu}, head_only=head_only)
        return

    if path == "/api/session" and self.command == "GET":
        lang, _locked = _pick_lang(self, qs)
        if not auth["authenticated"]:
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Unauthorized: sign in required.", "multi_user": mu},
                head_only=head_only,
            )
            return
        if mu:
            user = auth["user"]
            role = str(auth["role"])
            self._send_json(
                HTTPStatus.OK,
                {
                    "multi_user": True,
                    "mode": "viewer" if role == "viewer" else "write",
                    "csrf": auth["csrf"],
                    "lang": lang,
                    "user": user,
                    "role": role,
                    "human_id": user["principal_id"],
                    "human_name": user["display_name"],
                    "key_unlocked": auth["key_unlocked"],
                    "allowed_ops": auth["allowed_ops"],
                },
                head_only=head_only,
            )
            return
        # Legacy single-key mode: if header token presented without cookie, issue session cookie
        extra_hdrs = None
        csrf_val = auth["csrf"]
        if auth["method"] == "token" and server.token:
            sid = _secrets.token_urlsafe(32)
            csrf_val = _secrets.token_urlsafe(32)
            server.sessions[sid] = csrf_val
            extra_hdrs = {"Set-Cookie": _session_cookie_header(self, sid)}
        self._send_json(
            HTTPStatus.OK,
            {
                "multi_user": False,
                "mode": "write" if server.ops else "viewer",
                "csrf": csrf_val,
                "lang": lang,
                "role": auth["role"],
                "human_id": getattr(server.ops, "principal_id", None),
                "human_name": getattr(server.ops, "principal_name", None),
                "key_unlocked": bool(server.ops),
                "allowed_ops": auth["allowed_ops"],
            },
            head_only=head_only,
            extra=extra_hdrs,
        )
        return

    if path == "/m/approve":
        lang, _locked = _pick_lang(self, qs)
        from flowtroupe.mobile_approval import sanitize_action_id
        from flowtroupe.ui_mobile import render_mobile_approval_html

        raw = render_mobile_approval_html(lang, sanitize_action_id(_first_param(qs, "action_id"))).encode("utf-8")
        self._send_headers(HTTPStatus.OK, "text/html; charset=utf-8", len(raw))
        if not head_only:
            self.wfile.write(raw)
        return

    if path == "/api/mobile/approval":
        from flowtroupe.mobile_approval import VIEW_COOKIE_NAME, payload_summary_for_action, sanitize_action_id

        action_id = sanitize_action_id(_first_param(qs, "action_id"))
        if not action_id:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "action_id is required"}, head_only=head_only)
            return
        view_ok = False
        view_cookie = _cookie_value(self, VIEW_COOKIE_NAME)
        if view_cookie:
            view_ok = server.mobile_approvals.validate_view_session(view_cookie, action_id) is not None
        if not auth["authenticated"] and not view_ok:
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Unauthorized: sign in or open a valid approval link."},
                head_only=head_only,
            )
            return
        if getattr(ledger.policy, "fail_closed_on_tamper", True):
            ok, _count, _reason = ledger.verify_chain()
            if not ok:
                self._send_json(
                    HTTPStatus.CONFLICT,
                    {
                        "error": "LedgerIntegrityError: ledger verification failed; approval details are blocked until the ledger is restored (fail closed).",
                    },
                    head_only=head_only,
                )
                return
        action = ledger.get_action(action_id)
        if action is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Action not found"}, head_only=head_only)
            return
        summary = payload_summary_for_action(ledger, action)
        server.user_manager._record_audit(
            "approval.mobile_viewed",
            username=(auth.get("user") or {}).get("username") if auth.get("authenticated") and mu else None,
            client_ip=_client_ip(self),
            details={"action_id": action_id, "via": "session" if auth.get("authenticated") else "open_token"},
        )
        self._send_json(HTTPStatus.OK, summary, head_only=head_only)
        return

    # Serve app shell without auth so the login form renders (contains zero ledger data)
    if path in _APP_VIEWS:
        lang, locked = _pick_lang(self, qs)
        from flowtroupe.ui_web import render_app_html

        raw = render_app_html(lang, _APP_VIEWS[path], locked).encode("utf-8")
        self._send_headers(HTTPStatus.OK, "text/html; charset=utf-8", len(raw))
        if not head_only:
            self.wfile.write(raw)
        return

    if not auth["authenticated"]:
        self._send_json(
            HTTPStatus.UNAUTHORIZED,
            {"error": "Unauthorized: valid credentials or session required.", "multi_user": mu},
            head_only=head_only,
            extra={"WWW-Authenticate": "Bearer"},
        )
        return

    if path == "/log/classic":
        self._send_html(HTTPStatus.OK, render_ui_html(), head_only=head_only)
        return

    # Admin user list & tokens read routes
    if path == "/api/users":
        if not mu:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Multi-user mode is not enabled."}, head_only=head_only)
            return
        if auth["role"] != "admin":
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden: admin role required."}, head_only=head_only)
            return
        from flowtroupe.ui_story import enrich_audit_log

        users = server.user_manager.list_users()
        self._send_json(
            HTTPStatus.OK,
            {
                "users": users,
                "audit_log": enrich_audit_log(server.user_manager.list_audit_log(limit=50), users),
            },
            head_only=head_only,
        )
        return

    if path == "/api/users/tokens":
        if not mu:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Multi-user mode is not enabled."}, head_only=head_only)
            return
        uname = _first_param(qs, "username") if auth["role"] == "admin" else auth["user"]["username"]
        self._send_json(HTTPStatus.OK, {"tokens": server.user_manager.list_api_tokens(uname)}, head_only=head_only)
        return

    goal_id = _first_param(qs, "goal_id")
    lang, _locked = _pick_lang(self, qs)
    with server._ledger_lock:
        if path == "/api/story":
            from flowtroupe.ui_story import build_story_payload

            self._send_json(HTTPStatus.OK, build_story_payload(ledger, goal_id=goal_id, lang=lang), head_only=head_only)
            return
        if path == "/api/flow":
            from flowtroupe.flowchart import build_flow_model, render_json, render_mermaid, render_svg

            fmt = (_first_param(qs, "format") or "json").lower()
            expand_vals = _list_param(qs, "expand") or []
            expand_raw = _first_param(qs, "expand")
            if expand_raw and expand_raw not in expand_vals:
                expand_vals = list(expand_vals) + [expand_raw]
            model = build_flow_model(
                ledger,
                goal_id=goal_id,
                lang=lang,
                include_raw=server.include_raw,
                expand_phases=expand_vals,
            )
            extra = {"Content-Disposition": "attachment; filename=flowtroupe-flow." + (fmt if fmt in ("svg", "mermaid", "json") else "json")} if _first_param(qs, "download") else None
            if fmt == "svg":
                _send_bytes(self, HTTPStatus.OK, "image/svg+xml; charset=utf-8", render_svg(model).encode("utf-8"), head_only=head_only, extra=extra)
            elif fmt == "mermaid":
                _send_bytes(self, HTTPStatus.OK, "text/plain; charset=utf-8", render_mermaid(model).encode("utf-8"), head_only=head_only, extra=extra)
            else:
                _send_bytes(self, HTTPStatus.OK, "application/json; charset=utf-8", render_json(model).encode("utf-8"), head_only=head_only, extra=extra)
            return
        if path == "/api/pending":
            pending = []
            for a in ledger.list_pending_approvals(goal_id=goal_id):
                item = {"action_id": a.action_id, "task_id": a.task_id, "status": a.status.value, "tainted": a.tainted}
                item.update(_story_sentence_for_action(ledger, a, lang))
                item["notifications"] = ledger.list_notification_status(a.action_id)
                pending.append(item)
            approved = []
            for a in ledger.list_actions(goal_id=goal_id, status="approved"):
                item = {"action_id": a.action_id, "task_id": a.task_id, "status": a.status.value}
                item.update(_story_sentence_for_action(ledger, a, lang))
                approved.append(item)
            self._send_json(HTTPStatus.OK, {"pending": pending, "approved_not_executed": approved}, head_only=head_only)
            return
        if path == "/api/permissions":
            from flowtroupe.ui_story import _Ctx

            ctx = _Ctx(ledger)
            perms = []
            for p in ledger.list_permissions(include_inactive=True):
                d = p.model_dump(mode="json")
                d["agent_name"] = ctx.name(d.get("agent_id"))
                perms.append(d)
            self._send_json(HTTPStatus.OK, {"permissions": perms}, head_only=head_only)
            return
        if path == "/api/permission-templates":
            from flowtroupe.permission_templates import list_permission_templates, load_permission_template

            wanted = _first_param(qs, "template")
            if wanted:
                self._send_json(HTTPStatus.OK, {"template": load_permission_template(wanted)}, head_only=head_only)
            else:
                self._send_json(HTTPStatus.OK, {"templates": list_permission_templates()}, head_only=head_only)
            return
        if path == "/api/coverage":
            if getattr(ledger.policy, "fail_closed_on_tamper", True):
                ok, _count, _reason = ledger.verify_chain()
                if not ok:
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {
                            "error": "LedgerIntegrityError: ledger verification failed; coverage report is blocked until the ledger is restored (fail closed).",
                        },
                        head_only=head_only,
                    )
                    return
            report = ledger.build_coverage_report()
            fmt = (_first_param(qs, "format") or "json").lower()
            if fmt == "html":
                from flowtroupe.coverage import render_coverage_html

                raw = render_coverage_html(report).encode("utf-8")
                _send_bytes(self, HTTPStatus.OK, "text/html; charset=utf-8", raw, head_only=head_only)
            elif fmt == "text":
                from flowtroupe.coverage import render_coverage_text

                raw = render_coverage_text(report).encode("utf-8")
                _send_bytes(self, HTTPStatus.OK, "text/plain; charset=utf-8", raw, head_only=head_only)
            else:
                self._send_json(HTTPStatus.OK, report, head_only=head_only)
            return
        if path == "/api/provenance":
            if getattr(ledger.policy, "fail_closed_on_tamper", True):
                ok, _count, _reason = ledger.verify_chain()
                if not ok:
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {
                            "error": "LedgerIntegrityError: ledger verification failed; provenance query is blocked until the ledger is restored (fail closed).",
                        },
                        head_only=head_only,
                    )
                    return
            try:
                graph = ledger.trace_provenance(
                    action_id=_first_param(qs, "action_id") or _first_param(qs, "action"),
                    input_id=_first_param(qs, "input_id") or _first_param(qs, "input"),
                    agent_id=_first_param(qs, "agent_id") or _first_param(qs, "agent"),
                    task_id=_first_param(qs, "task_id") or _first_param(qs, "task"),
                    since=_first_param(qs, "since"),
                    until=_first_param(qs, "until"),
                )
            except Exception as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": str(exc)},
                    head_only=head_only,
                )
                return
            fmt = (_first_param(qs, "format") or "json").lower()
            if fmt in {"graphml", "dot"}:
                from flowtroupe.provenance import render_provenance_export

                raw = render_provenance_export(graph, fmt).encode("utf-8")
                ctype = "application/graphml+xml; charset=utf-8" if fmt == "graphml" else "text/vnd.graphviz; charset=utf-8"
                _send_bytes(self, HTTPStatus.OK, ctype, raw, head_only=head_only)
            else:
                self._send_json(HTTPStatus.OK, graph, head_only=head_only)
            return
        if path == "/api/policy-dry-run":
            from flowtroupe.policy_dry_run import dry_run_policy, render_dry_run_html

            if getattr(ledger.policy, "fail_closed_on_tamper", True):
                ok, _count, _reason = ledger.verify_chain()
                if not ok:
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {
                            "error": "LedgerIntegrityError: ledger verification failed; dry-run is blocked until the ledger is restored (fail closed).",
                        },
                        head_only=head_only,
                    )
                    return
            report = dry_run_policy(ledger, ledger.policy, since=_first_param(qs, "since"))
            fmt = (_first_param(qs, "format") or "json").lower()
            if fmt == "html":
                raw = render_dry_run_html(report).encode("utf-8")
                _send_bytes(self, HTTPStatus.OK, "text/html; charset=utf-8", raw, head_only=head_only)
            else:
                self._send_json(HTTPStatus.OK, report, head_only=head_only)
            return
        if path == "/api/event":
            eid = _first_param(qs, "event_id")
            for ev in build_timeline_payload(ledger, include_raw=server.include_raw).get("timeline", []):
                if ev.get("event_id") == eid:
                    self._send_json(HTTPStatus.OK, ev, head_only=head_only)
                    return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Event not found"}, head_only=head_only)
            return
        if path == "/api/export":
            fmt = (_first_param(qs, "format") or "json").lower()
            timeline = build_timeline_payload(ledger, goal_id=goal_id, include_raw=server.include_raw).get("timeline", [])
            if fmt == "jsonl":
                raw = "".join(json.dumps(ev, default=str, ensure_ascii=False) + "\n" for ev in timeline).encode("utf-8")
                _send_bytes(self, HTTPStatus.OK, "application/x-ndjson; charset=utf-8", raw, head_only=head_only, extra={"Content-Disposition": "attachment; filename=flowtroupe-log.jsonl"})
            else:
                raw = json.dumps({"timeline": timeline}, default=str, ensure_ascii=False, indent=2).encode("utf-8")
                _send_bytes(self, HTTPStatus.OK, "application/json; charset=utf-8", raw, head_only=head_only, extra={"Content-Disposition": "attachment; filename=flowtroupe-log.json"})
            return
        if path == "/api/run-export":
            from flowtroupe.export_run import PDF_EXTRA_HINT, PdfExportUnavailable, export_run

            fmt = (_first_param(qs, "format") or "html").lower()
            if fmt not in ("html", "pdf"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "format must be html or pdf"}, head_only=head_only)
                return
            try:
                raw = export_run(ledger, goal_id=goal_id, fmt=fmt, lang=lang)
            except PdfExportUnavailable:
                self._send_json(HTTPStatus.NOT_IMPLEMENTED, {"error": PDF_EXTRA_HINT}, head_only=head_only)
                return
            if fmt == "pdf":
                _send_bytes(
                    self,
                    HTTPStatus.OK,
                    "application/pdf",
                    raw,
                    head_only=head_only,
                    extra={"Content-Disposition": "attachment; filename=flowtroupe-run.pdf"},
                )
            else:
                _send_bytes(
                    self,
                    HTTPStatus.OK,
                    "text/html; charset=utf-8",
                    raw,
                    head_only=head_only,
                    extra={"Content-Disposition": "attachment; filename=flowtroupe-run.html"},
                )
            return
        if path == "/api/runs":
            self._send_json(HTTPStatus.OK, build_runs_payload(ledger), head_only=head_only)
            return
        if path == "/api/timeline":
            self._send_json(HTTPStatus.OK, build_timeline_payload(ledger, goal_id=goal_id, task_id=_first_param(qs, "task_id"), actor_id=_first_param(qs, "actor_id"), include_raw=server.include_raw), head_only=head_only)
            return
        if path == "/api/causal-tree":
            self._send_json(HTTPStatus.OK, build_causal_tree_payload(ledger, goal_id=goal_id, include_raw=server.include_raw), head_only=head_only)
            return
        if path == "/api/denials":
            self._send_json(HTTPStatus.OK, build_denials_payload(ledger, goal_id=goal_id, include_raw=server.include_raw), head_only=head_only)
            return
        if path == "/api/counterfactual":
            report = ledger.replay_counterfactual(
                goal_id=goal_id,
                task_id=_first_param(qs, "task_id"),
                actor_id=_first_param(qs, "actor_id"),
                deny_action_ids=_list_param(qs, "deny_action"),
                revoke_permission_ids=_list_param(qs, "revoke_permission"),
                mark_inputs_untrusted=_list_param(qs, "mark_untrusted"),
                mark_memory_tainted=_list_param(qs, "mark_memory_tainted"),
                include_raw=server.include_raw,
            )
            self._send_json(HTTPStatus.OK, report, head_only=head_only)
            return
    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"}, head_only=head_only)


_UIRequestHandler.do_POST = _handle_post  # type: ignore[assignment]
_UIRequestHandler.do_PUT = _handle_other_mutation  # type: ignore[assignment]
_UIRequestHandler.do_PATCH = _handle_other_mutation  # type: ignore[assignment]
_UIRequestHandler.do_DELETE = _handle_other_mutation  # type: ignore[assignment]
_UIRequestHandler._handle_read = _handle_read_app  # type: ignore[assignment]


def _build_ui_server(
    ledger: RunLedger,
    *,
    host: str = DEFAULT_UI_HOST,
    port: int = DEFAULT_UI_PORT,
    token: Optional[str] = None,
    include_raw: bool = False,
    signer: Any = None,
    read_only: bool = False,
    lang: Optional[str] = None,
    allow_remote: bool = False,
    multi_user: bool = False,
    https: bool = False,
    trust_proxy: bool = False,
) -> UIServer:
    """Create the web app server.

    In multi-user mode (enabled automatically whenever users exist in the ledger DB,
    or via multi_user=True), every human signs in with their own username + password
    and writes are signed with their own encrypted Ed25519 key.
    Legacy single-key mode (--as/--key-file) remains supported as a deprecated path.
    """
    from flowtroupe.users import UserManager

    has_users = UserManager(ledger).has_users()
    eff_multi_user = bool(multi_user) or (has_users and signer is None)
    loopback = str(host).strip().lower() in _LOOPBACK_BIND_HOSTS
    if not loopback and not allow_remote:
        raise ValueError("Refusing to bind the UI to non-loopback host " + repr(host) + " without --allow-remote.")
    if not loopback and not token and not eff_multi_user:
        raise ValueError("Binding the UI to a non-loopback host requires multi-user mode or --token.")
    ops = None
    generated = False
    if not eff_multi_user and signer is not None and not read_only:
        from flowtroupe.ui_ops import HumanOps

        ops = HumanOps(ledger, signer)
        if not token:
            token = _secrets.token_urlsafe(24)
            generated = True
    return UIServer(
        (host, port),
        ledger,
        token=token,
        include_raw=include_raw,
        ops=ops,
        lang=lang,
        generated_token=generated,
        multi_user=eff_multi_user,
        https=https,
        trust_proxy=trust_proxy,
    )


build_ui_server = _build_ui_server
