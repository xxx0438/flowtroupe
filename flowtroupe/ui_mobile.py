# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Mobile-optimized approval page HTML (zero external CDN).

Ledger text is written with textContent, never innerHTML. GET requests never
approve or deny. Approve/Deny POST the action_id and the payload hash shown.
"""

from __future__ import annotations

import json

_CSS = r"""
:root { --bg:#f6f7fb; --panel:#ffffff; --border:#e3e6ef; --text:#1b2030; --muted:#667085; --accent:#4f6bed; --ok:#15803d; --ok-bg:#e8f7ee; --danger:#b42318; --danger-bg:#fdecea; --warn:#b45309; --warn-bg:#fff5e6; --sans:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
@media (prefers-color-scheme: dark) { :root { --bg:#0f1320; --panel:#171c2b; --border:#2a3147; --text:#e8ebf3; --muted:#98a2b8; --accent:#8ea2ff; --ok:#4ade80; --ok-bg:#12301f; --danger:#f87171; --danger-bg:#3b1717; --warn:#fbbf24; --warn-bg:#3a2a10; } }
* { box-sizing:border-box; }
html, body { margin:0; padding:0; max-width:100%; overflow-x:hidden; }
body { font-family:var(--sans); background:var(--bg); color:var(--text); line-height:1.5; font-size:16px; }
.wrap { width:100%; max-width:480px; margin:0 auto; padding:16px 16px 32px; }
header { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:16px; }
.brand { font-weight:700; font-size:18px; }
.brand span { color:var(--accent); }
button, input { font:inherit; }
button.lang { border:1px solid var(--border); background:var(--panel); color:var(--text); border-radius:10px; padding:8px 12px; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:16px; padding:16px; margin-bottom:14px; }
h1 { font-size:22px; margin:0 0 8px; }
.muted { color:var(--muted); font-size:14px; }
.kv { display:grid; grid-template-columns:minmax(0, 7.5rem) minmax(0, 1fr); gap:8px 10px; margin-top:12px; }
.k { color:var(--muted); font-size:13px; }
.v { word-break:break-word; overflow-wrap:anywhere; }
.hash { font-family:var(--mono); font-size:12px; }
pre { font-family:var(--mono); font-size:13px; white-space:pre-wrap; word-break:break-word; overflow-wrap:anywhere; background:rgba(127,127,127,.08); padding:10px; border-radius:10px; margin:8px 0 0; max-width:100%; }
.banner { padding:10px 12px; border-radius:10px; margin:10px 0; }
.banner.bad { background:var(--danger-bg); color:var(--danger); }
.banner.info { background:var(--warn-bg); color:var(--warn); }
.banner.ok { background:var(--ok-bg); color:var(--ok); }
label { display:flex; flex-direction:column; gap:6px; font-size:14px; font-weight:600; margin-top:12px; }
input { width:100%; max-width:100%; border:1px solid var(--border); border-radius:10px; padding:12px; background:var(--panel); color:var(--text); }
.actions { display:flex; flex-direction:column; gap:12px; margin-top:16px; }
.actions button { width:100%; min-height:52px; border:0; border-radius:14px; font-size:18px; font-weight:700; }
.approve { background:var(--ok); color:#fff; }
.deny { background:var(--danger); color:#fff; }
.primary { background:var(--accent); color:#fff; min-height:48px; border:0; border-radius:12px; width:100%; font-weight:700; }
.hidden { display:none !important; }
"""

_JS = r"""
(function () {
  "use strict";
  var CFG = window.__FTM__ || {};
  var lang = CFG.lang || "en";
  var L = {
    en: {
      title: "Approve this action",
      sub: "The link only opens this page. Approving requires you to sign in.",
      agent: "Agent", tool: "Tool", target: "Target", payload: "Payload summary",
      hash: "Payload hash", status: "Status", tainted: "Uses untrusted input",
      approve: "Approve", deny: "Deny", signIn: "Sign in", username: "Username",
      password: "Password", unlock: "Unlock signing key", unlockHelp: "Re-enter your password to unlock your signing key.",
      needLogin: "Sign in as an approver to decide.", needApprover: "Your role cannot approve or deny.",
      doneApprove: "Approved.", doneDeny: "Denied.", langBtn: "中文", missing: "Missing action.",
      changed: "The payload changed. Reload and review the new hash before deciding.",
      viewOnly: "Viewing only. Sign in to approve or deny.",
      decidedSub: "This action is no longer awaiting a decision.",
      statusAwaiting: "Awaiting approval", statusApproved: "Approved", statusRejected: "Rejected",
      statusExecuted: "Executed", statusFailed: "Failed", statusCancelled: "Cancelled", statusDraft: "Draft"
    },
    zh: {
      title: "审批此动作",
      sub: "链接只能打开本页。批准或拒绝必须先登录。",
      agent: "智能体", tool: "工具", target: "目标", payload: "载荷摘要",
      hash: "载荷哈希", status: "状态", tainted: "使用了不可信输入",
      approve: "批准", deny: "拒绝", signIn: "登录", username: "用户名",
      password: "密码", unlock: "解锁签名密钥", unlockHelp: "请重新输入密码以解锁签名密钥。",
      needLogin: "请以审批人身份登录后再决定。", needApprover: "当前角色不能批准或拒绝。",
      doneApprove: "已批准。", doneDeny: "已拒绝。", langBtn: "EN", missing: "缺少动作编号。",
      changed: "载荷已变化。请重新加载并核对新哈希后再决定。",
      viewOnly: "当前仅可查看。登录后才能批准或拒绝。",
      decidedSub: "此动作已不再等待决定。",
      statusAwaiting: "待审批", statusApproved: "已批准", statusRejected: "已拒绝",
      statusExecuted: "已执行", statusFailed: "失败", statusCancelled: "已取消", statusDraft: "草稿"
    }
  };
  function t(k) { return (L[lang] || L.en)[k] || k; }
  function statusLabel(status) {
    var map = {
      awaiting_approval: "statusAwaiting", approved: "statusApproved", rejected: "statusRejected",
      executed: "statusExecuted", failed: "statusFailed", cancelled: "statusCancelled", draft: "statusDraft"
    };
    return map[status] ? t(map[status]) : (status || "");
  }
  var params = new URLSearchParams(location.search);
  var actionId = params.get("action_id") || CFG.actionId || "";
  var openToken = params.get("open") || "";
  var state = { csrf: null, session: null, detail: null };

  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = String(text); return n; }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }
  function api(path, opts) {
    opts = opts || {};
    var headers = { "Accept": "application/json" };
    if (opts.body !== undefined) headers["Content-Type"] = "application/json";
    if (opts.write && state.csrf) headers["X-CSRF-Token"] = state.csrf;
    return fetch(path, { method: opts.method || "GET", headers: headers, credentials: "same-origin", body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined }).then(function (r) {
      return r.text().then(function (txt) {
        var data = {}; try { data = txt ? JSON.parse(txt) : {}; } catch (e) { data = {}; }
        if (!r.ok) { var err = new Error(data.error || ("HTTP " + r.status)); err.status = r.status; err.data = data; throw err; }
        return data;
      });
    });
  }
  function setLang(next) {
    lang = next === "zh" ? "zh" : "en";
    document.documentElement.lang = lang;
    var u = new URL(location.href); u.searchParams.set("lang", lang); u.searchParams.delete("open");
    history.replaceState(null, "", u.pathname + u.search);
    boot();
  }
  function banner(kind, text) { var n = el("div", "banner " + kind, text); return n; }

  function renderLogin(root, message) {
    var card = el("div", "card");
    card.appendChild(el("h1", "", t("signIn")));
    if (message) card.appendChild(banner("info", message));
    var err = el("div", "banner bad hidden");
    card.appendChild(err);
    var uLab = el("label", "", t("username")); var u = el("input"); u.autocomplete = "username"; uLab.appendChild(u);
    var pLab = el("label", "", t("password")); var p = el("input"); p.type = "password"; p.autocomplete = "current-password"; pLab.appendChild(p);
    var btn = el("button", "primary", t("signIn"));
    btn.addEventListener("click", function () {
      err.classList.add("hidden");
      api("/api/session", { method: "POST", body: { username: u.value.trim(), password: p.value } })
        .then(function () { boot(); })
        .catch(function (e) { err.textContent = e.message; err.classList.remove("hidden"); });
    });
    card.appendChild(uLab); card.appendChild(pLab); card.appendChild(btn);
    root.appendChild(card);
  }

  function renderUnlock(root) {
    var card = el("div", "card");
    card.appendChild(el("h1", "", t("unlock")));
    card.appendChild(el("p", "muted", t("unlockHelp")));
    var err = el("div", "banner bad hidden");
    card.appendChild(err);
    var pLab = el("label", "", t("password")); var p = el("input"); p.type = "password"; p.autocomplete = "current-password"; pLab.appendChild(p);
    var btn = el("button", "primary", t("unlock"));
    btn.addEventListener("click", function () {
      err.classList.add("hidden");
      api("/api/session/unlock", { method: "POST", write: true, body: { password: p.value } })
        .then(function () { boot(); })
        .catch(function (e) { err.textContent = e.message; err.classList.remove("hidden"); });
    });
    card.appendChild(pLab); card.appendChild(btn);
    root.appendChild(card);
  }

  function renderDetail(root) {
    var d = state.detail;
    var card = el("div", "card");
    card.appendChild(el("h1", "", t("title")));
    card.appendChild(el("p", "muted", d.awaiting_approval ? t("sub") : t("decidedSub")));
    if (d.tainted) card.appendChild(banner("info", t("tainted")));
    var kv = el("div", "kv");
    function row(k, v, cls) { kv.appendChild(el("div", "k", k)); kv.appendChild(el("div", "v" + (cls ? " " + cls : ""), v)); }
    row(t("agent"), (d.agent_name || "") + " (" + (d.agent_id || "") + ")");
    row(t("tool"), d.tool || d.action_label || "");
    row(t("target"), d.target || "—");
    row(t("status"), statusLabel(d.status));
    row(t("hash"), d.payload_hash || "", "hash");
    card.appendChild(kv);
    card.appendChild(el("div", "k", t("payload")));
    card.appendChild(el("pre", "", d.payload_summary || ""));
    root.appendChild(card);

    var canDecide = state.session && state.session.key_unlocked && (state.session.allowed_ops || []).indexOf("approve") >= 0 && d.awaiting_approval;
    if (!state.session) {
      root.appendChild(banner("info", t("viewOnly")));
      renderLogin(root, t("needLogin"));
      return;
    }
    if (!state.session.key_unlocked) { renderUnlock(root); return; }
    if ((state.session.allowed_ops || []).indexOf("approve") < 0) {
      root.appendChild(banner("bad", t("needApprover")));
      return;
    }
    if (!d.awaiting_approval) {
      root.appendChild(banner("ok", statusLabel(d.status)));
      return;
    }
    var actions = el("div", "actions");
    var ok = el("button", "approve", t("approve"));
    var no = el("button", "deny", t("deny"));
    function decide(decision) {
      api("/api/mobile/decide", { method: "POST", write: true, body: { action_id: d.action_id, decision: decision, content_hash: d.payload_hash } })
        .then(function () { boot(); })
        .catch(function (e) {
          if (e.status === 409) { alert(t("changed")); boot(); }
          else if (e.data && e.data.needs_unlock) { boot(); }
          else alert(e.message);
        });
    }
    ok.addEventListener("click", function () { decide("approved"); });
    no.addEventListener("click", function () { decide("rejected"); });
    actions.appendChild(ok); actions.appendChild(no);
    root.appendChild(actions);
  }

  function boot(doneMsg) {
    var root = document.getElementById("app");
    clear(root);
    document.getElementById("lang").textContent = t("langBtn");
    if (!actionId) { root.appendChild(banner("bad", t("missing"))); return; }
    var start = Promise.resolve();
    if (openToken) {
      start = api("/api/mobile/open", { method: "POST", body: { action_id: actionId, open: openToken } }).then(function () {
        openToken = "";
        var u = new URL(location.href); u.searchParams.delete("open");
        history.replaceState(null, "", u.pathname + u.search);
      }).catch(function () {
        openToken = "";
        var u = new URL(location.href); u.searchParams.delete("open");
        history.replaceState(null, "", u.pathname + u.search);
      });
    }
    start.then(function () {
      return api("/api/session").then(function (s) { state.session = s; state.csrf = s.csrf || null; }).catch(function () { state.session = null; state.csrf = null; });
    }).then(function () {
      return api("/api/mobile/approval?action_id=" + encodeURIComponent(actionId));
    }).then(function (detail) {
      state.detail = detail;
      if (doneMsg) root.appendChild(banner("ok", doneMsg));
      renderDetail(root);
    }).catch(function (e) {
      if (e.status === 401) renderLogin(root, t("needLogin"));
      else root.appendChild(banner("bad", e.message));
    });
  }
  document.getElementById("lang").addEventListener("click", function () { setLang(lang === "zh" ? "en" : "zh"); });
  boot();
})();
"""

_BODY = """<!DOCTYPE html>
<html lang="__LANG__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>FlowTroupe</title>
<style>__CSS__</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">Flow<span>Troupe</span></div>
    <button class="lang" id="lang" type="button"></button>
  </header>
  <div id="app"></div>
</div>
<script>window.__FTM__ = __CFG__;</script>
<script>__JS__</script>
</body>
</html>
"""


def render_mobile_approval_html(lang: str = "en", action_id: str = "") -> str:
    lang = "zh" if str(lang).lower().startswith("zh") else "en"
    cfg = json.dumps({"lang": lang, "actionId": action_id}).replace("<", "\\u003c")
    return (
        _BODY.replace("__LANG__", lang)
        .replace("__CSS__", _CSS)
        .replace("__CFG__", cfg)
        .replace("__JS__", _JS)
    )
