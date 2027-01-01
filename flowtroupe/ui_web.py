# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Self-contained HTML for the human-facing FlowTroupe web app (zero external CDN).

The page renders everything with DOM APIs and textContent, never innerHTML with
ledger data, so payload text cannot inject markup.
"""

from __future__ import annotations

import json
_CSS = r"""
:root { --bg:#f6f7fb; --panel:#ffffff; --panel2:#f1f3f9; --border:#e3e6ef; --text:#1b2030; --muted:#667085; --accent:#4f6bed; --accent-soft:#e9edff; --ok:#15803d; --ok-bg:#e8f7ee; --warn:#b45309; --warn-bg:#fff5e6; --danger:#b42318; --danger-bg:#fdecea; --shadow:0 1px 2px rgba(16,24,40,.05),0 4px 16px rgba(16,24,40,.05); --sans:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
@media (prefers-color-scheme: dark) { :root { --bg:#0f1320; --panel:#171c2b; --panel2:#1e2436; --border:#2a3147; --text:#e8ebf3; --muted:#98a2b8; --accent:#8ea2ff; --accent-soft:#232b4a; --ok:#4ade80; --ok-bg:#12301f; --warn:#fbbf24; --warn-bg:#3a2a10; --danger:#f87171; --danger-bg:#3b1717; --shadow:none; } .ft-flow-bg{fill:#171c2b !important} .ft-lane-bg{fill:#1b2133 !important} .ft-flow text{fill:#e8ebf3 !important} .ft-node-box{fill:#171c2b !important} }
* { box-sizing:border-box; }
body { margin:0; font-family:var(--sans); background:var(--bg); color:var(--text); line-height:1.55; font-size:15px; }
header { position:sticky; top:0; z-index:5; display:flex; align-items:center; gap:18px; padding:14px 28px; background:var(--panel); border-bottom:1px solid var(--border); flex-wrap:wrap; }
.brand { font-weight:700; font-size:18px; letter-spacing:-.01em; }
.brand span { color:var(--accent); }
nav { display:flex; gap:4px; background:var(--panel2); padding:4px; border-radius:10px; }
nav button { border:0; background:transparent; color:var(--muted); padding:7px 14px; border-radius:8px; cursor:pointer; font:inherit; font-weight:500; }
nav button.active { background:var(--panel); color:var(--text); box-shadow:var(--shadow); }
.spacer { flex:1; }
.who { font-size:13px; color:var(--muted); display:flex; align-items:center; gap:8px; }
.role-badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11.5px; font-weight:600; text-transform:uppercase; letter-spacing:.04em; background:var(--accent-soft); color:var(--accent); }
.role-badge.admin { background:#ede9fe; color:#5b21b6; }
.role-badge.approver { background:var(--ok-bg); color:var(--ok); }
.role-badge.operator { background:var(--warn-bg); color:var(--warn); }
.role-badge.viewer { background:var(--panel2); color:var(--muted); }
.login-card { max-width:400px; margin:72px auto; }
.login-card h2 { margin:0 0 6px; }
.login-card .field { margin-top:12px; display:flex; flex-direction:column; gap:5px; }
.login-card .field label { font-size:13px; font-weight:600; color:var(--muted); }
.users-table { width:100%; border-collapse:collapse; font-size:13.5px; margin-top:12px; }
.users-table th, .users-table td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); }
.users-table th { font-size:11.5px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); }
select, input, textarea { font:inherit; color:var(--text); background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:7px 10px; }
button.btn { font:inherit; border:1px solid var(--border); background:var(--panel); color:var(--text); border-radius:8px; padding:7px 13px; cursor:pointer; font-weight:500; }
button.btn:hover { border-color:var(--accent); }
button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
button.danger { color:var(--danger); border-color:var(--danger); }
.layout { display:grid; grid-template-columns:290px minmax(0, 1fr); gap:24px; padding:24px 28px 60px; max-width:1500px; margin:0 auto; }
aside h3, .panel h3 { margin:0 0 10px; font-size:12px; text-transform:uppercase; letter-spacing:.07em; color:var(--muted); }
.run { padding:12px 14px; border:1px solid var(--border); background:var(--panel); border-radius:12px; margin-bottom:8px; cursor:pointer; }
.run.active { border-color:var(--accent); background:var(--accent-soft); }
.run .t { font-weight:600; }
.run .m { font-size:12.5px; color:var(--muted); margin-top:2px; }
.panel { background:var(--panel); border:1px solid var(--border); border-radius:16px; padding:20px 22px; box-shadow:var(--shadow); margin-bottom:20px; }
.summary h2 { margin:0 0 8px; font-size:22px; letter-spacing:-.01em; }
.summary p { margin:4px 0; }
.banner { display:flex; gap:10px; align-items:center; padding:10px 14px; border-radius:10px; margin-top:14px; font-weight:500; }
.banner.ok { background:var(--ok-bg); color:var(--ok); }
.banner.bad { background:var(--danger-bg); color:var(--danger); }
.banner.info { background:var(--accent-soft); color:var(--accent); }
.attention { margin-top:14px; display:flex; flex-direction:column; gap:8px; }
.att { display:flex; gap:10px; padding:10px 14px; border-radius:10px; background:var(--warn-bg); color:var(--warn); }
.att.blocked, .att.tamper { background:var(--danger-bg); color:var(--danger); }
.att.pending { background:var(--accent-soft); color:var(--accent); }
.toolbar { display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin-bottom:14px; }
.chip { border:1px solid var(--border); background:var(--panel); border-radius:999px; padding:4px 11px; font-size:13px; cursor:pointer; display:inline-flex; gap:6px; align-items:center; text-decoration:none; color:var(--text); }
.chip.active { border-color:var(--accent); background:var(--accent-soft); }
.dot { width:9px; height:9px; border-radius:50%; display:inline-block; }
.group-title { font-weight:650; margin:18px 0 8px; font-size:15px; }
.ev { display:grid; grid-template-columns:6px 1fr auto; gap:14px; background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:12px 14px; margin-bottom:8px; }
.ev .bar { border-radius:4px; background:var(--border); }
.ev.blocked { border-color:color-mix(in srgb, var(--danger) 40%, var(--border)); }
.ev .s { font-size:15px; }
.ev .meta, .meta { font-size:12.5px; color:var(--muted); margin-top:3px; }
.ev details { margin-top:8px; }
.ev summary { cursor:pointer; font-size:12.5px; color:var(--accent); }
pre { font-family:var(--mono); font-size:12px; background:var(--panel2); padding:10px; border-radius:8px; overflow:auto; white-space:pre-wrap; word-break:break-all; }
.setup { font-size:13.5px; color:var(--muted); padding:6px 12px; }
.layout > * { min-width:0; }
.flowwrap { overflow:auto; max-width:100%; max-height:78vh; }
.flowwrap svg { display:block; }
.zoombar { display:inline-flex; gap:6px; align-items:center; flex-wrap:wrap; }
.zoombar button { min-width:36px; }
.flow-hint { font-size:13px; color:var(--muted); margin:0 0 10px; }
.phase-nav { display:flex; flex-direction:column; gap:10px; margin:0 0 12px; }
.phase-map { display:flex; gap:4px; align-items:stretch; min-height:18px; }
.phase-map button { flex:1; min-width:18px; height:18px; border:0; border-radius:4px; cursor:pointer; padding:0; background:#cbd5e1; }
.phase-map button.blocked { background:#f97316; }
.phase-map button.tainted { background:#f59e0b; }
.phase-map button.done { background:#22c55e; }
.phase-map button.expanded { outline:2px solid var(--accent); outline-offset:1px; }
.phase-list { display:flex; flex-direction:row; gap:8px; overflow-x:auto; padding-bottom:4px; }
.phase-list button { text-align:left; border:1px solid var(--border); background:var(--panel); color:var(--text); border-radius:10px; padding:8px 10px; cursor:pointer; font:inherit; min-width:210px; max-width:260px; flex:0 0 auto; }
.phase-list button.active { border-color:var(--accent); background:var(--accent-soft); }
.phase-list .ph-title { font-weight:650; font-size:13.5px; }
.phase-list .ph-lanes { font-size:12.5px; color:var(--muted); margin-top:2px; }
.audit-list { display:flex; flex-direction:column; gap:8px; }
.audit-row { display:grid; grid-template-columns:72px 1fr; gap:12px; padding:10px 12px; border:1px solid var(--border); border-radius:10px; background:var(--panel); }
.audit-row .when { font-variant-numeric:tabular-nums; font-weight:650; color:var(--muted); }
.audit-row .what { font-size:14.5px; }
.audit-row.failed { background:var(--danger-bg); border-color:color-mix(in srgb, var(--danger) 40%, var(--border)); }
.audit-row.failed .when, .audit-row.failed .what { color:var(--danger); }
.metrics-table { width:100%; border-collapse:collapse; font-size:13.5px; margin-top:12px; }
.metrics-table th, .metrics-table td { text-align:left; padding:8px; border-bottom:1px solid var(--border); }
.metrics-unknown { color:var(--muted); font-style:italic; }
.ops-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(320px,1fr)); gap:16px; }
.ops-grid form { display:flex; flex-direction:column; gap:8px; }
.ops-grid label { font-size:13px; color:var(--muted); display:flex; flex-direction:column; gap:3px; }
.pending-card { border:1px solid var(--border); border-left:4px solid var(--accent); border-radius:12px; padding:14px 16px; margin-bottom:10px; background:var(--panel); }
.row { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
.hidden { display:none !important; }
table { width:100%; border-collapse:collapse; font-size:13.5px; }
td, th { text-align:left; padding:7px 8px; border-bottom:1px solid var(--border); vertical-align:top; }
.toast { position:fixed; right:20px; bottom:20px; background:var(--text); color:var(--bg); padding:10px 16px; border-radius:10px; box-shadow:var(--shadow); max-width:480px; z-index:9; }
.login { max-width:420px; margin:60px auto; }
a { color:var(--accent); }
@media (max-width: 900px) { .layout { grid-template-columns:1fr; padding:16px; } }
"""

_JS = r"""
(function () {
  "use strict";
  var CFG = window.__FT__ || {};
  var lang = CFG.lang || "en";
  var L = {
    en: { story: "Story", flow: "Flowchart", approvals: "Approvals", manage: "Manage", coverage: "Coverage", provenance: "Provenance", users: "Users", signOut: "Sign out", username: "Username", password: "Password", signInTitle: "Sign in to FlowTroupe", signInSub: "Every action you take is signed with your personal Ed25519 key.", createUser: "Create user", displayName: "Display name", role: "Role", disable: "Disable", enable: "Enable", resetPw: "Reset password", auditLog: "Recent auth & user audit", log: "Technical log", runs: "Runs", summary: "What happened", attention: "Needs attention", byAgent: "By participant", byTask: "By task", byTime: "By time", all: "All", details: "Show technical details", setup: "setup records collapsed", exportJson: "Export JSON", exportJsonl: "Export JSONL", approve: "Approve", deny: "Deny", execute: "Execute", reason: "Reason (optional)", nothing: "Nothing is waiting for approval.", signin: "Enter the access token", signinBtn: "Continue", viewer: "Viewer mode: operations are off. Start the server with --as <human_id> --key-file <pem> to let a human operate.", acting: "Acting as", verified: "Ledger verified", failed: "Ledger verification failed", openLog: "Open in technical log", run: "Run", saved: "Done", langBtn: "中文" },
    zh: { story: "动态", flow: "流程图", approvals: "审批", manage: "管理", coverage: "覆盖范围", provenance: "溯源", users: "用户管理", signOut: "退出登录", username: "用户名", password: "密码", signInTitle: "登录 FlowTroupe 管理台", signInSub: "您的每一步操作都将使用个人 Ed25519 密钥签名存证。", createUser: "新建用户", displayName: "显示名称", role: "角色", disable: "禁用", enable: "启用", resetPw: "重置密码", auditLog: "近期登录与用户审计", log: "技术日志", runs: "运行", summary: "发生了什么", attention: "需要关注", byAgent: "按参与者", byTask: "按任务", byTime: "按时间", all: "全部", details: "显示技术细节", setup: "条设置记录已折叠", exportJson: "导出 JSON", exportJsonl: "导出 JSONL", approve: "批准", deny: "拒绝", execute: "执行", reason: "理由（可选）", nothing: "目前没有等待审批的动作。", signin: "请输入访问令牌", signinBtn: "继续", viewer: "查看模式：操作已关闭。使用 --as <human_id> --key-file <pem> 启动服务后，人员即可在页面上操作。", acting: "当前操作人", verified: "账本校验通过", failed: "账本校验失败", openLog: "在技术日志中查看", run: "运行", saved: "已完成", langBtn: "EN" }
  };
  function t(k) { return (L[lang] || L.en)[k] || k; }
  var state = { goal: null, view: CFG.view || "story", group: "task", agent: null, csrf: null, mode: null, lastSeq: -1, story: null, expandPhases: [] };
  var layout = document.getElementById("app-layout");
  var app = document.getElementById("app");

  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = String(text); return n; }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }
  function toast(msg) { var old = document.querySelector(".toast"); if (old) old.remove(); var n = el("div", "toast", msg); document.body.appendChild(n); setTimeout(function () { n.remove(); }, 4500); }
  function qs(params) { var p = new URLSearchParams(); Object.keys(params || {}).forEach(function (k) { if (params[k] !== null && params[k] !== undefined && params[k] !== "") p.set(k, params[k]); }); var s = p.toString(); return s ? "?" + s : ""; }
  function api(path, opts) {
    opts = opts || {};
    var headers = { "Accept": "application/json" };
    if (opts.body !== undefined) { headers["Content-Type"] = "application/json"; }
    if (opts.write && state.csrf) headers["X-CSRF-Token"] = state.csrf;
    return fetch(path, { method: opts.method || "GET", headers: headers, credentials: "same-origin", body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined }).then(function (r) {
      return r.text().then(function (txt) { var data = {}; try { data = txt ? JSON.parse(txt) : {}; } catch (e) { data = {}; } if (r.status === 401 && path !== "/api/session") { showLogin(); } if (!r.ok) { var err = new Error(data.error || ("HTTP " + r.status)); err.status = r.status; throw err; } return data; });
    });
  }
  function relTime(iso) {
    var d = new Date(iso); if (isNaN(d.getTime())) return "";
    var diff = (Date.now() - d.getTime()) / 1000;
    var rtf = new Intl.RelativeTimeFormat(lang === "zh" ? "zh-CN" : "en", { numeric: "auto" });
    var rel;
    if (Math.abs(diff) < 60) rel = rtf.format(-Math.round(diff), "second");
    else if (Math.abs(diff) < 3600) rel = rtf.format(-Math.round(diff / 60), "minute");
    else if (Math.abs(diff) < 86400) rel = rtf.format(-Math.round(diff / 3600), "hour");
    else rel = rtf.format(-Math.round(diff / 86400), "day");
    var local = d.toLocaleString(lang === "zh" ? "zh-CN" : "en-GB", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
    return rel + " · " + local;
  }
  function localClock(iso) {
    var d = new Date(iso); if (isNaN(d.getTime())) return "";
    var now = new Date();
    var opts = { hour: "2-digit", minute: "2-digit", hour12: false };
    var time = d.toLocaleTimeString(lang === "zh" ? "zh-CN" : "en-GB", opts);
    if (d.toDateString() === now.toDateString()) return time;
    return d.toLocaleString(lang === "zh" ? "zh-CN" : "en-GB", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
  }
  function auditSentence(a) { return lang === "zh" ? (a.sentence_zh || "") : (a.sentence_en || ""); }
  function sentence(ev) { return lang === "zh" ? ev.sentence_zh : ev.sentence_en; }
  function bucketLabel(bucket) {
    if (bucket === "agent") return lang === "zh" ? "智能体 " : "Agent ";
    if (bucket === "human") return lang === "zh" ? "人员 " : "Person ";
    return lang === "zh" ? "自动化 " : "Automation ";
  }
  function participantLabel(p) { return bucketLabel(p.bucket) + String(p.number).padStart(2, "0") + " · " + p.name; }

  function showLogin(isMultiUser) {
    layout.classList.add("hidden");
    var navEl = document.querySelector("header nav");
    if (navEl) navEl.classList.add("hidden");
    document.getElementById("logout-btn").classList.add("hidden");
    var langBtn = document.getElementById("lang");
    if (langBtn) langBtn.textContent = t("langBtn");
    clear(app);
    var card = el("div", "panel login-card");
    card.appendChild(el("h2", "", t("signInTitle")));
    var sub = el("p", "", isMultiUser ? t("signInSub") : (lang === "zh" ? "请输入访问令牌登录。" : "Enter the access token printed by FlowTroupe."));
    sub.style.color = "var(--muted)"; sub.style.margin = "0 0 14px"; sub.style.fontSize = "13.5px";
    card.appendChild(sub);
    var errBox = el("div", "banner bad hidden");
    card.appendChild(errBox);
    if (isMultiUser) {
      var f1 = el("div", "field");
      f1.appendChild(el("label", "", t("username")));
      var uInp = el("input", "");
      uInp.type = "text"; uInp.autocomplete = "username"; uInp.placeholder = "demo-admin";
      f1.appendChild(uInp);

      var f2 = el("div", "field");
      f2.appendChild(el("label", "", t("password")));
      var pInp = el("input", "");
      pInp.type = "password"; pInp.autocomplete = "current-password"; pInp.placeholder = "••••••••••••";
      f2.appendChild(pInp);

      var btn = el("button", "btn primary", lang === "zh" ? "登录" : "Sign in");
      btn.style.marginTop = "18px"; btn.style.width = "100%"; btn.style.padding = "10px 14px";
      function doLogin() {
        errBox.classList.add("hidden");
        api("/api/session", { method: "POST", body: { username: uInp.value.trim(), password: pInp.value } })
          .then(function () { boot(); })
          .catch(function (e) { errBox.textContent = e.message; errBox.classList.remove("hidden"); });
      }
      btn.addEventListener("click", doLogin);
      pInp.addEventListener("keydown", function (ev) { if (ev.key === "Enter") doLogin(); });
      card.appendChild(f1); card.appendChild(f2); card.appendChild(btn);
    } else {
      var f = el("div", "field");
      f.appendChild(el("label", "", "Token"));
      var tokInp = el("input", "");
      tokInp.type = "password"; tokInp.placeholder = "Token";
      f.appendChild(tokInp);
      var btn2 = el("button", "btn primary", lang === "zh" ? "登录" : "Sign in");
      btn2.style.marginTop = "18px"; btn2.style.width = "100%"; btn2.style.padding = "10px 14px";
      btn2.addEventListener("click", function () {
        errBox.classList.add("hidden");
        api("/api/session", { method: "POST", body: { token: tokInp.value.trim() } })
          .then(function () { boot(); })
          .catch(function (e) { errBox.textContent = e.message; errBox.classList.remove("hidden"); });
      });
      card.appendChild(f); card.appendChild(btn2);
    }
    app.appendChild(card);
  }

  function renderUsers() {
    clear(main);
    var p = el("div", "panel");
    p.appendChild(el("h3", "", t("users")));
    if (state.role !== "admin") {
      p.appendChild(el("p", "", lang === "zh" ? "仅管理员可管理用户。" : "Admin role is required to manage users."));
      main.appendChild(p);
      return Promise.resolve();
    }
    return api("/api/users").then(function (data) {
      var form = el("div", "toolbar");
      form.style.marginTop = "8px";
      var uIn = el("input", ""); uIn.placeholder = t("username"); uIn.style.width = "140px";
      var dIn = el("input", ""); dIn.placeholder = t("displayName"); dIn.style.width = "170px";
      var rSel = el("select", "");
      ["admin", "approver", "operator", "viewer"].forEach(function (r) {
        var o = el("option", "", r); o.value = r; rSel.appendChild(o);
      });
      var pIn = el("input", ""); pIn.type = "password"; pIn.placeholder = t("password") + " (10+)"; pIn.style.width = "180px";
      var addBtn = el("button", "btn primary", t("createUser"));
      addBtn.addEventListener("click", function () {
        api("/api/users/create", { method: "POST", write: true, body: { username: uIn.value.trim(), display_name: dIn.value.trim() || uIn.value.trim(), role: rSel.value, password: pIn.value } })
          .then(function () { toast(lang === "zh" ? "用户已创建" : "User created"); renderUsers(); })
          .catch(function (e) { toast(e.message); });
      });
      form.appendChild(uIn); form.appendChild(dIn); form.appendChild(rSel); form.appendChild(pIn); form.appendChild(addBtn);
      p.appendChild(form);

      var tbl = el("table", "users-table");
      var thead = el("thead", "");
      var htr = el("tr", "");
      [t("username"), t("displayName"), t("role"), "Principal", lang === "zh" ? "状态" : "Status", lang === "zh" ? "操作" : "Actions"].forEach(function (h) {
        htr.appendChild(el("th", "", h));
      });
      thead.appendChild(htr);
      tbl.appendChild(thead);

      var tbody = el("tbody", "");
      (data.users || []).forEach(function (u) {
        var tr = el("tr", "");
        var tdUser = el("td", "", u.username); tdUser.style.fontWeight = "600";
        var tdName = el("td", "", u.display_name);
        var tdRole = el("td", "");
        var roleSel = el("select", "");
        ["admin", "approver", "operator", "viewer"].forEach(function (r) {
          var opt = el("option", "", r); opt.value = r;
          if (r === u.role) opt.selected = true;
          roleSel.appendChild(opt);
        });
        roleSel.addEventListener("change", function () {
          api("/api/users/set-role", { method: "POST", write: true, body: { username: u.username, role: roleSel.value } })
            .then(function () { toast(lang === "zh" ? "角色已更新" : "Role updated"); renderUsers(); })
            .catch(function (e) { toast(e.message); renderUsers(); });
        });
        tdRole.appendChild(roleSel);
        var tdPid = el("td", "", u.principal_id); tdPid.style.fontFamily = "var(--mono)"; tdPid.style.fontSize = "12px";
        var tdStat = el("td", "");
        var statBadge = el("span", "role-badge " + (u.disabled ? "viewer" : "approver"), u.disabled ? (lang === "zh" ? "已禁用" : "Disabled") : (lang === "zh" ? "正常" : "Active"));
        tdStat.appendChild(statBadge);
        var tdAct = el("td", "");
        var toggleBtn = el("button", u.disabled ? "btn" : "btn danger", u.disabled ? t("enable") : t("disable"));
        toggleBtn.addEventListener("click", function () {
          api(u.disabled ? "/api/users/enable" : "/api/users/disable", { method: "POST", write: true, body: { username: u.username } })
            .then(function () { toast(lang === "zh" ? "状态已更新" : "User updated"); renderUsers(); })
            .catch(function (e) { toast(e.message); });
        });
        tdAct.appendChild(toggleBtn);
        tr.appendChild(tdUser); tr.appendChild(tdName); tr.appendChild(tdRole); tr.appendChild(tdPid); tr.appendChild(tdStat); tr.appendChild(tdAct);
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      p.appendChild(tbl);
      main.appendChild(p);

      var auditPanel = el("div", "panel");
      auditPanel.appendChild(el("h3", "", t("auditLog")));
      var list = el("div", "audit-list");
      var rows = (data.audit_log || []).slice(0, 15);
      if (!rows.length) list.appendChild(el("p", "meta", lang === "zh" ? "还没有登录或用户变更记录。" : "No sign-in or user changes yet."));
      rows.forEach(function (a) {
        var row = el("div", "audit-row" + (a.failed ? " failed" : ""));
        row.appendChild(el("div", "when", localClock(a.occurred_at)));
        row.appendChild(el("div", "what", auditSentence(a)));
        list.appendChild(row);
      });
      auditPanel.appendChild(list);
      main.appendChild(auditPanel);
    });
  }
  function renderNav() {
    document.querySelectorAll("nav button").forEach(function (b) {
      b.textContent = t(b.dataset.view);
      b.classList.toggle("active", b.dataset.view === state.view);
    });
    document.getElementById("lang").textContent = t("langBtn");
    document.getElementById("runs-title").textContent = t("runs");
  }

  function loadRuns() {
    return api("/api/runs").then(function (data) {
      var list = document.getElementById("runs"); clear(list);
      var runs = data.runs || [];
      if (!state.goal && runs.length) state.goal = runs[runs.length - 1].goal_id;
      runs.forEach(function (r) {
        var c = el("div", "run" + (r.goal_id === state.goal ? " active" : ""));
        c.appendChild(el("div", "t", r.name));
        var bits = [r.task_count + (lang === "zh" ? " 个任务" : (r.task_count === 1 ? " task" : " tasks"))];
        if (r.blocked_executions) bits.push(r.blocked_executions + (lang === "zh" ? " 个被拦截" : " blocked"));
        c.appendChild(el("div", "m", bits.join(" · ")));
        c.addEventListener("click", function () { state.goal = r.goal_id; state.agent = null; state.expandPhases = []; refresh(true); });
        list.appendChild(c);
      });
    });
  }

  function eventNode(ev, colors) {
    var row = el("div", "ev" + (ev.attention === "blocked" || ev.attention === "tamper" ? " blocked" : ""));
    row.id = "ev-" + ev.seq;
    var bar = el("div", "bar");
    if (ev.actor_id && colors[ev.actor_id]) bar.style.background = colors[ev.actor_id];
    if (ev.attention === "blocked") bar.style.background = "var(--danger)";
    row.appendChild(bar);
    var body = el("div");
    var icon = ev.attention === "blocked" ? "⛔ " : ev.attention === "tainted" ? "⚠️ " : ev.attention === "tamper" ? "🛑 " : "";
    body.appendChild(el("div", "s", icon + sentence(ev)));
    var who = "";
    if (ev.actor_number) who = bucketLabel(ev.actor_bucket) + String(ev.actor_number).padStart(2, "0") + " · ";
    var bad = ev.signature_valid === false || ev.chain_valid === false;
    body.appendChild(el("div", "meta", who + relTime(ev.occurred_at) + (bad ? (lang === "zh" ? " · ⚠ 签名或链校验失败" : " · ⚠ signature or chain check failed") : "")));
    var det = el("details");
    det.appendChild(el("summary", null, t("details")));
    var pre = el("pre", null, "");
    det.addEventListener("toggle", function () {
      if (det.open && !pre.textContent) {
        api("/api/event" + qs({ event_id: ev.event_id })).then(function (d) { pre.textContent = JSON.stringify(d, null, 2); }).catch(function (e) { pre.textContent = e.message; });
      }
    });
    det.appendChild(pre);
    var link = el("a", null, t("openLog")); link.href = "/log#seq-" + ev.seq; link.style.fontSize = "12.5px"; link.style.marginLeft = "10px";
    det.appendChild(link);
    body.appendChild(det);
    row.appendChild(body);
    row.appendChild(el("div", "meta", "#" + ev.seq));
    return row;
  }

  function metricCell(value, kind) {
    if (value === null || value === undefined || value === "") {
      return el("td", "metrics-unknown", lang === "zh" ? "未知" : "unknown");
    }
    if (kind === "cost") return el("td", null, "$" + Number(value).toFixed(4));
    if (kind === "duration") {
      var ms = Number(value);
      if (ms < 1000) return el("td", null, ms + " ms");
      return el("td", null, (ms / 1000).toFixed(1) + " s");
    }
    return el("td", null, String(value));
  }
  function metricsPanel(metrics) {
    var box = el("section", "panel");
    box.appendChild(el("h3", null, lang === "zh" ? "各参与者耗时、token 与成本" : "Duration, tokens, and cost by participant"));
    var run = metrics.run || {};
    box.appendChild(el("p", "meta", run.label || (lang === "zh" ? "未知" : "unknown")));
    var table = el("table", "metrics-table");
    var head = el("tr");
    [(lang === "zh" ? "参与者" : "Participant"), (lang === "zh" ? "耗时" : "Duration"), (lang === "zh" ? "输入 tokens" : "Input tokens"), (lang === "zh" ? "输出 tokens" : "Output tokens"), (lang === "zh" ? "成本" : "Cost")].forEach(function (h) { head.appendChild(el("th", null, h)); });
    table.appendChild(head);
    (metrics.agents || []).forEach(function (a) {
      var tr = el("tr");
      tr.appendChild(el("td", null, a.name || a.principal_id || ""));
      tr.appendChild(metricCell(a.duration_ms, "duration"));
      tr.appendChild(metricCell(a.input_tokens, "tokens"));
      tr.appendChild(metricCell(a.output_tokens, "tokens"));
      tr.appendChild(metricCell(a.cost_usd, "cost"));
      table.appendChild(tr);
    });
    box.appendChild(table);
    return box;
  }

  function renderStory(story) {
    var main = document.getElementById("main"); clear(main);
    var colors = {};
    var palette = ["#4f6bed", "#0f9d8a", "#d97706", "#b0418e", "#2f855a", "#c2410c", "#5b6b8c", "#7c3aed", "#0e7490", "#a16207"];
    (story.participants || []).forEach(function (p, i) { colors[p.id] = palette[i % palette.length]; });

    var card = el("section", "panel summary");
    card.appendChild(el("div", "meta", t("summary")));
    card.appendChild(el("h2", null, story.title));
    (story.summary || []).forEach(function (s) { card.appendChild(el("p", null, s)); });
    var integ = story.integrity || {};
    card.appendChild(el("div", "banner " + (integ.ok ? "ok" : "bad"), (integ.ok ? "✓ " + t("verified") : "✕ " + t("failed")) + " · " + integ.events + (lang === "zh" ? " 条事件" : " events")));
    var exp = el("div", "toolbar");
    var eh = el("a", "chip", lang === "zh" ? "导出审计报告 HTML" : "Export audit HTML"); eh.href = "/api/run-export" + qs({ goal_id: state.goal, format: "html", lang: lang });
    var ep = el("a", "chip", lang === "zh" ? "导出审计报告 PDF" : "Export audit PDF"); ep.href = "/api/run-export" + qs({ goal_id: state.goal, format: "pdf", lang: lang });
    exp.appendChild(eh); exp.appendChild(ep); card.appendChild(exp);
    if (state.mode !== "write") card.appendChild(el("div", "banner info", t("viewer")));
    if ((story.attention || []).length) {
      var att = el("div", "attention");
      att.appendChild(el("strong", null, t("attention")));
      story.attention.forEach(function (a) { att.appendChild(el("div", "att " + a.kind, (a.kind === "blocked" ? "⛔ " : a.kind === "budget" ? "💸 " : a.kind === "pending" ? "⏳ " : "🛑 ") + a.text)); });
      card.appendChild(att);
    }
    main.appendChild(card);
    if (story.metrics) main.appendChild(metricsPanel(story.metrics));

    var panel = el("section", "panel");
    var tb = el("div", "toolbar");
    [["task", t("byTask")], ["agent", t("byAgent")], ["time", t("byTime")]].forEach(function (g) {
      var b = el("button", "chip" + (state.group === g[0] ? " active" : ""), g[1]);
      b.addEventListener("click", function () { state.group = g[0]; renderStory(state.story); });
      tb.appendChild(b);
    });
    tb.appendChild(el("span", "spacer"));
    var all = el("button", "chip" + (!state.agent ? " active" : ""), t("all"));
    all.addEventListener("click", function () { state.agent = null; renderStory(state.story); });
    tb.appendChild(all);
    (story.participants || []).forEach(function (p) {
      var c = el("button", "chip" + (state.agent === p.id ? " active" : ""));
      var d = el("span", "dot"); d.style.background = colors[p.id]; c.appendChild(d); c.appendChild(document.createTextNode(participantLabel(p)));
      c.addEventListener("click", function () { state.agent = state.agent === p.id ? null : p.id; renderStory(state.story); });
      tb.appendChild(c);
    });
    panel.appendChild(tb);

    var events = (story.events || []).filter(function (e) { return !state.agent || e.actor_id === state.agent; });
    var setup = events.filter(function (e) { return e.setup; });
    var rest = events.filter(function (e) { return !e.setup; });
    if (setup.length) {
      var sd = el("details", "setup");
      sd.appendChild(el("summary", null, setup.length + " " + t("setup")));
      setup.forEach(function (e) { sd.appendChild(eventNode(e, colors)); });
      panel.appendChild(sd);
    }
    if (state.group === "time") {
      rest.slice().sort(function (a, b) { return b.seq - a.seq; }).forEach(function (e) { panel.appendChild(eventNode(e, colors)); });
    } else if (state.group === "agent") {
      var groups = {}; var gorder = [];
      rest.forEach(function (e) { var k = e.actor_id || "?"; if (!groups[k]) { groups[k] = []; gorder.push(k); } groups[k].push(e); });
      gorder.forEach(function (k) {
        var p = (story.participants || []).filter(function (x) { return x.id === k; })[0];
        panel.appendChild(el("div", "group-title", p ? participantLabel(p) : k));
        groups[k].forEach(function (e) { panel.appendChild(eventNode(e, colors)); });
      });
    } else {
      var byTask = {}; var order = [];
      rest.forEach(function (e) { var k = e.task_id || "_"; if (!byTask[k]) { byTask[k] = []; order.push(k); } byTask[k].push(e); });
      order.forEach(function (k) {
        var title = byTask[k][0].task_title;
        panel.appendChild(el("div", "group-title", title ? ((lang === "zh" ? "任务：" : "Task: ") + title) : (lang === "zh" ? "目标层面" : "Goal level")));
        byTask[k].forEach(function (e) { panel.appendChild(eventNode(e, colors)); });
      });
    }
    main.appendChild(panel);
  }

  function renderFlow() {
    var main = document.getElementById("main"); clear(main);
    var expand = (state.expandPhases || []).join(",");
    return api("/api/flow" + qs({ goal_id: state.goal, lang: lang, format: "json", expand: expand })).then(function (model) {
      var panel = el("section", "panel");
      panel.appendChild(el("h2", null, model.title));
      var tb = el("div", "toolbar");
      ["svg", "mermaid", "json"].forEach(function (f) {
        var a = el("a", "chip", (lang === "zh" ? "下载 " : "Download ") + f.toUpperCase());
        a.href = "/api/flow" + qs({ goal_id: state.goal, lang: lang, format: f, download: 1, expand: expand });
        tb.appendChild(a);
      });
      var zb = el("span", "zoombar");
      var zoom = 1;
      var minZoom = 12 / 12.5;
      function applyZoom(svg) {
        if (!svg) return;
        var base = parseFloat(svg.getAttribute("data-w") || svg.getAttribute("width") || "0");
        if (!svg.getAttribute("data-w") && base) svg.setAttribute("data-w", String(base));
        base = parseFloat(svg.getAttribute("data-w") || "0");
        if (base) { svg.setAttribute("width", String(Math.round(base * zoom))); svg.removeAttribute("height"); svg.style.height = "auto"; }
      }
      function zoomBtn(label, title, fn) {
        var b = el("button", "chip", label); b.type = "button"; b.title = title;
        b.addEventListener("click", function () { fn(); applyZoom(wrap.querySelector("svg")); });
        zb.appendChild(b);
      }
      zoomBtn("−", lang === "zh" ? "缩小" : "Zoom out", function () { zoom = Math.max(minZoom, zoom - 0.25); });
      zoomBtn("+", lang === "zh" ? "放大" : "Zoom in", function () { zoom = Math.min(3, zoom + 0.25); });
      zoomBtn(lang === "zh" ? "适应宽度" : "Fit width", lang === "zh" ? "适应宽度（可能缩小文字）" : "Fit width (may shrink text)", function () {
        var svg = wrap.querySelector("svg"); if (!svg) return;
        var base = parseFloat(svg.getAttribute("data-w") || svg.getAttribute("width") || "0");
        if (base) { if (!svg.getAttribute("data-w")) svg.setAttribute("data-w", String(base)); zoom = Math.max(0.1, (wrap.clientWidth - 4) / base); }
      });
      zoomBtn("100%", lang === "zh" ? "原始大小" : "Actual size", function () { zoom = 1; });
      if ((state.expandPhases || []).length) {
        zoomBtn(lang === "zh" ? "收起阶段" : "Show overview", lang === "zh" ? "收起已展开的阶段" : "Collapse expanded phases", function () {
          state.expandPhases = [];
          renderFlow();
        });
      }
      tb.appendChild(zb);
      panel.appendChild(tb);
      if (model.metrics) panel.appendChild(metricsPanel(model.metrics));
      panel.appendChild(el("p", "flow-hint", lang === "zh"
        ? "默认按可读大小显示，可在图内左右滑动。点击阶段可展开其中的步骤。"
        : "Shown at a readable size. Scroll sideways inside the chart. Click a phase to expand its steps."));

      function togglePhase(pid) {
        var cur = state.expandPhases || [];
        if (cur.indexOf(pid) >= 0) state.expandPhases = cur.filter(function (x) { return x !== pid; });
        else state.expandPhases = cur.concat([pid]);
        renderFlow();
      }
      function scrollToStep(id) {
        var g = wrap.querySelector('[data-step="' + id + '"]');
        if (g) {
          var gr = g.getBoundingClientRect();
          var wr = wrap.getBoundingClientRect();
          wrap.scrollLeft += (gr.left - wr.left) - 24;
        }
      }

      var wrap = el("div", "flowwrap");
      if ((model.phases || []).length) {
        var nav = el("div", "phase-nav");
        var map = el("div", "phase-map");
        map.setAttribute("aria-label", lang === "zh" ? "阶段导航" : "Phase map");
        (model.phases || []).forEach(function (ph) {
          var b = el("button", (ph.blocked ? "blocked" : ph.tainted ? "tainted" : "done") + (ph.expanded ? " expanded" : ""));
          b.type = "button";
          b.title = ph.text || ph.id;
          b.addEventListener("click", function () { scrollToStep(ph.expanded ? ((ph.child_steps || [])[0] || {}).id : ph.id); });
          map.appendChild(b);
        });
        nav.appendChild(map);
        var plist = el("div", "phase-list");
        (model.phases || []).forEach(function (ph) {
          var btn = el("button", ph.expanded ? "active" : "");
          btn.type = "button";
          var title = (lang === "zh" ? "阶段 " : "Phase ") + ph.index + " · " + ph.step_count + (lang === "zh" ? " 步" : " steps");
          if (ph.blocked) title += lang === "zh" ? " · 已拦截 " + ph.blocked : " · " + ph.blocked + " blocked";
          btn.appendChild(el("div", "ph-title", title + (ph.expanded ? (lang === "zh" ? " · 已展开" : " · expanded") : "")));
          var lanes = (ph.lane_summaries || []).map(function (x) { return x.text; }).join(lang === "zh" ? "；" : "; ");
          if (ph.metrics && ph.metrics.label) lanes = (lanes ? lanes + (lang === "zh" ? "；" : "; ") : "") + ph.metrics.label;
          if (lanes) btn.appendChild(el("div", "ph-lanes", lanes));
          btn.addEventListener("click", function () { togglePhase(ph.id); });
          plist.appendChild(btn);
        });
        nav.appendChild(plist);
        panel.appendChild(nav);
      }

      panel.appendChild(wrap);
      var detail = el("div", "panel"); detail.style.marginTop = "14px"; detail.id = "flow-detail";
      detail.appendChild(el("div", "meta", lang === "zh" ? "点击流程图中的方框查看说明。点击阶段会展开该阶段的步骤。" : "Click a box in the flowchart to see what happened. Click a phase to expand its steps."));
      panel.appendChild(detail);
      main.appendChild(panel);
      return fetch("/api/flow" + qs({ goal_id: state.goal, lang: lang, format: "svg", expand: expand }), { credentials: "same-origin" }).then(function (r) { return r.text(); }).then(function (svgText) {
        var doc = new DOMParser().parseFromString(svgText, "image/svg+xml");
        var node = document.importNode(doc.documentElement, true);
        wrap.appendChild(node);
        if (node.getAttribute("width")) node.setAttribute("data-w", node.getAttribute("width"));
        zoom = 1;
        applyZoom(node);
        node.querySelectorAll("[data-step]").forEach(function (g) {
          g.style.cursor = "pointer";
          g.addEventListener("click", function () {
            var id = g.getAttribute("data-step");
            var kind = g.getAttribute("data-kind");
            var st = (model.steps || []).filter(function (s) { return s.id === id; })[0];
            var phase = (model.phases || []).filter(function (p) { return p.id === id; })[0];
            if (kind === "phase" || phase) {
              togglePhase(id);
              return;
            }
            clear(detail);
            if (!st) return;
            detail.appendChild(el("p", null, st.text));
            if (st.seq) { var a = el("a", null, t("openLog") + " (#" + st.seq + ")"); a.href = "/log#seq-" + st.seq; detail.appendChild(a); }
          });
        });
        if ((state.expandPhases || []).length) {
          var first = state.expandPhases[0];
          var ph = (model.phases || []).filter(function (p) { return p.id === first; })[0];
          var childId = ph && ph.child_steps && ph.child_steps[0] ? ph.child_steps[0].id : first;
          scrollToStep(childId);
          clear(detail);
          detail.appendChild(el("p", null, lang === "zh" ? "已展开该阶段的步骤。再次点击阶段列表可收起。" : "This phase is expanded. Click it again in the phase list to collapse."));
          ((ph && ph.child_steps) || []).forEach(function (cs) {
            var line = el("div", "ev");
            line.appendChild(el("div", "bar"));
            var body = el("div");
            body.appendChild(el("div", "s", cs.text || ""));
            if (cs.seq) body.appendChild(el("div", "meta", "#" + cs.seq));
            line.appendChild(body);
            detail.appendChild(line);
          });
        }
      });
    });
  }

  function op(name, body, after) {
    return api("/api/ops/" + name, { method: "POST", body: body, write: true }).then(function (res) {
      toast(t("saved") + " · " + (res.events || []).map(function (e) { return e.event_type; }).join(", "));
      refresh(true);
      if (after) after(res);
      return res;
    }).catch(function (e) { toast(e.message); });
  }

  function field(form, label, name, type) {
    var l = el("label", null, label);
    var i = type === "textarea" ? el("textarea") : el("input");
    if (type && type !== "textarea") i.type = type;
    i.name = name;
    l.appendChild(i); form.appendChild(l); return i;
  }
  function formData(form) { var o = {}; Array.prototype.forEach.call(form.elements, function (i) { if (!i.name) return; o[i.name] = i.type === "checkbox" ? i.checked : i.value; }); return o; }

  function renderApprovals() {
    var main = document.getElementById("main"); clear(main);
    return api("/api/pending" + qs({ goal_id: state.goal })).then(function (data) {
      var panel = el("section", "panel");
      panel.appendChild(el("h2", null, t("approvals")));
      if (state.mode !== "write") panel.appendChild(el("div", "banner info", t("viewer")));
      var items = data.pending || [];
      if (!items.length) panel.appendChild(el("p", "meta", t("nothing")));
      items.forEach(function (a) {
        var c = el("div", "pending-card");
        c.setAttribute("data-action", a.action_id);
        c.appendChild(el("div", null, lang === "zh" ? a.sentence_zh : a.sentence_en));
        var n = a.notifications || {};
        var nText = lang === "zh"
          ? ("通知：" + (n.last_status || "none") + " · 已发送 " + (n.sent || 0) + " · 失败 " + (n.failed || 0) + (n.escalation_step ? " · 升级步骤 " + n.escalation_step : ""))
          : ("Notifications: " + (n.last_status || "none") + " · sent " + (n.sent || 0) + " · failed " + (n.failed || 0) + (n.escalation_step ? " · escalation step " + n.escalation_step : ""));
        c.appendChild(el("div", "meta notify-status", nText));
        var row = el("div", "row");
        var reason = el("input"); reason.placeholder = t("reason"); reason.className = "reason";
        row.appendChild(reason);
        if (state.mode === "write") {
          var ok = el("button", "btn primary approve", t("approve"));
          ok.addEventListener("click", function () { op("approve", { action_id: a.action_id, reason: reason.value }); });
          var no = el("button", "btn danger deny", t("deny"));
          no.addEventListener("click", function () { op("deny", { action_id: a.action_id, reason: reason.value }); });
          row.appendChild(ok); row.appendChild(no);
        }
        c.appendChild(row);
        panel.appendChild(c);
      });
      var approved = data.approved_not_executed || [];
      if (approved.length) {
        panel.appendChild(el("h3", null, lang === "zh" ? "已批准、尚未执行" : "Approved, not yet executed"));
        approved.forEach(function (a) {
          var c = el("div", "pending-card");
          c.appendChild(el("div", null, lang === "zh" ? a.sentence_zh : a.sentence_en));
          if (state.mode === "write") {
            var ex = el("button", "btn primary execute", t("execute"));
            ex.addEventListener("click", function () { op("execute", { action_id: a.action_id }); });
            c.appendChild(ex);
          }
          panel.appendChild(c);
        });
      }
      main.appendChild(panel);
    });
  }

  var FORMS = [
    ["create_goal", { en: "Create a goal", zh: "创建目标" }, [["name", "text"]]],
    ["assign_task", { en: "Assign a task", zh: "分配任务" }, [["goal_id", "text"], ["to_principal_id", "text"], ["title", "text"], ["parent_task_id", "text"]]],
    ["set_budget", { en: "Set a goal budget", zh: "设置目标预算" }, [["goal_id", "text"], ["max_cost_usd", "number"]]],
    ["grant_permission", { en: "Grant a permission", zh: "授予权限" }, [["agent_id", "text"], ["action", "text"], ["target_pattern", "text"], ["require_untainted", "checkbox"]]],
    ["revoke_permission", { en: "Revoke a permission", zh: "撤销权限" }, [["permission_id", "text"]]],
    ["edit_permission", { en: "Edit a permission (revoke + re-grant)", zh: "修改权限（撤销后重新授予）" }, [["permission_id", "text"], ["action", "text"], ["target_pattern", "text"]]],
    ["register_principal", { en: "Register a participant", zh: "登记参与者" }, [["principal_id", "text"], ["name", "text"], ["kind", "text"], ["agent_number", "number"]]],
    ["record_input", { en: "Mark an input untrusted", zh: "标记不可信输入" }, [["task_id", "text"], ["content", "textarea"], ["source_label", "text"]]],
    ["rollback_memory", { en: "Roll back shared memory", zh: "回滚共享记忆" }, [["memory_key", "text"], ["target_memory_event_id", "text"], ["reason", "text"]]],
    ["clear_taint", { en: "Clear a taint mark", zh: "清除污染标记" }, [["principal_id", "text"], ["reason", "text"]]],
    ["record_outcome", { en: "Record outcome feedback", zh: "记录结果反馈" }, [["outcome_type", "text"], ["action_id", "text"], ["task_id", "text"]]],
    ["cancel", { en: "Cancel an action", zh: "取消动作" }, [["action_id", "text"], ["reason", "text"]]],
    ["counterfactual", { en: "What-if replay (simulation only)", zh: "假设推演（仅模拟）" }, [["deny_action_ids", "text"], ["revoke_permission_ids", "text"], ["mark_inputs_untrusted", "text"]]],
    ["preview_permission_template", { en: "Preview a permission template", zh: "预览权限模板" }, [["template", "text"], ["agent_id", "text"]]],
    ["apply_permission_template", { en: "Apply a permission template", zh: "应用权限模板" }, [["template", "text"], ["agent_id", "text"]]],
    ["policy_dry_run", { en: "Policy dry-run (no ledger writes)", zh: "策略试运行（不写账本）" }, [["policy_yaml", "textarea"], ["since", "text"]]]
  ];

  function renderProvenance() {
    var main = document.getElementById("main"); clear(main);
    var panel = el("section", "panel");
    panel.appendChild(el("h2", null, t("provenance")));
    panel.appendChild(el("p", "meta", lang === "zh"
      ? "此视图只报告已记录的数据流、继承范围污染和未验证的上下文出现。输入出现在上下文中并不证明它影响了模型推理。"
      : "This view reports recorded data-flow, inherited scope taint, and unverified context presence. An input present in context is not proof that it influenced model reasoning."));
    var form = el("div", "toolbar");
    var action = document.createElement("input"); action.placeholder = "action id";
    var input = document.createElement("input"); input.placeholder = "input id";
    var agent = document.createElement("input"); agent.placeholder = "agent id";
    var task = document.createElement("input"); task.placeholder = "task id";
    var btn = el("button", "btn primary", lang === "zh" ? "查询" : "Trace");
    form.appendChild(action); form.appendChild(input); form.appendChild(agent); form.appendChild(task); form.appendChild(btn);
    panel.appendChild(form);
    var out = el("div");
    panel.appendChild(out);
    main.appendChild(panel);
    function run() {
      clear(out);
      return api("/api/provenance" + qs({ action_id: action.value, input_id: input.value, agent_id: agent.value, task_id: task.value })).then(function (graph) {
        out.appendChild(el("div", "banner info", "claims_llm_influence=false · " + ((graph.answer && graph.answer.human_approvers) || []).join(", ")));
        var table = el("table", "users-table");
        var hr = el("tr");
        ["influence", "evidence", "confidence", "from", "to"].forEach(function (h) { hr.appendChild(el("th", null, h)); });
        table.appendChild(hr);
        (graph.edges || []).forEach(function (edge) {
          var tr = el("tr");
          [edge.influence_type, edge.evidence, edge.confidence, edge.src_node_id, edge.dst_node_id].forEach(function (v) {
            tr.appendChild(el("td", null, v));
          });
          table.appendChild(tr);
        });
        out.appendChild(table);
      }).catch(function (e) { toast(e.message); });
    }
    btn.onclick = run;
    return run();
  }

  function renderCoverage() {
    var main = document.getElementById("main"); clear(main);
    var panel = el("section", "panel");
    panel.appendChild(el("h2", null, t("coverage")));
    panel.appendChild(el("p", "meta", lang === "zh"
      ? "本报告只描述已登记清单。FlowTroupe 不能看见未包装的套接字、子进程或厂商 SDK，也从不声称全面强制执行。空清单视为未知。"
      : "This report classifies registered inventory only. FlowTroupe cannot see unwrapped sockets, subprocesses, or vendor SDKs, and never claims universal enforcement. Empty inventory is unknown."));
    return api("/api/coverage").then(function (report) {
      panel.appendChild(el("div", "banner info", (lang === "zh" ? "总体分类：" : "Overall class: ") + report.overall_class + " · universal_enforcement=false"));
      var limits = el("div", "attention");
      (report.visibility_limits || []).forEach(function (line) { limits.appendChild(el("div", "att", line)); });
      panel.appendChild(limits);
      var table = el("table", "users-table");
      var hr = el("tr");
      ["kind", "name", "class", "wrap", "execute", "egress", "ungoverned"].forEach(function (h) { hr.appendChild(el("th", null, h)); });
      table.appendChild(hr);
      (report.inventory || []).forEach(function (item) {
        var tr = el("tr");
        [item.kind, item.name, item.coverage_class, item.wrap_declared, item.execute_path_declared, item.egress_enforced, item.known_ungoverned].forEach(function (v) {
          tr.appendChild(el("td", null, v));
        });
        table.appendChild(tr);
      });
      panel.appendChild(table);
      if ((report.findings || []).length) {
        var fl = el("div", "attention");
        report.findings.forEach(function (f) { fl.appendChild(el("div", "att blocked", (f.kind || "") + ": " + (f.name || "") + " — " + (f.detail || ""))); });
        panel.appendChild(fl);
      }
      if (state.mode === "write" && (state.allowedOps || []).indexOf("register_coverage_item") >= 0) {
        var form = el("div", "toolbar");
        var kind = document.createElement("select");
        ["runtime", "adapter", "tool", "connector", "external_path"].forEach(function (k) { var o = document.createElement("option"); o.value = k; o.textContent = k; kind.appendChild(o); });
        var name = document.createElement("input"); name.placeholder = "name";
        var ungov = document.createElement("input"); ungov.type = "checkbox";
        var lab = el("label", null, lang === "zh" ? "已知未治理" : "known ungoverned"); lab.insertBefore(ungov, lab.firstChild);
        var btn = el("button", "btn primary", lang === "zh" ? "登记" : "Register");
        btn.addEventListener("click", function () {
          api("/api/ops/register_coverage_item", { method: "POST", write: true, body: { kind: kind.value, name: name.value, known_ungoverned: ungov.checked } })
            .then(function () { refresh(true); }).catch(function (e) { toast(e.message); });
        });
        form.appendChild(kind); form.appendChild(name); form.appendChild(lab); form.appendChild(btn);
        panel.appendChild(form);
      }
      main.appendChild(panel);
    });
  }

  function renderManage() {
    var main = document.getElementById("main"); clear(main);
    var panel = el("section", "panel");
    panel.appendChild(el("h2", null, t("manage")));
    if (state.mode !== "write") panel.appendChild(el("div", "banner info", t("viewer")));
    var grid = el("div", "ops-grid");
    FORMS.forEach(function (f) {
      var card = el("div", "panel"); card.style.margin = "0";
      card.appendChild(el("h3", null, f[1][lang] || f[1].en));
      var form = el("form");
      f[2].forEach(function (fd) { field(form, fd[0], fd[0], fd[1]); });
      var btn = el("button", "btn primary", f[0] === "counterfactual" ? t("run") : (lang === "zh" ? "提交" : "Submit"));
      btn.type = "button";
      if (state.mode !== "write" && f[0] !== "counterfactual") btn.disabled = true;
      var out = el("pre", "hidden");
      btn.addEventListener("click", function () {
        var body = formData(form);
        if (state.goal && ("goal_id" in body) && !body.goal_id) body.goal_id = state.goal;
        if (f[0] === "counterfactual") {
          var req = state.mode === "write"
            ? api("/api/ops/counterfactual", { method: "POST", body: body, write: true }).then(function (r) { return r.result; })
            : api("/api/counterfactual" + qs({ goal_id: state.goal, deny_action: body.deny_action_ids }));
          req.then(function (r) { out.classList.remove("hidden"); out.textContent = JSON.stringify((r && r.summary) || r, null, 2); }).catch(function (e) { toast(e.message); });
          return;
        }
        if (f[0] === "preview_permission_template" || f[0] === "apply_permission_template" || f[0] === "policy_dry_run") {
          var show = function (payload) {
            out.classList.remove("hidden");
            out.textContent = JSON.stringify(payload, null, 2);
          };
          if (f[0] === "apply_permission_template") {
            api("/api/ops/preview_permission_template", { method: "POST", body: body, write: true }).then(function (previewRes) {
              show({ note: lang === "zh" ? "应用前差异" : "Diff before apply", preview: previewRes.result || previewRes });
              return api("/api/ops/apply_permission_template", { method: "POST", body: body, write: true });
            }).then(function (res) {
              toast(t("saved") + " · " + (res.events || []).map(function (e) { return e.event_type; }).join(", "));
              show({ note: lang === "zh" ? "已应用模板" : "Template applied", preview_before_apply: true, result: res.result || res });
            }).catch(function (e) { toast(e.message); });
            return;
          }
          op(f[0], body, function (res) { show(res.result || res); });
          return;
        }
        op(f[0], body, function (res) {
          if (res.result && res.result.private_key_pem) { out.classList.remove("hidden"); out.textContent = res.result.private_key_pem; }
        });
      });
      form.appendChild(btn); form.appendChild(out);
      card.appendChild(form);
      grid.appendChild(card);
    });
    panel.appendChild(grid);
    main.appendChild(panel);
    return api("/api/permissions").then(function (data) {
      var p = el("section", "panel");
      p.appendChild(el("h3", null, lang === "zh" ? "当前权限" : "Current permissions"));
      var table = el("table");
      (data.permissions || []).forEach(function (x) {
        var tr = el("tr");
        [x.permission_id, x.agent_name || x.agent_id, x.action, x.target_pattern || "*", x.active ? (lang === "zh" ? "有效" : "active") : (lang === "zh" ? "已撤销/过期" : "inactive")].forEach(function (v) { tr.appendChild(el("td", null, v)); });
        table.appendChild(tr);
      });
      p.appendChild(table);
      main.appendChild(p);
    }).then(function () {
      return api("/api/permission-templates").then(function (data) {
        var box = el("section", "panel");
        box.appendChild(el("h3", null, lang === "zh" ? "权限模板" : "Permission templates"));
        box.appendChild(el("p", "meta", lang === "zh" ? "模板是起点。先预览差异，再由管理员应用。示例数据均为虚构。" : "Templates are a starting point. Preview the diff, then an admin applies it. Example data is fictional."));
        var table = el("table");
        (data.templates || []).forEach(function (x) {
          var tr = el("tr");
          [x.id, lang === "zh" ? (x.title_zh || x.title) : x.title, lang === "zh" ? (x.summary_zh || x.summary) : x.summary].forEach(function (v) { tr.appendChild(el("td", null, v)); });
          table.appendChild(tr);
        });
        box.appendChild(table);
        main.appendChild(box);
      });
    }).then(function () {
      return api("/api/policy-dry-run").then(function (data) {
        var box = el("section", "panel");
        box.appendChild(el("h3", null, lang === "zh" ? "当前策略对照（只读）" : "Current policy comparison (read-only)"));
        var counts = data.counts || {};
        box.appendChild(el("p", null, (lang === "zh" ? "允许 " : "Allowed ") + (counts.allowed || 0) + (lang === "zh" ? " · 需审批 " : " · Need approval ") + (counts.need_approval || 0) + (lang === "zh" ? " · 拒绝 " : " · Denied ") + (counts.denied || 0) + (lang === "zh" ? " · 与实际不同 " : " · Changed ") + (counts.changed || 0)));
        var table = el("table");
        (data.rows || []).forEach(function (row) {
          var tr = el("tr");
          [row.action_id, row.actor_id, row.action_type, row.actual, row.would_be, row.changed ? (lang === "zh" ? "不同" : "changed") : (lang === "zh" ? "相同" : "same")].forEach(function (v) { tr.appendChild(el("td", null, v)); });
          table.appendChild(tr);
        });
        box.appendChild(table);
        var link = el("a", "chip", lang === "zh" ? "打开 HTML 对照报告" : "Open HTML comparison report");
        link.href = "/api/policy-dry-run?format=html";
        box.appendChild(link);
        main.appendChild(box);
      });
    });
  }

  function renderLog() {
    var main = document.getElementById("main"); clear(main);
    return api("/api/timeline" + qs({ goal_id: state.goal })).then(function (data) {
      var panel = el("section", "panel");
      panel.appendChild(el("h2", null, t("log")));
      var tb = el("div", "toolbar");
      var a1 = el("a", "chip", t("exportJson")); a1.href = "/api/export" + qs({ goal_id: state.goal, format: "json" });
      var a2 = el("a", "chip", t("exportJsonl")); a2.href = "/api/export" + qs({ goal_id: state.goal, format: "jsonl" });
      var a3 = el("a", "chip", lang === "zh" ? "导出审计报告 HTML" : "Export audit HTML"); a3.href = "/api/run-export" + qs({ goal_id: state.goal, format: "html", lang: lang });
      var a4 = el("a", "chip", lang === "zh" ? "导出审计报告 PDF" : "Export audit PDF"); a4.href = "/api/run-export" + qs({ goal_id: state.goal, format: "pdf", lang: lang });
      tb.appendChild(a1); tb.appendChild(a2); tb.appendChild(a3); tb.appendChild(a4);
      panel.appendChild(tb);
      var table = el("table");
      var head = el("tr");
      ["#", lang === "zh" ? "时间 (UTC)" : "Time (UTC)", lang === "zh" ? "事件" : "Event", lang === "zh" ? "实体" : "Entity", lang === "zh" ? "操作者" : "Actor", lang === "zh" ? "校验" : "Verify", ""].forEach(function (h) { head.appendChild(el("th", null, h)); });
      table.appendChild(head);
      (data.timeline || []).forEach(function (ev) {
        var tr = el("tr"); tr.id = "seq-" + ev.seq;
        [ev.seq, ev.occurred_at, ev.event_type, ev.entity_id, ev.actor_id || "", (ev.signature_valid === false || ev.chain_valid === false) ? "FAIL" : "ok"].forEach(function (v) { tr.appendChild(el("td", null, v)); });
        var td = el("td");
        var d = el("details"); d.appendChild(el("summary", null, "JSON")); d.appendChild(el("pre", null, JSON.stringify(ev, null, 2)));
        td.appendChild(d); tr.appendChild(td);
        table.appendChild(tr);
      });
      panel.appendChild(table);
      main.appendChild(panel);
      if (location.hash) { var target = document.getElementById(location.hash.slice(1)); if (target) { target.scrollIntoView(); target.style.outline = "2px solid var(--accent)"; } }
      if (state.role === "admin" && state.multiUser) {
        return api("/api/users").then(function (udata) {
          var ap = el("section", "panel");
          ap.appendChild(el("h3", null, lang === "zh" ? "用户与登录审计（原始记录）" : "Auth & user audit (raw)"));
          var rawList = el("div", "");
          rawList.style.fontFamily = "var(--mono)"; rawList.style.fontSize = "12px"; rawList.style.color = "var(--muted)";
          rawList.style.display = "flex"; rawList.style.flexDirection = "column"; rawList.style.gap = "5px";
          (udata.audit_log || []).forEach(function (a) {
            rawList.appendChild(el("div", "", (a.occurred_at || "") + " · " + (a.event_type || "") + " · user=" + (a.username || "-") + (a.actor_username ? " by=" + a.actor_username : "")));
          });
          ap.appendChild(rawList);
          main.appendChild(ap);
        });
      }
      return null;
    });
  }

  function refresh(force) {
    renderNav();
    var who = document.getElementById("who");
    clear(who);
    if (state.multiUser && state.user) {
      who.appendChild(el("span", "", state.user.display_name || state.user.username));
      who.appendChild(el("span", "role-badge " + (state.role || "viewer"), state.role || "viewer"));
    } else {
      who.textContent = state.mode === "write" ? (t("acting") + " " + (state.human || "")) : (lang === "zh" ? "查看模式" : "Viewer mode");
    }
    var navUsers = document.getElementById("nav-users");
    if (navUsers) { if (state.multiUser && state.role === "admin") navUsers.classList.remove("hidden"); else navUsers.classList.add("hidden"); }
    var loBtn = document.getElementById("logout-btn");
    if (loBtn) { loBtn.textContent = t("signOut"); if (state.multiUser && state.user) loBtn.classList.remove("hidden"); else loBtn.classList.add("hidden"); }
    return loadRuns().then(function () {
      if (state.view === "story") {
        return api("/api/story" + qs({ goal_id: state.goal, lang: lang })).then(function (s) {
          var last = (s.events || []).length ? s.events[s.events.length - 1].seq : 0;
          var key = last + ":" + lang + ":" + state.goal;
          if (force || key !== state.lastSeq || !state.story) { state.story = s; state.lastSeq = key; renderStory(s); }
        });
      }
      if (!force) return null;
      if (state.view === "flow") return renderFlow();
      if (state.view === "approvals") return renderApprovals();
      if (state.view === "manage") return renderManage();
      if (state.view === "coverage") return renderCoverage();
      if (state.view === "provenance") return renderProvenance();
      if (state.view === "users") return renderUsers();
      if (state.view === "log") return renderLog();
      return null;
    }).catch(function (e) { if (e.status !== 401) toast(e.message); });
  }

  function boot() {
    api("/api/session").then(function (s) {
      layout.classList.remove("hidden"); var navEl2 = document.querySelector("header nav"); if (navEl2) navEl2.classList.remove("hidden"); clear(app);
      state.csrf = s.csrf || null; state.mode = s.mode; state.human = s.human_name || s.human_id;
      state.multiUser = !!s.multi_user; state.user = s.user || null; state.role = s.role || "viewer"; state.allowedOps = s.allowed_ops || [];
      if (s.lang && !CFG.langLocked) lang = s.lang;
      document.documentElement.lang = lang;
      refresh(true);
    }).catch(function (e) {
      if (e.status === 401) {
        fetch("/api/session").then(function (r) { return r.json(); }).then(function (h) { showLogin(!!h.multi_user); }).catch(function () { showLogin(true); });
      } else toast(e.message);
    });
  }
  document.getElementById("logout-btn").addEventListener("click", function () {
    api("/api/session/logout", { method: "POST", write: true, body: {} }).finally(function () { state.user = null; state.csrf = null; showLogin(true); });
  });

  document.querySelectorAll("nav button").forEach(function (b) {
    b.addEventListener("click", function () { state.view = b.dataset.view; history.replaceState(null, "", b.dataset.view === "story" ? "/" : "/" + b.dataset.view); refresh(true); });
  });
  document.getElementById("lang").addEventListener("click", function () { lang = lang === "zh" ? "en" : "zh"; refresh(true); });
  setInterval(function () { if (state.view === "story") refresh(false); else if (state.view === "approvals") refresh(true); }, 3000);
  boot();
})();
"""

_BODY = """<!DOCTYPE html>
<html lang="__LANG__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FlowTroupe</title>
<style>__CSS__</style>
</head>
<body>
<header>
  <div class="brand">Flow<span>Troupe</span></div>
  <nav>
    <button data-view="story"></button>
    <button data-view="flow"></button>
    <button data-view="approvals"></button>
    <button data-view="manage"></button>
    <button data-view="coverage"></button>
    <button data-view="provenance"></button>
    <button data-view="users" id="nav-users" class="hidden"></button>
    <button data-view="log"></button>
  </nav>
  <div class="spacer"></div>
  <div class="who" id="who"></div>
  <button class="btn hidden" id="logout-btn"></button>
  <button class="btn" id="lang"></button>
</header>
<div class="layout" id="app-layout">
  <aside><h3 id="runs-title"></h3><div id="runs"></div></aside>
  <main id="main"></main>
</div>
<div id="app"></div>
<script>window.__FT__ = __CFG__;</script>
<script>__JS__</script>
</body>
</html>
"""


def render_app_html(lang: str = "en", view: str = "story", lang_locked: bool = False) -> str:
    lang = "zh" if str(lang).lower().startswith("zh") else "en"
    cfg = json.dumps({"lang": lang, "view": view, "langLocked": bool(lang_locked)}).replace("<", "\\u003c")
    return (
        _BODY.replace("__LANG__", lang)
        .replace("__CSS__", _CSS)
        .replace("__CFG__", cfg)
        .replace("__JS__", _JS)
    )
