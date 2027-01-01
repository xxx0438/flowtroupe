(function () {
  "use strict";
  var params = new URLSearchParams(location.search);
  var stored = "";
  try { stored = localStorage.getItem("flowtroupe-demo-lang") || ""; } catch (e) {}
  var lang = params.get("lang") === "zh" || params.get("lang") === "en" ? params.get("lang") : (stored === "zh" || stored === "en" ? stored : ((navigator.language || "en").toLowerCase().indexOf("zh") === 0 ? "zh" : "en"));
  var view = "story";
  var data = null;
  var L = {
    en: { story: "Story", flow: "Flowchart", approvals: "Approvals", log: "Technical log", runs: "Runs", home: "Home", who: "Read-only example", banner: "Example data — fictional sample run, not a live ledger. Read-only.", langBtn: "中文", unknown: "unknown", metrics: "Duration, tokens, and cost by participant", verified: "Ledger verified" },
    zh: { story: "动态", flow: "流程图", approvals: "审批", log: "技术日志", runs: "运行", home: "首页", who: "只读示例", banner: "示例数据——虚构样例运行，并非真实账本。只读。", langBtn: "EN", unknown: "未知", metrics: "各参与者耗时、token 与成本", verified: "账本校验通过" }
  };
  function t(k) { return L[lang][k]; }
  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = String(text); return n; }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }
  function story() { return lang === "zh" ? data.story_zh : data.story_en; }
  function metrics() { return lang === "zh" ? data.metrics_zh : data.metrics_en; }
  function metricCell(value, kind) {
    if (value === null || value === undefined) return el("td", "metrics-unknown", t("unknown"));
    if (kind === "cost") return el("td", null, "$" + Number(value).toFixed(4));
    if (kind === "duration") return el("td", null, Number(value) < 1000 ? value + " ms" : (Number(value) / 1000).toFixed(1) + " s");
    return el("td", null, String(value));
  }
  function metricsPanel() {
    var box = el("section", "panel");
    box.appendChild(el("h3", null, t("metrics")));
    var m = metrics();
    box.appendChild(el("p", "muted", (m.run && m.run.label) || t("unknown")));
    var table = el("table", "metrics-table");
    var head = el("tr");
    [lang === "zh" ? "参与者" : "Participant", lang === "zh" ? "耗时" : "Duration", lang === "zh" ? "输入 tokens" : "Input tokens", lang === "zh" ? "输出 tokens" : "Output tokens", lang === "zh" ? "成本" : "Cost"].forEach(function (h) { head.appendChild(el("th", null, h)); });
    table.appendChild(head);
    (m.agents || []).forEach(function (a) {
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
  function renderStory() {
    var main = document.getElementById("main"); clear(main);
    var s = story();
    var card = el("section", "panel summary");
    card.appendChild(el("h2", null, s.title));
    (s.summary || []).forEach(function (line) { card.appendChild(el("p", null, line)); });
    card.appendChild(el("div", "banner ok", "✓ " + t("verified")));
    card.appendChild(el("div", "banner warn", lang === "zh" ? data.label_zh : data.label_en));
    main.appendChild(card);
    main.appendChild(metricsPanel());
    var panel = el("section", "panel");
    (s.events || []).filter(function (e) { return !e.setup; }).forEach(function (ev) {
      var row = el("div", "ev");
      row.appendChild(el("div", null, lang === "zh" ? ev.sentence_zh : ev.sentence_en));
      row.appendChild(el("div", "muted", "#" + ev.seq + " · " + (ev.actor_name || "")));
      panel.appendChild(row);
    });
    main.appendChild(panel);
  }
  function renderFlow() {
    var main = document.getElementById("main"); clear(main);
    var panel = el("section", "panel");
    panel.appendChild(el("h2", null, story().title));
    panel.appendChild(metricsPanel());
    var wrap = el("div", "flowwrap");
    panel.appendChild(wrap);
    main.appendChild(panel);
    fetch(lang === "zh" ? "data/flow-zh.svg" : "data/flow-en.svg").then(function (r) { return r.text(); }).then(function (svg) {
      var doc = new DOMParser().parseFromString(svg, "image/svg+xml");
      if (doc.documentElement && doc.documentElement.nodeName.toLowerCase() === "svg") {
        wrap.appendChild(document.importNode(doc.documentElement, true));
      }
    });
  }
  function renderApprovals() {
    var main = document.getElementById("main"); clear(main);
    var panel = el("section", "panel");
    panel.appendChild(el("h2", null, t("approvals")));
    var table = el("table");
    var head = el("tr");
    [(lang === "zh" ? "动作" : "Action"), (lang === "zh" ? "决定" : "Decision"), (lang === "zh" ? "签名人" : "Signer"), (lang === "zh" ? "理由" : "Reason")].forEach(function (h) { head.appendChild(el("th", null, h)); });
    table.appendChild(head);
    ((data.report_en && data.report_en.approvals) || []).forEach(function (a) {
      var tr = el("tr");
      [a.action_id, a.decision, (a.approver_name || "") + " (" + a.approver_id + ")", a.reason || ""].forEach(function (v) { tr.appendChild(el("td", null, v)); });
      table.appendChild(tr);
    });
    panel.appendChild(table);
    main.appendChild(panel);
  }
  function renderLog() {
    var main = document.getElementById("main"); clear(main);
    var panel = el("section", "panel");
    panel.appendChild(el("h2", null, t("log")));
    var table = el("table");
    var head = el("tr");
    ["#", lang === "zh" ? "事件" : "Event", lang === "zh" ? "操作者" : "Actor"].forEach(function (h) { head.appendChild(el("th", null, h)); });
    table.appendChild(head);
    ((data.report_en && data.report_en.timeline) || []).forEach(function (ev) {
      var tr = el("tr");
      [ev.seq, ev.event_type, ev.actor_id || ""].forEach(function (v) { tr.appendChild(el("td", null, v)); });
      table.appendChild(tr);
    });
    panel.appendChild(table);
    main.appendChild(panel);
  }
  function refreshChrome() {
    document.documentElement.lang = lang;
    document.getElementById("example-banner").textContent = t("banner");
    document.getElementById("nav-story").textContent = t("story");
    document.getElementById("nav-flow").textContent = t("flow");
    document.getElementById("nav-approvals").textContent = t("approvals");
    document.getElementById("nav-log").textContent = t("log");
    document.getElementById("runs-title").textContent = t("runs");
    document.getElementById("who").textContent = t("who");
    document.getElementById("home").textContent = t("home");
    document.getElementById("lang").textContent = t("langBtn");
    var card = document.getElementById("run-card"); clear(card);
    card.appendChild(el("div", null, story().title));
    card.appendChild(el("div", "muted", lang === "zh" ? data.label_zh : data.label_en));
    document.querySelectorAll("nav button").forEach(function (b) { b.classList.toggle("active", b.dataset.view === view); });
  }
  function render() {
    refreshChrome();
    if (view === "flow") renderFlow();
    else if (view === "approvals") renderApprovals();
    else if (view === "log") renderLog();
    else renderStory();
  }
  document.querySelectorAll("nav button").forEach(function (b) {
    b.addEventListener("click", function () { view = b.dataset.view; render(); });
  });
  document.getElementById("lang").addEventListener("click", function () {
    lang = lang === "zh" ? "en" : "zh";
    try { localStorage.setItem("flowtroupe-demo-lang", lang); } catch (e) {}
    render();
  });
  fetch("data/run.json").then(function (r) { return r.json(); }).then(function (payload) { data = payload; render(); });
})();
