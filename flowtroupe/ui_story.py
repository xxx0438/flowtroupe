# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Human-readable story layer for the FlowTroupe web UI.

Turns ledger events into plain-language sentences (English or Chinese) that use
principal display names and task/goal titles instead of raw ids, and builds a
per-goal run summary in words. This module only reads the ledger.
"""

from __future__ import annotations

import json

from typing import Any, Dict, List, Optional

from flowtroupe.ledger import RunLedger

SETUP_TYPES = frozenset({"principal.registered", "budget.updated", "checkpoint.created"})

_ACTION_WORDS = {
    "en": {
        "email": "send an email",
        "post": "publish a post",
        "webhook": "call a webhook",
        "ticket": "update a ticket",
        "file_write": "write a file",
        "payment": "make a payment",
        "refund": "issue a refund",
        "api_call": "call an API",
        "shell": "run a command",
        "db_write": "write to a database",
    },
    "zh": {
        "email": "发送邮件",
        "post": "发布帖子",
        "webhook": "调用 webhook",
        "ticket": "更新工单",
        "file_write": "写入文件",
        "payment": "发起付款",
        "refund": "办理退款",
        "api_call": "调用 API",
        "shell": "执行命令",
        "db_write": "写入数据库",
    },
}

_GATE_REASONS = {
    "en": {
        "outside_permissions": "it is outside the permissions a human granted",
        "approval_required": "it needs human approval",
        "tainted": "it used untrusted input",
        "tainted_input": "it used untrusted input",
        "budget_exceeded": "the budget would be exceeded",
        "permission_expired": "the permission had expired",
        "rejected": "a human rejected it",
        "not_approved": "it has not been approved",
        "allowed_by_policy_auto_approve": "an explicit per-tool timeout policy auto-approved it",
    },
    "zh": {
        "outside_permissions": "超出了人工授予的权限",
        "approval_required": "需要人工审批",
        "tainted": "使用了不可信输入",
        "tainted_input": "使用了不可信输入",
        "budget_exceeded": "会超出预算",
        "permission_expired": "权限已过期",
        "rejected": "已被人工拒绝",
        "not_approved": "尚未获得批准",
        "allowed_by_policy_auto_approve": "已按预先配置的工具超时策略自动批准",
    },
}


def _text(value: Any) -> str:
    """Coerce a payload value to text; redacted hash dicts become an empty string."""
    if value is None or isinstance(value, (dict, list)):
        return ""
    return str(value)


def mask_target(target: str) -> str:
    """Default-deny target mask: email domain or URL host only; secret-like values redacted."""
    if not target:
        return ""
    from flowtroupe.redaction import redact_target_host_only

    return redact_target_host_only(target)


def _norm_lang(lang: str) -> str:
    return "zh" if str(lang or "").lower().startswith("zh") else "en"


class _Ctx:
    """Name/title lookup for one ledger snapshot."""

    def __init__(self, ledger: RunLedger, include_raw: bool = False) -> None:
        self.ledger = ledger
        self.include_raw = include_raw
        self.principals: Dict[str, Dict[str, Any]] = {}
        try:
            rows = ledger.storage.conn.execute("SELECT principal_id, name, kind, metadata_json FROM principals").fetchall()
            for r in rows:
                meta = {}
                try:
                    meta = json.loads(r[3] or "{}")
                except (TypeError, ValueError):
                    meta = {}
                stored = meta.get("agent_number") if isinstance(meta, dict) else None
                try:
                    stored = int(stored) if stored not in (None, "") else None
                except (TypeError, ValueError):
                    stored = None
                if stored is not None and stored < 1:
                    stored = None
                self.principals[str(r[0])] = {"name": str(r[1]), "kind": str(r[2]), "agent_number": stored}
        except Exception:
            pass
        self.goals = {g.goal_id: g for g in ledger.list_goals()}
        self.tasks = {t.task_id: t for t in ledger.list_tasks()}
        self.actions = {a.action_id: a for a in ledger.list_actions()}

    def name(self, pid: Optional[str]) -> str:
        if not pid:
            return "?"
        info = self.principals.get(str(pid))
        return info["name"] if info else str(pid)

    def target(self, target: Optional[str]) -> str:
        t = str(target or "")
        return t if self.include_raw else mask_target(t)


def _action_phrase(action_type: str, lang: str) -> str:
    words = _ACTION_WORDS[lang]
    if action_type in words:
        return words[action_type]
    return ("执行 " + action_type) if lang == "zh" else ("perform " + action_type.replace("_", " "))


def _to_target(target: str, lang: str) -> str:
    if not target:
        return ""
    return ("，目标 " + target) if lang == "zh" else (" to " + target)


def describe_event(ev: Dict[str, Any], ctx: _Ctx, lang: str = "en") -> str:
    """Return a plain-language sentence for one (enriched) timeline event."""
    lang = _norm_lang(lang)
    zh = lang == "zh"
    etype = str(ev.get("event_type") or "")
    p = ev.get("payload") or {}
    actor = ctx.name(ev.get("actor_id"))
    entity = str(ev.get("entity_id") or "")
    meta = ev.get("action_meta") or {}
    act = ctx.actions.get(entity)
    atype = str(meta.get("action_type") or p.get("action_type") or (act.action_type.value if act else "action"))
    target = str(meta.get("target") or "") or ctx.target(p.get("target") or (act.target if act else ""))
    phrase = _action_phrase(atype, lang)

    if etype == "principal.registered":
        who = _text(p.get("name") or ctx.name(entity))
        kind = _text(p.get("kind") or "")
        if zh:
            k = {"agent": "智能体", "human": "人员", "automation": "自动化", "ci": "CI", "system": "系统"}.get(kind, kind)
            return "登记了" + k + "「" + who + "」"
        return "Registered " + (kind + " " if kind else "") + "“" + who + "”"
    if etype == "principal.kind_changed":
        return (actor + " 将 " + ctx.name(entity) + " 的类型改为 " + _text(p.get("new_kind") or p.get("kind") or "")) if zh else (
            actor + " changed " + ctx.name(entity) + "’s kind to " + _text(p.get("new_kind") or p.get("kind") or ""))
    if etype == "goal.created":
        title = _text(p.get("name") or (ctx.goals[entity].name if entity in ctx.goals else entity))
        return (actor + " 创建了目标「" + title + "」") if zh else (actor + " created the goal “" + title + "”")
    if etype == "task.assigned":
        frm = ctx.name(p.get("from") or ev.get("actor_id"))
        to = ctx.name(p.get("to"))
        title = _text(p.get("title") or (ctx.tasks[entity].title if entity in ctx.tasks else ""))
        handoff = bool(p.get("parent_task_id"))
        if zh:
            verb = "交接" if handoff else "分配"
            s = frm + " 把「" + title + "」" + verb + "给 " + to
            return s + "（带有不可信内容）" if p.get("tainted") else s
        verb = "handed" if handoff else "assigned"
        s = frm + " " + verb + " “" + title + "” to " + to
        return s + " (carrying untrusted content)" if p.get("tainted") else s
    if etype == "handoff.deduplicated":
        return (actor + " 重复的任务交接被去重，没有重复创建") if zh else ("A repeated handoff from " + actor + " was de-duplicated")
    if etype == "handoff":
        title = _text(p.get("title") or p.get("path") or "")
        if zh:
            s = actor + " 记录了交接文件「" + title + "」"
            return s + "（含外部来源内容）" if p.get("tainted") else s
        s = actor + " recorded handoff file “" + title + "”"
        return s + " (external-sourced content)" if p.get("tainted") else s
    if etype == "notification.sent":
        return (actor + " 已发送审批通知") if zh else (actor + " sent an approval notification")
    if etype == "notification.failed":
        return (actor + " 的审批通知发送失败，动作仍保持待审批") if zh else (
            actor + " failed to send an approval notification; the action stays pending")
    if etype == "notification.escalated":
        who = ctx.name(p.get("approver_id"))
        return (actor + " 将待审批动作升级通知给 " + who) if zh else (
            actor + " escalated the pending approval to " + who)
    if etype == "policy.timeout_denied":
        return (actor + " 因审批超时按策略自动拒绝了该动作") if zh else (
            actor + " auto-denied the action after the approval timeout")
    if etype == "policy.auto_approved":
        return (actor + " 按预先配置的工具策略自动批准了该动作") if zh else (
            actor + " auto-approved the action under an explicit per-tool policy")
    if etype == "step.recorded":
        kind = _text(p.get("kind") or "step")
        return (actor + " 记录了步骤：" + kind) if zh else (actor + " recorded a " + kind + " step")
    if etype == "input.recorded":
        label = _text(p.get("source_label") or "")
        untrusted = p.get("source_type") == "untrusted"
        if zh:
            return actor + " 记录了一条" + ("不可信" if untrusted else "可信") + "输入" + ("（" + label + "）" if label else "")
        return actor + " recorded " + ("an untrusted" if untrusted else "a trusted") + " input" + (" (" + label + ")" if label else "")
    if etype == "principal.tainted":
        return (ctx.name(entity) + " 因接触不可信输入而被标记为受污染") if zh else (ctx.name(entity) + " became tainted after touching untrusted input")
    if etype == "principal.taint_cleared":
        reason = _text(p.get("reason") or "")
        s = (actor + " 清除了 " + ctx.name(p.get("principal_id") or entity) + " 的污染标记") if zh else (
            actor + " cleared the taint on " + ctx.name(p.get("principal_id") or entity))
        return s + (("（" + reason + "）") if zh else (" (" + reason + ")")) if reason else s
    if etype == "action.draft_registered":
        who = ctx.name(p.get("created_by") or ev.get("actor_id"))
        if zh:
            s = who + " 起草了" + phrase + _to_target(target, lang)
            if p.get("status") == "awaiting_approval":
                s += "，并提交审批"
            return s + "（含不可信内容）" if p.get("tainted") else s
        s = who + " drafted an action to " + phrase + _to_target(target, lang)
        if p.get("status") == "awaiting_approval":
            s += " and submitted it for approval"
        return s + " (uses untrusted content)" if p.get("tainted") else s
    if etype == "action.content_updated":
        return (actor + " 修改了" + phrase + "的草稿内容") if zh else (actor + " updated the draft to " + phrase)
    if etype == "action.approval_requested":
        return (actor + " 请求人工审批：" + phrase + _to_target(target, lang)) if zh else (
            actor + " asked for human approval to " + phrase + _to_target(target, lang))
    if etype in ("action.approved", "action.rejected"):
        approved = etype == "action.approved"
        reason = _text(p.get("reason") or "")
        if zh:
            s = actor + (" 批准了" if approved else " 拒绝了") + phrase + _to_target(target, lang)
            return s + "（" + reason + "）" if reason else s
        s = actor + (" approved " if approved else " denied ") + ("the request to " if approved else "the request to ") + phrase + _to_target(target, lang)
        return s + " (" + reason + ")" if reason else s
    if etype == "action.approval_invalidated_by_taint":
        return (phrase + _to_target(target, lang) + " 的批准因输入变为不可信而失效") if zh else (
            "The approval to " + phrase + _to_target(target, lang) + " was invalidated because its input became untrusted")
    if etype == "action.execution_blocked":
        who = ctx.name(p.get("actor_id") or ev.get("actor_id"))
        decision = _text(p.get("gate_decision") or "")
        reason = _GATE_REASONS[lang].get(decision, decision.replace("_", " "))
        tainted = bool(p.get("tainted"))
        if zh:
            s = who + " 尝试" + phrase + _to_target(target, lang) + " —— 已拦截"
            if reason:
                s += "，原因：" + reason
            if tainted and "不可信" not in reason:
                s += "；该操作使用了不可信输入"
            return s
        s = who + " tried to " + phrase + _to_target(target, lang) + " — blocked"
        if reason:
            s += " because " + reason
        if tainted and "untrusted" not in reason:
            s += "; it used untrusted input"
        return s
    if etype == "action.executed":
        who = ctx.name(p.get("actor_id") or ev.get("actor_id"))
        gd = _text(p.get("gate_decision") or "")
        if zh:
            s = who + " 已" + phrase + _to_target(target, lang)
            if gd == "allowed_by_human_approval":
                s += "（经 " + ctx.name(p.get("approver_id")) + " 批准）"
            elif gd == "allowed_by_permission":
                s += "（在已授予的权限内）"
            return s
        s = who + " " + {"email": "sent an email", "post": "published a post", "webhook": "called a webhook"}.get(atype, phrase.replace("update", "updated", 1) if phrase.startswith("update") else "completed: " + phrase) + _to_target(target, lang)
        if gd == "allowed_by_human_approval":
            s += " (approved by " + ctx.name(p.get("approver_id")) + ")"
        elif gd == "allowed_by_permission":
            s += " (within a granted permission)"
        return s
    if etype == "action.status_updated":
        st = _text(p.get("status") or p.get("new_status") or "")
        return (actor + " 将" + phrase + "的状态更新为 " + st) if zh else (actor + " updated the status of “" + phrase + "” to " + st)
    if etype == "permission.granted":
        agent = ctx.name(p.get("agent_id"))
        pat = _text(p.get("target_pattern") or "")
        if zh:
            s = actor + " 允许 " + agent + " " + _action_phrase(_text(p.get("action") or ""), lang) + (("（" + pat + "）") if pat else "")
            return s + "，且要求内容未被污染" if p.get("require_untainted") else s
        s = actor + " allowed " + agent + " to " + _action_phrase(_text(p.get("action") or ""), lang) + ((" (" + pat + ")") if pat else "")
        return s + ", only with untainted content" if p.get("require_untainted") else s
    if etype == "permission.template_applied":
        agent = ctx.name(p.get("agent_id"))
        tmpl = _text(p.get("template_id") or "")
        return (actor + " 将权限模板 " + tmpl + " 应用于 " + agent) if zh else (
            actor + " applied permission template " + tmpl + " to " + agent)
    if etype == "policy.shadow_decision":
        who = ctx.name(p.get("actor_id") or ev.get("actor_id"))
        decision = _text(p.get("gate_decision") or "")
        blocked = p.get("would_block")
        if zh:
            return who + " 的动作在影子策略下评估为 " + decision + ("，正式模式会拦截" if blocked else "，未拦截")
        return who + " was evaluated in shadow mode as " + decision + (" and would have been blocked" if blocked else " and was not blocked")
    if etype == "permission.revoked":
        agent = ctx.name(p.get("agent_id")) if p.get("agent_id") else ""
        return (actor + " 撤销了" + (agent + " 的" if agent else "") + "一项权限") if zh else (
            actor + " revoked a permission" + (" from " + agent if agent else ""))
    if etype in ("budget.updated", "goal.budget_set"):
        amt = p.get("max_cost_usd")
        gname = ctx.goals[entity].name if entity in ctx.goals else ""
        if zh:
            return actor + " 为" + ("「" + gname + "」" if gname else "目标") + "设置预算 $" + str(amt)
        return actor + " set a budget of $" + str(amt) + (" for “" + gname + "”" if gname else "")
    if etype == "metrics.recorded":
        from flowtroupe.metrics import format_metrics_line

        line = format_metrics_line(
            {
                "duration_ms": p.get("duration_ms"),
                "input_tokens": p.get("input_tokens"),
                "output_tokens": p.get("output_tokens"),
                "cost_usd": p.get("cost_usd"),
            },
            lang,
        )
        step = _text(p.get("step_name") or "")
        if zh:
            return actor + " 记录了步骤指标" + (("「" + step + "」") if step else "") + "：" + line
        return actor + " recorded step metrics" + ((" for “" + step + "”") if step else "") + ": " + line
    if etype == "cost.recorded":
        cost = p.get("cost_usd")
        it, ot = p.get("input_tokens"), p.get("output_tokens")
        s = ("记录成本：$" + str(cost)) if zh else ("Cost recorded: $" + str(cost))
        if it or ot:
            s += ("（输入 " + format(int(it or 0), ",") + " / 输出 " + format(int(ot or 0), ",") + " tokens）") if zh else (
                " (" + format(int(it or 0), ",") + " in / " + format(int(ot or 0), ",") + " out tokens)")
        return s
    if etype == "memory.written":
        key = _text(p.get("memory_key") or "")
        tainted = bool(p.get("tainted"))
        if zh:
            return actor + " 写入共享记忆「" + key + "」" + ("（受污染）" if tainted else "")
        return actor + " wrote to shared memory “" + key + "”" + (" (tainted)" if tainted else "")
    if etype == "memory.read":
        key = _text(p.get("memory_key") or "")
        return (actor + " 读取了共享记忆「" + key + "」") if zh else (actor + " read shared memory “" + key + "”")
    if etype == "memory.rolled_back":
        key = _text(p.get("memory_key") or "")
        return (actor + " 将共享记忆「" + key + "」回滚到较早的版本") if zh else (actor + " rolled shared memory “" + key + "” back to an earlier version")
    if etype == "ledger.tamper_detected":
        return "检测到账本被篡改，执行已停止" if zh else "Ledger tampering was detected and execution was halted"
    if etype == "outcome.recorded":
        return (actor + " 记录了结果反馈：" + _text(p.get("outcome_type") or "")) if zh else (
            actor + " recorded outcome feedback: " + _text(p.get("outcome_type") or ""))
    if etype == "credential.used":
        return (actor + " 使用了一个凭据引用（未记录凭据本身）") if zh else (actor + " used a credential reference (the secret itself is not stored)")
    if etype == "decision.attached":
        return (actor + " 关联了一个决策记录：" + _text(p.get("choice") or "")) if zh else (actor + " attached a decision: " + _text(p.get("choice") or ""))
    if etype == "execution.imported":
        return (actor + " 导入了一条执行记录") if zh else (actor + " imported an execution record")
    if etype == "checkpoint.created":
        return (actor + " 创建了账本检查点") if zh else (actor + " created a ledger checkpoint")
    if etype.startswith("user."):
        return describe_audit_event(
            {
                "event_type": etype,
                "username": p.get("username") or entity,
                "actor_username": p.get("actor_username"),
                "details": p,
            },
            lang=lang,
        )
    # Fallback: readable event type, attributed.
    label = etype.replace(".", " ").replace("_", " ")
    return (actor + "：" + label) if zh else (actor + ": " + label)


def attention_kind(ev: Dict[str, Any]) -> Optional[str]:
    """Classify events that need a human's attention."""
    etype = str(ev.get("event_type") or "")
    p = ev.get("payload") or {}
    if etype == "ledger.tamper_detected" or ev.get("signature_valid") is False or ev.get("chain_valid") is False:
        return "tamper"
    if etype in ("action.execution_blocked", "action.rejected"):
        return "blocked"
    if etype == "action.approval_invalidated_by_taint":
        return "tainted"
    if etype == "input.recorded" and p.get("source_type") == "untrusted":
        return "tainted"
    if etype == "principal.tainted":
        return "tainted"
    if etype == "memory.written" and p.get("tainted"):
        return "tainted"
    if "budget" in _text(p.get("gate_decision") or ""):
        return "budget"
    return None


# ---------------------------------------------------------------------------
# Story payload
# ---------------------------------------------------------------------------

_ICONS = {
    "blocked": "⛔",
    "tainted": "⚠️",
    "tamper": "🛑",
    "budget": "💸",
}


def _iso(value: Any) -> str:
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value or "")


def _raw_events(ledger: RunLedger, goal_id: Optional[str]) -> List[Dict[str, Any]]:
    from flowtroupe.ui import build_timeline_payload

    tl = build_timeline_payload(ledger, goal_id=goal_id, include_raw=False).get("timeline", [])
    flags = {item.get("event_id"): item for item in tl}
    if goal_id is not None:
        # Participant registrations carry no goal id; include them so the goal view can
        # show them as one collapsed setup line.
        for item in build_timeline_payload(ledger, goal_id=None, include_raw=False).get("timeline", []):
            if item.get("event_type") == "principal.registered" and item.get("event_id") not in flags:
                flags[item.get("event_id")] = item
    out: List[Dict[str, Any]] = []
    for e in ledger.list_events():
        if e.event_id not in flags:
            continue
        item = e.model_dump(mode="json")
        src = flags[e.event_id]
        for k in ("signature_valid", "chain_valid", "action_meta", "tainted", "draft_vs_real", "causal_links", "verification"):
            if k in src:
                item[k] = src[k]
        out.append(item)
    out.sort(key=lambda item: item.get("seq") or 0)
    return out



def _money(value: float) -> str:
    v = float(value)
    if v == 0:
        return "0.00"
    text = ("%.6f" % v).rstrip("0")
    if text.endswith("."):
        text += "00"
    if len(text.split(".")[1]) < 2:
        text += "0"
    return text

def participant_numbers(ctx: _Ctx, events: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Stable numbering by first appearance, counted separately for agents and people."""
    order: List[str] = []
    for ev in events:
        cands = [ev.get("actor_id")]
        p = ev.get("payload") or {}
        cands += [p.get("to"), p.get("from"), p.get("agent_id"), p.get("created_by")]
        if ev.get("entity_type") == "principal":
            cands.append(ev.get("entity_id"))
        for pid in cands:
            if pid and str(pid) in ctx.principals and str(pid) not in order:
                order.append(str(pid))
    result: Dict[str, Dict[str, Any]] = {}
    buckets: Dict[str, str] = {}
    for pid in order:
        kind = ctx.principals[pid].get("kind") or "agent"
        buckets[pid] = "agent" if kind == "agent" else ("human" if kind == "human" else "automation")
    assigned = assign_numbers(ctx, order, buckets)
    for pid in order:
        kind = ctx.principals[pid].get("kind") or "agent"
        result[pid] = {"number": assigned[pid], "bucket": buckets[pid], "name": ctx.principals[pid]["name"], "kind": kind}
    return result


def assign_numbers(ctx: _Ctx, order: List[str], buckets: Dict[str, str]) -> Dict[str, int]:
    """Use the stored metadata agent_number when set; otherwise number by first appearance.

    Automatic numbers skip values already taken by a stored number in the same bucket.
    """
    out: Dict[str, int] = {}
    taken: Dict[str, set] = {}
    for pid in order:
        stored = ctx.principals[pid].get("agent_number")
        if stored is not None:
            out[pid] = int(stored)
            taken.setdefault(buckets[pid], set()).add(int(stored))
    nxt: Dict[str, int] = {}
    for pid in order:
        if pid in out:
            continue
        b = buckets[pid]
        n = nxt.get(b, 0) + 1
        while n in taken.get(b, set()):
            n += 1
        nxt[b] = n
        out[pid] = n
    return out


def build_story_payload(ledger: RunLedger, *, goal_id: Optional[str] = None, lang: str = "en") -> Dict[str, Any]:
    """Human-readable story for one goal (or the whole ledger)."""
    lang = _norm_lang(lang)
    zh = lang == "zh"
    ctx = _Ctx(ledger, include_raw=False)
    events = _raw_events(ledger, goal_id)
    numbers = participant_numbers(ctx, events)
    items: List[Dict[str, Any]] = []
    for ev in events:
        actor = str(ev.get("actor_id") or "")
        task = ctx.tasks.get(str(ev.get("task_id") or ""))
        att = attention_kind(ev)
        items.append(
            {
                "event_id": ev.get("event_id"),
                "seq": ev.get("seq"),
                "event_type": ev.get("event_type"),
                "sentence": describe_event(ev, ctx, lang),
                "sentence_en": describe_event(ev, ctx, "en"),
                "sentence_zh": describe_event(ev, ctx, "zh"),
                "actor_id": actor or None,
                "actor_name": ctx.name(actor) if actor else None,
                "actor_number": numbers.get(actor, {}).get("number"),
                "actor_bucket": numbers.get(actor, {}).get("bucket"),
                "task_id": ev.get("task_id"),
                "task_title": task.title if task else None,
                "goal_id": ev.get("goal_id") or (task.goal_id if task else None),
                "occurred_at": _iso(ev.get("occurred_at")),
                "setup": ev.get("event_type") in SETUP_TYPES,
                "attention": att,
                "signature_valid": ev.get("signature_valid"),
                "chain_valid": ev.get("chain_valid"),
            }
        )

    ok, total, err = ledger.verify_chain()
    goal = ctx.goals.get(goal_id or "")
    tasks = [t for t in ctx.tasks.values() if goal_id is None or t.goal_id == goal_id]
    task_ids = {t.task_id for t in tasks}
    actions = [a for a in ctx.actions.values() if goal_id is None or a.task_id in task_ids]
    costs = [c for c in ledger.list_costs() if goal_id is None or c.task_id in task_ids]
    total_cost = round(sum(c.cost_usd for c in costs), 6)
    from flowtroupe.metrics import build_run_metrics, format_metrics_line

    run_metrics = build_run_metrics(ledger, goal_id=goal_id, lang=lang)
    metrics_cost = (run_metrics.get("run") or {}).get("cost_usd")
    if metrics_cost is not None:
        total_cost = round(float(metrics_cost), 6)
    budget = ledger.get_goal_budget(goal_id) if goal_id else None
    max_cost = None
    if budget is not None:
        max_cost = getattr(budget, "max_cost_usd", None)
        if max_cost is None and isinstance(budget, dict):
            max_cost = budget.get("max_cost_usd")
    blocked = [i for i in items if i["event_type"] == "action.execution_blocked"]
    action_ids = {a.action_id for a in actions}
    held_ids = {
        str(ev.get("entity_id") or "")
        for ev in events
        if ev.get("event_type") in ("action.approval_requested", "action.execution_blocked")
    }
    held_ids = {x for x in held_ids if x in action_ids} or held_ids
    held_count = len(held_ids)
    executed = [a for a in actions if a.status.value == "executed"]
    pending = [a for a in ledger.list_pending_approvals(goal_id=goal_id)]
    held_ids |= {a.action_id for a in pending}
    held_ids.discard("")
    held_count = len(held_ids)
    tainted_inputs = [i for i in items if i["event_type"] == "input.recorded" and i["attention"] == "tainted"]
    participants = [
        {"id": pid, **info} for pid, info in numbers.items()
    ]
    names = ", ".join(
        (("智能体 " if p["bucket"] == "agent" else ("人员 " if p["bucket"] == "human" else "自动化 ")) if zh else
         ("Agent " if p["bucket"] == "agent" else ("Person " if p["bucket"] == "human" else "Automation ")))
        + format(p["number"], "02d") + " " + p["name"]
        for p in participants
    )
    title = goal.name if goal else ("全部运行" if zh else "All runs")
    sentences: List[str] = []
    if zh:
        sentences.append("「" + title + "」共有 " + str(len(items)) + " 条记录" + ("，参与者：" + names if names else "") + "。")
        parts = [("完成了 " + str(len(executed)) + " 个动作") if executed else "还没有完成的动作"]
        if held_count:
            parts.append(str(held_count) + " 个动作需要人工审批")
        if blocked:
            parts.append("有 " + str(len(blocked)) + " 次执行被拦截")
        if pending:
            parts.append("还有 " + str(len(pending)) + " 个动作在等待审批")
        if not held_count and not blocked and not pending:
            parts.append("没有动作被拦截，也没有动作需要人工审批")
        sentences.append("，".join(parts) + "。")
        if tainted_inputs:
            sentences.append("记录了 " + str(len(tainted_inputs)) + " 条不可信输入，相关动作需要人工确认。")
        if metrics_cost is None and not costs and total_cost == 0:
            cost_s = "没有记录成本"
        else:
            cost_s = "总成本 $" + _money(total_cost)
        if max_cost is not None:
            cost_s += "，预算 $" + _money(max_cost)
        if max_cost is not None and total_cost > float(max_cost):
            cost_s += "（已超出预算）"
        sentences.append(cost_s + "。")
        sentences.append("运行指标：" + format_metrics_line(run_metrics.get("run") or {}, lang) + "。")
        if not ok:
            sentences.append("账本校验失败：" + str(err))
    else:
        sentences.append("“" + title + "” has " + str(len(items)) + " records" + (", with " + names if names else "") + ".")
        parts = [(str(len(executed)) + " action" + ("" if len(executed) == 1 else "s") + " completed") if executed else "No actions completed yet"]
        if held_count:
            parts.append(str(held_count) + " action" + ("" if held_count == 1 else "s") + " needed human approval")
        if blocked:
            parts.append(str(len(blocked)) + " execution attempt" + ("" if len(blocked) == 1 else "s") + " blocked")
        if pending:
            parts.append(str(len(pending)) + " action" + ("" if len(pending) == 1 else "s") + " still waiting for approval")
        if not held_count and not blocked and not pending:
            parts.append("no action was blocked or needed human approval")
        sentences.append(", ".join(parts) + ".")
        if tainted_inputs:
            sentences.append(str(len(tainted_inputs)) + " untrusted input" + ("" if len(tainted_inputs) == 1 else "s") + " recorded; actions that used " + ("it" if len(tainted_inputs) == 1 else "them") + " need a human check.")
        if metrics_cost is None and not costs and total_cost == 0:
            cost_s = "No cost recorded"
        else:
            cost_s = "Total cost $" + _money(total_cost)
        if max_cost is not None:
            cost_s += " of a $" + _money(max_cost) + " budget"
        if max_cost is not None and total_cost > float(max_cost):
            cost_s += " (over budget)"
        sentences.append(cost_s + ".")
        sentences.append("Run metrics: " + format_metrics_line(run_metrics.get("run") or {}, lang) + ".")
        if not ok:
            sentences.append("Ledger verification failed: " + str(err))

    attention = []
    for i in blocked:
        attention.append({"kind": "blocked", "seq": i["seq"], "text": i["sentence"]})
    for a in pending:
        who = ctx.name(a.created_by)
        attention.append({"kind": "pending", "action_id": a.action_id, "text": (who + " 的动作等待审批") if zh else (who + " has an action waiting for approval")})
    if not ok:
        attention.append({"kind": "tamper", "text": ("账本校验失败" if zh else "Ledger verification failed")})
    if max_cost is not None and total_cost > float(max_cost):
        attention.append({"kind": "budget", "text": ("超出预算" if zh else "Budget exceeded")})

    return {
        "lang": lang,
        "goal_id": goal_id,
        "title": title,
        "summary": sentences,
        "integrity": {"ok": bool(ok), "events": total, "error": None if ok else str(err)},
        "attention": attention,
        "participants": participants,
        "tasks": [{"task_id": t.task_id, "title": t.title, "goal_id": t.goal_id, "to": t.to_principal_id, "from": t.from_principal_id} for t in tasks],
        "events": items,
        "counts": {"events": len(items), "blocked": len(blocked), "executed": len(executed), "pending": len(pending)},
        "cost": {"total_usd": total_cost, "budget_usd": max_cost},
        "metrics": run_metrics,
    }


_ROLE_LABELS = {
    "en": {"admin": "admin", "approver": "approver", "operator": "operator", "viewer": "read-only"},
    "zh": {"admin": "管理员", "approver": "审批人", "operator": "操作员", "viewer": "只读"},
}

_LOGIN_FAIL_REASONS = {
    "en": {
        "unknown_user": "unknown username",
        "disabled": "the account is disabled",
        "locked": "the account is temporarily locked",
        "non_human_principal": "only people can sign in",
        "bad_password": "wrong password",
    },
    "zh": {
        "unknown_user": "用户名不存在",
        "disabled": "账号已禁用",
        "locked": "账号暂时锁定",
        "non_human_principal": "仅人员账号可登录",
        "bad_password": "密码错误",
    },
}


def _role_label(role: Any, lang: str) -> str:
    key = str(role or "").strip().lower()
    return _ROLE_LABELS[lang].get(key, key or ("未知角色" if lang == "zh" else "unknown role"))


def _clean_display_name(name: str) -> str:
    """Drop a trailing role tag such as '(Admin)' so sentences stay readable."""
    text = str(name or "").strip()
    for suffix in (
        " (Admin)", " (Approver)", " (Operator)", " (Viewer)",
        "（管理员）", "（审批人）", "（操作员）", "（只读）", "（只读观察者）",
        " (管理员)", " (审批人)", " (操作员)",
    ):
        if text.endswith(suffix):
            return text[: -len(suffix)].rstrip()
    return text


def _audit_person(username: Optional[str], names: Dict[str, str], lang: str) -> str:
    if not username:
        return "某人" if lang == "zh" else "Someone"
    raw = names.get(str(username)) or str(username)
    return _clean_display_name(raw) or str(username)


def describe_audit_event(
    entry: Dict[str, Any],
    *,
    names: Optional[Dict[str, str]] = None,
    lang: str = "en",
) -> str:
    """Plain-language sentence for one user/auth audit row (no timestamp)."""
    lang = _norm_lang(lang)
    zh = lang == "zh"
    names = names or {}
    etype = str(entry.get("event_type") or "")
    details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
    user = _audit_person(entry.get("username") or details.get("username"), names, lang)
    actor = _audit_person(entry.get("actor_username") or details.get("actor_username"), names, lang)
    display = _clean_display_name(_text(details.get("display_name") or "") or user)
    role = _role_label(details.get("role") or details.get("new_role"), lang)

    if etype == "user.login_succeeded":
        return (user + " 登录成功") if zh else (user + " signed in successfully")
    if etype == "user.login_failed":
        reason_key = _text(details.get("reason") or "")
        reason = _LOGIN_FAIL_REASONS[lang].get(reason_key, reason_key.replace("_", " "))
        if zh:
            s = user + " 登录失败"
            return s + "（" + reason + "）" if reason else s
        s = user + " failed to sign in"
        return s + " (" + reason + ")" if reason else s
    if etype == "user.created":
        if zh:
            return actor + " 创建了用户 " + display + "（" + role + "）"
        return actor + " created user " + display + " (" + role + ")"
    if etype == "user.disabled":
        return (actor + " 禁用了用户 " + user) if zh else (actor + " disabled user " + user)
    if etype == "user.enabled":
        return (actor + " 启用了用户 " + user) if zh else (actor + " enabled user " + user)
    if etype == "user.role_changed":
        old = _role_label(details.get("old_role"), lang)
        new = _role_label(details.get("new_role"), lang)
        if zh:
            return actor + " 将 " + user + " 的角色从 " + old + " 改为 " + new
        return actor + " changed " + user + "’s role from " + old + " to " + new
    if etype == "user.password_reset":
        if actor == user:
            return (user + " 重置了自己的密码") if zh else (user + " reset their password")
        return (actor + " 重置了 " + user + " 的密码") if zh else (actor + " reset the password for " + user)
    if etype == "user.token_created":
        label = _text(details.get("label") or "")
        if zh:
            s = actor + " 为 " + user + " 创建了 API 令牌"
            return s + "（" + label + "）" if label else s
        s = actor + " created an API token for " + user
        return s + " (" + label + ")" if label else s
    if etype == "user.token_revoked":
        return (actor + " 撤销了 " + user + " 的 API 令牌") if zh else (actor + " revoked an API token for " + user)
    label = etype.replace(".", " ").replace("_", " ")
    return (actor + "：" + label) if zh else (actor + ": " + label)


def enrich_audit_log(
    entries: List[Dict[str, Any]],
    users: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Attach display names, zh/en sentences, and a failed-login flag to audit rows."""
    names: Dict[str, str] = {}
    for u in users or []:
        uname = str(u.get("username") or "")
        if uname:
            names[uname] = str(u.get("display_name") or uname)
    out: List[Dict[str, Any]] = []
    for raw in entries:
        item = dict(raw)
        details = item.get("details") if isinstance(item.get("details"), dict) else {}
        uname = str(item.get("username") or "")
        actor = str(item.get("actor_username") or "")
        if uname and details.get("display_name") and uname not in names:
            names[uname] = str(details.get("display_name"))
        item["display_name"] = names.get(uname) or uname or None
        item["actor_display_name"] = names.get(actor) or actor or None
        item["sentence_en"] = describe_audit_event(item, names=names, lang="en")
        item["sentence_zh"] = describe_audit_event(item, names=names, lang="zh")
        item["failed"] = str(item.get("event_type") or "") == "user.login_failed"
        out.append(item)
    return out
