# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Shared adapter bridge connecting external agent frameworks to FlowTroupe's RunLedger."""

from __future__ import annotations

import json
import secrets
import time
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Set, Tuple

from flowtroupe.auth import SigningKey
from flowtroupe.errors import ApprovalRequiredError
from flowtroupe.ledger import RunLedger
from flowtroupe.metrics import MetricsConfig, extract_token_usage, load_metrics_config
from flowtroupe.redaction import redact_value
from flowtroupe.models import (
    Action,
    ActionStatus,
    ActionType,
    InputSourceType,
    Task,
    TaskStatus,
    compute_action_hash,
)

# Placeholder names adapters substitute when a framework does not surface the tool name.
_UNKNOWN_TOOL_NAMES = frozenset({"tool", "unknown", "unknown_tool"})

DEFAULT_SIDE_EFFECT_TOOLS: Dict[str, ActionType] = {
    "send_email": ActionType.EMAIL,
    "email": ActionType.EMAIL,
    "send_message": ActionType.DM,
    "post_message": ActionType.POST,
    "slack_post": ActionType.POST,
    "webhook": ActionType.WEBHOOK,
    "call_webhook": ActionType.WEBHOOK,
    "http_post": ActionType.API_WRITE,
    "api_write": ActionType.API_WRITE,
    "create_ticket": ActionType.TICKET,
    "issue_refund": ActionType.OTHER,
    "refund": ActionType.OTHER,
    "publish": ActionType.POST,
    "publish_post": ActionType.POST,
    "delete_file": ActionType.OTHER,
    "file_delete": ActionType.OTHER,
    "write_file": ActionType.OTHER,
    "db_write": ActionType.API_WRITE,
}


def json_safe(value: Any) -> Any:
    """Convert tool payloads into JSON-canonical values for ledger hashing."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Mapping):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    return str(value)


def _extract_target(tool_name: str, tool_input: Any) -> str:
    """Best-effort target extraction from tool arguments for permission matching."""
    if isinstance(tool_input, Mapping):
        for key in (
            "target",
            "to",
            "recipient",
            "email",
            "url",
            "endpoint",
            "channel",
            "path",
            "file_path",
            "order_id",
            "customer_id",
            "resource",
        ):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    if isinstance(tool_input, str) and tool_input.strip():
        text = tool_input.strip()
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, Mapping):
                    return _extract_target(tool_name, parsed)
            except Exception:
                pass
        return text[:200]
    return f"tool:{tool_name}"


def _normalize_side_effect_tools(
    side_effect_tools: Optional[Mapping[str, ActionType | str] | Sequence[str]],
) -> Dict[str, ActionType]:
    if side_effect_tools is None:
        return dict(DEFAULT_SIDE_EFFECT_TOOLS)
    out: Dict[str, ActionType] = {}
    if isinstance(side_effect_tools, Mapping):
        for name, atype in side_effect_tools.items():
            out[str(name).strip().lower()] = ActionType(atype)
    else:
        for name in side_effect_tools:
            key = str(name).strip().lower()
            out[key] = DEFAULT_SIDE_EFFECT_TOOLS.get(key, ActionType.OTHER)
    return out


def make_adapter_bridge(
    ledger: RunLedger,
    *,
    actor: SigningKey,
    goal_id: str,
    task_id: Optional[str] = None,
    side_effect_tools: Optional[Mapping[str, ActionType | str] | Sequence[str]] = None,
    target_extractor: Optional[Callable[[str, Any], str]] = None,
    taint_tool_outputs: bool = True,
    untrusted_tools: Optional[Sequence[str]] = None,
    trusted_tools: Optional[Sequence[str]] = None,
    read_only_tools: Optional[Sequence[str]] = None,
    metrics_config: Optional[Any] = None,
) -> "AdapterBridge":
    """Build the shared bridge used by every framework adapter."""
    return AdapterBridge(
        ledger,
        actor=actor,
        goal_id=goal_id,
        task_id=task_id,
        side_effect_tools=side_effect_tools,
        target_extractor=target_extractor,
        taint_tool_outputs=taint_tool_outputs,
        untrusted_tools=untrusted_tools,
        trusted_tools=trusted_tools,
        read_only_tools=read_only_tools,
        metrics_config=metrics_config,
    )


class AdapterBridge:
    """Framework-agnostic bridge that records steps, handoffs, and gated tool calls in RunLedger.

    All side-effecting tool calls are drafted via register_action_draft and evaluated by
    execute_action (respecting human grants, taint rules, and human/CI ungated design).
    """

    def __init__(
        self,
        ledger: RunLedger,
        *,
        actor: SigningKey,
        goal_id: str,
        task_id: Optional[str] = None,
        side_effect_tools: Optional[Mapping[str, ActionType | str] | Sequence[str]] = None,
        target_extractor: Optional[Callable[[str, Any], str]] = None,
        taint_tool_outputs: bool = True,
        untrusted_tools: Optional[Sequence[str]] = None,
        trusted_tools: Optional[Sequence[str]] = None,
        read_only_tools: Optional[Sequence[str]] = None,
        record_tool_provenance: bool = True,
        metrics_config: Optional[MetricsConfig] = None,
    ) -> None:
        self.ledger = ledger
        self.actor = actor
        self.goal_id = goal_id
        self.metrics_config = metrics_config if metrics_config is not None else load_metrics_config()
        self._step_started_at: Dict[str, float] = {}
        # None => fail-closed default: every tool call is gated unless it is named in
        # read_only_tools. An explicit side_effect_tools list narrows gating to those names
        # (plus unknown/missing tool names, which are always gated).
        self._explicit_side_effect_tools = side_effect_tools is not None
        self.side_effect_tools: Dict[str, ActionType] = _normalize_side_effect_tools(
            side_effect_tools
        )
        self.read_only_tools: Set[str] = {
            str(t).strip().lower() for t in (read_only_tools or ())
        }
        self.target_extractor = target_extractor or _extract_target
        # Default is opt-out: wrapped tool outputs record data-flow provenance
        # and taint subsequent actions unless the tool is declared trusted or read-only.
        self.taint_tool_outputs = taint_tool_outputs
        self.record_tool_provenance = record_tool_provenance
        self.untrusted_tools: Set[str] = {
            str(t).strip().lower() for t in (untrusted_tools or ())
        }
        self.trusted_tools: Set[str] = {
            str(t).strip().lower() for t in (trusted_tools or ())
        }
        self._current_task_id: Optional[str] = task_id
        self.recorded_actions: list[Action] = []
        self.blocked_actions: list[Tuple[str, str]] = []
        self.recorded_handoffs: list[Task] = []
        self.last_blocked_action: Optional[Action] = None
        self.last_gate_outcome: str = "allowed"
        self.adapter_name: str = "adapter"
        self._reported_tools: Set[str] = set()

    def report_wrapped_tools(
        self,
        tool_names: Sequence[str],
        *,
        adapter_name: Optional[str] = None,
    ) -> None:
        """Auto-report wrapped tool names. Does not assert a coverage class."""
        names = [str(n).strip() for n in tool_names if str(n).strip()]
        if adapter_name:
            self.adapter_name = str(adapter_name).strip() or self.adapter_name
        fresh = [n for n in names if n.lower() not in self._reported_tools]
        if not fresh and self.adapter_name.lower() in self._reported_tools:
            return
        try:
            self.ledger.report_adapter_coverage(
                adapter_name=self.adapter_name,
                tool_names=fresh or names,
                actor=self.actor,
            )
            self._reported_tools.update(n.lower() for n in (fresh or names))
            self._reported_tools.add(self.adapter_name.lower())
        except Exception:
            # Inventory reporting is detective. Gating still proceeds and stays fail-closed.
            return

    def observe_runtime_tool(self, tool_name: str) -> None:
        name = (tool_name or "").strip() or "unknown_tool"
        try:
            self.ledger.observe_execution_attempt(
                name=name,
                actor=self.actor,
                adapter=self.adapter_name,
                claimed=True,
            )
        except Exception:
            return

    def ensure_task(self, title: str = "framework-run", *, parent_task_id: Optional[str] = None) -> str:
        """Ensure an active task exists in the ledger for this adapter session."""
        if self._current_task_id is not None:
            return self._current_task_id
        t, _, _ = self.ledger.assign_task(
            goal_id=self.goal_id,
            from_principal_id=self.actor.principal_id,
            to_principal_id=self.actor.principal_id,
            parent_task_id=parent_task_id,
            idempotency_key=f"adapter-{secrets.token_hex(6)}",
            title=title,
            actor=self.actor,
        )
        self._current_task_id = t.task_id
        return t.task_id

    @property
    def current_task_id(self) -> Optional[str]:
        return self._current_task_id

    def is_side_effect_tool(self, tool_name: Optional[str]) -> bool:
        """Return True when a tool call must pass the permission gate.

        Missing, blank, or placeholder ("tool") names are always gated (fail closed).
        Tools listed in read_only_tools are never gated. Otherwise, with the default
        configuration every tool is gated; with an explicit side_effect_tools list only
        the listed names are gated.
        """
        name = (tool_name or "").strip().lower()
        if not name or name in _UNKNOWN_TOOL_NAMES:
            return True
        if name in self.read_only_tools:
            return False
        if self._explicit_side_effect_tools:
            return name in self.side_effect_tools
        return True

    def action_type_for_tool(self, tool_name: str) -> ActionType:
        return self.side_effect_tools.get(tool_name.strip().lower(), ActionType.OTHER)

    def record_step(
        self,
        step_name: str,
        *,
        status: TaskStatus = TaskStatus.IN_PROGRESS,
        note: str = "",
        task_id: Optional[str] = None,
    ) -> Task:
        """Record an agent step as a signed task status transition."""
        tid = task_id or self.ensure_task(title=step_name)
        return self.ledger.update_task_status(
            tid, status, note=note or f"step:{step_name}", actor=self.actor
        )

    def record_handoff(
        self,
        *,
        to_principal_id: str,
        title: str,
        parent_task_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Task:
        """Record a cross-agent handoff via RunLedger.assign_task (with dedup & trace propagation)."""
        parent = parent_task_id or self._current_task_id
        task, _, _ = self.ledger.assign_task(
            goal_id=self.goal_id,
            from_principal_id=self.actor.principal_id,
            to_principal_id=to_principal_id,
            parent_task_id=parent,
            idempotency_key=idempotency_key or f"hof-{secrets.token_hex(6)}",
            title=title,
            payload=payload,
            actor=self.actor,
        )
        self.recorded_handoffs.append(task)
        return task

    def _matching_gated_actions(
        self,
        *,
        task_id: str,
        tool_name: str,
        content_hash: str,
    ) -> list[Action]:
        matches: list[Action] = []
        label = tool_name.strip().lower()
        for action in self.ledger.list_actions(task_id=task_id):
            if action.created_by != self.actor.principal_id:
                continue
            if action.content_hash != content_hash:
                continue
            if (action.action_label or "").strip().lower() != label:
                continue
            matches.append(action)
        return matches

    def gate_tool_call(
        self,
        tool_name: Optional[str],
        tool_input: Any,
        *,
        task_id: Optional[str] = None,
    ) -> Optional[Action]:
        """Draft and gate a side-effecting tool call; non-side-effect calls return None.

        Retries of the same tool payload reuse a pending or approved action so a
        later human approval can unlock the original call. A rejected matching
        action stays denied. Unexpected ledger errors fail closed.
        """
        name = (tool_name or "").strip() or "unknown_tool"
        self.observe_runtime_tool(name)
        tid = task_id or self.ensure_task(title=f"tool:{name}")
        if not self.is_side_effect_tool(tool_name):
            self.last_gate_outcome = "allowed"
            return None
        action_type = self.action_type_for_tool(name)
        safe_input = json_safe(tool_input)
        target = self.target_extractor(name, safe_input)
        content = {"tool": tool_name, "input": safe_input}
        try:
            content_hash = compute_action_hash(action_type, target, content)
        except (TypeError, ValueError) as exc:
            self.last_gate_outcome = "error"
            raise ApprovalRequiredError(
                f"FlowTroupe gate failed closed while hashing tool {name!r}: {exc}"
            ) from exc
        observed_input_ids = self.ledger.observed_input_ids_for_value(
            tid, content, goal_id=self.goal_id
        )

        matches = self._matching_gated_actions(
            task_id=tid, tool_name=name, content_hash=content_hash
        )
        latest = matches[-1] if matches else None
        draft: Optional[Action] = None
        if latest is not None:
            if latest.status == ActionStatus.REJECTED:
                self.last_blocked_action = latest
                self.last_gate_outcome = "denied"
                reason = (
                    f"Action {latest.action_id} ({latest.action_type.value}) was denied "
                    f"by a human approver"
                )
                self.blocked_actions.append((tool_name, reason))
                raise ApprovalRequiredError(reason)
            if latest.status in {
                ActionStatus.DRAFT,
                ActionStatus.AWAITING_APPROVAL,
                ActionStatus.APPROVED,
            }:
                draft = latest

        if draft is None:
            try:
                draft = self.ledger.register_action_draft(
                    task_id=tid,
                    action_type=action_type,
                    action_label=name.lower(),
                    target=target,
                    content=content,
                    actor=self.actor,
                    submit_for_approval=True,
                    input_ids=observed_input_ids or None,
                )
            except Exception as exc:
                self.last_gate_outcome = "error"
                raise ApprovalRequiredError(
                    f"FlowTroupe gate failed closed while drafting tool {name!r}: {exc}"
                ) from exc
        try:
            executed = self.ledger.execute_action(draft.action_id, actor=self.actor)
        except ApprovalRequiredError as exc:
            current = self.ledger.get_action(draft.action_id) or draft
            if current.status == ActionStatus.DRAFT:
                try:
                    current = self.ledger.request_approval(current.action_id, actor=self.actor)
                except Exception:
                    current = self.ledger.get_action(draft.action_id) or draft
            self.last_blocked_action = current
            self.last_gate_outcome = (
                "denied" if current.status == ActionStatus.REJECTED else "pending"
            )
            self.blocked_actions.append((tool_name, str(exc)))
            raise
        except Exception as exc:
            self.last_gate_outcome = "error"
            raise ApprovalRequiredError(
                f"FlowTroupe gate failed closed while executing tool {name!r}: {exc}"
            ) from exc
        self.last_blocked_action = None
        self.last_gate_outcome = "approved"
        self.recorded_actions.append(executed)
        return executed

    def record_tool_result(
        self,
        tool_name: str,
        result: Any,
        *,
        task_id: Optional[str] = None,
        is_error: bool = False,
    ) -> None:
        """Record tool-output data-flow provenance (hash only) and a redacted outcome.

        Provenance is recorded by default. Outputs are untrusted unless the tool is
        declared trusted or read-only, or the operator opts out with
        ``taint_tool_outputs=False``. This is observable data-flow, not proof of
        LLM reasoning influence. Raw tool output is hashed and is not stored on
        the provenance record.
        """
        tid = task_id or self.ensure_task(title=f"tool:{tool_name}")
        low = tool_name.strip().lower()
        if self.record_tool_provenance:
            trust = self._tool_output_trust_level(low)
            source_type = (
                InputSourceType.UNTRUSTED
                if trust == "untrusted"
                else InputSourceType.TRUSTED
            )
            hashed_content = (
                result
                if isinstance(result, (str, dict, list, int, float, bool))
                else str(result)
            )
            self.ledger.record_input(
                task_id=tid,
                source_type=source_type,
                source_label=f"tool:{tool_name}",
                content=hashed_content,
                actor=self.actor,
                metadata={
                    "trust_level": trust,
                    "producing_principal": self.actor.principal_id,
                    "tool": tool_name,
                    "adapter": self.adapter_name,
                    "error": bool(is_error),
                    "data_flow": "tool_output",
                },
                _allow_adapter_trusted=(source_type == InputSourceType.TRUSTED),
            )
        redacted = redact_value(json_safe(result))
        preview = redacted if isinstance(redacted, (str, int, float, bool)) or redacted is None else json.dumps(
            redacted, sort_keys=True, ensure_ascii=False, default=str
        )
        if isinstance(preview, str) and len(preview) > 500:
            preview = preview[:500] + "…"
        self.ledger.record_outcome(
            task_id=tid,
            outcome_type="tool_error" if is_error else "tool_result",
            source=f"adapter:{tool_name}",
            labels={"tool": tool_name, "error": is_error, "result": preview},
            actor=self.actor,
        )

    def _tool_output_trust_level(self, tool_name_lower: str) -> str:
        if tool_name_lower in self.untrusted_tools:
            return "untrusted"
        if not self.taint_tool_outputs:
            return "trusted"
        if tool_name_lower in self.trusted_tools:
            return "trusted"
        if tool_name_lower in self.read_only_tools:
            return "trusted"
        return "untrusted"

    def mark_step_start(self, step_name: str) -> None:
        self._step_started_at[str(step_name)] = time.monotonic()

    def elapsed_ms(self, step_name: str) -> Optional[int]:
        started = self._step_started_at.pop(str(step_name), None)
        if started is None:
            return None
        return max(0, int(round((time.monotonic() - started) * 1000.0)))

    def record_usage(
        self,
        payload: Any = None,
        *,
        step_name: str = "",
        duration_ms: Optional[int] = None,
        task_id: Optional[str] = None,
        source: str = "adapter",
    ) -> None:
        """Record duration and any token usage the framework actually exposed.

        Missing token fields stay unknown. Cost is filled only when tokens, model,
        and a configured price are all present, or when the payload includes cost.
        """
        usage = extract_token_usage(payload) if payload is not None else {}
        cost = None
        if isinstance(payload, Mapping) and payload.get("cost_usd") is not None:
            try:
                cost = float(payload.get("cost_usd"))
            except (TypeError, ValueError):
                cost = None
        if (
            duration_ms is None
            and not usage
            and cost is None
        ):
            return
        tid = task_id or self.ensure_task(title=step_name or "framework-run")
        self.ledger.record_step_metrics(
            task_id=tid,
            actor=self.actor,
            step_name=step_name,
            duration_ms=duration_ms,
            input_tokens=usage.get("input_tokens"),
            output_tokens=usage.get("output_tokens"),
            cost_usd=cost,
            model=usage.get("model"),
            source=source,
            metrics_config=self.metrics_config,
        )
