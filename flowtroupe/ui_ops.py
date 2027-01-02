# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Human operations service layer shared by the web UI API and AdminMCPServer.

Every write goes through the existing RunLedger methods with a registered
HUMAN signing key, so the ledger's own rules apply unchanged: only a registered
human can approve, deny, grant or revoke, and every write is a signed event
attributed to that human. Nothing here bypasses the gate.
"""

from __future__ import annotations

import threading
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from flowtroupe.auth import Checkpoint, SigningKey
from flowtroupe.errors import LedgerError, LedgerIntegrityError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import ApprovalDecision, InputSourceType, PrincipalKind


class OperationError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def _req(body: Dict[str, Any], key: str) -> Any:
    value = body.get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        raise OperationError("Missing required field: " + key)
    return value


def _opt_int(body: Dict[str, Any], key: str) -> Optional[int]:
    value = body.get(key)
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        raise OperationError(key + " must be an integer")


def _dump(obj: Any) -> Any:
    if obj is None:
        return None
    if hasattr(obj, "model_dump"):
        return obj.model_dump(mode="json")
    if isinstance(obj, (list, tuple)):
        return [_dump(o) for o in obj]
    return obj


def _safe_result(value: Any) -> Any:
    """Drop action content and mask targets in operation results returned to the browser."""
    from flowtroupe.ui_story import mask_target

    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k in ("content", "payload"):
                continue
            if k == "target" and isinstance(v, str):
                out[k] = mask_target(v)
            else:
                out[k] = _safe_result(v)
        return out
    if isinstance(value, list):
        return [_safe_result(v) for v in value]
    return value


class HumanOps:
    """Dispatch table of human operations, signed by one registered human principal.

    Shared by both the web UI HTTP API (via run) and AdminMCPServer (via run_raw
    and the read helpers) so both surfaces enforce the exact same human-only
    authorization and fail-closed tamper verification rules.
    """

    OPERATIONS = (
        "approve",
        "deny",
        "execute",
        "cancel",
        "grant_permission",
        "revoke_permission",
        "edit_permission",
        "register_principal",
        "change_principal_kind",
        "create_goal",
        "assign_task",
        "set_budget",
        "record_input",
        "rollback_memory",
        "clear_taint",
        "record_outcome",
        "checkpoint",
        "counterfactual",
        "preview_permission_template",
        "apply_permission_template",
        "policy_dry_run",
        "register_coverage_item",
        "assert_coverage_class",
    )

    def __init__(self, ledger: RunLedger, signer: SigningKey, lock: Optional[threading.RLock] = None) -> None:
        self.ledger = ledger
        self.signer = signer
        self.lock = lock or threading.RLock()
        principal = ledger.get_principal(signer.principal_id)
        if principal is None:
            raise OperationError("The UI signer " + signer.principal_id + " is not a registered principal.", 403)
        if principal.kind != PrincipalKind.HUMAN:
            raise OperationError(
                "The UI signer " + signer.principal_id + " is registered as " + principal.kind.value
                + "; only a human principal may operate the UI.",
                403,
            )
        self.principal_id = signer.principal_id
        self.principal_name = principal.name

    def _approve(self, body: Dict[str, Any]) -> Any:
        return self.ledger.record_approval(
            action_id=_req(body, "action_id"),
            actor=self.signer,
            decision=ApprovalDecision.APPROVED,
            content_hash=(str(body["content_hash"]) if body.get("content_hash") else None),
            reason=str(body.get("reason") or ""),
            expires_in_seconds=_opt_int(body, "expires_in_seconds"),
        )

    def _deny(self, body: Dict[str, Any]) -> Any:
        return self.ledger.record_approval(
            action_id=_req(body, "action_id"),
            actor=self.signer,
            decision=ApprovalDecision.REJECTED,
            content_hash=(str(body["content_hash"]) if body.get("content_hash") else None),
            reason=str(body.get("reason") or ""),
            expires_in_seconds=_opt_int(body, "expires_in_seconds"),
        )

    def _execute(self, body: Dict[str, Any]) -> Any:
        return self.ledger.execute_action(_req(body, "action_id"), actor=self.signer)

    def _cancel(self, body: Dict[str, Any]) -> Any:
        return self.ledger.cancel_action(_req(body, "action_id"), actor=self.signer, reason=str(body.get("reason") or ""))

    def _grant(self, body: Dict[str, Any]) -> Any:
        return self.ledger.grant_permission(
            agent_id=_req(body, "agent_id"),
            action=_req(body, "action"),
            actor=self.signer,
            target_pattern=(str(body["target_pattern"]) if body.get("target_pattern") else None),
            expires_in_seconds=_opt_int(body, "expires_in_seconds"),
            require_untainted=bool(body.get("require_untainted")),
        )

    def _revoke(self, body: Dict[str, Any]) -> Any:
        return self.ledger.revoke_permission(_req(body, "permission_id"), actor=self.signer)

    def _edit_permission(self, body: Dict[str, Any]) -> Any:
        pid = _req(body, "permission_id")
        old = self.ledger.get_permission(pid)
        if old is None:
            raise OperationError("Permission not found: " + str(pid), 404)
        revoked = self.ledger.revoke_permission(pid, actor=self.signer)
        granted = self.ledger.grant_permission(
            agent_id=str(body.get("agent_id") or old.agent_id),
            action=str(body.get("action") or old.action),
            actor=self.signer,
            target_pattern=(str(body["target_pattern"]) if body.get("target_pattern") else getattr(old, "target_pattern", None)),
            expires_in_seconds=_opt_int(body, "expires_in_seconds"),
            require_untainted=bool(body.get("require_untainted", getattr(old, "require_untainted", False))),
        )
        return {"revoked": _dump(revoked), "granted": _dump(granted)}

    def _register_principal(self, body: Dict[str, Any]) -> Any:
        kind = str(_req(body, "kind"))
        try:
            pk = PrincipalKind(kind)
        except ValueError:
            raise OperationError("Unknown principal kind: " + kind)
        metadata = dict(body.get("metadata") or {}) if isinstance(body.get("metadata"), dict) else {}
        if body.get("agent_number") not in (None, ""):
            metadata["agent_number"] = _opt_int(body, "agent_number")
        public_key = body.get("public_key") or None
        generated = None
        if not public_key:
            generated = SigningKey.generate(str(_req(body, "principal_id")))
            public_key = generated.public_key
        result = self.ledger.register_principal(
            principal_id=str(_req(body, "principal_id")),
            name=str(_req(body, "name")),
            kind=pk,
            platform=str(body.get("platform") or "generic"),
            public_key=public_key,
            metadata=metadata or None,
            actor=self.signer,
        )
        out: Dict[str, Any] = {"principal": _dump(result)}
        if generated is not None:
            # Returned once to the human operator so the new participant can sign; never stored by the UI.
            out["private_key_pem"] = generated.to_pem()
        return out

    def _change_principal_kind(self, body: Dict[str, Any]) -> Any:
        return self.ledger.change_principal_kind(
            str(_req(body, "principal_id")),
            str(_req(body, "new_kind")),
            actor=self.signer,
            reason=str(body.get("reason") or ""),
        )

    def _create_goal(self, body: Dict[str, Any]) -> Any:
        return self.ledger.create_goal(
            name=str(_req(body, "name")),
            actor=self.signer,
            goal_id=(str(body["goal_id"]) if body.get("goal_id") else None),
            owner=str(body.get("owner") or self.principal_id),
        )

    def _assign_task(self, body: Dict[str, Any]) -> Any:
        return self.ledger.assign_task(
            goal_id=str(_req(body, "goal_id")),
            from_principal_id=str(body.get("from_principal_id") or self.principal_id),
            to_principal_id=str(_req(body, "to_principal_id")),
            idempotency_key=str(body.get("idempotency_key") or ("ui-" + uuid.uuid4().hex)),
            title=str(_req(body, "title")),
            payload=body.get("payload") if isinstance(body.get("payload"), dict) else None,
            parent_task_id=(str(body["parent_task_id"]) if body.get("parent_task_id") else None),
            actor=self.signer,
        )

    def _set_budget(self, body: Dict[str, Any]) -> Any:
        try:
            amount = float(_req(body, "max_cost_usd"))
        except (TypeError, ValueError):
            raise OperationError("max_cost_usd must be a number")
        kwargs: Dict[str, Any] = {}
        if body.get("warn_ratio") not in (None, ""):
            kwargs["warn_ratio"] = float(body["warn_ratio"])
        mt = _opt_int(body, "max_tokens")
        if mt is not None:
            kwargs["max_tokens"] = mt
        return self.ledger.set_goal_budget(goal_id=str(_req(body, "goal_id")), max_cost_usd=amount, actor=self.signer, **kwargs)

    def _record_input(self, body: Dict[str, Any]) -> Any:
        st = InputSourceType.UNTRUSTED if str(body.get("source_type") or "untrusted") == "untrusted" else InputSourceType.TRUSTED
        content = body.get("content")
        return self.ledger.record_input(
            task_id=str(_req(body, "task_id")),
            source_type=st,
            content=content if content is not None else "",
            actor=self.signer,
            source_label=str(body.get("source_label") or "human_marked"),
        )

    def _rollback_memory(self, body: Dict[str, Any]) -> Any:
        return self.ledger.rollback_memory(
            memory_key=str(_req(body, "memory_key")),
            target_memory_event_id=str(_req(body, "target_memory_event_id")),
            actor=self.signer,
            task_id=(str(body["task_id"]) if body.get("task_id") else None),
            goal_id=(str(body["goal_id"]) if body.get("goal_id") else None),
            reason=str(body.get("reason") or ""),
            metadata=body.get("metadata") if isinstance(body.get("metadata"), dict) else None,
        )

    def _clear_taint(self, body: Dict[str, Any]) -> Any:
        return self.ledger.clear_principal_taint(
            str(_req(body, "principal_id")),
            reason=str(body.get("reason") or "Cleared from the web UI"),
            actor=self.signer,
        )

    def _record_outcome(self, body: Dict[str, Any]) -> Any:
        return self.ledger.record_outcome(
            outcome_type=str(_req(body, "outcome_type")),
            actor=self.signer,
            action_id=(str(body["action_id"]) if body.get("action_id") else None),
            task_id=(str(body["task_id"]) if body.get("task_id") else None),
            source="human",
            labels=body.get("labels") if isinstance(body.get("labels"), dict) else None,
            consented=bool(body.get("consented")),
        )

    def _checkpoint(self, body: Dict[str, Any]) -> Any:
        return self.ledger.checkpoint_record(self.ledger.create_checkpoint(actor=self.signer))

    def _preview_permission_template(self, body: Dict[str, Any]) -> Any:
        from flowtroupe.permission_templates import preview_permission_template

        return preview_permission_template(
            self.ledger,
            _req(body, "template"),
            _req(body, "agent_id"),
            replace=bool(body.get("replace", False)),
        )

    def _apply_permission_template(self, body: Dict[str, Any]) -> Any:
        from flowtroupe.permission_templates import apply_permission_template

        return apply_permission_template(
            self.ledger,
            _req(body, "template"),
            _req(body, "agent_id"),
            actor=self.signer,
            replace=bool(body.get("replace", False)),
        )

    def _policy_dry_run(self, body: Dict[str, Any]) -> Any:
        return self.policy_dry_run(
            policy=body.get("policy"),
            policy_yaml=body.get("policy_yaml"),
            since=body.get("since"),
        )

    def _register_coverage_item(self, body: Dict[str, Any]) -> Any:
        return self.ledger.register_coverage_item(
            kind=str(_req(body, "kind")),
            name=str(_req(body, "name")),
            actor=self.signer,
            runtime_id=str(body.get("runtime_id") or ""),
            adapter_id=str(body.get("adapter_id") or ""),
            wrap_declared=bool(body.get("wrap_declared", False)),
            execute_path_declared=bool(body.get("execute_path_declared", False)),
            egress_enforced=bool(body.get("egress_enforced", False)),
            known_ungoverned=bool(body.get("known_ungoverned", False)),
            notes=str(body.get("notes") or ""),
            metadata=body.get("metadata") if isinstance(body.get("metadata"), dict) else None,
        )

    def _assert_coverage_class(self, body: Dict[str, Any]) -> Any:
        wrap = body.get("wrap_declared")
        execute = body.get("execute_path_declared")
        egress = body.get("egress_enforced")
        return self.ledger.assert_coverage_class(
            item_id=str(_req(body, "item_id")),
            coverage_class=str(_req(body, "coverage_class")),
            actor=self.signer,
            wrap_declared=None if wrap is None else bool(wrap),
            execute_path_declared=None if execute is None else bool(execute),
            egress_enforced=None if egress is None else bool(egress),
        )

    def coverage_report(self) -> Dict[str, Any]:
        with self.lock:
            self._check_tamper_unlocked()
            return self.ledger.build_coverage_report()

    def list_coverage(self) -> List[Dict[str, Any]]:
        with self.lock:
            self._check_tamper_unlocked()
            return self.ledger.list_coverage_inventory()

    def policy_dry_run(
        self,
        *,
        policy: Any = None,
        policy_yaml: Optional[str] = None,
        since: Optional[str] = None,
    ) -> Dict[str, Any]:
        from flowtroupe.policy import Policy
        from flowtroupe.policy_dry_run import dry_run_policy, render_dry_run_console
        import yaml

        grants = None
        if isinstance(policy, dict):
            data = dict(policy)
            perms = data.pop("permissions", None)
            data.pop("grants", None)
            if isinstance(perms, dict):
                grants = list(perms.get("grants") or [])
            elif isinstance(policy.get("grants"), list):
                grants = list(policy.get("grants") or [])
            candidate = Policy.model_validate(data)
        elif policy_yaml:
            loaded = yaml.safe_load(str(policy_yaml)) or {}
            if not isinstance(loaded, dict):
                raise OperationError("policy_yaml must be a mapping", 400)
            return self.policy_dry_run(policy=loaded, since=since)
        else:
            candidate = self.ledger.policy
        report = dry_run_policy(
            self.ledger, candidate, permission_grants=grants, since=since
        )
        return render_dry_run_console(report)

    def _counterfactual(self, body: Dict[str, Any]) -> Any:
        def lst(key: str) -> Optional[list]:
            v = body.get(key)
            if v in (None, ""):
                return None
            if isinstance(v, str):
                return [x.strip() for x in v.split(",") if x.strip()]
            return list(v)

        return self.ledger.replay_counterfactual(
            goal_id=(str(body["goal_id"]) if body.get("goal_id") else None),
            deny_action_ids=lst("deny_action_ids"),
            revoke_permission_ids=lst("revoke_permission_ids"),
            mark_inputs_untrusted=lst("mark_inputs_untrusted"),
            mark_memory_tainted=lst("mark_memory_tainted"),
        )

    def list_permissions(self, *, agent_id: Optional[str] = None, include_inactive: bool = True) -> List[Any]:
        with self.lock:
            return self.ledger.list_permissions(agent_id=agent_id, include_inactive=include_inactive)

    def list_pending_approvals(self, *, goal_id: Optional[str] = None) -> List[Any]:
        with self.lock:
            return self.ledger.list_pending_approvals(goal_id=goal_id)

    def verify_ledger(self, *, anchor_checkpoint: Optional[Checkpoint] = None) -> Tuple[bool, int, Optional[str]]:
        with self.lock:
            return self.ledger.verify_chain(anchor_checkpoint=anchor_checkpoint)

    def _resolve_fn(self, op: str) -> Callable[[Dict[str, Any]], Any]:
        if op not in self.OPERATIONS:
            raise OperationError("Unknown operation: " + op, 404)
        return getattr(self, {"grant_permission": "_grant", "revoke_permission": "_revoke"}.get(op, "_" + op))

    def _check_tamper_unlocked(self) -> None:
        if getattr(self.ledger.policy, "fail_closed_on_tamper", True) or getattr(
            self.ledger, "require_anchored_checkpoint", False
        ):
            ok, _count, reason = self.ledger.verify_chain()
            if not ok:
                raise LedgerIntegrityError(
                    "ledger verification failed; operations are blocked until the ledger is restored (fail closed): "
                    + str(reason)
                )

    def run_raw(self, op: str, body: Dict[str, Any]) -> Any:
        """Execute one human operation under the lock + fail-closed tamper check, returning the raw result."""
        fn = self._resolve_fn(op)
        with self.lock:
            self._check_tamper_unlocked()
            return fn(body if isinstance(body, dict) else {})

    def run(self, op: str, body: Dict[str, Any]) -> Dict[str, Any]:
        fn = self._resolve_fn(op)
        with self.lock:
            try:
                self._check_tamper_unlocked()
            except LedgerIntegrityError:
                raise OperationError(
                    "LedgerIntegrityError: ledger verification failed; operations are blocked until the ledger is restored (fail closed).",
                    409,
                )
            before = self._max_seq()
            try:
                result = fn(body if isinstance(body, dict) else {})
            except OperationError:
                raise
            except LedgerError as exc:
                ename = type(exc).__name__
                status = 409 if "State" in ename else (403 if ("Auth" in ename or "Approver" in ename or "Human" in ename) else 400)
                if "NotFound" in ename:
                    status = 404
                raise OperationError(ename + ": " + str(exc), status)
            except (ValueError, TypeError, KeyError) as exc:
                raise OperationError(type(exc).__name__ + ": " + str(exc), 400)
            new_events = [
                {"seq": e.seq, "event_id": e.event_id, "event_type": e.event_type, "actor_id": e.actor_id, "signed": bool(e.signature)}
                for e in self.ledger.list_events()
                if e.seq > before
            ]
        return {"ok": True, "operation": op, "by": self.principal_id, "result": _safe_result(_dump(result)), "events": new_events}

    def _max_seq(self) -> int:
        events = self.ledger.list_events()
        return max((e.seq for e in events), default=0)
