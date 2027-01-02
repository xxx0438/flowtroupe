# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Core RunLedger control layer: handoffs, dedup, side-effect ledger, Ed25519-authenticated permission gate."""

from __future__ import annotations

import functools
import json
import math
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from flowtroupe.auth import (
    Checkpoint,
    SigningKey,
    canonical_json_bytes,
    compute_key_id,
    parse_public_key,
)
from flowtroupe.costs import BudgetAlert, CostCategory, CostEntry, GoalBudget
from flowtroupe.metrics import (
    MetricsConfig,
    StepMetrics,
    estimate_cost_usd,
    load_metrics_config,
)
from flowtroupe.errors import (
    ApprovalRequiredError,
    ApproverNotAllowedError,
    AuthenticationError,
    AuthorizationError,
    ContentHashMismatchError,
    HumanApprovalOnlyError,
    InvalidStateTransitionError,
    LedgerIntegrityError,
    NotFoundError,
    PrincipalKindImmutableError,
)
from flowtroupe.faults import FaultFinding, detect_faults as _detect_faults
from flowtroupe.models import (
    Action,
    ActionStatus,
    ActionType,
    Approval,
    ApprovalDecision,
    CredentialUse,
    DecisionRef,
    InputProvenance,
    InputSourceType,
    MemoryEvent,
    MemoryOperation,
    ExecutionRecord,
    GateMode,
    Goal,
    Handoff,
    HandoffChannel,
    LedgerEvent,
    Outcome,
    Principal,
    PrincipalKind,
    Task,
    TaskStatus,
    compute_action_hash,
    compute_content_hash,
    normalize_principal_kind,
    utc_now,
)
from flowtroupe.redaction import (
    validate_credential_metadata_and_scope,
    validate_credential_ref,
)
from flowtroupe.siem import export_ocsf_jsonl, replay_counterfactual, replay_incident_timeline
from flowtroupe.taint import (
    MAX_TAINT_SUMMARY_IDS,
    TaintEngine,
    bound_taint_source_ids,
    compute_action_taint,
    compute_memory_write_taint,
    summarize_taint_sources,
)
from flowtroupe.otel import (
    export_otlp_json,
    format_traceparent,
    new_span_id,
    new_trace_id,
    parse_traceparent,
    push_otlp_http,
)
from flowtroupe.permissions import Permission, extract_amount_usd
from flowtroupe.policy import Policy
from flowtroupe.provenance import (
    HONESTY_NOTICE,
    PROVENANCE_FORMAT,
    PROVENANCE_SCHEMA_VERSION,
    InfluenceType,
    collect_observable_hashes,
    empty_trace_payload,
    filter_graph_by_time,
    influence_confidence,
    node_id_for,
    parse_time_bound,
    unique_preserve,
)
from flowtroupe.storage import CONSOLE_AUDIT_EVENT_TYPES, SQLiteStorage, sha256_text
from flowtroupe_verify import (
    Finding,
    build_event_batch,
    check_timestamps,
    checkpoint_timestamp_digest,
    summarize_timestamps,
)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def _coerce_int(val: Any, field: str) -> Optional[int]:
    if val is None:
        return None
    if isinstance(val, bool):
        raise ValueError(f"{field} must be an integer")
    try:
        return int(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be an integer, got {val!r}") from exc


def _coerce_float(val: Any, field: str) -> Optional[float]:
    if val is None:
        return None
    if isinstance(val, bool):
        raise ValueError(f"{field} must be a number")
    try:
        out = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a number, got {val!r}") from exc
    if out != out or out in (float("inf"), float("-inf")):
        raise ValueError(f"{field} must be a finite number")
    return out


def _parse_import_dt(val: Any, field: str) -> Optional[datetime]:
    if val is None or val == "":
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if not isinstance(val, str):
        raise ValueError(f"{field} must be an ISO-8601 timestamp string")
    try:
        return _parse_dt(val)
    except ValueError as exc:
        raise ValueError(f"{field} is not a valid ISO-8601 timestamp: {val!r}") from exc


def _parse_dt(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    dt = datetime.fromisoformat(val)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _serialized_write(fn: Any) -> Any:
    """Run a mutating ledger method inside one BEGIN IMMEDIATE transaction."""

    skip_chain_check = frozenset({"execute_action"})
    allow_unpublished_anchor = frozenset(
        {
            "register_principal",
            "change_principal_kind",
            "_prepare_checkpoint",
            "_create_checkpoint",
            "append_console_audit_event",
        }
    )

    @functools.wraps(fn)
    def wrapper(self: "RunLedger", *args: Any, **kwargs: Any) -> Any:
        storage = self.storage
        with storage.lock:
            storage.begin_write()
            try:
                if fn.__name__ not in skip_chain_check:
                    self._assert_chain_writable(
                        fn.__name__.lstrip("_"),
                        allow_unpublished_anchor=fn.__name__ in allow_unpublished_anchor,
                    )
                result = fn(self, *args, **kwargs)
                checkpoint = getattr(storage, "checkpoint_write_integrity", None)
                if callable(checkpoint):
                    checkpoint()
                return result
            except BaseException as exc:
                self._provenance_node_ids = None
                self._provenance_batch_nodes = []
                self._provenance_batch_edges = []
                if storage.conn.in_transaction:
                    storage.conn.rollback()
                elif isinstance(exc, LedgerIntegrityError):
                    clearer = getattr(storage, "_clear_write_integrity_cache", None)
                    if callable(clearer):
                        clearer()
                else:
                    # Some methods commit and then raise, for example a blocked
                    # execute_action. Record the post-commit token so the next
                    # write can skip a full scan. A later tamper still changes
                    # total_changes, data_version, or the head hash.
                    checkpoint = getattr(storage, "checkpoint_write_integrity", None)
                    if callable(checkpoint):
                        checkpoint()
                raise

    return wrapper


class RunLedger:
    """Cross-framework multi-agent orchestration control layer backed by SQLite."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        policy: Optional[Policy] = None,
    ) -> None:
        if isinstance(db_path, str) and db_path.startswith(("postgresql://", "postgres://")):
            from flowtroupe.postgres_storage import PostgresStorage

            self.storage: Any = PostgresStorage(db_path)
        else:
            self.storage = SQLiteStorage(db_path)
        self._install_event_timestamp_hook()
        self.policy = policy or Policy()
        self._notification_service: Any = None
        self.anchor_backend: Any = None
        self.timestamp_client: Any = None
        self.require_anchored_checkpoint = bool(
            getattr(self.policy, "require_anchored_checkpoint", False)
        )
        self._provenance_batch_nodes: List[Dict[str, Any]] = []
        self._provenance_batch_edges: List[Dict[str, Any]] = []
        self._provenance_node_ids: Optional[set[str]] = None

    def _install_event_timestamp_hook(self) -> None:
        """Stamp each newly appended event when timestamping.per_event is on."""
        original = self.storage.append_event

        def append_and_stamp(**kwargs: Any) -> Any:
            row = original(**kwargs)
            self._timestamp_appended_event(row)
            return row

        self.storage.append_event = append_and_stamp

    def _timestamp_appended_event(self, row: Any) -> None:
        client = self.timestamp_client
        if client is None or not getattr(client, "per_event", False):
            return
        digest = str(row["event_hash"])
        record = client.stamp("event", digest)
        if record is None:
            return
        self.storage.save_event_timestamp(int(row["seq"]), digest, record)

    def attach_notification_service(self, service: Any) -> None:
        self._notification_service = service

    def attach_anchor_backend(self, backend: Any, *, required: bool = False) -> None:
        """Publish checkpoints to an external store and optionally require it."""
        if backend is not None and not getattr(backend, "implemented", False):
            raise ValueError(
                "Anchor backend "
                + str(getattr(backend, "name", backend))
                + " is defined but not implemented"
            )
        self.anchor_backend = backend
        self.require_anchored_checkpoint = bool(required) or bool(
            getattr(self.policy, "require_anchored_checkpoint", False)
        )

    def _event_rows_for_key_history(self) -> List[Dict[str, Any]]:
        rows = self.storage.conn.execute(
            "SELECT seq, event_id, entity_id, event_type, payload_json FROM events ORDER BY seq ASC"
        ).fetchall()
        return [
            {
                "seq": row["seq"],
                "event_id": row["event_id"],
                "entity_id": row["entity_id"],
                "event_type": row["event_type"],
                "payload_json": row["payload_json"],
            }
            for row in rows
        ]

    def _publish_checkpoint_anchor(
        self, checkpoint: Checkpoint, timestamp: Optional[Dict[str, Any]] = None
    ) -> None:
        backend = getattr(self, "anchor_backend", None)
        if backend is None:
            return
        from flowtroupe.anchoring import build_anchor_record, public_key_history_from_events

        record = build_anchor_record(
            checkpoint,
            public_key_history_from_events(self._event_rows_for_key_history()),
            backend=str(getattr(backend, "name", "directory")),
            independent_timestamp=timestamp,
        )
        receipt = backend.publish(record)
        self.storage.save_anchor_receipt(
            checkpoint.checkpoint_id,
            str(receipt.get("backend") or getattr(backend, "name", "")),
            receipt,
            str(receipt.get("published_at") or record["published_at"]),
        )

    def _resolve_anchor(
        self,
        anchor_checkpoint: Optional[Checkpoint],
    ) -> Tuple[Optional[Checkpoint], Optional[List[Dict[str, Any]]], str, Optional[str]]:
        if anchor_checkpoint is not None:
            return anchor_checkpoint, None, "external", None
        backend = getattr(self, "anchor_backend", None)
        required = bool(getattr(self, "require_anchored_checkpoint", False))
        if backend is None:
            if required:
                return None, None, "anchored", (
                    "Anchored checkpoint required but no anchor backend is configured"
                )
            return None, None, "stored", None
        try:
            latest = backend.latest()
        except Exception as exc:
            return None, None, "anchored", "Anchor backend failed closed: " + str(exc)
        if latest is None:
            if required:
                return None, None, "anchored", (
                    "Anchored checkpoint required but the anchor backend has no published checkpoint"
                )
            return None, None, "stored", None
        return latest.checkpoint, list(latest.public_keys), "anchored", None

    def _dispatch_approval_notifications(self, action: Action) -> None:
        service = getattr(self, "_notification_service", None)
        if service is None:
            return
        try:
            service.notify_pending(action)
        except Exception:
            # Notification failure must never unblock or roll back the pending approval.
            return

    def close(self) -> None:
        self.storage.close()

    def __enter__(self) -> "RunLedger":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Authentication Helpers
    # ------------------------------------------------------------------

    def _authenticate_actor(
        self,
        actor: Optional[SigningKey],
        *,
        require_human: bool = False,
        verb: str = "perform this operation",
    ) -> Tuple[Principal, SigningKey]:
        if actor is None or not isinstance(actor, SigningKey):
            raise AuthenticationError(
                f"Authenticated Ed25519 SigningKey required to {verb}"
            )
        registered = self.get_principal(actor.principal_id)
        if registered is None:
            raise AuthenticationError(
                f"Principal {actor.principal_id!r} is not registered"
            )
        if not registered.public_key or registered.public_key != actor.public_key:
            raise AuthenticationError(
                f"SigningKey for {actor.principal_id!r} does not match registered public key"
            )
        if require_human and registered.kind != PrincipalKind.HUMAN:
            raise HumanApprovalOnlyError(
                f"Only a registered human principal may {verb}, got kind={registered.kind.value!r}"
            )
        return registered, actor

    def integrity_checks_required(self) -> bool:
        """True when reads and writes must halt on tamper or a required anchor failure."""
        return bool(
            getattr(self.policy, "fail_closed_on_tamper", True)
            or getattr(self, "require_anchored_checkpoint", False)
        )

    def _assert_chain_writable(
        self, verb: str, *, allow_unpublished_anchor: bool = False
    ) -> None:
        """Refuse mutating writes when the hash chain fails verification."""
        if getattr(self.policy, "fail_closed_on_tamper", True) or getattr(
            self, "require_anchored_checkpoint", False
        ):
            if getattr(self, "require_anchored_checkpoint", False):
                ok, _count, reason = self.verify_chain()
            else:
                checker = getattr(self.storage, "verify_chain_for_write", None)
                if callable(checker):
                    ok, _count, reason = checker()
                else:
                    ok, _count, reason = self.verify_chain()
            if not ok:
                unpublished = bool(
                    allow_unpublished_anchor
                    and reason
                    and "no published checkpoint" in str(reason).lower()
                )
                if unpublished:
                    local_ok, _local_count, local_err = self.storage.verify_chain()
                    if local_ok:
                        return
                    reason = local_err
                raise LedgerIntegrityError(
                    f"{verb} halted (fail-closed): ledger tamper detected — {reason}"
                )

    def _attributed_principal_id(
        self,
        principal: Principal,
        principal_id: Optional[str],
        *,
        agent_message: str,
        other_message: str,
    ) -> str:
        """Agents and automation may attribute metrics/cost only to themselves."""
        if (
            principal_id is not None
            and principal_id != principal.principal_id
            and principal.kind != PrincipalKind.HUMAN
        ):
            if principal.kind == PrincipalKind.AGENT:
                raise AuthorizationError(agent_message)
            raise AuthorizationError(other_message)
        eff = principal_id or principal.principal_id
        if principal_id is not None and self.get_principal(eff) is None:
            raise NotFoundError(f"Principal not found: {eff}")
        return eff

    def _has_registered_human(self) -> bool:
        row = self.storage.conn.execute(
            "SELECT 1 FROM principals WHERE kind = 'human' LIMIT 1"
        ).fetchone()
        if row is not None:
            return True
        hist = self.storage.conn.execute(
            "SELECT 1 FROM events WHERE event_type = 'principal.registered' "
            "AND json_extract(payload_json, '$.kind') = 'human' LIMIT 1"
        ).fetchone()
        return hist is not None

    # ------------------------------------------------------------------
    # Principals & Goals
    # ------------------------------------------------------------------

    @_serialized_write
    def register_principal(
        self,
        *,
        principal_id: str,
        name: str,
        kind: PrincipalKind | str,
        platform: str = "generic",
        public_key: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        actor: Optional[SigningKey] = None,
    ) -> Principal:
        """Register a principal with an Ed25519 public key.

        - The first human principal on a fresh ledger may bootstrap by self-signing with
          its own SigningKey (actor.principal_id == principal_id).
        - All subsequent registrations require an authenticated registered human actor.
        - Principal kind is immutable via register_principal; use change_principal_kind()
          for an explicit, human-audited kind change.
        """
        new_kind = normalize_principal_kind(kind)
        if public_key is not None:
            parse_public_key(public_key)
            pub_str = public_key
            key_id = compute_key_id(public_key)
        elif isinstance(actor, SigningKey) and actor.principal_id == principal_id:
            pub_str = actor.public_key
            key_id = actor.key_id
        else:
            raise AuthenticationError(
                "A valid Ed25519 public_key is required to register a principal"
            )

        existing = self.get_principal(principal_id)
        if existing is not None:
            if existing.kind != new_kind:
                raise PrincipalKindImmutableError(
                    f"Principal {principal_id!r} already exists with kind={existing.kind.value!r}; "
                    "kind is immutable in register_principal. Use change_principal_kind()."
                )
            if existing.public_key and existing.public_key != pub_str:
                raise InvalidStateTransitionError(
                    f"Cannot silently overwrite public_key for existing principal {principal_id!r}"
                )

        # Bootstrap rule: first human principal may self-sign; otherwise require registered human.
        if not self._has_registered_human() and new_kind == PrincipalKind.HUMAN:
            if (
                not isinstance(actor, SigningKey)
                or actor.principal_id != principal_id
                or actor.public_key != pub_str
            ):
                raise AuthenticationError(
                    "Bootstrapping the first human principal requires self-signing with its SigningKey"
                )
            signer = actor
        else:
            _, signer = self._authenticate_actor(
                actor, require_human=True, verb="register principals"
            )

        p = Principal(
            principal_id=principal_id,
            name=name,
            kind=new_kind,
            platform=platform,
            public_key=pub_str,
            key_id=key_id,
            metadata=metadata or {},
        )
        self.storage.conn.execute(
            """
            INSERT INTO principals (
                principal_id, name, kind, platform, public_key, key_id, metadata_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(principal_id) DO UPDATE SET
                name=excluded.name,
                platform=excluded.platform,
                metadata_json=excluded.metadata_json
            """,
            (
                p.principal_id,
                p.name,
                p.kind.value,
                p.platform,
                p.public_key,
                p.key_id,
                json.dumps(p.metadata, sort_keys=True, ensure_ascii=False),
                p.created_at.isoformat(),
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="principal",
            entity_id=p.principal_id,
            event_type="principal.registered",
            task_id=None,
            goal_id=None,
            payload={
                "name": p.name,
                "kind": p.kind.value,
                "platform": p.platform,
                "public_key": p.public_key,
                "key_id": p.key_id,
                "registered_by": signer.principal_id,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return p

    @_serialized_write
    def change_principal_kind(
        self,
        principal_id: str,
        new_kind: PrincipalKind | str,
        *,
        actor: SigningKey,
        reason: str = "",
    ) -> Principal:
        """Explicitly change an existing principal's kind (registered human admin only)."""
        admin, signer = self._authenticate_actor(
            actor, require_human=True, verb="change principal kind"
        )
        existing = self.get_principal(principal_id)
        if existing is None:
            raise NotFoundError(f"Principal not found: {principal_id}")
        target_kind = normalize_principal_kind(new_kind)
        if existing.kind == target_kind:
            return existing
        if existing.kind == PrincipalKind.HUMAN and target_kind != PrincipalKind.HUMAN:
            human_count = self.storage.conn.execute(
                "SELECT COUNT(*) FROM principals WHERE kind = 'human'"
            ).fetchone()[0]
            if int(human_count) <= 1:
                raise InvalidStateTransitionError(
                    "Cannot demote the last remaining human principal"
                )
        self.storage.conn.execute(
            "UPDATE principals SET kind = ? WHERE principal_id = ?",
            (target_kind.value, principal_id),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="principal",
            entity_id=principal_id,
            event_type="principal.kind_changed",
            task_id=None,
            goal_id=None,
            payload={
                "old_kind": existing.kind.value,
                "new_kind": target_kind.value,
                "changed_by": admin.principal_id,
                "reason": reason,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return self.get_principal(principal_id)  # type: ignore[return-value]

    def get_principal(self, principal_id: str) -> Optional[Principal]:
        row = self.storage.conn.execute(
            "SELECT * FROM principals WHERE principal_id = ?", (principal_id,)
        ).fetchone()
        if not row:
            return None
        return Principal(
            principal_id=row["principal_id"],
            name=row["name"],
            kind=PrincipalKind(row["kind"]),
            platform=row["platform"],
            public_key=row["public_key"] or "",
            key_id=row["key_id"] or "",
            metadata=json.loads(row["metadata_json"]),
            tainted=self._is_principal_tainted_from_events(row["principal_id"]),
            created_at=_parse_dt(row["created_at"]) or utc_now(),
        )

    def _latest_principal_taint_event(self, principal_id: str) -> Optional[Tuple[str, str]]:
        """O(1) indexed lookup of the latest signed principal taint event (never trusts principals.tainted)."""
        row = self.storage.conn.execute(
            """
            SELECT event_type, payload_json
            FROM events
            WHERE entity_type = 'principal'
              AND entity_id = ?
              AND event_type IN ('principal.tainted', 'principal.taint_cleared')
            ORDER BY seq DESC LIMIT 1
            """,
            (principal_id,),
        ).fetchone()
        if row is None:
            return None
        return str(row["event_type"]), str(row["payload_json"])

    def _is_principal_tainted_from_events(self, principal_id: str) -> bool:
        """Derive principal taint purely from signed principal.tainted / principal.taint_cleared events."""
        latest = self._latest_principal_taint_event(principal_id)
        return latest is not None and latest[0] == "principal.tainted"

    def _mark_principal_tainted(
        self,
        principal_id: str,
        *,
        source_id: str,
        signer: SigningKey,
        task_id: Optional[str] = None,
        goal_id: Optional[str] = None,
    ) -> None:
        """Mark an agent principal as tainted on clean -> tainted transition only (O(1), prevents O(N^2) DoS)."""
        row = self.storage.conn.execute(
            "SELECT kind FROM principals WHERE principal_id = ?",
            (principal_id,),
        ).fetchone()
        if row is None or row["kind"] != PrincipalKind.AGENT.value:
            return
        if self._is_principal_tainted_from_events(principal_id):
            return
        self.storage.conn.execute(
            "UPDATE principals SET tainted = 1 WHERE principal_id = ?",
            (principal_id,),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="principal",
            entity_id=principal_id,
            event_type="principal.tainted",
            task_id=task_id,
            goal_id=goal_id,
            payload={
                "principal_id": principal_id,
                "source_id": source_id,
                "tainted": True,
            },
            signing_key=signer,
        )

    def _get_tainted_principals_map(
        self, principal_ids: Optional[List[str]] = None
    ) -> Dict[str, List[str]]:
        """Derive {principal_id: [source_id]} purely from signed events via O(1) indexed lookup."""
        out: Dict[str, List[str]] = {}
        pids = [p for p in (principal_ids or []) if p]
        for pid in pids:
            latest = self._latest_principal_taint_event(pid)
            if latest is not None and latest[0] == "principal.tainted":
                p = json.loads(latest[1])
                sid = str(p.get("source_id") or f"principal:{pid}")
                out[pid] = [sid]
        return out

    @_serialized_write
    def clear_principal_taint(
        self,
        principal_id: str,
        *,
        reason: str,
        actor: SigningKey,
    ) -> Principal:
        """Clear principal-level taint on an agent (registered HUMAN only, reason required)."""
        human, signer = self._authenticate_actor(
            actor, require_human=True, verb="clear principal taint"
        )
        clean_reason = (reason or "").strip()
        if not clean_reason:
            raise ValueError("reason must be a non-empty string when clearing principal taint")
        target = self.get_principal(principal_id)
        if target is None:
            raise NotFoundError(f"Principal not found: {principal_id}")
        self.storage.conn.execute(
            "UPDATE principals SET tainted = 0 WHERE principal_id = ?",
            (principal_id,),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="principal",
            entity_id=principal_id,
            event_type="principal.taint_cleared",
            task_id=None,
            goal_id=None,
            payload={
                "principal_id": principal_id,
                "cleared_by": human.principal_id,
                "reason": clean_reason,
                "tainted": False,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return self.get_principal(principal_id)  # type: ignore[return-value]

    @_serialized_write
    def create_goal(
        self,
        *,
        name: str,
        actor: SigningKey,
        goal_id: Optional[str] = None,
        owner: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Goal:
        _, signer = self._authenticate_actor(actor, verb="create a goal")
        g = Goal(goal_id=goal_id or _new_id("goal"), name=name, owner=owner, metadata=metadata or {})
        self.storage.conn.execute(
            """
            INSERT INTO goals (goal_id, name, owner, started_at, ended_at, metadata_json)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(goal_id) DO UPDATE SET
                name=excluded.name,
                owner=excluded.owner,
                metadata_json=excluded.metadata_json
            """,
            (
                g.goal_id,
                g.name,
                g.owner,
                g.started_at.isoformat(),
                g.ended_at.isoformat() if g.ended_at else None,
                json.dumps(g.metadata, sort_keys=True, ensure_ascii=False),
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="goal",
            entity_id=g.goal_id,
            event_type="goal.created",
            task_id=None,
            goal_id=g.goal_id,
            payload={"name": g.name, "owner": g.owner},
            signing_key=signer,
        )
        self.storage.conn.commit()
        return g

    def get_goal(self, goal_id: str) -> Optional[Goal]:
        row = self.storage.conn.execute(
            "SELECT * FROM goals WHERE goal_id = ?", (goal_id,)
        ).fetchone()
        if not row:
            return None
        return Goal(
            goal_id=row["goal_id"],
            name=row["name"],
            owner=row["owner"],
            started_at=_parse_dt(row["started_at"]) or utc_now(),
            ended_at=_parse_dt(row["ended_at"]),
            metadata=json.loads(row["metadata_json"]),
        )

    def list_goals(self) -> List[Goal]:
        """List all recorded goals (runs) ordered by start time."""
        rows = self.storage.conn.execute(
            "SELECT * FROM goals ORDER BY started_at ASC, goal_id ASC"
        ).fetchall()
        return [
            Goal(
                goal_id=row["goal_id"],
                name=row["name"],
                owner=row["owner"],
                started_at=_parse_dt(row["started_at"]) or utc_now(),
                ended_at=_parse_dt(row["ended_at"]),
                metadata=json.loads(row["metadata_json"]),
            )
            for row in rows
        ]

    # ------------------------------------------------------------------
    # Tasks & Handoffs (with Duplicate-Assignment Dedup)
    # ------------------------------------------------------------------

    @_serialized_write
    def assign_task(
        self,
        *,
        goal_id: str,
        from_principal_id: str,
        to_principal_id: str,
        idempotency_key: str,
        title: str,
        payload: Optional[Dict[str, Any]] = None,
        parent_task_id: Optional[str] = None,
        channel: HandoffChannel | str = HandoffChannel.MCP,
        traceparent: Optional[str] = None,
        tracestate: Optional[str] = None,
        actor: SigningKey,
        _verified_principal_id: Optional[str] = None,
    ) -> Tuple[Task, Handoff, bool]:
        """Assign a task with duplicate-assignment dedup on (goal_id, to_principal_id, idempotency_key)."""
        principal, signer = self._authenticate_actor(actor, verb="assign a task")
        if _verified_principal_id is not None:
            from_principal_id = _verified_principal_id
        else:
            if from_principal_id and from_principal_id != principal.principal_id:
                raise AuthorizationError(
                    f"from_principal_id {from_principal_id!r} does not match authenticated principal "
                    f"{principal.principal_id!r}"
                )
            from_principal_id = principal.principal_id

        ch = HandoffChannel(channel)
        active_statuses = [s.value for s in self.policy.active_dedup_set()]
        placeholders = ",".join("?" for _ in active_statuses)

        existing = self.storage.conn.execute(
            f"""
            SELECT * FROM tasks
            WHERE goal_id = ? AND to_principal_id = ? AND idempotency_key = ?
              AND status IN ({placeholders})
            ORDER BY created_at DESC LIMIT 1
            """,
            (goal_id, to_principal_id, idempotency_key, *active_statuses),
        ).fetchone()

        if existing is not None:
            task = self._row_to_task(existing)
            tp = format_traceparent(task.trace_id, task.span_id)
            handoff = Handoff(
                handoff_id=_new_id("hof"),
                task_id=task.task_id,
                from_principal_id=from_principal_id,
                to_principal_id=to_principal_id,
                channel=ch,
                traceparent=tp,
                tracestate=tracestate,
                is_duplicate=True,
                duplicate_of_task_id=task.task_id,
            )
            self._insert_handoff(handoff)
            self.storage.append_event(
                event_id=_new_id("evt"),
                entity_type="handoff",
                entity_id=handoff.handoff_id,
                event_type="handoff.deduplicated",
                task_id=task.task_id,
                goal_id=goal_id,
                payload={
                    "from": from_principal_id,
                    "to": to_principal_id,
                    "idempotency_key": idempotency_key,
                    "duplicate_of_task_id": task.task_id,
                    "channel": ch.value,
                },
                signing_key=signer,
            )
            self.storage.conn.commit()
            return task, handoff, True

        # Resolve trace_id from traceparent or parent task, else create a new trace.
        trace_id: Optional[str] = None
        parsed = parse_traceparent(traceparent)
        if parsed:
            trace_id = parsed[0]
        if trace_id is None and parent_task_id:
            parent = self.get_task(parent_task_id)
            if parent is None:
                raise NotFoundError(f"Parent task not found: {parent_task_id}")
            trace_id = parent.trace_id
        if trace_id is None:
            trace_id = new_trace_id()
        span_id = new_span_id()
        tp = format_traceparent(trace_id, span_id)

        now = utc_now()
        task = Task(
            task_id=_new_id("tsk"),
            goal_id=goal_id,
            parent_task_id=parent_task_id,
            from_principal_id=from_principal_id,
            to_principal_id=to_principal_id,
            idempotency_key=idempotency_key,
            title=title,
            payload=payload or {},
            status=TaskStatus.ASSIGNED,
            trace_id=trace_id,
            span_id=span_id,
            created_at=now,
            updated_at=now,
        )
        self.storage.conn.execute(
            """
            INSERT INTO tasks (
                task_id, goal_id, parent_task_id, from_principal_id, to_principal_id,
                idempotency_key, title, payload_json, status, trace_id, span_id,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task.task_id,
                task.goal_id,
                task.parent_task_id,
                task.from_principal_id,
                task.to_principal_id,
                task.idempotency_key,
                task.title,
                json.dumps(task.payload, sort_keys=True, ensure_ascii=False),
                task.status.value,
                task.trace_id,
                task.span_id,
                task.created_at.isoformat(),
                task.updated_at.isoformat(),
            ),
        )
        handoff = Handoff(
            handoff_id=_new_id("hof"),
            task_id=task.task_id,
            from_principal_id=from_principal_id,
            to_principal_id=to_principal_id,
            channel=ch,
            traceparent=tp,
            tracestate=tracestate,
            is_duplicate=False,
            duplicate_of_task_id=None,
            created_at=now,
        )
        self._insert_handoff(handoff)
        tw = TaintEngine.for_write(
            principal,
            task_id=parent_task_id,
            goal_id=task.goal_id,
            input_ids=(),
            memory_refs=(),
            kind="task handoff",
            get_task=self.get_task,
            resolve_sources=self._resolve_taint_sources,
            require_task_for_agent=False,
            check_assignment=False,
        )
        provenance = self._record_handoff_provenance(
            task=task,
            handoff=handoff,
            parent_task_id=parent_task_id,
            tainted=tw.tainted,
            taint_source_ids=tw.taint_source_ids,
            signer=signer,
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="task",
            entity_id=task.task_id,
            event_type="task.assigned",
            task_id=task.task_id,
            goal_id=task.goal_id,
            payload={
                "handoff_id": handoff.handoff_id,
                "from": from_principal_id,
                "to": to_principal_id,
                "parent_task_id": parent_task_id,
                "idempotency_key": idempotency_key,
                "title": title,
                "traceparent": tp,
                "channel": ch.value,
                "tainted": tw.tainted,
                "taint_source_ids": tw.taint_source_ids,
                "taint_summary": tw.taint_summary,
                "provenance": provenance,
            },
            signing_key=signer,
        )
        if tw.tainted:
            self._mark_principal_tainted(
                to_principal_id,
                source_id=f"handoff:{task.task_id}",
                signer=signer,
                task_id=task.task_id,
                goal_id=task.goal_id,
            )
        self.storage.conn.commit()
        return task, handoff, False

    def _insert_handoff(self, handoff: Handoff) -> None:
        self.storage.conn.execute(
            """
            INSERT INTO handoffs (
                handoff_id, task_id, from_principal_id, to_principal_id,
                channel, traceparent, tracestate, is_duplicate,
                duplicate_of_task_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                handoff.handoff_id,
                handoff.task_id,
                handoff.from_principal_id,
                handoff.to_principal_id,
                handoff.channel.value,
                handoff.traceparent,
                handoff.tracestate,
                1 if handoff.is_duplicate else 0,
                handoff.duplicate_of_task_id,
                handoff.created_at.isoformat(),
            ),
        )

    def get_task(self, task_id: str) -> Optional[Task]:
        row = self.storage.conn.execute(
            "SELECT * FROM tasks WHERE task_id = ?", (task_id,)
        ).fetchone()
        return self._row_to_task(row) if row else None

    def list_tasks(self, *, goal_id: Optional[str] = None) -> List[Task]:
        if goal_id is not None:
            rows = self.storage.conn.execute(
                "SELECT * FROM tasks WHERE goal_id = ? ORDER BY created_at ASC",
                (goal_id,),
            ).fetchall()
        else:
            rows = self.storage.conn.execute(
                "SELECT * FROM tasks ORDER BY created_at ASC"
            ).fetchall()
        return [self._row_to_task(r) for r in rows]

    @_serialized_write
    def update_task_status(
        self,
        task_id: str,
        status: TaskStatus | str,
        note: str = "",
        *,
        actor: SigningKey,
    ) -> Task:
        principal, signer = self._authenticate_actor(actor, verb="update task status")
        task = TaintEngine.assert_agent_task_assignment(
            principal,
            task_id=task_id,
            get_task=self.get_task,
            kind="updating task status",
            require_task_for_agent=True,
        )
        assert task is not None
        new_status = TaskStatus(status)
        now = utc_now()
        self.storage.conn.execute(
            "UPDATE tasks SET status = ?, updated_at = ? WHERE task_id = ?",
            (new_status.value, now.isoformat(), task_id),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="task",
            entity_id=task_id,
            event_type=f"task.{new_status.value}",
            task_id=task_id,
            goal_id=task.goal_id,
            payload={"previous_status": task.status.value, "status": new_status.value, "note": note},
            signing_key=signer,
        )
        self.storage.conn.commit()
        return self.get_task(task_id)  # type: ignore[return-value]

    def list_handoffs(self, *, task_id: Optional[str] = None) -> List[Handoff]:
        if task_id is not None:
            rows = self.storage.conn.execute(
                "SELECT * FROM handoffs WHERE task_id = ? ORDER BY created_at ASC",
                (task_id,),
            ).fetchall()
        else:
            rows = self.storage.conn.execute(
                "SELECT * FROM handoffs ORDER BY created_at ASC"
            ).fetchall()
        return [
            Handoff(
                handoff_id=r["handoff_id"],
                task_id=r["task_id"],
                from_principal_id=r["from_principal_id"],
                to_principal_id=r["to_principal_id"],
                channel=HandoffChannel(r["channel"]),
                traceparent=r["traceparent"],
                tracestate=r["tracestate"],
                is_duplicate=bool(r["is_duplicate"]),
                duplicate_of_task_id=r["duplicate_of_task_id"],
                created_at=_parse_dt(r["created_at"]) or utc_now(),
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Side-Effect Ledger & Ed25519-Authenticated Permission/Approval Gate
    # ------------------------------------------------------------------

    def register_action_draft(
        self,
        *,
        task_id: str,
        action_type: ActionType | str,
        content: Any,
        actor: SigningKey,
        target: str = "",
        submit_for_approval: bool = False,
        action_label: Optional[str] = None,
        input_ids: Optional[List[str]] = None,
    ) -> Action:
        """Register an external side-effect action as a draft (or immediately awaiting_approval).

        created_by and created_by_kind are derived strictly from the authenticated Ed25519 actor.
        content_hash binds action_type, target, and content via canonical JSON.
        """
        action = self._register_action_draft_write(
            task_id=task_id,
            action_type=action_type,
            content=content,
            actor=actor,
            target=target,
            submit_for_approval=submit_for_approval,
            action_label=action_label,
            input_ids=input_ids,
        )
        if submit_for_approval:
            self._dispatch_approval_notifications(action)
        return action

    @_serialized_write
    def _register_action_draft_write(
        self,
        *,
        task_id: str,
        action_type: ActionType | str,
        content: Any,
        actor: SigningKey,
        target: str = "",
        submit_for_approval: bool = False,
        action_label: Optional[str] = None,
        input_ids: Optional[List[str]] = None,
    ) -> Action:
        principal, signer = self._authenticate_actor(actor, verb="register an action")
        observed_ids: List[str] = []
        existing_task = self.get_task(task_id) if task_id else None
        if existing_task is not None:
            observed_ids = self.observed_input_ids_for_value(
                existing_task.task_id,
                content,
                goal_id=existing_task.goal_id,
            )
        merged_input_ids = unique_preserve(list(input_ids or []) + observed_ids)
        tw = TaintEngine.for_write(
            principal,
            task_id=task_id,
            goal_id=None,
            input_ids=merged_input_ids,
            memory_refs=(),
            kind="registering an action draft",
            get_task=self.get_task,
            resolve_sources=self._resolve_taint_sources,
            require_task_for_agent=True,
        )
        task = tw.task
        assert task is not None
        atype = ActionType(action_type)
        content_hash = compute_action_hash(atype, target, content)
        taint_sources = tw.taint_source_ids
        is_tainted = tw.tainted
        now = utc_now()
        status = (
            ActionStatus.AWAITING_APPROVAL
            if submit_for_approval
            else ActionStatus.DRAFT
        )
        action = Action(
            action_id=_new_id("act"),
            task_id=task.task_id,
            goal_id=task.goal_id,
            action_type=atype,
            target=target,
            content=content,
            content_hash=content_hash,
            status=status,
            created_by=principal.principal_id,
            created_by_kind=principal.kind.value,
            action_label=action_label.strip() if action_label and action_label.strip() else None,
            tainted=is_tainted,
            taint_source_ids=taint_sources,
            created_at=now,
            updated_at=now,
        )
        self.storage.conn.execute(
            """
            INSERT INTO actions (
                action_id, task_id, goal_id, action_type, target,
                content_json, content_hash, status, created_by, created_by_kind, action_label,
                receipt_json, unapproved_execution, tainted, taint_source_ids_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?, ?, ?)
            """,
            (
                action.action_id,
                action.task_id,
                action.goal_id,
                action.action_type.value,
                action.target,
                (content_json_str := json.dumps(action.content, sort_keys=True, ensure_ascii=False)),
                action.content_hash,
                action.status.value,
                action.created_by,
                action.created_by_kind,
                action.action_label,
                1 if action.tainted else 0,
                json.dumps(action.taint_source_ids, ensure_ascii=False),
                action.created_at.isoformat(),
                action.updated_at.isoformat(),
            ),
        )
        provenance = self._record_action_provenance(
            action=action,
            observed_input_ids=observed_ids,
            signer=signer,
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="action",
            entity_id=action.action_id,
            event_type="action.draft_registered",
            task_id=action.task_id,
            goal_id=action.goal_id,
            payload={
                "action_type": action.action_type.value,
                "target": action.target,
                "content_hash": action.content_hash,
                "content_json_sha256": sha256_text(content_json_str),
                "created_by": action.created_by,
                "created_by_kind": action.created_by_kind,
                "action_label": action.action_label,
                "status": action.status.value,
                "tainted": action.tainted,
                "taint_source_ids": action.taint_source_ids,
                "provenance": provenance,
            },
            signing_key=signer,
        )
        if submit_for_approval:
            self.storage.append_event(
                event_id=_new_id("evt"),
                entity_type="action",
                entity_id=action.action_id,
                event_type="action.approval_requested",
                task_id=action.task_id,
                goal_id=action.goal_id,
                payload={"content_hash": action.content_hash},
                signing_key=signer,
            )
            self.storage.conn.execute(
                "UPDATE tasks SET status = ?, updated_at = ? WHERE task_id = ?",
                (TaskStatus.AWAITING_APPROVAL.value, now.isoformat(), task.task_id),
            )
        self.storage.conn.commit()
        return action

    @_serialized_write
    def update_action_draft(
        self,
        action_id: str,
        *,
        content: Any,
        actor: SigningKey,
        target: Optional[str] = None,
    ) -> Action:
        """Update an action's content/target. Any change invalidates prior approvals and resets to DRAFT."""
        principal, signer = self._authenticate_actor(actor, verb="update an action draft")
        action = self.get_action(action_id)
        if action is None:
            raise NotFoundError(f"Action not found: {action_id}")
        if principal.kind != PrincipalKind.HUMAN and principal.principal_id != action.created_by:
            raise AuthorizationError(
                f"Principal {principal.principal_id!r} cannot edit action {action_id!r} "
                f"created by {action.created_by!r}"
            )
        if action.status in {
            ActionStatus.EXECUTED,
            ActionStatus.CANCELLED,
            ActionStatus.FAILED,
        }:
            raise InvalidStateTransitionError(
                f"Cannot edit an action in terminal status {action.status.value!r}"
            )

        tw = TaintEngine.for_write(
            principal,
            task_id=action.task_id,
            goal_id=action.goal_id,
            input_ids=list(action.taint_source_ids),
            memory_refs=(),
            kind="updating an action draft",
            get_task=self.get_task,
            resolve_sources=self._resolve_taint_sources,
            require_task_for_agent=True,
            prior_tainted=action.tainted,
        )
        new_target = target if target is not None else action.target
        new_hash = compute_action_hash(action.action_type, new_target, content)
        now = utc_now()
        binding_changed = (new_hash != action.content_hash) or (new_target != action.target)
        new_status = ActionStatus.DRAFT if binding_changed else action.status
        if binding_changed:
            self.storage.conn.execute(
                "UPDATE approvals SET invalidated = 1 WHERE action_id = ?", (action_id,)
            )

        self.storage.conn.execute(
            """
            UPDATE actions
            SET content_json = ?, content_hash = ?, target = ?, status = ?, tainted = ?, taint_source_ids_json = ?, updated_at = ?
            WHERE action_id = ?
            """,
            (
                (new_content_json_str := json.dumps(content, sort_keys=True, ensure_ascii=False)),
                new_hash,
                new_target,
                new_status.value,
                1 if tw.tainted else 0,
                json.dumps(tw.taint_source_ids, ensure_ascii=False),
                now.isoformat(),
                action_id,
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="action",
            entity_id=action_id,
            event_type="action.content_updated",
            task_id=action.task_id,
            goal_id=action.goal_id,
            payload={
                "old_content_hash": action.content_hash,
                "new_content_hash": new_hash,
                "new_content_json_sha256": sha256_text(new_content_json_str),
                "old_target": action.target,
                "new_target": new_target,
                "approval_invalidated": binding_changed,
                "status": new_status.value,
                "tainted": tw.tainted,
                "taint_source_ids": tw.taint_source_ids,
                "taint_summary": tw.taint_summary,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return self.get_action(action_id)  # type: ignore[return-value]

    def request_approval(self, action_id: str, *, actor: SigningKey) -> Action:
        """Move a draft action into awaiting_approval."""
        before = self.get_action(action_id)
        already_pending = before is not None and before.status == ActionStatus.AWAITING_APPROVAL
        action = self._request_approval_write(action_id, actor=actor)
        if action.status == ActionStatus.AWAITING_APPROVAL and not already_pending:
            self._dispatch_approval_notifications(action)
        return action

    @_serialized_write
    def _request_approval_write(self, action_id: str, *, actor: SigningKey) -> Action:
        """Move a draft action into awaiting_approval."""
        _, signer = self._authenticate_actor(actor, verb="request approval")
        action = self.get_action(action_id)
        if action is None:
            raise NotFoundError(f"Action not found: {action_id}")
        if action.status == ActionStatus.AWAITING_APPROVAL:
            return action
        if action.status not in {ActionStatus.DRAFT, ActionStatus.REJECTED}:
            raise InvalidStateTransitionError(
                f"Cannot request approval for action in status {action.status.value}"
            )
        now = utc_now()
        self.storage.conn.execute(
            "UPDATE actions SET status = ?, updated_at = ? WHERE action_id = ?",
            (ActionStatus.AWAITING_APPROVAL.value, now.isoformat(), action_id),
        )
        self.storage.conn.execute(
            "UPDATE tasks SET status = ?, updated_at = ? WHERE task_id = ?",
            (TaskStatus.AWAITING_APPROVAL.value, now.isoformat(), action.task_id),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="action",
            entity_id=action_id,
            event_type="action.approval_requested",
            task_id=action.task_id,
            goal_id=action.goal_id,
            payload={"content_hash": action.content_hash},
            signing_key=signer,
        )
        self.storage.conn.commit()
        return self.get_action(action_id)  # type: ignore[return-value]

    @_serialized_write
    def cancel_action(self, action_id: str, *, actor: SigningKey, reason: str = "") -> Action:
        """Mark an action as cancelled (terminal; cannot subsequently be executed)."""
        principal, signer = self._authenticate_actor(actor, verb="cancel an action")
        action = self.get_action(action_id)
        if action is None:
            raise NotFoundError(f"Action not found: {action_id}")
        if principal.kind != PrincipalKind.HUMAN and principal.principal_id != action.created_by:
            raise AuthorizationError(
                f"Principal {principal.principal_id!r} cannot cancel action {action_id!r} "
                f"created by {action.created_by!r}"
            )
        if action.status == ActionStatus.EXECUTED:
            raise InvalidStateTransitionError("Cannot cancel an already executed action")
        now = utc_now()
        self.storage.conn.execute(
            "UPDATE actions SET status = ?, updated_at = ? WHERE action_id = ?",
            (ActionStatus.CANCELLED.value, now.isoformat(), action_id),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="action",
            entity_id=action_id,
            event_type="action.status_updated",
            task_id=action.task_id,
            goal_id=action.goal_id,
            payload={
                "status": ActionStatus.CANCELLED.value,
                "reason": reason,
                "updated_by": principal.principal_id,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return self.get_action(action_id)  # type: ignore[return-value]

    @_serialized_write
    def mark_action_failed(self, action_id: str, *, actor: SigningKey, reason: str = "") -> Action:
        """Mark an action as failed (terminal; cannot subsequently be executed)."""
        principal, signer = self._authenticate_actor(actor, verb="mark an action failed")
        action = self.get_action(action_id)
        if action is None:
            raise NotFoundError(f"Action not found: {action_id}")
        if principal.kind != PrincipalKind.HUMAN and principal.principal_id != action.created_by:
            raise AuthorizationError(
                f"Principal {principal.principal_id!r} cannot mark action {action_id!r} failed "
                f"(created by {action.created_by!r})"
            )
        if action.status == ActionStatus.EXECUTED:
            raise InvalidStateTransitionError("Cannot mark an already executed action as failed")
        now = utc_now()
        self.storage.conn.execute(
            "UPDATE actions SET status = ?, updated_at = ? WHERE action_id = ?",
            (ActionStatus.FAILED.value, now.isoformat(), action_id),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="action",
            entity_id=action_id,
            event_type="action.status_updated",
            task_id=action.task_id,
            goal_id=action.goal_id,
            payload={
                "status": ActionStatus.FAILED.value,
                "reason": reason,
                "updated_by": principal.principal_id,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return self.get_action(action_id)  # type: ignore[return-value]

    @_serialized_write
    def record_approval(
        self,
        *,
        action_id: str,
        actor: SigningKey,
        decision: ApprovalDecision | str,
        content_hash: Optional[str] = None,
        reason: str = "",
        expires_in_seconds: Optional[int] = None,
    ) -> Tuple[Approval, Action]:
        """Record a human-only approval or rejection bound to the action's binding hash.

        Requires:
        - Authenticated registered HUMAN principal (Ed25519 SigningKey).
        - Hash chain verification when policy.fail_closed_on_tamper is true (same halt as HumanOps).
        - Approver allowed by policy.allowed_approvers (if configured).
        - Action currently in AWAITING_APPROVAL status (prevents TOCTOU draft-edit races).
        - content_hash (if provided) matches action.content_hash (which covers action_type, target, content).
        """
        approver, signer = self._authenticate_actor(
            actor, require_human=True, verb="approve or reject actions"
        )
        self._assert_chain_writable("approve or reject actions")
        if not self.policy.is_approver_allowed(approver.principal_id):
            raise ApproverNotAllowedError(
                f"Approver {approver.principal_id!r} is not in policy.allowed_approvers"
            )

        action = self.get_action(action_id)
        if action is None:
            raise NotFoundError(f"Action not found: {action_id}")
        if action.status != ActionStatus.AWAITING_APPROVAL:
            raise InvalidStateTransitionError(
                f"Action {action_id} must be in 'awaiting_approval' status to record approval, "
                f"got {action.status.value!r}"
            )

        bound_hash = content_hash if content_hash is not None else action.content_hash
        if bound_hash != action.content_hash:
            raise ContentHashMismatchError(
                f"Approval content_hash {bound_hash!r} does not match current action hash {action.content_hash!r}"
            )

        if isinstance(expires_in_seconds, bool):
            raise ValueError("expires_in_seconds must be an integer, not bool")
        if expires_in_seconds is not None and expires_in_seconds < 1:
            raise ValueError("expires_in_seconds must be at least 1")
        dec = ApprovalDecision(decision)
        now = utc_now()
        ttl = (
            expires_in_seconds
            if expires_in_seconds is not None
            else self.policy.approval_ttl_seconds
        )
        expires_at = now + timedelta(seconds=ttl) if ttl is not None else None

        tainted_at_approval, _, _ = TaintEngine.for_action_eval(
            task_id=action.task_id,
            goal_id=action.goal_id,
            action_tainted=action.tainted,
            action_taint_source_ids=action.taint_source_ids,
            drafter_id=action.created_by,
            drafter_kind=action.created_by_kind,
            executor_id=None,
            executor_kind=None,
            resolve_sources=self._resolve_taint_sources,
        )
        approval = Approval(
            approval_id=_new_id("apr"),
            action_id=action.action_id,
            content_hash=bound_hash,
            approver_id=approver.principal_id,
            approver_kind=PrincipalKind.HUMAN,
            decision=dec,
            reason=reason,
            decided_at=now,
            expires_at=expires_at,
            tainted_at_approval=tainted_at_approval,
        )
        self.storage.conn.execute(
            """
            INSERT INTO approvals (
                approval_id, action_id, content_hash, approver_id,
                approver_kind, decision, reason, decided_at, expires_at, tainted_at_approval, invalidated
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (
                approval.approval_id,
                approval.action_id,
                approval.content_hash,
                approval.approver_id,
                approval.approver_kind.value,
                approval.decision.value,
                approval.reason,
                approval.decided_at.isoformat(),
                approval.expires_at.isoformat() if approval.expires_at else None,
                1 if tainted_at_approval else 0,
            ),
        )
        new_status = (
            ActionStatus.APPROVED
            if dec == ApprovalDecision.APPROVED
            else ActionStatus.REJECTED
        )
        self.storage.conn.execute(
            "UPDATE actions SET status = ?, updated_at = ? WHERE action_id = ?",
            (new_status.value, now.isoformat(), action.action_id),
        )
        provenance = self._record_approval_provenance(
            approval=approval, action=action, signer=signer
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="action",
            entity_id=action.action_id,
            event_type=f"action.{dec.value}",
            task_id=action.task_id,
            goal_id=action.goal_id,
            payload={
                "approval_id": approval.approval_id,
                "approver_id": approver.principal_id,
                "approver_kind": PrincipalKind.HUMAN.value,
                "decision": dec.value,
                "status": new_status.value,
                "content_hash": bound_hash,
                "reason": reason,
                "expires_at": approval.expires_at.isoformat() if approval.expires_at else None,
                "tainted": tainted_at_approval,
                "provenance": provenance,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        updated_action = self.get_action(action.action_id)
        return approval, updated_action  # type: ignore[return-value]

    def _find_matching_permission(
        self,
        agent_id: str,
        action: Action,
        now: datetime,
        *,
        permissions: Optional[List[Permission]] = None,
    ) -> Optional[Permission]:
        rows = (
            permissions
            if permissions is not None
            else self.list_permissions(agent_id=agent_id, include_inactive=False, now=now)
        )
        for perm in rows:
            if perm.agent_id != agent_id:
                continue
            if not perm.is_active(now):
                continue
            if perm.matches(
                action.action_type.value,
                action.action_label,
                action.target,
                tainted=action.tainted,
                amount_usd=extract_amount_usd(action.content),
            ):
                return perm
        return None

    @_serialized_write
    def grant_permission(
        self,
        *,
        agent_id: str,
        action: str,
        actor: SigningKey,
        target_pattern: Optional[str] = None,
        expires_in_seconds: Optional[int] = None,
        require_untainted: bool = False,
        max_amount_usd: Optional[float] = None,
    ) -> Permission:
        """Grant an agent a permission. Only an authenticated registered human may grant."""
        human, signer = self._authenticate_actor(
            actor, require_human=True, verb="grant permissions"
        )
        if not agent_id or not str(agent_id).strip():
            raise ValueError("agent_id must be a non-empty string")
        if not action or not str(action).strip():
            raise ValueError("permission action must be a non-empty string")
        agent = self.get_principal(agent_id)
        if agent is not None and agent.kind != PrincipalKind.AGENT:
            raise ValueError(
                f"Permissions are granted to agents, but {agent_id!r} is registered as {agent.kind.value!r}"
            )
        if isinstance(expires_in_seconds, bool):
            raise ValueError("expires_in_seconds must be an integer, not bool")
        if expires_in_seconds is not None and expires_in_seconds < 1:
            raise ValueError("expires_in_seconds must be at least 1")
        if isinstance(max_amount_usd, bool):
            raise ValueError("max_amount_usd must be a number, not bool")
        if max_amount_usd is not None:
            try:
                max_amount_usd = float(max_amount_usd)
            except (TypeError, ValueError) as exc:
                raise ValueError("max_amount_usd must be a number") from exc
            if max_amount_usd != max_amount_usd or max_amount_usd < 0:
                raise ValueError("max_amount_usd must be a non-negative number")

        now = utc_now()
        expires_at = (
            now + timedelta(seconds=expires_in_seconds)
            if expires_in_seconds is not None
            else None
        )
        clean_pattern = (
            target_pattern.strip()
            if target_pattern is not None and target_pattern.strip()
            else None
        )
        perm = Permission(
            permission_id=_new_id("prm"),
            agent_id=agent_id.strip(),
            action=action.strip(),
            target_pattern=clean_pattern,
            granted_by=human.principal_id,
            granted_at=now,
            expires_at=expires_at,
            require_untainted=bool(require_untainted),
            max_amount_usd=max_amount_usd,
        )
        self.storage.conn.execute(
            """
            INSERT INTO permissions (
                permission_id, agent_id, action, target_pattern,
                granted_by, granted_at, expires_at, revoked_at, revoked_by, require_untainted,
                max_amount_usd
            ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
            """,
            (
                perm.permission_id,
                perm.agent_id,
                perm.action,
                perm.target_pattern,
                perm.granted_by,
                perm.granted_at.isoformat(),
                perm.expires_at.isoformat() if perm.expires_at else None,
                1 if perm.require_untainted else 0,
                perm.max_amount_usd,
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="permission",
            entity_id=perm.permission_id,
            event_type="permission.granted",
            task_id=None,
            goal_id=None,
            payload={
                "agent_id": perm.agent_id,
                "action": perm.action,
                "target_pattern": perm.target_pattern,
                "granted_by": perm.granted_by,
                "granted_at": perm.granted_at.isoformat(),
                "expires_at": perm.expires_at.isoformat() if perm.expires_at else None,
                "require_untainted": perm.require_untainted,
                "max_amount_usd": perm.max_amount_usd,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return perm

    @_serialized_write
    def revoke_permission(
        self,
        permission_id: str,
        *,
        actor: SigningKey,
    ) -> Permission:
        """Revoke an existing permission. Only an authenticated registered human may revoke."""
        human, signer = self._authenticate_actor(
            actor, require_human=True, verb="revoke permissions"
        )
        perm = self.get_permission(permission_id)
        if perm is None:
            raise NotFoundError(f"Permission not found: {permission_id}")
        if perm.revoked_at is not None:
            return perm
        now = utc_now()
        self.storage.conn.execute(
            "UPDATE permissions SET revoked_at = ?, revoked_by = ? WHERE permission_id = ?",
            (now.isoformat(), human.principal_id, permission_id),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="permission",
            entity_id=permission_id,
            event_type="permission.revoked",
            task_id=None,
            goal_id=None,
            payload={
                "agent_id": perm.agent_id,
                "action": perm.action,
                "revoked_by": human.principal_id,
                "revoked_at": now.isoformat(),
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return self.get_permission(permission_id)  # type: ignore[return-value]

    @_serialized_write
    def record_permission_template_applied(
        self,
        *,
        actor: SigningKey,
        agent_id: str,
        template_id: str,
        granted_permission_ids: List[str],
        revoked_permission_ids: List[str],
        replace: bool,
        diff: Dict[str, Any],
    ) -> str:
        """Append the audited permission.template_applied event. Human only."""
        human, signer = self._authenticate_actor(
            actor, require_human=True, verb="apply permission templates"
        )
        event_id = _new_id("evt")
        self.storage.append_event(
            event_id=event_id,
            entity_type="permission",
            entity_id=agent_id,
            event_type="permission.template_applied",
            task_id=None,
            goal_id=None,
            payload={
                "agent_id": agent_id,
                "template_id": template_id,
                "applied_by": human.principal_id,
                "replace": bool(replace),
                "granted_permission_ids": list(granted_permission_ids),
                "revoked_permission_ids": list(revoked_permission_ids),
                "to_grant": diff.get("to_grant") or [],
                "to_revoke": diff.get("to_revoke") or [],
                "already_present": diff.get("already_present") or [],
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return event_id

    def get_permission(self, permission_id: str) -> Optional[Permission]:
        row = self.storage.conn.execute(
            "SELECT * FROM permissions WHERE permission_id = ?", (permission_id,)
        ).fetchone()
        return self._row_to_permission(row) if row else None

    def list_permissions(
        self,
        *,
        agent_id: Optional[str] = None,
        include_inactive: bool = True,
        now: Optional[datetime] = None,
    ) -> List[Permission]:
        if agent_id is not None:
            rows = self.storage.conn.execute(
                "SELECT * FROM permissions WHERE agent_id = ? ORDER BY granted_at ASC",
                (agent_id,),
            ).fetchall()
        else:
            rows = self.storage.conn.execute(
                "SELECT * FROM permissions ORDER BY granted_at ASC"
            ).fetchall()
        perms = [self._row_to_permission(r) for r in rows]
        if include_inactive:
            return perms
        ref = now or utc_now()
        return [p for p in perms if p.is_active(ref)]

    @staticmethod
    def _row_to_permission(r: Any) -> Permission:
        return Permission(
            permission_id=r["permission_id"],
            agent_id=r["agent_id"],
            action=r["action"],
            target_pattern=r["target_pattern"],
            granted_by=r["granted_by"],
            granted_at=_parse_dt(r["granted_at"]) or utc_now(),
            expires_at=_parse_dt(r["expires_at"]),
            revoked_at=_parse_dt(r["revoked_at"]),
            revoked_by=r["revoked_by"],
            require_untainted=bool(r["require_untainted"]) if "require_untainted" in r.keys() else False,
            max_amount_usd=(
                float(r["max_amount_usd"])
                if "max_amount_usd" in r.keys() and r["max_amount_usd"] is not None
                else None
            ),
        )

    def _find_policy_auto_approve(self, action: Action) -> Optional[Dict[str, Any]]:
        """Return the latest signed policy auto-approve for this action hash, if any."""
        latest: Optional[Dict[str, Any]] = None
        rows = self.storage.conn.execute(
            """
            SELECT event_id, actor_id, payload_json
            FROM events
            WHERE event_type = 'policy.auto_approved' AND entity_id = ?
            ORDER BY seq ASC
            """,
            (action.action_id,),
        ).fetchall()
        for row in rows:
            try:
                payload = json.loads(row["payload_json"] or "{}")
            except (TypeError, ValueError):
                continue
            if payload.get("content_hash") != action.content_hash:
                continue
            latest = {
                "event_id": row["event_id"],
                "actor_id": row["actor_id"],
                "content_hash": payload.get("content_hash"),
                "tool_key": payload.get("tool_key"),
            }
        return latest

    def _find_valid_approval(self, action: Action, now: datetime) -> Optional[Approval]:
        approvals = self.list_approvals(action_id=action.action_id)
        for ap in reversed(approvals):
            if ap.invalidated:
                continue
            if ap.content_hash != action.content_hash:
                continue
            if ap.approver_kind != PrincipalKind.HUMAN:
                continue
            if ap.decision == ApprovalDecision.REJECTED:
                return None
            if ap.decision == ApprovalDecision.APPROVED:
                if ap.expires_at is not None and ap.expires_at <= now:
                    return None
                return ap
        return None

    def evaluate_action_gate(
        self,
        action: Action,
        *,
        actor_id: str,
        actor_kind: str,
        now: datetime,
        policy: Optional[Any] = None,
        permissions: Optional[List[Permission]] = None,
    ) -> Dict[str, Any]:
        """Single live gate evaluation path used by both execute_action() and replay_counterfactual().

        ``policy`` and ``permissions`` are optional read-only overrides for dry-run.
        They never replace ``self.policy`` or the live permission table.
        """
        active_policy = self.policy if policy is None else policy
        effective_tainted, effective_taint_sources, taint_summary = TaintEngine.for_action_eval(
            task_id=action.task_id,
            goal_id=action.goal_id,
            action_tainted=action.tainted,
            action_taint_source_ids=action.taint_source_ids,
            drafter_id=action.created_by,
            drafter_kind=action.created_by_kind,
            executor_id=actor_id,
            executor_kind=actor_kind,
            resolve_sources=self._resolve_taint_sources,
        )
        eval_action = action.model_copy(
            update={"tainted": effective_tainted, "taint_source_ids": effective_taint_sources}
        )
        agent_actor = active_policy.requires_approval(actor_kind)
        permission = (
            self._find_matching_permission(
                actor_id, eval_action, now, permissions=permissions
            )
            if agent_actor
            else None
        )
        blocked_by_taint = False
        if agent_actor and permission is None and effective_tainted:
            clean_probe = eval_action.model_copy(update={"tainted": False})
            if (
                self._find_matching_permission(
                    actor_id, clean_probe, now, permissions=permissions
                )
                is not None
            ):
                blocked_by_taint = True
        needs_approval = agent_actor and permission is None
        valid_approval = self._find_valid_approval(eval_action, now) if needs_approval else None
        approval_invalidated_by_taint = False
        invalidated_approval = None
        if valid_approval is not None and effective_tainted != valid_approval.tainted_at_approval:
            approval_invalidated_by_taint = True
            invalidated_approval = valid_approval
            valid_approval = None
        policy_auto = (
            self._find_policy_auto_approve(eval_action) if needs_approval and valid_approval is None else None
        )
        # Tainted actions always escalate to a human; policy auto-approve cannot bypass taint.
        if policy_auto is not None and effective_tainted:
            policy_auto = None
        unapproved = needs_approval and valid_approval is None and policy_auto is None
        if not agent_actor:
            gate_decision = "not_gated_non_agent_actor"
        elif permission is not None:
            gate_decision = "allowed_by_permission"
        elif valid_approval is not None:
            gate_decision = "allowed_by_human_approval"
        elif policy_auto is not None:
            gate_decision = "allowed_by_policy_auto_approve"
        elif approval_invalidated_by_taint:
            gate_decision = "approval_invalidated_by_taint"
        else:
            gate_decision = "outside_permissions"
        return {
            "action": eval_action,
            "effective_tainted": effective_tainted,
            "effective_taint_sources": effective_taint_sources,
            "taint_summary": taint_summary,
            "agent_actor": agent_actor,
            "permission": permission,
            "blocked_by_taint": blocked_by_taint,
            "valid_approval": valid_approval,
            "invalidated_approval": invalidated_approval,
            "approval_invalidated_by_taint": approval_invalidated_by_taint,
            "unapproved": unapproved,
            "gate_decision": gate_decision,
            "policy_auto_approve": policy_auto,
        }

    @_serialized_write
    def execute_action(
        self,
        action_id: str,
        *,
        actor: SigningKey,
        receipt: Optional[Dict[str, Any]] = None,
        credential_refs: Optional[List[str]] = None,
    ) -> Action:
        """Gate-check and record execution of an action by an authenticated principal.

        - Terminal actions (executed, rejected, cancelled, failed) are unconditionally rejected.
        - executed_by and actor_kind come strictly from the authenticated Ed25519 actor.
        - Agent actions inside human-granted permissions pass and are recorded; outside permissions
          require a valid human approval in block mode (or are flagged unapproved_execution=True
          in record_only mode).
        - Humans and CI/automation are never blocked, but always recorded with their signature.
        """
        principal, signer = self._authenticate_actor(actor, verb="execute an action")
        chain_ok, _event_count, chain_err = self.verify_chain()
        if not chain_ok:
            self.storage.append_event(
                event_id=_new_id("evt"),
                entity_type="action",
                entity_id=action_id,
                event_type="ledger.tamper_detected",
                task_id=None,
                goal_id=None,
                payload={
                    "action_id": action_id,
                    "actor_id": principal.principal_id,
                    "actor_kind": principal.kind.value,
                    "verification_error": chain_err,
                    "fail_closed": self.policy.fail_closed_on_tamper,
                },
                signing_key=signer,
            )
            self.storage.conn.commit()
            if self.policy.fail_closed_on_tamper or getattr(
                self, "require_anchored_checkpoint", False
            ):
                raise LedgerIntegrityError(
                    f"Execution halted (fail-closed): ledger tamper detected — {chain_err}"
                )
        action = self.get_action(action_id)
        if action is None:
            raise NotFoundError(f"Action not found: {action_id}")
        if action.status in {
            ActionStatus.EXECUTED,
            ActionStatus.REJECTED,
            ActionStatus.CANCELLED,
            ActionStatus.FAILED,
        }:
            raise InvalidStateTransitionError(
                f"Cannot execute action {action.action_id} in terminal status {action.status.value!r}"
            )

        if compute_action_hash(action.action_type, action.target, action.content) != action.content_hash:
            raise LedgerIntegrityError(
                f"Action {action.action_id} content_json does not match its signed content_hash"
            )

        now = utc_now()
        actor_id = principal.principal_id
        actor_kind = principal.kind.value
        # HIGH-1: Compute taint at execution time from the draft's explicit sources plus
        # all untrusted inputs and tainted memory events currently in task + ancestor scope.
        gate = self.evaluate_action_gate(
            action, actor_id=actor_id, actor_kind=actor_kind, now=now
        )
        action = gate["action"]
        effective_tainted = gate["effective_tainted"]
        effective_taint_sources = gate["effective_taint_sources"]
        permission = gate["permission"]
        valid_approval = gate["valid_approval"]
        policy_auto = gate.get("policy_auto_approve")
        unapproved = gate["unapproved"]
        gate_decision = gate["gate_decision"]
        if gate["approval_invalidated_by_taint"] and gate["invalidated_approval"] is not None:
            inv_apr = gate["invalidated_approval"]
            self.storage.conn.execute(
                "UPDATE approvals SET invalidated = 1 WHERE action_id = ?",
                (action.action_id,),
            )
            self.storage.conn.execute(
                "UPDATE actions SET status = ?, updated_at = ? WHERE action_id = ?",
                (ActionStatus.AWAITING_APPROVAL.value, now.isoformat(), action.action_id),
            )
            self.storage.append_event(
                event_id=_new_id("evt"),
                entity_type="action",
                entity_id=action.action_id,
                event_type="action.approval_invalidated_by_taint",
                task_id=action.task_id,
                goal_id=action.goal_id,
                payload={
                    "approval_id": inv_apr.approval_id,
                    "tainted_at_approval": inv_apr.tainted_at_approval,
                    "tainted_at_execution": effective_tainted,
                    "taint_source_ids": effective_taint_sources,
                    "status": ActionStatus.AWAITING_APPROVAL.value,
                },
                signing_key=signer,
            )
            action = action.model_copy(update={"status": ActionStatus.AWAITING_APPROVAL})

        if self.policy.is_shadow() and gate["agent_actor"]:
            would_block = bool(unapproved and self.policy.gate_mode == GateMode.BLOCK)
            self.storage.append_event(
                event_id=_new_id("evt"),
                entity_type="action",
                entity_id=action.action_id,
                event_type="policy.shadow_decision",
                task_id=action.task_id,
                goal_id=action.goal_id,
                payload={
                    "action_type": action.action_type.value,
                    "content_hash": action.content_hash,
                    "executed_by": actor_id,
                    "actor_id": actor_id,
                    "actor_kind": actor_kind,
                    "action_label": action.action_label,
                    "target": action.target,
                    "gate_decision": gate_decision,
                    "gate_mode": self.policy.gate_mode.value,
                    "policy_mode": self.policy.mode.value,
                    "would_block": would_block,
                    "would_need_approval": bool(unapproved),
                    "unapproved": unapproved,
                    "tainted": action.tainted,
                },
                signing_key=signer,
            )

        if unapproved and self.policy.blocks_unapproved():
            self.storage.append_event(
                event_id=_new_id("evt"),
                entity_type="action",
                entity_id=action.action_id,
                event_type="action.execution_blocked",
                task_id=action.task_id,
                goal_id=action.goal_id,
                payload={
                    "action_type": action.action_type.value,
                    "content_hash": action.content_hash,
                    "current_status": action.status.value,
                    "executed_by": actor_id,
                    "actor_id": actor_id,
                    "actor_kind": actor_kind,
                    "action_label": action.action_label,
                    "target": action.target,
                    "gate_decision": gate_decision,
                    "gate_mode": self.policy.gate_mode.value,
                    "tainted": action.tainted,
                    "taint_source_ids": action.taint_source_ids,
                },
                signing_key=signer,
            )
            self.storage.conn.commit()
            raise ApprovalRequiredError(
                f"Action {action.action_id} ({action.action_type.value}) requires a valid human "
                f"approval matching content_hash {action.content_hash} before execution"
            )

        receipt_payload = {**(receipt or {}), "executed_by": actor_id}
        receipt_json_str = json.dumps(receipt_payload, sort_keys=True, ensure_ascii=False)
        self.storage.conn.execute(
            """
            UPDATE actions
            SET status = ?, receipt_json = ?, unapproved_execution = ?, tainted = ?, taint_source_ids_json = ?, updated_at = ?
            WHERE action_id = ?
            """,
            (
                ActionStatus.EXECUTED.value,
                receipt_json_str,
                1 if unapproved else 0,
                1 if action.tainted else 0,
                json.dumps(action.taint_source_ids, ensure_ascii=False),
                now.isoformat(),
                action.action_id,
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="action",
            entity_id=action.action_id,
            event_type="action.executed",
            task_id=action.task_id,
            goal_id=action.goal_id,
            payload={
                "content_hash": action.content_hash,
                "approval_id": valid_approval.approval_id if valid_approval else None,
                "approver_id": (
                    valid_approval.approver_id
                    if valid_approval
                    else (policy_auto or {}).get("actor_id")
                ),
                "unapproved_execution": unapproved,
                "actor_id": actor_id,
                "actor_kind": actor_kind,
                "created_by_kind": action.created_by_kind,
                "permission_id": permission.permission_id if permission else None,
                "gate_decision": gate_decision,
                "receipt_json_sha256": sha256_text(receipt_json_str) if receipt_json_str is not None else None,
                "gate_mode": self.policy.gate_mode.value,
                "receipt": receipt_payload,
                "tainted": action.tainted,
                "taint_source_ids": action.taint_source_ids,
            },
            signing_key=signer,
        )
        if credential_refs:
            for ref in credential_refs:
                self._insert_credential_use(
                    credential_ref=ref,
                    principal_id=principal.principal_id,
                    signer=signer,
                    action_id=action.action_id,
                    task_id=action.task_id,
                    goal_id=action.goal_id,
                    scope=action.action_type.value,
                    permission_id=permission.permission_id if permission else None,
                    metadata={},
                )
        self.storage.conn.commit()
        return self.get_action(action.action_id)  # type: ignore[return-value]

    def get_action(self, action_id: str) -> Optional[Action]:
        row = self.storage.conn.execute(
            "SELECT * FROM actions WHERE action_id = ?", (action_id,)
        ).fetchone()
        return self._row_to_action(row) if row else None

    def list_actions(
        self,
        *,
        task_id: Optional[str] = None,
        goal_id: Optional[str] = None,
        status: Optional[ActionStatus | str] = None,
    ) -> List[Action]:
        clauses: List[str] = []
        params: List[Any] = []
        if task_id is not None:
            clauses.append("task_id = ?")
            params.append(task_id)
        if goal_id is not None:
            clauses.append("goal_id = ?")
            params.append(goal_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(ActionStatus(status).value)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.storage.conn.execute(
            f"SELECT * FROM actions {where} ORDER BY created_at ASC", params
        ).fetchall()
        return [self._row_to_action(r) for r in rows]

    def list_pending_approvals(self, *, goal_id: Optional[str] = None) -> List[Action]:
        return self.list_actions(
            goal_id=goal_id, status=ActionStatus.AWAITING_APPROVAL
        )

    def list_approvals(self, *, action_id: Optional[str] = None) -> List[Approval]:
        if action_id is not None:
            rows = self.storage.conn.execute(
                "SELECT * FROM approvals WHERE action_id = ? ORDER BY decided_at ASC",
                (action_id,),
            ).fetchall()
        else:
            rows = self.storage.conn.execute(
                "SELECT * FROM approvals ORDER BY decided_at ASC"
            ).fetchall()
        return [
            Approval(
                approval_id=r["approval_id"],
                action_id=r["action_id"],
                content_hash=r["content_hash"],
                approver_id=r["approver_id"],
                approver_kind=PrincipalKind(r["approver_kind"]),
                decision=ApprovalDecision(r["decision"]),
                reason=r["reason"],
                decided_at=_parse_dt(r["decided_at"]) or utc_now(),
                expires_at=_parse_dt(r["expires_at"]),
                tainted_at_approval=bool(r["tainted_at_approval"]) if "tainted_at_approval" in r.keys() else False,
                invalidated=bool(r["invalidated"]),
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Jev Decision References
    # ------------------------------------------------------------------

    @_serialized_write
    def attach_decision_ref(
        self,
        *,
        task_id: str,
        choice: str,
        confidence: float,
        actor: SigningKey,
        source: str = "jev",
        alternatives_summary: Optional[List[str]] = None,
        model_version: str = "",
        raw_ref: Optional[Dict[str, Any]] = None,
    ) -> DecisionRef:
        principal, signer = self._authenticate_actor(actor, verb="attach a decision reference")
        task = TaintEngine.assert_agent_task_assignment(
            principal,
            task_id=task_id,
            get_task=self.get_task,
            kind="attaching a decision reference",
            require_task_for_agent=True,
        )
        if task is None:
            raise NotFoundError(f"Task not found: {task_id}")
        dec = DecisionRef(
            decision_id=_new_id("dec"),
            task_id=task_id,
            source=source,
            choice=choice,
            confidence=confidence,
            alternatives_summary=alternatives_summary or [],
            model_version=model_version,
            raw_ref=raw_ref or {},
        )
        self.storage.conn.execute(
            """
            INSERT INTO decisions (
                decision_id, task_id, source, choice, confidence,
                alternatives_json, model_version, raw_ref_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                dec.decision_id,
                dec.task_id,
                dec.source,
                dec.choice,
                dec.confidence,
                json.dumps(dec.alternatives_summary, ensure_ascii=False),
                dec.model_version,
                json.dumps(dec.raw_ref, sort_keys=True, ensure_ascii=False),
                dec.created_at.isoformat(),
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="decision",
            entity_id=dec.decision_id,
            event_type="decision.attached",
            task_id=task_id,
            goal_id=task.goal_id,
            payload={
                "source": dec.source,
                "choice": dec.choice,
                "confidence": dec.confidence,
                "model_version": dec.model_version,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return dec

    def import_jev_decision(
        self, *, task_id: str, classification: Dict[str, Any], actor: SigningKey
    ) -> DecisionRef:
        """Import a Jev ClassificationResult dict and attach it as a DecisionRef."""
        if not isinstance(classification, dict):
            raise ValueError("Jev classification must be a JSON object")
        intent = str(classification.get("inquiry_intent", "unknown"))
        worth = classification.get("worth_follow_up")
        choice = f"{intent}:follow_up={worth}" if worth is not None else intent
        confidence = _coerce_float(classification.get("overall_confidence", 0.0), "overall_confidence")
        if confidence is None or not (0.0 <= confidence <= 1.0):
            raise ValueError("Jev overall_confidence must be between 0.0 and 1.0")
        reason_codes = classification.get("reason_codes", [])
        if reason_codes is None:
            reason_codes = []
        if not isinstance(reason_codes, list):
            raise ValueError("Jev reason_codes must be a list")
        reasons = [str(r) for r in reason_codes]
        model_version = str(classification.get("model_version", ""))
        engine_name = str(classification.get("engine_name", "jev"))
        return self.attach_decision_ref(
            task_id=task_id,
            source=engine_name or "jev",
            choice=choice,
            confidence=confidence,
            alternatives_summary=reasons,
            model_version=model_version,
            raw_ref=classification,
            actor=actor,
        )

    def list_decisions(self, *, task_id: Optional[str] = None) -> List[DecisionRef]:
        if task_id is not None:
            rows = self.storage.conn.execute(
                "SELECT * FROM decisions WHERE task_id = ? ORDER BY created_at ASC",
                (task_id,),
            ).fetchall()
        else:
            rows = self.storage.conn.execute(
                "SELECT * FROM decisions ORDER BY created_at ASC"
            ).fetchall()
        return [
            DecisionRef(
                decision_id=r["decision_id"],
                task_id=r["task_id"],
                source=r["source"],
                choice=r["choice"],
                confidence=float(r["confidence"]),
                alternatives_summary=json.loads(r["alternatives_json"]),
                model_version=r["model_version"],
                raw_ref=json.loads(r["raw_ref_json"]),
                created_at=_parse_dt(r["created_at"]) or utc_now(),
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # BoxRouter Execution Record Import
    # ------------------------------------------------------------------

    @_serialized_write
    def import_boxrouter_execution(
        self, *, task_id: str, record: Dict[str, Any], actor: SigningKey
    ) -> ExecutionRecord:
        """Import a BoxRouter TaskRecord, SandboxRecord, or AuditEvent dict and link it to a task."""
        principal, signer = self._authenticate_actor(actor, verb="import a BoxRouter execution")
        task = TaintEngine.assert_agent_task_assignment(
            principal,
            task_id=task_id,
            get_task=self.get_task,
            kind="importing a BoxRouter execution",
            require_task_for_agent=True,
        )
        if task is None:
            raise NotFoundError(f"Task not found: {task_id}")
        if not isinstance(record, dict):
            raise ValueError("BoxRouter record must be a JSON object")
        if record.get("route_decision") is not None and not isinstance(record.get("route_decision"), dict):
            raise ValueError("BoxRouter record.route_decision must be an object")
        if record.get("metadata") is not None and not isinstance(record.get("metadata"), dict):
            raise ValueError("BoxRouter record.metadata must be an object")

        provider_id = str(
            record.get("provider_id")
            or (record.get("route_decision") or {}).get("selected_provider")
            or ""
        )
        sandbox_id = record.get("sandbox_id") or record.get("provider_sandbox_id")
        job_id = record.get("job_id")
        network_policy_version = str(record.get("network_policy_version", "default"))
        status = str(record.get("status") or record.get("state") or record.get("action") or "unknown")
        exit_code = record.get("exit_code")
        failure_cat = str(record.get("failure_category") or "").lower()
        action_str = str(record.get("action") or "").lower()
        metadata = record.get("metadata") or {}
        egress_blocked = bool(
            record.get("egress_blocked")
            or metadata.get("egress_blocked")
            or "egress" in failure_cat
            or "ssrf" in failure_cat
            or "egress_blocked" in action_str
        )
        est_cost = record.get("estimated_cost_usd")
        if est_cost is None:
            est_cost = record.get("reserved_cost_usd")
        meas_cost = record.get("measured_cost_usd")
        if meas_cost is None:
            meas_cost = record.get("actual_cost_usd")

        started_at = _parse_import_dt(
            record.get("started_at") or record.get("created_at") or record.get("timestamp"), "started_at"
        )
        finished_at = _parse_import_dt(
            record.get("finished_at") or record.get("terminated_at") or record.get("updated_at"), "finished_at"
        )

        ex = ExecutionRecord(
            execution_id=_new_id("exec"),
            task_id=task_id,
            source="boxrouter",
            provider_id=provider_id,
            sandbox_id=str(sandbox_id) if sandbox_id is not None else None,
            job_id=str(job_id) if job_id is not None else None,
            network_policy_version=network_policy_version,
            egress_blocked=egress_blocked,
            status=status,
            exit_code=_coerce_int(exit_code, "exit_code"),
            estimated_cost_usd=_coerce_float(est_cost, "estimated_cost_usd"),
            measured_cost_usd=_coerce_float(meas_cost, "measured_cost_usd"),
            started_at=started_at,
            finished_at=finished_at,
            raw_record=record,
        )
        self.storage.conn.execute(
            """
            INSERT INTO executions (
                execution_id, task_id, source, provider_id, sandbox_id, job_id,
                network_policy_version, egress_blocked, status, exit_code,
                estimated_cost_usd, measured_cost_usd, started_at, finished_at,
                raw_record_json, imported_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ex.execution_id,
                ex.task_id,
                ex.source,
                ex.provider_id,
                ex.sandbox_id,
                ex.job_id,
                ex.network_policy_version,
                1 if ex.egress_blocked else 0,
                ex.status,
                ex.exit_code,
                ex.estimated_cost_usd,
                ex.measured_cost_usd,
                ex.started_at.isoformat() if ex.started_at else None,
                ex.finished_at.isoformat() if ex.finished_at else None,
                json.dumps(ex.raw_record, sort_keys=True, ensure_ascii=False),
                ex.imported_at.isoformat(),
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="execution",
            entity_id=ex.execution_id,
            event_type="execution.imported",
            task_id=task_id,
            goal_id=task.goal_id,
            payload={
                "source": "boxrouter",
                "provider_id": ex.provider_id,
                "sandbox_id": ex.sandbox_id,
                "egress_blocked": ex.egress_blocked,
                "status": ex.status,
                "exit_code": ex.exit_code,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return ex

    def list_executions(self, *, task_id: Optional[str] = None) -> List[ExecutionRecord]:
        if task_id is not None:
            rows = self.storage.conn.execute(
                "SELECT * FROM executions WHERE task_id = ? ORDER BY imported_at ASC",
                (task_id,),
            ).fetchall()
        else:
            rows = self.storage.conn.execute(
                "SELECT * FROM executions ORDER BY imported_at ASC"
            ).fetchall()
        return [
            ExecutionRecord(
                execution_id=r["execution_id"],
                task_id=r["task_id"],
                source=r["source"],
                provider_id=r["provider_id"],
                sandbox_id=r["sandbox_id"],
                job_id=r["job_id"],
                network_policy_version=r["network_policy_version"],
                egress_blocked=bool(r["egress_blocked"]),
                status=r["status"],
                exit_code=r["exit_code"],
                estimated_cost_usd=r["estimated_cost_usd"],
                measured_cost_usd=r["measured_cost_usd"],
                started_at=_parse_dt(r["started_at"]),
                finished_at=_parse_dt(r["finished_at"]),
                raw_record=json.loads(r["raw_record_json"]),
                imported_at=_parse_dt(r["imported_at"]) or utc_now(),
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Outcome Labels (including Jev-compatible label feedback)
    # ------------------------------------------------------------------

    @_serialized_write
    def record_outcome(
        self,
        *,
        outcome_type: str,
        actor: SigningKey,
        action_id: Optional[str] = None,
        task_id: Optional[str] = None,
        source: str = "human",
        labels: Optional[Dict[str, Any]] = None,
        consented: bool = False,
        occurred_at: Optional[datetime] = None,
    ) -> Outcome:
        principal, signer = self._authenticate_actor(actor, verb="record an outcome")
        if action_id is None and task_id is None:
            raise ValueError("Either action_id or task_id must be provided")

        resolved_task_id = task_id
        goal_id: Optional[str] = None
        if action_id is not None:
            action = self.get_action(action_id)
            if action is None:
                raise NotFoundError(f"Action not found: {action_id}")
            if task_id is not None and task_id != action.task_id:
                raise ValueError(
                    f"task_id {task_id!r} does not match action {action_id!r} task {action.task_id!r}"
                )
            resolved_task_id = resolved_task_id or action.task_id
            goal_id = action.goal_id
        elif resolved_task_id is not None:
            task = self.get_task(resolved_task_id)
            if task is None:
                raise NotFoundError(f"Task not found: {resolved_task_id}")
            goal_id = task.goal_id

        TaintEngine.assert_agent_task_assignment(
            principal,
            task_id=resolved_task_id,
            get_task=self.get_task,
            kind="recording an outcome",
            require_task_for_agent=True,
        )
        out = Outcome(
            outcome_id=_new_id("out"),
            action_id=action_id,
            task_id=resolved_task_id,
            outcome_type=outcome_type,
            source=source,
            labels=labels or {},
            consented=consented,
            occurred_at=occurred_at or utc_now(),
        )
        self.storage.conn.execute(
            """
            INSERT INTO outcomes (
                outcome_id, action_id, task_id, outcome_type, source,
                labels_json, consented, occurred_at, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                out.outcome_id,
                out.action_id,
                out.task_id,
                out.outcome_type,
                out.source,
                json.dumps(out.labels, sort_keys=True, ensure_ascii=False),
                1 if out.consented else 0,
                out.occurred_at.isoformat(),
                out.recorded_at.isoformat(),
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="outcome",
            entity_id=out.outcome_id,
            event_type="outcome.recorded",
            task_id=resolved_task_id,
            goal_id=goal_id,
            payload={
                "action_id": action_id,
                "outcome_type": outcome_type,
                "source": source,
                "consented": consented,
                "labels": out.labels,
            },
            occurred_at=out.occurred_at,
            signing_key=signer,
        )
        self.storage.conn.commit()
        return out

    def import_jev_labels(
        self,
        *,
        export_payload: Dict[str, Any],
        actor: SigningKey,
        task_id: Optional[str] = None,
        action_id: Optional[str] = None,
        consented: bool = False,
    ) -> List[Outcome]:
        """Import a Jev 'jev-app-human-review-labels-v1' export payload as Outcome records."""
        if not isinstance(export_payload, dict):
            raise ValueError("Jev labels export must be a JSON object")
        records = export_payload.get("records", [])
        if records is None:
            records = []
        if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
            raise ValueError("Jev labels export.records must be a list of objects")
        source = str(export_payload.get("label_source", "jev_human_review"))
        outcomes: List[Outcome] = []
        for rec in records:
            reviewed_at = _parse_import_dt(rec.get("reviewed_at"), "reviewed_at")
            outcomes.append(
                self.record_outcome(
                    outcome_type=str(rec.get("last_action") or "human_review"),
                    action_id=action_id,
                    task_id=task_id,
                    source=source,
                    labels={
                        "inquiry_id": rec.get("inquiry_id"),
                        "human_labels": rec.get("human_labels", {}),
                        "human_corrections": rec.get("human_corrections", {}),
                        "mismatched_fields": rec.get("mismatched_fields", []),
                        "reviewer_name": rec.get("reviewer_name"),
                    },
                    actor=actor,
                    consented=consented,
                    occurred_at=reviewed_at,
                )
            )
        return outcomes

    def list_outcomes(
        self,
        *,
        action_id: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> List[Outcome]:
        if action_id is not None:
            rows = self.storage.conn.execute(
                "SELECT * FROM outcomes WHERE action_id = ? ORDER BY recorded_at ASC",
                (action_id,),
            ).fetchall()
        elif task_id is not None:
            rows = self.storage.conn.execute(
                "SELECT * FROM outcomes WHERE task_id = ? ORDER BY recorded_at ASC",
                (task_id,),
            ).fetchall()
        else:
            rows = self.storage.conn.execute(
                "SELECT * FROM outcomes ORDER BY recorded_at ASC"
            ).fetchall()
        return [
            Outcome(
                outcome_id=r["outcome_id"],
                action_id=r["action_id"],
                task_id=r["task_id"],
                outcome_type=r["outcome_type"],
                source=r["source"],
                labels=json.loads(r["labels_json"]),
                consented=bool(r["consented"]),
                occurred_at=_parse_dt(r["occurred_at"]) or utc_now(),
                recorded_at=_parse_dt(r["recorded_at"]) or utc_now(),
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Causal Chain, Reports, Integrity & OTel Export
    # ------------------------------------------------------------------

    def get_causal_chain(
        self,
        *,
        task_id: Optional[str] = None,
        action_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Trace the full causal chain for a task or action from root ancestor through descendants."""
        if action_id is not None and task_id is None:
            act = self.get_action(action_id)
            if act is None:
                raise NotFoundError(f"Action not found: {action_id}")
            task_id = act.task_id
        if task_id is None:
            raise ValueError("Provide either task_id or action_id")

        current = self.get_task(task_id)
        if current is None:
            raise NotFoundError(f"Task not found: {task_id}")

        # Walk up to root task
        root = current
        seen = {root.task_id}
        while root.parent_task_id and root.parent_task_id not in seen:
            parent = self.get_task(root.parent_task_id)
            if parent is None:
                break
            root = parent
            seen.add(root.task_id)

        # BFS down from root to collect all tasks in the causal tree
        ordered_tasks: List[Task] = []
        queue: List[Task] = [root]
        visited = {root.task_id}
        while queue:
            node = queue.pop(0)
            ordered_tasks.append(node)
            children = self.storage.conn.execute(
                "SELECT * FROM tasks WHERE parent_task_id = ? ORDER BY created_at ASC",
                (node.task_id,),
            ).fetchall()
            for child_row in children:
                child = self._row_to_task(child_row)
                if child.task_id not in visited:
                    visited.add(child.task_id)
                    queue.append(child)

        handoffs: List[Dict[str, Any]] = []
        actions: List[Dict[str, Any]] = []
        approvals: List[Dict[str, Any]] = []
        decisions: List[Dict[str, Any]] = []
        executions: List[Dict[str, Any]] = []
        outcomes: List[Dict[str, Any]] = []

        for t in ordered_tasks:
            handoffs.extend(h.model_dump(mode="json") for h in self.list_handoffs(task_id=t.task_id))
            decisions.extend(d.model_dump(mode="json") for d in self.list_decisions(task_id=t.task_id))
            executions.extend(e.model_dump(mode="json") for e in self.list_executions(task_id=t.task_id))
            outcomes.extend(o.model_dump(mode="json") for o in self.list_outcomes(task_id=t.task_id))
            for a in self.list_actions(task_id=t.task_id):
                actions.append(a.model_dump(mode="json"))
                approvals.extend(
                    ap.model_dump(mode="json") for ap in self.list_approvals(action_id=a.action_id)
                )

        return {
            "root_task_id": root.task_id,
            "trace_id": root.trace_id,
            "goal_id": root.goal_id,
            "tasks": [t.model_dump(mode="json") for t in ordered_tasks],
            "handoffs": handoffs,
            "actions": actions,
            "approvals": approvals,
            "decisions": decisions,
            "executions": executions,
            "outcomes": outcomes,
        }

    def get_summary(self, *, goal_id: Optional[str] = None) -> Dict[str, Any]:
        """Return a structured run-ledger summary distinguishing draft/awaiting/approved/executed/rejected."""
        tasks = self.list_tasks(goal_id=goal_id)
        task_ids = {t.task_id for t in tasks}
        actions = self.list_actions(goal_id=goal_id)
        handoffs = [
            h for h in self.list_handoffs() if goal_id is None or h.task_id in task_ids
        ]

        counts = {s.value: 0 for s in ActionStatus}
        unapproved_executions = 0
        approvers_by_action: Dict[str, Optional[str]] = {}
        for act in actions:
            counts[act.status.value] += 1
            if act.unapproved_execution:
                unapproved_executions += 1
            aps = self.list_approvals(action_id=act.action_id)
            approvers_by_action[act.action_id] = (
                aps[-1].approver_id if aps else None
            )

        chain_ok, event_count, chain_error = self.verify_chain()
        return {
            "goal_id": goal_id,
            "gate_mode": self.policy.gate_mode.value,
            "tasks_total": len(tasks),
            "handoffs_total": len(handoffs),
            "duplicate_handoffs_prevented": sum(1 for h in handoffs if h.is_duplicate),
            "actions_by_status": counts,
            "unapproved_executions": unapproved_executions,
            "approvers_by_action": approvers_by_action,
            "chain_verified": chain_ok,
            "events_total": event_count,
            "chain_error": chain_error,
        }

    def list_events(self, *, task_id: Optional[str] = None) -> List[LedgerEvent]:
        if task_id is not None:
            rows = self.storage.conn.execute(
                "SELECT * FROM events WHERE task_id = ? ORDER BY seq ASC", (task_id,)
            ).fetchall()
        else:
            rows = self.storage.conn.execute(
                "SELECT * FROM events ORDER BY seq ASC"
            ).fetchall()
        return [
            LedgerEvent(
                event_id=r["event_id"],
                seq=int(r["seq"]),
                entity_type=r["entity_type"],
                entity_id=r["entity_id"],
                event_type=r["event_type"],
                task_id=r["task_id"],
                goal_id=r["goal_id"],
                payload=json.loads(r["payload_json"]),
                occurred_at=_parse_dt(r["occurred_at"]) or utc_now(),
                recorded_at=_parse_dt(r["recorded_at"]) or utc_now(),
                prev_hash=r["prev_hash"],
                event_hash=r["event_hash"],
                actor_id=r["actor_id"],
                key_id=r["key_id"],
                signature=r["signature"],
            )
            for r in rows
        ]

    def create_checkpoint(self, *, actor: SigningKey) -> Checkpoint:
        """Create a signed head checkpoint (head_seq, event_count, head_hash) for external anchoring.

        With a timestamp client attached, an RFC 3161 token is requested between
        signing and storing. No ledger lock is held during that request, and when
        a required token cannot be obtained nothing is stored.
        """
        client = self.timestamp_client
        if client is None:
            return self._create_checkpoint(actor=actor)
        signed = self._prepare_checkpoint(actor=actor)
        timestamp = client.stamp(
            "checkpoint", checkpoint_timestamp_digest(signed.model_dump(mode="json"))
        )
        batch = None
        if getattr(client, "event_batches", False):
            batch = self._stamp_event_batch(client, last_seq=signed.event_count)
        return self._create_checkpoint(actor=actor, signed=signed, timestamp=timestamp, event_batch=batch)

    def _stamp_event_batch(self, client: Any, *, last_seq: int) -> Optional[Dict[str, Any]]:
        """Timestamp events after the last stored batch, through ``last_seq``.

        Returns None when there is nothing new, or when timestamping is optional
        and the TSA did not return a token. Raises when timestamping is required
        and the batch token cannot be obtained.
        """
        stored = self.storage.list_event_batches()
        first_seq = (int(stored[-1]["last_seq"]) + 1) if stored else 1
        if last_seq < first_seq:
            return None
        rows = self.storage.conn.execute(
            "SELECT seq, event_hash FROM events WHERE seq >= ? AND seq <= ? ORDER BY seq ASC",
            (first_seq, last_seq),
        ).fetchall()
        events = [{"seq": int(row["seq"]), "event_hash": row["event_hash"]} for row in rows]
        draft = build_event_batch(events, first_seq=first_seq, last_seq=last_seq)
        timestamp = client.stamp("event_batch", draft["merkle_root"])
        if timestamp is None:
            return None
        draft["independent_timestamp"] = timestamp
        return draft

    def checkpoint_record(self, checkpoint: Checkpoint) -> Dict[str, Any]:
        """Checkpoint JSON with its RFC 3161 token, as audit packages and ``--anchor`` read it.

        ``independent_timestamp`` is null when timestamping is configured but no
        token was obtained, and absent when it is off.
        """
        record = checkpoint.model_dump(mode="json")
        timestamp = self.storage.list_checkpoint_timestamps().get(checkpoint.checkpoint_id)
        if timestamp is not None or self.timestamp_client is not None:
            record["independent_timestamp"] = timestamp
        return record

    @_serialized_write
    def _prepare_checkpoint(self, *, actor: SigningKey) -> Checkpoint:
        signed = self._sign_checkpoint(actor)
        self.storage.conn.commit()
        return signed

    def _sign_checkpoint(self, actor: SigningKey) -> Checkpoint:
        human, signer = self._authenticate_actor(
            actor, require_human=True, verb="create a ledger checkpoint"
        )
        head_seq, event_count, head_hash = self.storage.get_head()
        now_iso = utc_now().isoformat()
        cp_id = _new_id("chk")
        unsigned = Checkpoint(
            checkpoint_id=cp_id,
            head_seq=head_seq,
            event_count=event_count,
            head_hash=head_hash,
            created_at=now_iso,
            signer_id=human.principal_id,
            key_id=signer.key_id,
            signature="",
        )
        sig = signer.sign_bytes(canonical_json_bytes(unsigned.signing_payload()))
        return unsigned.model_copy(update={"signature": sig})

    @_serialized_write
    def _create_checkpoint(
        self,
        *,
        actor: SigningKey,
        signed: Optional[Checkpoint] = None,
        timestamp: Optional[Dict[str, Any]] = None,
        event_batch: Optional[Dict[str, Any]] = None,
    ) -> Checkpoint:
        cp = signed or self._sign_checkpoint(actor)
        self.storage.save_checkpoint(cp)
        if timestamp is not None:
            self.storage.save_checkpoint_timestamp(cp.checkpoint_id, timestamp)
        if event_batch is not None:
            self.storage.save_event_batch(
                "batch_" + str(event_batch["first_seq"]) + "_" + str(event_batch["last_seq"]),
                int(event_batch["last_seq"]),
                event_batch,
            )
        self.storage.conn.commit()
        try:
            self._publish_checkpoint_anchor(cp, timestamp)
            if self.storage.conn.in_transaction:
                self.storage.conn.commit()
            else:
                self.storage.conn.commit()
        except Exception as exc:
            if getattr(self, "require_anchored_checkpoint", False):
                raise LedgerIntegrityError(
                    "Checkpoint was stored locally but external anchor publish failed closed: "
                    + str(exc)
                ) from exc
            raise
        return cp

    def list_checkpoints(self) -> List[Checkpoint]:
        return self.storage.list_checkpoints()

    @_serialized_write
    def append_console_audit_event(
        self,
        *,
        event_type: str,
        entity_id: str,
        payload: Dict[str, Any],
        actor: SigningKey,
    ) -> None:
        """Append a signed human console/user-audit event to the hash chain."""
        if event_type not in CONSOLE_AUDIT_EVENT_TYPES:
            raise ValueError(f"Unsupported console audit event type: {event_type!r}")
        if self.integrity_checks_required():
            ok, _count, reason = self.verify_chain()
            if not ok:
                raise LedgerIntegrityError(
                    "ledger verification failed; operations are blocked until the ledger is restored (fail closed): "
                    + str(reason)
                )
        _, signer = self._authenticate_actor(actor, require_human=True, verb="record a console audit event")
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="user",
            entity_id=entity_id,
            event_type=event_type,
            task_id=None,
            goal_id=None,
            payload=payload,
            signing_key=signer,
        )
        self.storage.conn.commit()

    def verify_chain(
        self,
        *,
        anchor_checkpoint: Optional[Checkpoint] = None,
    ) -> Tuple[bool, int, Optional[str]]:
        resolved, public_keys, source, resolve_err = self._resolve_anchor(anchor_checkpoint)
        if resolve_err:
            _ok, count, _err = self.storage.verify_chain()
            return False, count, resolve_err
        ok, count, err = self.storage.verify_chain(
            anchor_checkpoint=resolved,
            anchor_public_keys=public_keys,
            anchor_source=source if resolved is not None else "stored",
        )
        if not ok:
            return ok, count, err
        if anchor_checkpoint is None:
            extra_err = self._verify_all_published_anchors(skip=resolved)
            if extra_err:
                return False, count, extra_err
        return True, count, None

    def _published_anchor_records(self) -> List[Any]:
        backend = getattr(self, "anchor_backend", None)
        if backend is None:
            return []
        list_records = getattr(backend, "list_records", None)
        if callable(list_records):
            return list(list_records())
        latest = backend.latest()
        return [latest] if latest is not None else []

    def _verify_all_published_anchors(self, *, skip: Optional[Checkpoint]) -> Optional[str]:
        records = self._published_anchor_records()
        if not records:
            return None
        snapshot = getattr(self.storage, "_verify_snapshot", None) or {}
        seq_to_hash = snapshot.get("seq_to_hash") or {}
        replayed = snapshot.get("replayed_principals") or {}
        event_count = int(snapshot.get("count") or 0)
        skip_id = skip.checkpoint_id if skip is not None else None
        for record in records:
            checkpoint = record.checkpoint
            if skip_id and checkpoint.checkpoint_id == skip_id:
                continue
            err = self.storage._verify_single_checkpoint(
                checkpoint,
                replayed_principals=replayed,
                seq_to_hash=seq_to_hash,
                event_count=event_count,
                source="anchored",
                anchor_public_keys=list(record.public_keys),
            )
            if err:
                return err
        return None

    def verify_chain_report(
        self,
        *,
        anchor_checkpoint: Optional[Checkpoint] = None,
    ) -> Dict[str, Any]:
        from flowtroupe.anchoring import timestamp_notes
        from flowtroupe.storage import classify_verify_failure

        ok, count, err = self.verify_chain(anchor_checkpoint=anchor_checkpoint)
        code = "ok" if ok else classify_verify_failure(err)
        tokens, finding = self._check_stored_timestamps(trust_ledger=ok)
        if ok and finding is not None:
            ok, err, code = False, finding.message, finding.code
        return {
            "ok": ok,
            "event_count": count,
            "error": err,
            "code": code,
            "timestamps": {**timestamp_notes(), **summarize_timestamps(tokens, count)},
        }

    def _check_stored_timestamps(
        self, *, trust_ledger: bool
    ) -> Tuple[List[Dict[str, Any]], Optional[Finding]]:
        """Check stored RFC 3161 tokens against the configured TSA certificates.

        Tokens are left unchecked when no TSA is configured, or when the ledger
        itself failed: a genuine token says nothing about events that changed.
        """
        stored = self.storage.list_checkpoint_timestamps()
        if not stored:
            return [], None
        findings: List[Finding] = []
        anchors = None
        if trust_ledger and self.timestamp_client is not None:
            try:
                anchors = self.timestamp_client.trust_anchors()
            except (OSError, ValueError) as exc:
                code = getattr(exc, "code", "timestamp_untrusted")
                findings.append(Finding(code, "stored timestamps could not be checked: " + str(exc)))
        claims = [
            (
                {
                    "subject": "checkpoint",
                    "source": "ledger",
                    "checkpoint_id": cp.checkpoint_id,
                    "event_count": cp.event_count,
                },
                checkpoint_timestamp_digest(cp.model_dump(mode="json")),
                stored.get(cp.checkpoint_id),
            )
            for cp in self.list_checkpoints()
        ]
        crls = None
        require_revocation = False
        if anchors is not None and self.timestamp_client is not None:
            try:
                crls = self.timestamp_client.revocation_crls()
            except (OSError, ValueError) as exc:
                findings.append(
                    Finding("timestamp_revocation_unknown", "stored timestamps could not be checked: " + str(exc))
                )
                crls = None
                anchors = None
            else:
                require_revocation = crls is not None
        tokens = check_timestamps(
            claims,
            anchors,
            findings,
            crls=crls,
            require_revocation_check=require_revocation,
        )
        return tokens, findings[0] if findings else None

    def export_otel(
        self,
        *,
        goal_id: Optional[str] = None,
        task_id: Optional[str] = None,
        service_name: str = "flowtroupe",
        include_faults: bool = True,
        include_raw: bool = False,
    ) -> Dict[str, Any]:
        return export_otlp_json(
            self,
            goal_id=goal_id,
            task_id=task_id,
            service_name=service_name,
            include_faults=include_faults,
            include_raw=include_raw,
        )

    def push_otel(
        self,
        endpoint: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        allowed_endpoints: Optional[List[str]] = None,
        timeout_seconds: float = 10.0,
        max_retries: int = 3,
        backoff_seconds: float = 0.5,
        goal_id: Optional[str] = None,
        task_id: Optional[str] = None,
        service_name: str = "flowtroupe",
        include_faults: bool = True,
    ) -> Dict[str, Any]:
        return push_otlp_http(
            self,
            endpoint,
            headers=headers,
            allowed_endpoints=allowed_endpoints,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            backoff_seconds=backoff_seconds,
            goal_id=goal_id,
            task_id=task_id,
            service_name=service_name,
            include_faults=include_faults,
        )

    # ------------------------------------------------------------------
    # Coordination-Fault Detectors
    # ------------------------------------------------------------------

    def detect_faults(
        self,
        *,
        goal_id: Optional[str] = None,
        stale_threshold_seconds: int = 3600,
        approval_wait_threshold_seconds: int = 1800,
        now: Optional[datetime] = None,
    ) -> List[FaultFinding]:
        return _detect_faults(
            self,
            goal_id=goal_id,
            stale_threshold_seconds=stale_threshold_seconds,
            approval_wait_threshold_seconds=approval_wait_threshold_seconds,
            now=now,
        )

    # ------------------------------------------------------------------
    # Per-Goal Cost / Usage Rollups & Budgets
    # ------------------------------------------------------------------

    @_serialized_write
    def record_cost(
        self,
        *,
        task_id: str,
        cost_usd: float,
        actor: SigningKey,
        principal_id: Optional[str] = None,
        category: CostCategory | str = CostCategory.LLM_TOKENS,
        input_tokens: int = 0,
        output_tokens: int = 0,
        source: str = "agent",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> CostEntry:
        """Record a cost; agents must belong to the task and can attribute costs only to themselves."""
        principal, signer = self._authenticate_actor(actor, verb="record cost")
        self._assert_chain_writable("Recording cost")
        if not math.isfinite(float(cost_usd)) or float(cost_usd) < 0:
            raise ValueError("cost_usd must be a finite number >= 0")
        if int(input_tokens) < 0 or int(output_tokens) < 0:
            raise ValueError("token counts must be >= 0")
        eff_principal_id = self._attributed_principal_id(
            principal,
            principal_id,
            agent_message="Agent principals may only record costs attributed to their authenticated principal",
            other_message="Only a human principal may attribute costs to another principal",
        )
        task = TaintEngine.assert_agent_task_assignment(
            principal,
            task_id=task_id,
            get_task=self.get_task,
            kind="recording cost",
            require_task_for_agent=True,
        )
        if task is None:
            raise NotFoundError(f"Task not found: {task_id}")
        entry = CostEntry(
            cost_id=_new_id("cost"),
            task_id=task.task_id,
            goal_id=task.goal_id,
            principal_id=eff_principal_id,
            category=CostCategory(category),
            input_tokens=int(input_tokens),
            output_tokens=int(output_tokens),
            cost_usd=float(cost_usd),
            source=source,
            metadata=metadata or {},
        )
        self.storage.conn.execute(
            """
            INSERT INTO usage_costs (
                cost_id, task_id, goal_id, principal_id, category,
                input_tokens, output_tokens, cost_usd, source, metadata_json, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry.cost_id,
                entry.task_id,
                entry.goal_id,
                entry.principal_id,
                entry.category.value,
                entry.input_tokens,
                entry.output_tokens,
                entry.cost_usd,
                entry.source,
                json.dumps(entry.metadata, sort_keys=True, ensure_ascii=False),
                entry.recorded_at.isoformat(),
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="cost",
            entity_id=entry.cost_id,
            event_type="cost.recorded",
            task_id=entry.task_id,
            goal_id=entry.goal_id,
            payload={
                "principal_id": entry.principal_id,
                "category": entry.category.value,
                "input_tokens": entry.input_tokens,
                "output_tokens": entry.output_tokens,
                "cost_usd": entry.cost_usd,
                "source": entry.source,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return entry

    def list_costs(
        self,
        *,
        goal_id: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> List[CostEntry]:
        clauses: List[str] = []
        params: List[Any] = []
        if goal_id is not None:
            clauses.append("goal_id = ?")
            params.append(goal_id)
        if task_id is not None:
            clauses.append("task_id = ?")
            params.append(task_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.storage.conn.execute(
            f"SELECT * FROM usage_costs {where} ORDER BY recorded_at ASC", params
        ).fetchall()
        return [
            CostEntry(
                cost_id=r["cost_id"],
                task_id=r["task_id"],
                goal_id=r["goal_id"],
                principal_id=r["principal_id"],
                category=CostCategory(r["category"]),
                input_tokens=int(r["input_tokens"]),
                output_tokens=int(r["output_tokens"]),
                cost_usd=float(r["cost_usd"]),
                source=r["source"],
                metadata=json.loads(r["metadata_json"]),
                recorded_at=_parse_dt(r["recorded_at"]) or utc_now(),
            )
            for r in rows
        ]

    @_serialized_write
    def record_step_metrics(
        self,
        *,
        task_id: str,
        actor: SigningKey,
        step_name: str = "",
        duration_ms: Optional[int] = None,
        input_tokens: Optional[int] = None,
        output_tokens: Optional[int] = None,
        cost_usd: Optional[float] = None,
        model: Optional[str] = None,
        source: str = "adapter",
        metadata: Optional[Dict[str, Any]] = None,
        principal_id: Optional[str] = None,
        metrics_config: Optional[MetricsConfig] = None,
    ) -> StepMetrics:
        """Record duration/token/cost for one step. Omitted fields stay unknown (NULL)."""
        principal, signer = self._authenticate_actor(actor, verb="record step metrics")
        self._assert_chain_writable("Recording step metrics")
        if duration_ms is not None and int(duration_ms) < 0:
            raise ValueError("duration_ms must be >= 0")
        if input_tokens is not None and int(input_tokens) < 0:
            raise ValueError("input_tokens must be >= 0")
        if output_tokens is not None and int(output_tokens) < 0:
            raise ValueError("output_tokens must be >= 0")
        if cost_usd is not None and (not math.isfinite(float(cost_usd)) or float(cost_usd) < 0):
            raise ValueError("cost_usd must be a finite number >= 0")
        eff_principal_id = self._attributed_principal_id(
            principal,
            principal_id,
            agent_message="Agent principals may only record metrics attributed to their authenticated principal",
            other_message="Only a human principal may attribute metrics to another principal",
        )
        task = TaintEngine.assert_agent_task_assignment(
            principal,
            task_id=task_id,
            get_task=self.get_task,
            kind="recording step metrics",
            require_task_for_agent=True,
        )
        if task is None:
            raise NotFoundError(f"Task not found: {task_id}")
        cfg = metrics_config if metrics_config is not None else load_metrics_config()
        resolved_cost = None if cost_usd is None else float(cost_usd)
        if resolved_cost is None:
            resolved_cost = estimate_cost_usd(
                model=model,
                input_tokens=None if input_tokens is None else int(input_tokens),
                output_tokens=None if output_tokens is None else int(output_tokens),
                config=cfg,
            )
        entry = StepMetrics(
            metrics_id=_new_id("met"),
            task_id=task.task_id,
            goal_id=task.goal_id,
            principal_id=eff_principal_id,
            step_name=str(step_name or ""),
            duration_ms=None if duration_ms is None else int(duration_ms),
            input_tokens=None if input_tokens is None else int(input_tokens),
            output_tokens=None if output_tokens is None else int(output_tokens),
            cost_usd=resolved_cost,
            model=None if not model else str(model),
            source=source,
            metadata=metadata or {},
            recorded_at=utc_now(),
        )
        self.storage.conn.execute(
            """
            INSERT INTO step_metrics (
                metrics_id, task_id, goal_id, principal_id, step_name,
                duration_ms, input_tokens, output_tokens, cost_usd, model,
                source, metadata_json, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry.metrics_id,
                entry.task_id,
                entry.goal_id,
                entry.principal_id,
                entry.step_name,
                entry.duration_ms,
                entry.input_tokens,
                entry.output_tokens,
                entry.cost_usd,
                entry.model,
                entry.source,
                json.dumps(entry.metadata, sort_keys=True, ensure_ascii=False),
                entry.recorded_at.isoformat(),
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="metrics",
            entity_id=entry.metrics_id,
            event_type="metrics.recorded",
            task_id=entry.task_id,
            goal_id=entry.goal_id,
            payload={
                "principal_id": entry.principal_id,
                "step_name": entry.step_name,
                "duration_ms": entry.duration_ms,
                "input_tokens": entry.input_tokens,
                "output_tokens": entry.output_tokens,
                "cost_usd": entry.cost_usd,
                "model": entry.model,
                "source": entry.source,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return entry

    def list_step_metrics(
        self,
        *,
        goal_id: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> List[StepMetrics]:
        clauses: List[str] = []
        params: List[Any] = []
        if goal_id is not None:
            clauses.append("goal_id = ?")
            params.append(goal_id)
        if task_id is not None:
            clauses.append("task_id = ?")
            params.append(task_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.storage.conn.execute(
            f"SELECT * FROM step_metrics {where} ORDER BY recorded_at ASC", params
        ).fetchall()
        return [
            StepMetrics(
                metrics_id=r["metrics_id"],
                task_id=r["task_id"],
                goal_id=r["goal_id"],
                principal_id=r["principal_id"],
                step_name=r["step_name"] or "",
                duration_ms=None if r["duration_ms"] is None else int(r["duration_ms"]),
                input_tokens=None if r["input_tokens"] is None else int(r["input_tokens"]),
                output_tokens=None if r["output_tokens"] is None else int(r["output_tokens"]),
                cost_usd=None if r["cost_usd"] is None else float(r["cost_usd"]),
                model=r["model"],
                source=r["source"],
                metadata=json.loads(r["metadata_json"]),
                recorded_at=_parse_dt(r["recorded_at"]) or utc_now(),
            )
            for r in rows
        ]

    @_serialized_write
    def set_goal_budget(
        self,
        *,
        goal_id: str,
        max_cost_usd: float,
        actor: SigningKey,
        warn_ratio: float = 0.8,
        max_tokens: Optional[int] = None,
    ) -> GoalBudget:
        _, signer = self._authenticate_actor(actor, require_human=True, verb="set goal budget")
        budget = GoalBudget(
            goal_id=goal_id,
            max_cost_usd=float(max_cost_usd),
            warn_ratio=float(warn_ratio),
            max_tokens=max_tokens,
        )
        self.storage.conn.execute(
            """
            INSERT INTO goal_budgets (goal_id, max_cost_usd, warn_ratio, max_tokens, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(goal_id) DO UPDATE SET
                max_cost_usd=excluded.max_cost_usd,
                warn_ratio=excluded.warn_ratio,
                max_tokens=excluded.max_tokens,
                updated_at=excluded.updated_at
            """,
            (
                budget.goal_id,
                budget.max_cost_usd,
                budget.warn_ratio,
                budget.max_tokens,
                budget.updated_at.isoformat(),
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="budget",
            entity_id=budget.goal_id,
            event_type="budget.updated",
            task_id=None,
            goal_id=budget.goal_id,
            payload={
                "max_cost_usd": budget.max_cost_usd,
                "warn_ratio": budget.warn_ratio,
                "max_tokens": budget.max_tokens,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return budget

    def get_goal_budget(self, goal_id: str) -> Optional[GoalBudget]:
        row = self.storage.conn.execute(
            "SELECT * FROM goal_budgets WHERE goal_id = ?", (goal_id,)
        ).fetchone()
        if not row:
            return None
        return GoalBudget(
            goal_id=row["goal_id"],
            max_cost_usd=float(row["max_cost_usd"]),
            warn_ratio=float(row["warn_ratio"]),
            max_tokens=row["max_tokens"],
            updated_at=_parse_dt(row["updated_at"]) or utc_now(),
        )

    def get_cost_rollup(self, *, goal_id: Optional[str] = None) -> Dict[str, Any]:
        """Roll up token/compute/sandbox costs (including BoxRouter executions) by goal and principal."""
        tasks = self.list_tasks(goal_id=goal_id)
        task_map = {t.task_id: t for t in tasks}
        entries = self.list_costs(goal_id=goal_id)

        by_goal: Dict[str, Dict[str, Any]] = {}
        by_principal: Dict[str, Dict[str, Any]] = {}
        by_category: Dict[str, float] = {}
        total_cost = 0.0
        total_in = 0
        total_out = 0

        def _add(g_id: str, p_id: str, cat: str, usd: float, in_tok: int, out_tok: int) -> None:
            nonlocal total_cost, total_in, total_out
            total_cost += usd
            total_in += in_tok
            total_out += out_tok
            g = by_goal.setdefault(
                g_id, {"cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0, "sandbox_cost_usd": 0.0}
            )
            g["cost_usd"] = round(g["cost_usd"] + usd, 6)
            g["input_tokens"] += in_tok
            g["output_tokens"] += out_tok
            if cat == CostCategory.SANDBOX.value:
                g["sandbox_cost_usd"] = round(g["sandbox_cost_usd"] + usd, 6)

            p = by_principal.setdefault(
                p_id, {"cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0}
            )
            p["cost_usd"] = round(p["cost_usd"] + usd, 6)
            p["input_tokens"] += in_tok
            p["output_tokens"] += out_tok

            by_category[cat] = round(by_category.get(cat, 0.0) + usd, 6)

        for e in entries:
            _add(e.goal_id, e.principal_id, e.category.value, e.cost_usd, e.input_tokens, e.output_tokens)

        # Include BoxRouter execution costs automatically (prefer measured over estimated)
        for ex in self.list_executions():
            task = task_map.get(ex.task_id)
            if task is None:
                continue
            ex_cost = (
                ex.measured_cost_usd
                if ex.measured_cost_usd is not None
                else (ex.estimated_cost_usd or 0.0)
            )
            if ex_cost > 0.0:
                _add(task.goal_id, task.to_principal_id, CostCategory.SANDBOX.value, float(ex_cost), 0, 0)

        # Evaluate budgets
        alerts: List[Dict[str, Any]] = []
        budget_goals = [goal_id] if goal_id else sorted(by_goal.keys())
        for g_id in budget_goals:
            if not g_id:
                continue
            b = self.get_goal_budget(g_id)
            if b is None:
                continue
            stats = by_goal.get(g_id, {"cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0})
            ratio = stats["cost_usd"] / b.max_cost_usd if b.max_cost_usd > 0 else 0.0
            if ratio >= 1.0:
                alerts.append(
                    BudgetAlert(
                        goal_id=g_id,
                        level="exceeded",
                        metric="cost_usd",
                        current_value=round(stats["cost_usd"], 6),
                        limit_value=b.max_cost_usd,
                        ratio=round(ratio, 4),
                        message=f"Goal {g_id} exceeded USD budget: ${stats['cost_usd']:.4f} / ${b.max_cost_usd:.4f}",
                    ).model_dump(mode="json")
                )
            elif ratio >= b.warn_ratio:
                alerts.append(
                    BudgetAlert(
                        goal_id=g_id,
                        level="warning",
                        metric="cost_usd",
                        current_value=round(stats["cost_usd"], 6),
                        limit_value=b.max_cost_usd,
                        ratio=round(ratio, 4),
                        message=f"Goal {g_id} reached {ratio*100:.1f}% of USD budget: ${stats['cost_usd']:.4f} / ${b.max_cost_usd:.4f}",
                    ).model_dump(mode="json")
                )
            if b.max_tokens is not None:
                tot_tok = stats["input_tokens"] + stats["output_tokens"]
                t_ratio = tot_tok / b.max_tokens
                if t_ratio >= 1.0:
                    alerts.append(
                        BudgetAlert(
                            goal_id=g_id,
                            level="exceeded",
                            metric="tokens",
                            current_value=float(tot_tok),
                            limit_value=float(b.max_tokens),
                            ratio=round(t_ratio, 4),
                            message=f"Goal {g_id} exceeded token budget: {tot_tok} / {b.max_tokens}",
                        ).model_dump(mode="json")
                    )
                elif t_ratio >= b.warn_ratio:
                    alerts.append(
                        BudgetAlert(
                            goal_id=g_id,
                            level="warning",
                            metric="tokens",
                            current_value=float(tot_tok),
                            limit_value=float(b.max_tokens),
                            ratio=round(t_ratio, 4),
                            message=f"Goal {g_id} reached {t_ratio*100:.1f}% of token budget: {tot_tok} / {b.max_tokens}",
                        ).model_dump(mode="json")
                    )

        return {
            "goal_id": goal_id,
            "total_cost_usd": round(total_cost, 6),
            "total_input_tokens": total_in,
            "total_output_tokens": total_out,
            "by_goal": by_goal,
            "by_principal": by_principal,
            "by_category": by_category,
            "budget_alerts": alerts,
        }



    # ------------------------------------------------------------------
    # v0.3 Security & Provenance: Input Taint, Credentials, Shared Memory,
    # SIEM OCSF Export, and Incident Timeline Replay
    # ------------------------------------------------------------------

    @classmethod
    def _validate_credential_ref(cls, credential_ref: str) -> str:
        return validate_credential_ref(credential_ref)

    def _ancestor_task_ids(self, task_id: str) -> List[str]:
        chain: List[str] = []
        seen: set[str] = set()
        cur: Optional[str] = task_id
        while cur and cur not in seen:
            seen.add(cur)
            chain.append(cur)
            row = self.storage.conn.execute(
                "SELECT parent_task_id FROM tasks WHERE task_id = ?", (cur,)
            ).fetchone()
            cur = row["parent_task_id"] if row else None
        return chain

    def _resolve_taint_sources(
        self,
        source_ids: List[str],
        *,
        task_id: Optional[str] = None,
        goal_id: Optional[str] = None,
        actor_id: Optional[str] = None,
        extra_actor_ids: Optional[List[str]] = None,
        prior_tainted: bool = False,
    ) -> List[str]:
        """Resolve bounded tainted provenance IDs using the shared taint engine (fail closed on unknown IDs)."""
        tainted_source_ids: set[str] = set()
        for sid in source_ids:
            if not sid:
                raise NotFoundError("Empty provenance source id")
            if sid.startswith(("principal:", "handoff:", "draft:")):
                tainted_source_ids.add(sid)
                continue
            row_in = self.storage.conn.execute(
                "SELECT tainted FROM input_provenance WHERE input_id = ?", (sid,)
            ).fetchone()
            if row_in is not None:
                if int(row_in["tainted"]):
                    tainted_source_ids.add(sid)
                continue
            row_mem = self.storage.conn.execute(
                "SELECT tainted FROM memory_events WHERE memory_event_id = ?", (sid,)
            ).fetchone()
            if row_mem is not None:
                if int(row_mem["tainted"]):
                    tainted_source_ids.add(sid)
                continue
            raise NotFoundError(f"Unknown input or memory provenance id: {sid}")

        task_parent_map: Dict[str, Optional[str]] = {}
        task_tainted_sources: Dict[str, List[str]] = {}
        if task_id is not None:
            with self.storage.lock:
                cached_sources = self.storage.task_taint_cache.get(task_id)
            task_parent_map[task_id] = None
            if cached_sources:
                task_tainted_sources[task_id] = cached_sources

        check_pids: List[str] = []
        if actor_id:
            check_pids.append(actor_id)
        for ea in (extra_actor_ids or []):
            if ea and ea not in check_pids:
                check_pids.append(ea)
        tainted_principals = self._get_tainted_principals_map(check_pids) if check_pids else None
        _, ordered = compute_action_taint(
            task_id=task_id,
            explicit_source_ids=source_ids,
            task_parent_map=task_parent_map,
            tainted_source_ids=tainted_source_ids,
            task_tainted_sources=task_tainted_sources,
            actor_id=actor_id,
            tainted_principals=tainted_principals,
            extra_actor_ids=extra_actor_ids or (),
            prior_tainted=prior_tainted,
        )
        return ordered

    @_serialized_write
    def record_input(
        self,
        *,
        task_id: str,
        source_type: InputSourceType | str,
        content: Any,
        actor: SigningKey,
        source_label: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        _allow_adapter_trusted: bool = False,
    ) -> InputProvenance:
        """Record input provenance (trusted vs untrusted) for prompt-injection taint tracking."""
        principal, signer = self._authenticate_actor(actor, verb="record input provenance")
        task = TaintEngine.assert_agent_task_assignment(
            principal,
            task_id=task_id,
            get_task=self.get_task,
            kind="recording input provenance",
            require_task_for_agent=True,
        )
        assert task is not None
        stype = InputSourceType(source_type)
        if stype == InputSourceType.TRUSTED and principal.kind == PrincipalKind.AGENT:
            if not _allow_adapter_trusted:
                raise AuthorizationError(
                    "Agent principals cannot mark inputs as 'trusted'; only human, automation/CI, or system principals may record trusted inputs"
                )
        content_hash = compute_content_hash(content)
        if stype == InputSourceType.TRUSTED:
            prior_untrusted = self.storage.conn.execute(
                "SELECT 1 FROM input_provenance WHERE task_id = ? AND content_hash = ? AND tainted = 1 LIMIT 1",
                (task.task_id, content_hash),
            ).fetchone()
            if prior_untrusted is not None:
                raise ValueError(
                    "Cannot mark content already recorded as untrusted on this task as 'trusted'"
                )
        is_tainted = stype == InputSourceType.UNTRUSTED
        rec = InputProvenance(
            input_id=_new_id("inp"),
            task_id=task.task_id,
            goal_id=task.goal_id,
            source_type=stype,
            source_label=source_label,
            content_hash=content_hash,
            tainted=is_tainted,
            recorded_by=principal.principal_id,
            metadata=metadata or {},
        )
        self.storage.conn.execute(
            """
            INSERT INTO input_provenance (
                input_id, task_id, goal_id, source_type, source_label,
                content_hash, tainted, recorded_by, metadata_json, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec.input_id,
                rec.task_id,
                rec.goal_id,
                rec.source_type.value,
                rec.source_label,
                rec.content_hash,
                1 if rec.tainted else 0,
                rec.recorded_by,
                (meta_json_str := json.dumps(rec.metadata, sort_keys=True, ensure_ascii=False)),
                rec.recorded_at.isoformat(),
            ),
        )
        provenance = self._record_input_provenance_graph(rec=rec, signer=signer)
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="input",
            entity_id=rec.input_id,
            event_type="input.recorded",
            task_id=rec.task_id,
            goal_id=rec.goal_id,
            payload={
                "source_type": rec.source_type.value,
                "source_label": rec.source_label,
                "content_hash": rec.content_hash,
                "tainted": rec.tainted,
                "recorded_by": rec.recorded_by,
                "metadata_json_sha256": sha256_text(meta_json_str),
                "provenance": provenance,
            },
            signing_key=signer,
        )
        if rec.tainted and principal.kind == PrincipalKind.AGENT:
            self._mark_principal_tainted(
                principal.principal_id,
                source_id=rec.input_id,
                signer=signer,
                task_id=rec.task_id,
                goal_id=rec.goal_id,
            )
        self.storage.conn.commit()
        return rec

    def list_inputs(
        self, *, task_id: Optional[str] = None, goal_id: Optional[str] = None
    ) -> List[InputProvenance]:
        clauses: List[str] = []
        params: List[Any] = []
        if task_id is not None:
            clauses.append("task_id = ?")
            params.append(task_id)
        if goal_id is not None:
            clauses.append("goal_id = ?")
            params.append(goal_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.storage.conn.execute(
            f"SELECT * FROM input_provenance {where} ORDER BY recorded_at ASC", params
        ).fetchall()
        return [
            InputProvenance(
                input_id=r["input_id"],
                task_id=r["task_id"],
                goal_id=r["goal_id"],
                source_type=InputSourceType(r["source_type"]),
                source_label=r["source_label"] or "",
                content_hash=r["content_hash"],
                tainted=bool(r["tainted"]),
                recorded_by=r["recorded_by"],
                metadata=json.loads(r["metadata_json"] or "{}"),
                recorded_at=_parse_dt(r["recorded_at"]) or utc_now(),
            )
            for r in rows
        ]

    def _insert_credential_use(
        self,
        *,
        credential_ref: str,
        principal_id: str,
        signer: SigningKey,
        action_id: Optional[str],
        task_id: Optional[str],
        goal_id: Optional[str],
        scope: str,
        permission_id: Optional[str],
        metadata: Dict[str, Any],
    ) -> CredentialUse:
        clean_ref = self._validate_credential_ref(credential_ref)
        validate_credential_metadata_and_scope(scope=scope, metadata=metadata)
        rec = CredentialUse(
            use_id=_new_id("crd"),
            action_id=action_id,
            task_id=task_id,
            goal_id=goal_id,
            principal_id=principal_id,
            credential_ref=clean_ref,
            scope=scope,
            permission_id=permission_id,
            metadata=metadata,
        )
        self.storage.conn.execute(
            """
            INSERT INTO credential_uses (
                use_id, action_id, task_id, goal_id, principal_id,
                credential_ref, scope, permission_id, metadata_json, used_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec.use_id,
                rec.action_id,
                rec.task_id,
                rec.goal_id,
                rec.principal_id,
                rec.credential_ref,
                rec.scope,
                rec.permission_id,
                (cred_meta_json := json.dumps(rec.metadata, sort_keys=True, ensure_ascii=False)),
                rec.used_at.isoformat(),
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="credential",
            entity_id=rec.use_id,
            event_type="credential.used",
            task_id=rec.task_id,
            goal_id=rec.goal_id,
            payload={
                "action_id": rec.action_id,
                "principal_id": rec.principal_id,
                "credential_ref": rec.credential_ref,
                "scope": rec.scope,
                "permission_id": rec.permission_id,
                "metadata_json_sha256": sha256_text(cred_meta_json),
            },
            signing_key=signer,
        )
        return rec

    @_serialized_write
    def record_credential_use(
        self,
        *,
        credential_ref: str,
        actor: SigningKey,
        action_id: Optional[str] = None,
        task_id: Optional[str] = None,
        scope: str = "",
        permission_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> CredentialUse:
        """Record a signed event logging which credential reference (never the secret value) was used."""
        principal, signer = self._authenticate_actor(actor, verb="record credential use")
        resolved_task_id = task_id
        resolved_goal_id: Optional[str] = None
        if action_id is not None:
            act = self.get_action(action_id)
            if act is None:
                raise NotFoundError(f"Action not found: {action_id}")
            resolved_task_id = resolved_task_id or act.task_id
            resolved_goal_id = act.goal_id
        elif resolved_task_id is not None:
            t = self.get_task(resolved_task_id)
            if t is None:
                raise NotFoundError(f"Task not found: {resolved_task_id}")
            resolved_goal_id = t.goal_id

        checked_tasks: List[str] = []
        if resolved_task_id is not None:
            checked_tasks.append(resolved_task_id)
        if action_id is not None:
            referenced_action = self.get_action(action_id)
            if referenced_action is not None and referenced_action.task_id not in checked_tasks:
                checked_tasks.append(referenced_action.task_id)
        for checked_task in checked_tasks:
            TaintEngine.assert_agent_task_assignment(
                principal,
                task_id=checked_task,
                get_task=self.get_task,
                kind="recording credential use",
                require_task_for_agent=False,
            )

        rec = self._insert_credential_use(
            credential_ref=credential_ref,
            principal_id=principal.principal_id,
            signer=signer,
            action_id=action_id,
            task_id=resolved_task_id,
            goal_id=resolved_goal_id,
            scope=scope,
            permission_id=permission_id,
            metadata=metadata or {},
        )
        self.storage.conn.commit()
        return rec

    def list_credential_uses(
        self,
        *,
        action_id: Optional[str] = None,
        task_id: Optional[str] = None,
        principal_id: Optional[str] = None,
    ) -> List[CredentialUse]:
        clauses: List[str] = []
        params: List[Any] = []
        if action_id is not None:
            clauses.append("action_id = ?")
            params.append(action_id)
        if task_id is not None:
            clauses.append("task_id = ?")
            params.append(task_id)
        if principal_id is not None:
            clauses.append("principal_id = ?")
            params.append(principal_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.storage.conn.execute(
            f"SELECT * FROM credential_uses {where} ORDER BY used_at ASC", params
        ).fetchall()
        return [
            CredentialUse(
                use_id=r["use_id"],
                action_id=r["action_id"],
                task_id=r["task_id"],
                goal_id=r["goal_id"],
                principal_id=r["principal_id"],
                credential_ref=r["credential_ref"],
                scope=r["scope"] or "",
                permission_id=r["permission_id"],
                metadata=json.loads(r["metadata_json"] or "{}"),
                used_at=_parse_dt(r["used_at"]) or utc_now(),
            )
            for r in rows
        ]

    @_serialized_write
    def record_memory_write(
        self,
        *,
        memory_key: str,
        content: Any,
        actor: SigningKey,
        task_id: Optional[str] = None,
        goal_id: Optional[str] = None,
        parent_memory_event_id: Optional[str] = None,
        input_ids: Optional[List[str]] = None,
        clear_taint: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MemoryEvent:
        """Record a signed shared-memory write with content hash, lineage, and taint propagation."""
        principal, signer = self._authenticate_actor(actor, verb="record a shared-memory write")
        clean_key = (memory_key or "").strip()
        if not clean_key:
            raise ValueError("memory_key must be a non-empty string")
        tw_task = TaintEngine.assert_agent_task_assignment(
            principal,
            task_id=task_id,
            get_task=self.get_task,
            kind="writing shared memory",
            require_task_for_agent=True,
        )
        resolved_goal_id = goal_id or (tw_task.goal_id if tw_task is not None else None)

        if clear_taint and principal.kind != PrincipalKind.HUMAN:
            raise HumanApprovalOnlyError(
                "Only a registered human principal may clear taint on a shared-memory key"
            )
        head = self.storage.conn.execute(
            "SELECT memory_event_id, tainted FROM memory_events WHERE memory_key = ? AND operation IN ('write', 'rollback') ORDER BY rowid DESC LIMIT 1",
            (clean_key,),
        ).fetchone()
        head_id = head["memory_event_id"] if head is not None else None
        head_tainted = bool(head["tainted"]) if head is not None else False

        parent_id = parent_memory_event_id
        parent_tainted = False
        if parent_id is None:
            parent_id = head_id
            parent_tainted = head_tainted
        else:
            if principal.kind == PrincipalKind.AGENT and head_id is not None and parent_id != head_id:
                raise AuthorizationError(
                    "Agent principals may not set parent_memory_event_id to a non-head event; only a registered human may branch or clear memory lineage"
                )
            prev = self.storage.conn.execute(
                "SELECT tainted FROM memory_events WHERE memory_event_id = ? AND memory_key = ? AND operation IN ('write', 'rollback')",
                (parent_id, clean_key),
            ).fetchone()
            if prev is None:
                raise NotFoundError(f"Parent memory write event not found for key {clean_key!r}: {parent_id}")
            parent_tainted = bool(prev["tainted"])

        taint_sources = self._resolve_taint_sources(
            input_ids or [],
            task_id=task_id,
            goal_id=resolved_goal_id,
            actor_id=principal.principal_id if principal.kind == PrincipalKind.AGENT else None,
        )
        is_tainted = compute_memory_write_taint(
            is_human=(principal.kind == PrincipalKind.HUMAN),
            clear_taint=clear_taint,
            head_tainted=head_tainted,
            parent_tainted=parent_tainted,
            source_taint_ids=taint_sources,
            writer_tainted=(principal.kind == PrincipalKind.AGENT and principal.tainted),
        )
        content_hash = compute_content_hash(content)

        ev = MemoryEvent(
            memory_event_id=_new_id("mem"),
            memory_key=clean_key,
            operation=MemoryOperation.WRITE,
            task_id=task_id,
            goal_id=resolved_goal_id,
            principal_id=principal.principal_id,
            content_hash=content_hash,
            parent_memory_event_id=parent_id,
            tainted=is_tainted,
            metadata=metadata or {},
        )
        self.storage.conn.execute(
            """
            INSERT INTO memory_events (
                memory_event_id, memory_key, operation, task_id, goal_id,
                principal_id, content_hash, parent_memory_event_id, tainted, metadata_json, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ev.memory_event_id,
                ev.memory_key,
                ev.operation.value,
                ev.task_id,
                ev.goal_id,
                ev.principal_id,
                ev.content_hash,
                ev.parent_memory_event_id,
                1 if ev.tainted else 0,
                (mem_w_meta := json.dumps(ev.metadata, sort_keys=True, ensure_ascii=False)),
                ev.recorded_at.isoformat(),
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="memory",
            entity_id=ev.memory_event_id,
            event_type="memory.written",
            task_id=ev.task_id,
            goal_id=ev.goal_id,
            payload={
                "memory_key": ev.memory_key,
                "operation": ev.operation.value,
                "principal_id": ev.principal_id,
                "content_hash": ev.content_hash,
                "parent_memory_event_id": ev.parent_memory_event_id,
                "tainted": ev.tainted,
                "taint_source_ids": taint_sources,
                "metadata_json_sha256": sha256_text(mem_w_meta),
            },
            signing_key=signer,
        )
        if ev.tainted and principal.kind == PrincipalKind.AGENT:
            self._mark_principal_tainted(
                principal.principal_id,
                source_id=ev.memory_event_id,
                signer=signer,
                task_id=ev.task_id,
                goal_id=ev.goal_id,
            )
        self.storage.conn.commit()
        return ev

    @_serialized_write
    def record_memory_read(
        self,
        *,
        memory_key: str,
        actor: SigningKey,
        memory_event_id: Optional[str] = None,
        task_id: Optional[str] = None,
        goal_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MemoryEvent:
        """Record a signed shared-memory read linked to the latest (or specified) write event."""
        principal, signer = self._authenticate_actor(actor, verb="record a shared-memory read")
        clean_key = (memory_key or "").strip()
        if not clean_key:
            raise ValueError("memory_key must be a non-empty string")
        rd_task = TaintEngine.assert_agent_task_assignment(
            principal,
            task_id=task_id,
            get_task=self.get_task,
            kind="recording a shared-memory read",
            require_task_for_agent=False,
        )
        resolved_goal_id = goal_id or (rd_task.goal_id if rd_task is not None else None)

        if memory_event_id is not None:
            src = self.storage.conn.execute(
                "SELECT memory_event_id, content_hash, tainted FROM memory_events WHERE memory_event_id = ? AND memory_key = ? AND operation IN ('write', 'rollback')",
                (memory_event_id, clean_key),
            ).fetchone()
        else:
            src = self.storage.conn.execute(
                "SELECT memory_event_id, content_hash, tainted FROM memory_events WHERE memory_key = ? AND operation IN ('write', 'rollback') ORDER BY rowid DESC LIMIT 1",
                (clean_key,),
            ).fetchone()
        if src is None:
            raise NotFoundError(f"No memory write found for key {clean_key!r}")

        ev = MemoryEvent(
            memory_event_id=_new_id("mem"),
            memory_key=clean_key,
            operation=MemoryOperation.READ,
            task_id=task_id,
            goal_id=resolved_goal_id,
            principal_id=principal.principal_id,
            content_hash=src["content_hash"],
            parent_memory_event_id=src["memory_event_id"],
            tainted=bool(src["tainted"]),
            metadata=metadata or {},
        )
        self.storage.conn.execute(
            """
            INSERT INTO memory_events (
                memory_event_id, memory_key, operation, task_id, goal_id,
                principal_id, content_hash, parent_memory_event_id, tainted, metadata_json, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ev.memory_event_id,
                ev.memory_key,
                ev.operation.value,
                ev.task_id,
                ev.goal_id,
                ev.principal_id,
                ev.content_hash,
                ev.parent_memory_event_id,
                1 if ev.tainted else 0,
                (mem_r_meta := json.dumps(ev.metadata, sort_keys=True, ensure_ascii=False)),
                ev.recorded_at.isoformat(),
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="memory",
            entity_id=ev.memory_event_id,
            event_type="memory.read",
            task_id=ev.task_id,
            goal_id=ev.goal_id,
            payload={
                "memory_key": ev.memory_key,
                "operation": ev.operation.value,
                "principal_id": ev.principal_id,
                "content_hash": ev.content_hash,
                "parent_memory_event_id": ev.parent_memory_event_id,
                "tainted": ev.tainted,
                "metadata_json_sha256": sha256_text(mem_r_meta),
            },
            signing_key=signer,
        )
        if ev.tainted and principal.kind == PrincipalKind.AGENT:
            self._mark_principal_tainted(
                principal.principal_id,
                source_id=ev.memory_event_id,
                signer=signer,
                task_id=ev.task_id,
                goal_id=ev.goal_id,
            )
        self.storage.conn.commit()
        return ev

    def list_memory_events(
        self,
        *,
        memory_key: Optional[str] = None,
        task_id: Optional[str] = None,
        goal_id: Optional[str] = None,
    ) -> List[MemoryEvent]:
        clauses: List[str] = []
        params: List[Any] = []
        if memory_key is not None:
            clauses.append("memory_key = ?")
            params.append(memory_key)
        if task_id is not None:
            clauses.append("task_id = ?")
            params.append(task_id)
        if goal_id is not None:
            clauses.append("goal_id = ?")
            params.append(goal_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.storage.conn.execute(
            f"SELECT * FROM memory_events {where} ORDER BY recorded_at ASC", params
        ).fetchall()
        return [
            MemoryEvent(
                memory_event_id=r["memory_event_id"],
                memory_key=r["memory_key"],
                operation=MemoryOperation(r["operation"]),
                task_id=r["task_id"],
                goal_id=r["goal_id"],
                principal_id=r["principal_id"],
                content_hash=r["content_hash"],
                parent_memory_event_id=r["parent_memory_event_id"],
                tainted=bool(r["tainted"]),
                metadata=json.loads(r["metadata_json"] or "{}"),
                recorded_at=_parse_dt(r["recorded_at"]) or utc_now(),
            )
            for r in rows
        ]

    @_serialized_write
    def rollback_memory(
        self,
        *,
        memory_key: str,
        target_memory_event_id: str,
        actor: SigningKey,
        task_id: Optional[str] = None,
        goal_id: Optional[str] = None,
        reason: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MemoryEvent:
        """Roll a shared-memory key back to a prior write, preserving signed lineage and respecting taint."""
        principal, signer = self._authenticate_actor(actor, verb="roll back shared memory")
        clean_key = (memory_key or "").strip()
        if not clean_key:
            raise ValueError("memory_key must be non-empty")

        target_row = self.storage.conn.execute(
            "SELECT * FROM memory_events WHERE memory_event_id = ? AND memory_key = ? AND operation = 'write'",
            (target_memory_event_id, clean_key),
        ).fetchone()
        if target_row is None:
            raise NotFoundError(
                f"Prior memory write event not found for key {clean_key!r}: {target_memory_event_id}"
            )

        head_row = self.storage.conn.execute(
            "SELECT * FROM memory_events WHERE memory_key = ? AND operation IN ('write', 'rollback') ORDER BY rowid DESC LIMIT 1",
            (clean_key,),
        ).fetchone()
        parent_id = head_row["memory_event_id"] if head_row is not None else target_row["memory_event_id"]
        head_tainted = bool(head_row["tainted"]) if head_row is not None else False
        target_tainted = bool(target_row["tainted"])

        rb_task = TaintEngine.assert_agent_task_assignment(
            principal,
            task_id=task_id,
            get_task=self.get_task,
            kind="rolling back shared memory",
            require_task_for_agent=True,
        )
        resolved_goal = (rb_task.goal_id if rb_task is not None else None) or goal_id or target_row["goal_id"]

        rollback_taint_sources = (
            self._resolve_taint_sources(
                [],
                task_id=task_id,
                goal_id=resolved_goal,
                actor_id=principal.principal_id if principal.kind == PrincipalKind.AGENT else None,
            )
            if principal.kind != PrincipalKind.HUMAN
            else []
        )
        if principal.kind == PrincipalKind.HUMAN:
            is_tainted = target_tainted
        else:
            is_tainted = bool(
                head_tainted
                or target_tainted
                or (principal.kind == PrincipalKind.AGENT and principal.tainted)
                or rollback_taint_sources
            )

        if principal.kind == PrincipalKind.AGENT:
            if target_row["principal_id"] != principal.principal_id:
                raise AuthorizationError(
                    "Agents may only roll back shared-memory writes they created; a registered human may roll back any key"
                )
            perm = None
            for cand in self.list_permissions(
                agent_id=principal.principal_id, include_inactive=False, now=utc_now()
            ):
                if cand.matches("other", "memory_rollback", clean_key, tainted=is_tainted):
                    perm = cand
                    break
            if perm is None:
                raise ApprovalRequiredError(
                    f"Agent '{principal.principal_id}' lacks an active permission to roll back memory key '{clean_key}'"
                )

        meta = dict(metadata or {})
        meta["rolled_back_to_event_id"] = target_memory_event_id
        if reason:
            meta["reason"] = reason

        ev = MemoryEvent(
            memory_event_id=f"mem_{secrets.token_hex(8)}",
            memory_key=clean_key,
            operation=MemoryOperation.ROLLBACK,
            task_id=task_id,
            goal_id=resolved_goal,
            principal_id=principal.principal_id,
            content_hash=target_row["content_hash"],
            parent_memory_event_id=parent_id,
            tainted=is_tainted,
            metadata=meta,
        )
        rb_meta_json = json.dumps(ev.metadata, sort_keys=True, ensure_ascii=False)
        self.storage.conn.execute(
            """
            INSERT INTO memory_events (
                memory_event_id, memory_key, operation, task_id, goal_id,
                principal_id, content_hash, parent_memory_event_id, tainted,
                metadata_json, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ev.memory_event_id,
                ev.memory_key,
                ev.operation.value,
                ev.task_id,
                ev.goal_id,
                ev.principal_id,
                ev.content_hash,
                ev.parent_memory_event_id,
                1 if ev.tainted else 0,
                rb_meta_json,
                ev.recorded_at.isoformat(),
            ),
        )
        self.storage.append_event(
            event_id=f"evt_{secrets.token_hex(8)}",
            entity_type="memory",
            entity_id=ev.memory_event_id,
            event_type="memory.rolled_back",
            task_id=ev.task_id,
            goal_id=ev.goal_id,
            payload={
                "memory_key": ev.memory_key,
                "operation": ev.operation.value,
                "principal_id": ev.principal_id,
                "content_hash": ev.content_hash,
                "parent_memory_event_id": ev.parent_memory_event_id,
                "rolled_back_to_event_id": target_memory_event_id,
                "tainted": ev.tainted,
                "reason": reason,
                "metadata_json_sha256": sha256_text(rb_meta_json),
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return ev

    def export_siem_ocsf(
        self,
        *,
        goal_id: Optional[str] = None,
        task_id: Optional[str] = None,
        actor_id: Optional[str] = None,
        since: Optional[str | datetime] = None,
        until: Optional[str | datetime] = None,
        include_raw: bool = False,
    ) -> str:
        """Export matching ledger events as OCSF v1.1-style JSONL for SIEM ingestion."""
        return export_ocsf_jsonl(
            self,
            goal_id=goal_id,
            task_id=task_id,
            actor_id=actor_id,
            since=since,
            until=until,
            include_raw=include_raw,
        )

    def replay_timeline(
        self,
        *,
        goal_id: Optional[str] = None,
        task_id: Optional[str] = None,
        actor_id: Optional[str] = None,
        since: Optional[str | datetime] = None,
        until: Optional[str | datetime] = None,
        verify: bool = True,
        anchor_checkpoint: Optional[Checkpoint] = None,
        include_raw: bool = False,
    ) -> Dict[str, Any]:
        """Reconstruct an ordered incident timeline with causal links and verification status."""
        return replay_incident_timeline(
            self,
            goal_id=goal_id,
            task_id=task_id,
            actor_id=actor_id,
            since=since,
            until=until,
            verify=verify,
            anchor_checkpoint=anchor_checkpoint,
            include_raw=include_raw,
        )

    def replay_counterfactual(
        self,
        *,
        goal_id: Optional[str] = None,
        task_id: Optional[str] = None,
        actor_id: Optional[str] = None,
        since: Optional[str | datetime] = None,
        until: Optional[str | datetime] = None,
        deny_action_ids: Optional[List[str]] = None,
        revoke_permission_ids: Optional[List[str]] = None,
        grant_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
        mark_inputs_untrusted: Optional[List[str]] = None,
        mark_memory_tainted: Optional[List[str]] = None,
        include_raw: bool = False,
    ) -> Dict[str, Any]:
        """Read-only counterfactual replay of recorded gate decisions under hypothetical changes."""
        return replay_counterfactual(
            self,
            goal_id=goal_id,
            task_id=task_id,
            actor_id=actor_id,
            since=since,
            until=until,
            deny_action_ids=deny_action_ids,
            revoke_permission_ids=revoke_permission_ids,
            grant_overrides=grant_overrides,
            mark_inputs_untrusted=mark_inputs_untrusted,
            mark_memory_tainted=mark_memory_tainted,
            include_raw=include_raw,
        )

    @_serialized_write
    def record_notification_event(
        self,
        *,
        actor: SigningKey,
        event_type: str,
        payload: Dict[str, Any],
        action_id: Optional[str] = None,
        task_id: Optional[str] = None,
        goal_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Append a signed notification.* event. Failures never change action status."""
        if event_type not in {
            "notification.sent",
            "notification.failed",
            "notification.escalated",
        }:
            raise ValueError(f"Unsupported notification event type: {event_type}")
        principal, signer = self._authenticate_actor(actor, verb="record a notification event")
        if principal.kind == PrincipalKind.AGENT:
            raise AuthorizationError("Agent principals cannot record notification events")
        self._assert_chain_writable("Recording a notification")
        event_id = _new_id("evt")
        self.storage.append_event(
            event_id=event_id,
            entity_type="notification",
            entity_id=action_id or event_id,
            event_type=event_type,
            task_id=task_id,
            goal_id=goal_id,
            payload=payload,
            signing_key=signer,
        )
        self.storage.conn.commit()
        return {"event_id": event_id, "event_type": event_type}

    @_serialized_write
    def apply_timeout_policy(
        self,
        *,
        action_id: str,
        actor: SigningKey,
        decision: str,
        tool_key: str,
        reason: str = "",
        allowed_tools: Optional[List[str]] = None,
    ) -> Action:
        """Apply the configured timeout final action as a signed policy decision.

        Default is deny. Auto-approve is allowed only when ``allowed_tools`` is a
        non-empty explicit list that contains this action's tool key or type, and
        the action is not tainted.
        """
        principal, signer = self._authenticate_actor(actor, verb="apply a timeout policy decision")
        if principal.kind == PrincipalKind.AGENT:
            raise AuthorizationError("Agent principals cannot apply timeout policy decisions")
        self._assert_chain_writable("Applying timeout policy")
        action = self.get_action(action_id)
        if action is None:
            raise NotFoundError(f"Action not found: {action_id}")
        if action.status != ActionStatus.AWAITING_APPROVAL:
            raise InvalidStateTransitionError(
                f"Timeout policy applies only to awaiting_approval actions, got {action.status.value}"
            )
        now = utc_now()
        if decision == "auto_approve":
            allowed = {item.strip().lower() for item in (allowed_tools or []) if str(item).strip()}
            if not allowed:
                raise AuthorizationError(
                    "policy auto-approve requires a non-empty explicit auto_approve_tools list"
                )
            label = (action.action_label or "").strip().lower()
            atype = action.action_type.value
            computed_key = f"{atype}:{label}" if label else atype
            if computed_key not in allowed and atype not in allowed:
                raise AuthorizationError(
                    f"tool {computed_key!r} is not on the explicit auto_approve_tools list"
                )
            effective_tainted, _, _ = TaintEngine.for_action_eval(
                task_id=action.task_id,
                goal_id=action.goal_id,
                action_tainted=action.tainted,
                action_taint_source_ids=action.taint_source_ids,
                drafter_id=action.created_by,
                drafter_kind=action.created_by_kind,
                executor_id=None,
                executor_kind=None,
                resolve_sources=self._resolve_taint_sources,
            )
            if effective_tainted or action.tainted:
                raise AuthorizationError(
                    "tainted actions cannot be auto-approved; a human must decide"
                )
            event_type = "policy.auto_approved"
            new_status = ActionStatus.APPROVED
            tool_key = computed_key
        else:
            event_type = "policy.timeout_denied"
            new_status = ActionStatus.REJECTED
        self.storage.conn.execute(
            "UPDATE actions SET status = ?, updated_at = ? WHERE action_id = ?",
            (new_status.value, now.isoformat(), action_id),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="action",
            entity_id=action_id,
            event_type=event_type,
            task_id=action.task_id,
            goal_id=action.goal_id,
            payload={
                "action_id": action_id,
                "decision": "approved" if decision == "auto_approve" else "rejected",
                "content_hash": action.content_hash,
                "tool_key": tool_key,
                "reason": reason,
                "status": new_status.value,
                "actor_id": principal.principal_id,
                "actor_kind": principal.kind.value,
                "tainted": bool(action.tainted),
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return self.get_action(action_id)  # type: ignore[return-value]

    @_serialized_write
    def record_file_handoff(
        self,
        *,
        actor: SigningKey,
        path: str,
        content_hash: str,
        title: str,
        to_principal_id: Optional[str] = None,
        tainted: bool = False,
        goal_id: Optional[str] = None,
        task_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Record a signed `handoff` event from the declared agent."""
        principal, signer = self._authenticate_actor(actor, verb="record a file handoff")
        self._assert_chain_writable("Recording a file handoff")
        if principal.kind == PrincipalKind.AGENT and task_id:
            TaintEngine.assert_agent_task_assignment(
                principal,
                task_id=task_id,
                get_task=self.get_task,
                kind="recording a file handoff",
                require_task_for_agent=False,
            )
        event_id = _new_id("evt")
        payload = {
            "path": path,
            "content_hash": content_hash,
            "title": title,
            "from": principal.principal_id,
            "to": to_principal_id,
            "tainted": bool(tainted),
            "channel": HandoffChannel.FILE.value,
            "metadata": metadata or {},
        }
        self.storage.append_event(
            event_id=event_id,
            entity_type="handoff",
            entity_id=event_id,
            event_type="handoff",
            task_id=task_id,
            goal_id=goal_id,
            payload=payload,
            signing_key=signer,
        )
        if tainted and principal.kind == PrincipalKind.AGENT:
            self._mark_principal_tainted(
                principal.principal_id,
                source_id=event_id,
                signer=signer,
                task_id=task_id,
                goal_id=goal_id,
            )
        self.storage.conn.commit()
        return {
            "event_id": event_id,
            "content_hash": content_hash,
            "agent_id": principal.principal_id,
            "tainted": bool(tainted),
            "path": path,
        }

    @_serialized_write
    def record_agent_step_event(
        self,
        *,
        actor: SigningKey,
        kind: str,
        payload: Dict[str, Any],
        task_id: Optional[str] = None,
        goal_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        principal, signer = self._authenticate_actor(actor, verb="record an agent step")
        self._assert_chain_writable("Recording an agent step")
        if principal.kind == PrincipalKind.AGENT and task_id:
            TaintEngine.assert_agent_task_assignment(
                principal,
                task_id=task_id,
                get_task=self.get_task,
                kind="recording an agent step",
                require_task_for_agent=True,
            )
        resolved_goal = goal_id
        if task_id and not resolved_goal:
            task = self.get_task(task_id)
            if task is not None:
                resolved_goal = task.goal_id
        event_id = _new_id("evt")
        body = {"kind": kind, "agent_id": principal.principal_id, **payload}
        self.storage.append_event(
            event_id=event_id,
            entity_type="step",
            entity_id=event_id,
            event_type="step.recorded",
            task_id=task_id,
            goal_id=resolved_goal,
            payload=body,
            signing_key=signer,
        )
        self.storage.conn.commit()
        return {"event_id": event_id, "kind": kind}

    def list_notification_status(self, action_id: str) -> Dict[str, Any]:
        from flowtroupe.notify import notification_status_for_action

        return notification_status_for_action(self, action_id)

    # ------------------------------------------------------------------
    # Enforcement coverage inventory
    # ------------------------------------------------------------------

    def _coverage_row(self, row: Any) -> Dict[str, Any]:
        return {
            "item_id": row["item_id"],
            "kind": row["kind"],
            "name": row["name"],
            "runtime_id": row["runtime_id"] or "",
            "adapter_id": row["adapter_id"] or "",
            "wrap_declared": bool(row["wrap_declared"]),
            "execute_path_declared": bool(row["execute_path_declared"]),
            "egress_enforced": bool(row["egress_enforced"]),
            "known_ungoverned": bool(row["known_ungoverned"]),
            "notes": row["notes"] or "",
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "registered_by": row["registered_by"],
            "registered_at": row["registered_at"],
            "coverage_class": row["coverage_class"] or "unknown",
            "asserted_by": row["asserted_by"],
            "asserted_at": row["asserted_at"],
        }

    def list_coverage_inventory(self) -> List[Dict[str, Any]]:
        rows = self.storage.conn.execute(
            "SELECT * FROM coverage_inventory ORDER BY kind ASC, name ASC, item_id ASC"
        ).fetchall()
        return [self._coverage_row(r) for r in rows]

    def list_coverage_observations(self) -> List[Dict[str, Any]]:
        rows = self.storage.conn.execute(
            "SELECT * FROM coverage_observations ORDER BY observed_at ASC, observation_id ASC"
        ).fetchall()
        return [
            {
                "observation_id": r["observation_id"],
                "kind": r["kind"],
                "name": r["name"],
                "adapter": r["adapter"] or "",
                "principal_id": r["principal_id"] or "",
                "detail": r["detail"] or "",
                "observed_at": r["observed_at"],
            }
            for r in rows
        ]

    def _find_coverage_item(
        self, *, kind: str, name: str, runtime_id: str = ""
    ) -> Optional[Dict[str, Any]]:
        row = self.storage.conn.execute(
            "SELECT * FROM coverage_inventory WHERE kind = ? AND name = ? AND runtime_id = ?",
            (kind, name, runtime_id or ""),
        ).fetchone()
        return self._coverage_row(row) if row is not None else None

    def _upsert_coverage_row(self, item: Dict[str, Any]) -> None:
        self.storage.conn.execute(
            """
            INSERT INTO coverage_inventory (
                item_id, kind, name, runtime_id, adapter_id, wrap_declared,
                execute_path_declared, egress_enforced, known_ungoverned, notes,
                metadata_json, registered_by, registered_at, coverage_class,
                asserted_by, asserted_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(item_id) DO UPDATE SET
                wrap_declared = excluded.wrap_declared,
                execute_path_declared = excluded.execute_path_declared,
                egress_enforced = excluded.egress_enforced,
                known_ungoverned = excluded.known_ungoverned,
                notes = excluded.notes,
                metadata_json = excluded.metadata_json,
                coverage_class = excluded.coverage_class,
                asserted_by = excluded.asserted_by,
                asserted_at = excluded.asserted_at,
                adapter_id = excluded.adapter_id
            """,
            (
                item["item_id"],
                item["kind"],
                item["name"],
                item.get("runtime_id") or "",
                item.get("adapter_id") or "",
                1 if item.get("wrap_declared") else 0,
                1 if item.get("execute_path_declared") else 0,
                1 if item.get("egress_enforced") else 0,
                1 if item.get("known_ungoverned") else 0,
                item.get("notes") or "",
                json.dumps(item.get("metadata") or {}, sort_keys=True, ensure_ascii=False),
                item["registered_by"],
                item["registered_at"],
                item.get("coverage_class") or "unknown",
                item.get("asserted_by"),
                item.get("asserted_at"),
            ),
        )

    @_serialized_write
    def register_coverage_item(
        self,
        *,
        kind: str,
        name: str,
        actor: SigningKey,
        runtime_id: str = "",
        adapter_id: str = "",
        wrap_declared: bool = False,
        execute_path_declared: bool = False,
        egress_enforced: bool = False,
        known_ungoverned: bool = False,
        notes: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Register an execution path. Only a registered human may write inventory."""
        from flowtroupe.coverage import CoverageClass, parse_item_kind

        human, signer = self._authenticate_actor(
            actor, require_human=True, verb="register coverage inventory"
        )
        self._assert_chain_writable("Coverage inventory registration")
        item_kind = parse_item_kind(kind).value
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("coverage item name must be a non-empty string")
        existing = self._find_coverage_item(
            kind=item_kind, name=clean_name, runtime_id=runtime_id or ""
        )
        if existing is not None:
            raise InvalidStateTransitionError(
                f"Coverage item already registered: {item_kind}:{clean_name}"
            )
        now = utc_now().isoformat()
        item_id = _new_id("cov")
        coverage_class = (
            CoverageClass.UNGOVERNED.value if known_ungoverned else CoverageClass.UNKNOWN.value
        )
        item = {
            "item_id": item_id,
            "kind": item_kind,
            "name": clean_name,
            "runtime_id": runtime_id or "",
            "adapter_id": adapter_id or "",
            "wrap_declared": bool(wrap_declared),
            "execute_path_declared": bool(execute_path_declared),
            "egress_enforced": bool(egress_enforced),
            "known_ungoverned": bool(known_ungoverned),
            "notes": str(notes or ""),
            "metadata": dict(metadata or {}),
            "registered_by": human.principal_id,
            "registered_at": now,
            "coverage_class": coverage_class,
            "asserted_by": human.principal_id if known_ungoverned else None,
            "asserted_at": now if known_ungoverned else None,
        }
        self._upsert_coverage_row(item)
        event_type = (
            "coverage.known_ungoverned" if known_ungoverned else "coverage.item_registered"
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="coverage",
            entity_id=item_id,
            event_type=event_type,
            task_id=None,
            goal_id=None,
            payload={
                "kind": item_kind,
                "name": clean_name,
                "runtime_id": item["runtime_id"],
                "adapter_id": item["adapter_id"],
                "wrap_declared": item["wrap_declared"],
                "execute_path_declared": item["execute_path_declared"],
                "egress_enforced": item["egress_enforced"],
                "known_ungoverned": item["known_ungoverned"],
                "coverage_class": coverage_class,
                "registered_by": human.principal_id,
                "asserted_by": item["asserted_by"],
                "notes": item["notes"],
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return item

    @_serialized_write
    def assert_coverage_class(
        self,
        *,
        item_id: str,
        coverage_class: str,
        actor: SigningKey,
        wrap_declared: Optional[bool] = None,
        execute_path_declared: Optional[bool] = None,
        egress_enforced: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Humans assert coverage. Agents cannot mark themselves covered."""
        from flowtroupe.coverage import (
            CoverageClass,
            assert_fully_governed_allowed,
            assert_partially_governed_allowed,
            parse_coverage_class,
        )

        human, signer = self._authenticate_actor(
            actor, require_human=True, verb="assert coverage class"
        )
        self._assert_chain_writable("Coverage class assertion")
        row = self.storage.conn.execute(
            "SELECT * FROM coverage_inventory WHERE item_id = ?", (item_id,)
        ).fetchone()
        if row is None:
            raise NotFoundError(f"Coverage item not found: {item_id}")
        item = self._coverage_row(row)
        parsed = parse_coverage_class(coverage_class)
        if wrap_declared is not None:
            item["wrap_declared"] = bool(wrap_declared)
        if execute_path_declared is not None:
            item["execute_path_declared"] = bool(execute_path_declared)
        if egress_enforced is not None:
            item["egress_enforced"] = bool(egress_enforced)
        if parsed == CoverageClass.FULLY_GOVERNED:
            assert_fully_governed_allowed(
                wrap_declared=item["wrap_declared"],
                execute_path_declared=item["execute_path_declared"],
                egress_enforced=item["egress_enforced"],
                known_ungoverned=item["known_ungoverned"],
            )
        elif parsed == CoverageClass.PARTIALLY_GOVERNED:
            assert_partially_governed_allowed(
                wrap_declared=item["wrap_declared"],
                known_ungoverned=item["known_ungoverned"],
            )
        elif parsed == CoverageClass.UNGOVERNED:
            item["known_ungoverned"] = True
        now = utc_now().isoformat()
        item["coverage_class"] = parsed.value
        item["asserted_by"] = human.principal_id
        item["asserted_at"] = now
        self._upsert_coverage_row(item)
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="coverage",
            entity_id=item_id,
            event_type="coverage.class_asserted",
            task_id=None,
            goal_id=None,
            payload={
                "kind": item["kind"],
                "name": item["name"],
                "coverage_class": parsed.value,
                "wrap_declared": item["wrap_declared"],
                "execute_path_declared": item["execute_path_declared"],
                "egress_enforced": item["egress_enforced"],
                "known_ungoverned": item["known_ungoverned"],
                "asserted_by": human.principal_id,
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return item

    @_serialized_write
    def report_adapter_coverage(
        self,
        *,
        adapter_name: str,
        tool_names: List[str],
        actor: SigningKey,
        runtime_id: str = "",
    ) -> List[Dict[str, Any]]:
        """Adapters auto-report wrapped tools. This never asserts coverage class."""
        principal, signer = self._authenticate_actor(actor, verb="report adapter coverage")
        self._assert_chain_writable("Adapter coverage report")
        adapter = str(adapter_name or "").strip()
        if not adapter:
            raise ValueError("adapter_name must be a non-empty string")
        reported: List[Dict[str, Any]] = []
        now = utc_now().isoformat()

        def _report_one(kind: str, name: str, *, wrap: bool, adapter_id: str) -> Dict[str, Any]:
            existing = self._find_coverage_item(kind=kind, name=name, runtime_id=runtime_id or "")
            if existing is None:
                item = {
                    "item_id": _new_id("cov"),
                    "kind": kind,
                    "name": name,
                    "runtime_id": runtime_id or "",
                    "adapter_id": adapter_id,
                    "wrap_declared": wrap,
                    "execute_path_declared": wrap,
                    "egress_enforced": False,
                    "known_ungoverned": False,
                    "notes": "adapter auto-report",
                    "metadata": {"source": "adapter"},
                    "registered_by": principal.principal_id,
                    "registered_at": now,
                    "coverage_class": "unknown",
                    "asserted_by": None,
                    "asserted_at": None,
                }
            else:
                item = dict(existing)
                item["wrap_declared"] = bool(item["wrap_declared"] or wrap)
                item["execute_path_declared"] = bool(item["execute_path_declared"] or wrap)
                if adapter_id:
                    item["adapter_id"] = adapter_id
            self._upsert_coverage_row(item)
            self.storage.append_event(
                event_id=_new_id("evt"),
                entity_type="coverage",
                entity_id=item["item_id"],
                event_type="coverage.adapter_reported",
                task_id=None,
                goal_id=None,
                payload={
                    "kind": item["kind"],
                    "name": item["name"],
                    "runtime_id": item["runtime_id"],
                    "adapter_id": item["adapter_id"],
                    "wrap_declared": item["wrap_declared"],
                    "execute_path_declared": item["execute_path_declared"],
                    "egress_enforced": item["egress_enforced"],
                    "known_ungoverned": item["known_ungoverned"],
                    "coverage_class": "unknown",
                    "registered_by": item["registered_by"],
                    "reported_by": principal.principal_id,
                },
                signing_key=signer,
            )
            return item

        reported.append(_report_one("adapter", adapter, wrap=True, adapter_id=adapter))
        seen = set()
        for raw in tool_names:
            name = str(raw or "").strip()
            if not name or name.lower() in seen:
                continue
            seen.add(name.lower())
            reported.append(_report_one("tool", name, wrap=True, adapter_id=adapter))
        self.storage.conn.commit()
        return reported

    @_serialized_write
    def observe_execution_attempt(
        self,
        *,
        name: str,
        actor: SigningKey,
        kind: str = "uninventoried_runtime_tool",
        adapter: str = "",
        claimed: bool = True,
        detail: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Record a detectable execution attempt outside approved inventory.

        Returns None when the name is already inventoried and a claim is present.
        Helper calls without a claim are always recorded.
        """
        principal, signer = self._authenticate_actor(actor, verb="observe an execution attempt")
        self._assert_chain_writable("Coverage observation")
        clean = str(name or "").strip()
        if not clean:
            raise ValueError("observation name must be a non-empty string")
        inventory = self.list_coverage_inventory()
        human_ids = {
            r["principal_id"]
            for r in self.storage.conn.execute(
                "SELECT principal_id FROM principals WHERE kind = 'human'"
            ).fetchall()
        }
        human_inventory = [
            item
            for item in inventory
            if item.get("registered_by") in human_ids or item.get("asserted_by")
        ]
        inventoried = {
            str(item["name"]).strip().lower()
            for item in human_inventory
            if item["kind"] in {"tool", "connector", "adapter", "external_path", "runtime"}
        }
        finding_kind = kind
        finding_detail = detail
        if not claimed:
            finding_kind = "helper_without_claim"
            finding_detail = finding_detail or (
                f"Gated helper {clean!r} was invoked without a matching execute claim"
            )
        elif clean.lower() not in inventoried:
            finding_kind = kind or "uninventoried_runtime_tool"
            finding_detail = finding_detail or (
                f"Runtime saw {clean!r} which is not in the coverage inventory"
            )
        else:
            return None
        observation_id = _new_id("obs")
        now = utc_now().isoformat()
        observation = {
            "observation_id": observation_id,
            "kind": finding_kind,
            "name": clean,
            "adapter": adapter or "",
            "principal_id": principal.principal_id,
            "detail": finding_detail,
            "observed_at": now,
        }
        self.storage.conn.execute(
            """
            INSERT INTO coverage_observations (
                observation_id, kind, name, adapter, principal_id, detail, observed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                observation_id,
                finding_kind,
                clean,
                adapter or "",
                principal.principal_id,
                finding_detail,
                now,
            ),
        )
        self.storage.append_event(
            event_id=_new_id("evt"),
            entity_type="coverage_observation",
            entity_id=observation_id,
            event_type="coverage.bypass_observed",
            task_id=None,
            goal_id=None,
            payload={
                "kind": finding_kind,
                "name": clean,
                "adapter": adapter or "",
                "principal_id": principal.principal_id,
                "detail": finding_detail,
                "claimed": bool(claimed),
            },
            signing_key=signer,
        )
        self.storage.conn.commit()
        return observation

    def build_coverage_report(self) -> Dict[str, Any]:
        from flowtroupe.coverage import build_coverage_report

        inventory = self.list_coverage_inventory()
        findings = [
            {
                "kind": obs["kind"],
                "name": obs["name"],
                "detail": obs["detail"],
                "adapter": obs["adapter"],
                "principal_id": obs["principal_id"],
                "observed_at": obs["observed_at"],
            }
            for obs in self.list_coverage_observations()
        ]
        return build_coverage_report(
            generated_at=utc_now().isoformat(),
            inventory=inventory,
            findings=findings,
        )

    # ------------------------------------------------------------------
    # Internal row mappers
    # ------------------------------------------------------------------

    def _row_to_task(self, r: Any) -> Task:
        return Task(
            task_id=r["task_id"],
            goal_id=r["goal_id"],
            parent_task_id=r["parent_task_id"],
            from_principal_id=r["from_principal_id"],
            to_principal_id=r["to_principal_id"],
            idempotency_key=r["idempotency_key"],
            title=r["title"],
            payload=json.loads(r["payload_json"]),
            status=TaskStatus(r["status"]),
            trace_id=r["trace_id"],
            span_id=r["span_id"],
            created_at=_parse_dt(r["created_at"]) or utc_now(),
            updated_at=_parse_dt(r["updated_at"]) or utc_now(),
        )

    def _row_to_action(self, r: Any) -> Action:
        return Action(
            action_id=r["action_id"],
            task_id=r["task_id"],
            goal_id=r["goal_id"],
            action_type=ActionType(r["action_type"]),
            target=r["target"],
            content=json.loads(r["content_json"]),
            content_hash=r["content_hash"],
            status=ActionStatus(r["status"]),
            created_by=r["created_by"],
            created_by_kind=r["created_by_kind"] if "created_by_kind" in r.keys() else "agent",
            action_label=r["action_label"] if "action_label" in r.keys() else None,
            receipt=json.loads(r["receipt_json"]) if r["receipt_json"] else None,
            unapproved_execution=bool(r["unapproved_execution"]),
            tainted=bool(r["tainted"]) if "tainted" in r.keys() else False,
            taint_source_ids=json.loads(r["taint_source_ids_json"] or "[]") if "taint_source_ids_json" in r.keys() else [],
            created_at=_parse_dt(r["created_at"]) or utc_now(),
            updated_at=_parse_dt(r["updated_at"]) or utc_now(),
        )

    # ------------------------------------------------------------------
    # Causal provenance graph (P0-H / P0-I)
    # ------------------------------------------------------------------

    def _task_ancestor_ids(self, task_id: Optional[str]) -> List[str]:
        chain: List[str] = []
        seen: set[str] = set()
        cur = task_id
        while cur and cur not in seen:
            seen.add(cur)
            chain.append(cur)
            task = self.get_task(cur)
            cur = task.parent_task_id if task is not None else None
        return chain

    def observed_input_ids_for_value(
        self,
        task_id: str,
        value: Any,
        *,
        goal_id: Optional[str] = None,
    ) -> List[str]:
        """Return input ids whose content hash appears in ``value`` (observable data-flow)."""
        hashes = collect_observable_hashes(value)
        if not hashes:
            return []
        task = self.get_task(task_id)
        resolved_goal = goal_id or (task.goal_id if task is not None else None)
        candidates: List[InputProvenance] = []
        seen: set[str] = set()
        for tid in self._task_ancestor_ids(task_id):
            for rec in self.list_inputs(task_id=tid):
                if rec.input_id not in seen:
                    seen.add(rec.input_id)
                    candidates.append(rec)
        if resolved_goal:
            for rec in self.list_inputs(goal_id=resolved_goal):
                if rec.input_id not in seen:
                    seen.add(rec.input_id)
                    candidates.append(rec)
        return [rec.input_id for rec in candidates if rec.content_hash in hashes]

    def _ensure_provenance_node(
        self,
        *,
        kind: str,
        ref_id: str,
        signer: SigningKey,
        content_hash: str = "",
        trust_level: str = "",
        principal_id: str = "",
        task_id: Optional[str] = None,
        goal_id: Optional[str] = None,
        recorded_at: Optional[str] = None,
    ) -> str:
        nid = node_id_for(kind, ref_id)
        if self._provenance_node_ids is None:
            self._provenance_node_ids = set()
        if nid in self._provenance_node_ids:
            return nid
        existing = self.storage.conn.execute(
            "SELECT 1 FROM provenance_nodes WHERE node_id = ?",
            (nid,),
        ).fetchone()
        if existing is not None:
            self._provenance_node_ids.add(nid)
            return nid
        stamp = recorded_at or utc_now().isoformat()
        self.storage.conn.execute(
            """
            INSERT INTO provenance_nodes (
                node_id, kind, ref_id, content_hash, trust_level,
                principal_id, task_id, goal_id, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                nid,
                kind,
                ref_id,
                content_hash or "",
                trust_level or "",
                principal_id or "",
                task_id,
                goal_id,
                stamp,
            ),
        )
        self._provenance_batch_nodes.append(
            {
                "node_id": nid,
                "kind": kind,
                "ref_id": ref_id,
                "content_hash": content_hash or "",
                "trust_level": trust_level or "",
                "principal_id": principal_id or "",
                "task_id": task_id,
                "goal_id": goal_id,
            }
        )
        self._provenance_node_ids.add(nid)
        return nid

    def _record_provenance_edge(
        self,
        *,
        src_node_id: str,
        dst_node_id: str,
        influence_type: str,
        evidence: str,
        signer: SigningKey,
        task_id: Optional[str] = None,
        goal_id: Optional[str] = None,
        confidence: Optional[float] = None,
    ) -> str:
        edge_id = _new_id("ped")
        stamp = utc_now().isoformat()
        conf = float(confidence if confidence is not None else influence_confidence(influence_type))
        self.storage.conn.execute(
            """
            INSERT INTO provenance_edges (
                edge_id, src_node_id, dst_node_id, influence_type, evidence,
                confidence, claims_llm_influence, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                edge_id,
                src_node_id,
                dst_node_id,
                influence_type,
                evidence,
                conf,
                stamp,
            ),
        )
        self._provenance_batch_edges.append(
            {
                "edge_id": edge_id,
                "src_node_id": src_node_id,
                "dst_node_id": dst_node_id,
                "influence_type": influence_type,
                "evidence": evidence,
                "confidence": conf,
                "claims_llm_influence": False,
            }
        )
        return edge_id

    def _take_provenance_batch(self) -> Dict[str, Any]:
        payload = {
            "nodes": list(self._provenance_batch_nodes),
            "edges": list(self._provenance_batch_edges),
        }
        self._provenance_batch_nodes = []
        self._provenance_batch_edges = []
        return payload

    def _record_input_provenance_graph(
        self, *, rec: InputProvenance, signer: SigningKey
    ) -> Dict[str, Any]:
        trust = rec.source_type.value
        inp_node = self._ensure_provenance_node(
            kind="input",
            ref_id=rec.input_id,
            signer=signer,
            content_hash=rec.content_hash,
            trust_level=trust,
            principal_id=rec.recorded_by,
            task_id=rec.task_id,
            goal_id=rec.goal_id,
            recorded_at=rec.recorded_at.isoformat(),
        )
        task_node = self._ensure_provenance_node(
            kind="task",
            ref_id=rec.task_id,
            signer=signer,
            principal_id=rec.recorded_by,
            task_id=rec.task_id,
            goal_id=rec.goal_id,
        )
        self._ensure_provenance_node(
            kind="principal",
            ref_id=rec.recorded_by,
            signer=signer,
            principal_id=rec.recorded_by,
            task_id=rec.task_id,
            goal_id=rec.goal_id,
        )
        influence = (
            InfluenceType.INHERITED.value if rec.tainted else InfluenceType.UNVERIFIED.value
        )
        evidence = "task_scope_taint" if rec.tainted else "context_presence"
        self._record_provenance_edge(
            src_node_id=inp_node,
            dst_node_id=task_node,
            influence_type=influence,
            evidence=evidence,
            signer=signer,
            task_id=rec.task_id,
            goal_id=rec.goal_id,
        )
        return self._take_provenance_batch()

    def _record_handoff_provenance(
        self,
        *,
        task: Task,
        handoff: Handoff,
        parent_task_id: Optional[str],
        tainted: bool,
        taint_source_ids: Sequence[str],
        signer: SigningKey,
    ) -> Dict[str, Any]:
        task_node = self._ensure_provenance_node(
            kind="task",
            ref_id=task.task_id,
            signer=signer,
            principal_id=task.to_principal_id,
            task_id=task.task_id,
            goal_id=task.goal_id,
            recorded_at=task.created_at.isoformat(),
        )
        hof_node = self._ensure_provenance_node(
            kind="handoff",
            ref_id=handoff.handoff_id,
            signer=signer,
            principal_id=handoff.from_principal_id,
            task_id=task.task_id,
            goal_id=task.goal_id,
            recorded_at=handoff.created_at.isoformat(),
        )
        self._ensure_provenance_node(
            kind="principal",
            ref_id=task.from_principal_id,
            signer=signer,
            principal_id=task.from_principal_id,
            goal_id=task.goal_id,
        )
        self._ensure_provenance_node(
            kind="principal",
            ref_id=task.to_principal_id,
            signer=signer,
            principal_id=task.to_principal_id,
            goal_id=task.goal_id,
        )
        self._record_provenance_edge(
            src_node_id=hof_node,
            dst_node_id=task_node,
            influence_type=InfluenceType.INHERITED.value,
            evidence="handoff_taint" if tainted else "handoff_assignment",
            signer=signer,
            task_id=task.task_id,
            goal_id=task.goal_id,
        )
        if parent_task_id:
            parent_node = self._ensure_provenance_node(
                kind="task",
                ref_id=parent_task_id,
                signer=signer,
                task_id=parent_task_id,
                goal_id=task.goal_id,
            )
            self._record_provenance_edge(
                src_node_id=parent_node,
                dst_node_id=task_node,
                influence_type=InfluenceType.INHERITED.value,
                evidence="handoff_taint" if tainted else "handoff_parent",
                signer=signer,
                task_id=task.task_id,
                goal_id=task.goal_id,
            )
            for rec in self.list_inputs(task_id=parent_task_id):
                inp_node = self._ensure_provenance_node(
                    kind="input",
                    ref_id=rec.input_id,
                    signer=signer,
                    content_hash=rec.content_hash,
                    trust_level=rec.source_type.value,
                    principal_id=rec.recorded_by,
                    task_id=rec.task_id,
                    goal_id=rec.goal_id,
                    recorded_at=rec.recorded_at.isoformat(),
                )
                self._record_provenance_edge(
                    src_node_id=inp_node,
                    dst_node_id=task_node,
                    influence_type=(
                        InfluenceType.INHERITED.value
                        if rec.tainted
                        else InfluenceType.UNVERIFIED.value
                    ),
                    evidence="handoff_taint" if rec.tainted else "context_presence",
                    signer=signer,
                    task_id=task.task_id,
                    goal_id=task.goal_id,
                )
        for sid in taint_source_ids:
            if sid.startswith(("principal:", "handoff:", "draft:")):
                continue
            src_kind = "memory" if str(sid).startswith("mem") else "input"
            src_node = node_id_for(src_kind, sid)
            exists = self.storage.conn.execute(
                "SELECT 1 FROM provenance_nodes WHERE node_id = ?", (src_node,)
            ).fetchone()
            if exists is None:
                src_node = self._ensure_provenance_node(
                    kind="input",
                    ref_id=sid,
                    signer=signer,
                    task_id=task.task_id,
                    goal_id=task.goal_id,
                    trust_level="untrusted",
                )
            self._record_provenance_edge(
                src_node_id=src_node,
                dst_node_id=task_node,
                influence_type=InfluenceType.INHERITED.value,
                evidence="handoff_taint",
                signer=signer,
                task_id=task.task_id,
                goal_id=task.goal_id,
            )
        return self._take_provenance_batch()

    def _record_action_provenance(
        self,
        *,
        action: Action,
        observed_input_ids: Sequence[str],
        signer: SigningKey,
    ) -> Dict[str, Any]:
        action_node = self._ensure_provenance_node(
            kind="action",
            ref_id=action.action_id,
            signer=signer,
            content_hash=action.content_hash,
            principal_id=action.created_by,
            task_id=action.task_id,
            goal_id=action.goal_id,
            recorded_at=action.created_at.isoformat(),
        )
        task_node = self._ensure_provenance_node(
            kind="task",
            ref_id=action.task_id,
            signer=signer,
            principal_id=action.created_by,
            task_id=action.task_id,
            goal_id=action.goal_id,
        )
        self._record_provenance_edge(
            src_node_id=task_node,
            dst_node_id=action_node,
            influence_type=InfluenceType.INHERITED.value,
            evidence="task_scope_taint" if action.tainted else "task_scope",
            signer=signer,
            task_id=action.task_id,
            goal_id=action.goal_id,
        )
        observed = set(observed_input_ids)
        taint_ids = set(action.taint_source_ids)
        ancestor_ids = set(self._task_ancestor_ids(action.task_id))
        scope_inputs: List[InputProvenance] = []
        seen: set[str] = set()
        for tid in ancestor_ids:
            for rec in self.list_inputs(task_id=tid):
                if rec.input_id not in seen:
                    seen.add(rec.input_id)
                    scope_inputs.append(rec)
        for rec in self.list_inputs(goal_id=action.goal_id):
            if rec.input_id not in seen:
                seen.add(rec.input_id)
                scope_inputs.append(rec)
        for rec in scope_inputs:
            if rec.input_id in observed:
                influence = InfluenceType.OBSERVED_DATA_FLOW.value
                evidence = "content_hash_match"
            elif rec.input_id in taint_ids or (rec.tainted and rec.task_id in ancestor_ids):
                influence = InfluenceType.INHERITED.value
                evidence = "task_scope_taint"
            elif rec.task_id in ancestor_ids:
                influence = InfluenceType.UNVERIFIED.value
                evidence = "context_presence"
            else:
                continue
            inp_node = self._ensure_provenance_node(
                kind="input",
                ref_id=rec.input_id,
                signer=signer,
                content_hash=rec.content_hash,
                trust_level=rec.source_type.value,
                principal_id=rec.recorded_by,
                task_id=rec.task_id,
                goal_id=rec.goal_id,
                recorded_at=rec.recorded_at.isoformat(),
            )
            self._record_provenance_edge(
                src_node_id=inp_node,
                dst_node_id=action_node,
                influence_type=influence,
                evidence=evidence,
                signer=signer,
                task_id=action.task_id,
                goal_id=action.goal_id,
            )
        return self._take_provenance_batch()

    def _record_approval_provenance(
        self, *, approval: Approval, action: Action, signer: SigningKey
    ) -> Dict[str, Any]:
        action_node = self._ensure_provenance_node(
            kind="action",
            ref_id=action.action_id,
            signer=signer,
            content_hash=action.content_hash,
            principal_id=action.created_by,
            task_id=action.task_id,
            goal_id=action.goal_id,
        )
        apr_node = self._ensure_provenance_node(
            kind="approval",
            ref_id=approval.approval_id,
            signer=signer,
            content_hash=approval.content_hash,
            trust_level=approval.decision.value,
            principal_id=approval.approver_id,
            task_id=action.task_id,
            goal_id=action.goal_id,
            recorded_at=approval.decided_at.isoformat(),
        )
        self._ensure_provenance_node(
            kind="principal",
            ref_id=approval.approver_id,
            signer=signer,
            principal_id=approval.approver_id,
            trust_level="human",
            goal_id=action.goal_id,
        )
        self._record_provenance_edge(
            src_node_id=action_node,
            dst_node_id=apr_node,
            influence_type="approval",
            evidence="human_approval",
            signer=signer,
            task_id=action.task_id,
            goal_id=action.goal_id,
            confidence=1.0,
        )
        return self._take_provenance_batch()

    def _assert_provenance_readable(self) -> None:
        if self.integrity_checks_required():
            ok, _count, reason = self.verify_chain()
            if not ok:
                raise LedgerIntegrityError(
                    "Provenance query blocked: ledger verification failed "
                    f"(fail closed): {reason}"
                )

    def _load_persisted_provenance_graph(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        nodes = [
            {
                "node_id": r["node_id"],
                "kind": r["kind"],
                "ref_id": r["ref_id"],
                "content_hash": r["content_hash"] or "",
                "trust_level": r["trust_level"] or "",
                "principal_id": r["principal_id"] or "",
                "task_id": r["task_id"],
                "goal_id": r["goal_id"],
                "recorded_at": r["recorded_at"],
            }
            for r in self.storage.conn.execute(
                "SELECT * FROM provenance_nodes ORDER BY recorded_at ASC, node_id ASC"
            ).fetchall()
        ]
        edges = [
            {
                "edge_id": r["edge_id"],
                "src_node_id": r["src_node_id"],
                "dst_node_id": r["dst_node_id"],
                "influence_type": r["influence_type"],
                "evidence": r["evidence"],
                "confidence": float(r["confidence"]),
                "claims_llm_influence": bool(r["claims_llm_influence"]),
                "recorded_at": r["recorded_at"],
            }
            for r in self.storage.conn.execute(
                "SELECT * FROM provenance_edges ORDER BY recorded_at ASC, edge_id ASC"
            ).fetchall()
        ]
        return nodes, edges

    def export_provenance_graph(
        self,
        *,
        action_id: Optional[str] = None,
        input_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        task_id: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Return the persistent causal provenance graph, optionally filtered."""
        return self.trace_provenance(
            action_id=action_id,
            input_id=input_id,
            agent_id=agent_id,
            task_id=task_id,
            since=since,
            until=until,
        )

    def trace_provenance(
        self,
        *,
        action_id: Optional[str] = None,
        input_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        task_id: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Forensic query: which untrusted input reached an action, through which agents, and who approved it.

        Missing action or input ids fail closed. Context presence is labeled
        ``unverified`` and is never reported as LLM reasoning influence.
        """
        self._assert_provenance_readable()
        query = {
            "action_id": action_id,
            "input_id": input_id,
            "agent_id": agent_id,
            "task_id": task_id,
            "since": since,
            "until": until,
        }
        if action_id:
            if self.get_action(action_id) is None:
                raise NotFoundError(f"Action not found: {action_id}")
        if input_id:
            row = self.storage.conn.execute(
                "SELECT input_id FROM input_provenance WHERE input_id = ?", (input_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Input not found: {input_id}")
        if task_id and self.get_task(task_id) is None:
            raise NotFoundError(f"Task not found: {task_id}")
        if agent_id and self.get_principal(agent_id) is None:
            raise NotFoundError(f"Principal not found: {agent_id}")

        nodes, edges = self._load_persisted_provenance_graph()
        since_dt = parse_time_bound(since)
        until_dt = parse_time_bound(until)
        nodes, edges = filter_graph_by_time(nodes, edges, since=since_dt, until=until_dt)

        if action_id or input_id or agent_id or task_id:
            selected_ids: set[str] = set()
            seed: List[str] = []
            if action_id:
                seed.append(node_id_for("action", action_id))
            if input_id:
                seed.append(node_id_for("input", input_id))
            if task_id:
                seed.append(node_id_for("task", task_id))
            if agent_id:
                seed.append(node_id_for("principal", agent_id))
                for node in nodes:
                    if node.get("principal_id") == agent_id:
                        seed.append(node["node_id"])
            adjacency: Dict[str, set[str]] = {}
            for edge in edges:
                adjacency.setdefault(edge["src_node_id"], set()).add(edge["dst_node_id"])
                adjacency.setdefault(edge["dst_node_id"], set()).add(edge["src_node_id"])
            stack = list(seed)
            while stack:
                cur = stack.pop()
                if cur in selected_ids:
                    continue
                selected_ids.add(cur)
                stack.extend(adjacency.get(cur, ()))
            nodes = [n for n in nodes if n["node_id"] in selected_ids]
            node_ids = {n["node_id"] for n in nodes}
            edges = [
                e
                for e in edges
                if e["src_node_id"] in node_ids and e["dst_node_id"] in node_ids
            ]

        payload = empty_trace_payload(query=query)
        payload["nodes"] = nodes
        payload["edges"] = edges
        payload["claims_llm_influence"] = False
        payload["honesty"] = HONESTY_NOTICE
        payload["format"] = PROVENANCE_FORMAT
        payload["schema_version"] = PROVENANCE_SCHEMA_VERSION

        untrusted = [
            n
            for n in nodes
            if n.get("kind") == "input" and n.get("trust_level") == "untrusted"
        ]
        agents = unique_preserve(
            n.get("principal_id") or ""
            for n in nodes
            if n.get("kind") in {"principal", "action", "task", "handoff", "input"}
            and n.get("principal_id")
        )
        approvals = []
        for node in nodes:
            if node.get("kind") != "approval":
                continue
            approvals.append(
                {
                    "approval_id": node.get("ref_id"),
                    "approver_id": node.get("principal_id"),
                    "decision": node.get("trust_level"),
                    "content_hash": node.get("content_hash"),
                }
            )
        influence_types = unique_preserve(
            e.get("influence_type") or ""
            for e in edges
            if e.get("influence_type")
            in {
                InfluenceType.OBSERVED_DATA_FLOW.value,
                InfluenceType.INHERITED.value,
                InfluenceType.UNVERIFIED.value,
            }
        )
        reaching = []
        if action_id:
            action_node = node_id_for("action", action_id)
            inbound = {
                e["src_node_id"]: e
                for e in edges
                if e["dst_node_id"] == action_node
            }
            for node in untrusted:
                edge = inbound.get(node["node_id"])
                if edge is None:
                    continue
                reaching.append(
                    {
                        "input_id": node["ref_id"],
                        "content_hash": node.get("content_hash"),
                        "producing_principal": node.get("principal_id"),
                        "influence_type": edge.get("influence_type"),
                        "evidence": edge.get("evidence"),
                        "confidence": edge.get("confidence"),
                        "claims_llm_influence": False,
                    }
                )
        payload["untrusted_inputs"] = untrusted
        payload["agents"] = agents
        payload["approvals"] = approvals
        payload["answer"] = {
            "untrusted_inputs_reaching_action": reaching,
            "intermediate_agents": agents,
            "human_approvers": unique_preserve(
                a.get("approver_id") or "" for a in approvals if a.get("decision") == "approved"
            ),
            "influence_types_present": influence_types,
        }
        return payload
