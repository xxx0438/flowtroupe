# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Minimal stdio MCP servers (JSON-RPC 2.0) for FlowTroupe.

Surface separation:
- LedgerMCPServer (flowtroupe-mcp): 23 agent-facing tools bound to an authenticated
  principal's Ed25519 SigningKey. Contains NO human-only admin/approval/grant tools,
  and never accepts caller-asserted identity fields or arbitrary OTLP push URLs.
- AdminMCPServer (flowtroupe-admin-mcp): 20 human/admin-only tools bound to a
  registered human principal's Ed25519 SigningKey for principal registration,
  permission grants/revocations, permission templates, policy dry-run, approvals,
  signed checkpoints, coverage inventory/report, provenance trace/export, and verification.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

from flowtroupe.auth import Checkpoint, SigningKey
from flowtroupe.errors import (
    ApprovalRequiredError,
    AuthenticationError,
    HumanApprovalOnlyError,
    LedgerError,
)
from flowtroupe.ledger import RunLedger
from flowtroupe.models import GateMode, PrincipalKind
from flowtroupe.policy import Policy

__version__ = "0.13.0"
SERVER_NAME = "flowtroupe"
ADMIN_SERVER_NAME = "flowtroupe-admin"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
LATEST_PROTOCOL_VERSION = "2025-06-18"

AGENT_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "ledger_assign_task",
        "title": "Assign Task with Deduplication",
        "description": (
            "Assign a task from the authenticated caller principal to a target principal "
            "with duplicate-assignment deduplication on (goal_id, to_principal_id, idempotency_key) "
            "and W3C traceparent propagation. Repeated calls append a deduplicated handoff record."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal_id": {"type": "string", "description": "Business goal identifier."},
                "to_principal_id": {"type": "string", "description": "Recipient principal ID."},
                "idempotency_key": {
                    "type": "string",
                    "description": "Deduplication key for this assignment.",
                },
                "title": {"type": "string", "description": "Short task summary."},
                "payload": {"type": "object", "description": "Structured task arguments."},
                "parent_task_id": {"type": "string", "description": "Optional parent task ID."},
                "channel": {
                    "type": "string",
                    "enum": ["mcp", "a2a", "queue", "schedule", "human", "direct"],
                    "default": "mcp", "description": "Transport used for the handoff."},
                "traceparent": {
                    "type": "string",
                    "description": "Optional W3C traceparent header.",
                },
            },
            "required": ["goal_id", "to_principal_id", "idempotency_key", "title"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_register_action",
        "title": "Register External Side-Effect Action Draft",
        "description": (
            "Register an external side-effect action as a draft (or immediately awaiting_approval) "
            "signed by and attributed to the authenticated caller principal. Computes a canonical "
            "SHA-256 hash covering action_type, target, and content."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Task this external side effect belongs to."},
                "action_type": {
                    "type": "string",
                    "enum": [
                        "email",
                        "post",
                        "comment",
                        "dm",
                        "ticket",
                        "webhook",
                        "api_write",
                        "other",
                    ], "description": "Real action type. Permissions match this value; action_label cannot replace it."},
                "target": {"type": "string", "default": "", "description": "Destination of the side effect, such as an email address, URL, or resource ID."},
                "content": {"description": "Action payload (string or JSON object)."},
                "submit_for_approval": {"type": "boolean", "default": False, "description": "If true, place the draft directly in awaiting_approval."},
                "action_label": {
                    "type": "string",
                    "description": (
                        "Optional narrowing label (e.g. 'newsletter' for 'email:newsletter' "
                        "or custom label when action_type='other'). Cannot override action_type."
                    ),
                },
                "input_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional provenance input or shared-memory event IDs used to draft this action.",
                },
            },
            "required": ["task_id", "action_type", "content"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_request_approval",
        "title": "Request Human Approval for Action",
        "description": (
            "Move an existing draft action into awaiting_approval so a registered human "
            "can review and approve it out-of-band via the CLI or admin MCP server."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"action_id": {"type": "string", "description": "Draft action to move into awaiting_approval."}},
            "required": ["action_id"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_execute_action",
        "title": "Gate-Check and Execute Action",
        "description": (
            "Gate-check and record execution of an action attributed to the authenticated "
            "caller principal. Agent actions inside human-granted permissions pass; outside "
            "permissions are blocked in block mode without a valid human approval matching "
            "the action's binding hash. Rejected, cancelled, and failed actions never execute."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_id": {"type": "string", "description": "Action to gate-check and record as executed."},
                "receipt": {
                    "type": "object",
                    "description": "External execution receipt (message ID, URL, HTTP status).",
                },
                "credential_refs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional credential reference identifiers (e.g. 'env:SMTP_KEY') used during execution.",
                },
            },
            "required": ["action_id"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_list_pending_approvals",
        "title": "List Actions Awaiting Approval",
        "description": "List all actions currently in awaiting_approval status, optionally filtered by goal_id.",
        "inputSchema": {
            "type": "object",
            "properties": {"goal_id": {"type": "string", "description": "Optional goal filter."}},
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_get_causal_chain",
        "title": "Get Cross-Agent Causal Chain",
        "description": (
            "Reconstruct the full causal chain (ancestor tasks, handoffs, actions, approvals, "
            "decisions, BoxRouter executions, outcomes, and hash-chained events) for a task_id or action_id."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Task whose causal chain should be reconstructed. Provide task_id or action_id."},
                "action_id": {"type": "string", "description": "Action whose causal chain should be reconstructed. Provide task_id or action_id."},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_attach_decision",
        "title": "Attach Structured Decision Reference",
        "description": (
            "Attach a structured decision reference (e.g. from Jev/InquiryOS) to a task, "
            "recording choice, confidence, alternatives summary, and model version."
            " Agents may write only to tasks they sent or are assigned to; humans and CI are not restricted."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Task to attach the decision reference to."},
                "choice": {"type": "string", "description": "Selected option or decision label."},
                "confidence": {"type": "number", "minimum": 0, "maximum": 1, "description": "Confidence score between 0 and 1."},
                "source": {"type": "string", "default": "jev", "description": "Decision source label. Defaults to jev."},
                "alternatives_summary": {"type": "array", "items": {"type": "string"}, "description": "Short summaries of alternatives that were not selected."},
                "model_version": {"type": "string", "default": "", "description": "Model or classifier version that produced the decision."},
                "jev_classification": {
                    "type": "object",
                    "description": "Optional raw Jev classification dict; when given, choice/confidence are extracted automatically.",
                },
            },
            "required": ["task_id"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_import_boxrouter_execution",
        "title": "Import BoxRouter Sandbox Execution Record",
        "description": (
            "Import a BoxRouter execution record (provider, sandbox_id, job_id, egress policy, "
            "egress_blocked, status, exit_code, cost) and link it to a task."
            " Agents may write only to tasks they sent or are assigned to; humans and CI are not restricted."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Task to link the BoxRouter execution record to."},
                "record": {"type": "object", "description": "Raw BoxRouter execution record JSON."},
            },
            "required": ["task_id", "record"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_record_outcome",
        "title": "Record Down-Stream Outcome",
        "description": (
            "Record a downstream outcome (e.g. human reply, approval, bounce, or Jev label export) "
            "linked to an action_id and/or task_id."
            " Agents may write only to tasks they sent or are assigned to; humans and CI are not restricted."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "outcome_type": {"type": "string", "description": "Outcome kind, such as reply, approval, bounce, or label export."},
                "action_id": {"type": "string", "description": "Action this outcome belongs to."},
                "task_id": {"type": "string", "description": "Task this outcome belongs to."},
                "source": {"type": "string", "default": "human", "description": "Who reported the outcome. Defaults to human."},
                "labels": {"type": "object", "description": "Optional structured outcome labels."},
                "consented": {"type": "boolean", "default": False, "description": "Whether the outcome data was provided with consent. Defaults to false."},
                "jev_labels_export": {
                    "type": "object",
                    "description": "Optional Jev export_labels JSON payload.",
                },
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_export_otel",
        "title": "Export OpenTelemetry OTLP/JSON",
        "description": "Export tasks, handoffs, actions, approvals, and BoxRouter executions as OpenTelemetry OTLP/JSON spans.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal_id": {"type": "string", "description": "Optional goal filter."},
                "task_id": {"type": "string", "description": "Optional task filter."},
                "service_name": {"type": "string", "default": "flowtroupe", "description": "OpenTelemetry service.name. Defaults to flowtroupe."},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_get_summary",
        "title": "Get Run Ledger Summary",
        "description": "Return counts of tasks, handoffs, deduplicated assignments, actions by status, and ledger verification status.",
        "inputSchema": {
            "type": "object",
            "properties": {"goal_id": {"type": "string", "description": "Optional goal filter."}},
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_detect_faults",
        "title": "Detect Multi-Agent Coordination Faults",
        "description": (
            "Scan the run ledger for 7 coordination faults: duplicate side effects, duplicate "
            "assignments, handoff loops, deadlocks, stalled approvals, conflicting instructions, "
            "and stale tasks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal_id": {"type": "string", "description": "Optional goal filter."},
                "stale_threshold_seconds": {"type": "integer", "minimum": 1, "default": 3600, "description": "Age in seconds after which an active task is stale. Defaults to 3600."},
                "approval_wait_threshold_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 1800, "description": "Wait in seconds after which an approval is stalled. Defaults to 1800."},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_record_cost",
        "title": "Record Token or Compute Cost",
        "description": "Record LLM token or compute/API cost attributed to the authenticated caller principal and linked to a task and goal. Agents may record costs only for tasks they sent or are assigned to, and only for themselves.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Task the cost belongs to."},
                "cost_usd": {"type": "number", "minimum": 0, "description": "Cost in US dollars."},
                "category": {
                    "type": "string",
                    "enum": ["llm_tokens", "sandbox", "api_call", "other"],
                    "default": "llm_tokens", "description": "Cost category."},
                "input_tokens": {"type": "integer", "minimum": 0, "default": 0, "description": "Input token count, if known."},
                "output_tokens": {"type": "integer", "minimum": 0, "default": 0, "description": "Output token count, if known."},
                "source": {"type": "string", "default": "agent", "description": "Source label for the cost record."},
                "metadata": {"type": "object", "description": "Optional non-secret metadata."},
            },
            "required": ["task_id", "cost_usd"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_get_cost_rollup",
        "title": "Get Per-Goal Cost Rollup & Budget Alerts",
        "description": (
            "Roll up total USD and token costs per business goal (including BoxRouter sandbox "
            "execution costs) with per-principal and per-category breakdowns plus budget alerts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"goal_id": {"type": "string", "description": "Optional goal filter. Omit to roll up every goal."}},
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_push_otel",
        "title": "Push OTLP/JSON Spans to Operator-Configured Collector",
        "description": (
            "Push FlowTroupe OTLP/JSON spans via HTTP POST to the operator-configured "
            "OTLP/HTTP collector endpoint (--otlp-endpoint / FLOWTROUPE_OTLP_ENDPOINT) "
            "with exponential-backoff retries and secret-header redaction."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "timeout_seconds": {"type": "number", "minimum": 0.1, "default": 10.0, "description": "HTTP timeout in seconds. Defaults to 10."},
                "max_retries": {"type": "integer", "minimum": 0, "maximum": 10, "default": 3, "description": "Maximum retry attempts on 429, 5xx, or network errors. Defaults to 3."},
                "goal_id": {"type": "string", "description": "Optional goal filter."},
                "task_id": {"type": "string", "description": "Optional task filter."},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    },
    {
        "name": "ledger_list_permissions",
        "title": "List Human-Granted Agent Permissions",
        "description": (
            "List permissions granted to agents (read-only), optionally filtered by agent_id "
            "and whether revoked or expired permissions are included."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string", "description": "Optional agent filter."},
                "include_inactive": {"type": "boolean", "default": True, "description": "Include revoked or expired permissions. Defaults to true."},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_record_input",
        "title": "Record Input Provenance",
        "description": "Record trusted or untrusted input provenance linked to a task for prompt-injection taint tracking.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Task that received the input."},
                "source_type": {"type": "string", "enum": ["trusted", "untrusted"], "description": "trusted or untrusted. Only human, CI, or system principals may mark an input trusted."},
                "source_label": {"type": "string", "description": "Optional label describing where the input came from."},
                "content": {"description": "Input content. Stored for provenance; exports omit free text by default."},
                "metadata": {"type": "object", "description": "Optional non-secret metadata."},
            },
            "required": ["task_id", "source_type", "content"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_record_credential_use",
        "title": "Record Credential Reference Use",
        "description": "Record a signed audit event naming a credential or secret reference used by an action (never raw secret values). Agents may reference only tasks they sent or are assigned to, and actions on those tasks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "credential_ref": {"type": "string", "description": "Credential reference such as env:SMTP_KEY. Raw secret values are rejected."},
                "action_id": {"type": "string", "description": "Action that used the credential."},
                "task_id": {"type": "string", "description": "Task that used the credential."},
                "scope": {"type": "string", "description": "Optional scope the credential was used for."},
                "permission_id": {"type": "string", "description": "Optional permission that authorized the use."},
                "metadata": {"type": "object", "description": "Optional non-secret metadata."},
            },
            "required": ["credential_ref"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_record_memory_event",
        "title": "Record Shared Memory Write or Read",
        "description": "Record a signed shared-memory write or read with content hash, parent lineage, and taint propagation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "operation": {"type": "string", "enum": ["write", "read"], "description": "write or read."},
                "memory_key": {"type": "string", "description": "Shared-memory key."},
                "content": {"description": "Content written or read. A content hash is recorded for provenance."},
                "task_id": {"type": "string", "description": "Task associated with the memory event. Required for agent writes."},
                "goal_id": {"type": "string", "description": "Optional goal associated with the memory event."},
                "parent_memory_event_id": {"type": "string", "description": "Previous memory event this write follows. Agents cannot branch from a non-head write."},
                "memory_event_id": {"type": "string", "description": "For reads, the memory event being read."},
                "input_ids": {"type": "array", "items": {"type": "string"}, "description": "Optional input or memory event IDs that influenced this write."},
                "metadata": {"type": "object", "description": "Optional non-secret metadata."},
            },
            "required": ["operation", "memory_key"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_export_siem",
        "title": "Export SIEM OCSF JSONL",
        "description": "Export matching ledger events as OCSF v1.1-style JSON Lines for external SIEM ingestion and auditing.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal_id": {"type": "string", "description": "Optional goal filter."},
                "task_id": {"type": "string", "description": "Optional task filter."},
                "actor_id": {"type": "string", "description": "Optional actor filter."},
                "since": {"type": "string", "description": "Optional inclusive start time (ISO 8601)."},
                "until": {"type": "string", "description": "Optional inclusive end time (ISO 8601)."},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_replay_timeline",
        "title": "Replay Incident Timeline",
        "description": "Reconstruct an ordered incident timeline for a goal, task, actor, or time window with causal links and verification status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal_id": {"type": "string", "description": "Optional goal filter."},
                "task_id": {"type": "string", "description": "Optional task filter."},
                "actor_id": {"type": "string", "description": "Optional actor filter."},
                "since": {"type": "string", "description": "Optional inclusive start time (ISO 8601)."},
                "until": {"type": "string", "description": "Optional inclusive end time (ISO 8601)."},
                "verify": {"type": "boolean", "description": "Whether to include ledger verification status."},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_rollback_memory",
        "title": "Roll Back Shared-Memory Key",
        "description": (
            "Roll a shared-memory key back to a prior write, recording a signed lineage-preserving "
            "rollback event. Agents may roll back only their own prior writes within an active human-granted "
            "permission (other:memory_rollback); taint stays sticky for non-human principals."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "memory_key": {"type": "string", "description": "Shared-memory key to roll back."},
                "target_memory_event_id": {"type": "string", "description": "Earlier write of this key to restore."},
                "task_id": {"type": "string", "description": "Optional task associated with the rollback."},
                "goal_id": {"type": "string", "description": "Optional goal associated with the rollback."},
                "reason": {"type": "string", "description": "Optional reason recorded with the rollback."},
                "metadata": {"type": "object", "description": "Optional non-secret metadata."},
            },
            "required": ["memory_key", "target_memory_event_id"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_counterfactual_replay",
        "title": "Counterfactual Gate Replay (Read-Only)",
        "description": (
            "Re-evaluate recorded gate decisions read-only under hypothetical changes (denying actions, "
            "revoking or overriding permissions, marking inputs untrusted or memory tainted) and report "
            "which actions would have been blocked or required human approval. Never executes anything."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal_id": {"type": "string", "description": "Optional goal filter."},
                "task_id": {"type": "string", "description": "Optional task filter."},
                "actor_id": {"type": "string", "description": "Optional actor filter."},
                "since": {"type": "string", "description": "Optional inclusive start time (ISO 8601)."},
                "until": {"type": "string", "description": "Optional inclusive end time (ISO 8601)."},
                "deny_action_ids": {"type": "array", "items": {"type": "string"}, "description": "Action IDs to treat as denied in the hypothetical replay."},
                "revoke_permission_ids": {"type": "array", "items": {"type": "string"}, "description": "Permission IDs to treat as revoked in the hypothetical replay."},
                "grant_overrides": {"type": "object", "description": "Hypothetical permission overrides keyed by an existing permission ID. Supported fields: agent_id, action, target_pattern, require_untainted, expires_at, revoked (false ignores recorded revocations). Unknown IDs or unsupported fields are rejected.", "additionalProperties": {"type": "object", "properties": {"agent_id": {"type": "string"}, "action": {"type": "string"}, "target_pattern": {"type": ["string", "null"]}, "require_untainted": {"type": "boolean"}, "expires_at": {"type": ["string", "null"]}, "revoked": {"type": "boolean"}}, "additionalProperties": False}},
                "mark_inputs_untrusted": {"type": "array", "items": {"type": "string"}, "description": "Existing input IDs to treat as untrusted in the hypothetical replay. Unknown IDs are rejected."},
                "mark_memory_tainted": {"type": "array", "items": {"type": "string"}, "description": "Existing memory event IDs or memory keys to treat as tainted in the hypothetical replay. Unknown identifiers are rejected."},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]

# Keep TOOLS alias pointing to AGENT_TOOLS for callers inspecting default MCP tools.
TOOLS = AGENT_TOOLS

ADMIN_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "admin_register_principal",
        "title": "Register Principal with Ed25519 Public Key",
        "description": (
            "Register a new agent, human, or automation/CI principal with its Ed25519 public key. "
            "Signed by the authenticated human administrator bound to this admin MCP server."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "principal_id": {"type": "string", "description": "Unique principal ID."},
                "name": {"type": "string", "description": "Display name."},
                "kind": {
                    "type": "string",
                    "enum": ["agent", "human", "automation", "ci", "system"], "description": "Principal kind. Kind cannot be changed later except through admin_change_principal_kind."},
                "public_key": {
                    "type": "string",
                    "description": "Ed25519 public key in 'ed25519:<base64>' format.",
                },
                "platform": {"type": "string", "default": "generic", "description": "Optional platform label. Defaults to generic."},
                "metadata": {"type": "object", "description": "Optional non-secret metadata."},
            },
            "required": ["principal_id", "name", "kind", "public_key"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_change_principal_kind",
        "title": "Change Principal Kind (Audited)",
        "description": (
            "Explicitly change an existing principal's kind and record a signed "
            "principal.kind_changed event. Requires authenticated human administrator."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "principal_id": {"type": "string", "description": "Principal whose kind should change."},
                "new_kind": {
                    "type": "string",
                    "enum": ["agent", "human", "automation", "ci", "system"], "description": "New principal kind."},
                "reason": {"type": "string", "default": "", "description": "Optional audit reason."},
            },
            "required": ["principal_id", "new_kind"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_grant_permission",
        "title": "Grant Agent Permission",
        "description": (
            "Grant an agent a permission (agent, action, optional target_pattern, optional expiry). "
            "Signed by the authenticated human administrator bound to this admin MCP server."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string", "description": "Agent receiving the permission."},
                "action": {
                    "type": "string",
                    "description": "ActionType (e.g. 'email'), narrowed form ('email:newsletter'), or custom label for 'other'.",
                },
                "target_pattern": {"type": "string", "description": "Optional target pattern, such as a domain glob or email address."},
                "expires_in_seconds": {"type": "integer", "minimum": 1, "description": "Optional lifetime in seconds."},
                "require_untainted": {"type": "boolean", "description": "If true, tainted agent actions under this permission fall back to human approval."},
            },
            "required": ["agent_id", "action"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_revoke_permission",
        "title": "Revoke Agent Permission",
        "description": (
            "Revoke a previously granted agent permission. Signed by the authenticated human administrator."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"permission_id": {"type": "string", "description": "Permission to revoke."}},
            "required": ["permission_id"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_list_permissions",
        "title": "List Agent Permissions",
        "description": "List granted permissions, optionally filtered by agent_id and active state.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string", "description": "Optional agent filter."},
                "include_inactive": {"type": "boolean", "default": True, "description": "Include revoked or expired permissions. Defaults to true."},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_record_approval",
        "title": "Record Human Approval or Rejection",
        "description": (
            "Approve or reject an action currently in awaiting_approval status, bound to its "
            "canonical SHA-256 hash (covering action_type, target, and content). Signed by the "
            "authenticated human administrator."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_id": {"type": "string", "description": "Action in awaiting_approval status."},
                "decision": {"type": "string", "enum": ["approved", "rejected"], "description": "approved or rejected."},
                "content_hash": {"type": "string", "description": "Optional binding hash the approver reviewed. Must match the action if provided."},
                "reason": {"type": "string", "default": "", "description": "Optional reason recorded with the decision."},
                "expires_in_seconds": {"type": "integer", "minimum": 1, "description": "Optional approval lifetime in seconds."},
            },
            "required": ["action_id", "decision"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_list_pending_approvals",
        "title": "List Actions Awaiting Approval",
        "description": "List all actions currently in awaiting_approval status.",
        "inputSchema": {
            "type": "object",
            "properties": {"goal_id": {"type": "string", "description": "Optional goal filter."}},
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_create_checkpoint",
        "title": "Create Signed Ledger Checkpoint",
        "description": (
            "Sign and persist a head checkpoint (head_seq, event_count, head_hash) with the "
            "human administrator's Ed25519 key for export and external anchoring. When the operator "
            "configured RFC 3161 timestamping, the result also carries independent_timestamp: a "
            "verified token, or null if no TSA answered."
        ),
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_rollback_memory",
        "title": "Roll Back Shared-Memory Key (Human Admin)",
        "description": (
            "Human administrator rollback of any shared-memory key to a prior write, preserving signed "
            "lineage and restoring the target write's taint status."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "memory_key": {"type": "string", "description": "Shared-memory key to roll back."},
                "target_memory_event_id": {"type": "string", "description": "Earlier write of this key to restore."},
                "task_id": {"type": "string", "description": "Optional task associated with the rollback."},
                "goal_id": {"type": "string", "description": "Optional goal associated with the rollback."},
                "reason": {"type": "string", "description": "Optional reason recorded with the rollback."},
                "metadata": {"type": "object", "description": "Optional non-secret metadata."},
            },
            "required": ["memory_key", "target_memory_event_id"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_verify_ledger",
        "title": "Verify Ledger Hash Chain, Signatures & State",
        "description": (
            "Verify the SHA-256 hash chain, Ed25519 event signatures, sqlite_sequence tail "
            "truncation check, materialized state table reconciliation, optional external checkpoint, "
            "and stored RFC 3161 timestamps when timestamping is configured."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "anchor_checkpoint": {
                    "type": "object",
                    "description": "Optional externally stored Checkpoint JSON object to verify against.",
                }
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_clear_principal_taint",
        "title": "Clear Principal Taint (Human Admin)",
        "description": "Clear principal-level (agent session) taint on a registered principal (HUMAN-ONLY; signed event; reason required).",
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "principal_id": {"type": "string", "description": "Principal ID whose session taint should be cleared"},
                "reason": {"type": "string", "description": "Required human audit reason for clearing taint"},
            },
            "required": ["principal_id", "reason"],
        },
    },
    {
        "name": "admin_list_permission_templates",
        "title": "List Permission Templates",
        "description": (
            "List built-in permission templates (researcher, content-drafter, outbound-sender, "
            "code-agent, finance-procurement, admin). Optionally show one template in full."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "template": {"type": "string", "description": "Optional template id to show in full."},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_apply_permission_template",
        "title": "Preview or Apply a Permission Template",
        "description": (
            "Show the permission diff for applying a built-in template to an agent. "
            "Set preview=true to avoid writes. Applying grants missing permissions and "
            "records a signed permission.template_applied event."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "template": {"type": "string", "description": "Built-in permission template id."},
                "agent_id": {"type": "string", "description": "Agent that receives the grants."},
                "preview": {"type": "boolean", "default": False, "description": "If true, return the diff and do not write."},
                "replace": {"type": "boolean", "default": False, "description": "If true, revoke active grants that are not in the template."},
            },
            "required": ["template", "agent_id"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_policy_dry_run",
        "title": "Policy Dry-Run Against Recorded Operations",
        "description": (
            "Replay recorded ledger operations against a candidate policy and report what "
            "would be allowed, need approval, or be denied versus what actually happened. "
            "No side effects and no ledger writes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy": {"type": "object", "description": "Candidate policy mapping. May include permissions.grants."},
                "policy_yaml": {"type": "string", "description": "Candidate policy YAML text. Used when policy is omitted."},
                "since": {"type": "string", "description": "Optional ISO-8601 start timestamp."},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_list_coverage",
        "title": "List Enforcement Coverage Inventory",
        "description": (
            "List registered runtimes, adapters, tools, connectors, and external execution paths. "
            "Empty inventory means coverage is unknown. Agents cannot mark themselves covered."
        ),
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_coverage_report",
        "title": "Enforcement Coverage Report",
        "description": (
            "Return a versioned machine-readable coverage report. Always includes visibility_limits "
            "and universal_enforcement=false. This is a report, not a verify."
        ),
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_register_coverage_item",
        "title": "Register Coverage Inventory Item",
        "description": (
            "Human-only registration of a runtime, adapter, tool, connector, or external path, "
            "including explicit known-ungoverned paths. Does not let an agent mark itself covered."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["runtime", "adapter", "tool", "connector", "external_path"]},
                "name": {"type": "string"},
                "runtime_id": {"type": "string"},
                "adapter_id": {"type": "string"},
                "wrap_declared": {"type": "boolean"},
                "execute_path_declared": {"type": "boolean"},
                "egress_enforced": {"type": "boolean"},
                "known_ungoverned": {"type": "boolean"},
                "notes": {"type": "string"},
            },
            "required": ["kind", "name"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_assert_coverage",
        "title": "Assert Coverage Class",
        "description": (
            "Human-only coverage assertion: fully_governed, partially_governed, ungoverned, or unknown. "
            "fully_governed requires declared wrap, execute path, and enforced egress."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "item_id": {"type": "string"},
                "coverage_class": {
                    "type": "string",
                    "enum": ["fully_governed", "partially_governed", "ungoverned", "unknown"],
                },
                "wrap_declared": {"type": "boolean"},
                "execute_path_declared": {"type": "boolean"},
                "egress_enforced": {"type": "boolean"},
            },
            "required": ["item_id", "coverage_class"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_provenance_trace",
        "title": "Trace Causal Provenance",
        "description": (
            "Forensic query from an action, input, agent, task, or time range. Returns untrusted "
            "inputs, intermediate agents, and human approvers. Influence is labeled observed_data_flow, "
            "inherited, or unverified. Context presence is never treated as LLM reasoning influence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_id": {"type": "string"},
                "input_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "task_id": {"type": "string"},
                "since": {"type": "string"},
                "until": {"type": "string"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "admin_export_provenance",
        "title": "Export Provenance Graph",
        "description": (
            "Export the persistent causal provenance graph as JSON, GraphML, or DOT for incident "
            "investigation. Fails closed if ledger verification fails. Does not include raw confidential payloads."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "format": {"type": "string", "enum": ["json", "graphml", "dot"], "default": "json"},
                "action_id": {"type": "string"},
                "input_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "task_id": {"type": "string"},
                "since": {"type": "string"},
                "until": {"type": "string"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


class _BaseMCPServer:
    """Shared JSON-RPC 2.0 stdio transport for FlowTroupe MCP servers."""

    server_name: str = SERVER_NAME
    tools: List[Dict[str, Any]] = []

    def __init__(self, ledger: RunLedger, actor_key: SigningKey) -> None:
        self.ledger = ledger
        self.actor_key = actor_key

    def handle_request(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        if method == "notifications/initialized" or (
            req_id is None and str(method).startswith("notifications/")
        ):
            return None

        if method == "initialize":
            client_version = params.get("protocolVersion", LATEST_PROTOCOL_VERSION)
            version = (
                client_version
                if client_version in SUPPORTED_PROTOCOL_VERSIONS
                else LATEST_PROTOCOL_VERSION
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": self.server_name, "version": __version__},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.tools}}

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            meta = params.get("_meta") or {}
            return self._call_tool(req_id, tool_name, arguments, meta)

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _call_tool(
        self,
        req_id: Any,
        tool_name: str,
        args: Dict[str, Any],
        meta: Dict[str, Any],
    ) -> Dict[str, Any]:
        try:
            result = self._dispatch_tool(tool_name, args, meta)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(result, ensure_ascii=False, indent=2),
                        }
                    ],
                    "structuredContent": result,
                    "isError": False,
                },
            }
        except (LedgerError, ValueError, KeyError, TypeError, AttributeError) as exc:
            err_payload = {"error": type(exc).__name__, "message": str(exc)}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}
                    ],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            }

    def _dispatch_tool(
        self, tool_name: str, args: Dict[str, Any], meta: Dict[str, Any]
    ) -> Dict[str, Any]:
        raise NotImplementedError

    def serve_stdio(self) -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
                continue
            if not isinstance(req, dict):
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
                }
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
                continue
            resp = self.handle_request(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()


class LedgerMCPServer(_BaseMCPServer):
    """Agent-facing JSON-RPC 2.0 MCP server (23 tools; zero human-admin tools)."""

    server_name = SERVER_NAME
    tools = AGENT_TOOLS

    def __init__(
        self,
        ledger: RunLedger,
        actor_key: SigningKey,
        *,
        otlp_endpoint: Optional[str] = None,
        otlp_headers: Optional[Dict[str, str]] = None,
        otlp_allowed_endpoints: Optional[List[str]] = None,
    ) -> None:
        # Verify the bound principal is registered and matches its public key.
        ledger._authenticate_actor(actor_key, verb="start agent MCP server")
        super().__init__(ledger, actor_key)
        self.otlp_endpoint = otlp_endpoint
        self.otlp_headers = dict(otlp_headers) if otlp_headers else None
        self.otlp_allowed_endpoints = (
            list(otlp_allowed_endpoints) if otlp_allowed_endpoints is not None else None
        )

    def _dispatch_tool(
        self, tool_name: str, args: Dict[str, Any], meta: Dict[str, Any]
    ) -> Dict[str, Any]:
        if tool_name == "ledger_assign_task":
            tp = args.get("traceparent") or meta.get("traceparent")
            task, handoff, is_dup = self.ledger.assign_task(
                goal_id=args["goal_id"],
                from_principal_id=self.actor_key.principal_id,
                to_principal_id=args["to_principal_id"],
                idempotency_key=args["idempotency_key"],
                title=args["title"],
                payload=args.get("payload"),
                parent_task_id=args.get("parent_task_id"),
                channel=args.get("channel", "mcp"),
                traceparent=tp,
                tracestate=meta.get("tracestate"),
                actor=self.actor_key,
            )
            return {
                "task": task.model_dump(mode="json"),
                "handoff": handoff.model_dump(mode="json"),
                "is_duplicate": is_dup,
            }

        if tool_name == "ledger_register_action":
            act = self.ledger.register_action_draft(
                task_id=args["task_id"],
                action_type=args["action_type"],
                content=args["content"],
                actor=self.actor_key,
                target=args.get("target", ""),
                submit_for_approval=bool(args.get("submit_for_approval", False)),
                action_label=args.get("action_label"),
                input_ids=args.get("input_ids"),
            )
            return {"action": act.model_dump(mode="json")}

        if tool_name == "ledger_request_approval":
            act = self.ledger.request_approval(args["action_id"], actor=self.actor_key)
            return {"action": act.model_dump(mode="json")}

        if tool_name == "ledger_execute_action":
            pending = self.ledger.get_action(args["action_id"])
            observe_name = "ledger_execute_action"
            if pending is not None:
                observe_name = str(pending.action_label or pending.action_type.value)
            try:
                act = self.ledger.execute_action(
                    args["action_id"],
                    actor=self.actor_key,
                    receipt=args.get("receipt"),
                    credential_refs=args.get("credential_refs"),
                )
            except ApprovalRequiredError:
                try:
                    self.ledger.observe_execution_attempt(
                        name=observe_name,
                        actor=self.actor_key,
                        adapter="mcp",
                        claimed=False,
                    )
                except Exception:
                    pass
                raise
            try:
                self.ledger.observe_execution_attempt(
                    name=str(act.action_label or act.action_type.value),
                    actor=self.actor_key,
                    adapter="mcp",
                    claimed=True,
                )
            except Exception:
                pass
            return {"action": act.model_dump(mode="json")}

        if tool_name == "ledger_list_pending_approvals":
            pending = self.ledger.list_pending_approvals(goal_id=args.get("goal_id"))
            return {
                "count": len(pending),
                "pending": [a.model_dump(mode="json") for a in pending],
            }

        if tool_name == "ledger_get_causal_chain":
            return self.ledger.get_causal_chain(
                task_id=args.get("task_id"), action_id=args.get("action_id")
            )

        if tool_name == "ledger_attach_decision":
            if "jev_classification" in args and args["jev_classification"] is not None:
                dec = self.ledger.import_jev_decision(
                    task_id=args["task_id"],
                    classification=args["jev_classification"],
                    actor=self.actor_key,
                )
            else:
                dec = self.ledger.attach_decision_ref(
                    task_id=args["task_id"],
                    choice=args["choice"],
                    confidence=float(args["confidence"]),
                    source=args.get("source", "jev"),
                    alternatives_summary=args.get("alternatives_summary"),
                    model_version=args.get("model_version", ""),
                    actor=self.actor_key,
                )
            return {"decision": dec.model_dump(mode="json")}

        if tool_name == "ledger_import_boxrouter_execution":
            ex = self.ledger.import_boxrouter_execution(
                task_id=args["task_id"],
                record=args["record"],
                actor=self.actor_key,
            )
            return {"execution": ex.model_dump(mode="json")}

        if tool_name == "ledger_record_outcome":
            if "jev_labels_export" in args and args["jev_labels_export"] is not None:
                outs = self.ledger.import_jev_labels(
                    export_payload=args["jev_labels_export"],
                    actor=self.actor_key,
                    task_id=args.get("task_id"),
                    action_id=args.get("action_id"),
                    consented=bool(args.get("consented", False)),
                )
                return {
                    "count": len(outs),
                    "outcomes": [o.model_dump(mode="json") for o in outs],
                }
            out = self.ledger.record_outcome(
                outcome_type=args["outcome_type"],
                actor=self.actor_key,
                action_id=args.get("action_id"),
                task_id=args.get("task_id"),
                source=args.get("source", "human"),
                labels=args.get("labels"),
                consented=bool(args.get("consented", False)),
            )
            return {"outcome": out.model_dump(mode="json")}

        if tool_name == "ledger_export_otel":
            return self.ledger.export_otel(
                goal_id=args.get("goal_id"),
                task_id=args.get("task_id"),
                service_name=args.get("service_name", SERVER_NAME),
            )

        if tool_name == "ledger_get_summary":
            return self.ledger.get_summary(goal_id=args.get("goal_id"))

        if tool_name == "ledger_detect_faults":
            findings = self.ledger.detect_faults(
                goal_id=args.get("goal_id"),
                stale_threshold_seconds=int(args.get("stale_threshold_seconds", 3600)),
                approval_wait_threshold_seconds=int(
                    args.get("approval_wait_threshold_seconds", 1800)
                ),
            )
            return {
                "count": len(findings),
                "faults": [f.model_dump(mode="json") for f in findings],
            }

        if tool_name == "ledger_record_cost":
            entry = self.ledger.record_cost(
                task_id=args["task_id"],
                principal_id=self.actor_key.principal_id,
                cost_usd=float(args["cost_usd"]),
                actor=self.actor_key,
                category=args.get("category", "llm_tokens"),
                input_tokens=int(args.get("input_tokens", 0)),
                output_tokens=int(args.get("output_tokens", 0)),
                source=args.get("source", "agent"),
                metadata=args.get("metadata"),
            )
            return {"cost": entry.model_dump(mode="json")}

        if tool_name == "ledger_get_cost_rollup":
            return self.ledger.get_cost_rollup(goal_id=args.get("goal_id"))

        if tool_name == "ledger_list_permissions":
            perms = self.ledger.list_permissions(
                agent_id=args.get("agent_id"),
                include_inactive=bool(args.get("include_inactive", True)),
            )
            return {"permissions": [p.model_dump(mode="json") for p in perms]}

        if tool_name == "ledger_record_input":
            rec = self.ledger.record_input(
                task_id=args["task_id"],
                source_type=args["source_type"],
                source_label=args.get("source_label", ""),
                content=args["content"],
                actor=self.actor_key,
                metadata=args.get("metadata"),
            )
            return {"input": rec.model_dump(mode="json")}

        if tool_name == "ledger_record_credential_use":
            rec = self.ledger.record_credential_use(
                credential_ref=args["credential_ref"],
                actor=self.actor_key,
                action_id=args.get("action_id"),
                task_id=args.get("task_id"),
                scope=args.get("scope", ""),
                permission_id=args.get("permission_id"),
                metadata=args.get("metadata"),
            )
            return {"credential_use": rec.model_dump(mode="json")}

        if tool_name == "ledger_record_memory_event":
            op = str(args["operation"]).lower()
            if op == "write":
                ev = self.ledger.record_memory_write(
                    memory_key=args["memory_key"],
                    content=args.get("content"),
                    actor=self.actor_key,
                    task_id=args.get("task_id"),
                    goal_id=args.get("goal_id"),
                    parent_memory_event_id=args.get("parent_memory_event_id"),
                    input_ids=args.get("input_ids"),
                    metadata=args.get("metadata"),
                )
            elif op == "read":
                ev = self.ledger.record_memory_read(
                    memory_key=args["memory_key"],
                    actor=self.actor_key,
                    memory_event_id=args.get("memory_event_id"),
                    task_id=args.get("task_id"),
                    goal_id=args.get("goal_id"),
                    metadata=args.get("metadata"),
                )
            else:
                raise ValueError(f"Unsupported memory operation: {op!r}")
            return {"memory_event": ev.model_dump(mode="json")}

        if tool_name == "ledger_export_siem":
            jsonl = self.ledger.export_siem_ocsf(
                goal_id=args.get("goal_id"),
                task_id=args.get("task_id"),
                actor_id=args.get("actor_id"),
                since=args.get("since"),
                until=args.get("until"),
            )
            return {"format": "ocsf-1.1-jsonl", "event_count": len(jsonl.splitlines()) if jsonl else 0, "jsonl": jsonl}

        if tool_name == "ledger_replay_timeline":
            return self.ledger.replay_timeline(
                goal_id=args.get("goal_id"),
                task_id=args.get("task_id"),
                actor_id=args.get("actor_id"),
                since=args.get("since"),
                until=args.get("until"),
                verify=bool(args.get("verify", True)),
            )

        if tool_name == "ledger_rollback_memory":
            ev = self.ledger.rollback_memory(
                memory_key=args["memory_key"],
                target_memory_event_id=args["target_memory_event_id"],
                actor=self.actor_key,
                task_id=args.get("task_id"),
                goal_id=args.get("goal_id"),
                reason=args.get("reason", ""),
                metadata=args.get("metadata"),
            )
            return {"memory_event": ev.model_dump(mode="json")}

        if tool_name == "ledger_counterfactual_replay":
            return self.ledger.replay_counterfactual(
                goal_id=args.get("goal_id"),
                task_id=args.get("task_id"),
                actor_id=args.get("actor_id"),
                since=args.get("since"),
                until=args.get("until"),
                deny_action_ids=args.get("deny_action_ids"),
                revoke_permission_ids=args.get("revoke_permission_ids"),
                grant_overrides=args.get("grant_overrides"),
                mark_inputs_untrusted=args.get("mark_inputs_untrusted"),
                mark_memory_tainted=args.get("mark_memory_tainted"),
            )

        if tool_name == "ledger_push_otel":
            if not self.otlp_endpoint:
                raise ValueError(
                    "OTLP push endpoint is not configured by the operator "
                    "(set --otlp-endpoint or FLOWTROUPE_OTLP_ENDPOINT)"
                )
            return self.ledger.push_otel(
                self.otlp_endpoint,
                headers=self.otlp_headers,
                allowed_endpoints=self.otlp_allowed_endpoints,
                timeout_seconds=float(args.get("timeout_seconds", 10.0)),
                max_retries=int(args.get("max_retries", 3)),
                goal_id=args.get("goal_id"),
                task_id=args.get("task_id"),
            )

        raise ValueError(f"Unknown tool: {tool_name}")


class AdminMCPServer(_BaseMCPServer):
    """Human/Admin-only JSON-RPC 2.0 MCP server (20 tools).

    Refuses to initialize unless actor_key belongs to a registered HUMAN principal.
    Delegates all mutations and admin reads through the shared HumanOps service
    layer so the web UI API and AdminMCPServer enforce the exact same authorization
    and fail-closed tamper verification rules.
    """

    server_name = ADMIN_SERVER_NAME
    tools = ADMIN_TOOLS

    def __init__(self, ledger: RunLedger, human_key: SigningKey) -> None:
        from flowtroupe.ui_ops import HumanOps

        principal, _ = ledger._authenticate_actor(
            human_key, require_human=True, verb="start admin MCP server"
        )
        if principal.kind != PrincipalKind.HUMAN:  # pragma: no cover - defensive
            raise HumanApprovalOnlyError("AdminMCPServer requires a registered human principal")
        super().__init__(ledger, human_key)
        self.ops = HumanOps(ledger, human_key)

    def _dispatch_tool(
        self, tool_name: str, args: Dict[str, Any], meta: Dict[str, Any]
    ) -> Dict[str, Any]:
        if tool_name == "admin_register_principal":
            res = self.ops.run_raw(
                "register_principal",
                {
                    "principal_id": args["principal_id"],
                    "name": args["name"],
                    "kind": args["kind"],
                    "public_key": args["public_key"],
                    "platform": args.get("platform", "generic"),
                    "metadata": args.get("metadata"),
                },
            )
            return {"principal": res["principal"]}

        if tool_name == "admin_change_principal_kind":
            p = self.ops.run_raw(
                "change_principal_kind",
                {
                    "principal_id": args["principal_id"],
                    "new_kind": args["new_kind"],
                    "reason": args.get("reason", ""),
                },
            )
            return {"principal": p.model_dump(mode="json")}

        if tool_name == "admin_grant_permission":
            perm = self.ops.run_raw(
                "grant_permission",
                {
                    "agent_id": args["agent_id"],
                    "action": args["action"],
                    "target_pattern": args.get("target_pattern"),
                    "expires_in_seconds": args.get("expires_in_seconds"),
                    "require_untainted": bool(args.get("require_untainted", False)),
                },
            )
            return {"permission": perm.model_dump(mode="json")}

        if tool_name == "admin_revoke_permission":
            perm = self.ops.run_raw(
                "revoke_permission",
                {"permission_id": args["permission_id"]},
            )
            return {"permission": perm.model_dump(mode="json")}

        if tool_name == "admin_list_permissions":
            perms = self.ops.list_permissions(
                agent_id=args.get("agent_id"),
                include_inactive=bool(args.get("include_inactive", True)),
            )
            return {"permissions": [p.model_dump(mode="json") for p in perms]}

        if tool_name == "admin_record_approval":
            decision = str(args["decision"]).lower()
            if decision == "approved":
                op = "approve"
            elif decision == "rejected":
                op = "deny"
            else:
                raise ValueError(f"Unsupported approval decision: {args['decision']!r}")
            apr, act = self.ops.run_raw(
                op,
                {
                    "action_id": args["action_id"],
                    "content_hash": args.get("content_hash"),
                    "reason": args.get("reason", ""),
                    "expires_in_seconds": args.get("expires_in_seconds"),
                },
            )
            return {
                "approval": apr.model_dump(mode="json"),
                "action": act.model_dump(mode="json"),
            }

        if tool_name == "admin_list_pending_approvals":
            pending = self.ops.list_pending_approvals(goal_id=args.get("goal_id"))
            return {
                "count": len(pending),
                "pending": [a.model_dump(mode="json") for a in pending],
            }

        if tool_name == "admin_create_checkpoint":
            return {"checkpoint": self.ops.run_raw("checkpoint", {})}

        if tool_name == "admin_clear_principal_taint":
            pr = self.ops.run_raw(
                "clear_taint",
                {
                    "principal_id": args["principal_id"],
                    "reason": args["reason"],
                },
            )
            return {"principal": pr.model_dump(mode="json")}

        if tool_name == "admin_rollback_memory":
            ev = self.ops.run_raw(
                "rollback_memory",
                {
                    "memory_key": args["memory_key"],
                    "target_memory_event_id": args["target_memory_event_id"],
                    "task_id": args.get("task_id"),
                    "goal_id": args.get("goal_id"),
                    "reason": args.get("reason", ""),
                    "metadata": args.get("metadata"),
                },
            )
            return {"memory_event": ev.model_dump(mode="json")}

        if tool_name == "admin_verify_ledger":
            raw_cp = args.get("anchor_checkpoint")
            anchor = Checkpoint.model_validate(raw_cp) if raw_cp is not None else None
            report = self.ledger.verify_chain_report(anchor_checkpoint=anchor)
            return {
                "ok": report["ok"],
                "event_count": report["event_count"],
                "error": report["error"],
                "code": report["code"],
                "timestamps": report["timestamps"],
            }

        if tool_name == "admin_list_permission_templates":
            from flowtroupe.permission_templates import list_permission_templates, load_permission_template

            template = args.get("template")
            if template:
                return {"template": load_permission_template(str(template))}
            return {"templates": list_permission_templates()}

        if tool_name == "admin_apply_permission_template":
            preview = bool(args.get("preview", False))
            op = "preview_permission_template" if preview else "apply_permission_template"
            result = self.ops.run_raw(
                op,
                {
                    "template": args["template"],
                    "agent_id": args["agent_id"],
                    "replace": bool(args.get("replace", False)),
                },
            )
            return result if isinstance(result, dict) else {"result": result}

        if tool_name == "admin_policy_dry_run":
            return self.ops.run_raw(
                "policy_dry_run",
                {
                    "policy": args.get("policy"),
                    "policy_yaml": args.get("policy_yaml"),
                    "since": args.get("since"),
                },
            )

        if tool_name == "admin_list_coverage":
            return {"inventory": self.ops.list_coverage()}

        if tool_name == "admin_coverage_report":
            return self.ops.coverage_report()

        if tool_name == "admin_register_coverage_item":
            return {
                "item": self.ops.run_raw(
                    "register_coverage_item",
                    {
                        "kind": args["kind"],
                        "name": args["name"],
                        "runtime_id": args.get("runtime_id", ""),
                        "adapter_id": args.get("adapter_id", ""),
                        "wrap_declared": bool(args.get("wrap_declared", False)),
                        "execute_path_declared": bool(args.get("execute_path_declared", False)),
                        "egress_enforced": bool(args.get("egress_enforced", False)),
                        "known_ungoverned": bool(args.get("known_ungoverned", False)),
                        "notes": args.get("notes", ""),
                    },
                )
            }

        if tool_name == "admin_provenance_trace":
            return self.ledger.trace_provenance(
                action_id=args.get("action_id"),
                input_id=args.get("input_id"),
                agent_id=args.get("agent_id"),
                task_id=args.get("task_id"),
                since=args.get("since"),
                until=args.get("until"),
            )

        if tool_name == "admin_export_provenance":
            from flowtroupe.provenance import render_provenance_export

            graph = self.ledger.export_provenance_graph(
                action_id=args.get("action_id"),
                input_id=args.get("input_id"),
                agent_id=args.get("agent_id"),
                task_id=args.get("task_id"),
                since=args.get("since"),
                until=args.get("until"),
            )
            fmt = str(args.get("format") or "json")
            return {"format": fmt, "graph": graph, "export": render_provenance_export(graph, fmt)}

        if tool_name == "admin_assert_coverage":
            body = {
                "item_id": args["item_id"],
                "coverage_class": args["coverage_class"],
            }
            if "wrap_declared" in args:
                body["wrap_declared"] = args["wrap_declared"]
            if "execute_path_declared" in args:
                body["execute_path_declared"] = args["execute_path_declared"]
            if "egress_enforced" in args:
                body["egress_enforced"] = args["egress_enforced"]
            return {"item": self.ops.run_raw("assert_coverage_class", body)}

        raise ValueError(f"Unknown admin tool: {tool_name}")

def _load_key_from_args(principal_id: Optional[str], key_file: Optional[str]) -> SigningKey:
    if not principal_id or not key_file:
        raise AuthenticationError(
            "Both --principal-id ($FLOWTROUPE_PRINCIPAL_ID) and --key-file ($FLOWTROUPE_KEY_FILE) are required"
        )
    return SigningKey.from_file(principal_id, key_file)


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Run the FlowTroupe agent-facing MCP stdio server.")
    parser.add_argument(
        "--db",
        default=os.environ.get("FLOWTROUPE_DB", "flowtroupe.db"),
        help="SQLite database path (default: $FLOWTROUPE_DB or ./flowtroupe.db).",
    )
    parser.add_argument(
        "--policy",
        default=os.environ.get("FLOWTROUPE_POLICY"),
        help="Optional YAML/JSON policy file path.",
    )
    parser.add_argument(
        "--gate-mode",
        choices=["block", "record_only"],
        default=os.environ.get("FLOWTROUPE_GATE_MODE"),
        help="Override gate mode (default: block).",
    )
    parser.add_argument(
        "--principal-id",
        default=os.environ.get("FLOWTROUPE_PRINCIPAL_ID"),
        help="Registered principal ID bound to this MCP session.",
    )
    parser.add_argument(
        "--key-file",
        default=os.environ.get("FLOWTROUPE_KEY_FILE"),
        help="Path to the principal's Ed25519 PKCS#8 PEM private key.",
    )
    parser.add_argument(
        "--otlp-endpoint",
        default=os.environ.get("FLOWTROUPE_OTLP_ENDPOINT"),
        help="Operator-configured OTLP/HTTP collector endpoint for ledger_push_otel.",
    )
    args = parser.parse_args(argv)
    policy = Policy.from_file(args.policy) if args.policy else Policy()
    if args.gate_mode:
        policy = policy.model_copy(update={"gate_mode": GateMode(args.gate_mode)})
    otlp_headers: Optional[Dict[str, str]] = None
    raw_headers = os.environ.get("FLOWTROUPE_OTLP_HEADERS")
    if raw_headers:
        otlp_headers = json.loads(raw_headers)
    actor_key = _load_key_from_args(args.principal_id, args.key_file)
    with RunLedger(db_path=args.db, policy=policy) as ledger:
        from flowtroupe.config import load_config
        from flowtroupe.anchoring import attach_anchoring_from_config

        cfg = load_config()
        if cfg is not None:
            attach_anchoring_from_config(ledger, cfg)
        server = LedgerMCPServer(
            ledger,
            actor_key,
            otlp_endpoint=args.otlp_endpoint,
            otlp_headers=otlp_headers,
        )
        server.serve_stdio()


def main_admin(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        description="Run the FlowTroupe human/admin-only MCP stdio server."
    )
    parser.add_argument(
        "--db",
        default=os.environ.get("FLOWTROUPE_DB", "flowtroupe.db"),
        help="SQLite database path (default: $FLOWTROUPE_DB or ./flowtroupe.db).",
    )
    parser.add_argument(
        "--policy",
        default=os.environ.get("FLOWTROUPE_POLICY"),
        help="Optional YAML/JSON policy file path.",
    )
    parser.add_argument(
        "--principal-id",
        default=os.environ.get("FLOWTROUPE_PRINCIPAL_ID"),
        help="Registered HUMAN principal ID bound to this admin MCP session.",
    )
    parser.add_argument(
        "--key-file",
        default=os.environ.get("FLOWTROUPE_KEY_FILE"),
        help="Path to the human principal's Ed25519 PKCS#8 PEM private key.",
    )
    args = parser.parse_args(argv)
    policy = Policy.from_file(args.policy) if args.policy else Policy()
    human_key = _load_key_from_args(args.principal_id, args.key_file)
    with RunLedger(db_path=args.db, policy=policy) as ledger:
        from flowtroupe.config import load_config
        from flowtroupe.anchoring import attach_anchoring_from_config
        from flowtroupe.timestamping import attach_timestamping_from_config

        cfg = load_config()
        if cfg is not None:
            attach_anchoring_from_config(ledger, cfg)
            attach_timestamping_from_config(ledger, cfg)
        server = AdminMCPServer(ledger, human_key)
        server.serve_stdio()


if __name__ == "__main__":
    main()
