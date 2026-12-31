# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for FlowTroupe."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

from flowtroupe import __version__
from flowtroupe.errors import LedgerError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import GateMode
from flowtroupe.policy import Policy

SUPPORTED_PROTOCOL_VERSIONS: Tuple[str, ...] = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
LATEST_PROTOCOL_VERSION: str = SUPPORTED_PROTOCOL_VERSIONS[0]

SERVER_NAME = "flowtroupe"

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "ledger_assign_task",
        "description": (
            "Assign or hand off a task from one principal to another with idempotent deduplication "
            "and W3C trace propagation. Use this when delegating work to a downstream agent instead of "
            "creating ad-hoc messages; unlike ledger_register_action (which tracks external side effects), "
            "this records internal task ownership and handoff lineage. If an active task already exists for "
            "the same (goal_id, to_principal_id, idempotency_key), no duplicate task is created: the existing "
            "task is returned with is_duplicate=true and a deduplicated handoff event is appended to the local "
            "SQLite ledger. Reads W3C traceparent from params._meta.traceparent when not explicitly passed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal_id": {"type": "string", "description": "Business goal identifier that groups related tasks."},
                "from_principal_id": {"type": "string", "description": "Identifier of the delegating agent or human."},
                "to_principal_id": {"type": "string", "description": "Identifier of the receiving agent or human."},
                "idempotency_key": {"type": "string", "description": "Caller-supplied deduplication key unique per logical assignment."},
                "title": {"type": "string", "description": "Short human-readable summary of the assigned task."},
                "payload": {"type": "object", "description": "Optional structured task parameters."},
                "parent_task_id": {"type": "string", "description": "Optional upstream task_id to continue the causal chain."},
                "channel": {
                    "type": "string",
                    "enum": ["mcp", "a2a", "queue", "schedule", "human", "direct"],
                    "description": "Handoff transport channel (default: mcp).",
                },
                "traceparent": {"type": "string", "description": "Optional W3C traceparent header to inherit trace_id."},
            },
            "required": ["goal_id", "from_principal_id", "to_principal_id", "idempotency_key", "title"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Assign Task with Idempotent Handoff",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_register_action",
        "description": (
            "Register an external side-effect action (such as an email, social post, comment, DM, ticket, "
            "or webhook) in the local run ledger as a draft or immediately awaiting human approval. Use this "
            "before sending or publishing anything externally; use ledger_request_approval later if you register "
            "as draft first, and use ledger_execute_action to record execution. The actor kind of created_by is "
            "recorded on the action: agent actions outside that agent's human-granted permissions need human approval before execution in block mode, while "
            "actions inside granted permissions, and actions by humans or non-agent automation (CI), are recorded but never blocked. Appends a "
            "SHA-256 content-hashed action record to the local SQLite ledger and never transmits external messages."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Existing task_id that produced this external action."},
                "action_type": {
                    "type": "string",
                    "enum": ["email", "post", "comment", "dm", "ticket", "webhook", "api_write", "other"],
                    "description": "Category of external side effect.",
                },
                "content": {"description": "Exact draft content (string or JSON object) to be SHA-256 hashed for approval binding."},
                "created_by": {"type": "string", "description": "Principal ID of the actor that drafted the action (agent, human, or automation)."},
                "created_by_kind": {
                    "type": "string",
                    "enum": ["agent", "human", "automation", "ci", "system"],
                    "description": "Optional actor kind, used only when created_by is not registered. Unregistered principals cannot claim human/automation/system; they are recorded as unknown and gated like agents.",
                },
                "target": {"type": "string", "description": "Recipient, channel, or destination identifier."},
                "action_label": {"type": "string", "description": "Optional specific action name used for permission matching, e.g. send_email, post_x, or git_push. If omitted, permissions match the action_type."},
                "submit_for_approval": {
                    "type": "boolean",
                    "description": "When true, immediately transition from draft to awaiting_approval (default: false).",
                },
            },
            "required": ["task_id", "action_type", "content", "created_by"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Register External Action Draft",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_request_approval",
        "description": (
            "Transition an existing draft (or previously rejected) action into awaiting_approval so it appears "
            "in the human reviewer queue. Use this after ledger_register_action when submit_for_approval was false; "
            "use ledger_list_pending_approvals to inspect the queue. Idempotent when the action is already "
            "awaiting_approval. Modifies only the local SQLite ledger."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_id": {"type": "string", "description": "Action ID returned by ledger_register_action."},
            },
            "required": ["action_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Request Human Approval for Action",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_record_approval",
        "description": (
            "Record a human reviewer's approval or rejection for a specific action version bound to its SHA-256 "
            "content hash. Enforces the human-only approval rule: any non-human approver_kind or registered agent "
            "principal is rejected with an error. Use this only when a human reviewer has explicitly approved or "
            "rejected the exact draft; unlike ledger_execute_action, this does not execute the action. Appends an "
            "immutable approval record to the local SQLite ledger."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_id": {"type": "string", "description": "Action ID being approved or rejected."},
                "approver_id": {"type": "string", "description": "Human principal ID making the decision."},
                "approver_kind": {
                    "type": "string",
                    "enum": ["human", "agent", "system"],
                    "description": "Principal kind of the approver; only 'human' is accepted.",
                },
                "decision": {
                    "type": "string",
                    "enum": ["approved", "rejected"],
                    "description": "Human review decision.",
                },
                "content_hash": {
                    "type": "string",
                    "description": "Optional SHA-256 content hash the human reviewed; must match the current action hash.",
                },
                "reason": {"type": "string", "description": "Optional rationale for the decision."},
                "expires_in_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional TTL in seconds after which the approval expires.",
                },
            },
            "required": ["action_id", "approver_id", "approver_kind", "decision"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Record Human-Only Approval Decision",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_execute_action",
        "description": (
            "Check the approval gate and record execution of an external action with its execution receipt. "
            "The gate is permission-based and distinguishes agent vs. non-agent actors: the actor is executed_by when given, otherwise "
            "the action creator. An agent action inside a permission granted to that agent by a human is allowed and recorded without approval. In default 'block' gate mode, an agent (or unknown) actor acting outside its permissions is refused with an error "
            "(and an action.execution_blocked event is logged) unless a valid, non-expired human approval matches "
            "the action's current content and target. Human, automation/CI, and system actors are never blocked. "
            "In 'record_only' mode, an agent execution outside its permissions is recorded with unapproved_execution=true. "
            "Use ledger_record_approval for the human decision itself. Updates only the local SQLite ledger."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_id": {"type": "string", "description": "Action ID to gate-check and mark executed."},
                "executed_by": {"type": "string", "description": "Principal ID of the actor executing the action. Its registered kind decides gating: agents (and unknown actors) are checked against human-granted permissions and need human approval only outside those permissions in block mode; humans, automation/CI, and system actors are never blocked."},
                "receipt": {"type": "object", "description": "Optional external delivery receipt (message ID, URL, status)."},
            },
            "required": ["action_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Gate-Check and Record Action Execution",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_list_pending_approvals",
        "description": (
            "List all external actions currently in awaiting_approval status for human review. Use this to "
            "display the approval queue; use ledger_get_summary for aggregate counts across all statuses "
            "(draft, awaiting_approval, approved, executed, rejected). Strictly read-only with no side effects."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal_id": {"type": "string", "description": "Optional goal_id filter."},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "List Pending Human Approvals",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_get_causal_chain",
        "description": (
            "Trace the complete cross-agent causal chain for a task_id or action_id, walking up to the root "
            "task and returning all linked tasks, handoffs, actions, human approvals, decision references, "
            "BoxRouter sandbox executions, and business outcomes. Use this for audit and root-cause inspection; "
            "use ledger_export_otel to export traces in OTLP/JSON format. Strictly read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Task ID to trace (provide task_id or action_id)."},
                "action_id": {"type": "string", "description": "Action ID to trace (provide task_id or action_id)."},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Get Cross-Agent Causal Chain",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_attach_decision",
        "description": (
            "Attach a structured decision reference (such as a Jev classification choice and confidence score) "
            "to an existing task so audit trails show why a downstream action was chosen. Accepts either explicit "
            "choice/confidence fields or a full Jev ClassificationResult dict under jev_classification. Appends "
            "a decision record to the local SQLite ledger."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Existing task_id to attach the decision reference to."},
                "choice": {"type": "string", "description": "Selected decision label (required unless jev_classification is given)."},
                "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0, "description": "Decision confidence between 0 and 1."},
                "source": {"type": "string", "description": "Decision engine source name (default: jev)."},
                "alternatives_summary": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional reason codes or alternative options considered.",
                },
                "model_version": {"type": "string", "description": "Optional decision model or engine version."},
                "jev_classification": {
                    "type": "object",
                    "description": "Optional Jev ClassificationResult payload; parsed automatically when provided.",
                },
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Attach Structured Decision Reference",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_import_boxrouter_execution",
        "description": (
            "Import a BoxRouter sandbox execution record (TaskRecord, SandboxRecord, or AuditEvent JSON object) "
            "and link it to a ledger task, preserving provider_id, sandbox_id, network policy, exit_code, cost, "
            "and egress_blocked status. Use this to unify sandbox logs with the cross-agent causal chain without "
            "re-running code. Writes only to the local SQLite ledger."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Existing task_id to link the execution record to."},
                "record": {"type": "object", "description": "BoxRouter TaskRecord, SandboxRecord, or AuditEvent JSON dictionary."},
            },
            "required": ["task_id", "record"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Import BoxRouter Execution Record",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_record_outcome",
        "description": (
            "Record a real-world business outcome (e.g., reply, lead, deal, bounce) or import a Jev "
            "'jev-app-human-review-labels-v1' label export and link it back to an action_id or task_id. "
            "Use this to close the feedback loop from downstream outcomes back to the causal chain of agent "
            "actions. Writes only to the local SQLite ledger."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_id": {"type": "string", "description": "Action ID that produced the outcome (provide action_id or task_id)."},
                "task_id": {"type": "string", "description": "Task ID associated with the outcome (provide action_id or task_id)."},
                "outcome_type": {"type": "string", "description": "Outcome label (e.g., reply, lead, deal, human_review)."},
                "source": {"type": "string", "description": "Origin of the outcome label (default: human)."},
                "labels": {"type": "object", "description": "Optional structured outcome metadata or Jev label fields."},
                "consented": {"type": "boolean", "description": "Whether the outcome label is consented for feedback export."},
                "jev_labels_export": {
                    "type": "object",
                    "description": "Optional Jev 'jev-app-human-review-labels-v1' payload to import multiple records.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Record Outcome or Jev Label Feedback",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_export_otel",
        "description": (
            "Export tasks, handoffs, external actions, human approvals, BoxRouter executions, and outcomes as "
            "an OpenTelemetry OTLP/JSON ExportTraceServiceRequest document ready for Langfuse, Arize Phoenix, "
            "or any OTLP-compatible collector. Use ledger_get_causal_chain for human-readable ledger JSON; use "
            "this tool for OpenTelemetry interop. Strictly read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal_id": {"type": "string", "description": "Optional goal_id to scope exported spans."},
                "task_id": {"type": "string", "description": "Optional task_id to export only its causal chain."},
                "service_name": {"type": "string", "description": "OTel resource service.name (default: flowtroupe)."},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Export OpenTelemetry OTLP/JSON Traces",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_get_summary",
        "description": (
            "Return an aggregate ledger report distinguishing draft, awaiting_approval, approved, executed, and "
            "rejected actions, along with approver attribution, duplicate handoffs prevented, unapproved execution "
            "count, and SHA-256 hash-chain integrity status. Use this for periodic status reports; use "
            "ledger_list_pending_approvals when you only need the approval queue. Strictly read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal_id": {"type": "string", "description": "Optional goal_id filter."},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Get Run Ledger Summary Report",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_detect_faults",
        "description": (
            "Run coordination-fault detectors over the local run ledger to find duplicate executed side effects, "
            "duplicate handoff attempts, handoff cycles/loops, mutual-waiting task deadlocks, actions stuck "
            "awaiting human approval beyond a threshold, conflicting instructions to the same principal within "
            "a goal, and stale/abandoned active tasks. Use this for operational health checks and alerting; "
            "use ledger_get_summary for basic status counts. Strictly read-only with no side effects."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal_id": {"type": "string", "description": "Optional goal_id filter."},
                "stale_threshold_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Age in seconds after which an active task without updates is flagged stale (default: 3600).",
                },
                "approval_wait_threshold_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Wait time in seconds after which an awaiting_approval action is flagged stuck (default: 1800).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Detect Multi-Agent Coordination Faults",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_record_cost",
        "description": (
            "Record token, compute, sandbox, or external API usage cost for a specific ledger task and principal "
            "so spend can be rolled up by business goal. Use this after model or tool calls; BoxRouter execution "
            "costs imported via ledger_import_boxrouter_execution are already rolled up automatically so do not "
            "record them twice. Appends a cost entry to the local SQLite ledger."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Existing task_id to attribute the cost to."},
                "principal_id": {"type": "string", "description": "Agent or principal that incurred the cost."},
                "cost_usd": {"type": "number", "minimum": 0.0, "description": "Cost in US dollars."},
                "category": {
                    "type": "string",
                    "enum": ["llm_tokens", "compute", "sandbox", "external_api", "other"],
                    "description": "Cost category (default: llm_tokens).",
                },
                "input_tokens": {"type": "integer", "minimum": 0, "description": "Optional input token count."},
                "output_tokens": {"type": "integer", "minimum": 0, "description": "Optional output token count."},
                "source": {"type": "string", "description": "Originating model or billing source (default: agent)."},
                "metadata": {"type": "object", "description": "Optional structured billing metadata."},
            },
            "required": ["task_id", "principal_id", "cost_usd"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Record Task Cost and Token Usage",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_get_cost_rollup",
        "description": (
            "Return per-goal, per-principal, and per-category cost and token rollups across recorded task costs "
            "plus imported BoxRouter sandbox execution costs, together with any goal budget warning or exceeded "
            "alerts. Use this to track spend by business objective; use ledger_record_cost to log new usage. "
            "Strictly read-only with no side effects."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal_id": {"type": "string", "description": "Optional goal_id filter."},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Get Per-Goal Cost and Budget Rollup",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ledger_push_otel",
        "description": (
            "Push exported OpenTelemetry OTLP/JSON spans (including coordination-fault span events) over HTTP POST "
            "to a user-configured OTLP/HTTP collector endpoint with exponential-backoff retries on 429/5xx/network "
            "errors. Sensitive header values (Authorization, API keys, tokens) are redacted from all returned "
            "diagnostics and never logged. Use ledger_export_otel for local read-only JSON export without network I/O."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "endpoint": {"type": "string", "description": "Full OTLP/HTTP trace endpoint URL (e.g., http://localhost:4318/v1/traces)."},
                "headers": {"type": "object", "description": "Optional HTTP headers (e.g., Authorization); secret values are redacted in responses."},
                "goal_id": {"type": "string", "description": "Optional goal_id to scope pushed spans."},
                "task_id": {"type": "string", "description": "Optional task_id to push only its causal chain."},
                "max_retries": {"type": "integer", "minimum": 0, "maximum": 10, "description": "Retry count on transient errors (default: 3)."},
                "timeout_seconds": {"type": "number", "minimum": 0.5, "description": "Per-request timeout in seconds (default: 10.0)."},
            },
            "required": ["endpoint"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Push OpenTelemetry Traces via OTLP/HTTP",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },

    {
        "name": "ledger_grant_permission",
        "description": (
            "Grant one agent a permission of the form (agent, action, optional target pattern, optional expiry). "
            "Only a registered human principal may grant: granted_by must be registered as human, and granted_by_kind "
            "must be human. Agent, automation, system, and unregistered callers are rejected, so an agent cannot grant "
            "itself or another agent a permission. The grant is appended as a permission.granted ledger event. "
            "An agent action matching an active grant is allowed without human approval. Updates only the local SQLite ledger."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string", "description": "Agent principal that receives the permission."},
                "action": {"type": "string", "description": "Action name, matched against the action's action_label or action_type, e.g. send_email, email, post_x, git_push."},
                "granted_by": {"type": "string", "description": "Registered human principal granting the permission."},
                "granted_by_kind": {"type": "string", "enum": ["human", "agent", "automation", "ci", "system"], "description": "Caller kind. Must be human; non-human callers are rejected."},
                "target_pattern": {"type": "string", "description": "Optional target pattern: exact target, bare domain (example.com matches user@example.com), or glob (* ? [)."},
                "expires_in_seconds": {"type": "integer", "minimum": 1, "description": "Optional lifetime in seconds. Omit for no expiry."}
            },
            "required": ["agent_id", "action", "granted_by", "granted_by_kind"],
            "additionalProperties": False
        },
        "annotations": {
            "title": "Grant Agent Permission (Human Only)",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False
        }
    },
    {
        "name": "ledger_revoke_permission",
        "description": (
            "Revoke a previously granted agent permission. Only a registered human principal may revoke: revoked_by must "
            "be registered as human and revoked_by_kind must be human. Agent and other non-human callers are rejected. "
            "The revocation is appended as a permission.revoked ledger event. Updates only the local SQLite ledger."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "permission_id": {"type": "string", "description": "Permission ID to revoke."},
                "revoked_by": {"type": "string", "description": "Registered human principal revoking the permission."},
                "revoked_by_kind": {"type": "string", "enum": ["human", "agent", "automation", "ci", "system"], "description": "Caller kind. Must be human; non-human callers are rejected."}
            },
            "required": ["permission_id", "revoked_by", "revoked_by_kind"],
            "additionalProperties": False
        },
        "annotations": {
            "title": "Revoke Agent Permission (Human Only)",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False
        }
    },
    {
        "name": "ledger_list_permissions",
        "description": (
            "List human-granted agent permissions, optionally filtered by agent_id. By default includes revoked and "
            "expired permissions; set include_inactive=false to return only currently active grants. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string", "description": "Optional agent principal to filter permissions."},
                "include_inactive": {"type": "boolean", "description": "Include revoked and expired permissions (default: true)."}
            },
            "additionalProperties": False
        },
        "annotations": {
            "title": "List Agent Permissions",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False
        }
    },
]


class LedgerMCPServer:
    """JSON-RPC 2.0 MCP server exposing FlowTroupe tools."""

    def __init__(self, ledger: RunLedger) -> None:
        self.ledger = ledger

    def handle_request(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        # Notifications have no id and expect no response.
        if method == "notifications/initialized" or (req_id is None and str(method).startswith("notifications/")):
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
                    "serverInfo": {"name": SERVER_NAME, "version": __version__},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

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
        if tool_name == "ledger_assign_task":
            tp = args.get("traceparent") or meta.get("traceparent")
            task, handoff, is_dup = self.ledger.assign_task(
                goal_id=args["goal_id"],
                from_principal_id=args["from_principal_id"],
                to_principal_id=args["to_principal_id"],
                idempotency_key=args["idempotency_key"],
                title=args["title"],
                payload=args.get("payload"),
                parent_task_id=args.get("parent_task_id"),
                channel=args.get("channel", "mcp"),
                traceparent=tp,
                tracestate=meta.get("tracestate"),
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
                created_by=args["created_by"],
                target=args.get("target", ""),
                submit_for_approval=bool(args.get("submit_for_approval", False)),
                created_by_kind=args.get("created_by_kind"),
                action_label=args.get("action_label"),
            )
            return {"action": act.model_dump(mode="json")}

        if tool_name == "ledger_request_approval":
            act = self.ledger.request_approval(args["action_id"])
            return {"action": act.model_dump(mode="json")}

        if tool_name == "ledger_record_approval":
            apr, act = self.ledger.record_approval(
                action_id=args["action_id"],
                approver_id=args["approver_id"],
                approver_kind=args["approver_kind"],
                decision=args["decision"],
                content_hash=args.get("content_hash"),
                reason=args.get("reason", ""),
                expires_in_seconds=args.get("expires_in_seconds"),
            )
            return {
                "approval": apr.model_dump(mode="json"),
                "action": act.model_dump(mode="json"),
            }

        if tool_name == "ledger_execute_action":
            act = self.ledger.execute_action(
                args["action_id"],
                receipt=args.get("receipt"),
                executed_by=args.get("executed_by", ""),
            )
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
                )
            else:
                dec = self.ledger.attach_decision_ref(
                    task_id=args["task_id"],
                    choice=args["choice"],
                    confidence=float(args["confidence"]),
                    source=args.get("source", "jev"),
                    alternatives_summary=args.get("alternatives_summary"),
                    model_version=args.get("model_version", ""),
                )
            return {"decision": dec.model_dump(mode="json")}

        if tool_name == "ledger_import_boxrouter_execution":
            ex = self.ledger.import_boxrouter_execution(
                task_id=args["task_id"],
                record=args["record"],
            )
            return {"execution": ex.model_dump(mode="json")}

        if tool_name == "ledger_record_outcome":
            if "jev_labels_export" in args and args["jev_labels_export"] is not None:
                outs = self.ledger.import_jev_labels(
                    export_payload=args["jev_labels_export"],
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
                approval_wait_threshold_seconds=int(args.get("approval_wait_threshold_seconds", 1800)),
            )
            return {
                "count": len(findings),
                "faults": [f.model_dump(mode="json") for f in findings],
            }

        if tool_name == "ledger_record_cost":
            entry = self.ledger.record_cost(
                task_id=args["task_id"],
                principal_id=args["principal_id"],
                cost_usd=float(args["cost_usd"]),
                category=args.get("category", "llm_tokens"),
                input_tokens=int(args.get("input_tokens", 0)),
                output_tokens=int(args.get("output_tokens", 0)),
                source=args.get("source", "agent"),
                metadata=args.get("metadata"),
            )
            return {"cost": entry.model_dump(mode="json")}

        if tool_name == "ledger_get_cost_rollup":
            return self.ledger.get_cost_rollup(goal_id=args.get("goal_id"))

        if tool_name == "ledger_grant_permission":
            perm = self.ledger.grant_permission(
                agent_id=args["agent_id"],
                action=args["action"],
                granted_by=args["granted_by"],
                granted_by_kind=args["granted_by_kind"],
                target_pattern=args.get("target_pattern"),
                expires_in_seconds=args.get("expires_in_seconds"),
            )
            return {"permission": perm.model_dump(mode="json")}

        if tool_name == "ledger_revoke_permission":
            perm = self.ledger.revoke_permission(
                args["permission_id"],
                revoked_by=args["revoked_by"],
                revoked_by_kind=args["revoked_by_kind"],
            )
            return {"permission": perm.model_dump(mode="json")}

        if tool_name == "ledger_list_permissions":
            perms = self.ledger.list_permissions(
                agent_id=args.get("agent_id"),
                include_inactive=bool(args.get("include_inactive", True)),
            )
            return {"permissions": [p.model_dump(mode="json") for p in perms]}

        if tool_name == "ledger_push_otel":
            return self.ledger.push_otel(
                args["endpoint"],
                headers=args.get("headers"),
                timeout_seconds=float(args.get("timeout_seconds", 10.0)),
                max_retries=int(args.get("max_retries", 3)),
                goal_id=args.get("goal_id"),
                task_id=args.get("task_id"),
            )

        raise ValueError(f"Unknown tool: {tool_name}")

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
            resp = self.handle_request(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Run the FlowTroupe MCP stdio server.")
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
    args = parser.parse_args(argv)
    policy = Policy.from_file(args.policy) if args.policy else Policy()
    if args.gate_mode:
        policy = policy.model_copy(update={"gate_mode": GateMode(args.gate_mode)})
    with RunLedger(db_path=args.db, policy=policy) as ledger:
        server = LedgerMCPServer(ledger)
        server.serve_stdio()


if __name__ == "__main__":
    main()
