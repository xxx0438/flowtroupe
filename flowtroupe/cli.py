# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Command-line interface for FlowTroupe."""

from __future__ import annotations

import json
import sys
from typing import Optional

import click

from flowtroupe import __version__
from flowtroupe.ledger import RunLedger
from flowtroupe.mcp_server import LedgerMCPServer
from flowtroupe.models import GateMode
from flowtroupe.policy import Policy


def _open_ledger(db: str, policy_path: Optional[str], gate_mode: Optional[str]) -> RunLedger:
    policy = Policy.from_file(policy_path) if policy_path else Policy()
    if gate_mode:
        policy = policy.model_copy(update={"gate_mode": GateMode(gate_mode)})
    return RunLedger(db_path=db, policy=policy)


@click.group()
@click.version_option(version=__version__)
@click.option("--db", envvar="FLOWTROUPE_DB", default="flowtroupe.db", show_default=True)
@click.option("--policy", "policy_path", envvar="FLOWTROUPE_POLICY", default=None)
@click.option(
    "--gate-mode",
    envvar="FLOWTROUPE_GATE_MODE",
    type=click.Choice(["block", "record_only"]),
    default=None,
)
@click.pass_context
def main(ctx: click.Context, db: str, policy_path: Optional[str], gate_mode: Optional[str]) -> None:
    """FlowTroupe: cross-framework multi-agent orchestration control layer."""
    ctx.ensure_object(dict)
    ctx.obj["db"] = db
    ctx.obj["policy_path"] = policy_path
    ctx.obj["gate_mode"] = gate_mode


@main.command()
@click.pass_context
def init(ctx: click.Context) -> None:
    """Initialize a new SQLite run-ledger database."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        ok, count, _ = ledger.verify_chain()
        click.echo(json.dumps({"db": ctx.obj["db"], "chain_verified": ok, "events": count}))


@main.command()
@click.option("--goal-id", default=None)
@click.pass_context
def pending(ctx: click.Context, goal_id: Optional[str]) -> None:
    """List actions currently awaiting human approval."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        items = [a.model_dump(mode="json") for a in ledger.list_pending_approvals(goal_id=goal_id)]
        click.echo(json.dumps({"count": len(items), "pending": items}, indent=2, ensure_ascii=False))


@main.command()
@click.argument("action_id")
@click.option("--approver", required=True, help="Human principal ID approving this action.")
@click.option("--content-hash", default=None, help="Optional SHA-256 content hash to verify.")
@click.option("--reason", default="")
@click.pass_context
def approve(
    ctx: click.Context,
    action_id: str,
    approver: str,
    content_hash: Optional[str],
    reason: str,
) -> None:
    """Record a human approval for an action."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        apr, act = ledger.record_approval(
            action_id=action_id,
            approver_id=approver,
            approver_kind="human",
            decision="approved",
            content_hash=content_hash,
            reason=reason,
        )
        click.echo(
            json.dumps(
                {"approval": apr.model_dump(mode="json"), "action": act.model_dump(mode="json")},
                indent=2,
                ensure_ascii=False,
            )
        )


@main.command()
@click.argument("action_id")
@click.option("--approver", required=True, help="Human principal ID rejecting this action.")
@click.option("--reason", default="")
@click.pass_context
def reject(ctx: click.Context, action_id: str, approver: str, reason: str) -> None:
    """Record a human rejection for an action."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        apr, act = ledger.record_approval(
            action_id=action_id,
            approver_id=approver,
            approver_kind="human",
            decision="rejected",
            reason=reason,
        )
        click.echo(
            json.dumps(
                {"approval": apr.model_dump(mode="json"), "action": act.model_dump(mode="json")},
                indent=2,
                ensure_ascii=False,
            )
        )


@main.command()
@click.option("--task-id", default=None)
@click.option("--action-id", default=None)
@click.pass_context
def chain(ctx: click.Context, task_id: Optional[str], action_id: Optional[str]) -> None:
    """Print the full causal chain for a task or action."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        result = ledger.get_causal_chain(task_id=task_id, action_id=action_id)
        click.echo(json.dumps(result, indent=2, ensure_ascii=False))


@main.command()
@click.option("--goal-id", default=None)
@click.pass_context
def summary(ctx: click.Context, goal_id: Optional[str]) -> None:
    """Print a run-ledger summary report."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        click.echo(json.dumps(ledger.get_summary(goal_id=goal_id), indent=2, ensure_ascii=False))


@main.command("export-otel")
@click.option("--goal-id", default=None)
@click.option("--task-id", default=None)
@click.pass_context
def export_otel_cmd(ctx: click.Context, goal_id: Optional[str], task_id: Optional[str]) -> None:
    """Export ledger traces as OpenTelemetry OTLP/JSON."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        click.echo(
            json.dumps(
                ledger.export_otel(goal_id=goal_id, task_id=task_id),
                indent=2,
                ensure_ascii=False,
            )
        )


@main.command()
@click.pass_context
def verify(ctx: click.Context) -> None:
    """Verify the append-only SHA-256 event hash chain."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        ok, count, err = ledger.verify_chain()
        click.echo(json.dumps({"verified": ok, "events": count, "error": err}, indent=2))
        if not ok:
            sys.exit(1)


@main.command()
def demo() -> None:
    """Run the end-to-end demo with fictional agents."""
    from flowtroupe.demo import run_demo

    click.echo(json.dumps(run_demo(), indent=2, ensure_ascii=False))


@main.command()
@click.pass_context
def mcp(ctx: click.Context) -> None:
    """Start the MCP JSON-RPC 2.0 stdio server."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        LedgerMCPServer(ledger).serve_stdio()


@main.command()
@click.option("--goal-id", default=None)
@click.option("--stale-seconds", default=3600, show_default=True, type=int)
@click.option("--approval-wait-seconds", default=1800, show_default=True, type=int)
@click.pass_context
def faults(
    ctx: click.Context,
    goal_id: Optional[str],
    stale_seconds: int,
    approval_wait_seconds: int,
) -> None:
    """Detect coordination faults (duplicates, loops, deadlocks, conflicts, stale tasks)."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        items = [
            f.model_dump(mode="json")
            for f in ledger.detect_faults(
                goal_id=goal_id,
                stale_threshold_seconds=stale_seconds,
                approval_wait_threshold_seconds=approval_wait_seconds,
            )
        ]
        click.echo(json.dumps({"count": len(items), "faults": items}, indent=2, ensure_ascii=False))


@main.command("cost-rollup")
@click.option("--goal-id", default=None)
@click.pass_context
def cost_rollup(ctx: click.Context, goal_id: Optional[str]) -> None:
    """Print per-goal and per-principal cost/token rollups and budget alerts."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        click.echo(
            json.dumps(ledger.get_cost_rollup(goal_id=goal_id), indent=2, ensure_ascii=False)
        )


@main.command("set-budget")
@click.argument("goal_id")
@click.option("--max-usd", required=True, type=float, help="Maximum USD budget for this goal.")
@click.option("--warn-ratio", default=0.8, show_default=True, type=float)
@click.option("--max-tokens", default=None, type=int)
@click.pass_context
def set_budget(
    ctx: click.Context,
    goal_id: str,
    max_usd: float,
    warn_ratio: float,
    max_tokens: Optional[int],
) -> None:
    """Set or update a cost/token budget threshold for a goal."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        b = ledger.set_goal_budget(
            goal_id=goal_id,
            max_cost_usd=max_usd,
            warn_ratio=warn_ratio,
            max_tokens=max_tokens,
        )
        click.echo(json.dumps(b.model_dump(mode="json"), indent=2, ensure_ascii=False))


@main.command("push-otel")
@click.option("--endpoint", required=True, envvar="FLOWTROUPE_OTLP_ENDPOINT", help="OTLP/HTTP trace endpoint URL.")
@click.option("--goal-id", default=None)
@click.option("--task-id", default=None)
@click.option("--max-retries", default=3, show_default=True, type=int)
@click.option("--timeout", "timeout_seconds", default=10.0, show_default=True, type=float)
@click.pass_context
def push_otel_cmd(
    ctx: click.Context,
    endpoint: str,
    goal_id: Optional[str],
    task_id: Optional[str],
    max_retries: int,
    timeout_seconds: float,
) -> None:
    """Push OTLP/JSON traces over HTTP to an OpenTelemetry collector (secrets redacted)."""
    import os

    raw_hdrs = os.environ.get("FLOWTROUPE_OTLP_HEADERS", "")
    headers: dict[str, str] = {}
    if raw_hdrs.strip():
        if raw_hdrs.strip().startswith("{"):
            headers = json.loads(raw_hdrs)
        else:
            for item in raw_hdrs.split(","):
                if "=" in item:
                    k, v = item.split("=", 1)
                    headers[k.strip()] = v.strip()
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        result = ledger.push_otel(
            endpoint,
            headers=headers or None,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            goal_id=goal_id,
            task_id=task_id,
        )
        click.echo(json.dumps(result, indent=2, ensure_ascii=False))
        if not result["ok"]:
            sys.exit(1)


@main.command("a2a-serve")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8787, show_default=True, type=int)
@click.pass_context
def a2a_serve_cmd(ctx: click.Context, host: str, port: int) -> None:
    """Start the A2A 1.0 HTTP JSON-RPC transport server backed by FlowTroupe."""
    from flowtroupe.a2a import A2AHttpAdapter, build_a2a_http_server

    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        adapter = A2AHttpAdapter(ledger, agent_url=f"http://{host}:{port}")
        srv = build_a2a_http_server(adapter, host=host, port=port)
        click.echo(f"FlowTroupe A2A 1.0 HTTP server listening on http://{host}:{port}")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            srv.shutdown()


@main.command("grant-permission")
@click.argument("agent_id")
@click.option("--action", "action_name", required=True, help="Action name, e.g. send_email, post_x, git_push, or an action_type.")
@click.option("--granted-by", required=True, help="Registered human principal granting the permission.")
@click.option("--target-pattern", default=None, help="Optional target, bare domain, or glob.")
@click.option("--expires-in", "expires_in_seconds", default=None, type=int, help="Optional lifetime in seconds.")
@click.pass_context
def grant_permission_cmd(
    ctx: click.Context,
    agent_id: str,
    action_name: str,
    granted_by: str,
    target_pattern: Optional[str],
    expires_in_seconds: Optional[int],
) -> None:
    """Grant an agent a permission. Only a registered human may grant."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        try:
            perm = ledger.grant_permission(
                agent_id=agent_id,
                action=action_name,
                granted_by=granted_by,
                target_pattern=target_pattern,
                expires_in_seconds=expires_in_seconds,
            )
        except Exception as exc:
            click.echo(json.dumps({"error": str(exc)}, ensure_ascii=False))
            sys.exit(1)
        click.echo(json.dumps(perm.model_dump(mode="json"), indent=2, ensure_ascii=False))


@main.command("revoke-permission")
@click.argument("permission_id")
@click.option("--revoked-by", required=True, help="Registered human principal revoking the permission.")
@click.pass_context
def revoke_permission_cmd(ctx: click.Context, permission_id: str, revoked_by: str) -> None:
    """Revoke an agent permission. Only a registered human may revoke."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        try:
            perm = ledger.revoke_permission(permission_id, revoked_by=revoked_by)
        except Exception as exc:
            click.echo(json.dumps({"error": str(exc)}, ensure_ascii=False))
            sys.exit(1)
        click.echo(json.dumps(perm.model_dump(mode="json"), indent=2, ensure_ascii=False))


@main.command("permissions")
@click.option("--agent-id", default=None)
@click.option("--active-only", is_flag=True, default=False, help="Hide revoked and expired permissions.")
@click.pass_context
def permissions_cmd(ctx: click.Context, agent_id: Optional[str], active_only: bool) -> None:
    """List human-granted agent permissions."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        perms = ledger.list_permissions(agent_id=agent_id, include_inactive=not active_only)
        click.echo(json.dumps([p.model_dump(mode="json") for p in perms], indent=2, ensure_ascii=False))
