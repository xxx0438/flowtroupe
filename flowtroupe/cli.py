# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Click CLI for FlowTroupe (human/admin operations, verification, MCP, and A2A)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Optional

import click

from flowtroupe import __version__
from flowtroupe.a2a import A2AHttpAdapter, DEFAULT_MAX_BODY_BYTES, build_a2a_http_server
from flowtroupe.auth import Checkpoint, SigningKey
from flowtroupe.demo import run_demo
from flowtroupe.errors import LedgerError
from flowtroupe.ledger import RunLedger
from flowtroupe.mcp_server import AdminMCPServer, LedgerMCPServer
from flowtroupe.models import ApprovalDecision, GateMode
from flowtroupe.policy import Policy


def _parse_otlp_headers(raw: Optional[str]) -> Optional[dict]:
    if not raw or not raw.strip():
        return None
    s = raw.strip()
    if s.startswith("{"):
        return json.loads(s)
    out = {}
    for pair in s.split(","):
        if "=" in pair:
            k, v = pair.split("=", 1)
            out[k.strip()] = v.strip()
    return out or None


def _open_ledger(db: str, policy_path: Optional[str], gate_mode: Optional[str]) -> RunLedger:
    policy = Policy.from_file(policy_path) if policy_path else Policy()
    if gate_mode:
        policy = policy.model_copy(update={"gate_mode": GateMode(gate_mode)})
    return RunLedger(db_path=db, policy=policy)


def _load_signing_key(principal_id: Optional[str], key_file: Optional[str]) -> SigningKey:
    if not principal_id or not key_file:
        raise click.ClickException(
            "Both --principal-id ($FLOWTROUPE_PRINCIPAL_ID) and --key-file ($FLOWTROUPE_KEY_FILE) are required."
        )
    try:
        return SigningKey.from_file(principal_id, key_file)
    except (OSError, ValueError) as exc:
        raise click.ClickException(f"Failed to load Ed25519 key: {exc}") from exc


@click.group()
@click.version_option(version=__version__)
@click.option("--db", envvar="FLOWTROUPE_DB", default="flowtroupe.db", show_default=True)
@click.option("--policy", "policy_path", envvar="FLOWTROUPE_POLICY", default=None)
@click.option(
    "--gate-mode",
    type=click.Choice(["block", "record_only"]),
    envvar="FLOWTROUPE_GATE_MODE",
    default=None,
)
@click.pass_context
def main(ctx: click.Context, db: str, policy_path: Optional[str], gate_mode: Optional[str]) -> None:
    """FlowTroupe CLI: manage, inspect, sign, and verify the multi-agent run ledger."""
    ctx.ensure_object(dict)
    ctx.obj["db"] = db
    ctx.obj["policy_path"] = policy_path
    ctx.obj["gate_mode"] = gate_mode


@main.command()
@click.pass_context
def init(ctx: click.Context) -> None:
    """Initialize a new FlowTroupe SQLite database."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]):
        pass
    click.echo(f"Initialized FlowTroupe ledger at {ctx.obj['db']}")


@main.command()
@click.argument("principal_id")
@click.option("--out", "out_path", required=True, help="Output path for PKCS#8 PEM private key (0o600).")
def keygen(principal_id: str, out_path: str) -> None:
    """Generate an Ed25519 keypair for a principal and write the private key with mode 0o600."""
    key = SigningKey.generate(principal_id)
    saved = key.save(out_path)
    click.echo(
        json.dumps(
            {
                "principal_id": key.principal_id,
                "key_id": key.key_id,
                "public_key": key.public_key,
                "key_file": str(saved),
            },
            indent=2,
        )
    )


@main.command("register-principal")
@click.argument("principal_id")
@click.option("--name", required=True, help="Display name for the principal.")
@click.option(
    "--kind",
    required=True,
    type=click.Choice(["agent", "human", "automation", "ci", "system"]),
)
@click.option("--public-key", default=None, help="Ed25519 public key ('ed25519:<base64>').")
@click.option("--platform", default="generic", show_default=True)
@click.option(
    "--actor-id",
    "actor_id",
    envvar="FLOWTROUPE_PRINCIPAL_ID",
    default=None,
    help="Authenticated human principal ID (or self for first-human bootstrap).",
)
@click.option(
    "--key-file",
    envvar="FLOWTROUPE_KEY_FILE",
    default=None,
    help="Path to actor's Ed25519 PEM private key.",
)
@click.pass_context
def register_principal_cmd(
    ctx: click.Context,
    principal_id: str,
    name: str,
    kind: str,
    public_key: Optional[str],
    platform: str,
    actor_id: Optional[str],
    key_file: Optional[str],
) -> None:
    """Register a principal with its Ed25519 public key."""
    key = _load_signing_key(actor_id or principal_id, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
            p = ledger.register_principal(
                principal_id=principal_id,
                name=name,
                kind=kind,
                platform=platform,
                public_key=public_key,
                actor=key,
            )
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(p.model_dump(mode="json"), indent=2))


@main.command("change-principal-kind")
@click.argument("principal_id")
@click.option(
    "--new-kind",
    required=True,
    type=click.Choice(["agent", "human", "automation", "ci", "system"]),
)
@click.option("--reason", default="", help="Audit reason for the kind change.")
@click.option("--actor-id", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True)
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True)
@click.pass_context
def change_principal_kind_cmd(
    ctx: click.Context,
    principal_id: str,
    new_kind: str,
    reason: str,
    actor_id: str,
    key_file: str,
) -> None:
    """Explicitly change an existing principal's kind (authenticated human only)."""
    key = _load_signing_key(actor_id, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
            p = ledger.change_principal_kind(
                principal_id, new_kind, actor=key, reason=reason
            )
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(p.model_dump(mode="json"), indent=2))


@main.command()
@click.option("--goal-id", default=None)
@click.pass_context
def pending(ctx: click.Context, goal_id: Optional[str]) -> None:
    """List actions awaiting human approval."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        items = ledger.list_pending_approvals(goal_id=goal_id)
    click.echo(json.dumps([a.model_dump(mode="json") for a in items], indent=2))


@main.command()
@click.argument("action_id")
@click.option("--approver", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True, help="Registered human principal ID.")
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True, help="Human principal's Ed25519 PEM key.")
@click.option("--content-hash", default=None, help="Optional SHA-256 binding hash to verify.")
@click.option("--reason", default="")
@click.pass_context
def approve(
    ctx: click.Context,
    action_id: str,
    approver: str,
    key_file: str,
    content_hash: Optional[str],
    reason: str,
) -> None:
    """Approve a pending action as an authenticated human principal."""
    key = _load_signing_key(approver, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
            apr, act = ledger.record_approval(
                action_id=action_id,
                actor=key,
                decision=ApprovalDecision.APPROVED,
                content_hash=content_hash,
                reason=reason,
            )
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(
        json.dumps(
            {
                "approval": apr.model_dump(mode="json"),
                "action": act.model_dump(mode="json"),
            },
            indent=2,
        )
    )


@main.command()
@click.argument("action_id")
@click.option("--approver", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True, help="Registered human principal ID.")
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True, help="Human principal's Ed25519 PEM key.")
@click.option("--reason", default="")
@click.pass_context
def reject(
    ctx: click.Context,
    action_id: str,
    approver: str,
    key_file: str,
    reason: str,
) -> None:
    """Reject a pending action as an authenticated human principal."""
    key = _load_signing_key(approver, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
            apr, act = ledger.record_approval(
                action_id=action_id,
                actor=key,
                decision=ApprovalDecision.REJECTED,
                reason=reason,
            )
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(
        json.dumps(
            {
                "approval": apr.model_dump(mode="json"),
                "action": act.model_dump(mode="json"),
            },
            indent=2,
        )
    )


@main.command()
@click.option("--task-id", default=None)
@click.option("--action-id", default=None)
@click.pass_context
def chain(ctx: click.Context, task_id: Optional[str], action_id: Optional[str]) -> None:
    """Print the causal chain for a task or action."""
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
            data = ledger.get_causal_chain(task_id=task_id, action_id=action_id)
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(data, indent=2))


@main.command()
@click.option("--goal-id", default=None)
@click.pass_context
def summary(ctx: click.Context, goal_id: Optional[str]) -> None:
    """Print a run ledger summary."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        data = ledger.get_summary(goal_id=goal_id)
    click.echo(json.dumps(data, indent=2))


@main.command("export-otel")
@click.option("--goal-id", default=None)
@click.option("--task-id", default=None)
@click.option("--include-raw", is_flag=True, default=False, help="UNSAFE: include redacted raw free-text/paths instead of default-deny structural hashes.")
@click.pass_context
def export_otel_cmd(ctx: click.Context, goal_id: Optional[str], task_id: Optional[str], include_raw: bool) -> None:
    """Export the run ledger as OpenTelemetry OTLP/JSON."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        doc = ledger.export_otel(goal_id=goal_id, task_id=task_id, include_raw=include_raw)
    click.echo(json.dumps(doc, indent=2))


@main.command()
@click.option("--actor-id", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True)
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True)
@click.option("--out", "out_path", default=None, help="Optional path to write checkpoint JSON for external anchoring.")
@click.pass_context
def checkpoint(
    ctx: click.Context,
    actor_id: str,
    key_file: str,
    out_path: Optional[str],
) -> None:
    """Create a signed ledger head checkpoint exportable for external anchoring."""
    key = _load_signing_key(actor_id, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
            cp = ledger.create_checkpoint(actor=key)
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    rendered = json.dumps(cp.model_dump(mode="json"), indent=2)
    if out_path:
        Path(out_path).write_text(rendered + "\n", encoding="utf-8")
    click.echo(rendered)


@main.command()
@click.option(
    "--checkpoint-file",
    default=None,
    help="Optional externally anchored Checkpoint JSON file to verify against.",
)
@click.pass_context
def verify(ctx: click.Context, checkpoint_file: Optional[str]) -> None:
    """Verify hash chain, Ed25519 signatures, tail truncation, state tables, and checkpoints."""
    anchor: Optional[Checkpoint] = None
    if checkpoint_file:
        try:
            anchor = Checkpoint.model_validate_json(
                Path(checkpoint_file).read_text(encoding="utf-8")
            )
        except Exception as exc:
            raise click.ClickException(f"Invalid checkpoint file: {exc}") from exc
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        ok, count, err = ledger.verify_chain(anchor_checkpoint=anchor)
    click.echo(json.dumps({"ok": ok, "event_count": count, "error": err}, indent=2))
    if not ok:
        sys.exit(1)


@main.command()
def demo() -> None:
    """Run the built-in fictional multi-agent end-to-end demo."""
    result = run_demo()
    click.echo(json.dumps(result, indent=2))


@main.command()
@click.option("--principal-id", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True)
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True)
@click.option("--otlp-endpoint", envvar="FLOWTROUPE_OTLP_ENDPOINT", default=None)
@click.pass_context
def mcp(
    ctx: click.Context,
    principal_id: str,
    key_file: str,
    otlp_endpoint: Optional[str],
) -> None:
    """Start the FlowTroupe agent-facing MCP stdio server (23 tools)."""
    key = _load_signing_key(principal_id, key_file)
    otlp_headers = None
    raw_headers = os.environ.get("FLOWTROUPE_OTLP_HEADERS")
    if raw_headers:
        otlp_headers = _parse_otlp_headers(raw_headers)
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        server = LedgerMCPServer(
            ledger,
            key,
            otlp_endpoint=otlp_endpoint,
            otlp_headers=otlp_headers,
        )
        server.serve_stdio()


@main.command("admin-mcp")
@click.option("--principal-id", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True)
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True)
@click.pass_context
def admin_mcp(ctx: click.Context, principal_id: str, key_file: str) -> None:
    """Start the FlowTroupe human/admin-only MCP stdio server (11 tools)."""
    key = _load_signing_key(principal_id, key_file)
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        server = AdminMCPServer(ledger, key)
        server.serve_stdio()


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
    """Detect multi-agent coordination faults in the run ledger."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        findings = ledger.detect_faults(
            goal_id=goal_id,
            stale_threshold_seconds=stale_seconds,
            approval_wait_threshold_seconds=approval_wait_seconds,
        )
    click.echo(
        json.dumps(
            {"count": len(findings), "faults": [f.model_dump(mode="json") for f in findings]},
            indent=2,
        )
    )


@main.command("cost-rollup")
@click.option("--goal-id", default=None)
@click.pass_context
def cost_rollup(ctx: click.Context, goal_id: Optional[str]) -> None:
    """Print per-goal cost rollup (LLM tokens + BoxRouter sandbox) and budget alerts."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        data = ledger.get_cost_rollup(goal_id=goal_id)
    click.echo(json.dumps(data, indent=2))


@main.command("set-budget")
@click.argument("goal_id")
@click.option("--max-usd", required=True, type=float, help="Maximum USD budget for this goal.")
@click.option("--actor-id", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True, help="Registered principal setting the budget.")
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True, help="Principal's Ed25519 PEM private key.")
@click.option("--warn-ratio", default=0.8, show_default=True, type=float)
@click.option("--max-tokens", default=None, type=int)
@click.pass_context
def set_budget(
    ctx: click.Context,
    goal_id: str,
    max_usd: float,
    actor_id: str,
    key_file: str,
    warn_ratio: float,
    max_tokens: Optional[int],
) -> None:
    """Configure a cost/token budget for a business goal."""
    actor_key = SigningKey.from_file(actor_id, key_file)
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        budget = ledger.set_goal_budget(
            goal_id=goal_id,
            max_cost_usd=max_usd,
            actor=actor_key,
            warn_ratio=warn_ratio,
            max_tokens=max_tokens,
        )
    click.echo(json.dumps(budget.model_dump(mode="json"), indent=2))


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
    """Push OTLP/JSON spans over HTTP POST to an OTLP collector."""
    headers = None
    raw_headers = os.environ.get("FLOWTROUPE_OTLP_HEADERS")
    if raw_headers:
        headers = _parse_otlp_headers(raw_headers)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
            result = ledger.push_otel(
                endpoint,
                headers=headers,
                timeout_seconds=timeout_seconds,
                max_retries=max_retries,
                goal_id=goal_id,
                task_id=task_id,
            )
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(result, indent=2))
    if not result["ok"]:
        sys.exit(1)


@main.command("a2a-serve")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8787, show_default=True, type=int)
@click.option("--principal-id", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True, help="Registered server principal used to sign A2A ledger writes.")
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True, help="Server principal's Ed25519 PEM private key.")
@click.option("--auth-token", envvar="FLOWTROUPE_A2A_TOKEN", default=None, help="Optional Bearer token for A2A auth.")
@click.option("--max-body-bytes", default=DEFAULT_MAX_BODY_BYTES, show_default=True, type=int)
@click.pass_context
def a2a_serve_cmd(
    ctx: click.Context,
    host: str,
    port: int,
    principal_id: str,
    key_file: str,
    auth_token: Optional[str],
    max_body_bytes: int,
) -> None:
    """Run the authenticated A2A 1.0 HTTP JSON-RPC server."""
    server_key = SigningKey.from_file(principal_id, key_file)
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        adapter = A2AHttpAdapter(
            ledger,
            agent_url=f"http://{host}:{port}",
            auth_token=auth_token,
            server_signing_key=server_key,
            max_body_bytes=max_body_bytes,
        )
        server = build_a2a_http_server(adapter, host=host, port=port)
        click.echo(f"FlowTroupe A2A 1.0 server listening on http://{host}:{port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.shutdown()


@main.command("grant-permission")
@click.argument("agent_id")
@click.option("--action", "action_name", required=True, help="ActionType (e.g. email), narrowed (email:newsletter), or custom label for other.")
@click.option("--granted-by", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True, help="Registered human principal granting the permission.")
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True, help="Human principal's Ed25519 PEM key.")
@click.option("--target-pattern", default=None, help="Optional target, bare domain, or glob.")
@click.option("--expires-in", "expires_in_seconds", default=None, type=int, help="Optional lifetime in seconds.")
@click.option("--require-untainted", is_flag=True, default=False, help="Require untainted inputs; tainted actions fall back to human approval.")
@click.pass_context
def grant_permission_cmd(
    ctx: click.Context,
    agent_id: str,
    action_name: str,
    granted_by: str,
    key_file: str,
    target_pattern: Optional[str],
    expires_in_seconds: Optional[int],
    require_untainted: bool,
) -> None:
    """Grant an agent a permission (authenticated registered human only)."""
    key = _load_signing_key(granted_by, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
            perm = ledger.grant_permission(
                agent_id=agent_id,
                action=action_name,
                actor=key,
                target_pattern=target_pattern,
                expires_in_seconds=expires_in_seconds,
                require_untainted=require_untainted,
            )
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(perm.model_dump(mode="json"), indent=2))


@main.command("revoke-permission")
@click.argument("permission_id")
@click.option("--revoked-by", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True, help="Registered human principal revoking the permission.")
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True, help="Human principal's Ed25519 PEM key.")
@click.pass_context
def revoke_permission_cmd(
    ctx: click.Context,
    permission_id: str,
    revoked_by: str,
    key_file: str,
) -> None:
    """Revoke an agent permission (authenticated registered human only)."""
    key = _load_signing_key(revoked_by, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
            perm = ledger.revoke_permission(permission_id, actor=key)
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(perm.model_dump(mode="json"), indent=2))


@main.command("permissions")
@click.option("--agent-id", default=None)
@click.option("--active-only", is_flag=True, default=False, help="Hide revoked and expired permissions.")
@click.pass_context
def permissions_cmd(ctx: click.Context, agent_id: Optional[str], active_only: bool) -> None:
    """List human-granted agent permissions."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        perms = ledger.list_permissions(agent_id=agent_id, include_inactive=not active_only)
    click.echo(json.dumps([p.model_dump(mode="json") for p in perms], indent=2))


@main.command("export-siem")
@click.option("--goal-id", default=None)
@click.option("--task-id", default=None)
@click.option("--actor-id", default=None)
@click.option("--since", default=None, help="ISO-8601 start timestamp filter.")
@click.option("--until", default=None, help="ISO-8601 end timestamp filter.")
@click.option("--out", "out_path", default=None, help="Optional output JSONL file path.")
@click.pass_context
@click.option("--include-raw", is_flag=True, default=False, help="UNSAFE: include redacted raw free-text/receipts/metadata instead of default-deny structural hashes.")
def export_siem_cmd(
    ctx: click.Context,
    goal_id: Optional[str],
    task_id: Optional[str],
    actor_id: Optional[str],
    since: Optional[str],
    until: Optional[str],
    out_path: Optional[str],
    include_raw: bool = False,
) -> None:
    """Export ledger events as default-deny OCSF v1.1-style JSON Lines for SIEM ingestion."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        jsonl = ledger.export_siem_ocsf(
            goal_id=goal_id,
            task_id=task_id,
            actor_id=actor_id,
            since=since,
            until=until,
            include_raw=include_raw,
        )
    if out_path:
        Path(out_path).write_text(jsonl + ("\n" if jsonl else ""), encoding="utf-8")
        click.echo(json.dumps({"exported_to": out_path, "events": len(jsonl.splitlines()) if jsonl else 0}))
    else:
        click.echo(jsonl)


@main.command("timeline")
@click.option("--goal-id", default=None)
@click.option("--task-id", default=None)
@click.option("--actor-id", default=None)
@click.option("--since", default=None, help="ISO-8601 start timestamp filter.")
@click.option("--until", default=None, help="ISO-8601 end timestamp filter.")
@click.option("--checkpoint-file", default=None, help="Optional exported human-signed checkpoint JSON.")
@click.pass_context
@click.option("--include-raw", is_flag=True, default=False, help="UNSAFE: include redacted raw free-text/receipts/metadata instead of default-deny structural hashes.")
def timeline_cmd(
    ctx: click.Context,
    goal_id: Optional[str],
    task_id: Optional[str],
    actor_id: Optional[str],
    since: Optional[str],
    until: Optional[str],
    checkpoint_file: Optional[str],
    include_raw: bool = False,
) -> None:
    """Reconstruct a default-deny ordered incident timeline with causal links and chain verification status."""
    anchor = None
    if checkpoint_file:
        anchor = Checkpoint.model_validate_json(Path(checkpoint_file).read_text(encoding="utf-8"))
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        report = ledger.replay_timeline(
            goal_id=goal_id,
            task_id=task_id,
            actor_id=actor_id,
            since=since,
            until=until,
            verify=True,
            anchor_checkpoint=anchor,
            include_raw=include_raw,
        )
    click.echo(json.dumps(report, indent=2))


@main.command("memory-rollback")
@click.argument("memory_key")
@click.argument("target_memory_event_id")
@click.option("--actor-id", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True, help="Authenticated principal ID.")
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True, help="Actor's Ed25519 PEM key.")
@click.option("--task-id", default=None)
@click.option("--goal-id", default=None)
@click.option("--reason", default="", help="Optional audit reason for rollback.")
@click.pass_context
def memory_rollback_cmd(
    ctx: click.Context,
    memory_key: str,
    target_memory_event_id: str,
    actor_id: str,
    key_file: str,
    task_id: Optional[str],
    goal_id: Optional[str],
    reason: str,
) -> None:
    """Roll a shared-memory key back to a prior write (signed, lineage-preserving)."""
    key = _load_signing_key(actor_id, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
            ev = ledger.rollback_memory(
                memory_key=memory_key,
                target_memory_event_id=target_memory_event_id,
                actor=key,
                task_id=task_id,
                goal_id=goal_id,
                reason=reason,
            )
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(ev.model_dump(mode="json"), indent=2))


@main.command("counterfactual")
@click.option("--goal-id", default=None)
@click.option("--task-id", default=None)
@click.option("--actor-id", default=None)
@click.option("--deny-action", "deny_actions", multiple=True, help="Action ID to hypothetically deny (repeatable).")
@click.option("--revoke-permission", "revoke_permissions", multiple=True, help="Permission ID to hypothetically revoke (repeatable).")
@click.option("--mark-untrusted", "mark_untrusted", multiple=True, help="Input ID to hypothetically mark untrusted (repeatable).")
@click.option("--mark-memory-tainted", "mark_memory_tainted", multiple=True, help="Memory event ID to hypothetically mark tainted (repeatable).")
@click.pass_context
@click.option("--include-raw", is_flag=True, default=False, help="UNSAFE: include redacted raw targets instead of host-only targets.")
def counterfactual_cmd(
    ctx: click.Context,
    goal_id: Optional[str],
    task_id: Optional[str],
    actor_id: Optional[str],
    deny_actions: tuple[str, ...],
    revoke_permissions: tuple[str, ...],
    mark_untrusted: tuple[str, ...],
    mark_memory_tainted: tuple[str, ...],
    include_raw: bool = False,
) -> None:
    """Read-only counterfactual replay of recorded gate decisions under hypothetical changes."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        report = ledger.replay_counterfactual(
            goal_id=goal_id,
            task_id=task_id,
            actor_id=actor_id,
            deny_action_ids=list(deny_actions) or None,
            revoke_permission_ids=list(revoke_permissions) or None,
            mark_inputs_untrusted=list(mark_untrusted) or None,
            mark_memory_tainted=list(mark_memory_tainted) or None,
            include_raw=include_raw,
        )
    click.echo(json.dumps(report, indent=2))


@main.command("clear-principal-taint")
@click.argument("principal_id")
@click.option("--reason", required=True, help="Required human audit reason for clearing principal taint.")
@click.option("--actor-id", required=True, help="Registered HUMAN principal ID authorizing the clear.")
@click.option("--key-file", "key_path", required=True, type=click.Path(exists=True), help="Path to registered HUMAN Ed25519 signing key.")
@click.pass_context
def clear_principal_taint_cmd(
    ctx: click.Context,
    principal_id: str,
    reason: str,
    actor_id: str,
    key_path: str,
) -> None:
    """Clear principal-level (agent session) taint (HUMAN-ONLY; signed event)."""
    signer = SigningKey.from_file(actor_id, key_path)
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        pr = ledger.clear_principal_taint(principal_id, reason=reason, actor=signer)
        click.echo(json.dumps(pr.model_dump(mode="json"), indent=2))


@main.command("ui")
@click.option("--host", default="127.0.0.1", show_default=True, help="Bind host (defaults to loopback 127.0.0.1).")
@click.option("--port", default=8765, show_default=True, type=int, help="Bind port.")
@click.option("--token", envvar="FLOWTROUPE_UI_TOKEN", default=None, help="Access token (Bearer / X-FlowTroupe-Token / ?token=). Required for operations; generated if omitted in write mode.")
@click.option("--include-raw", is_flag=True, default=False, help="UNSAFE: expose redacted raw fields instead of default-deny structural hashes.")
@click.option("--as", "as_principal", envvar="FLOWTROUPE_UI_AS", default=None, help="Registered HUMAN principal whose key signs every operation made from the UI.")
@click.option("--key-file", "ui_key_file", envvar="FLOWTROUPE_UI_KEY_FILE", default=None, help="Ed25519 PEM private key of the --as human principal.")
@click.option("--read-only", "read_only", is_flag=True, default=False, help="Viewer mode: disable all operations.")
@click.option("--lang", type=click.Choice(["en", "zh", "auto"]), default="auto", show_default=True, help="UI language (auto uses the browser Accept-Language).")
@click.option("--allow-remote", is_flag=True, default=False, help="Allow binding to a non-loopback host (requires --token).")
@click.pass_context
def ui_cmd(
    ctx: click.Context,
    host: str,
    port: int,
    token: Optional[str],
    include_raw: bool,
    as_principal: Optional[str],
    ui_key_file: Optional[str],
    read_only: bool,
    lang: str,
    allow_remote: bool,
) -> None:
    """Serve the local web app: human-readable story, flowchart, technical log, and human operations."""
    from flowtroupe.ui import build_ui_server
    from flowtroupe.ui_ops import OperationError

    signer = None
    if as_principal or ui_key_file:
        if not (as_principal and ui_key_file):
            raise click.UsageError("--as and --key-file must be given together.")
        signer = SigningKey.from_file(as_principal, ui_key_file)

    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        try:
            server = build_ui_server(
                ledger,
                host=host,
                port=port,
                token=token,
                include_raw=include_raw,
                signer=signer,
                read_only=read_only,
                lang=None if lang == "auto" else lang,
                allow_remote=allow_remote,
            )
        except (ValueError, OperationError) as exc:
            raise click.ClickException(str(exc))
        bound_host, bound_port = server.server_address[:2]
        if server.ops is not None:
            click.echo(f"FlowTroupe UI listening on http://{bound_host}:{bound_port} (operations enabled, signed as {server.ops.principal_name})")
            if server.generated_token:
                click.echo(f"Generated access token (enter it on the sign-in page): {server.token}")
            else:
                click.echo("Token authentication enabled: sign in with the configured token.")
        else:
            click.echo(f"FlowTroupe UI listening on http://{bound_host}:{bound_port} (viewer mode)")
            if not read_only:
                click.echo("Operations are off. To let a human operate from the page, restart with --as <human_id> --key-file <pem>.")
            if token:
                click.echo("Token authentication enabled (Authorization: Bearer <token>, X-FlowTroupe-Token, or ?token=).")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()


@main.command("flow")
@click.option("--goal", "goal_id", default=None, help="Goal id to draw (default: the whole ledger).")
@click.option("--format", "fmt", type=click.Choice(["svg", "mermaid", "json"]), default="svg", show_default=True)
@click.option("--lang", type=click.Choice(["en", "zh"]), default="en", show_default=True)
@click.option("-o", "--output", default=None, help="Write to this file instead of stdout.")
@click.pass_context
def flow_cmd(ctx: click.Context, goal_id: Optional[str], fmt: str, lang: str, output: Optional[str]) -> None:
    """Draw a simplified flowchart of a run (swimlanes per participant)."""
    from flowtroupe.flowchart import build_flow_model, render_json, render_mermaid, render_svg

    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"]) as ledger:
        model = build_flow_model(ledger, goal_id=goal_id, lang=lang)
    text = {"svg": render_svg, "mermaid": render_mermaid, "json": render_json}[fmt](model)
    if output:
        Path(output).write_text(text, encoding="utf-8")
        click.echo(f"Wrote {fmt} flowchart to {output}")
    else:
        click.echo(text, nl=False)


@main.group("examples")
def examples_group() -> None:
    """List and run built-in fictional FlowTroupe examples (works from PyPI installs)."""


@examples_group.command("list")
def examples_list_cmd() -> None:
    """List bundled fictional examples."""
    from flowtroupe.examples import EXAMPLES

    for code, (slug, desc, _fn) in EXAMPLES.items():
        click.echo(f"{code}  {slug:<34}  {desc}")


@examples_group.command("run")
@click.argument("example", type=click.Choice(["01", "02", "03", "all"], case_sensitive=False))
@click.option("--db", "db_override", default=None, help="Output SQLite ledger path (defaults to ./<slug>.db).")
def examples_run_cmd(example: str, db_override: Optional[str]) -> None:
    """Run one (or all) bundled fictional examples."""
    from flowtroupe.examples import EXAMPLES, fresh_db_path

    codes = ["01", "02", "03"] if example.lower() == "all" else [example.lower()]
    for code in codes:
        slug, _desc, fn = EXAMPLES[code]
        target = db_override if (db_override and len(codes) == 1) else f"./{slug}.db"
        db_path = fresh_db_path(target)
        summary = fn(db_path)
        click.echo(f"[{code}] {slug}: {summary}")
        click.echo(f"Inspect in UI: flowtroupe --db {db_path} ui")
