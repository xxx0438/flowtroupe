# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Click CLI for FlowTroupe (human/admin operations, verification, MCP, and A2A)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Optional

import click

from flowtroupe import __version__
from flowtroupe.a2a import A2AHttpAdapter, DEFAULT_MAX_BODY_BYTES, build_a2a_http_server
from flowtroupe.auth import Checkpoint, SigningKey
from flowtroupe.demo import run_demo
from flowtroupe.errors import LedgerError
from flowtroupe.ledger import RunLedger
from flowtroupe.mcp_server import AdminMCPServer, LedgerMCPServer
from flowtroupe.models import ApprovalDecision, GateMode, PolicyMode
from flowtroupe.policy import Policy


def _parse_human_flag(raw: str) -> dict:
    parts = [part.strip() for part in str(raw).split(":")]
    if len(parts) < 2 or not parts[0]:
        raise click.ClickException("Each --human must be id:display_name[:email[:role]]")
    return {
        "id": parts[0],
        "display_name": parts[1],
        "email": parts[2] if len(parts) > 2 else "",
        "role": parts[3] if len(parts) > 3 and parts[3] else "approver",
    }


def _parse_agent_flag(raw: str) -> dict:
    parts = [part.strip() for part in str(raw).split(":")]
    if len(parts) < 2 or not parts[0]:
        raise click.ClickException("Each --agent must be id:display_name[:cap1,cap2]")
    caps = [c.strip() for c in (parts[2] if len(parts) > 2 else "draft,research").split(",") if c.strip()]
    return {"id": parts[0], "display_name": parts[1], "capabilities": caps}


def merge_template_and_overrides_from(data: dict, overrides: dict) -> dict:
    merged = dict(data)
    for key, value in overrides.items():
        if value is None or value == "" or value == []:
            continue
        merged[key] = value
    return merged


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


def _load_cli_config(config_path: Optional[str]):
    from flowtroupe.config import load_config

    return load_config(config_path)


def _open_ledger(
    db: str,
    policy_path: Optional[str],
    gate_mode: Optional[str],
    config_path: Optional[str] = None,
) -> RunLedger:
    policy = Policy.from_file(policy_path) if policy_path else Policy()
    if gate_mode == "shadow":
        policy = policy.model_copy(update={"mode": PolicyMode.SHADOW})
    elif gate_mode:
        policy = policy.model_copy(update={"gate_mode": GateMode(gate_mode)})
    ledger = RunLedger(db_path=db, policy=policy)
    cfg = _load_cli_config(config_path)
    if cfg is not None and cfg.notifications.enabled:
        from flowtroupe.notify import attach_notifications_from_config

        attach_notifications_from_config(ledger, cfg)
    if cfg is not None:
        from flowtroupe.anchoring import attach_anchoring_from_config
        from flowtroupe.timestamping import attach_timestamping_from_config

        attach_anchoring_from_config(ledger, cfg)
        attach_timestamping_from_config(ledger, cfg)
    return ledger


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
    type=click.Choice(["block", "record_only", "shadow"]),
    envvar="FLOWTROUPE_GATE_MODE",
    default=None,
)
@click.option("--config", "config_path", envvar="FLOWTROUPE_CONFIG", default=None, help="YAML/JSON operator config (notifications, handoffs, outbound, anchoring, timestamping).")
@click.pass_context
def main(
    ctx: click.Context,
    db: str,
    policy_path: Optional[str],
    gate_mode: Optional[str],
    config_path: Optional[str],
) -> None:
    """FlowTroupe CLI: manage, inspect, sign, and verify the multi-agent run ledger."""
    ctx.ensure_object(dict)
    ctx.obj["db"] = db
    ctx.obj["policy_path"] = policy_path
    ctx.obj["gate_mode"] = gate_mode
    ctx.obj["config_path"] = config_path


@main.command()
@click.option("--db-only", is_flag=True, default=False, help="Legacy: only create the SQLite ledger at --db.")
@click.option("--project-dir", default=".", show_default=True, help="Directory to initialize.")
@click.option("--template", type=click.Choice(["marketing-team", "support", "research", "blank"]), default=None)
@click.option("--answers", "answers_path", default=None, type=click.Path(exists=True, dir_okay=False), help="YAML answers for non-interactive init.")
@click.option("--non-interactive", is_flag=True, default=False, help="Do not prompt; use flags, --answers, or template defaults.")
@click.option("--team-name", default=None)
@click.option("--notifier", type=click.Choice(["stdout", "smtp", "webhook"]), default=None)
@click.option("--handoff-dir", default=None)
@click.option("--console-port", default=None, type=int)
@click.option("--smtp-host", default=None)
@click.option("--smtp-from", default=None)
@click.option("--smtp-username", default=None)
@click.option("--smtp-password-env", default=None, help="Env var NAME for the SMTP password, never the value.")
@click.option("--webhook-url", default=None)
@click.option("--webhook-secret-env", default=None, help="Env var NAME for the webhook HMAC secret, never the value.")
@click.option("--admin-username", default=None)
@click.option("--admin-password-env", default=None, help="Read the console admin password from this env var.")
@click.option("--generate-admin-password", is_flag=True, default=False, help="Generate the admin password and print it once.")
@click.option("--human", "humans", multiple=True, help="Non-interactive human as id:display_name:email:role (repeatable).")
@click.option("--agent", "agents", multiple=True, help="Non-interactive agent as id:display_name:cap1,cap2 (repeatable).")
@click.option("--permission-template", "permission_template", default=None, help="Built-in permission template applied to every agent: researcher, content-drafter, outbound-sender, code-agent, finance-procurement, admin.")
@click.option("--outbound", default=None, help="Comma-separated outbound actions that need approval (email,x,publish,custom).")
@click.option("--db-path", "init_db_path", default=None, help="Ledger path relative to the project dir (default ./flowtroupe.db).")
@click.option("--force", is_flag=True, default=False, help="Overwrite existing project files after writing backups.")
@click.pass_context
def init(
    ctx: click.Context,
    db_only: bool,
    project_dir: str,
    template: Optional[str],
    answers_path: Optional[str],
    non_interactive: bool,
    team_name: Optional[str],
    notifier: Optional[str],
    handoff_dir: Optional[str],
    console_port: Optional[int],
    smtp_host: Optional[str],
    smtp_from: Optional[str],
    smtp_username: Optional[str],
    smtp_password_env: Optional[str],
    webhook_url: Optional[str],
    webhook_secret_env: Optional[str],
    admin_username: Optional[str],
    admin_password_env: Optional[str],
    generate_admin_password: bool,
    humans: tuple,
    agents: tuple,
    permission_template: Optional[str],
    outbound: Optional[str],
    init_db_path: Optional[str],
    force: bool,
) -> None:
    """Initialize a team project (wizard) or, with --db-only, create an empty ledger."""
    if db_only:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")):
            pass
        click.echo(f"Initialized FlowTroupe ledger at {ctx.obj['db']}")
        return

    from flowtroupe.onboarding import (
        InitError,
        answers_from_mapping,
        collect_interactive_answers,
        format_next_steps,
        load_answers_file,
        merge_template_and_overrides,
        run_init,
    )

    interactive = (not non_interactive) and sys.stdin.isatty() and not answers_path
    try:
        flag_overrides = {
            "team_name": team_name,
            "notifier": notifier,
            "handoff_dir": handoff_dir,
            "console_port": console_port,
            "smtp_host": smtp_host,
            "smtp_from": smtp_from,
            "smtp_username": smtp_username,
            "smtp_password_env": smtp_password_env,
            "webhook_url": webhook_url,
            "webhook_secret_env": webhook_secret_env,
            "admin_username": admin_username,
            "db_path": init_db_path,
        }
        if humans:
            flag_overrides["humans"] = [_parse_human_flag(item) for item in humans]
        if agents:
            flag_overrides["agents"] = [_parse_agent_flag(item) for item in agents]
        if outbound:
            flag_overrides["outbound_approval"] = [part.strip() for part in outbound.split(",") if part.strip()]
        if permission_template:
            flag_overrides["permission_template"] = permission_template
        if project_dir and project_dir != ".":
            flag_overrides["project_dir"] = project_dir

        if answers_path:
            data = load_answers_file(answers_path)
            if template:
                data = merge_template_and_overrides(template, data)
            data = merge_template_and_overrides_from(data, flag_overrides)
            data.setdefault("project_dir", project_dir)
            answers = answers_from_mapping(data)
        elif interactive:
            chosen = template or click.prompt(
                "Template (marketing-team/support/research/blank)",
                default="blank",
                type=click.Choice(["marketing-team", "support", "research", "blank"]),
            )
            answers = collect_interactive_answers(
                template=chosen,
                project_dir=project_dir,
                prompt_fn=lambda label, default: click.prompt(label, default=default if default is not None else "", show_default=default is not None),
                stdout=sys.stdout,
            )
            if permission_template:
                from flowtroupe.onboarding import apply_permission_template_to_answers

                answers = apply_permission_template_to_answers(answers, permission_template)
        else:
            if not non_interactive and not template and not humans:
                raise click.ClickException(
                    "flowtroupe init needs a TTY, or pass --non-interactive / --answers / --template / --human."
                )
            data = merge_template_and_overrides(template or "blank", flag_overrides)
            data.setdefault("project_dir", project_dir)
            answers = answers_from_mapping(data)
        password = None
        if admin_password_env:
            password = os.environ.get(admin_password_env)
            if not password:
                raise click.ClickException(f"Environment variable {admin_password_env!r} is not set or empty.")
        elif interactive and not generate_admin_password:
            if click.confirm("Generate the console admin password?", default=True):
                password = None
            else:
                password = click.prompt("Console admin password", hide_input=True, confirmation_prompt=True)
        result = run_init(answers, force=force, admin_password=password, show_password=True)
    except InitError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(format_next_steps(result))


@main.command("quickstart")
@click.option("--home", "home_dir", default=None, help="State directory (default: $FLOWTROUPE_HOME or ~/.flowtroupe).")
@click.option("--port", default=None, type=int, help="Console port (default: 8765, or 8080 in Docker).")
@click.option("--demo/--no-demo", default=True, show_default=True, help="Seed the fictional blocked-and-approved demo flow.")
@click.option("--no-browser", is_flag=True, default=False, help="Do not open a web browser.")
@click.option("--no-serve", is_flag=True, default=False, help="Initialize state without starting the console.")
@click.option("--serve-seconds", default=None, type=float, help="Stop the console after N seconds (for CI and smoke tests).")
@click.option(
    "--install-mcp",
    type=click.Choice(["claude-desktop", "cursor", "vscode", "windsurf"]),
    default=None,
    help="Write MCP client config. Default is dry-run print only.",
)
def quickstart_cmd(
    home_dir: Optional[str],
    port: Optional[int],
    demo: bool,
    no_browser: bool,
    no_serve: bool,
    serve_seconds: Optional[float],
    install_mcp: Optional[str],
) -> None:
    """Install-free first run: create local state, start the console, print MCP config."""
    from flowtroupe.quickstart import QuickstartError, run_quickstart

    try:
        run_quickstart(
            home=home_dir,
            port=port,
            demo=demo,
            no_browser=no_browser,
            serve=not no_serve,
            serve_seconds=serve_seconds,
            install_mcp=install_mcp,
        )
    except QuickstartError as exc:
        raise click.ClickException(str(exc)) from exc


@main.command("up")
@click.option("--project-dir", default=".", show_default=True)
@click.option("--only", default=None, help="Comma-separated components: console,notifier,handoffs,report")
@click.option("--skip", default=None, help="Comma-separated components to skip.")
@click.pass_context
def up_cmd(ctx: click.Context, project_dir: str, only: Optional[str], skip: Optional[str]) -> None:
    """Start console, notifier, handoff watcher, and report server in one supervised process."""
    from flowtroupe.runtime import ProjectRuntimeError, resolve_project, run_up

    try:
        paths = resolve_project(
            project_dir=project_dir,
            db=ctx.obj.get("db"),
            policy=ctx.obj.get("policy_path"),
            config=ctx.obj.get("config_path"),
        )
        run_up(paths, only=only, skip=skip)
    except ProjectRuntimeError as exc:
        raise click.ClickException(str(exc)) from exc


@main.command("status")
@click.option("--project-dir", default=".", show_default=True)
@click.pass_context
def status_cmd(ctx: click.Context, project_dir: str) -> None:
    """Show a short health summary for an initialized project."""
    from flowtroupe.runtime import ProjectRuntimeError, format_doctor, resolve_project, run_doctor

    try:
        paths = resolve_project(
            project_dir=project_dir,
            db=ctx.obj.get("db"),
            policy=ctx.obj.get("policy_path"),
            config=ctx.obj.get("config_path"),
        )
        report = run_doctor(paths, check_ports=True)
    except ProjectRuntimeError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(format_doctor(report))
    if not report.ok:
        raise SystemExit(1)


@main.command("doctor")
@click.option("--project-dir", default=".", show_default=True)
@click.pass_context
def doctor_cmd(ctx: click.Context, project_dir: str) -> None:
    """Check config, key permissions, env var names, ledger chain, and ports."""
    from flowtroupe.runtime import ProjectRuntimeError, format_doctor, resolve_project, run_doctor

    try:
        paths = resolve_project(
            project_dir=project_dir,
            db=ctx.obj.get("db"),
            policy=ctx.obj.get("policy_path"),
            config=ctx.obj.get("config_path"),
        )
        report = run_doctor(paths, check_ports=True)
    except ProjectRuntimeError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(format_doctor(report))
    if not report.ok:
        raise SystemExit(1)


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
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    """Approve a pending action as an authenticated human principal.

    Halts when hash-chain verification fails and fail_closed_on_tamper or
    anchoring.required is set, matching console and Admin MCP HumanOps.
    """
    key = _load_signing_key(approver, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            if ledger.integrity_checks_required():
                ok, _count, err = ledger.verify_chain()
                if not ok:
                    raise click.ClickException(
                        "LedgerIntegrityError: ledger verification failed; operations are blocked until the ledger is restored (fail closed): "
                        + str(err)
                    )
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
    """Reject a pending action as an authenticated human principal.

    Halts when hash-chain verification fails and fail_closed_on_tamper or
    anchoring.required is set, matching console and Admin MCP HumanOps.
    """
    key = _load_signing_key(approver, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            if ledger.integrity_checks_required():
                ok, _count, err = ledger.verify_chain()
                if not ok:
                    raise click.ClickException(
                        "LedgerIntegrityError: ledger verification failed; operations are blocked until the ledger is restored (fail closed): "
                        + str(err)
                    )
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
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            data = ledger.get_causal_chain(task_id=task_id, action_id=action_id)
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(data, indent=2))


@main.command()
@click.option("--goal-id", default=None)
@click.pass_context
def summary(ctx: click.Context, goal_id: Optional[str]) -> None:
    """Print a run ledger summary."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
        data = ledger.get_summary(goal_id=goal_id)
    click.echo(json.dumps(data, indent=2))


@main.command("export-otel")
@click.option("--goal-id", default=None)
@click.option("--task-id", default=None)
@click.option("--include-raw", is_flag=True, default=False, help="UNSAFE: include redacted raw free-text/paths instead of default-deny structural hashes.")
@click.pass_context
def export_otel_cmd(ctx: click.Context, goal_id: Optional[str], task_id: Optional[str], include_raw: bool) -> None:
    """Export the run ledger as OpenTelemetry OTLP/JSON."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    """Create a signed ledger head checkpoint exportable for external anchoring.

    With timestamping.tsa_urls configured, the output also carries an RFC 3161
    token, or null plus a warning when no TSA answered.
    """
    key = _load_signing_key(actor_id, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            record = ledger.checkpoint_record(ledger.create_checkpoint(actor=key))
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    rendered = json.dumps(record, indent=2)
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
    """Verify hash chain, Ed25519 signatures, tail truncation, state tables, and checkpoints.

    Also checks stored RFC 3161 timestamps when timestamping is configured.
    """
    anchor: Optional[Checkpoint] = None
    if checkpoint_file:
        try:
            anchor = Checkpoint.model_validate_json(
                Path(checkpoint_file).read_text(encoding="utf-8")
            )
        except Exception as exc:
            raise click.ClickException(f"Invalid checkpoint file: {exc}") from exc
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
        report = ledger.verify_chain_report(anchor_checkpoint=anchor)
    click.echo(json.dumps(report, indent=2))
    if not report["ok"]:
        sys.exit(1)


@main.command()
@click.option("--ui", is_flag=True, default=False, help="Create a temp demo ledger with 4 RBAC accounts and launch the multi-user web console.")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8765, type=int, show_default=True)
@click.option("--no-browser", is_flag=True, default=False, help="Do not auto-open a web browser when --ui is set.")
def demo(ui: bool, host: str, port: int, no_browser: bool) -> None:
    """Run the built-in fictional multi-agent demo (pass --ui to launch the interactive console)."""
    if not ui:
        result = run_demo()
        click.echo(json.dumps(result, indent=2))
        return

    import tempfile
    import webbrowser
    from flowtroupe.demo import seed_demo_console
    from flowtroupe.ui import build_ui_server

    tmp_dir = tempfile.mkdtemp(prefix="flowtroupe-demo-")
    db_path = str(Path(tmp_dir) / "demo.db")
    info = seed_demo_console(db_path, include_large_run=True)
    with RunLedger(db_path=db_path) as ledger:
        server = build_ui_server(ledger, host=host, port=port, multi_user=True)
        bound_host, bound_port = server.server_address[:2]
        url = f"http://{bound_host}:{bound_port}"
        click.echo(f"FlowTroupe demo console running at {url}")
        click.echo(f"Temp ledger: {db_path}")
        click.echo("Demo accounts (username / role / password):")
        click.echo("These passwords are public demo credentials. Bind only to loopback; do not expose this console.")
        for uname, role, pw in info["users"]:
            click.echo(f"  {uname:<15} {role:<10} {pw}")
        if not no_browser:
            try:
                webbrowser.open(url)
            except Exception:
                pass
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()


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
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    """Start the FlowTroupe human/admin-only MCP stdio server (20 tools)."""
    key = _load_signing_key(principal_id, key_file)
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
@click.option("--max-amount-usd", default=None, type=float, help="Optional spend cap; amounts over this still need approval.")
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
    max_amount_usd: Optional[float],
) -> None:
    """Grant an agent a permission (authenticated registered human only)."""
    key = _load_signing_key(granted_by, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            perm = ledger.grant_permission(
                agent_id=agent_id,
                action=action_name,
                actor=key,
                target_pattern=target_pattern,
                expires_in_seconds=expires_in_seconds,
                require_untainted=require_untainted,
                max_amount_usd=max_amount_usd,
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
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
        pr = ledger.clear_principal_taint(principal_id, reason=reason, actor=signer)
        click.echo(json.dumps(pr.model_dump(mode="json"), indent=2))


@main.command("ui")
@click.option("--host", default="127.0.0.1", show_default=True, help="Bind host (defaults to loopback 127.0.0.1).")
@click.option("--port", default=8765, show_default=True, type=int, help="Bind port.")
@click.option("--token", envvar="FLOWTROUPE_UI_TOKEN", default=None, help="Access token (Bearer / X-FlowTroupe-Token). Required for legacy single-key operations; generated if omitted in write mode.")
@click.option("--include-raw", is_flag=True, default=False, help="UNSAFE: expose redacted raw fields instead of default-deny structural hashes.")
@click.option("--as", "as_principal", envvar="FLOWTROUPE_UI_AS", default=None, help="Registered HUMAN principal whose key signs every operation made from the UI.")
@click.option("--key-file", "ui_key_file", envvar="FLOWTROUPE_UI_KEY_FILE", default=None, help="Ed25519 PEM private key of the --as human principal.")
@click.option("--read-only", "read_only", is_flag=True, default=False, help="Viewer mode: disable all operations.")
@click.option("--lang", type=click.Choice(["en", "zh", "auto"]), default="auto", show_default=True, help="UI language (auto uses the browser Accept-Language).")
@click.option("--allow-remote", is_flag=True, default=False, help="Allow binding to a non-loopback host (requires multi-user mode or --token).")
@click.option("--multi-user", is_flag=True, default=False, help="Enable multi-user username/password login console (auto-enabled when users exist in the ledger DB).")
@click.option("--https", is_flag=True, default=False, help="Mark the console as served over HTTPS so session cookies include the Secure flag.")
@click.option("--trust-proxy", is_flag=True, default=False, help="Honor X-Forwarded-Proto from a trusted reverse proxy when deciding the Secure cookie flag.")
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
    multi_user: bool,
    https: bool,
    trust_proxy: bool,
) -> None:
    """Serve the local web app: multi-user console, story, flowchart, technical log, and signed human operations."""
    from flowtroupe.ui import build_ui_server
    from flowtroupe.ui_ops import OperationError

    signer = None
    if as_principal or ui_key_file:
        if not (as_principal and ui_key_file):
            raise click.UsageError("--as and --key-file must be given together.")
        click.echo(
            "Deprecation notice: single-key --as/--key-file mode is deprecated; migrate to multi-user accounts with 'flowtroupe users create --admin <name>'.",
            err=True,
        )
        signer = SigningKey.from_file(as_principal, ui_key_file)

    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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
                multi_user=multi_user,
                https=https,
                trust_proxy=trust_proxy,
            )
        except (ValueError, OperationError) as exc:
            raise click.ClickException(str(exc))
        bound_host, bound_port = server.server_address[:2]
        if server.multi_user:
            click.echo(f"FlowTroupe multi-user console listening on http://{bound_host}:{bound_port} (sign in with username + password)")
        elif server.ops is not None:
            click.echo(f"FlowTroupe UI listening on http://{bound_host}:{bound_port} (operations enabled, deprecated single-key mode, signed as {server.ops.principal_name})")
            if server.generated_token:
                click.echo(f"Generated access token (enter it on the sign-in page): {server.token}")
            else:
                click.echo("Token authentication enabled: sign in with the configured token.")
        else:
            click.echo(f"FlowTroupe UI listening on http://{bound_host}:{bound_port} (viewer mode)")
            if not read_only:
                click.echo("Operations are off. Create an admin account with 'flowtroupe users create --admin <name>' to enable multi-user login.")
            if token:
                click.echo("Token authentication enabled (Authorization: Bearer <token> or X-FlowTroupe-Token).")
        stop_watch = None
        cfg = _load_cli_config(ctx.obj.get("config_path"))
        if cfg is not None and cfg.notifications.enabled:
            import threading

            stop_watch = threading.Event()

            def _notify_loop() -> None:
                service = getattr(ledger, "_notification_service", None)
                while service is not None and not stop_watch.wait(5.0):
                    try:
                        service.tick()
                    except Exception:
                        pass

            threading.Thread(target=_notify_loop, name="flowtroupe-notify", daemon=True).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            if stop_watch is not None:
                stop_watch.set()
            server.server_close()


@main.command("export")
@click.argument("run")
@click.option("--format", "fmt", type=click.Choice(["html", "pdf"]), default="html", show_default=True)
@click.option("--lang", type=click.Choice(["en", "zh"]), default="en", show_default=True)
@click.option("-o", "--output", default=None, help="Write to this file instead of stdout (required for PDF).")
@click.pass_context
def export_cmd(ctx: click.Context, run: str, fmt: str, lang: str, output: Optional[str]) -> None:
    """Export one run as a self-contained HTML audit report or PDF."""
    from flowtroupe.export_run import PDF_EXTRA_HINT, PdfExportUnavailable, export_run

    goal_id = None if run in {"all", "*"} else run
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
        try:
            raw = export_run(ledger, goal_id=goal_id, fmt=fmt, lang=lang)
        except PdfExportUnavailable as exc:
            raise click.ClickException(str(exc) or PDF_EXTRA_HINT) from exc
    if fmt == "pdf" and not output:
        raise click.ClickException("PDF export requires -o/--output because the report is binary.")
    if output:
        Path(output).write_bytes(raw)
        click.echo(f"Wrote {fmt} audit report to {output}")
    else:
        sys.stdout.buffer.write(raw)


@main.command("mcp-config")
@click.option("--client", type=click.Choice(["claude-desktop", "cursor", "vscode", "windsurf", "generic"]), required=True)
@click.option("--install", is_flag=True, default=False, help="Write the merged config. Default is dry-run (print only).")
@click.option("--agent-principal-id", default="agent_lead", show_default=True)
@click.option("--agent-key-file", default="./agent_lead.pem", show_default=True)
@click.option("--admin-principal-id", default="human_ops", show_default=True)
@click.option("--admin-key-file", default="./human_ops.pem", show_default=True)
@click.option("--config-path", default=None, help="Override the client config file path.")
@click.pass_context
def mcp_config_cmd(
    ctx: click.Context,
    client: str,
    install: bool,
    agent_principal_id: str,
    agent_key_file: str,
    admin_principal_id: str,
    admin_key_file: str,
    config_path: Optional[str],
) -> None:
    """Print or merge MCP client config for the agent and admin servers (dry-run by default)."""
    from flowtroupe.mcp_config import render_mcp_config

    try:
        text, written, backup = render_mcp_config(
            client=client,
            agent_principal_id=agent_principal_id,
            agent_key_file=agent_key_file,
            admin_principal_id=admin_principal_id,
            admin_key_file=admin_key_file,
            db=str(ctx.obj["db"]),
            install=install,
            config_path=config_path,
        )
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        raise click.ClickException(str(exc)) from exc
    if not install:
        click.echo("# dry-run: no files written. Re-run with --install to write.", err=True)
        if backup:
            click.echo(f"# would back up existing config to {backup}", err=True)
    else:
        if backup:
            click.echo(f"Backed up existing config to {backup}", err=True)
        click.echo(f"Wrote MCP config to {written}", err=True)
    click.echo(text, nl=False)


@main.command("metrics")
@click.option("--goal", "goal_id", default=None, help="Goal id to summarize (default: the whole ledger).")
@click.option("--lang", type=click.Choice(["en", "zh"]), default="en", show_default=True)
@click.option("--metrics-config", "metrics_config_path", envvar="FLOWTROUPE_METRICS_CONFIG", default=None, help="Optional YAML/JSON cost-per-model table.")
@click.pass_context
def metrics_cmd(ctx: click.Context, goal_id: Optional[str], lang: str, metrics_config_path: Optional[str]) -> None:
    """Show per-agent duration, token usage, and cost. Missing values stay unknown."""
    from flowtroupe.metrics import build_run_metrics, load_metrics_config

    cfg = load_metrics_config(metrics_config_path) if metrics_config_path else load_metrics_config()
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
        payload = build_run_metrics(ledger, goal_id=goal_id, lang=lang, metrics_config=cfg)
    click.echo(json.dumps(payload, indent=2, ensure_ascii=False, default=str))


@main.command("flow")
@click.option("--goal", "goal_id", default=None, help="Goal id to draw (default: the whole ledger).")
@click.option("--format", "fmt", type=click.Choice(["svg", "mermaid", "json"]), default="svg", show_default=True)
@click.option("--lang", type=click.Choice(["en", "zh"]), default="en", show_default=True)
@click.option("-o", "--output", default=None, help="Write to this file instead of stdout.")
@click.pass_context
def flow_cmd(ctx: click.Context, goal_id: Optional[str], fmt: str, lang: str, output: Optional[str]) -> None:
    """Draw a simplified flowchart of a run (swimlanes per participant)."""
    from flowtroupe.flowchart import build_flow_model, render_json, render_mermaid, render_svg

    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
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


def _read_cli_password(password_env: Optional[str], password_stdin: bool, prompt: str = "Password") -> str:
    if password_env:
        val = os.environ.get(password_env)
        if not val:
            raise click.ClickException(f"Environment variable {password_env!r} is not set or empty.")
        return val
    if password_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    return click.prompt(prompt, hide_input=True, confirmation_prompt=True)


def _resolve_admin_key_for_cli(
    ledger: RunLedger,
    admin_user: Optional[str],
    admin_password_env: Optional[str],
    admin_key_file: Optional[str],
    admin_principal_id: Optional[str],
) -> Tuple[Optional[SigningKey], Optional[str]]:
    from flowtroupe.users import UserManager

    if admin_key_file and admin_principal_id:
        return SigningKey.from_file(admin_principal_id, admin_key_file), admin_principal_id
    if admin_user:
        pw = os.environ.get(admin_password_env) if admin_password_env else click.prompt(f"Password for admin '{admin_user}'", hide_input=True)
        if not pw:
            raise click.ClickException("Admin password is required.")
        um = UserManager(ledger)
        u, key = um.authenticate_password(admin_user, pw)
        if u["role"] != "admin":
            raise click.ClickException(f"User {admin_user!r} does not have admin role.")
        return key, admin_user
    return None, None


@main.group("users")
def users_group() -> None:
    """Manage multi-user console accounts, roles, passwords, and scoped API tokens."""


@users_group.command("create")
@click.argument("username")
@click.option("--admin", "is_admin", is_flag=True, default=False, help="Create user with admin role.")
@click.option("--role", type=click.Choice(["admin", "approver", "operator", "viewer"], case_sensitive=False), default=None, help="User role (default: viewer unless --admin).")
@click.option("--display-name", default=None, help="Human-readable display name (defaults to username).")
@click.option("--password-env", default=None, help="Read password from this environment variable.")
@click.option("--password-stdin", is_flag=True, default=False, help="Read password from stdin (first line).")
@click.option("--admin-user", default=None, help="Existing admin username to sign user creation (required when a human principal already exists).")
@click.option("--admin-password-env", default=None, help="Env var holding --admin-user password.")
@click.option("--admin-key-file", default=None, help="Existing human Ed25519 PEM key to sign user creation.")
@click.option("--admin-principal-id", default=None, help="Principal ID for --admin-key-file.")
@click.pass_context
def users_create_cmd(
    ctx: click.Context,
    username: str,
    is_admin: bool,
    role: Optional[str],
    display_name: Optional[str],
    password_env: Optional[str],
    password_stdin: bool,
    admin_user: Optional[str],
    admin_password_env: Optional[str],
    admin_key_file: Optional[str],
    admin_principal_id: Optional[str],
) -> None:
    """Create a new human console user with a per-user encrypted Ed25519 signing key."""
    from flowtroupe.users import UserManager

    eff_role = "admin" if is_admin else (role or "viewer")
    password = _read_cli_password(password_env, password_stdin)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            admin_key, actor_name = _resolve_admin_key_for_cli(
                ledger, admin_user, admin_password_env, admin_key_file, admin_principal_id
            )
            um = UserManager(ledger)
            created = um.create_user(
                username=username,
                display_name=display_name or username,
                role=eff_role,
                password=password,
                acting_admin_key=admin_key,
                actor_username=actor_name,
            )
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(created, indent=2))


@users_group.command("list")
@click.pass_context
def users_list_cmd(ctx: click.Context) -> None:
    """List console users."""
    from flowtroupe.users import UserManager

    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
        users = UserManager(ledger).list_users()
    click.echo(json.dumps(users, indent=2))


@users_group.command("disable")
@click.argument("username")
@click.option("--admin-user", default=None)
@click.option("--admin-password-env", default=None)
@click.option("--admin-key-file", default=None)
@click.option("--admin-principal-id", default=None)
@click.pass_context
def users_disable_cmd(
    ctx: click.Context,
    username: str,
    admin_user: Optional[str],
    admin_password_env: Optional[str],
    admin_key_file: Optional[str],
    admin_principal_id: Optional[str],
) -> None:
    """Disable a console user and revoke all their active sessions and API tokens."""
    from flowtroupe.users import UserManager

    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            admin_key, actor_name = _resolve_admin_key_for_cli(
                ledger, admin_user, admin_password_env, admin_key_file, admin_principal_id
            )
            if admin_key is None:
                raise click.ClickException("Disabling a user requires --admin-user or --admin-key-file.")
            u = UserManager(ledger).disable_user(username, acting_admin_key=admin_key, actor_username=actor_name)
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(u, indent=2))


@users_group.command("enable")
@click.argument("username")
@click.option("--admin-user", default=None)
@click.option("--admin-password-env", default=None)
@click.option("--admin-key-file", default=None)
@click.option("--admin-principal-id", default=None)
@click.pass_context
def users_enable_cmd(
    ctx: click.Context,
    username: str,
    admin_user: Optional[str],
    admin_password_env: Optional[str],
    admin_key_file: Optional[str],
    admin_principal_id: Optional[str],
) -> None:
    """Re-enable a disabled console user."""
    from flowtroupe.users import UserManager

    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            admin_key, actor_name = _resolve_admin_key_for_cli(
                ledger, admin_user, admin_password_env, admin_key_file, admin_principal_id
            )
            if admin_key is None:
                raise click.ClickException("Enabling a user requires --admin-user or --admin-key-file.")
            u = UserManager(ledger).enable_user(username, acting_admin_key=admin_key, actor_username=actor_name)
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(u, indent=2))


@users_group.command("set-role")
@click.argument("username")
@click.argument("role", type=click.Choice(["admin", "approver", "operator", "viewer"], case_sensitive=False))
@click.option("--admin-user", default=None)
@click.option("--admin-password-env", default=None)
@click.option("--admin-key-file", default=None)
@click.option("--admin-principal-id", default=None)
@click.pass_context
def users_set_role_cmd(
    ctx: click.Context,
    username: str,
    role: str,
    admin_user: Optional[str],
    admin_password_env: Optional[str],
    admin_key_file: Optional[str],
    admin_principal_id: Optional[str],
) -> None:
    """Change a user's RBAC role."""
    from flowtroupe.users import UserManager

    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            admin_key, actor_name = _resolve_admin_key_for_cli(
                ledger, admin_user, admin_password_env, admin_key_file, admin_principal_id
            )
            if admin_key is None:
                raise click.ClickException("Changing a user role requires --admin-user or --admin-key-file.")
            u = UserManager(ledger).set_role(username, role, acting_admin_key=admin_key, actor_username=actor_name)
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(u, indent=2))


@users_group.command("reset-password")
@click.argument("username")
@click.option("--password-env", default=None)
@click.option("--password-stdin", is_flag=True, default=False)
@click.option("--admin-user", default=None)
@click.option("--admin-password-env", default=None)
@click.option("--admin-key-file", default=None)
@click.option("--admin-principal-id", default=None)
@click.pass_context
def users_reset_password_cmd(
    ctx: click.Context,
    username: str,
    password_env: Optional[str],
    password_stdin: bool,
    admin_user: Optional[str],
    admin_password_env: Optional[str],
    admin_key_file: Optional[str],
    admin_principal_id: Optional[str],
) -> None:
    """Reset a user's password (rotates their signing key cleanly and revokes active sessions)."""
    from flowtroupe.users import UserManager

    new_pw = _read_cli_password(password_env, password_stdin, prompt="New password")
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            admin_key, actor_name = _resolve_admin_key_for_cli(
                ledger, admin_user, admin_password_env, admin_key_file, admin_principal_id
            )
            if admin_key is None:
                raise click.ClickException("Resetting a password requires --admin-user or --admin-key-file.")
            u = UserManager(ledger).reset_password(
                username, new_pw, acting_admin_key=admin_key, actor_username=actor_name
            )
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(u, indent=2))


@users_group.group("token")
def users_token_group() -> None:
    """Manage scoped per-user API tokens for automation/CI."""


@users_token_group.command("create")
@click.argument("username")
@click.option("--label", default="automation", show_default=True)
@click.option("--role", type=click.Choice(["admin", "approver", "operator", "viewer"], case_sensitive=False), default=None, help="Optional narrower role (cannot exceed user's role).")
@click.option("--expires-in", "expires_in_seconds", type=int, default=None, help="Optional lifetime in seconds.")
@click.option("--password-env", default=None, help="Env var holding the user's password to unlock their signing key.")
@click.option("--password-stdin", is_flag=True, default=False)
@click.pass_context
def users_token_create_cmd(
    ctx: click.Context,
    username: str,
    label: str,
    role: Optional[str],
    expires_in_seconds: Optional[int],
    password_env: Optional[str],
    password_stdin: bool,
) -> None:
    """Create a scoped per-user API token (prints the raw token once)."""
    from flowtroupe.users import UserManager

    pw = _read_cli_password(password_env, password_stdin, prompt=f"Password for '{username}'")
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            um = UserManager(ledger)
            _u, key = um.authenticate_password(username, pw)
            raw_tok, rec = um.create_api_token(
                username=username,
                signing_key=key,
                label=label,
                role=role,
                expires_in_seconds=expires_in_seconds,
                actor_username=username,
            )
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps({"token": raw_tok, "record": rec}, indent=2))


@users_token_group.command("list")
@click.argument("username", required=False, default=None)
@click.pass_context
def users_token_list_cmd(ctx: click.Context, username: Optional[str]) -> None:
    """List per-user API tokens (never prints raw token values)."""
    from flowtroupe.users import UserManager

    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
        tokens = UserManager(ledger).list_api_tokens(username)
    click.echo(json.dumps(tokens, indent=2))


@users_token_group.command("revoke")
@click.argument("token_id")
@click.option("--admin-user", default=None)
@click.option("--admin-password-env", default=None)
@click.option("--admin-key-file", default=None)
@click.option("--admin-principal-id", default=None)
@click.pass_context
def users_token_revoke_cmd(
    ctx: click.Context,
    token_id: str,
    admin_user: Optional[str],
    admin_password_env: Optional[str],
    admin_key_file: Optional[str],
    admin_principal_id: Optional[str],
) -> None:
    """Revoke a per-user API token."""
    from flowtroupe.users import UserManager

    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            admin_key, actor_name = _resolve_admin_key_for_cli(
                ledger, admin_user, admin_password_env, admin_key_file, admin_principal_id
            )
            if admin_key is None:
                raise click.ClickException("Revoking an API token requires --admin-user or --admin-key-file.")
            UserManager(ledger).revoke_api_token(token_id, acting_admin_key=admin_key, actor_username=actor_name)
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps({"revoked": True, "token_id": token_id}, indent=2))


@main.group("notify")
def notify_group() -> None:
    """Approval notification tests, timeout ticks, and reminder digests."""


@notify_group.command("test")
@click.pass_context
def notify_test_cmd(ctx: click.Context) -> None:
    """Send a test notification through every configured notifier."""
    from flowtroupe.notify import attach_notifications_from_config

    cfg = _load_cli_config(ctx.obj.get("config_path"))
    if cfg is None:
        raise click.ClickException("notify test requires --config / FLOWTROUPE_CONFIG")
    if not cfg.notifications.enabled:
        cfg.notifications.enabled = True
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            service = getattr(ledger, "_notification_service", None) or attach_notifications_from_config(ledger, cfg)
            if service is None:
                raise click.ClickException("Could not start notification service")
            results = service.send_test()
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps({"results": results}, indent=2))
    if any(item.get("status") == "failed" for item in results):
        raise SystemExit(1)


@notify_group.command("tick")
@click.pass_context
def notify_tick_cmd(ctx: click.Context) -> None:
    """Process approval timeouts, escalation, final policy action, and digest."""
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            service = getattr(ledger, "_notification_service", None)
            if service is None:
                raise click.ClickException("Notifications are not enabled in --config")
            result = service.tick()
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(result, indent=2, default=str))


@notify_group.command("digest")
@click.pass_context
def notify_digest_cmd(ctx: click.Context) -> None:
    """Send a reminder digest of pending approvals."""
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            service = getattr(ledger, "_notification_service", None)
            if service is None:
                raise click.ClickException("Notifications are not enabled in --config")
            result = service.send_digest()
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps({"results": result}, indent=2, default=str))


@notify_group.command("watch")
@click.option("--interval", default=15.0, show_default=True, type=float)
@click.pass_context
def notify_watch_cmd(ctx: click.Context, interval: float) -> None:
    """Loop timeout/escalation/digest processing until interrupted."""
    import time

    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            service = getattr(ledger, "_notification_service", None)
            if service is None:
                raise click.ClickException("Notifications are not enabled in --config")
            click.echo("Watching pending approvals for timeouts and digests. Ctrl+C to stop.")
            try:
                while True:
                    result = service.tick()
                    if result["escalated"] or result["finalized"] or result["digest"]:
                        click.echo(json.dumps(result, default=str))
                    time.sleep(max(interval, 1.0))
            except KeyboardInterrupt:
                pass
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc


@main.command("record")
@click.option("--agent", "agent_id", required=True, help="Registered agent principal id.")
@click.option("--key-file", required=True, help="Agent Ed25519 PEM private key.")
@click.option(
    "--kind",
    required=True,
    type=click.Choice(["draft", "research", "handoff", "outbound-request"]),
)
@click.option("--task-id", default=None)
@click.option("--goal-id", default=None)
@click.option("--title", default="")
@click.option("--content", default=None, help="Inline text or JSON content.")
@click.option("--content-file", default=None, type=click.Path(exists=True))
@click.option("--target", default="")
@click.option("--action-type", default="other")
@click.option("--to", "to_principal_id", default=None)
@click.option("--source-label", default="")
@click.option("--tainted", is_flag=True, default=False)
@click.pass_context
def record_cmd(
    ctx: click.Context,
    agent_id: str,
    key_file: str,
    kind: str,
    task_id: Optional[str],
    goal_id: Optional[str],
    title: str,
    content: Optional[str],
    content_file: Optional[str],
    target: str,
    action_type: str,
    to_principal_id: Optional[str],
    source_label: str,
    tainted: bool,
) -> None:
    """Record a signed agent step (draft, research, handoff, or outbound-request)."""
    from flowtroupe.agent_report import record_agent_step

    raw_content: Any = content
    if content_file:
        raw_content = Path(content_file).read_text(encoding="utf-8")
    if isinstance(raw_content, str):
        stripped = raw_content.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                raw_content = json.loads(stripped)
            except json.JSONDecodeError:
                pass
    actor = SigningKey.from_file(agent_id, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            result = record_agent_step(
                ledger,
                actor=actor,
                kind=kind,
                task_id=task_id,
                goal_id=goal_id,
                title=title,
                content=raw_content,
                target=target,
                action_type=action_type,
                to_principal_id=to_principal_id,
                source_label=source_label,
                tainted=tainted,
            )
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(result, indent=2, default=str))


@main.group("handoffs")
def handoffs_group() -> None:
    """Watch a directory of markdown/JSON handoff files."""


@handoffs_group.command("scan")
@click.pass_context
def handoffs_scan_cmd(ctx: click.Context) -> None:
    """Record new or changed handoff files once."""
    from flowtroupe.handoff_watch import FileHandoffWatcher

    cfg = _load_cli_config(ctx.obj.get("config_path"))
    if cfg is None:
        raise click.ClickException("handoffs scan requires --config / FLOWTROUPE_CONFIG")
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            recorded = FileHandoffWatcher(ledger, cfg.handoffs).scan_once()
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps({"recorded": recorded}, indent=2, default=str))


@handoffs_group.command("watch")
@click.pass_context
def handoffs_watch_cmd(ctx: click.Context) -> None:
    """Poll the handoff directory until interrupted."""
    from flowtroupe.handoff_watch import FileHandoffWatcher

    cfg = _load_cli_config(ctx.obj.get("config_path"))
    if cfg is None:
        raise click.ClickException("handoffs watch requires --config / FLOWTROUPE_CONFIG")
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            watcher = FileHandoffWatcher(ledger, cfg.handoffs)
            click.echo(f"Watching {cfg.handoffs.watch_dir} for handoff files. Ctrl+C to stop.")
            try:
                watcher.watch()
            except KeyboardInterrupt:
                pass
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc


@main.command("report-serve")
@click.option("--host", default=None)
@click.option("--port", default=None, type=int)
@click.option("--allow-remote", is_flag=True, default=False)
@click.pass_context
def report_serve_cmd(
    ctx: click.Context, host: Optional[str], port: Optional[int], allow_remote: bool
) -> None:
    """Serve the signed HTTP agent-report endpoint (loopback by default)."""
    from flowtroupe.agent_report import AgentReportServer

    cfg = _load_cli_config(ctx.obj.get("config_path"))
    if cfg is None:
        raise click.ClickException("report-serve requires --config / FLOWTROUPE_CONFIG")
    keys = {
        agent_id: SigningKey.from_file(agent_id, key_file)
        for agent_id, key_file in cfg.agent_report.keys.items()
    }
    bind_host = host or cfg.agent_report.host
    bind_port = port or cfg.agent_report.port
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            server = AgentReportServer(
                (bind_host, bind_port), ledger, keys, allow_remote=allow_remote
            )
            click.echo(f"Agent report endpoint listening on http://{bind_host}:{bind_port}/v1/record")
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                server.server_close()
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc


@main.group("policy")
def policy_group() -> None:
    """Permission templates and policy dry-run."""


@policy_group.group("templates")
def policy_templates_group() -> None:
    """List, show, and apply built-in permission templates."""


@policy_templates_group.command("list")
def policy_templates_list() -> None:
    """List built-in permission templates."""
    from flowtroupe.permission_templates import list_permission_templates

    click.echo(json.dumps(list_permission_templates(), indent=2, ensure_ascii=False))


@policy_templates_group.command("show")
@click.argument("template")
def policy_templates_show(template: str) -> None:
    """Show one built-in permission template."""
    from flowtroupe.permission_templates import PermissionTemplateError, load_permission_template

    try:
        data = load_permission_template(template)
    except PermissionTemplateError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(data, indent=2, ensure_ascii=False))


@policy_templates_group.command("apply")
@click.argument("template")
@click.option("--agent", "agent_id", required=True, help="Agent principal that receives the template grants.")
@click.option("--applied-by", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True, help="Registered human applying the template.")
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True, help="Human principal's Ed25519 PEM key.")
@click.option("--preview", is_flag=True, default=False, help="Show the diff and do not write.")
@click.option("--replace", is_flag=True, default=False, help="Revoke active grants that are not in the template.")
@click.pass_context
def policy_templates_apply(
    ctx: click.Context,
    template: str,
    agent_id: str,
    applied_by: str,
    key_file: str,
    preview: bool,
    replace: bool,
) -> None:
    """Show the permission diff, then apply a template as an audited ledger event."""
    from flowtroupe.permission_templates import (
        PermissionTemplateError,
        apply_permission_template,
        format_permission_template_diff,
        preview_permission_template,
    )

    key = _load_signing_key(applied_by, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            diff = preview_permission_template(ledger, template, agent_id, replace=replace)
            click.echo(format_permission_template_diff(diff))
            if preview:
                return
            result = apply_permission_template(
                ledger, template, agent_id, actor=key, replace=replace
            )
    except (LedgerError, PermissionTemplateError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps({"granted": result["granted"], "revoked": result["revoked"], "event_id": result["event_id"]}, indent=2))


@policy_group.command("dry-run")
@click.option("--policy", "candidate_policy", required=True, type=click.Path(exists=True, dir_okay=False), help="Candidate policy YAML/JSON file.")
@click.option("--since", default=None, help="ISO-8601 start timestamp; earlier actions are skipped.")
@click.option("--format", "fmt", type=click.Choice(["json", "html"]), default="json", show_default=True)
@click.option("-o", "--out", "out_path", default=None, help="Optional output file for JSON or HTML.")
@click.pass_context
def policy_dry_run(
    ctx: click.Context,
    candidate_policy: str,
    since: Optional[str],
    fmt: str,
    out_path: Optional[str],
) -> None:
    """Replay recorded operations against a candidate policy with no ledger writes."""
    from flowtroupe.policy_dry_run import dry_run_policy, load_candidate_policy, render_dry_run_html

    try:
        policy, grants = load_candidate_policy(candidate_policy)
        with _open_ledger(ctx.obj["db"], None, None, ctx.obj.get("config_path")) as ledger:
            if ledger.integrity_checks_required():
                ok, _count, err = ledger.verify_chain()
                if not ok:
                    raise click.ClickException(
                        "LedgerIntegrityError: ledger verification failed; dry-run is blocked until the ledger is restored (fail closed): "
                        + str(err)
                    )
            report = dry_run_policy(ledger, policy, permission_grants=grants, since=since)
    except (LedgerError, ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc
    if fmt == "html":
        text = render_dry_run_html(report)
    else:
        text = json.dumps(report, indent=2, default=str)
    if out_path:
        Path(out_path).write_text(text, encoding="utf-8")
        click.echo(f"Wrote {fmt} dry-run report to {out_path}")
    else:
        click.echo(text)


@main.command("claude-hook")
@click.option("--principal-id", envvar="FLOWTROUPE_PRINCIPAL_ID", default=None)
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", default=None)
@click.option("--goal-id", envvar="FLOWTROUPE_GOAL_ID", default=None)
@click.option("--task-id", envvar="FLOWTROUPE_TASK_ID", default=None)
@click.option(
    "--print-settings",
    is_flag=True,
    default=False,
    help="Print a ready-to-copy Claude Code settings.json hooks snippet and exit.",
)
@click.pass_context
def claude_hook_cmd(
    ctx: click.Context,
    principal_id: Optional[str],
    key_file: Optional[str],
    goal_id: Optional[str],
    task_id: Optional[str],
    print_settings: bool,
) -> None:
    """Claude Code PreToolUse/PostToolUse command hook. Reads one JSON event from stdin."""
    from flowtroupe.adapters.claude_code import (
        bridge_from_env,
        claude_code_settings_snippet,
        run_claude_hook_stdio,
    )

    if print_settings:
        click.echo(json.dumps(claude_code_settings_snippet(), indent=2))
        return
    try:
        actor = _load_signing_key(principal_id, key_file)
        with _open_ledger(
            ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")
        ) as ledger:
            bridge = bridge_from_env(ledger, actor, goal_id=goal_id, task_id=task_id)
            code = run_claude_hook_stdio(bridge)
    except Exception as exc:
        payload = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": f"FlowTroupe gate failed closed: {exc}",
            }
        }
        click.echo(json.dumps(payload))
        raise SystemExit(2) from exc
    raise SystemExit(code)


@main.group("coverage")
def coverage_group() -> None:
    """Enforcement coverage inventory and reports. Empty inventory is unknown."""


@coverage_group.command("register")
@click.option("--kind", required=True, type=click.Choice(["runtime", "adapter", "tool", "connector", "external_path"]))
@click.option("--name", "item_name", required=True)
@click.option("--runtime-id", default="", help="Optional runtime identifier.")
@click.option("--adapter-id", default="", help="Optional adapter identifier.")
@click.option("--wrap/--no-wrap", "wrap_declared", default=False, help="Declare that a wrap, hook, or helper covers this path.")
@click.option("--execute-path/--no-execute-path", "execute_path_declared", default=False)
@click.option("--egress/--no-egress", "egress_enforced", default=False, help="Declare that egress is enforced. Required before fully_governed.")
@click.option("--known-ungoverned", is_flag=True, default=False, help="Record an explicit known-ungoverned path.")
@click.option("--notes", default="")
@click.option("--principal-id", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True)
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True)
@click.pass_context
def coverage_register(
    ctx: click.Context,
    kind: str,
    item_name: str,
    runtime_id: str,
    adapter_id: str,
    wrap_declared: bool,
    execute_path_declared: bool,
    egress_enforced: bool,
    known_ungoverned: bool,
    notes: str,
    principal_id: str,
    key_file: str,
) -> None:
    """Register a runtime, adapter, tool, connector, or external execution path (human only)."""
    key = _load_signing_key(principal_id, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            item = ledger.register_coverage_item(
                kind=kind,
                name=item_name,
                actor=key,
                runtime_id=runtime_id,
                adapter_id=adapter_id,
                wrap_declared=wrap_declared,
                execute_path_declared=execute_path_declared,
                egress_enforced=egress_enforced,
                known_ungoverned=known_ungoverned,
                notes=notes,
            )
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(item, indent=2, ensure_ascii=False))


@coverage_group.command("assert")
@click.option("--item-id", required=True)
@click.option(
    "--class",
    "coverage_class",
    required=True,
    type=click.Choice(["fully_governed", "partially_governed", "ungoverned", "unknown"]),
)
@click.option("--wrap/--no-wrap", "wrap_declared", default=None)
@click.option("--execute-path/--no-execute-path", "execute_path_declared", default=None)
@click.option("--egress/--no-egress", "egress_enforced", default=None)
@click.option("--principal-id", envvar="FLOWTROUPE_PRINCIPAL_ID", required=True)
@click.option("--key-file", envvar="FLOWTROUPE_KEY_FILE", required=True)
@click.pass_context
def coverage_assert(
    ctx: click.Context,
    item_id: str,
    coverage_class: str,
    wrap_declared: Optional[bool],
    execute_path_declared: Optional[bool],
    egress_enforced: Optional[bool],
    principal_id: str,
    key_file: str,
) -> None:
    """Human assertion of coverage class. Agents cannot mark themselves covered."""
    key = _load_signing_key(principal_id, key_file)
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            item = ledger.assert_coverage_class(
                item_id=item_id,
                coverage_class=coverage_class,
                actor=key,
                wrap_declared=wrap_declared,
                execute_path_declared=execute_path_declared,
                egress_enforced=egress_enforced,
            )
    except (LedgerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(item, indent=2, ensure_ascii=False))


@coverage_group.command("list")
@click.pass_context
def coverage_list(ctx: click.Context) -> None:
    """List registered coverage inventory rows."""
    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
        if ledger.integrity_checks_required():
            ok, _count, reason = ledger.verify_chain()
            if not ok:
                raise click.ClickException(
                    "ledger verification failed; coverage list is blocked until the ledger is restored (fail closed): "
                    + str(reason)
                )
        click.echo(json.dumps(ledger.list_coverage_inventory(), indent=2, ensure_ascii=False))


@coverage_group.command("report")
@click.option("--format", "fmt", type=click.Choice(["json", "text", "html"]), default="text", show_default=True)
@click.option("--out", "out_path", default=None, help="Optional output file.")
@click.pass_context
def coverage_report(ctx: click.Context, fmt: str, out_path: Optional[str]) -> None:
    """Print a coverage report. Exit 0 even when gaps exist; this is not a verify."""
    from flowtroupe.coverage import coverage_report_json, render_coverage_html, render_coverage_text

    with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
        if ledger.integrity_checks_required():
            ok, _count, reason = ledger.verify_chain()
            if not ok:
                raise click.ClickException(
                    "ledger verification failed; coverage report is blocked until the ledger is restored (fail closed): "
                    + str(reason)
                )
        report = ledger.build_coverage_report()
    if fmt == "json":
        text = coverage_report_json(report)
    elif fmt == "html":
        text = render_coverage_html(report)
    else:
        text = render_coverage_text(report)
    if out_path:
        Path(out_path).write_text(text, encoding="utf-8")
        click.echo(f"Wrote {fmt} coverage report to {out_path}")
    else:
        click.echo(text, nl=False)


@main.group()
def audit() -> None:
    """Export or verify an offline flowtroupe-audit-v1 package."""


@audit.command("export")
@click.option("--out", "out_dir", required=True, type=click.Path(file_okay=False), help="Directory to write the audit package.")
@click.option(
    "--include-action-content",
    is_flag=True,
    default=False,
    help="Include raw action payloads. Default exports content hashes only.",
)
@click.option(
    "--manifest-key-file",
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help="Ed25519 private key file used to sign manifest.json. The key is never logged.",
)
@click.pass_context
def audit_export(
    ctx: click.Context,
    out_dir: str,
    include_action_content: bool,
    manifest_key_file: Optional[str],
) -> None:
    """Export events, signatures, public-key history, checkpoints, and approval hashes."""
    from flowtroupe.audit_package import export_audit_package, resolve_manifest_signing_key_file

    key_file = manifest_key_file or resolve_manifest_signing_key_file(ctx.obj.get("config_path") or "")
    cfg = _load_cli_config(ctx.obj.get("config_path"))
    compliance_warnings = bool(cfg is not None and cfg.audit_package.compliance_warnings)
    revocation_material = bool(cfg is not None and (cfg.timestamping.crl_file or "").strip())
    try:
        with _open_ledger(ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")) as ledger:
            manifest = export_audit_package(
                ledger,
                out_dir,
                include_action_content=include_action_content,
                manifest_signing_key_file=key_file,
                compliance_warnings=compliance_warnings,
                revocation_material_configured=revocation_material,
            )
    except (LedgerError, ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc
    if not key_file:
        click.echo(
            "WARNING: audit package manifest is unsigned. An auditor cannot detect a rewritten manifest unless the export is signed.",
            err=True,
        )
    if not revocation_material:
        click.echo(
            "WARNING: no TSA CRL is configured. Revocation of the timestamp certificate cannot be checked from operator material.",
            err=True,
        )
    click.echo(json.dumps(manifest, indent=2, sort_keys=True))


@audit.command("verify")
@click.argument("package_dir", type=click.Path(exists=True, file_okay=False))
@click.option("--anchor", default=None, type=click.Path(exists=True, dir_okay=False), help="Optional anchored checkpoint JSON.")
@click.option("--tsa-ca", default=None, type=click.Path(exists=True, dir_okay=False), help="Trusted TSA or CA certificates (PEM) to check RFC 3161 timestamps against.")
@click.option("--require-timestamp", is_flag=True, default=False, help="Fail unless verified RFC 3161 timestamps cover every event (needs --tsa-ca).")
@click.option("--tsa-crl", multiple=True, type=click.Path(exists=True, dir_okay=False), help="CRL file used to check TSA certificate revocation. Repeatable. Needs --tsa-ca.")
@click.option("--fetch-revocation", is_flag=True, default=False, help="Fetch a CRL or OCSP response. Off unless this flag is set. Needs --tsa-ca.")
@click.option("--require-revocation-check", is_flag=True, default=False, help="Fail closed unless TSA revocation status is determined.")
@click.option("--manifest-pubkey", default=None, help="Ed25519 public key file, hex, or ed25519: base64 for the manifest signature.")
@click.option("--require-signed-manifest", is_flag=True, default=False, help="Fail unless manifest.json has a valid Ed25519 signature.")
@click.option("--require-event-timestamps", is_flag=True, default=False, help="Fail unless every event has a verified per-event token or Merkle inclusion proof.")
@click.option("--require-anchor-crl", is_flag=True, default=False, help="Fail unless a usable CRL covers each pinned trust anchor.")
@click.option("--strict", is_flag=True, default=False, help="Auditor profile: require timestamp, signed manifest, revocation check, and event timestamps.")
@click.option("--profile", type=click.Choice(["auditor"]), default=None, help="Same checks as --strict when set to auditor.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Also emit the machine-readable JSON report.")
def audit_verify(
    package_dir: str,
    anchor: Optional[str],
    tsa_ca: Optional[str],
    require_timestamp: bool,
    tsa_crl: tuple[str, ...],
    fetch_revocation: bool,
    require_revocation_check: bool,
    manifest_pubkey: Optional[str],
    require_signed_manifest: bool,
    require_event_timestamps: bool,
    require_anchor_crl: bool,
    strict: bool,
    profile: Optional[str],
    as_json: bool,
) -> None:
    """Verify an exported audit package without opening the ledger database."""
    from flowtroupe_verify import main as verify_main

    argv = [package_dir]
    if anchor:
        argv.extend(["--anchor", anchor])
    if tsa_ca:
        argv.extend(["--tsa-ca", tsa_ca])
    if require_timestamp:
        argv.append("--require-timestamp")
    for crl in tsa_crl:
        argv.extend(["--tsa-crl", crl])
    if fetch_revocation:
        argv.append("--fetch-revocation")
    if require_revocation_check:
        argv.append("--require-revocation-check")
    if manifest_pubkey:
        argv.extend(["--manifest-pubkey", manifest_pubkey])
    if require_signed_manifest:
        argv.append("--require-signed-manifest")
    if require_event_timestamps:
        argv.append("--require-event-timestamps")
    if require_anchor_crl:
        argv.append("--require-anchor-crl")
    if strict:
        argv.append("--strict")
    if profile:
        argv.extend(["--profile", profile])
    if as_json:
        argv.append("--json")
    raise SystemExit(verify_main(argv))


def _open_cli_ledger(ctx: click.Context) -> RunLedger:
    return _open_ledger(
        ctx.obj["db"], ctx.obj["policy_path"], ctx.obj["gate_mode"], ctx.obj.get("config_path")
    )


def _fail_closed_provenance(ledger: RunLedger) -> None:
    if ledger.integrity_checks_required():
        ok, _count, reason = ledger.verify_chain()
        if not ok:
            raise click.ClickException(
                "ledger verification failed; provenance query is blocked until the ledger is restored (fail closed): "
                + str(reason)
            )


@main.group("provenance")
def provenance_group() -> None:
    """Forensic causal provenance queries and graph export."""


@provenance_group.command("trace")
@click.option("--action", "action_id", default=None, help="Trace provenance for an action id.")
@click.option("--input", "input_id", default=None, help="Trace provenance for an input id.")
@click.option("--agent", "agent_id", default=None, help="Filter by producing or acting principal.")
@click.option("--task", "task_id", default=None, help="Filter by task id.")
@click.option("--since", default=None, help="Inclusive ISO-8601 start time.")
@click.option("--until", default=None, help="Inclusive ISO-8601 end time.")
@click.pass_context
def provenance_trace(
    ctx: click.Context,
    action_id: Optional[str],
    input_id: Optional[str],
    agent_id: Optional[str],
    task_id: Optional[str],
    since: Optional[str],
    until: Optional[str],
) -> None:
    """Answer which untrusted input reached an action, through which agents, and who approved it."""
    if not any([action_id, input_id, agent_id, task_id, since, until]):
        raise click.ClickException(
            "Provide --action, --input, --agent, --task, --since, and/or --until"
        )
    with _open_cli_ledger(ctx) as ledger:
        _fail_closed_provenance(ledger)
        try:
            result = ledger.trace_provenance(
                action_id=action_id,
                input_id=input_id,
                agent_id=agent_id,
                task_id=task_id,
                since=since,
                until=until,
            )
        except Exception as exc:
            raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(result, indent=2, ensure_ascii=False))


@provenance_group.command("export")
@click.option("--format", "fmt", type=click.Choice(["json", "graphml", "dot"]), default="json", show_default=True)
@click.option("--out", "out_path", default=None, help="Optional output file.")
@click.option("--action", "action_id", default=None)
@click.option("--input", "input_id", default=None)
@click.option("--agent", "agent_id", default=None)
@click.option("--task", "task_id", default=None)
@click.option("--since", default=None)
@click.option("--until", default=None)
@click.pass_context
def provenance_export(
    ctx: click.Context,
    fmt: str,
    out_path: Optional[str],
    action_id: Optional[str],
    input_id: Optional[str],
    agent_id: Optional[str],
    task_id: Optional[str],
    since: Optional[str],
    until: Optional[str],
) -> None:
    """Export the provenance graph as JSON, GraphML, or DOT for incident investigation."""
    from flowtroupe.provenance import render_provenance_export

    with _open_cli_ledger(ctx) as ledger:
        _fail_closed_provenance(ledger)
        try:
            graph = ledger.export_provenance_graph(
                action_id=action_id,
                input_id=input_id,
                agent_id=agent_id,
                task_id=task_id,
                since=since,
                until=until,
            )
            text = render_provenance_export(graph, fmt)
        except Exception as exc:
            raise click.ClickException(str(exc)) from exc
    if out_path:
        Path(out_path).write_text(text, encoding="utf-8")
        click.echo(f"Wrote {fmt} provenance graph to {out_path}")
    else:
        click.echo(text, nl=False)
