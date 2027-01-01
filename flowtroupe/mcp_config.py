# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Generate or merge MCP client configuration for FlowTroupe agent and admin servers.

Dry-run is the default: the merged document is printed and no file is written.
``--install`` backs up an existing config file before writing.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from flowtroupe.redaction import contains_secret_material

_SECRET_FIELD_RE = re.compile(
    r"(secret|token|password|passwd|api[_-]?key|authorization|private[_-]?key|credential|access[_-]?key)",
    re.IGNORECASE,
)

CLIENTS = ("claude-desktop", "cursor", "vscode", "windsurf", "generic")


def default_config_path(client: str, *, home: Optional[Path] = None, cwd: Optional[Path] = None) -> Optional[Path]:
    home = home or Path.home()
    cwd = cwd or Path.cwd()
    system = os.name
    if client == "generic":
        return None
    if client == "claude-desktop":
        if sys_platform_is_darwin():
            return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        if system == "nt":
            appdata = os.environ.get("APPDATA") or str(home / "AppData" / "Roaming")
            return Path(appdata) / "Claude" / "claude_desktop_config.json"
        return home / ".config" / "Claude" / "claude_desktop_config.json"
    if client == "cursor":
        return home / ".cursor" / "mcp.json"
    if client == "vscode":
        return cwd / ".vscode" / "mcp.json"
    if client == "windsurf":
        return home / ".codeium" / "windsurf" / "mcp_config.json"
    raise ValueError("Unknown MCP client: " + client)


def sys_platform_is_darwin() -> bool:
    import sys

    return sys.platform == "darwin"


def _server_entry(
    *,
    command: str,
    principal_id: str,
    key_file: str,
    db: str,
    client: str,
) -> Dict[str, Any]:
    env = {
        "FLOWTROUPE_PRINCIPAL_ID": principal_id,
        "FLOWTROUPE_KEY_FILE": key_file,
        "FLOWTROUPE_DB": db,
    }
    args = ["--principal-id", principal_id, "--key-file", key_file, "--db", db]
    if client == "vscode":
        return {"type": "stdio", "command": command, "args": args, "env": env}
    return {"command": command, "args": args, "env": env}


def build_mcp_servers(
    *,
    agent_principal_id: str,
    agent_key_file: str,
    admin_principal_id: str,
    admin_key_file: str,
    db: str,
    client: str,
    agent_command: str = "flowtroupe-mcp",
    admin_command: str = "flowtroupe-admin-mcp",
) -> Dict[str, Any]:
    return {
        "flowtroupe": _server_entry(
            command=agent_command,
            principal_id=agent_principal_id,
            key_file=agent_key_file,
            db=db,
            client=client,
        ),
        "flowtroupe-admin": _server_entry(
            command=admin_command,
            principal_id=admin_principal_id,
            key_file=admin_key_file,
            db=db,
            client=client,
        ),
    }


def _servers_key(client: str) -> str:
    return "servers" if client == "vscode" else "mcpServers"


def merge_client_config(
    existing: Optional[Dict[str, Any]],
    servers: Dict[str, Any],
    *,
    client: str,
) -> Dict[str, Any]:
    doc = dict(existing or {})
    key = _servers_key(client)
    current_raw = doc.get(key) or {}
    if not isinstance(current_raw, dict):
        raise ValueError(f"Existing MCP config field {key!r} is not a JSON object")
    current = dict(current_raw)
    current.update(servers)
    doc[key] = current
    return doc


def _reject_symlink(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to read or write MCP config through a symlink: {path}")
    parent = path.parent
    if parent.exists() and parent.is_symlink():
        raise ValueError(f"Refusing to write MCP config into a symlink directory: {parent}")


def load_existing_config(path: Optional[Path]) -> Dict[str, Any]:
    if path is None:
        return {}
    _reject_symlink(path)
    if not path.is_file():
        return {}
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return {}
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"Existing MCP config is not a JSON object: {path}")
    return data


def backup_config(path: Path) -> Optional[Path]:
    _reject_symlink(path)
    if not path.is_file():
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = path.with_name(path.name + ".bak-" + stamp)
    suffix = 0
    while backup.exists() or backup.is_symlink():
        suffix += 1
        backup = path.with_name(path.name + ".bak-" + stamp + f"-{suffix}")
    shutil.copy2(path, backup, follow_symlinks=False)
    return backup


def _atomic_write(path: Path, text: str) -> None:
    _reject_symlink(path)
    tmp = path.with_name(path.name + ".tmp-" + secrets.token_hex(8))
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        if tmp.exists() and not tmp.is_symlink():
            tmp.unlink()


def redact_config_for_display(value: Any, *, field: str = "") -> Any:
    """Redact secret-looking values before printing a merged MCP config."""
    if isinstance(value, dict):
        return {str(k): redact_config_for_display(v, field=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_config_for_display(item, field=field) for item in value]
    if isinstance(value, str):
        if field and _SECRET_FIELD_RE.search(field):
            return "[REDACTED]"
        if contains_secret_material(value):
            return "[REDACTED]"
    return value


def render_mcp_config(
    *,
    client: str,
    agent_principal_id: str,
    agent_key_file: str,
    admin_principal_id: str,
    admin_key_file: str,
    db: str,
    install: bool = False,
    config_path: Optional[str] = None,
    home: Optional[Path] = None,
    cwd: Optional[Path] = None,
) -> Tuple[str, Optional[Path], Optional[Path]]:
    """Return (printed JSON, written path or None, backup path or None)."""
    if client not in CLIENTS:
        raise ValueError("Unknown MCP client: " + client)
    path = Path(config_path) if config_path else default_config_path(client, home=home, cwd=cwd)
    servers = build_mcp_servers(
        agent_principal_id=agent_principal_id,
        agent_key_file=agent_key_file,
        admin_principal_id=admin_principal_id,
        admin_key_file=admin_key_file,
        db=db,
        client=client,
    )
    existing = load_existing_config(path)
    merged = merge_client_config(existing, servers, client=client)
    text = json.dumps(merged, indent=2, ensure_ascii=False) + "\n"
    display = json.dumps(redact_config_for_display(merged), indent=2, ensure_ascii=False) + "\n"
    written = None
    backup = None
    if install:
        if path is None:
            raise ValueError("generic client config has no default path; pass --config-path to install")
        _reject_symlink(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.parent.is_symlink():
            raise ValueError(f"Refusing to write MCP config into a symlink directory: {path.parent}")
        backup = backup_config(path)
        _atomic_write(path, text)
        written = path
    return display, written, backup
