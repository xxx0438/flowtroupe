# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Generate or merge MCP client configuration for FlowTroupe agent and admin servers.

Dry-run is the default: the merged document is printed and no file is written.
``--install`` backs up an existing config file before writing.
"""

from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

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
    current = dict(doc.get(key) or {})
    current.update(servers)
    doc[key] = current
    return doc


def load_existing_config(path: Optional[Path]) -> Dict[str, Any]:
    if path is None or not path.is_file():
        return {}
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return {}
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"Existing MCP config is not a JSON object: {path}")
    return data


def backup_config(path: Path) -> Optional[Path]:
    if not path.is_file():
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = path.with_name(path.name + ".bak-" + stamp)
    shutil.copy2(path, backup)
    return backup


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
    written = None
    backup = None
    if install:
        if path is None:
            raise ValueError("generic client config has no default path; pass --config-path to install")
        path.parent.mkdir(parents=True, exist_ok=True)
        backup = backup_config(path)
        path.write_text(text, encoding="utf-8")
        written = path
    return text, written, backup
