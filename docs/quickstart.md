# Five-minute quickstart

FlowTroupe is AGPL-3.0-only, Copyright (C) 2027 Yizhi Liu. This tutorial uses clearly labeled fictional demo data.

## 1. Install and start

On Linux or macOS:

```bash
curl -fsSL https://xxx0438.github.io/flowtroupe/install.sh | sh
```

Verify first if you prefer:

```bash
curl -fsSL https://xxx0438.github.io/flowtroupe/install.sh -o install.sh
curl -fsSL https://xxx0438.github.io/flowtroupe/install.sh.sha256 -o install.sh.sha256
sha256sum -c install.sh.sha256
sh install.sh
```

Other one-liners:

```bash
uvx flowtroupe quickstart
pipx run flowtroupe quickstart
pip install flowtroupe && flowtroupe quickstart
docker run --rm -p 8080:8080 ghcr.io/xxx0438/flowtroupe quickstart
```

Windows:

```powershell
irm https://xxx0438.github.io/flowtroupe/install.ps1 | iex
```

`flowtroupe quickstart` needs no prompts. It writes `~/.flowtroupe` (or `$FLOWTROUPE_HOME`), uses SQLite, prints the admin password once, and starts the console. Copy the password when it appears. A second run reuses the same home and does not print the password again.

Useful flags:

```bash
flowtroupe quickstart --no-browser --port 8765 --demo
flowtroupe quickstart --no-demo
```

## 2. See the demo agent blocked and approved

Open the console URL printed by quickstart (default `http://127.0.0.1:8765`, or `http://127.0.0.1:8080` in Docker). Sign in as `admin` with the one-time password.

The demo agent is labeled **Fictional Demo Drafter (example data)**. In the console:

1. Open **Approvals**. A fictional outbound email is waiting. The agent was blocked because `content-drafter` grants do not include email send.
2. Approve or deny that email with your admin account. The decision is signed with your key.
3. Open **Story** or the flowchart for goal `goal_quickstart_demo_fictional`. You should see the allowed draft, the blocked email, and a ticket that was already approved in the demo seed.

The ledger is SQLite at `~/.flowtroupe/flowtroupe.db`. Verify it:

```bash
flowtroupe --db ~/.flowtroupe/flowtroupe.db verify
```

Stop the service with Ctrl+C in the quickstart terminal.

## 3. Connect your own agent

Adapters wrap existing tools. Core FlowTroupe does not import those frameworks until you install the extra you need.

```python
from flowtroupe.adapters import wrap_langchain_tools
```

See the fictional examples `examples/04_langgraph_tool_gate.py`, `examples/05_crewai_tool_gate.py`, `examples/06_openai_agents_tool_gate.py`, and `examples/07_claude_code_hooks.py`.

MCP is ready after quickstart. The command prints a dry-run snippet and does **not** write Claude Desktop, Cursor, VS Code, or Windsurf config unless you pass an explicit install flag:

```bash
flowtroupe --db ~/.flowtroupe/flowtroupe.db mcp-config --client cursor \
  --agent-principal-id agent_demo_drafter \
  --agent-key-file ~/.flowtroupe/keys/agent_demo_drafter.pem \
  --admin-principal-id human_admin \
  --admin-key-file ~/.flowtroupe/keys/human_admin.pem
```

Add `--install` only when you want FlowTroupe to write that client file. Existing files are backed up first.

For a real team project with your own humans and agents, use `flowtroupe init` and `flowtroupe up` after this first run.
