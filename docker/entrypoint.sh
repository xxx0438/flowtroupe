#!/bin/sh
# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only
#
# Default: start the FlowTroupe agent-facing MCP stdio server (flowtroupe-mcp).
# If the first argument is a FlowTroupe CLI command such as `quickstart`, run
# the CLI instead so `docker run ... quickstart` can start the console.
#
# flowtroupe-mcp only starts when it is bound to a registered principal's
# Ed25519 key. If FLOWTROUPE_PRINCIPAL_ID and FLOWTROUPE_KEY_FILE are set, they
# are used as-is. Otherwise a local inspection ledger is created with a
# throwaway human and agent identity so directory scanners can call
# initialize and tools/list. Those keys stay inside the container data dir.
set -eu

DATA="${FLOWTROUPE_DATA_DIR:-/data}"
mkdir -p "${DATA}"
export FLOWTROUPE_DB="${FLOWTROUPE_DB:-${DATA}/flowtroupe.db}"
export FLOWTROUPE_HOME="${FLOWTROUPE_HOME:-${DATA}}"
export FLOWTROUPE_IN_DOCKER="${FLOWTROUPE_IN_DOCKER:-1}"

if [ "${1:-}" = "flowtroupe" ]; then
  shift
fi

case "${1:-}" in
  quickstart|up|init|demo|doctor|status|mcp-config|ui|users|verify|examples|policy|claude-hook|--help|-h|--version)
    if [ "${1:-}" = "quickstart" ]; then
      shift
      exec flowtroupe quickstart --no-browser "$@"
    fi
    exec flowtroupe "$@"
    ;;
esac

if [ -z "${FLOWTROUPE_PRINCIPAL_ID:-}" ] || [ -z "${FLOWTROUPE_KEY_FILE:-}" ]; then
  AGENT_KEY="${DATA}/inspect-agent.pem"
  if [ ! -f "${AGENT_KEY}" ]; then
    PYTHON_BIN=python3
    if command -v python >/dev/null 2>&1; then
      PYTHON_BIN=python
    fi
    FLOWTROUPE_DATA_DIR="${DATA}" "${PYTHON_BIN}" - <<'PY'
import json
import os
import subprocess
from pathlib import Path

from flowtroupe.auth import SigningKey

data = Path(os.environ["FLOWTROUPE_DATA_DIR"])
db = os.environ["FLOWTROUPE_DB"]

def run(args):
    subprocess.run(["flowtroupe", "--db", db, *args], check=True, stdout=subprocess.DEVNULL)

import tempfile
agent_key = data / "inspect-agent.pem"
with tempfile.TemporaryDirectory() as tmpdir:
    human_key = Path(tmpdir) / "inspect-human.pem"
    try:
        run(["keygen", "inspect-human", "--out", str(human_key)])
        run(["keygen", "inspect-agent", "--out", str(agent_key)])
        human_pub = SigningKey.from_file("inspect-human", str(human_key)).public_key
        agent_pub = SigningKey.from_file("inspect-agent", str(agent_key)).public_key
        run([
            "register-principal", "inspect-human",
            "--name", "Inspection human", "--kind", "human",
            "--public-key", human_pub,
            "--actor-id", "inspect-human", "--key-file", str(human_key),
        ])
        run([
            "register-principal", "inspect-agent",
            "--name", "Inspection agent", "--kind", "agent",
            "--public-key", agent_pub,
            "--actor-id", "inspect-human", "--key-file", str(human_key),
        ])
    finally:
        if human_key.exists():
            human_key.unlink()
PY
  fi
  export FLOWTROUPE_PRINCIPAL_ID="inspect-agent"
  export FLOWTROUPE_KEY_FILE="${AGENT_KEY}"
fi

exec flowtroupe-mcp "$@"
