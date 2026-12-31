#!/bin/sh
# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only
#
# Start the FlowTroupe agent-facing MCP stdio server (flowtroupe-mcp).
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

if [ -z "${FLOWTROUPE_PRINCIPAL_ID:-}" ] || [ -z "${FLOWTROUPE_KEY_FILE:-}" ]; then
  AGENT_KEY="${DATA}/inspect-agent.pem"
  if [ ! -f "${AGENT_KEY}" ]; then
    FLOWTROUPE_DATA_DIR="${DATA}" python - <<'PY'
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
