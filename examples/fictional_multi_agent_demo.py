# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Runnable CLI entrypoint for the FlowTroupe fictional multi-agent demo."""

from __future__ import annotations

import json

from flowtroupe.demo import run_demo

if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
