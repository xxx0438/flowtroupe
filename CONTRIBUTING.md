# Contributing to FlowTroupe

Thank you for considering a contribution. FlowTroupe is Copyright (C) 2027
Yizhi Liu and uses two licenses, split by path. Your contribution is
licensed under the license of the path it changes:

- Apache-2.0: `flowtroupe_verify.py`, `tools/flowtroupe_audit_verify.py`,
  and `docs/spec/`.
- AGPL-3.0-only: everything else, including the whole `flowtroupe/` package.

Commercial licenses for the AGPL-3.0-only code are available from the owner,
so inbound contributions to any path must be covered by a Contributor
License Agreement. See [LICENSING.md](LICENSING.md).

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
Report security issues privately as described in [SECURITY.md](SECURITY.md).
Do not open a public issue for a vulnerability.

## Contributor License Agreement

Before a pull request can be merged, every contributor who is not on the
allowlist must sign the CLA.

- Individuals: read [docs/legal/ICLA.md](docs/legal/ICLA.md), then comment
  on the pull request:

  ```
  I have read the CLA Document and I hereby sign the CLA
  ```

- Companies and other legal entities: complete
  [docs/legal/CCLA.md](docs/legal/CCLA.md) and send it to
  liuyizhi774@gmail.com. Designated employees still sign the ICLA on the
  pull request unless a recorded corporate authorization already covers
  them.

You keep copyright in your contribution. In plain English, the CLA grants
Yizhi Liu a license that includes the right to sublicense and relicense
the contribution. That right covers the current split: Apache-2.0 for the
standalone verifier and the format specs, AGPL-3.0-only for the rest, and
a separate commercial license for the AGPL-3.0-only code. The CLA text,
not this summary, is the agreement.

The CLA check runs on `pull_request` and `issue_comment`. That
workflow never checks out or runs pull-request code. Signatures are stored
on the unprotected `cla-signatures` branch. The first successful run creates
that branch and an empty `signatures/cla.json` if they are missing, because
CLA Assistant cannot create a branch that does not exist. GitHub blocks `pull_request_target` by
default on public repositories, so this project does not use that event
until an Actions policy allows it for `.github/workflows/cla.yml` only.
Do not merge a pull request that edits `.github/workflows/cla.yml` without
inspecting that change: a `pull_request` workflow can be rewritten by the
pull request itself.

The repository owner `xxx0438` and automation bots (Dependabot, GitHub
Actions, and Cursor agents when they are identifiable) are allowlisted.

**Not legal advice; have counsel review the CLA documents before relying
on them.**

## Development setup

```bash
git clone https://github.com/xxx0438/flowtroupe.git
cd flowtroupe
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e '.[dev,postgres]'
```

To try a released build with no project checkout, run `flowtroupe quickstart` after any of the install one-liners in the README.

Python 3.11, 3.12, and 3.13 are supported. PostgreSQL tests need
`FLOWTROUPE_TEST_POSTGRES_DSN` (CI uses
`postgresql://flowtroupe:flowtroupe@127.0.0.1:5432/flowtroupe`).
Framework extras stay optional: `pip install -e '.[dev,langgraph,crewai,openai-agents,autogen]'`.
Core tests stub those packages; CI installs the extras on Python 3.12 and runs the adapter integration tests.

## Tests

```bash
python -m pytest -W error --cov=flowtroupe --cov-report=term-missing
```

Coverage must stay at or above 90%. CI runs the same suite on 3.11–3.13.

## Pull request order

1. Update the code **and** the matching documentation (README English and
   中文, CHANGELOG, and any affected examples or legal files).
2. Add or update tests, then run `pytest -W error` until it is green.
3. Open the pull request with the checklist in the pull request template.

Keep pull requests focused. Do not commit secrets, private keys, or real
personal data. Examples must stay fictional.

## What to include in a change

- Tests for new behavior and for security-sensitive paths.
- README tool lists and counts if MCP tools change.
- CHANGELOG notes under `[Unreleased]` or the version being prepared.
- SPDX headers: `# Copyright (C) 2027 Yizhi Liu.` and
  `# SPDX-License-Identifier: AGPL-3.0-only`. On the Apache-2.0 paths, use
  `Apache-2.0` and do not import from the `flowtroupe` package.
