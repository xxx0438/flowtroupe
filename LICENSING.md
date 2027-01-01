# Licensing

Copyright (C) 2027 Yizhi Liu.

FlowTroupe uses two licenses. The path decides which one applies.

| License | Paths | Full text |
| --- | --- | --- |
| Apache-2.0 | `flowtroupe_verify.py`, `tools/flowtroupe_audit_verify.py`, `docs/spec/` | [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt) |
| AGPL-3.0-only | Everything else, including the whole `flowtroupe/` package | [LICENSE](LICENSE), also at [LICENSES/AGPL-3.0-only.txt](LICENSES/AGPL-3.0-only.txt) |

Source files also state their license in an SPDX header. Files without a header follow this table.

## Apache-2.0

- **Audit-package verifier:** `flowtroupe_verify.py` (installed as `flowtroupe-verify`) and its single-file copy, `tools/flowtroupe_audit_verify.py`. They import only the Python standard library and `cryptography`, and nothing from the `flowtroupe` package.
- **Format specifications:** [`docs/spec/audit-package-v1.md`](docs/spec/audit-package-v1.md) and [`docs/spec/checkpoint-anchor-v1.md`](docs/spec/checkpoint-anchor-v1.md).

## AGPL-3.0-only

The ledger, policy engine, runtime, MCP servers, console, storage, and CLI, along with the templates, examples, tests, scripts, website, and all other documentation.

This includes the framework adapters in `flowtroupe/adapters/` and the A2A client in `flowtroupe/a2a.py`. They import AGPL-3.0-only core modules such as `flowtroupe.ledger` and `flowtroupe.auth`, so they stay under the same license as the core. FlowTroupe does not currently have a client library under Apache-2.0.

## Commercial licenses

The AGPL-3.0-only code is dual-licensed. If its terms do not work for you, commercial licenses are available from the copyright holder, Yizhi Liu: liuyizhi774@gmail.com.

## Contributions

A contribution is licensed under the license of the path it changes. The Contributor License Agreement applies to every path. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Earlier releases

Releases up to and including 0.13.0 were published entirely under AGPL-3.0-only.
