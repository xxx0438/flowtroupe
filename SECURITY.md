# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.14.x | Yes |
| 0.13.x | Security fixes only |
| 0.12.x | Security fixes only |
| 0.11.x | Security fixes only |
| < 0.11 | No |

Until 0.14.0 is tagged, `main` is the supported development line.

## Reporting a vulnerability

Please report security issues privately. Do not open a public GitHub issue,
pull request, or discussion for a vulnerability.

1. Preferred: [GitHub Private Vulnerability Reporting](https://github.com/xxx0438/flowtroupe/security/advisories/new)
   for this repository.
2. Fallback email: [liuyizhi774@gmail.com](mailto:liuyizhi774@gmail.com).

Include:

- A description of the issue and its impact
- Steps to reproduce, or a proof of concept that does not attack systems
  you do not own
- Affected versions or commit
- Any suggested fix, if you have one

## Response targets

These are targets, not a warranty:

| Step | Target |
| --- | --- |
| Acknowledge the report | 3 business days |
| Initial assessment (severity and next step) | 7 business days |
| Fix or mitigation for confirmed high/critical issues | 30 days, sooner when practical |
| Public disclosure | After a fix is available, coordinated with the reporter |

We will credit reporters who want to be named, unless the report asks
otherwise.

## Scope notes

FlowTroupe is a self-hosted permission gate and signed ledger. Reports
about missing hardening, authentication bypass, approval-link abuse,
secret leakage, or fail-open behavior are in scope. Denial of service
against a deployment you do not operate is out of scope.

FlowTroupe does not provide universal enforcement. Side effects that never
enter a wrap, hook, MCP, A2A adapter, or outbound helper are outside the
enforcement boundary. Coverage reports classify a registered inventory and
state those visibility limits. See
[`docs/security/enforcement-coverage.md`](docs/security/enforcement-coverage.md).
