# Optional outbound egress gateway — feasibility

**Subject:** FlowTroupe (AGPL-3.0-only AND Apache-2.0, see [LICENSING.md](../../LICENSING.md); Copyright (C) 2027 Yizhi Liu)  
**Status:** feasibility note only. No gateway is implemented.

An optional local or sidecar proxy is feasible for high-risk connectors. It is not feasible as a silent guarantee for every deployment.

## What a proxy could do

- Terminate tool I/O for HTTP, SMTP, and similar protocols
- Require a FlowTroupe receipt (action id, content hash, execute claim) before forwarding
- Inject credentials from a broker so the agent never holds the long-lived secret
- Emit an independent egress log that can be joined to the ledger

## What a proxy cannot do by itself

- Stop an agent that can reach the vendor through a path the proxy does not own (direct Internet, alternate DNS, local sendmail, USB, a second NIC)
- See side effects inside a third-party SaaS UI
- Govern Claude Code `Bash` unless the runtime is forced through the proxy or a sandbox network policy

## Recommended shape

- Keep the in-process gate as the low-friction path
- Add an optional proxy for high-risk connectors
- Coverage reports may say `fully_governed` only when both the wrap/hook and the egress path are enforced
- Integrate with existing sandbox or network policy rather than rebuilding a packet filter

Until a gateway exists, wrap or hook coverage without enforced egress is at most `partially_governed`. Documentation must continue to say that enforcement is limited to integrated paths.

This note does not implement a proxy, credential broker, or network filter.
