# FlowTroupe architecture gaps

**Subject:** FlowTroupe (AGPL-3.0-only AND Apache-2.0, see [LICENSING.md](../../LICENSING.md); Copyright (C) 2027 Yizhi Liu)  
**Baseline:** `main` at `711e8f4` (package `0.11.0`); PR #50 inspected separately  
**Date:** 2027-01-01 (UTC)

This document compares the current implementation to the target: Agent Execution Assurance Infrastructure. Gaps are architectural. They are not a commitment that every item ships in the next release.

No performance numbers are invented here. Where a measurement would be required, the gap is marked **unmeasured**.

## Target versus current

| Target responsibility | Current state | Gap |
| --- | --- | --- |
| Authorization: who authorized this action? | Human grants and signed approvals on ledger paths | Strong on governed paths; invisible on bypass paths |
| Enforcement: did the agent execute exactly what was authorized? | Gate + content hash on wrapped paths; helpers bind outbound payloads | No proof that I/O matched the hash except for specific helpers; no network enforcement |
| Evidence: can the chain be independently verified? | `flowtroupe-verify` over an audit package; directory checkpoint anchors; optional RFC 3161 tokens | Auditor still trusts the verifier source; directory anchors are not WORM; timestamps are optional and off by default |

## 1. Enforcement coverage subsystem

**Current:** first slice implemented and tested. Not production-validated. The optional egress gateway is still missing.

Adapters, hooks, MCP, and helpers already existed. This slice adds a human-asserted inventory, classification, detective findings, and reports that state visibility limits. FlowTroupe still cannot see unwrapped sockets, subprocesses, or vendor SDKs.

### Required capabilities and gaps

| Requirement | Status | Notes |
| --- | --- | --- |
| Inventory registered runtimes, tools, connectors, execution paths | implemented+tested | Human-only `coverage register`; agents cannot mark themselves covered |
| Track which tools are protected | partial | Adapters auto-report wrapped names as `unknown`; wrap state still lives in process memory |
| Identify known ungoverned paths | implemented+tested | Humans record explicit known-ungoverned paths |
| Detect side effects outside approved interfaces where technically possible | partial | Runtime names missing from human inventory, and helper/MCP calls without a claim, are recorded. Unwrapped sockets remain invisible |
| Classify fully / partially / ungoverned / unknown | implemented+tested | Empty inventory is `unknown`. `fully_governed` requires wrap, execute path, and egress |
| Enforcement coverage dashboard | implemented+tested | Console Coverage page and `GET /api/coverage` |
| Machine-readable coverage reports | implemented+tested | `flowtroupe coverage report --format json\|text\|html`; Admin MCP read |
| State visibility limits when interception is impossible | implemented+tested | Every report includes `visibility_limits` and `universal_enforcement: false` |

### Optional outbound gateway / execution proxy — feasibility

A gateway is feasible as an **optional** component. It is not feasible as a silent guarantee for every deployment.

**What a proxy can do**

- Terminate tool I/O for HTTP, SMTP, and similar protocols
- Require a FlowTroupe receipt (action id + content hash + execute claim) before forwarding
- Inject credentials from a broker so the agent never holds the long-lived secret
- Emit an independent egress log that can be joined to the ledger

**What a proxy cannot do by itself**

- Stop an agent that can reach the vendor through a path the proxy does not own (direct Internet, alternate DNS, local sendmail, USB, a second NIC)
- See side effects inside a third-party SaaS UI
- Govern Claude Code `Bash` unless the runtime is forced through the proxy or a sandbox network policy

**Recommended shape**

- Keep the in-process gate as the low-friction path
- Add an optional local or sidecar proxy for high-risk connectors
- Coverage reports must say `fully governed` only when both the wrap/hook *and* the egress path are enforced
- Integrate with existing sandbox or network policy (for example imported BoxRouter records) rather than rebuilding a packet filter

Until that exists, documentation must continue to say that enforcement is limited to integrated paths. See [`../security/egress-gateway-feasibility.md`](../security/egress-gateway-feasibility.md). The gateway itself is not implemented.

## 2. External checkpoint anchoring

**Current:** directory backend implemented; remote backends defined and not implemented.

Implemented:

- Human-signed checkpoints (`head_seq`, `event_count`, `head_hash`)
- CLI export to a JSON file
- Pluggable `AnchorBackend` interface and a local directory backend that stores checkpoint plus public-key history
- Automatic publish on checkpoint create when a backend is attached
- `verify_chain` reports `rollback` when the ledger is behind an external or anchored checkpoint, distinct from local `truncation` and from `modification`
- Signer verification against anchored public-key history when the directory record is used
- `anchoring.required` makes protected execution fail closed if the invariant is violated

Defined, not implemented:

- S3 Object Lock, GCS retention, Azure immutable blob, and the `rfc3161_tsa` anchor backend name. RFC 3161 timestamping itself is a separate optional client, not an anchor store

External integrations must stay optional. A laptop SQLite deployment should still work. Operators who need rollback evidence must be able to turn anchoring on.

**Honest storage claim:** SQLite/Postgres append-only triggers are not immutable storage. A storage administrator can still rewrite or delete evidence. Product text must not call the ledger immutable.

## 3. Standalone offline verifier

**Current:** implemented for `flowtroupe-audit-v1` packages. Live-database `flowtroupe verify` remains a separate operator command.

`flowtroupe audit export --out DIR` writes a versioned package. `flowtroupe-verify` and `tools/flowtroupe_audit_verify.py` check that package without a running server or the ledger database. Spec: `docs/spec/audit-package-v1.md`.

| Requirement | Status |
| --- | --- |
| Import an exported audit package | implemented: `flowtroupe audit export` writes `flowtroupe-audit-v1`; `flowtroupe-verify` imports it without the database |
| Verify SHA-256 hash chains | implemented on the exported package and on the live DB |
| Verify Ed25519 signatures | implemented on the exported package and on the live DB |
| Verify checkpoint signatures | implemented; signer must be a human in event-replayed public-key history |
| Verify event ordering and continuity | implemented |
| Verify approved action content hashes | implemented: approval, action, and signed-event hashes must match; raw content is recomputed when exported |
| Detect missing, modified, duplicated, or reordered events | implemented on the package and on the live DB |
| Validate externally anchored checkpoints when available | implemented: optional `--anchor` JSON and directory backend records; remote WORM backends are defined, not implemented |
| Human-readable verification report | implemented |
| Machine-readable JSON | implemented |
| Non-zero exit on failure | implemented |
| No running FlowTroupe server required | implemented for `flowtroupe-verify` |
| Independent of trusting the writing application | partial: the auditor can read `tools/flowtroupe_audit_verify.py`; they still trust the verifier they run |

The auditor still trusts the verifier source they execute. Event `payload_json` is exported as stored, so a package is confidential if the ledger holds confidential payloads. Raw action content is omitted unless the operator requests it.

## 4. Trusted timestamp model

**Current:** optional RFC 3161 tokens, off by default. Implemented and tested. Not production-validated.

Event `occurred_at` / `recorded_at`, checkpoint `created_at`, approval `decided_at`, and A2A timestamps are application-generated. When they sit inside a signed payload, they are **cryptographically signed application timestamps**. They are not independently timestamped.

The product distinguishes:

1. Application-generated timestamps
2. Cryptographically signed timestamps (signer asserts the time)
3. Independently timestamped evidence: the `genTime` of an RFC 3161 token that verifies against a TSA certificate the auditor trusts

`timestamping.tsa_urls` requests a token over a checkpoint digest and over an audit-package digest. Reports must not present application time as independently trusted time. A package with no token still verifies and says so.

Revocation of the TSA certificate is optional and auditor-driven: a supplied CRL, or an explicit fetch. A required check fails closed when status is unknown. An optional Ed25519 manifest signature binds the exported file hashes. Neither check is production-validated.

Per-event timestamp coverage is not implemented. A later design could request one RFC 3161 token per event hash, or timestamp a Merkle root over a batch of event hashes and store inclusion proofs in the package. The first multiplies TSA requests. The second adds a tree the verifier must check. The current package timestamp covers the file hashes at export, including `events.jsonl`. It does not give each event its own `genTime`.

A2A already uses timestamps for replay windows. That is freshness control, not third-party time evidence.

## 5. Tamper-resistant evidence retention

**Current:** missing.

No retention policy, write-once mode, retention lock, expiry, archive verification, or archival signing-key history exists. Password-reset principal rotation is the only related key lifecycle.

Requirements still open:

- Write-once retention where the backend supports it
- Retention lock
- Retention expiration
- Archive verification
- Key rotation and archival signing-key history
- Recovery and restoration verification

Do not claim immutable storage when the underlying administrator can still silently rewrite or delete evidence.

## 6. Deep causal lineage

**Current:** implemented and tested for recorded data-flow. Sticky taint remains the escalation mechanism. A persistent causal graph with an explicit influence model is stored as signed ledger events. This is not production-validated, and it is not a proof of LLM reasoning influence.

| Requirement | Status |
| --- | --- |
| Persistent causal graph | implemented+tested (`provenance_nodes` / `provenance_edges`, reconciled by `verify_chain`) |
| Propagate taint across handoffs | implemented+tested |
| Causal references from inputs to outputs | implemented+tested (hash match on observable arguments; taint source ids remain bounded to 16 plus a summary hash) |
| Provenance without unnecessary raw sensitive data | implemented+tested for the provenance graph (content hashes only; `actions.content_json` still stores payloads) |
| Multiple taint sources | implemented+tested |
| Direct vs inherited vs unverified influence | implemented+tested (`observed_data_flow`, `inherited`, `unverified`) |
| Preserve provenance across framework adapters | implemented+tested (tool outputs record provenance by default; opt-out via `taint_tool_outputs=False`) |
| Escalate risky tainted operations | implemented+tested |
| Export provenance graph for investigation | implemented+tested (JSON, GraphML, DOT) |
| Forensic queries by input, agent, task, action, time range | implemented+tested (`flowtroupe provenance trace`) |

**Required honesty:** appearance of an input in model context is not proof that the input influenced reasoning. The target model must separate:

- **Observable data-flow provenance** — FlowTroupe recorded that bytes or a hash entered a task, memory key, or tool argument
- **Inherited scope taint** — a later action is tainted because its task, ancestor, or principal session is tainted
- **Inferred semantic influence** — a hypothesis that the model used the input, which FlowTroupe cannot observe

Each edge needs a confidence and evidence class. Sticky taint today is closer to inherited scope taint. It is useful for fail-closed escalation. It is not a forensic proof of LLM causality.

The question the system should eventually answer:

> Which untrusted input influenced this agent action, through which intermediate agents, and which human approved the resulting action?

The implemented query answers a recorded-graph version of that question: which untrusted input reached this action, through which agents, and which human approved it. It does not claim that the input influenced LLM reasoning merely because it was present in context.

## 7. Enterprise identity

**Current:** missing OIDC, SAML, and SCIM. README roadmap already lists optional OIDC/SAML.

Local console accounts are implemented and tested. That is appropriate for self-hosted small teams. Enterprise deployments need:

- OIDC (and SAML where required) for human login
- SCIM or equivalent for provisioning
- Mapping of IdP groups onto FlowTroupe roles
- Continued rule that agents cannot become human approvers

FlowTroupe should integrate with IdPs, not become one.

## 8. KMS/HSM key backends

**Current:** missing.

Console keys: password-derived encryption at rest. Agent/CLI keys: PEM files. No PKCS#11, cloud KMS, or HSM.

Needed: optional key backends, rotation, and verification of historical signatures after rotation. Checkpoint and event verification currently look up the principal's *current* public key from the ledger. After a naive key replace, historical events would fail unless key history is stored.

## 9. Credential broker abstraction

**Current:** partial.

`record_credential_use` logs a `credential_ref` and rejects secret-shaped values. X helpers refuse to take X credentials into FlowTroupe. There is no broker that releases a secret only after a valid receipt.

Without a broker or proxy, enforcement depends on the agent choosing to ask permission before using credentials it already holds.

## 10. Agent fleet inventory

**Current:** missing.

`principals` lists registered identities. There is no inventory of running agents, versions, adapter coverage, last seen time, or key age. Onboarding (`init`) registers principals for one project. PR #50 quickstart would add a single-user home directory, not a fleet.

## 11. Multi-tenancy isolation

**Current:** missing.

One ledger DSN is one trust domain. Postgres supports concurrent hosts writing one ledger, not isolated tenants. No tenant id, no per-tenant keys, no cross-tenant query guard.

## 12. SIEM / Slack / Teams approvals

**Current:**

- SIEM: OCSF JSONL export implemented+tested
- Slack / Teams: missing native apps
- Generic HMAC webhook notifier implemented+tested
- Mobile approval page implemented+tested

README roadmap already lists Slack/Teams notifications. Webhooks can reach those products if the operator builds the receiver. Native interactive approval must still require a FlowTroupe human signature; a chat button alone must not approve.

## 13. Performance and scalability

**Current:** unmeasured as a published benchmark.

Known structural facts, not measurements:

- SQLite writes take a process lock and `BEGIN IMMEDIATE`
- Postgres hash-chain appends take one advisory lock for the ledger
- `execute_action` calls `verify_chain` before allowing execution
- v0.9.0 added a fingerprint-checked prefix snapshot and signature cache for large-run verification (`CHANGELOG.md`, `tests/test_v090_onboarding_and_runtime.py::test_verify_cache_still_detects_tamper_and_large_flowchart_is_fast`)
- Taint source lists stored on rows are bounded; task taint is cached
- Event and payload storage grows with every signed write; `actions.content_json` retains payloads

Unknowns (must be measured, not guessed):

- Postgres append throughput versus writer count
- Lock wait time under concurrent `execute_action`
- Full `verify_chain` time versus event count, cold and warm cache
- Storage growth per event / per action payload size
- Export and offline verification time for large packages

### Benchmark plan (to run later; no results here)

Record hardware, Python version, backend, event count, payload size, and concurrency. Publish method with numbers.

1. **Append throughput:** N signed events, 1 writer and W writers, SQLite and Postgres
2. **Execute path latency:** `execute_action` with cold and warm `verify_chain`, growing event counts
3. **Lock contention:** concurrent execute claims on distinct actions and on the same action
4. **Verification time:** full verify versus cached verify; later, offline package verify
5. **Storage growth:** bytes on disk per 1,000 events with small and large payloads
6. **Recovery:** time to verify after reopen

Until those runs exist, do not publish throughput or latency claims.

## 14. Integration certification suite and adapter interface

**Current:** partial.

There is a shared `AdapterBridge` and wrap helpers, plus per-framework modules. Tests cover documented paths, including real extras on CI Python 3.12. There is no written adapter contract, no certification badge, and no suite that every new adapter must pass.

A standardized interface should require:

- Authenticated actor, goal, task
- Gate before side effect
- Content hash of the exact arguments that will be executed
- Fail closed on gate or ledger errors
- Record result or error
- Declare read-only tools explicitly
- Report coverage: wrapped tool names versus process tool names

Certification tests should include the six adversarial scenarios in the roadmap: payload swap, handoff identity spoofing, concurrent double execution, ledger tampering/rollback, multi-hop prompt-injection taint, execution bypass.

## 15. Stable versioned authorization API

**Current:** missing as a published API.

Today's surface is Python `RunLedger`, MCP tools, CLI, and console HTTP. Those work, but they are not a versioned authorization protocol with stable error semantics.

Target request/response fields:

| Field | Purpose |
| --- | --- |
| principal | Authenticated actor |
| action | Action type / tool |
| target | Resource |
| payload fingerprint | Content hash of exact arguments |
| provenance | Input / taint / causal refs |
| decision | allow / deny / need approval |
| approval | Human approval ref if any |
| receipt | Execute claim |
| evidence ref | Event seq / hash / checkpoint |

Also required: authentication, replay protection, and documented errors (`unauthenticated`, `denied`, `approval_required`, `hash_mismatch`, `tamper`, `conflict`).

MCP already has a subset of these operations. It is a tool protocol, not the stable authorization API.

## 16. Other implementation gaps found in this audit

- CLI `approve` / `reject` now halt on tamper through `record_approval`, matching HumanOps
- `execute_action` claim is not bound to observed I/O
- Adapter records `executed` before the tool runs
- No ledger event format version
- Checkpoints are not automatically copied out of the database
- Default adapters do not record tool outputs as untrusted inputs
- No dual-control approval
- Development status remains Alpha; no external production validation

## Dependency on PR #50

If PR #50 merges, install and quickstart improve. None of the gaps in sections 1–15 close. Coverage, anchoring, verifier, lineage, and enterprise identity remain open.

## Related documents

- [`capability-audit.md`](capability-audit.md)
- [`../security/threat-model.md`](../security/threat-model.md)
- [`../security/security-architecture.md`](../security/security-architecture.md)
- [`roadmap.md`](roadmap.md)
