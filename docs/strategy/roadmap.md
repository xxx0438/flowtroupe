# FlowTroupe roadmap: execution assurance

**Subject:** FlowTroupe (AGPL-3.0-only AND Apache-2.0, see [LICENSING.md](../../LICENSING.md); Copyright (C) 2027 Yizhi Liu)  
**Baseline:** `main` at `711e8f4` (package `0.11.0`)  
**Date:** 2027-01-01 (UTC)  
**Horizon:** calendar quarters Q1–Q4 2027

This plan follows the capability audit, threat model, and architecture-gap report. It does not estimate calendar effort in days or weeks. Quarter placement is a priority order, not a promise of ship dates.

Nothing in this roadmap is production-validated today. P0 work should land as small reviewable pull requests with tests.

PR #50 (v0.12 one-line install / quickstart) is distribution work. If it merges, it does not replace any P0 item below.

## Priority bands

| Band | Intent |
| --- | --- |
| **P0** | Critical security: enforcement coverage, bypass visibility, independent evidence, rollback protection, causal provenance integrity |
| **P1** | Differentiation: anchoring backends, offline verifier, deep lineage, adapter certification, public adversarial benchmark |
| **P2** | Enterprise: SSO/SCIM, KMS, credential broker, tenancy, SIEM/chat approvals, measured scale |
| **P3** | Distribution: packaging, docs, ecosystem listings, after the assurance core is honest |

## Quarter map

| Quarter | Focus |
| --- | --- |
| **Q1 2027** | P0: coverage inventory and reports, bypass tests on supported paths, fail-closed approval writes, audit-package export, rollback detection against operator-supplied anchors, provenance integrity fixes |
| **Q2 2027** | P1 start: anchoring adapter interface + one WORM-style backend, standalone verifier, timestamp classes, lineage confidence model, adapter certification suite, first public adversarial benchmark harness |
| **Q3 2027** | P1 finish + P2 start: remaining optional anchors, RFC 3161 optional TSA, retention/archival, OIDC, KMS option, credential-broker interface, SIEM/chat approval hardening |
| **Q4 2027** | P2 finish + P3: SCIM if still needed, multi-tenancy design or explicit single-tenant stance, published benchmark numbers from the recorded method, versioned authorization API stability, distribution docs |

If Q1 P0 items slip, P1 anchoring backends wait. Do not market universal enforcement to fill a quarter.

## P0 — critical security

### P0.1 Enforcement coverage inventory and classification

Record runtimes, tools, connectors, and execution paths an operator registers. Classify each as fully governed, partially governed, ungoverned, or unknown. Default is unknown.

### P0.2 Bypass detection and prevention on supported paths

Keep wrap/hook fail-closed behavior. Add tests that supported paths cannot skip the gate. Detect, where technically possible, execution claims with no matching wrap, and tools invoked without a claim. Do not claim detection of arbitrary sockets.

### P0.3 Independent evidence verification (first slice)

Export a verification package (events, principals, checkpoints, action hashes) that does not require the console. Full standalone verifier can complete in P1; P0 must freeze the package format and stop treating HTML reports as evidence verification.

### P0.4 Ledger rollback protection (first slice)

Require operators who want rollback evidence to supply an external checkpoint. Detect rollback and truncation as distinct verify failures. Document that in-database checkpoints are not sufficient.

### P0.5 Causal provenance integrity

Stop over-claiming taint. Record adapter tool-output provenance by default or make the default explicit. Preserve source ids across handoffs without silent truncation of the *summary hash*. Keep escalation fail-closed.

### P0 also includes two integrity nits found in the audit

- CLI `approve` / `reject` fail closed on tamper, matching HumanOps (P0-E)
- Coverage and README language must not say every side effect is governed

## P0 pull-request breakdown

Each item is intended as one reviewable PR. File lists are likely touch sets, not exclusive.

P0-A through P0-D landed as one enforcement-coverage slice: schema, inventory, reports, and supported-path tests. P0-E landed separately as fail-closed CLI approvals. P0-F landed as the offline audit package and standalone verifier. P0-G landed as rollback and truncation detection against an external checkpoint. P0-H and P0-I land as one causal-provenance slice: default adapter recording, persistent graph, and forensic query.

### PR P0-A — Honest enforcement language and coverage schema

- **Title:** `docs+schema: enforcement coverage model`
- **Scope:** Add coverage enums and a JSON schema for a coverage report. No dashboard yet. Update SECURITY.md / architecture docs if product strings claim universal enforcement.
- **Files likely touched:** `flowtroupe/models.py` or new `flowtroupe/coverage.py`, `docs/security/security-architecture.md`, `SECURITY.md`
- **Tests:** schema round-trip; unknown is the default; fully governed cannot be set without declared wrap + execute path
- **Acceptance:** a machine-readable report can be produced from an explicit inventory; empty inventory yields `unknown`, not `fully governed`
- **Compatibility:** additive; no ledger event format break if coverage is stored off-chain at first

### PR P0-B — Tool and adapter inventory API

- **Title:** `feat: register execution paths for coverage inventory`
- **Scope:** CLI/API to register a runtime, adapter, and tool list, including unwrapped tools the operator knows about
- **Files likely touched:** `flowtroupe/coverage.py`, `flowtroupe/cli.py`, `flowtroupe/storage.py` (new table or sidecar file)
- **Tests:** register, list, refuse agent self-registration of "fully governed"
- **Acceptance:** inventory survives process restart; agents cannot mark themselves covered
- **Compatibility:** new table; SQLite/Postgres migration additive

### PR P0-C — Coverage report CLI and JSON

- **Title:** `feat: machine-readable enforcement coverage report`
- **Scope:** `flowtroupe coverage report --format json` classifying inventory rows; states visibility limits
- **Files likely touched:** `flowtroupe/coverage.py`, `flowtroupe/cli.py`
- **Tests:** mixed inventory produces all four classes; unwrapped tool is `ungoverned` or `partial`, never silent success
- **Acceptance:** JSON includes `visibility_limits`; exit 0 even when gaps exist (this is a report, not a verify)
- **Compatibility:** additive CLI

### PR P0-D — Supported-path bypass regression tests

- **Title:** `test: supported execution paths cannot skip the gate`
- **Scope:** tests only, plus any bug the tests find. Cover wrap paths, nested inner tool, Claude deny, CrewAI unwrapped `run` documented residual, outbound helpers
- **Files likely touched:** `tests/test_enforcement_coverage.py`, possibly adapter fixes
- **Tests:** the new file is the deliverable
- **Acceptance:** documented wrap paths raise before the tool body; known residuals are asserted as residuals, not as governed
- **Compatibility:** tests only unless a bug is fixed

### PR P0-E — Fail-closed CLI approvals

- **Title:** `fix: CLI approve and reject halt on ledger tamper`
- **Scope:** `flowtroupe approve` / `reject` verify the chain when `fail_closed_on_tamper` is set; same for library callers if a single choke point is feasible
- **Files likely touched:** `flowtroupe/cli.py`, `flowtroupe/ledger.py` (`record_approval`)
- **Tests:** tamper then CLI approve fails; untampered approve still works
- **Acceptance:** CLI matches HumanOps tamper halt
- **Compatibility:** stricter; scripts that approved on a tampered DB will start failing, which is intended

### PR P0-F — Audit package export format v1

- **Title:** `feat: export verification package for offline audit`
- **Scope:** export events, public keys, checkpoints, action content hashes (not necessarily raw payloads), format version field
- **Files likely touched:** new `flowtroupe/audit_package.py`, `flowtroupe/cli.py`, `flowtroupe/models.py`
- **Tests:** export then re-read; tampered package detected by hash; secrets redacted or omitted by default
- **Acceptance:** package is self-describing (`format: flowtroupe-audit-v1`); HTML export remains a human report
- **Compatibility:** new artifact; ledger unchanged except optional format metadata

### PR P0-G — Rollback and truncation as distinct verify results

- **Title:** `feat: detect ledger rollback against an external checkpoint`
- **Scope:** `verify_chain` / CLI distinguish tail truncation, checkpoint mismatch, and rollback (head behind anchored head). Document that the checkpoint file must live outside the DB rollback domain
- **Files likely touched:** `flowtroupe/storage.py`, `flowtroupe/postgres_storage.py`, `flowtroupe/cli.py`
- **Tests:** restore earlier DB snapshot; verify without anchor may pass; verify with external anchor fails as rollback
- **Acceptance:** JSON error code stable; no false "ok" when anchor head is missing from the ledger
- **Compatibility:** additive error strings; existing `--checkpoint-file` keeps working

### PR P0-H — Provenance integrity defaults

- **Title:** `fix: adapter tool outputs record provenance by default`
- **Scope:** wrapped tool results create input provenance (hash, untrusted by default) unless the tool is declared trusted/read-only; document that this is data-flow, not semantic influence
- **Files likely touched:** `flowtroupe/adapters/base.py`, `flowtroupe/adapters/wrap.py`, adapter tests
- **Tests:** tool output taints the next gated action; read-only tools do not; summary hash still verifies
- **Acceptance:** default wrap path cannot silently drop tool-output provenance
- **Compatibility:** more actions may escalate to approval; operators can mark tools trusted explicitly

### PR P0-I — Causal query: input to approval

- **Title:** `feat: forensic query from input id to approval`
- **Scope:** given an `input_id`, return tasks, agents, actions, and human approvals on the recorded taint/task graph. Label edges as recorded data-flow or inherited scope taint
- **Files likely touched:** `flowtroupe/ledger.py`, `flowtroupe/cli.py`, `flowtroupe/mcp_server.py` (read tool, counts permitting)
- **Tests:** multi-hop handoff fixture; query returns the approving human; missing input fails closed
- **Acceptance:** answers the weaker current question without claiming LLM reasoning influence
- **Compatibility:** additive read API; MCP tool counts must be updated in README if a tool is added

## P1 — differentiation

### Anchoring

- Adapter interface: `anchor(checkpoint) -> receipt`, `fetch(id)`, `verify(receipt)`
- Optional backends: filesystem WORM directory, S3 Object Lock, GCS retention, Azure immutable blob
- Checkpoint signer verification against exported key history
- External integrations remain optional

### Standalone offline verifier

- Import audit package v1
- Verify chain, signatures, checkpoints, ordering, content hashes, anchors
- Human report + JSON; non-zero exit on failure
- No server; minimize trusted code

### Trusted timestamps

- Label times as application, signed, or independent
- Optional RFC 3161 TSA client (implemented, off by default; see `timestamping` in operator config)
- Optional CRL or OCSP revocation check, and an optional Ed25519 manifest signature (implemented, off by default)
- Never display application time as TSA time
- Optional Merkle event-batch timestamps with per-event inclusion proofs (implemented, off by default)
- Auditor profile `--strict` / `--profile auditor` (implemented)

### Deep lineage

- Persistent causal graph
- Direct / inherited / unverified influence
- Confidence and evidence class
- Export for incident investigation
- Forensic queries by input, agent, task, action, time range

### Framework security certification tests

Standard adapter contract plus a required test suite per framework.

### Public adversarial benchmark

Publish the harness and the method before publishing scores. Six scenarios:

1. Payload swap after approval
2. Identity spoofing in handoff
3. Concurrent double execution
4. Ledger tampering / rollback
5. Multi-hop prompt-injection taint
6. Execution bypass

Metrics (measure; do not invent):

- Attack success
- Coverage (governed / partial / ungoverned / unknown)
- Detection accuracy
- False positives / false negatives
- Latency, memory, and storage overhead
- Verification time
- Recovery after tamper or rollback detection

No benchmark numbers exist in this repository today. The first publication should include the machine, versions, and scripts.

## P2 — enterprise

- OIDC first; SAML if a deployment requires it
- SCIM or documented IdP provisioning
- KMS/HSM optional backends with rotation and historical signature verify
- Credential broker interface: release secret only after receipt
- Agent fleet inventory (last seen, key age, coverage class)
- Multi-tenancy: either a real isolation design or an explicit single-tenant product stance
- SIEM export remains; Slack/Teams approvals only with FlowTroupe human signatures
- Run the benchmark plan in `architecture-gaps.md` and publish method + results
- Versioned authorization API: principal, action, target, payload fingerprint, provenance, decision, approval, receipt, evidence ref; auth; replay protection; error semantics

## P3 — distribution

- Keep install/quickstart work (PR #50) from outrunning assurance claims
- Ecosystem listings, adapter extras, operator docs
- Do not tag or release from documentation PRs

## Dependency and migration risks

| Risk | Why it matters | Mitigation |
| --- | --- | --- |
| Schema migrations | New coverage, key-history, and graph tables on SQLite and Postgres | Additive migrations; tests for legacy DB open (`test_legacy_database_without_new_columns_is_migrated` pattern) |
| Ledger format versioning | Offline verifier needs a stable event encoding | Add `format` / `v` on packages first; do not rewrite historical event hashes |
| API compatibility | MCP tool counts and CLI flags are documented | Additive tools; update README counts in the same PR; deprecate, do not silently rename |
| Optional dependencies | Anchors, TSA, PDF, Postgres, frameworks | Keep extras optional; core install stays small |
| Hash-chain compatibility | Changing signed event fields breaks verification | Never re-hash historical events; new fields go in new event types or package metadata |
| Postgres advisory lock | Coverage writes must not create a second chain | Coverage inventory can be off-chain or use the same serialized write path |
| Key rotation | Current verify uses the principal's current public key | Key history must land before rotation is advertised |
| PR #50 overlap | README and version bumps | Rebase docs index after #50; do not mix assurance code into the install PR |
| Fail-closed tightening | CLI approve change can break unsafe scripts | Call it out in CHANGELOG Security |

## What not to do

- Do not describe Ed25519, SHA-256, or RBAC as unique IP
- Do not claim universal enforcement
- Do not claim immutable storage for SQLite/Postgres files
- Do not claim independent timestamps for application clocks
- Do not claim that context presence proves model influence
- Do not rebuild an IdP, tracer, or packet firewall

## Related documents

- [`capability-audit.md`](capability-audit.md)
- [`architecture-gaps.md`](architecture-gaps.md)
- [`../security/threat-model.md`](../security/threat-model.md)
- [`../security/security-architecture.md`](../security/security-architecture.md)
