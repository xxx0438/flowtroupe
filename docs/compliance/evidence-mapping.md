<!-- Copyright (C) 2027 Yizhi Liu. -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Regulatory evidence mapping

**Subject:** FlowTroupe (AGPL-3.0-only AND Apache-2.0, see [LICENSING.md](../../LICENSING.md); Copyright (C) 2027 Yizhi Liu)  
**Status of this document:** a mapping aid for auditors and operators. It is not a legal opinion, a certification, or a conformity assessment.

This note maps concrete FlowTroupe artifacts to selected duties in the EU AI Act, ISO/IEC 42001, SOC 2, and the NIST AI Risk Management Framework. It describes what an auditor can check in this repository. It does not say that using FlowTroupe satisfies any of those duties.

## Read this first

- The EU AI Act requires high-risk systems to allow automatic recording of events, and it requires providers and deployers to keep those logs. It does **not** require cryptographic signatures, hash chains, or third-party verification. Those are FlowTroupe design choices. An auditor can use them as evidence of integrity. They are not a statutory substitute for the logging and retention duties themselves.
- FlowTroupe records actions that are routed through its ledger APIs, framework wrappers, Claude Code hooks, MCP/A2A adapters, and outbound helpers. It does not see unwrapped sockets, subprocesses, vendor SDKs, or other I/O that never enters those paths. See [enforcement-coverage.md](../security/enforcement-coverage.md).
- FlowTroupe does not certify, attest, or guarantee compliance with the EU AI Act, ISO/IEC 42001, SOC 2, the NIST AI RMF, or any other regime. Operators remain responsible for scope, retention, access control, and the systems around FlowTroupe.
- Status values used below: **implemented** means the artifact exists in this repository; **tested** means named tests exercise it; **not production-validated** means this repository has not been assessed in a production deployment or by an external auditor.
- In the duty tables, Status describes that supporting artifact. It does not mean the legal or framework duty is met.

## Sources

| Source | What is cited | Link |
| --- | --- | --- |
| Regulation (EU) 2024/1689 (AI Act), Articles 12, 19, and 26 | Record-keeping, provider log retention, deployer duties | [EUR-Lex consolidated text](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A32024R1689) |
| AI Act Service Desk, Articles 12, 19, and 26 | Official Commission explainers of the same articles | [Article 12](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-12), [Article 19](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-19), [Article 26](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-26) |
| Regulation (EU) 2026/1744 (Digital Omnibus on AI) | Annex III high-risk obligations apply from 2 December 2027; Annex I product-embedded high-risk obligations from 2 August 2028 | [EUR-Lex](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng) |
| Commission AI Act timeline | Same application dates, including the Digital Omnibus change | [AI Act Service Desk timeline](https://ai-act-service-desk.ec.europa.eu/en/ai-act/timeline/timeline-implementation-eu-ai-act) |
| ISO/IEC 42001:2023 | AI management system requirements. The standard text is licensed; this mapping uses the official scope statement only | [ISO](https://www.iso.org/standard/42001) |
| AICPA 2017 Trust Services Criteria, revised points of focus 2022 | SOC 2 CC7 system operations and CC8 change management | [AICPA criteria page](https://www.aicpa-cima.com/resources/article/2017-trust-services-criteria-with-revised-points-of-focus-2022) |
| NIST AI RMF 1.0 | Govern, Map, Measure, Manage | [NIST publication](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-ai-rmf-10), [PDF](https://nvlpubs.nist.gov/nistpubs/ai/nist.ai.100-1.pdf) |

Article 12(1) requires high-risk AI systems to “technically allow for the automatic recording of events (logs) over the lifetime of the system.” Article 12(2) ties those logs to risk identification, post-market monitoring, and the deployer monitoring in Article 26(5). Article 12(3) adds extra fields only for remote biometric identification systems in Annex III point 1(a).

Article 19(1) requires providers to keep the Article 12 logs under their control “for a period appropriate to the intended purpose of the high-risk AI system, of at least six months,” unless other Union or national law, including data-protection law, provides otherwise. Article 26(6) places the same minimum on deployers for logs under their control.

Article 26 also requires deployers to use the system according to the instructions for use, assign competent human oversight, monitor operation, and keep the logs under their control. Those are organisational duties. A ledger can support them. It does not perform them.

The Digital Omnibus, Regulation (EU) 2026/1744, recital 40 and the amended application dates, moved the Chapter III high-risk obligations for Annex III systems to **2 December 2027**. Product-embedded high-risk systems under Annex I move to **2 August 2028**. Until those dates, the mapping below is still useful as a description of evidence, and it is not a claim that the duties already apply to every system.

ISO/IEC 42001 specifies requirements for establishing, implementing, maintaining, and continually improving an AI management system. The published ISO page describes traceability, transparency, and reliability as intended outcomes. Clause-level control text is not reproduced here because the standard is not freely licensed.

SOC 2 CC7 covers detection and monitoring of anomalies, evaluation of security events, and response. CC8.1 requires the entity to authorize, design, develop or acquire, configure, document, test, approve, and implement changes. The Trust Services Criteria do not prescribe a particular log format.

NIST AI RMF 1.0 organises outcomes under Govern, Map, Measure, and Manage. It is voluntary guidance.

## Artifacts an auditor can inspect

| Artifact | What it is | How an auditor checks it | Status |
| --- | --- | --- | --- |
| Ledger events | Append-only, SHA-256 hash-chained events with Ed25519 signatures, actor, key id, and `payload_json` as stored | Export a package and run `flowtroupe-verify`, or run `flowtroupe verify` against the live database. Recompute each `event_hash` and check the signature against public-key history replayed from the events | implemented, tested, not production-validated |
| Content-bound approvals | A human approval records the action `content_hash`. A later payload change does not reuse that approval | In the package, compare `approvals.json`, `actions.json`, and the signed `action.approved` / `action.rejected` event. The verifier reports `approval_hash_mismatch` when they diverge | implemented, tested, not production-validated |
| Causal provenance | Wrapped tool outputs record hash-only provenance. Forensic queries label influence as observed data flow, inherited, or unverified | `flowtroupe provenance trace` / `export`, or Admin MCP `admin_provenance_trace`. Treat unverified edges as context, not as proof of model reasoning | implemented, tested, not production-validated |
| Audit package | `flowtroupe-audit-v1` directory: events, public keys, checkpoints, approvals, actions, and a hash manifest | `flowtroupe-verify ./audit-package --json` or `python3 tools/flowtroupe_audit_verify.py ./audit-package --json`. No database is required. The auditor still trusts the verifier source they run | implemented, tested, not production-validated |
| Checkpoint anchors | Human-signed head checkpoint. The directory backend writes the checkpoint and public-key history outside the database | `flowtroupe verify --checkpoint-file` or `flowtroupe-verify --anchor`. A ledger behind the anchor is `rollback`. The directory is not write-once storage | implemented, tested, not production-validated |
| RFC 3161 tokens | Optional token over a checkpoint digest or over `package_sha256`. Format `flowtroupe-rfc3161-v1` | `flowtroupe-verify ./audit-package --tsa-ca tsa.pem --require-timestamp`. The report shows `genTime` only after the imprint, signature, and chain to the supplied certificate succeed. A package with no token still verifies and reports `no_trusted_timestamp`. Revocation is checked only when the auditor supplies a CRL or opts into a fetch | implemented, tested, not production-validated |
| Manifest signature | Optional Ed25519 signature over the canonical manifest | `flowtroupe-verify ./audit-package --manifest-pubkey manifest.pub --require-signed-manifest`. A rewritten manifest fails. An unsigned package still verifies unless the auditor requires the signature | implemented, tested, not production-validated |
| Event-batch timestamps | Optional Merkle root over events between checkpoints, with one inclusion proof per event | `flowtroupe-verify ./audit-package --tsa-ca tsa.pem --require-event-timestamps`. The proof shows that event hash was in the batch whose root the TSA timestamped | implemented, tested, not production-validated |
| Per-event timestamps | Optional RFC 3161 token over each event hash | `flowtroupe-verify ./audit-package --tsa-ca tsa.pem --require-event-timestamps`. A verified token shows that event hash existed by `genTime`. A Merkle proof also satisfies this flag | implemented, tested, not production-validated |
| Auditor profile | `--strict` or `--profile auditor` | Requires a verified timestamp, a signed manifest, a revocation check, and event timestamps together. Missing inputs fail closed | implemented, tested, not production-validated |
| Coverage report | Human-registered inventory classified as fully governed, partially governed, ungoverned, or unknown | `flowtroupe coverage report --format json`. Every report includes `visibility_limits` and `universal_enforcement: false` | implemented, tested, not production-validated |
| Retention and export | HTML/PDF run export, OCSF/OTLP copies, and the audit package. No retention lock, expiry job, or write-once archive | Confirm the operator’s own retention store holds the exported package for the required period. FlowTroupe does not enforce that period | export implemented and tested; retention lock not implemented; not production-validated |

## EU AI Act

| Duty | Artifact | How an auditor checks it | Status | Gaps |
| --- | --- | --- | --- | --- |
| Art. 12(1)–(2): the system can record events over its lifetime, at a traceability level appropriate to the intended purpose | Ledger events; content-bound approvals; causal provenance | Verify the exported chain. Confirm the events cover the governed operations the operator claims: drafts, approvals, executions, handoffs, and recorded inputs | implemented, tested, not production-validated | Only actions routed through FlowTroupe are recorded. Lifetime logging of the AI system itself, including model inputs that never enter FlowTroupe, is outside this ledger. Article 12 does not require signatures |
| Art. 12(3): extra fields for Annex III point 1(a) remote biometric identification | None specific | Not applicable unless the deployed system is in that category | not implemented | FlowTroupe does not record the reference database, match inputs, or the natural persons who verified a biometric result |
| Art. 19(1) and Art. 26(6): keep automatically generated logs for at least six months, unless other law says otherwise | Audit package export; operator retention store | Ask for the retention procedure and samples older than six months. Verify a retained package offline | export implemented, tested, not production-validated | FlowTroupe does not keep logs for six months by itself, does not lock retention, and does not decide the period required by other law, including personal-data law |
| Art. 26(1)–(2): use according to instructions; assign competent human oversight | Content-bound approvals; RBAC console; permission grants | Check that approvals are signed by registered humans and bound to the content hash. Review who holds approver roles | implemented, tested, not production-validated | Competence, training, and authority of the humans are organisational facts. The ledger records the signature, not the person’s qualification |
| Art. 26(5): monitor operation and escalate risk or serious incidents | Ledger events; coverage report; provenance queries | Review monitoring procedures and whether governed failures, denials, and taint escalations appear in the ledger | partial: governed events are recorded; not production-validated | FlowTroupe does not monitor the AI system’s outputs, notify a provider, or suspend a system. Unwrapped operation is invisible |

## ISO/IEC 42001

The official scope is an AI management system for organisations that provide or use AI. This table maps evidence an auditor might ask for. It is not a statement that FlowTroupe implements the standard.

| Management-system concern | Artifact | How an auditor checks it | Status | Gaps |
| --- | --- | --- | --- | --- |
| Documented information about AI operation | Ledger events; audit package; coverage report | Verify a package and compare it with the operator’s documented scope | implemented, tested, not production-validated | FlowTroupe is not the management system. Policies, roles, and objectives live outside it |
| Traceability of governed actions and approvals | Hash chain; content-bound approvals; provenance | Recompute hashes and signatures. Trace an action back to recorded inputs where provenance was captured | implemented, tested, not production-validated | Traceability stops at the FlowTroupe boundary. Clause text of ISO/IEC 42001 is not applied here |
| Monitoring and evaluation of the management system | Coverage report; `flowtroupe verify`; optional RFC 3161 `genTime` | Run the coverage report and an offline verification. A verified timestamp shows a digest existed by `genTime` | implemented, tested, not production-validated | No internal-audit programme, management review, or continual-improvement process is provided by the software |

## SOC 2 (CC7 and CC8)

| Criterion | Artifact | How an auditor checks it | Status | Gaps |
| --- | --- | --- | --- | --- |
| CC7.2 / CC7.3: monitor for anomalies and evaluate security events | Tamper detection on `verify_chain`; coverage observations; signed denial and approval events | Tamper a copy of a package and confirm verification fails. Review how the operator investigates `ledger.tamper_detected` and coverage findings | implemented, tested, not production-validated | FlowTroupe does not monitor hosts, networks, or identity providers. Anomaly detection is limited to the ledger and registered coverage paths |
| CC7.4 / CC7.5: incident response and recovery | Audit package; checkpoint anchors; optional RFC 3161 token | Confirm the operator can export and verify a package after an incident, and that anchors sit outside the database rollback domain | implemented, tested, not production-validated | No incident-response programme, backup regime, or recovery test is included. Directory anchors can still be deleted by a host administrator |
| CC8.1: authorize, approve, and implement changes | Permission grants; content-bound approvals; signed checkpoints | Check that a governed change or side effect has a human grant or approval bound to the content hash | implemented, tested, not production-validated | CC8 covers infrastructure, software, and procedure changes. FlowTroupe records governed agent actions and its own console account events. It is not a change-management system for the surrounding estate |

## NIST AI RMF 1.0

| Function | Artifact | How an auditor checks it | Status | Gaps |
| --- | --- | --- | --- | --- |
| Govern | Human-only approvals and grants; coverage inventory asserted by humans; RBAC | Confirm agents cannot approve, grant, or mark themselves covered. Review the operator’s accountability records outside the ledger | implemented, tested, not production-validated | Govern is an organisational function. The ledger records some decisions. It does not create the governance culture or policies |
| Map | Coverage report; provenance of recorded inputs | Read `visibility_limits`. Identify which runtimes and tools are unknown or known-ungoverned | implemented, tested, not production-validated | Mapping context, intended purpose, and affected people is the operator’s work. Unknown inventory stays unknown |
| Measure | `flowtroupe verify`; offline package verification; optional RFC 3161 verification; optional manifest signature | Re-run verification. A failed hash, signature, timestamp, or required revocation check is a finding. A missing timestamp is reported, not treated as trusted time | implemented, tested, not production-validated | These checks measure ledger integrity. They do not measure model accuracy, bias, or real-world impact |
| Manage | Fail-closed gate on governed paths; approval before a gated side effect; taint escalation | Attempt a governed out-of-scope action and confirm it waits for a human. Confirm the decision is on the chain | implemented, tested, not production-validated | Manage includes prioritising and treating risks across the lifecycle. FlowTroupe gates only the paths routed through it |

## What this mapping does not claim

FlowTroupe can give an auditor a signed, hash-chained record of governed multi-agent actions, and, when a TSA is configured and the auditor supplies a trusted certificate, an RFC 3161 time for a checkpoint or package digest. Revocation of that TSA certificate is checked only when the auditor asks. An optional manifest signature can show that the exported manifest was not rewritten. `--strict` is the auditor profile that requires those checks together. It is not a certification. That record can support a logging or monitoring review. It does not prove that every action of the AI system was recorded, that logs were kept for six months, that a deployer performed human oversight, or that any framework above is satisfied.
