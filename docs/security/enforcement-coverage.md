# Enforcement coverage

**Subject:** FlowTroupe (AGPL-3.0-only AND Apache-2.0, see [LICENSING.md](../../LICENSING.md); Copyright (C) 2027 Yizhi Liu)  
**Status:** implemented and tested in this repository. Not production-validated.

FlowTroupe gates side effects that enter ledger APIs, framework wrappers, Claude Code hooks, MCP/A2A adapters, and outbound helpers. It does not provide universal enforcement. Coverage reports classify a registered inventory and always state what FlowTroupe cannot see.

## Classes

| Class | Meaning |
| --- | --- |
| `fully_governed` | A human asserted wrap or hook, an execute path, and an enforced egress path. Wrap-only paths cannot be fully governed. |
| `partially_governed` | A human asserted a wrap, hook, helper, or MCP/A2A path, without enforced egress. |
| `ungoverned` | A human recorded an explicit known-ungoverned path. |
| `unknown` | Default. Empty inventory is unknown, not fully governed. Adapter auto-report never asserts a class. |

## Inventory

Humans register runtimes, adapters, tools, connectors, and external execution paths:

```bash
flowtroupe --db ./ledger.db coverage register --kind tool --name send_email --wrap --execute-path \
  --principal-id human_alex --key-file ./human_alex.pem
flowtroupe --db ./ledger.db coverage register --kind external_path --name requests.post --known-ungoverned \
  --principal-id human_alex --key-file ./human_alex.pem
flowtroupe --db ./ledger.db coverage assert --item-id cov_... --class partially_governed \
  --principal-id human_alex --key-file ./human_alex.pem
flowtroupe --db ./ledger.db coverage list
```

Agents cannot register inventory or mark themselves covered. Adapters auto-report wrapped tool names as `unknown`. Those reports are detective; they do not replace a human assertion.

Ledger events: `coverage.item_registered`, `coverage.class_asserted`, `coverage.known_ungoverned` (human-only); `coverage.adapter_reported`, `coverage.bypass_observed`. `verify_chain` reconciles `coverage_inventory` and `coverage_observations` with the signed event log.

## Reports

```bash
flowtroupe --db ./ledger.db coverage report --format json
flowtroupe --db ./ledger.db coverage report --format text
flowtroupe --db ./ledger.db coverage report --format html -o coverage.html
```

The console Coverage page, `GET /api/coverage`, and Admin MCP `admin_coverage_report` / `admin_list_coverage` return the same model. Exit status is 0 when gaps exist: this is a report, not a verify. After ledger tamper, the report and inventory list fail closed.

Every report includes `visibility_limits` and `universal_enforcement: false`. Schema: [`coverage-report.schema.json`](coverage-report.schema.json), format `flowtroupe-coverage-v1`, `schema_version` 1.

## Detection limits

Where the call enters FlowTroupe, the runtime can record:

- a tool or adapter name that is not in the human-registered inventory
- a gated helper or MCP execute without a matching claim

FlowTroupe cannot see unwrapped sockets, subprocesses, vendor SDKs, or I/O that never enters a wrap, hook, MCP, A2A, or helper. Absence of findings is not proof of universal enforcement.

An optional outbound egress gateway is not implemented. See [`egress-gateway-feasibility.md`](egress-gateway-feasibility.md).

## Related documents

- [`security-architecture.md`](security-architecture.md)
- [`threat-model.md`](threat-model.md)
- [`../strategy/architecture-gaps.md`](../strategy/architecture-gaps.md)
- [`../strategy/roadmap.md`](../strategy/roadmap.md)
- [`../compliance/evidence-mapping.md`](../compliance/evidence-mapping.md)
