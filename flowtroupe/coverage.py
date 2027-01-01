# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Enforcement coverage model, JSON schema, classification, and reports.

FlowTroupe gates only paths that enter its ledger APIs, framework wrappers,
Claude Code hooks, MCP/A2A adapters, and outbound helpers. Coverage reports
never claim universal enforcement. Empty inventory classifies as unknown.
"""

from __future__ import annotations

import html
import json
from enum import Enum
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

COVERAGE_SCHEMA_VERSION = 1
COVERAGE_REPORT_FORMAT = "flowtroupe-coverage-v1"

VISIBILITY_LIMITS: tuple[str, ...] = (
    "FlowTroupe cannot see unwrapped sockets, raw HTTP clients, or vendor SDK calls that never enter a wrap, hook, MCP, A2A, or outbound helper.",
    "FlowTroupe cannot see subprocesses, local sendmail, or filesystem writes that skip FlowTroupe APIs.",
    "In-process wrappers can be removed by a compromised agent runtime; coverage of a wrap is not OS-level or network-level enforcement.",
    "MCP ledger_execute_action records a claim; FlowTroupe cannot observe whether the client performed the matching I/O.",
    "An optional outbound egress gateway is not implemented; wrap or hook coverage without an enforced egress path is at most partially governed.",
    "Unknown coverage is the default. Existence of adapters does not prove that every external side effect is governed.",
)

UNIVERSAL_ENFORCEMENT_CLAIM = False


class CoverageClass(str, Enum):
    FULLY_GOVERNED = "fully_governed"
    PARTIALLY_GOVERNED = "partially_governed"
    UNGOVERNED = "ungoverned"
    UNKNOWN = "unknown"


class CoverageItemKind(str, Enum):
    RUNTIME = "runtime"
    ADAPTER = "adapter"
    TOOL = "tool"
    CONNECTOR = "connector"
    EXTERNAL_PATH = "external_path"


COVERAGE_CLASSES = tuple(c.value for c in CoverageClass)
COVERAGE_ITEM_KINDS = tuple(k.value for k in CoverageItemKind)

# Weakest class wins when rolling up. Unknown is weaker than a claimed class
# because FlowTroupe must not treat missing assertions as governed.
_CLASS_RANK = {
    CoverageClass.FULLY_GOVERNED.value: 3,
    CoverageClass.PARTIALLY_GOVERNED.value: 2,
    CoverageClass.UNGOVERNED.value: 1,
    CoverageClass.UNKNOWN.value: 0,
}

COVERAGE_REPORT_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/xxx0438/flowtroupe/docs/security/coverage-report.schema.json",
    "title": "FlowTroupe enforcement coverage report",
    "type": "object",
    "additionalProperties": True,
    "required": [
        "format",
        "schema_version",
        "generated_at",
        "overall_class",
        "universal_enforcement",
        "visibility_limits",
        "inventory",
        "findings",
        "counts",
    ],
    "properties": {
        "format": {"const": COVERAGE_REPORT_FORMAT},
        "schema_version": {"const": COVERAGE_SCHEMA_VERSION},
        "generated_at": {"type": "string", "minLength": 1},
        "overall_class": {"enum": list(COVERAGE_CLASSES)},
        "universal_enforcement": {"const": False},
        "visibility_limits": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
        "inventory": {"type": "array", "items": {"$ref": "#/$defs/item"}},
        "findings": {"type": "array", "items": {"$ref": "#/$defs/finding"}},
        "counts": {
            "type": "object",
            "required": list(COVERAGE_CLASSES),
            "properties": {name: {"type": "integer", "minimum": 0} for name in COVERAGE_CLASSES},
        },
        "inventory_empty": {"type": "boolean"},
        "notes": {"type": "array", "items": {"type": "string"}},
    },
    "$defs": {
        "item": {
            "type": "object",
            "required": [
                "item_id",
                "kind",
                "name",
                "coverage_class",
                "wrap_declared",
                "execute_path_declared",
                "egress_enforced",
                "known_ungoverned",
            ],
            "properties": {
                "item_id": {"type": "string"},
                "kind": {"enum": list(COVERAGE_ITEM_KINDS)},
                "name": {"type": "string"},
                "coverage_class": {"enum": list(COVERAGE_CLASSES)},
                "wrap_declared": {"type": "boolean"},
                "execute_path_declared": {"type": "boolean"},
                "egress_enforced": {"type": "boolean"},
                "known_ungoverned": {"type": "boolean"},
            },
        },
        "finding": {
            "type": "object",
            "required": ["kind", "name", "detail"],
            "properties": {
                "kind": {"type": "string"},
                "name": {"type": "string"},
                "detail": {"type": "string"},
            },
        },
    },
}


def parse_coverage_class(value: CoverageClass | str) -> CoverageClass:
    if isinstance(value, CoverageClass):
        return value
    text = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "fully": CoverageClass.FULLY_GOVERNED,
        "full": CoverageClass.FULLY_GOVERNED,
        "partial": CoverageClass.PARTIALLY_GOVERNED,
        "partially": CoverageClass.PARTIALLY_GOVERNED,
        "none": CoverageClass.UNGOVERNED,
        "uncovered": CoverageClass.UNGOVERNED,
    }
    if text in aliases:
        return aliases[text]
    return CoverageClass(text)


def parse_item_kind(value: CoverageItemKind | str) -> CoverageItemKind:
    if isinstance(value, CoverageItemKind):
        return value
    text = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "runtimes": CoverageItemKind.RUNTIME,
        "adapters": CoverageItemKind.ADAPTER,
        "tools": CoverageItemKind.TOOL,
        "connectors": CoverageItemKind.CONNECTOR,
        "path": CoverageItemKind.EXTERNAL_PATH,
        "external": CoverageItemKind.EXTERNAL_PATH,
        "execution_path": CoverageItemKind.EXTERNAL_PATH,
    }
    if text in aliases:
        return aliases[text]
    return CoverageItemKind(text)


def assert_fully_governed_allowed(
    *,
    wrap_declared: bool,
    execute_path_declared: bool,
    egress_enforced: bool,
    known_ungoverned: bool,
) -> None:
    """Refuse a fully_governed assertion unless wrap, execute path, and egress are declared."""
    if known_ungoverned:
        raise ValueError("known-ungoverned paths cannot be asserted fully_governed")
    missing = []
    if not wrap_declared:
        missing.append("declared wrap or hook")
    if not execute_path_declared:
        missing.append("declared execute path")
    if not egress_enforced:
        missing.append("enforced egress path")
    if missing:
        raise ValueError(
            "fully_governed requires " + ", ".join(missing) + "; wrap-only paths are at most partially_governed"
        )


def assert_partially_governed_allowed(*, wrap_declared: bool, known_ungoverned: bool) -> None:
    if known_ungoverned:
        raise ValueError("known-ungoverned paths cannot be asserted partially_governed")
    if not wrap_declared:
        raise ValueError("partially_governed requires a declared wrap, hook, helper, or MCP/A2A path")


def classify_item(item: Mapping[str, Any]) -> str:
    """Return the stored class, defaulting to unknown. Never invents fully_governed."""
    if item.get("known_ungoverned"):
        return CoverageClass.UNGOVERNED.value
    raw = str(item.get("coverage_class") or CoverageClass.UNKNOWN.value)
    try:
        parsed = parse_coverage_class(raw)
    except ValueError:
        return CoverageClass.UNKNOWN.value
    if parsed == CoverageClass.FULLY_GOVERNED:
        try:
            assert_fully_governed_allowed(
                wrap_declared=bool(item.get("wrap_declared")),
                execute_path_declared=bool(item.get("execute_path_declared")),
                egress_enforced=bool(item.get("egress_enforced")),
                known_ungoverned=bool(item.get("known_ungoverned")),
            )
        except ValueError:
            return CoverageClass.UNKNOWN.value
    if parsed == CoverageClass.PARTIALLY_GOVERNED:
        try:
            assert_partially_governed_allowed(
                wrap_declared=bool(item.get("wrap_declared")),
                known_ungoverned=bool(item.get("known_ungoverned")),
            )
        except ValueError:
            return CoverageClass.UNKNOWN.value
    return parsed.value


def overall_coverage_class(
    items: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]] | None = None,
) -> str:
    """Empty inventory is unknown. Findings prevent a fully_governed rollup."""
    if not items:
        return CoverageClass.UNKNOWN.value
    classes = [classify_item(item) for item in items]
    weakest = min(classes, key=lambda name: _CLASS_RANK[name])
    if findings and weakest == CoverageClass.FULLY_GOVERNED.value:
        return CoverageClass.PARTIALLY_GOVERNED.value
    return weakest


def empty_counts() -> Dict[str, int]:
    return {name: 0 for name in COVERAGE_CLASSES}


def count_classes(items: Sequence[Mapping[str, Any]]) -> Dict[str, int]:
    counts = empty_counts()
    for item in items:
        counts[classify_item(item)] += 1
    return counts


def validate_coverage_report(report: Mapping[str, Any]) -> None:
    """Validate a coverage report against the versioned schema (no extra dependency)."""
    if not isinstance(report, Mapping):
        raise ValueError("coverage report must be an object")
    missing = [key for key in COVERAGE_REPORT_SCHEMA["required"] if key not in report]
    if missing:
        raise ValueError("coverage report missing fields: " + ", ".join(missing))
    if report.get("format") != COVERAGE_REPORT_FORMAT:
        raise ValueError(f"unsupported coverage report format: {report.get('format')!r}")
    if int(report.get("schema_version") or 0) != COVERAGE_SCHEMA_VERSION:
        raise ValueError(f"unsupported coverage schema_version: {report.get('schema_version')!r}")
    if report.get("universal_enforcement") is not False:
        raise ValueError("coverage reports must set universal_enforcement to false")
    overall = str(report.get("overall_class") or "")
    if overall not in COVERAGE_CLASSES:
        raise ValueError(f"invalid overall_class: {overall!r}")
    limits = report.get("visibility_limits")
    if not isinstance(limits, list) or not limits or not all(isinstance(x, str) and x.strip() for x in limits):
        raise ValueError("visibility_limits must be a non-empty list of strings")
    inventory = report.get("inventory")
    findings = report.get("findings")
    if not isinstance(inventory, list) or not isinstance(findings, list):
        raise ValueError("inventory and findings must be lists")
    counts = report.get("counts")
    if not isinstance(counts, Mapping):
        raise ValueError("counts must be an object")
    for name in COVERAGE_CLASSES:
        if name not in counts or int(counts[name]) < 0:
            raise ValueError(f"counts.{name} must be a non-negative integer")
    if not inventory and overall != CoverageClass.UNKNOWN.value:
        raise ValueError("empty inventory must classify as unknown")
    for item in inventory:
        if not isinstance(item, Mapping):
            raise ValueError("inventory rows must be objects")
        if str(item.get("kind") or "") not in COVERAGE_ITEM_KINDS:
            raise ValueError(f"invalid inventory kind: {item.get('kind')!r}")
        if classify_item(item) not in COVERAGE_CLASSES:
            raise ValueError("invalid item coverage_class")
    for finding in findings:
        if not isinstance(finding, Mapping):
            raise ValueError("findings must be objects")
        if not str(finding.get("kind") or "").strip() or not str(finding.get("name") or "").strip():
            raise ValueError("findings require kind and name")


def build_coverage_report(
    *,
    generated_at: str,
    inventory: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]],
    notes: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    classified: List[Dict[str, Any]] = []
    for raw in inventory:
        row = dict(raw)
        row["coverage_class"] = classify_item(row)
        classified.append(row)
    finding_rows = [dict(f) for f in findings]
    report = {
        "format": COVERAGE_REPORT_FORMAT,
        "schema_version": COVERAGE_SCHEMA_VERSION,
        "generated_at": generated_at,
        "overall_class": overall_coverage_class(classified, finding_rows),
        "universal_enforcement": UNIVERSAL_ENFORCEMENT_CLAIM,
        "visibility_limits": list(VISIBILITY_LIMITS),
        "inventory": classified,
        "findings": finding_rows,
        "counts": count_classes(classified),
        "inventory_empty": not classified,
        "notes": list(notes or ())
        + [
            "This report classifies registered inventory only. It is not a verify result.",
            "FlowTroupe does not provide universal enforcement.",
        ],
    }
    validate_coverage_report(report)
    return report


def render_coverage_text(report: Mapping[str, Any]) -> str:
    validate_coverage_report(report)
    lines = [
        "FlowTroupe enforcement coverage report",
        f"format: {report['format']}  schema_version: {report['schema_version']}",
        f"generated_at: {report['generated_at']}",
        f"overall_class: {report['overall_class']}",
        "universal_enforcement: false",
        "",
        "Visibility limits (what FlowTroupe cannot see):",
    ]
    for limit in report["visibility_limits"]:
        lines.append(f"  - {limit}")
    lines.append("")
    lines.append("Counts:")
    for name in COVERAGE_CLASSES:
        lines.append(f"  {name}: {report['counts'][name]}")
    lines.append("")
    if report.get("inventory_empty"):
        lines.append("Inventory is empty. Coverage is unknown.")
    else:
        lines.append("Inventory:")
        for item in report["inventory"]:
            lines.append(
                "  - {kind} {name}: {cls} (wrap={wrap} execute={exe} egress={eg} known_ungoverned={ug})".format(
                    kind=item.get("kind"),
                    name=item.get("name"),
                    cls=item.get("coverage_class"),
                    wrap=item.get("wrap_declared"),
                    exe=item.get("execute_path_declared"),
                    eg=item.get("egress_enforced"),
                    ug=item.get("known_ungoverned"),
                )
            )
    lines.append("")
    findings = report.get("findings") or []
    if findings:
        lines.append("Findings (execution outside approved inventory, where detectable):")
        for finding in findings:
            lines.append(
                f"  - {finding.get('kind')}: {finding.get('name')} — {finding.get('detail')}"
            )
    else:
        lines.append("Findings: none recorded. Absence of findings is not proof of universal enforcement.")
    lines.append("")
    for note in report.get("notes") or []:
        lines.append(str(note))
    return "\n".join(lines) + "\n"


def render_coverage_html(report: Mapping[str, Any]) -> str:
    validate_coverage_report(report)

    def esc(value: Any) -> str:
        return html.escape("" if value is None else str(value), quote=True)

    rows = []
    for item in report["inventory"]:
        rows.append(
            "<tr>"
            f"<td>{esc(item.get('kind'))}</td>"
            f"<td>{esc(item.get('name'))}</td>"
            f"<td>{esc(item.get('coverage_class'))}</td>"
            f"<td>{esc(item.get('wrap_declared'))}</td>"
            f"<td>{esc(item.get('execute_path_declared'))}</td>"
            f"<td>{esc(item.get('egress_enforced'))}</td>"
            f"<td>{esc(item.get('known_ungoverned'))}</td>"
            "</tr>"
        )
    finding_items = []
    for finding in report.get("findings") or []:
        finding_items.append(
            f"<li><strong>{esc(finding.get('kind'))}</strong> {esc(finding.get('name'))}: "
            f"{esc(finding.get('detail'))}</li>"
        )
    limits = "".join(f"<li>{esc(limit)}</li>" for limit in report["visibility_limits"])
    empty_note = (
        "<p>Inventory is empty. Coverage is unknown.</p>" if report.get("inventory_empty") else ""
    )
    findings_html = (
        "<ul>" + "".join(finding_items) + "</ul>"
        if finding_items
        else "<p>No findings recorded. Absence of findings is not proof of universal enforcement.</p>"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>FlowTroupe coverage report</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 24px; color: #1b2030; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #d0d5dd; padding: 6px 8px; text-align: left; }}
.limit {{ background: #fff5e6; padding: 12px; }}
</style>
</head>
<body>
<h1>FlowTroupe enforcement coverage report</h1>
<p>format {esc(report['format'])} · schema {esc(report['schema_version'])} · {esc(report['generated_at'])}</p>
<p>Overall class: <strong>{esc(report['overall_class'])}</strong>. Universal enforcement: <strong>false</strong>.</p>
{empty_note}
<div class="limit">
<h2>Visibility limits</h2>
<p>FlowTroupe cannot see every side effect. This report never claims universal enforcement.</p>
<ul>{limits}</ul>
</div>
<h2>Inventory</h2>
<table>
<thead><tr><th>Kind</th><th>Name</th><th>Class</th><th>Wrap</th><th>Execute path</th><th>Egress</th><th>Known ungoverned</th></tr></thead>
<tbody>
{''.join(rows) if rows else '<tr><td colspan="7">No inventory rows</td></tr>'}
</tbody>
</table>
<h2>Findings</h2>
{findings_html}
</body>
</html>
"""


def coverage_report_json(report: Mapping[str, Any]) -> str:
    validate_coverage_report(report)
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def inventory_names(items: Iterable[Mapping[str, Any]], *, kind: Optional[str] = None) -> set[str]:
    names: set[str] = set()
    for item in items:
        if kind and str(item.get("kind")) != kind:
            continue
        name = str(item.get("name") or "").strip().lower()
        if name:
            names.add(name)
    return names
