# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Causal provenance graph, influence model, forensic query, and export.

FlowTroupe records observable data-flow (content-hash matches), inherited
scope/handoff taint, and unverified context presence as distinct edge types.
Appearance of an input in model context is never treated as proof that the
input influenced LLM reasoning.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from xml.sax.saxutils import escape as xml_escape

from flowtroupe.errors import NotFoundError
from flowtroupe.models import compute_content_hash

PROVENANCE_FORMAT = "flowtroupe-provenance-v1"
PROVENANCE_SCHEMA_VERSION = 1

HONESTY_NOTICE = (
    "FlowTroupe records observable data-flow provenance, inherited scope or "
    "handoff taint, and unverified context presence as separate evidence classes. "
    "An input that was merely present in context is not proof that it influenced "
    "LLM reasoning. Confidence scores describe the recorded relationship, not "
    "semantic model influence."
)

# Confidence is about the recorded relationship, never about LLM causality.
CONFIDENCE_OBSERVED = 0.95
CONFIDENCE_INHERITED = 0.55
CONFIDENCE_UNVERIFIED = 0.15
CONFIDENCE_APPROVAL = 1.0

MAX_HASH_WALK_NODES = 4096
MAX_HASH_WALK_DEPTH = 32


class InfluenceType(str, Enum):
    OBSERVED_DATA_FLOW = "observed_data_flow"
    INHERITED = "inherited"
    UNVERIFIED = "unverified"


class ProvenanceNodeKind(str, Enum):
    INPUT = "input"
    ACTION = "action"
    TASK = "task"
    HANDOFF = "handoff"
    APPROVAL = "approval"
    PRINCIPAL = "principal"
    MEMORY = "memory"


def node_id_for(kind: str, ref_id: str) -> str:
    return f"{kind}:{ref_id}"


def influence_confidence(influence_type: str) -> float:
    if influence_type == InfluenceType.OBSERVED_DATA_FLOW.value:
        return CONFIDENCE_OBSERVED
    if influence_type == InfluenceType.INHERITED.value:
        return CONFIDENCE_INHERITED
    if influence_type == InfluenceType.UNVERIFIED.value:
        return CONFIDENCE_UNVERIFIED
    return CONFIDENCE_APPROVAL


def collect_observable_hashes(value: Any) -> Set[str]:
    """Return content hashes of a value and nested argument fragments.

    Matching is hash-only: raw confidential payloads are not retained.
    """
    hashes: Set[str] = set()
    seen_ids: Set[int] = set()
    stack: List[Tuple[Any, int]] = [(value, 0)]
    visited = 0
    while stack and visited < MAX_HASH_WALK_NODES:
        current, depth = stack.pop()
        visited += 1
        try:
            hashes.add(compute_content_hash(current))
        except TypeError:
            hashes.add(compute_content_hash(str(current)))
        if depth >= MAX_HASH_WALK_DEPTH:
            continue
        if isinstance(current, Mapping):
            ident = id(current)
            if ident in seen_ids:
                continue
            seen_ids.add(ident)
            for item in current.values():
                stack.append((item, depth + 1))
            continue
        if isinstance(current, (list, tuple)):
            ident = id(current)
            if ident in seen_ids:
                continue
            seen_ids.add(ident)
            for item in current:
                stack.append((item, depth + 1))
            continue
        if isinstance(current, str):
            text = current.strip()
            if text.startswith("{") or text.startswith("["):
                try:
                    parsed = json.loads(text)
                except (TypeError, ValueError, json.JSONDecodeError):
                    parsed = None
                if parsed is not None:
                    stack.append((parsed, depth + 1))
    return hashes


def parse_time_bound(raw: Optional[str]) -> Optional[datetime]:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"Invalid timestamp: {raw!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _in_time_range(
    recorded_at: Optional[str],
    *,
    since: Optional[datetime],
    until: Optional[datetime],
) -> bool:
    if since is None and until is None:
        return True
    if not recorded_at:
        return False
    try:
        stamp = parse_time_bound(recorded_at)
    except ValueError:
        return False
    if stamp is None:
        return False
    if since is not None and stamp < since:
        return False
    if until is not None and stamp > until:
        return False
    return True


def _xml_attr(value: Any) -> str:
    return xml_escape(str(value), {'"': "&quot;", "'": "&apos;"})


def _dot_escape(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def export_provenance_json(graph: Mapping[str, Any]) -> str:
    return json.dumps(graph, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def export_provenance_graphml(graph: Mapping[str, Any]) -> str:
    nodes = list(graph.get("nodes") or [])
    edges = list(graph.get("edges") or [])
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
        '  <key id="kind" for="node" attr.name="kind" attr.type="string"/>',
        '  <key id="ref_id" for="node" attr.name="ref_id" attr.type="string"/>',
        '  <key id="trust_level" for="node" attr.name="trust_level" attr.type="string"/>',
        '  <key id="content_hash" for="node" attr.name="content_hash" attr.type="string"/>',
        '  <key id="principal_id" for="node" attr.name="principal_id" attr.type="string"/>',
        '  <key id="influence_type" for="edge" attr.name="influence_type" attr.type="string"/>',
        '  <key id="evidence" for="edge" attr.name="evidence" attr.type="string"/>',
        '  <key id="confidence" for="edge" attr.name="confidence" attr.type="double"/>',
        '  <key id="claims_llm_influence" for="edge" attr.name="claims_llm_influence" attr.type="boolean"/>',
        '  <graph id="flowtroupe-provenance" edgedefault="directed">',
    ]
    for node in nodes:
        nid = _xml_attr(node.get("node_id", ""))
        lines.append(f'    <node id="{nid}">')
        for key in ("kind", "ref_id", "trust_level", "content_hash", "principal_id"):
            lines.append(f'      <data key="{key}">{_xml_attr(node.get(key, ""))}</data>')
        lines.append("    </node>")
    for edge in edges:
        eid = _xml_attr(edge.get("edge_id", ""))
        src = _xml_attr(edge.get("src_node_id", ""))
        dst = _xml_attr(edge.get("dst_node_id", ""))
        lines.append(f'    <edge id="{eid}" source="{src}" target="{dst}">')
        lines.append(
            f'      <data key="influence_type">{_xml_attr(edge.get("influence_type", ""))}</data>'
        )
        lines.append(f'      <data key="evidence">{_xml_attr(edge.get("evidence", ""))}</data>')
        lines.append(
            f'      <data key="confidence">{_xml_attr(edge.get("confidence", 0))}</data>'
        )
        claimed = "true" if edge.get("claims_llm_influence") else "false"
        lines.append(f'      <data key="claims_llm_influence">{claimed}</data>')
        lines.append("    </edge>")
    lines.append("  </graph>")
    lines.append("</graphml>")
    return "\n".join(lines) + "\n"


def export_provenance_dot(graph: Mapping[str, Any]) -> str:
    lines = [
        "digraph flowtroupe_provenance {",
        '  graph [rankdir=LR, labelloc=t, label="FlowTroupe provenance (not LLM influence)"];',
        '  node [shape=box, fontname="Helvetica"];',
    ]
    for node in graph.get("nodes") or []:
        nid = _dot_escape(node.get("node_id", ""))
        label = _dot_escape(
            f"{node.get('kind', '')}\\n{node.get('ref_id', '')}\\n{node.get('trust_level', '')}"
        )
        lines.append(f'  "{nid}" [label="{label}"];')
    for edge in graph.get("edges") or []:
        src = _dot_escape(edge.get("src_node_id", ""))
        dst = _dot_escape(edge.get("dst_node_id", ""))
        label = _dot_escape(
            f"{edge.get('influence_type', '')} / {edge.get('evidence', '')} "
            f"({edge.get('confidence', '')})"
        )
        lines.append(f'  "{src}" -> "{dst}" [label="{label}"];')
    lines.append("}")
    return "\n".join(lines) + "\n"


def render_provenance_export(graph: Mapping[str, Any], fmt: str) -> str:
    kind = (fmt or "json").strip().lower()
    if kind == "json":
        return export_provenance_json(graph)
    if kind == "graphml":
        return export_provenance_graphml(graph)
    if kind == "dot":
        return export_provenance_dot(graph)
    raise ValueError(f"Unsupported provenance export format: {fmt!r}")


def empty_trace_payload(*, query: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "format": PROVENANCE_FORMAT,
        "schema_version": PROVENANCE_SCHEMA_VERSION,
        "query": dict(query),
        "claims_llm_influence": False,
        "honesty": HONESTY_NOTICE,
        "untrusted_inputs": [],
        "agents": [],
        "approvals": [],
        "nodes": [],
        "edges": [],
        "answer": {
            "untrusted_inputs_reaching_action": [],
            "intermediate_agents": [],
            "human_approvers": [],
            "influence_types_present": [],
        },
    }


def require_found(value: Any, message: str) -> Any:
    if value is None:
        raise NotFoundError(message)
    return value


def unique_preserve(items: Iterable[str]) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def filter_graph_by_time(
    nodes: Sequence[Mapping[str, Any]],
    edges: Sequence[Mapping[str, Any]],
    *,
    since: Optional[datetime],
    until: Optional[datetime],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    kept_nodes = [
        dict(n)
        for n in nodes
        if _in_time_range(n.get("recorded_at"), since=since, until=until)
    ]
    kept_ids = {n["node_id"] for n in kept_nodes}
    kept_edges = [
        dict(e)
        for e in edges
        if e.get("src_node_id") in kept_ids
        and e.get("dst_node_id") in kept_ids
        and _in_time_range(e.get("recorded_at"), since=since, until=until)
    ]
    return kept_nodes, kept_edges
