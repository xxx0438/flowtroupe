# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Per-step and per-agent duration, token, and cost metrics.

Missing values stay unknown. FlowTroupe never invents token counts, durations,
or dollar amounts that were not recorded or derived from recorded timestamps
and an operator-supplied cost-per-model table.
"""

from __future__ import annotations

import json
import math
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import yaml
from pydantic import BaseModel, Field

UNKNOWN_EN = "unknown"
UNKNOWN_ZH = "未知"


class ModelPrice(BaseModel):
    """USD price per one million tokens for one model name."""

    input_usd_per_million: float = Field(ge=0.0)
    output_usd_per_million: float = Field(ge=0.0)


class MetricsConfig(BaseModel):
    """Optional operator-supplied cost-per-model table."""

    models: Dict[str, ModelPrice] = Field(default_factory=dict)

    def price_for(self, model: Optional[str]) -> Optional[ModelPrice]:
        if not model:
            return None
        key = str(model).strip()
        if key in self.models:
            return self.models[key]
        lowered = {k.lower(): v for k, v in self.models.items()}
        return lowered.get(key.lower())


class StepMetrics(BaseModel):
    """One recorded metrics sample. None means the value was not available."""

    metrics_id: str
    task_id: str
    goal_id: str
    principal_id: str
    step_name: str = ""
    duration_ms: Optional[int] = Field(default=None, ge=0)
    input_tokens: Optional[int] = Field(default=None, ge=0)
    output_tokens: Optional[int] = Field(default=None, ge=0)
    cost_usd: Optional[float] = Field(default=None, ge=0.0)
    model: Optional[str] = None
    source: str = "adapter"
    metadata: Dict[str, Any] = Field(default_factory=dict)
    recorded_at: datetime


def unknown_label(lang: str = "en") -> str:
    return UNKNOWN_ZH if str(lang).lower().startswith("zh") else UNKNOWN_EN


def load_metrics_config(path: Optional[str] = None) -> MetricsConfig:
    """Load cost-per-model config from a path or FLOWTROUPE_METRICS_CONFIG.

    A missing file yields an empty table; costs then stay unknown unless a
    dollar amount was recorded explicitly.
    """
    raw_path = path or os.environ.get("FLOWTROUPE_METRICS_CONFIG")
    if not raw_path:
        return MetricsConfig()
    p = Path(raw_path)
    if not p.is_file():
        raise FileNotFoundError(f"Metrics config not found: {p}")
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in {".yaml", ".yml"}:
        data = yaml.safe_load(text) or {}
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("Metrics config must be a mapping")
    if "models" not in data and data:
        # Allow a bare {model: {input_usd_per_million, output_usd_per_million}} map.
        data = {"models": data}
    return MetricsConfig.model_validate(data)


def estimate_cost_usd(
    *,
    model: Optional[str],
    input_tokens: Optional[int],
    output_tokens: Optional[int],
    config: Optional[MetricsConfig] = None,
) -> Optional[float]:
    """Return a USD estimate only when model, both token counts, and prices exist."""
    if input_tokens is None or output_tokens is None:
        return None
    cfg = config or MetricsConfig()
    price = cfg.price_for(model)
    if price is None:
        return None
    cost = (input_tokens / 1_000_000.0) * price.input_usd_per_million + (
        output_tokens / 1_000_000.0
    ) * price.output_usd_per_million
    if not math.isfinite(cost) or cost < 0:
        return None
    return round(cost, 8)


def _as_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float) and value.is_integer() and value >= 0:
        return int(value)
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _as_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if num < 0 or not math.isfinite(num):
        return None
    return num


def _mapping(obj: Any) -> Optional[Mapping[str, Any]]:
    if isinstance(obj, Mapping):
        return obj
    if obj is None:
        return None
    data: Dict[str, Any] = {}
    for key in (
        "input_tokens",
        "output_tokens",
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "prompt_tokens_details",
        "usage",
        "token_usage",
        "usage_metadata",
        "models_usage",
        "model",
        "model_name",
        "response_metadata",
        "llm_output",
    ):
        if hasattr(obj, key):
            data[key] = getattr(obj, key)
    return data or None


def extract_token_usage(obj: Any) -> Dict[str, Any]:
    """Best-effort token/model extraction from framework callback payloads.

    Returns only fields the payload actually exposes. Missing fields are omitted
    (callers treat omitted fields as unknown). Never fills zeros for absence.
    """
    found: Dict[str, Any] = {}

    def _take(src: Any) -> None:
        mapping = _mapping(src)
        if not mapping:
            return
        inp = _as_int(
            mapping.get("input_tokens", mapping.get("prompt_tokens"))
        )
        out = _as_int(
            mapping.get("output_tokens", mapping.get("completion_tokens"))
        )
        if inp is not None and "input_tokens" not in found:
            found["input_tokens"] = inp
        if out is not None and "output_tokens" not in found:
            found["output_tokens"] = out
        model = mapping.get("model") or mapping.get("model_name")
        if isinstance(model, str) and model.strip() and "model" not in found:
            found["model"] = model.strip()
        for nested_key in (
            "usage",
            "token_usage",
            "usage_metadata",
            "models_usage",
            "llm_output",
            "response_metadata",
        ):
            nested = mapping.get(nested_key)
            if nested is not None and nested is not src:
                _take(nested)
        generations = mapping.get("generations")
        if isinstance(generations, Sequence) and not isinstance(generations, (str, bytes)):
            for gen in generations:
                if isinstance(gen, Sequence) and not isinstance(gen, (str, bytes)):
                    for item in gen:
                        _take(item)
                else:
                    _take(gen)

    _take(obj)
    return found


def parse_iso(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def duration_ms_between(start: Any, end: Any) -> Optional[int]:
    a = parse_iso(start)
    b = parse_iso(end)
    if a is None or b is None:
        return None
    delta = (b - a).total_seconds() * 1000.0
    if delta < 0:
        return None
    return int(round(delta))


def format_duration(duration_ms: Optional[int], lang: str = "en") -> str:
    if duration_ms is None:
        return unknown_label(lang)
    if duration_ms < 1000:
        return f"{duration_ms} ms"
    seconds = duration_ms / 1000.0
    if seconds < 60:
        return f"{seconds:.1f} s" if seconds < 10 else f"{seconds:.0f} s"
    minutes = int(seconds // 60)
    rem = int(round(seconds - minutes * 60))
    if lang == "zh":
        return f"{minutes} 分 {rem} 秒"
    return f"{minutes} min {rem} s"


def format_tokens(
    input_tokens: Optional[int],
    output_tokens: Optional[int],
    lang: str = "en",
) -> str:
    if input_tokens is None and output_tokens is None:
        return unknown_label(lang)
    inn = unknown_label(lang) if input_tokens is None else f"{input_tokens:,}"
    out = unknown_label(lang) if output_tokens is None else f"{output_tokens:,}"
    if lang == "zh":
        return f"输入 {inn} / 输出 {out} tokens"
    return f"{inn} in / {out} out tokens"


def format_cost(cost_usd: Optional[float], lang: str = "en") -> str:
    if cost_usd is None:
        return unknown_label(lang)
    return f"${cost_usd:.4f}"


def format_metrics_line(metrics: Mapping[str, Any], lang: str = "en") -> str:
    duration = format_duration(metrics.get("duration_ms"), lang)
    tokens = format_tokens(metrics.get("input_tokens"), metrics.get("output_tokens"), lang)
    cost = format_cost(metrics.get("cost_usd"), lang)
    partial = bool(metrics.get("partial"))
    if lang == "zh":
        line = f"耗时 {duration} · {tokens} · 成本 {cost}"
        if partial:
            line += "（部分步骤未知）"
        return line
    line = f"{duration} · {tokens} · {cost}"
    if partial:
        line += " (some steps unknown)"
    return line


def _empty_bucket() -> Dict[str, Any]:
    return {
        "duration_ms": None,
        "input_tokens": None,
        "output_tokens": None,
        "cost_usd": None,
        "partial": False,
        "sample_count": 0,
        "known_duration_samples": 0,
        "known_token_samples": 0,
        "known_cost_samples": 0,
    }


def _add_optional_int(bucket: Dict[str, Any], key: str, value: Optional[int]) -> None:
    if value is None:
        bucket["partial"] = True
        return
    current = bucket.get(key)
    bucket[key] = int(value) if current is None else int(current) + int(value)


def _add_optional_float(bucket: Dict[str, Any], key: str, value: Optional[float]) -> None:
    if value is None:
        bucket["partial"] = True
        return
    current = bucket.get(key)
    bucket[key] = float(value) if current is None else round(float(current) + float(value), 8)


def _finalize_bucket(bucket: Dict[str, Any], *, any_samples: bool) -> Dict[str, Any]:
    if not any_samples:
        bucket["partial"] = False
        return bucket
    if bucket["known_duration_samples"] == 0:
        bucket["duration_ms"] = None
    if bucket["known_token_samples"] == 0:
        bucket["input_tokens"] = None
        bucket["output_tokens"] = None
    if bucket["known_cost_samples"] == 0:
        bucket["cost_usd"] = None
    return bucket


def _observe_sample(bucket: Dict[str, Any], sample: Mapping[str, Any]) -> None:
    bucket["sample_count"] += 1
    duration = sample.get("duration_ms")
    if duration is None:
        bucket["partial"] = True
    else:
        bucket["known_duration_samples"] += 1
        _add_optional_int(bucket, "duration_ms", int(duration))
    inp = sample.get("input_tokens")
    out = sample.get("output_tokens")
    if inp is None and out is None:
        bucket["partial"] = True
    else:
        bucket["known_token_samples"] += 1
        if inp is not None:
            _add_optional_int(bucket, "input_tokens", int(inp))
        if out is not None:
            _add_optional_int(bucket, "output_tokens", int(out))
        if inp is None or out is None:
            bucket["partial"] = True
    cost = sample.get("cost_usd")
    if cost is None:
        bucket["partial"] = True
    else:
        bucket["known_cost_samples"] += 1
        _add_optional_float(bucket, "cost_usd", float(cost))


def _task_event_duration_ms(events: Sequence[Mapping[str, Any]]) -> Optional[int]:
    times = [parse_iso(ev.get("occurred_at")) for ev in events]
    present = [t for t in times if t is not None]
    if len(present) < 2:
        return None
    return duration_ms_between(min(present), max(present))


def build_run_metrics(
    ledger: Any,
    *,
    goal_id: Optional[str] = None,
    lang: str = "en",
    metrics_config: Optional[MetricsConfig] = None,
) -> Dict[str, Any]:
    """Aggregate duration, tokens, and cost per step, per task, and per agent.

    Duration falls back to first-to-last event timestamps on a task when no
    explicit duration was recorded. Token and cost totals stay unknown when
    nothing was recorded. Explicit ``cost.recorded`` rows contribute known
    token and cost values already stored on the ledger.
    """
    lang = "zh" if str(lang).lower().startswith("zh") else "en"
    cfg = metrics_config or load_metrics_config()
    tasks = [t for t in ledger.list_tasks() if goal_id is None or t.goal_id == goal_id]
    task_ids = {t.task_id for t in tasks}
    events = [
        e.model_dump(mode="json") if hasattr(e, "model_dump") else dict(e)
        for e in ledger.list_events()
        if goal_id is None or e.goal_id == goal_id or (e.task_id and e.task_id in task_ids)
    ]
    events_by_task: Dict[str, List[Dict[str, Any]]] = {}
    for ev in events:
        tid = ev.get("task_id")
        if tid:
            events_by_task.setdefault(str(tid), []).append(ev)

    samples: List[Dict[str, Any]] = []
    recorded = ledger.list_step_metrics(goal_id=goal_id) if hasattr(ledger, "list_step_metrics") else []
    covered_cost_ids: set[str] = set()
    for row in recorded:
        cost = row.cost_usd
        if cost is None:
            cost = estimate_cost_usd(
                model=row.model,
                input_tokens=row.input_tokens,
                output_tokens=row.output_tokens,
                config=cfg,
            )
        samples.append(
            {
                "metrics_id": row.metrics_id,
                "task_id": row.task_id,
                "goal_id": row.goal_id,
                "principal_id": row.principal_id,
                "step_name": row.step_name,
                "duration_ms": row.duration_ms,
                "input_tokens": row.input_tokens,
                "output_tokens": row.output_tokens,
                "cost_usd": cost,
                "model": row.model,
                "source": row.source,
                "kind": "step_metrics",
            }
        )
        linked = (row.metadata or {}).get("cost_id")
        if linked:
            covered_cost_ids.add(str(linked))

    for cost in ledger.list_costs(goal_id=goal_id):
        if cost.cost_id in covered_cost_ids:
            continue
        # Explicit cost rows store integers (including 0). Treat those as known
        # recorded values, not as missing data.
        samples.append(
            {
                "metrics_id": cost.cost_id,
                "task_id": cost.task_id,
                "goal_id": cost.goal_id,
                "principal_id": cost.principal_id,
                "step_name": str((cost.metadata or {}).get("step_name") or "cost"),
                "duration_ms": None,
                "input_tokens": int(cost.input_tokens),
                "output_tokens": int(cost.output_tokens),
                "cost_usd": float(cost.cost_usd),
                "model": (cost.metadata or {}).get("model"),
                "source": cost.source,
                "kind": "cost",
            }
        )

    tasks_with_explicit_duration = {
        str(s["task_id"]) for s in samples if s.get("duration_ms") is not None
    }
    for task in tasks:
        if task.task_id in tasks_with_explicit_duration:
            continue
        derived = _task_event_duration_ms(events_by_task.get(task.task_id, []))
        if derived is None:
            continue
        samples.append(
            {
                "metrics_id": "derived:" + task.task_id,
                "task_id": task.task_id,
                "goal_id": task.goal_id,
                "principal_id": task.to_principal_id,
                "step_name": task.title,
                "duration_ms": derived,
                "input_tokens": None,
                "output_tokens": None,
                "cost_usd": None,
                "model": None,
                "source": "event_timestamps",
                "kind": "derived_duration",
            }
        )

    by_agent: Dict[str, Dict[str, Any]] = {}
    by_task: Dict[str, Dict[str, Any]] = {}
    run_bucket = _empty_bucket()
    for sample in samples:
        pid = str(sample.get("principal_id") or "")
        tid = str(sample.get("task_id") or "")
        agent_bucket = by_agent.setdefault(pid, _empty_bucket())
        task_bucket = by_task.setdefault(tid, _empty_bucket())
        _observe_sample(agent_bucket, sample)
        _observe_sample(task_bucket, sample)
        _observe_sample(run_bucket, sample)

    def _pack(bucket: Dict[str, Any], extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        packed = _finalize_bucket(dict(bucket), any_samples=bucket["sample_count"] > 0)
        packed["label"] = format_metrics_line(packed, lang)
        if extra:
            packed.update(extra)
        return packed

    agents_out = []
    for pid, bucket in by_agent.items():
        info = ledger.get_principal(pid) if pid else None
        kind = None
        if info is not None:
            kind = info.kind.value if hasattr(info.kind, "value") else str(info.kind)
        agents_out.append(
            _pack(
                bucket,
                {
                    "principal_id": pid,
                    "name": info.name if info is not None else pid,
                    "kind": kind,
                },
            )
        )
    agents_out.sort(key=lambda item: str(item.get("principal_id") or ""))

    tasks_out = []
    task_by_id = {t.task_id: t for t in tasks}
    for tid, bucket in by_task.items():
        task = task_by_id.get(tid)
        tasks_out.append(
            _pack(
                bucket,
                {
                    "task_id": tid,
                    "title": task.title if task is not None else tid,
                    "principal_id": task.to_principal_id if task is not None else None,
                },
            )
        )
    tasks_out.sort(key=lambda item: str(item.get("task_id") or ""))

    run_packed = _pack(run_bucket)
    return {
        "lang": lang,
        "goal_id": goal_id,
        "run": run_packed,
        "agents": agents_out,
        "tasks": tasks_out,
        "steps": samples,
        "unknown_label": unknown_label(lang),
    }


def metrics_for_principal(run_metrics: Mapping[str, Any], principal_id: str) -> Dict[str, Any]:
    for item in run_metrics.get("agents") or []:
        if item.get("principal_id") == principal_id:
            return dict(item)
    empty = _finalize_bucket(_empty_bucket(), any_samples=False)
    empty["label"] = format_metrics_line(empty, str(run_metrics.get("lang") or "en"))
    empty["principal_id"] = principal_id
    return empty


def metrics_for_task(run_metrics: Mapping[str, Any], task_id: Optional[str]) -> Dict[str, Any]:
    if task_id:
        for item in run_metrics.get("tasks") or []:
            if item.get("task_id") == task_id:
                return dict(item)
    empty = _finalize_bucket(_empty_bucket(), any_samples=False)
    empty["label"] = format_metrics_line(empty, str(run_metrics.get("lang") or "en"))
    empty["task_id"] = task_id
    return empty
