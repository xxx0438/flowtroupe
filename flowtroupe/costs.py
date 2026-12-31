# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Per-goal and per-principal cost/usage tracking, rollups, and budget alerts."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from flowtroupe.models import utc_now


class CostCategory(str, Enum):
    LLM_TOKENS = "llm_tokens"
    COMPUTE = "compute"
    SANDBOX = "sandbox"
    EXTERNAL_API = "external_api"
    OTHER = "other"


class CostEntry(BaseModel):
    cost_id: str
    task_id: str
    goal_id: str
    principal_id: str
    category: CostCategory = CostCategory.LLM_TOKENS
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    source: str = "agent"
    metadata: Dict[str, Any] = Field(default_factory=dict)
    recorded_at: datetime = Field(default_factory=utc_now)


class GoalBudget(BaseModel):
    goal_id: str
    max_cost_usd: float = Field(gt=0.0)
    warn_ratio: float = Field(default=0.8, gt=0.0, le=1.0)
    max_tokens: Optional[int] = Field(default=None, ge=1)
    updated_at: datetime = Field(default_factory=utc_now)


class BudgetAlert(BaseModel):
    goal_id: str
    level: str  # "warning" | "exceeded"
    metric: str  # "cost_usd" | "tokens"
    current_value: float
    limit_value: float
    ratio: float
    message: str
