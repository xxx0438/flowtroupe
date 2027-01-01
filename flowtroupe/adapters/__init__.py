# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""One-line framework adapters connecting LangGraph, CrewAI, OpenAI Agents SDK, and AutoGen to FlowTroupe."""

from flowtroupe.adapters.autogen import FlowTroupeAutoGenIntervention, autogen_intervention
from flowtroupe.adapters.base import DEFAULT_SIDE_EFFECT_TOOLS, AdapterBridge
from flowtroupe.adapters.crewai import (
    ContextPropagatingExecutor,
    FlowTroupeCrewAIAdapter,
    attach_crewai,
    propagate_context,
)
from flowtroupe.adapters.langgraph import FlowTroupeLangGraphCallback, wrap_langgraph
from flowtroupe.adapters.openai_agents import FlowTroupeOpenAIAgentsHooks, openai_agents_hooks

__all__ = [
    "AdapterBridge",
    "DEFAULT_SIDE_EFFECT_TOOLS",
    "FlowTroupeAutoGenIntervention",
    "FlowTroupeCrewAIAdapter",
    "FlowTroupeLangGraphCallback",
    "FlowTroupeOpenAIAgentsHooks",
    "attach_crewai",
    "propagate_context",
    "ContextPropagatingExecutor",
    "autogen_intervention",
    "openai_agents_hooks",
    "wrap_langgraph",
]
