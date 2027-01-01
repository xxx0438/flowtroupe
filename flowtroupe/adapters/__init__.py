# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Framework adapters connecting LangGraph, CrewAI, OpenAI Agents SDK, AutoGen, and Claude Code to FlowTroupe.

Framework packages are optional extras and are imported lazily inside wrap/install
helpers so ``pip install flowtroupe`` stays light.
"""

from flowtroupe.adapters.autogen import FlowTroupeAutoGenIntervention, autogen_intervention
from flowtroupe.adapters.base import DEFAULT_SIDE_EFFECT_TOOLS, AdapterBridge
from flowtroupe.adapters.claude_code import (
    CLAUDE_CODE_SETTINGS_SNIPPET,
    bridge_from_env,
    claude_code_settings_snippet,
    handle_claude_hook,
    run_claude_hook_stdio,
)
from flowtroupe.adapters.crewai import (
    ContextPropagatingExecutor,
    FlowTroupeCrewAIAdapter,
    attach_crewai,
    propagate_context,
    wrap_crewai_tool,
    wrap_crewai_tools,
)
from flowtroupe.adapters.langgraph import (
    FlowTroupeLangGraphCallback,
    wrap_langchain_tool,
    wrap_langchain_tools,
    wrap_langgraph,
)
from flowtroupe.adapters.openai_agents import (
    FlowTroupeOpenAIAgentsHooks,
    openai_agents_hooks,
    openai_tool_input_guardrail,
    wrap_openai_function_tool,
    wrap_openai_function_tools,
)

__all__ = [
    "AdapterBridge",
    "CLAUDE_CODE_SETTINGS_SNIPPET",
    "DEFAULT_SIDE_EFFECT_TOOLS",
    "FlowTroupeAutoGenIntervention",
    "FlowTroupeCrewAIAdapter",
    "FlowTroupeLangGraphCallback",
    "FlowTroupeOpenAIAgentsHooks",
    "attach_crewai",
    "bridge_from_env",
    "claude_code_settings_snippet",
    "handle_claude_hook",
    "propagate_context",
    "ContextPropagatingExecutor",
    "autogen_intervention",
    "openai_agents_hooks",
    "openai_tool_input_guardrail",
    "run_claude_hook_stdio",
    "wrap_crewai_tool",
    "wrap_crewai_tools",
    "wrap_langchain_tool",
    "wrap_langchain_tools",
    "wrap_langgraph",
    "wrap_openai_function_tool",
    "wrap_openai_function_tools",
]
