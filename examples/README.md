# FlowTroupe Examples (Fictional Data)

All names, orders, vendors, emails, amounts, and reports in these examples are **100% fictional** and require no paid API keys.

| Example | Scenario | What it demonstrates |
|---|---|---|
| [`01_customer_support_refund_gate.py`](01_customer_support_refund_gate.py) | Out-of-scope $4,500 customer refund | Untrusted email taint, multi-agent handoff, gate blocking an unapproved refund email, human-approved escalation ticket |
| [`02_procurement_budget_guard.py`](02_procurement_budget_guard.py) | Procurement agent exceeding budget | Per-goal cost budget (`set_goal_budget`), vendor-scoped permission grant, blocking an unapproved supplier webhook |
| [`03_research_handoff_memory_rollback.py`](03_research_handoff_memory_rollback.py) | Multi-agent research handoff | Shared-memory provenance, prompt-injection taint blocking publication under `require_untainted=True`, human `rollback_memory` + `clear_principal_taint` recovery |
| [`marketing_team/`](marketing_team/) | Fictional 10-assistant marketing team | File handoffs, gated email/X helpers, approval notifications, drafting allowed / outbound gated. Prefer `flowtroupe init --template marketing-team` then `flowtroupe up`. |
| [`04_langgraph_tool_gate.py`](04_langgraph_tool_gate.py) | Fictional LangGraph / LangChain mail tool | `wrap_langchain_tools` blocks `send_email` until a human approves the same payload |
| [`05_crewai_tool_gate.py`](05_crewai_tool_gate.py) | Fictional CrewAI vendor webhook | `wrap_crewai_tools` gates `BaseTool.run` even without crew kickoff hooks |
| [`06_openai_agents_tool_gate.py`](06_openai_agents_tool_gate.py) | Fictional OpenAI Agents refund tool | `wrap_openai_function_tools` gates `FunctionTool.on_invoke_tool` |
| [`07_claude_code_hooks.py`](07_claude_code_hooks.py) | Fictional Claude Code Write hook | `flowtroupe claude-hook` PreToolUse deny/allow; copy [`claude_code/settings.json`](claude_code/settings.json) |

Run any example and inspect its ledger in the local web app:

```bash
python examples/01_customer_support_refund_gate.py --db ./support_refund.db
flowtroupe --db ./support_refund.db verify
flowtroupe --db ./support_refund.db ui
```

Re-running an example with a `--db` file that already exists writes to a fresh timestamped ledger (and prints the new path), so earlier runs stay intact.
