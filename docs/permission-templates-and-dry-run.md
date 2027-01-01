# Permission templates and policy dry-run

FlowTroupe 0.11.0 adds built-in permission templates and a read-only policy dry-run. Templates are starting points on the existing permission model. They are not a second policy language.

## Policy model (unchanged)

- Humans grant agent permissions first.
- Only agent operations outside those grants are blocked or escalated.
- The gate distinguishes humans vs agents. CI, automation, and system actors are recorded and never blocked by approvals.
- Templates never turn an agent into a human approver.

## Templates

| Id | Role |
| --- | --- |
| `researcher` | Read-only research |
| `content-drafter` | Drafts only; no outbound send |
| `outbound-sender` | Drafts allowed; email/X send require approval |
| `code-agent` | Repo write allowed; deploy/delete require approval |
| `finance-procurement` | Spend over a fictional 100 USD starting threshold requires approval |
| `admin` | Internal operations; outbound send, spend, deploy, and delete still require approval |

The 100 USD figure is a fictional default so a new team can start. It is not usage statistics. After a dry-run or shadow trial, humans can retune grants and caps from the recorded comparison.

```bash
flowtroupe policy templates list
flowtroupe policy templates show finance-procurement
flowtroupe --db ./ledger.db policy templates apply finance-procurement --agent agent_buyer \
  --applied-by human_alex --key-file ./human_alex.pem --preview
```

`flowtroupe init` asks for a permission template per agent. `--permission-template` sets the same starting grants in non-interactive mode.

## Dry-run

```bash
flowtroupe --db ./ledger.db policy dry-run --policy ./candidate-policy.yaml --since 2027-01-01T00:00:00Z
```

The command loads recorded actions, evaluates them against the candidate policy, and reports would-be allowed / need approval / denied next to the actual outcome. It does not execute actions, grant permissions, or append ledger events.

## Shadow mode

```yaml
gate_mode: block
mode: shadow
```

Live agent actions are evaluated and logged as `policy.shadow_decision`. Unapproved actions are not blocked, so a team can trial a policy on real traffic and then dry-run the same candidate against the recorded ledger.
