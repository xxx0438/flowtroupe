# Marketing team dogfood example (fictional)

This directory models a **non-framework** marketing team that dogfoods FlowTroupe:
a director agent assigns work every 12 hours to about ten chat-based assistants.
Assistants exchange drafts as markdown/JSON files in a shared directory. Drafting
and research are allowed. Sending cold email, posting or replying on X, and
publishing require a signed human approval.

**All names, mailboxes, companies, and copy in this example are fictional.**
Do not put real customer data, real SMTP passwords, or X credentials here.

Approver in this example: **Riley Okonkwo** (`human_riley`), with backup
**Samira Holt** (`human_samira`). These are fictional stand-ins.

## Team

| Principal | Role |
| --- | --- |
| `agent_director` | Assigns work every 12 hours |
| `agent_prospecting` | Finds fictional prospects |
| `agent_cold_email` | Drafts cold email; send waits for approval |
| `agent_x_company` | Drafts company X posts/replies |
| `agent_x_personal` | Drafts personal X posts/replies |
| `agent_linkedin` | Drafts LinkedIn posts |
| `agent_youtube` | Drafts YouTube descriptions |
| `agent_cn_platforms` | Drafts Chinese-platform posts |
| `agent_copy` | Creative copy |
| `agent_analytics` | Campaign analytics notes |

## Permission policy

[`permissions.yaml`](permissions.yaml) grants `other:draft` and `other:research`.
It does **not** grant `email`, `post`, `comment`, or publish. Those actions stay
behind the human approval gate. [`policy.yaml`](policy.yaml) lists the fictional
approvers.

## Files

- [`config.yaml`](config.yaml) — notifications, handoff watch, outbound SMTP/X endpoint, agent-report keys
- [`bootstrap.py`](bootstrap.py) — creates the ledger, principals, goal, tasks, and grants
- [`handoffs/`](handoffs/) — sample markdown/JSON handoff files

## Quick start (Linux)

Preferred path (v0.9.0):

```bash
pip install flowtroupe
flowtroupe init --non-interactive --template marketing-team --project-dir ./northwind --generate-admin-password
flowtroupe up --project-dir ./northwind
```

Manual bootstrap (still supported):

```bash
python examples/marketing_team/bootstrap.py --db ./northwind_marketing.db --keys-dir ./keys

# Console (approver signs in as a multi-user account created separately)
flowtroupe --db ./northwind_marketing.db --policy examples/marketing_team/policy.yaml \
  --config examples/marketing_team/config.yaml ui

# Record a chat-agent step with that agent's key
flowtroupe --db ./northwind_marketing.db --config examples/marketing_team/config.yaml \
  record --agent agent_copy --key-file ./keys/agent_copy.pem \
  --kind draft --task-id TASK_ID --title "LinkedIn draft" --content "Fictional copy"

# Watch handoff files
flowtroupe --db ./northwind_marketing.db --config examples/marketing_team/config.yaml handoffs scan
flowtroupe --db ./northwind_marketing.db --config examples/marketing_team/config.yaml handoffs watch

# Chat-agent HTTP report endpoint (loopback; each request is Ed25519-signed
# and must include nonce + timestamp)
flowtroupe --db ./northwind_marketing.db --config examples/marketing_team/config.yaml report-serve

# Test notifiers (SMTP password / webhook secret must be in the environment)
export FLOWTROUPE_SMTP_PASSWORD='...'
export FLOWTROUPE_WEBHOOK_SECRET='...'
export FLOWTROUPE_OUTBOUND_SMTP_PASSWORD='...'
flowtroupe --db ./northwind_marketing.db --config examples/marketing_team/config.yaml notify test
flowtroupe --db ./northwind_marketing.db --config examples/marketing_team/config.yaml notify watch
```

Create a multi-user approver account separately (`flowtroupe users create`) so Riley
can sign in to the console. Set `console_base_url` to the URL approvers actually open.

Outbound helpers (`send_email`, `post_x`, `reply_x`) draft the action, wait for
Riley's signed approval, then send. X publishing calls a user-supplied callable
or HTTP endpoint; FlowTroupe never stores X credentials.

---

# 营销团队示例（虚构）

本目录演示**不依赖特定智能体框架**的营销团队如何试用 FlowTroupe：导演智能体每 12 小时给约十个对话式助手分派工作。助手通过共享目录中的 Markdown/JSON 草稿交接。起草与调研允许直接进行；发送开发信、在 X 发帖/回复、以及对外发布必须等待人工签名审批。

**本示例中的名称、邮箱、公司和文案全部为虚构。** 请勿放入真实客户数据、真实 SMTP 密码或 X 凭证。

本示例审批人：**Riley Okonkwo**（`human_riley`），备份审批人 **Samira Holt**（`human_samira`），均为虚构角色。

## 团队

导演智能体 + 调研、开发信、公司 X、个人 X、LinkedIn、YouTube、中文平台、创意文案、分析，共约十个助手。

## 权限策略

[`permissions.yaml`](permissions.yaml) 仅授予 `other:draft` 与 `other:research`。邮件、X 发帖/回复和对外发布不授予权限，必须人工审批。

## 快速开始

推荐（v0.9.0）：`flowtroupe init --non-interactive --template marketing-team` 然后 `flowtroupe up`。也可继续使用上方手动 bootstrap 命令。通知里的链接指向控制台审批页，不含密钥或 token。SMTP 密码只从环境变量读取，不会写入日志或账本。
