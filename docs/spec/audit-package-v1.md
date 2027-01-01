<!-- Copyright (C) 2027 Yizhi Liu. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# FlowTroupe audit package v1

**Format id:** `flowtroupe-audit-v1`  
**Format version:** `1`  
**License:** Apache-2.0, Copyright (C) 2027 Yizhi Liu

This document specifies the offline audit package produced by `flowtroupe audit export` and checked by `flowtroupe-verify` or `tools/flowtroupe_audit_verify.py`. Verification does not require a running FlowTroupe server or the ledger database.

HTML/PDF run reports remain human views. They are not a substitute for this package.

## What the package contains

The package is a directory that must contain exactly these files and `manifest.json`. Unexpected names, nested directories, and symlink package files fail closed.

The required payload files are:

| File | Contents |
| --- | --- |
| `manifest.json` | Format id, version, file SHA-256 hashes, package hash, ledger head, timestamp classes, and a contents/omitted inventory |
| `events.jsonl` | One signed event per line, including `payload_json` **exactly as stored**, hashes, actor, key id, and Ed25519 signature |
| `public_keys.json` | Public-key history reconstructed from `principal.registered` (and later `principal.kind_changed`) events |
| `checkpoints.json` | Human-signed checkpoints stored in the ledger at export time |
| `approvals.json` | Approval records bound to `content_hash` |
| `actions.json` | Action id, type, target, status, and `content_hash`. Raw `content` is omitted unless export used `--include-action-content` |

The package contains ledger facts the database already holds. Event `payload_json` is exported unmodified because the event hash covers that string. Operators should treat a package as confidential if the ledger itself holds confidential payloads.

## What the package omits

- Private keys
- Console password hashes
- Session cookies and `ftk_` API tokens
- Encrypted console signing keys
- Notification SMTP passwords and webhook HMAC secrets

Default export also omits raw `actions.content_json`. Approval binding is still checked by comparing approval, action, and signed-event content hashes. Include payloads only when an auditor must recompute `content_hash` from the original action body.

## Manifest

`manifest.json` is a JSON object:

- `format`: `flowtroupe-audit-v1`
- `format_version`: `1`
- `exported_at`: application timestamp of the export
- `timestamps.exported_at.class`: `application`
- `timestamps.exported_at.trusted`: `false`
- `ledger_head`: `head_seq`, `event_count`, `head_hash`
- `files`: map of filename to `{sha256, bytes}`. Names must be exactly the required package files. Path separators, `..`, unexpected names, symlink package files, and a mismatched `bytes` value fail closed.
- `package_sha256`: SHA-256 of the canonical JSON object mapping each filename to its `sha256` value
- `include_action_content`: boolean
- `contents` / `omitted`: human inventory

Canonical JSON is UTF-8 `json.dumps(..., sort_keys=True, ensure_ascii=False, separators=(",", ":"))`. File hashes are `sha256:` plus the hex digest of the file bytes.

## Events

Each `events.jsonl` object includes:

`seq`, `event_id`, `entity_type`, `entity_id`, `event_type`, `task_id`, `goal_id`, `payload_json`, `occurred_at`, `recorded_at`, `prev_hash`, `event_hash`, `actor_id`, `key_id`, `signature`.

Verification rules:

1. `seq` values are `1..N` with no gaps, duplicates, or reordering.
2. `event_id` values are unique.
3. The first `prev_hash` is the genesis hash `sha256:` followed by 64 zeroes. Each later `prev_hash` equals the previous `event_hash`.
4. `event_hash` is recomputed from the stored fields, including `payload_json` as exported.
5. Every event carries a valid Ed25519 signature over the v1 signing payload.
6. The signer public key is taken from public-key history replayed from the events themselves. The first human principal may self-register. Later events require a registered principal whose `key_id` matches.
7. Signer kind must be allowed for that event type. Unknown event types fail closed. Coverage and provenance event types use the same signer policy as the live ledger.
8. `public_keys.json` must match the replayed history, including when `events.jsonl` is empty.

Event signing payload (canonical JSON):

```json
{
  "v": 1,
  "event_id": "...",
  "entity_type": "...",
  "entity_id": "...",
  "event_type": "...",
  "task_id": null,
  "goal_id": null,
  "payload_json": "...",
  "occurred_at": "...",
  "recorded_at": "...",
  "prev_hash": "sha256:...",
  "actor_id": "...",
  "key_id": "..."
}
```

## Checkpoints

Each checkpoint is verified with the signer's public key from event-replayed history. The signer must be a human. `head_hash` must match the event at `head_seq`, and the package must contain at least `event_count` events.

An optional `--anchor` checkpoint is verified the same way. If the package is behind that independent checkpoint, the verifier reports `rollback` rather than a generic failure.

## Approvals and action hashes

For every approval:

- `content_hash` must equal the matching action `content_hash`
- a signed `action.approved` or `action.rejected` event must carry the same `approval_id` and `content_hash`
- every signed approval event must appear in `approvals.json`, and every signed `action.draft_registered` action must appear in `actions.json`

If `actions.json` includes `content`, the verifier recomputes the type-tagged action hash over `action_type`, `target`, and `content` and requires it to equal `content_hash`.

## Timestamps

FlowTroupe distinguishes three classes:

1. **Application** — generated by the exporting process (`exported_at`). Not trusted.
2. **Signed application** — a signer asserted the time inside a signed payload (`occurred_at`, `recorded_at`, checkpoint `created_at`, approval `decided_at`).
3. **Independent** — witnessed by a timestamp authority. Audit package v1 does not include independent timestamps.

Reports must not label an application or signed application timestamp as trusted or independently timestamped.

## Verifier output

The standalone verifier prints a human-readable report. `--json` also prints a JSON object with `ok`, `code`, `event_count`, `findings`, and `timestamps`. Any finding makes the process exit non-zero.

Stable finding codes include:

- `ok`
- `manifest_mismatch`
- `missing_event`
- `duplicate_event`
- `reordered_event`
- `modified_event`
- `signature_failure`
- `checkpoint_signer`
- `checkpoint_mismatch`
- `approval_hash_mismatch`
- `key_history_mismatch`
- `truncation`
- `rollback`

## How to verify

```bash
flowtroupe --db ./ledger.db audit export --out ./audit-package
flowtroupe-verify ./audit-package --json
python3 tools/flowtroupe_audit_verify.py ./audit-package --anchor ./checkpoint.json --json
```

`flowtroupe-verify` depends on Python 3.11+ and `cryptography`. It does not open the ledger database.
