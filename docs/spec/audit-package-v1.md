<!-- Copyright (C) 2027 Yizhi Liu. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# FlowTroupe audit package v1

**Format id:** `flowtroupe-audit-v1`  
**Format version:** `1`  
**License:** Apache-2.0, Copyright (C) 2027 Yizhi Liu

This document specifies the offline audit package produced by `flowtroupe audit export` and checked by `flowtroupe-verify` or `tools/flowtroupe_audit_verify.py`. Verification does not require a running FlowTroupe server or the ledger database.

HTML/PDF run reports remain human views. They are not a substitute for this package.

## What the package contains

The package is a directory that must contain the required files and `manifest.json`. It may also contain `event_batches.json`. Unexpected names, nested directories, and symlink package files fail closed.

The required payload files are:

| File | Contents |
| --- | --- |
| `manifest.json` | Format id, version, file SHA-256 hashes, package hash, ledger head, timestamp classes, and a contents/omitted inventory |
| `events.jsonl` | One signed event per line, including `payload_json` **exactly as stored**, hashes, actor, key id, and Ed25519 signature |
| `public_keys.json` | Public-key history reconstructed from `principal.registered` (and later `principal.kind_changed`) events |
| `checkpoints.json` | Human-signed checkpoints stored in the ledger at export time |
| `approvals.json` | Approval records bound to `content_hash` |
| `actions.json` | Action id, type, target, status, and `content_hash`. Raw `content` is omitted unless export used `--include-action-content` |
| `event_batches.json` | Optional. Merkle batches and inclusion proofs. Absent unless `timestamping.event_batches` was enabled |
| `event_timestamps.json` | Optional. One RFC 3161 token per event. Absent unless `timestamping.per_event` was enabled |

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
- `independent_timestamp`: optional RFC 3161 token record. Absent when timestamping is off or no token was obtained. See [RFC 3161 tokens](#rfc-3161-tokens)
- `manifest_signature`: optional Ed25519 signature. See [Manifest signature](#manifest-signature)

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

A checkpoint may also carry `independent_timestamp`, an RFC 3161 token record. The token covers the checkpoint signing payload plus the Ed25519 `signature`, so the token shows that this signature existed by the TSA `genTime`.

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
3. **Independent** — the `genTime` of an RFC 3161 token that verifies against a TSA certificate the auditor chose to trust.

Reports must not label an application or signed application timestamp as trusted or independently timestamped. A package with no token still verifies. The report status is `no_trusted_timestamp`.

## RFC 3161 tokens

Format version 1 of the audit package stays `flowtroupe-audit-v1`. Tokens are optional fields, so an older package remains valid.

A stored token record is a JSON object:

- `format`: `flowtroupe-rfc3161-v1`
- `format_version`: `1`
- `subject`: `checkpoint` or `audit_package`
- `digest`: `sha256:` plus the hex digest the token must cover
- `token`: base64 DER `TimeStampToken` (CMS `SignedData` containing `TSTInfo`)
- `tsa`: the TSA host. This field is a hint. Verification uses the token and the auditor's trust anchors

Checkpoint digest: SHA-256 of the canonical JSON object of the checkpoint signing payload plus `signature`.

Package digest: `package_sha256`, recomputed from the package files. The verifier hashes the files again even when the manifest is signed.

Offline verification, when the auditor passes `--tsa-ca`:

1. The message imprint equals the digest above.
2. The CMS signature verifies, and the signed ESS certificate hash names the signer. SHA-1 signatures are rejected.
3. The signer certificate chains to a certificate in the PEM file, and the chain was valid at `genTime`. The signer must be dedicated to time stamping.
4. The report records `genTime` as independently attested time.

Without `--tsa-ca`, a present token is reported as `not_verified`. `--require-timestamp` fails unless verified tokens cover every event.

Revocation is not checked unless the auditor asks. `--tsa-crl` checks PEM or DER CRLs the auditor already has. The CRL must be signed by the issuer of the certificate being checked, must not be a delta or indirect CRL, and must still cover `genTime`. A certificate revoked at or before `genTime` fails with `timestamp_revoked`. A revocation dated after `genTime` does not invalidate a token issued earlier. `--fetch-revocation` may download a CRL from a certificate distribution point or an OCSP response from the authority information access extension. Fetching is off unless that flag is set. Redirects are refused, and URLs must be `http` or `https` without credentials. An OCSP responder must be the certificate issuer. `--require-revocation-check` fails closed with `timestamp_revocation_unknown` when status cannot be determined. Supplying a CRL or asking for a fetch also fails closed when status stays unknown. A pinned trust anchor is not required to have a CRL, because the auditor chose that certificate. If a supplied CRL verifies and lists that anchor as revoked at or before `genTime`, the token is rejected. A verified token reports `revocation` as `good` or, when no check was requested, `not_checked`.

A checkpoint token or a package token does not by itself prove when one event existed. Optional event batches do that. The mode is off unless `timestamping.event_batches` is true. When a checkpoint is created, events after the previous batch, through that checkpoint, are hashed into a Merkle tree and the root is timestamped. Export timestamps any later events the same way. If `timestamping.required` is true and that token cannot be obtained, the checkpoint or the export fails closed and nothing new is kept.

## Event-batch inclusion proofs

`event_batches.json` is a JSON object:

- `format`: `flowtroupe-event-batch-v1`
- `batches`: list of batch records

Each batch record contains:

- `format`: `flowtroupe-event-batch-v1`
- `format_version`: `1`
- `first_seq`, `last_seq`, `event_count`
- `merkle_root`: `sha256:` plus the hex root
- `leaves`: `{seq, event_hash}` in sequence order. Each `event_hash` must equal the verified event in `events.jsonl`
- `proofs`: map of sequence number to an inclusion proof
- `independent_timestamp`: RFC 3161 record whose `subject` is `event_batch` and whose `digest` is `merkle_root`

Merkle rules:

1. A leaf is SHA-256(`0x00` followed by the 32 raw bytes of the event hash).
2. An internal node is SHA-256(`0x01` followed by the left child and then the right child).
3. An unpaired node is promoted to the next level unchanged.
4. A proof is a list of steps from the leaf toward the root. Each step is `{"side": "left"|"right", "hash": "sha256:..."}`. `side` is the side the sibling sits on.

The verifier recomputes the root from the leaves, checks every stored proof, and accepts an event's time only when the batch token verifies against `--tsa-ca`. `--require-event-timestamps` fails with `event_timestamp_missing` unless every event has such a proof or a verified per-event token. A malformed batch fails with `event_timestamp_invalid`.

## Per-event tokens

`timestamping.per_event` is off by default. When it is on, FlowTroupe requests one RFC 3161 token over each event hash and stores the record in an append-only table. If `timestamping.required` is true and the token cannot be obtained, the write fails closed and the transaction rolls back.

`event_timestamps.json` contains:

- `format`: `flowtroupe-event-timestamp-v1`
- `events`: token records. Each record includes `seq`, `event_hash`, and the `flowtroupe-rfc3161-v1` fields. `subject` is `event`. `digest` equals that event's `event_hash`.

The verifier checks that `seq` exists, that `event_hash` matches `events.jsonl`, and that the token covers that digest. A mismatch fails with `event_timestamp_invalid` or the timestamp finding from the token check.

## Auditor profile

`flowtroupe-verify --strict` and `flowtroupe-verify --profile auditor` turn on `--require-timestamp`, `--require-signed-manifest`, `--require-revocation-check`, and `--require-event-timestamps` together. The auditor must still supply `--tsa-ca`, `--manifest-pubkey`, and either `--tsa-crl` or `--fetch-revocation`. A package that lacks any of those checks fails closed.

Pinned trust anchors are not required to have a CRL. The auditor chose those certificates. If a supplied CRL verifies and lists a pinned anchor as revoked at or before `genTime`, the token is rejected with `timestamp_revoked`. Absence of an anchor CRL is not treated as revocation unless the auditor passes `--require-anchor-crl`. That flag fails with `timestamp_revocation_unknown` when no usable CRL covers a pinned anchor.

## Manifest signature

Signing is optional and off unless the operator sets a key file. `audit_package.manifest_signing_key_file`, `FLOWTROUPE_MANIFEST_SIGNING_KEY_FILE`, or `flowtroupe audit export --manifest-key-file` names an Ed25519 private-key PEM. The environment variable holds a path, not the key. The key is never logged.

The signature covers canonical JSON of `manifest.json` with the `manifest_signature` object removed. The object contains:

- `format`: `flowtroupe-manifest-sig-v1`
- `format_version`: `1`
- `algorithm`: `ed25519`
- `key_id`: hex SHA-256 of the raw public key
- `public_key`: `ed25519:` plus base64 of the raw public key. This is a hint. Verification uses the key the auditor supplies.
- `signature`: base64 Ed25519 signature

`flowtroupe-verify --manifest-pubkey` verifies that signature. `--require-signed-manifest` fails closed with `manifest_unsigned` when the signature is missing, and with `manifest_signature_invalid` when it does not verify. A present signature that fails verification is rejected even without `--require-signed-manifest`.

An unsigned manifest can still be rewritten after every token is stripped, and the package then verifies with status `no_trusted_timestamp`. An auditor who needs the exported manifest to stay intact must pass `--manifest-pubkey` and `--require-signed-manifest`. An auditor who needs a timestamp must also pass `--tsa-ca` and `--require-timestamp`. A live `flowtroupe verify` checks stored tokens only when `timestamping` is configured. When `timestamping.crl_file` is also set, that live check requires a successful CRL check. Without timestamping config, a present token is reported as `not_verified`.

## Verifier output

The standalone verifier prints a human-readable report. `--json` also prints a JSON object with `ok`, `code`, `event_count`, `findings`, `manifest_signature`, and `timestamps`. Any finding makes the process exit non-zero.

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
- `timestamp_invalid`
- `timestamp_mismatch`
- `timestamp_untrusted`
- `timestamp_missing`
- `timestamp_unsupported`
- `timestamp_revoked`
- `timestamp_revocation_unknown`
- `manifest_unsigned`
- `manifest_signature_invalid`
- `manifest_signature_not_verified`
- `event_timestamp_missing`
- `event_timestamp_invalid`

## How to verify

```bash
flowtroupe --db ./ledger.db audit export --out ./audit-package
flowtroupe-verify ./audit-package --json
python3 tools/flowtroupe_audit_verify.py ./audit-package --anchor ./checkpoint.json --json
flowtroupe-verify ./audit-package --tsa-ca ./tsa-ca.pem --require-timestamp --json
flowtroupe-verify ./audit-package --tsa-ca ./tsa-ca.pem --tsa-crl ./tsa.crl --require-revocation-check --json
flowtroupe-verify ./audit-package --manifest-pubkey ./manifest.pub --require-signed-manifest --json
flowtroupe-verify ./audit-package --strict --tsa-ca ./tsa-ca.pem --tsa-crl ./tsa.crl --manifest-pubkey ./manifest.pub --json
```

`flowtroupe-verify` depends on Python 3.11+ and `cryptography`. It does not open the ledger database. Checking RFC 3161 timestamps also needs `asn1crypto` and `cryptography` 49 or later. Those imports happen only when `--tsa-ca` is used.
