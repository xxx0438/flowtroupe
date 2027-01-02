<!-- Copyright (C) 2027 Yizhi Liu. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# FlowTroupe checkpoint anchor v1

**Format id:** `flowtroupe-anchor-v1`  
**Format version:** `1`  
**License:** Apache-2.0, Copyright (C) 2027 Yizhi Liu

In-database checkpoints share the ledger rollback domain. A restored earlier database snapshot can look locally consistent. Rollback evidence requires a signed checkpoint stored **outside** that domain.

## Directory backend (implemented)

`anchoring.backend: directory` writes one append-only file per checkpoint:

`<directory>/<checkpoint_id>.anchor.json`

The file contains:

- `checkpoint`: the human-signed checkpoint (`head_seq`, `event_count`, `head_hash`, signer, key id, signature)
- `public_keys`: public-key history replayed from signed `principal.registered` / `principal.kind_changed` events at publish time
- `published_at`: application timestamp of the publish
- `timestamps`: `created_at` is `signed_application`; `published_at` is `application`; both have `trusted: false`
- `independent_timestamp`: `null`, or a `flowtroupe-rfc3161-v1` token record when `timestamping.tsa_urls` obtained a token for this checkpoint. The directory backend stores the token. It does not contact a TSA. `anchoring.backend: rfc3161_tsa` remains unimplemented: a TSA signs a digest and stores nothing

The directory must live outside the database rollback domain. This backend is **not** write-once storage. A host administrator who can write the directory can still delete files.

Publish refuses to overwrite an existing checkpoint id, refuses a symlink directory, refuses a checkpoint behind an already published head, and refuses a conflicting hash at the same `head_seq`. Verification checks every published directory record, not only the newest one. A later checkpoint cannot hide an earlier anchored head.

## Defined, not implemented

These backend names are accepted in config so operators can see the intended interface. Selecting one fails closed. This release does **not** implement them:

- `s3_object_lock`
- `gcs_retention`
- `azure_immutable_blob`
- `rfc3161_tsa`

## Verify results

`flowtroupe verify` JSON includes a stable `code`:

| Code | Meaning |
| --- | --- |
| `ok` | Chain, signatures, and any supplied or configured anchor match |
| `truncation` | Local evidence that the tail was cut (`sqlite_sequence` ahead of `max(seq)`, or an in-database checkpoint ahead of the current head) |
| `rollback` | The ledger is behind an external or anchored checkpoint |
| `modification` | Event hashes, payloads, or signatures do not match |
| `checkpoint_signer` | Checkpoint signer identity or key history does not match |
| `checkpoint_mismatch` | Checkpoint head hash does not match the event at `head_seq` |
| `anchor_missing` | `anchoring.required` is set and no published checkpoint is available |
| `signature_failure` | An event or checkpoint signature failed |

`--checkpoint-file` remains supported. A ledger behind that file is `rollback`.

When `anchoring.required` is true, `execute_action` and other protected writes fail closed if the anchored-checkpoint invariant is violated. The first `create_checkpoint` remains allowed when the only failure is that no checkpoint has been published yet, so an operator can bootstrap the first anchor. After a published checkpoint exists, drafts, grants, and other mutating writes halt on rollback, mismatch, or a missing required anchor. Coverage lists, forensic provenance queries, approvals, and dry-run also halt on those failures, including when `fail_closed_on_tamper` is false.

## Timestamps

1. **Application** — exporter or publish clocks. Not trusted.
2. **Signed application** — a signer asserted the time inside a signed payload.
3. **Independent** — the `genTime` of an RFC 3161 token that verifies against a TSA certificate the auditor trusts. The token is optional. Revocation of that certificate is checked only when the auditor asks. A pinned trust anchor is not required to have a CRL; a supplied CRL that lists that anchor as revoked still rejects the token. See [`audit-package-v1.md`](audit-package-v1.md).

Reports must not label an application or signed application timestamp as trusted. An attached token counts only after offline verification.
