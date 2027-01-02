# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Optional per-event RFC 3161 tokens and required trust-anchor CRLs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from flowtroupe.audit_package import export_audit_package
from flowtroupe.config import FlowTroupeConfig
from flowtroupe.errors import TimestampUnavailableError
from flowtroupe.timestamping import TimestampClient
from flowtroupe_verify import load_crls, load_trust_anchors, verify_package
from tests.helpers import approve, draft, seeded_ledger
from tests.test_revocation_and_manifest import _chain, _crl, _path_crls, _write_crl
from tests.tsa_helpers import GEN_TIME, LocalTSA


def _client(ca_file: Path, tsa: Any, intermediate: Any, **kwargs: Any) -> TimestampClient:
    return TimestampClient(
        tsa_urls=["https://tsa.example.invalid/stamp"],
        ca_file=str(ca_file),
        per_event=True,
        urlopen=LocalTSA(tsa, embed=[tsa, intermediate]),
        **kwargs,
    )


def test_per_event_tokens_cover_every_exported_event(tmp_path: Path) -> None:
    root, intermediate, tsa = _chain()
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(root.pem)
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "ledger.db"))
    package = tmp_path / "package"
    with ledger:
        ledger.timestamp_client = _client(ca_file, tsa, intermediate, required=True)
        action = draft(ledger, task_id, keys, content={"subject": "fictional"})
        approve(ledger, action.action_id, keys)
        export_audit_package(ledger, package)
        stored = ledger.storage.list_event_timestamps()
    events = (package / "events.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(stored) == len(events)
    report = verify_package(
        package,
        trust_anchors=load_trust_anchors(ca_file),
        require_event_timestamps=True,
    )
    assert report["ok"] is True, report
    body = json.loads((package / "event_timestamps.json").read_text(encoding="utf-8"))
    assert [item["seq"] for item in body["events"]] == list(range(1, len(events) + 1))


def test_tampered_per_event_token_fails(tmp_path: Path) -> None:
    root, intermediate, tsa = _chain()
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(root.pem)
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "ledger.db"))
    package = tmp_path / "package"
    with ledger:
        ledger.timestamp_client = _client(ca_file, tsa, intermediate, required=True)
        action = draft(ledger, task_id, keys, content={"subject": "fictional"})
        approve(ledger, action.action_id, keys)
        export_audit_package(ledger, package)
    body = json.loads((package / "event_timestamps.json").read_text(encoding="utf-8"))
    body["events"][0]["event_hash"] = "sha256:" + ("0" * 64)
    (package / "event_timestamps.json").write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
    report = verify_package(
        package,
        trust_anchors=load_trust_anchors(ca_file),
        require_event_timestamps=True,
    )
    assert report["ok"] is False
    assert report["code"] in {"manifest_mismatch", "event_timestamp_invalid", "timestamp_mismatch"}


def test_required_per_event_failure_rolls_back(tmp_path: Path) -> None:
    root, intermediate, tsa = _chain()
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(root.pem)
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "ledger.db"))

    class Broken(LocalTSA):
        def __call__(self, request: Any, timeout: float = 10) -> Any:
            raise TimeoutError("tsa down")

    with ledger:
        before = len(ledger.list_events())
        ledger.timestamp_client = TimestampClient(
            tsa_urls=["https://tsa.example.invalid/stamp"],
            ca_file=str(ca_file),
            per_event=True,
            required=True,
            urlopen=Broken(tsa, embed=[tsa, intermediate]),
        )
        with pytest.raises(TimestampUnavailableError):
            draft(ledger, task_id, keys, content={"subject": "fictional"})
        assert len(ledger.list_events()) == before


def test_merkle_proof_still_satisfies_require_event_timestamps(tmp_path: Path) -> None:
    root, intermediate, tsa = _chain()
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(root.pem)
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "ledger.db"))
    action = draft(ledger, task_id, keys, content={"subject": "fictional"})
    approve(ledger, action.action_id, keys)
    package = tmp_path / "package"
    with ledger:
        ledger.timestamp_client = TimestampClient(
            tsa_urls=["https://tsa.example.invalid/stamp"],
            ca_file=str(ca_file),
            event_batches=True,
            required=True,
            urlopen=LocalTSA(tsa, embed=[tsa, intermediate]),
        )
        ledger.create_checkpoint(actor=keys["human_alex"])
        export_audit_package(ledger, package)
    report = verify_package(
        package,
        trust_anchors=load_trust_anchors(ca_file),
        require_event_timestamps=True,
    )
    assert report["ok"] is True, report
    assert not (package / "event_timestamps.json").exists()


def test_require_anchor_crl_fails_when_anchor_crl_is_absent(tmp_path: Path) -> None:
    root, intermediate, tsa = _chain()
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(root.pem)
    leaf_only = _write_crl(tmp_path / "leaf.crl", _crl(intermediate))
    both = _write_crl(tmp_path / "both.crl", *_path_crls(root, intermediate), _crl(root))
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "ledger.db"))
    package = tmp_path / "package"
    with ledger:
        ledger.timestamp_client = _client(ca_file, tsa, intermediate, required=True)
        action = draft(ledger, task_id, keys, content={"subject": "fictional"})
        approve(ledger, action.action_id, keys)
        export_audit_package(ledger, package)
    missing = verify_package(
        package,
        trust_anchors=load_trust_anchors(ca_file),
        crls=load_crls([leaf_only]),
        require_anchor_crl=True,
    )
    assert missing["ok"] is False
    assert missing["code"] == "timestamp_revocation_unknown"
    present = verify_package(
        package,
        trust_anchors=load_trust_anchors(ca_file),
        crls=load_crls([both]),
        require_anchor_crl=True,
        require_event_timestamps=True,
    )
    assert present["ok"] is True, present
    revoked = verify_package(
        package,
        trust_anchors=load_trust_anchors(ca_file),
        crls=[_crl(intermediate), _crl(root), _crl(root, (root.cert,), revoked_at=GEN_TIME)],
        require_anchor_crl=True,
    )
    assert revoked["ok"] is False
    assert revoked["code"] == "timestamp_revoked"


def test_per_event_config_requires_tsa_urls() -> None:
    with pytest.raises(ValueError, match="per_event"):
        FlowTroupeConfig.from_mapping({"timestamping": {"per_event": True}})
    cfg = FlowTroupeConfig.from_mapping(
        {
            "timestamping": {
                "tsa_urls": ["https://tsa.example.invalid/stamp"],
                "ca_file": "ca.pem",
                "per_event": True,
            }
        }
    )
    assert cfg.timestamping.per_event is True
