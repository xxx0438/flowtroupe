# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Optional Merkle event-batch timestamps, the auditor profile, and anchor CRL checks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from flowtroupe.audit_package import export_audit_package
from flowtroupe.cli import main as cli_main
from flowtroupe.config import FlowTroupeConfig
from flowtroupe.errors import TimestampUnavailableError
from flowtroupe.timestamping import TimestampClient
from flowtroupe_verify import (
    load_crls,
    load_trust_anchors,
    main as verify_main,
    merkle_root_and_proofs,
    merkle_root_from_proof,
    verify_package,
    verify_timestamp_token,
)
from tests.helpers import approve, draft, seeded_ledger
from tests.test_revocation_and_manifest import _chain, _crl, _path_crls, _write_crl
from tests.tsa_helpers import GEN_TIME, LocalTSA, issue
from tests.test_revocation_and_manifest import DIGEST, _token


def test_inclusion_proof_rejects_a_changed_leaf() -> None:
    hashes = ["sha256:" + f"{index:064x}" for index in range(1, 5)]
    root, proofs = merkle_root_and_proofs(hashes)
    assert merkle_root_from_proof(hashes[2], proofs[2]) == root
    changed = "sha256:" + ("f" * 64)
    assert merkle_root_from_proof(changed, proofs[2]) != root


def _batched_ledger(tmp_path: Path, *, required: bool = True) -> tuple[Any, Path, Path, Any]:
    root, intermediate, tsa = _chain()
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(root.pem)
    crl_path = _write_crl(tmp_path / "tsa.crl", *_path_crls(root, intermediate))
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "ledger.db"))
    action = draft(ledger, task_id, keys, content={"subject": "fictional"})
    approve(ledger, action.action_id, keys)
    ledger._test_task_id = task_id
    ledger.timestamp_client = TimestampClient(
        tsa_urls=["https://tsa.example.invalid/stamp"],
        ca_file=str(ca_file),
        crl_file=str(crl_path),
        event_batches=True,
        required=required,
        urlopen=LocalTSA(tsa, embed=[tsa, intermediate]),
    )
    return ledger, ca_file, crl_path, keys


def test_event_batch_export_verifies_each_event(tmp_path: Path) -> None:
    ledger, ca_file, crl_path, keys = _batched_ledger(tmp_path)
    package = tmp_path / "package"
    with ledger:
        ledger.create_checkpoint(actor=keys["human_alex"])
        draft(ledger, ledger._test_task_id, keys, content={"subject": "later"})
        export_audit_package(ledger, package)
        batches = ledger.storage.list_event_batches()
    assert batches
    assert (package / "event_batches.json").is_file()
    report = verify_package(
        package,
        trust_anchors=load_trust_anchors(ca_file),
        crls=load_crls([crl_path]),
        require_timestamp=True,
        require_revocation_check=True,
        require_event_timestamps=True,
    )
    assert report["ok"] is True, report
    events = (package / "events.jsonl").read_text(encoding="utf-8").strip().splitlines()
    covered = json.loads((package / "event_batches.json").read_text(encoding="utf-8"))
    seqs = [leaf["seq"] for batch in covered["batches"] for leaf in batch["leaves"]]
    assert seqs == list(range(1, len(events) + 1))


def test_tampered_inclusion_proof_fails(tmp_path: Path) -> None:
    ledger, ca_file, _crl_path, keys = _batched_ledger(tmp_path)
    package = tmp_path / "package"
    with ledger:
        ledger.create_checkpoint(actor=keys["human_alex"])
        export_audit_package(ledger, package)
    body = json.loads((package / "event_batches.json").read_text(encoding="utf-8"))
    proof = body["batches"][0]["proofs"]["1"]
    if proof:
        proof[0]["hash"] = "sha256:" + ("0" * 64)
    else:
        body["batches"][0]["leaves"][0]["event_hash"] = "sha256:" + ("0" * 64)
    (package / "event_batches.json").write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
    report = verify_package(package, trust_anchors=load_trust_anchors(ca_file), require_event_timestamps=True)
    assert report["ok"] is False
    assert report["code"] in {"manifest_mismatch", "event_timestamp_invalid"}


def test_require_event_timestamps_fails_without_batches(tmp_path: Path) -> None:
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
    assert report["ok"] is False
    assert report["code"] == "event_timestamp_missing"


def test_required_event_batch_fails_closed(tmp_path: Path) -> None:
    ledger, _ca, _crl, keys = _batched_ledger(tmp_path, required=True)

    class Broken(LocalTSA):
        def __call__(self, request: Any, timeout: float = 10) -> Any:
            raise TimeoutError("tsa down")

    ledger.timestamp_client._urlopen = Broken(issue("Unused TSA"))
    with ledger:
        with pytest.raises(TimestampUnavailableError):
            ledger.create_checkpoint(actor=keys["human_alex"])
        assert ledger.list_checkpoints() == []


def test_strict_profile_requires_the_auditor_inputs(tmp_path: Path) -> None:
    package = tmp_path / "package"
    package.mkdir()
    with pytest.raises(SystemExit) as caught:
        verify_main([str(package), "--strict"])
    assert caught.value.code == 2
    runner = CliRunner()
    missing = runner.invoke(cli_main, ["audit", "verify", str(package), "--profile", "auditor"])
    assert missing.exit_code != 0


def test_export_warns_when_unsigned_or_without_crl(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "ledger.db"))
    action = draft(ledger, task_id, keys, content={"subject": "fictional"})
    approve(ledger, action.action_id, keys)
    package = tmp_path / "package"
    with ledger:
        export_audit_package(ledger, package, compliance_warnings=True)
    runner = CliRunner()
    # The library warning is also emitted by the CLI path below.
    db = tmp_path / "cli.db"
    with seeded_ledger(db=str(db))[0] as cli_ledger:
        pass
    result = runner.invoke(
        cli_main,
        ["--db", str(tmp_path / "ledger.db"), "audit", "export", "--out", str(tmp_path / "cli-package")],
    )
    assert result.exit_code == 0, result.output
    assert "manifest is unsigned" in result.output
    assert "no TSA CRL is configured" in result.output
    cfg = FlowTroupeConfig.from_mapping(
        {
            "timestamping": {
                "tsa_urls": ["https://tsa.example.invalid/stamp"],
                "ca_file": "ca.pem",
                "crl_file": "tsa.crl",
                "event_batches": True,
            },
            "audit_package": {
                "manifest_signing_key_file": "manifest.pem",
                "compliance_warnings": True,
            },
        }
    )
    assert cfg.timestamping.event_batches is True
    assert cfg.audit_package.compliance_warnings is True


def test_supplied_crl_can_revoke_a_pinned_trust_anchor() -> None:
    root, intermediate, tsa = _chain()
    token = _token(tsa, intermediate)
    revoked_root = _crl(root, (root.cert,), revoked_at=GEN_TIME)
    with pytest.raises(Exception) as caught:
        verify_timestamp_token(
            token,
            DIGEST,
            [root.cert],
            crls=[_crl(intermediate), revoked_root],
        )
    assert getattr(caught.value, "code", "") == "timestamp_revoked"
    # Without a CRL that lists the anchor, the pinned root is not revocation-checked.
    facts = verify_timestamp_token(token, DIGEST, [root.cert], crls=_path_crls(root, intermediate))
    assert facts["revocation"] == "good"
