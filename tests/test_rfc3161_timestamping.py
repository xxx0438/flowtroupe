# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""RFC 3161 trusted timestamps. The local TSA never leaves the process."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import io
import json
import logging
import os
import subprocess
import sys
import urllib.error
from pathlib import Path
from typing import Any, Dict

import pytest
from click.testing import CliRunner

from flowtroupe.anchoring import DirectoryAnchorBackend
from flowtroupe.audit_package import export_audit_package
from flowtroupe.cli import main as cli_main
from flowtroupe.config import FlowTroupeConfig
from flowtroupe.errors import TimestampUnavailableError
from flowtroupe.ledger import RunLedger
from flowtroupe.timestamping import TimestampClient, attach_timestamping_from_config
from flowtroupe_verify import (
    TimestampError,
    checkpoint_timestamp_digest,
    load_trust_anchors,
    main as verify_main,
    verify_package,
    verify_timestamp_token,
)
from tests.helpers import approve, draft, seeded_ledger
from tests.tsa_helpers import GEN_TIME, TIME_STAMPING, LocalTSA, issue, make_token, rsa_key, wrap_reply

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "tools" / "flowtroupe_audit_verify.py"
FIXTURE = ROOT / "tests" / "fixtures" / "rfc3161"
DIGEST = "sha256:" + hashlib.sha256(b"fictional checkpoint").hexdigest()


def _chain() -> tuple[Any, Any, Any]:
    root = issue("Fictional Root", ca=True, key_usage={"key_cert_sign": True, "crl_sign": True})
    intermediate = issue(
        "Fictional Intermediate",
        root,
        ca=True,
        path_length=0,
        key_usage={"key_cert_sign": True, "crl_sign": True},
    )
    tsa = issue("Fictional TSA", intermediate, ca=False, eku=[TIME_STAMPING])
    return root, intermediate, tsa


def _write_ca(path: Path, *certs: Any) -> Path:
    path.write_bytes(b"".join(cert.pem for cert in certs))
    return path


def _client(tsa: LocalTSA, ca_file: Path, *, required: bool = False) -> TimestampClient:
    return TimestampClient(
        tsa_urls=["https://tsa.example.invalid/stamp"],
        ca_file=str(ca_file),
        required=required,
        urlopen=tsa,
    )


def _stamp_ledger(tmp_path: Path, *, required: bool = True) -> tuple[RunLedger, Dict[str, Any], Path, Any]:
    root, intermediate, tsa = _chain()
    ca_file = _write_ca(tmp_path / "tsa-ca.pem", root)
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "ledger.db"))
    action = draft(ledger, task_id, keys, content={"subject": "fictional"})
    approve(ledger, action.action_id, keys)
    ledger.timestamp_client = _client(LocalTSA(tsa, embed=[tsa, intermediate]), ca_file, required=required)
    return ledger, keys, ca_file, root


def test_valid_token_reports_gen_time_and_accepts_rsa() -> None:
    root, intermediate, tsa = _chain()
    facts = verify_timestamp_token(
        make_token(DIGEST, tsa, embed=[tsa, intermediate], accuracy={"seconds": 1}),
        DIGEST,
        [root.cert],
    )
    assert facts["gen_time"] == "2027-01-01T12:00:00Z"
    assert facts["accuracy_seconds"] == 1
    assert facts["tsa"] == "CN=Fictional TSA"
    rsa_tsa = issue("Fictional RSA TSA", root, ca=False, eku=[TIME_STAMPING], key=rsa_key())
    assert verify_timestamp_token(make_token(DIGEST, rsa_tsa, embed=[rsa_tsa]), DIGEST, [root.cert])["tsa"] == (
        "CN=Fictional RSA TSA"
    )
    assert verify_timestamp_token(
        make_token(DIGEST, rsa_tsa, embed=[rsa_tsa], pss=True), DIGEST, [root.cert]
    )["gen_time"] == facts["gen_time"]
    assert verify_timestamp_token(
        make_token(DIGEST, tsa, embed=[tsa, intermediate], signer_id_by_key=True, certificate_ids=("v1",)),
        DIGEST,
        [root.cert],
    )["policy"] == "1.3.6.1.4.1.99999.1"


def test_tampered_token_wrong_imprint_and_untrusted_chain_are_rejected() -> None:
    root, intermediate, tsa = _chain()
    token = make_token(DIGEST, tsa, embed=[tsa, intermediate])
    damaged = bytearray(token)
    damaged[-1] ^= 0x01
    with pytest.raises(TimestampError) as tampered:
        verify_timestamp_token(bytes(damaged), DIGEST, [root.cert])
    assert tampered.value.code == "timestamp_invalid"
    with pytest.raises(TimestampError) as mismatch:
        verify_timestamp_token(token, "sha256:" + ("00" * 32), [root.cert])
    assert mismatch.value.code == "timestamp_mismatch"
    other = issue("Other Root", ca=True)
    with pytest.raises(TimestampError) as untrusted:
        verify_timestamp_token(token, DIGEST, [other.cert])
    assert untrusted.value.code == "timestamp_untrusted"


def test_decoy_certificate_sha1_and_nonce_are_rejected() -> None:
    root, _intermediate, tsa = _chain()
    attacker = issue("Attacker TSA", root, ca=False, eku=[TIME_STAMPING])
    decoy = make_token(
        DIGEST,
        attacker,
        embed=[tsa, root],
        certificate_id_names=tsa,
        signer_id_names=tsa,
    )
    with pytest.raises(TimestampError) as caught:
        verify_timestamp_token(decoy, DIGEST, [root.cert])
    assert caught.value.code == "timestamp_invalid"
    with pytest.raises(TimestampError, match="SHA-256"):
        verify_timestamp_token(make_token(DIGEST, tsa, embed=[tsa], digest_name="sha1"), DIGEST, [root.cert])
    with pytest.raises(TimestampError, match="nonce"):
        verify_timestamp_token(make_token(DIGEST, tsa, embed=[tsa], nonce=7), DIGEST, [root.cert], nonce=8)
    with pytest.raises(TimestampError, match="larger"):
        verify_timestamp_token(b"\x30" + (b"\x00" * (64 * 1024)), DIGEST, [root.cert])


def test_legacy_package_without_token_still_verifies(tmp_path: Path) -> None:
    package = tmp_path / "legacy"
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "legacy.db"))
    with ledger:
        action = draft(ledger, task_id, keys)
        approve(ledger, action.action_id, keys)
        ledger.create_checkpoint(actor=keys["human_alex"])
        export_audit_package(ledger, package)
    report = verify_package(package)
    assert report["ok"] is True, report
    assert report["timestamps"]["status"] == "no_trusted_timestamp"
    assert report["timestamps"]["trusted_time"] is False
    assert "No trusted timestamp" in report["timestamps"]["independent"]
    required = verify_package(package, require_timestamp=True)
    assert required["ok"] is False
    assert required["code"] == "timestamp_missing"


def test_checkpoint_and_package_tokens_verify_offline(tmp_path: Path) -> None:
    ledger, keys, ca_file, _root = _stamp_ledger(tmp_path)
    package = tmp_path / "stamped"
    anchors = tmp_path / "anchors"
    with ledger:
        ledger.attach_anchor_backend(DirectoryAnchorBackend(anchors))
        checkpoint = ledger.create_checkpoint(actor=keys["human_alex"])
        record = ledger.checkpoint_record(checkpoint)
        assert record["independent_timestamp"]["subject"] == "checkpoint"
        assert record["independent_timestamp"]["digest"] == checkpoint_timestamp_digest(record)
        export_audit_package(ledger, package)
        live = ledger.verify_chain_report()
    assert live["ok"] is True, live
    assert live["timestamps"]["status"] == "verified"
    assert live["timestamps"]["trusted_time"] is True
    unchecked = verify_package(package)
    assert unchecked["ok"] is True, unchecked
    assert unchecked["timestamps"]["status"] == "not_verified"
    anchors_loaded = load_trust_anchors(ca_file)
    verified = verify_package(package, trust_anchors=anchors_loaded, require_timestamp=True)
    assert verified["ok"] is True, verified
    assert verified["timestamps"]["status"] == "verified"
    assert verified["timestamps"]["attested_event_count"] == verified["event_count"]
    assert "2027-01-01T12:00:00Z" in verified["timestamps"]["independent"]
    anchor = json.loads(next(anchors.glob("*.anchor.json")).read_text(encoding="utf-8"))
    assert anchor["independent_timestamp"]["digest"] == record["independent_timestamp"]["digest"]
    anchored = verify_package(
        package,
        anchor_checkpoint={
            **anchor["checkpoint"],
            "independent_timestamp": anchor["independent_timestamp"],
        },
        trust_anchors=anchors_loaded,
        require_timestamp=True,
    )
    assert anchored["ok"] is True, anchored
    manifest = json.loads((package / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["independent_timestamp"]["subject"] == "audit_package"
    assert manifest["independent_timestamp"]["digest"] == manifest["package_sha256"]


def test_tampered_package_token_and_stripped_token(tmp_path: Path) -> None:
    ledger, keys, ca_file, _root = _stamp_ledger(tmp_path)
    package = tmp_path / "pkg"
    with ledger:
        ledger.create_checkpoint(actor=keys["human_alex"])
        export_audit_package(ledger, package)
    anchors = load_trust_anchors(ca_file)
    manifest_path = package / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw = bytearray(base64.b64decode(manifest["independent_timestamp"]["token"]))
    raw[-1] ^= 0x01
    manifest["independent_timestamp"]["token"] = base64.b64encode(bytes(raw)).decode("ascii")
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    tampered = verify_package(package, trust_anchors=anchors)
    assert tampered["ok"] is False
    assert tampered["code"] == "timestamp_invalid"

    strip_dir = tmp_path / "strip"
    strip_dir.mkdir()
    ledger2, keys2, ca_file2, _root2 = _stamp_ledger(strip_dir)
    stripped = tmp_path / "stripped"
    with ledger2:
        ledger2.create_checkpoint(actor=keys2["human_alex"])
        export_audit_package(ledger2, stripped)
    checkpoints = json.loads((stripped / "checkpoints.json").read_text(encoding="utf-8"))
    checkpoints["checkpoints"][0].pop("independent_timestamp")
    (stripped / "checkpoints.json").write_text(json.dumps(checkpoints, indent=2) + "\n", encoding="utf-8")
    body = json.loads((stripped / "manifest.json").read_text(encoding="utf-8"))
    body.pop("independent_timestamp")
    (stripped / "manifest.json").write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
    # File hashes no longer match, so a naive strip fails closed on the manifest.
    stripped_report = verify_package(stripped, trust_anchors=load_trust_anchors(ca_file2))
    assert stripped_report["ok"] is False
    assert stripped_report["code"] == "manifest_mismatch"

    # An unsigned manifest can be rewritten after every token is stripped.
    # That downgrade verifies as no_trusted_timestamp. --require-timestamp
    # rejects it. --require-signed-manifest rejects it when the export was signed.
    from flowtroupe_verify import canonical_json_bytes, sha256_bytes, sha256_file

    body = json.loads((stripped / "manifest.json").read_text(encoding="utf-8"))
    files = {}
    for name in body["files"]:
        path = stripped / name
        files[name] = {"sha256": sha256_file(path), "bytes": path.stat().st_size}
    body["files"] = files
    body["package_sha256"] = sha256_bytes(
        canonical_json_bytes({name: meta["sha256"] for name, meta in files.items()})
    )
    (stripped / "manifest.json").write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
    downgraded = verify_package(stripped, trust_anchors=load_trust_anchors(ca_file2))
    assert downgraded["ok"] is True, downgraded
    assert downgraded["timestamps"]["status"] == "no_trusted_timestamp"
    required = verify_package(
        stripped, trust_anchors=load_trust_anchors(ca_file2), require_timestamp=True
    )
    assert required["ok"] is False
    assert required["code"] == "timestamp_missing"


def test_required_mode_fails_closed_and_optional_mode_warns(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    root, _intermediate, tsa = _chain()
    ca_file = _write_ca(tmp_path / "ca.pem", root)

    def down(_request: Any, timeout: float) -> Any:
        raise OSError("tsa unreachable")

    ledger, _task_id, keys = seeded_ledger(db=str(tmp_path / "required.db"))
    with ledger:
        ledger.timestamp_client = TimestampClient(
            tsa_urls=["https://tsa.example.invalid/secret-path?key=do-not-log"],
            ca_file=str(ca_file),
            required=True,
            urlopen=down,
        )
        with pytest.raises(TimestampUnavailableError, match="fail-closed"):
            ledger.create_checkpoint(actor=keys["human_alex"])
        assert ledger.list_checkpoints() == []
        package = tmp_path / "required-pkg"
        with pytest.raises(TimestampUnavailableError):
            export_audit_package(ledger, package)
        assert not (package / "manifest.json").exists()

    optional, _task, optional_keys = seeded_ledger(db=str(tmp_path / "optional.db"))
    with optional:
        optional.timestamp_client = TimestampClient(
            tsa_urls=["https://tsa.example.invalid/secret-path?key=do-not-log"],
            ca_file=str(ca_file),
            required=False,
            urlopen=down,
        )
        with caplog.at_level(logging.WARNING, logger="flowtroupe.timestamping"):
            checkpoint = optional.create_checkpoint(actor=optional_keys["human_alex"])
        assert optional.checkpoint_record(checkpoint)["independent_timestamp"] is None
        assert "WARNING: no trusted timestamp" in caplog.text
        assert "do-not-log" not in caplog.text
        assert "secret-path" not in caplog.text
        assert "tsa.example.invalid" in caplog.text
    # A working local TSA still succeeds after the optional miss.
    working, _task2, working_keys = seeded_ledger(db=str(tmp_path / "working.db"))
    with working:
        working.timestamp_client = _client(
            LocalTSA(tsa, embed=[tsa, _intermediate, root]), ca_file, required=True
        )
        stamped = working.create_checkpoint(actor=working_keys["human_alex"])
        assert working.checkpoint_record(stamped)["independent_timestamp"]["token"]


def test_config_rejects_credentials_and_requires_trust_file() -> None:
    with pytest.raises(ValueError, match="ca_file"):
        FlowTroupeConfig.from_mapping({"timestamping": {"tsa_urls": ["https://tsa.example.invalid"]}})
    with pytest.raises(ValueError, match="credentials"):
        FlowTroupeConfig.from_mapping(
            {
                "timestamping": {
                    "tsa_urls": ["https://user:pass@tsa.example.invalid"],
                    "ca_file": "ca.pem",
                }
            }
        )
    with pytest.raises(ValueError, match="tsa_urls"):
        FlowTroupeConfig.from_mapping({"timestamping": {"required": True}})
    cfg = FlowTroupeConfig.from_mapping({})
    assert cfg.timestamping.tsa_urls == []
    assert cfg.timestamping.required is False


def test_cli_and_reference_verifier_check_tokens(tmp_path: Path) -> None:
    ledger, keys, ca_file, _root = _stamp_ledger(tmp_path)
    package = tmp_path / "cli-pkg"
    with ledger:
        ledger.create_checkpoint(actor=keys["human_alex"])
        export_audit_package(ledger, package)
    runner = CliRunner()
    missing = runner.invoke(cli_main, ["audit", "verify", str(package), "--require-timestamp"])
    assert missing.exit_code != 0
    checked = runner.invoke(
        cli_main,
        ["audit", "verify", str(package), "--tsa-ca", str(ca_file), "--require-timestamp", "--json"],
    )
    assert checked.exit_code == 0, checked.output
    assert "Trusted timestamp" in checked.output
    proc = subprocess.run(
        [
            sys.executable,
            str(REFERENCE),
            str(package),
            "--tsa-ca",
            str(ca_file),
            "--require-timestamp",
        ],
        check=False,
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert verify_main([str(package), "--tsa-ca", str(ca_file), "--require-timestamp"]) == 0
    other = _write_ca(tmp_path / "other.pem", issue("Unrelated Root", ca=True))
    rejected = runner.invoke(cli_main, ["audit", "verify", str(package), "--tsa-ca", str(other)])
    assert rejected.exit_code != 0
    assert "timestamp_untrusted" in rejected.output


def test_recorded_digicert_token_verifies_offline() -> None:
    """A real DigiCert token recorded earlier. This test does not use the network."""
    recorded = json.loads((FIXTURE / "digicert-recorded.json").read_text(encoding="utf-8"))
    anchors = load_trust_anchors(FIXTURE / "digicert-trusted-root-g4.pem")
    checkpoint = verify_timestamp_token(
        base64.b64decode(recorded["checkpoint_token"]["token"]),
        recorded["checkpoint_digest"],
        anchors,
    )
    package = verify_timestamp_token(
        base64.b64decode(recorded["package_token"]["token"]),
        recorded["package_digest"],
        anchors,
    )
    assert checkpoint["gen_time"].endswith("Z")
    assert "DigiCert" in checkpoint["tsa"]
    assert package["gen_time"].endswith("Z")
    with pytest.raises(TimestampError) as mismatch:
        verify_timestamp_token(
            base64.b64decode(recorded["checkpoint_token"]["token"]),
            recorded["package_digest"],
            anchors,
        )
    assert mismatch.value.code == "timestamp_mismatch"


def test_checkpoint_timestamp_table_is_append_only(tmp_path: Path) -> None:
    ledger, keys, _ca_file, _root = _stamp_ledger(tmp_path)
    with ledger:
        checkpoint = ledger.create_checkpoint(actor=keys["human_alex"])
        with pytest.raises(Exception, match="append-only"):
            ledger.storage.conn.execute(
                "UPDATE checkpoint_timestamps SET record_json = '{}' WHERE checkpoint_id = ?",
                (checkpoint.checkpoint_id,),
            )
        with pytest.raises(Exception, match="append-only"):
            ledger.storage.conn.execute(
                "DELETE FROM checkpoint_timestamps WHERE checkpoint_id = ?",
                (checkpoint.checkpoint_id,),
            )


def test_expired_tsa_certificate_is_untrusted() -> None:
    root = issue("Fictional Root", ca=True)
    expired = issue(
        "Expired TSA",
        root,
        ca=False,
        eku=[TIME_STAMPING],
        not_before=GEN_TIME - dt.timedelta(days=10),
        not_after=GEN_TIME - dt.timedelta(days=1),
    )
    with pytest.raises(TimestampError) as caught:
        verify_timestamp_token(make_token(DIGEST, expired, embed=[expired]), DIGEST, [root.cert])
    assert caught.value.code == "timestamp_untrusted"


def test_postgres_checkpoint_timestamp_roundtrip(tmp_path: Path) -> None:
    dsn = os.environ.get("FLOWTROUPE_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("FLOWTROUPE_TEST_POSTGRES_DSN is not set")
    import uuid

    import psycopg

    from flowtroupe.auth import SigningKey
    from flowtroupe.models import PrincipalKind

    schema = "ft_tsa_" + uuid.uuid4().hex[:8]
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    scoped = dsn + ("&" if "?" in dsn else "?") + f"options=-csearch_path%3D{schema}"
    root, intermediate, tsa = _chain()
    ca_file = _write_ca(tmp_path / "pg-ca.pem", root)
    package = tmp_path / "pg-pkg"
    human = SigningKey.generate("human_tsa")
    with RunLedger(scoped) as ledger:
        ledger.register_principal(
            principal_id="human_tsa", name="TSA human", kind=PrincipalKind.HUMAN, actor=human
        )
        ledger.timestamp_client = _client(
            LocalTSA(tsa, embed=[tsa, intermediate]), ca_file, required=True
        )
        checkpoint = ledger.create_checkpoint(actor=human)
        record = ledger.checkpoint_record(checkpoint)
        assert record["independent_timestamp"]["subject"] == "checkpoint"
        export_audit_package(ledger, package)
        report = ledger.verify_chain_report()
    assert report["ok"] is True, report
    verified = verify_package(
        package, trust_anchors=load_trust_anchors(ca_file), require_timestamp=True
    )
    assert verified["ok"] is True, verified
    with psycopg.connect(scoped, autocommit=True) as conn:
        with pytest.raises(psycopg.errors.RaiseException):
            conn.execute("DELETE FROM checkpoint_timestamps")


def test_client_rejects_bad_trust_file_oversize_refusal_and_transport_errors(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    root, intermediate, tsa = _chain()
    ca_file = _write_ca(tmp_path / "ca.pem", root)
    missing = TimestampClient(
        tsa_urls=["https://tsa.example.invalid/stamp"],
        ca_file=str(tmp_path / "missing.pem"),
        required=True,
        urlopen=LocalTSA(tsa, embed=[tsa, intermediate]),
    )
    with pytest.raises(TimestampUnavailableError, match="fail-closed"):
        missing.stamp("checkpoint", DIGEST)

    def oversized(_request: Any, timeout: float) -> Any:
        return io.BytesIO(b"\x30" + b"\x00" * (70 * 1024))

    def refused(request: Any, timeout: float) -> Any:
        token = LocalTSA(tsa, embed=[tsa, intermediate]).reply(request.data)
        from asn1crypto import tsp

        parsed = tsp.TimeStampResp.load(token)
        return io.BytesIO(wrap_reply(parsed["time_stamp_token"].dump(), status="rejection"))

    def http_error(_request: Any, timeout: float) -> Any:
        raise urllib.error.HTTPError(
            "https://tsa.example.invalid/stamp", 503, "unavailable", hdrs=None, fp=None
        )

    def url_error(_request: Any, timeout: float) -> Any:
        raise urllib.error.URLError("name resolution failed")

    def timed_out(_request: Any, timeout: float) -> Any:
        raise TimeoutError()

    for opener, needle in (
        (oversized, "too large"),
        (refused, "refused"),
        (http_error, "HTTP 503"),
        (url_error, "name resolution failed"),
        (timed_out, "timed out"),
    ):
        client = TimestampClient(
            tsa_urls=["https://tsa.example.invalid/secret?key=do-not-log"],
            ca_file=str(ca_file),
            required=False,
            urlopen=opener,
        )
        with caplog.at_level(logging.WARNING, logger="flowtroupe.timestamping"):
            assert client.stamp("audit_package", DIGEST) is None
        assert needle in caplog.text
        assert "do-not-log" not in caplog.text
        caplog.clear()

    ledger, _task_id, _keys = seeded_ledger(db=str(tmp_path / "attach.db"))
    with ledger:
        attach_timestamping_from_config(ledger, FlowTroupeConfig.from_mapping({}))
        assert ledger.timestamp_client is None
        attach_timestamping_from_config(
            ledger,
            FlowTroupeConfig.from_mapping(
                {"timestamping": {"tsa_urls": ["https://tsa.example.invalid/stamp"], "ca_file": str(ca_file)}}
            ),
        )
        assert ledger.timestamp_client is not None
        assert ledger.timestamp_client.required is False
