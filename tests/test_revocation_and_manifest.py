# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""TSA revocation checks and optional Ed25519 manifest signatures."""

from __future__ import annotations

import datetime as dt
import json
import logging
from pathlib import Path
from typing import Any, Optional

import pytest
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509 import ocsp

from flowtroupe.audit_package import export_audit_package, resolve_manifest_signing_key_file
from flowtroupe.cli import main as cli_main
from flowtroupe.config import FlowTroupeConfig
from flowtroupe.timestamping import TimestampClient
from flowtroupe_verify import (
    TimestampError,
    canonical_json_bytes,
    load_crls,
    load_manifest_public_key,
    load_trust_anchors,
    main as verify_main,
    sha256_bytes,
    sha256_file,
    verify_package,
    verify_timestamp_token,
)
from tests.helpers import approve, draft, seeded_ledger
from tests.tsa_helpers import GEN_TIME, TIME_STAMPING, LocalTSA, issue, make_token

DIGEST = "sha256:" + __import__("hashlib").sha256(b"fictional checkpoint").hexdigest()


def _chain(*, crl_url: Optional[str] = None, ocsp_url: Optional[str] = None) -> tuple[Any, Any, Any]:
    root = issue("Fictional Root", ca=True, key_usage={"key_cert_sign": True, "crl_sign": True})
    intermediate = issue(
        "Fictional Intermediate",
        root,
        ca=True,
        path_length=0,
        key_usage={"key_cert_sign": True, "crl_sign": True},
    )
    tsa = issue(
        "Fictional TSA",
        intermediate,
        ca=False,
        eku=[TIME_STAMPING],
        crl_url=crl_url,
        ocsp_url=ocsp_url,
    )
    return root, intermediate, tsa


def _crl(
    issuer: Any,
    revoked: tuple[Any, ...] = (),
    *,
    revoked_at: dt.datetime = GEN_TIME - dt.timedelta(hours=1),
    next_update: Optional[dt.datetime] = None,
) -> x509.CertificateRevocationList:
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer.cert.subject)
        .last_update(now - dt.timedelta(hours=1))
        .next_update(next_update or (now + dt.timedelta(days=7)))
    )
    for cert in revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(cert.serial_number)
            .revocation_date(revoked_at)
            .build()
        )
    return builder.sign(issuer.key, hashes.SHA256())


def _write_crl(path: Path, *crls: x509.CertificateRevocationList) -> Path:
    path.write_bytes(b"".join(crl.public_bytes(serialization.Encoding.PEM) for crl in crls))
    return path


def _path_crls(root: Any, intermediate: Any, revoked: tuple[Any, ...] = ()) -> list[x509.CertificateRevocationList]:
    """CRLs for the TSA leaf and for the intermediate. The pinned root is not checked."""
    leaf_revoked = tuple(cert for cert in revoked if cert.issuer == intermediate.cert.subject)
    intermediate_revoked = tuple(cert for cert in revoked if cert.issuer == root.cert.subject)
    return [_crl(intermediate, leaf_revoked), _crl(root, intermediate_revoked)]


def _token(tsa: Any, intermediate: Any) -> bytes:
    return make_token(DIGEST, tsa, embed=[tsa, intermediate])


def test_good_crl_is_accepted_and_missing_check_is_not_silent() -> None:
    root, intermediate, tsa = _chain()
    token = _token(tsa, intermediate)
    unchecked = verify_timestamp_token(token, DIGEST, [root.cert])
    assert unchecked["revocation"] == "not_checked"
    checked = verify_timestamp_token(token, DIGEST, [root.cert], crls=_path_crls(root, intermediate))
    assert checked["revocation"] == "good"
    assert checked["gen_time"]


def test_revoked_tsa_certificate_fails_closed() -> None:
    root, intermediate, tsa = _chain()
    token = _token(tsa, intermediate)
    with pytest.raises(TimestampError) as caught:
        verify_timestamp_token(
            token, DIGEST, [root.cert], crls=_path_crls(root, intermediate, (tsa.cert,))
        )
    assert caught.value.code == "timestamp_revoked"


def test_revocation_after_gentime_does_not_invalidate_the_earlier_token() -> None:
    root, intermediate, tsa = _chain()
    token = _token(tsa, intermediate)
    crls = [
        _crl(intermediate, (tsa.cert,), revoked_at=GEN_TIME + dt.timedelta(hours=2)),
        _crl(root),
    ]
    facts = verify_timestamp_token(token, DIGEST, [root.cert], crls=crls)
    assert facts["revocation"] == "good"


def test_required_revocation_without_a_source_fails_closed() -> None:
    root, intermediate, tsa = _chain()
    token = _token(tsa, intermediate)
    with pytest.raises(TimestampError) as caught:
        verify_timestamp_token(token, DIGEST, [root.cert], require_revocation_check=True)
    assert caught.value.code == "timestamp_revocation_unknown"


def test_unrelated_or_stale_crl_is_unknown() -> None:
    root, intermediate, tsa = _chain()
    token = _token(tsa, intermediate)
    stranger = issue("Unrelated CA", ca=True, key_usage={"key_cert_sign": True, "crl_sign": True})
    with pytest.raises(TimestampError) as unrelated:
        verify_timestamp_token(token, DIGEST, [root.cert], crls=[_crl(stranger)])
    assert unrelated.value.code == "timestamp_revocation_unknown"
    now = dt.datetime.now(dt.timezone.utc)
    stale = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(intermediate.cert.subject)
        .last_update(now - dt.timedelta(days=3))
        .next_update(now - dt.timedelta(days=1))
        .sign(intermediate.key, hashes.SHA256())
    )
    with pytest.raises(TimestampError) as expired:
        verify_timestamp_token(
            token, DIGEST, [root.cert], crls=[stale, _crl(root)], require_revocation_check=True
        )
    assert expired.value.code == "timestamp_revocation_unknown"


def test_fetch_is_off_unless_requested_and_ocsp_good_or_revoked() -> None:
    root = issue("Fictional Root", ca=True, key_usage={"key_cert_sign": True, "crl_sign": True})
    intermediate = issue(
        "Fictional Intermediate",
        root,
        ca=True,
        path_length=0,
        key_usage={"key_cert_sign": True, "crl_sign": True},
        ocsp_url="https://ocsp.example.invalid/intermediate",
    )
    tsa = issue(
        "Fictional TSA",
        intermediate,
        ca=False,
        eku=[TIME_STAMPING],
        ocsp_url="https://ocsp.example.invalid/status",
    )
    token = _token(tsa, intermediate)
    calls = []

    def _ocsp_bytes(cert: Any, issuer: Any, status: Any, signer: Any) -> bytes:
        now = dt.datetime.now(dt.timezone.utc)
        revoked = status == ocsp.OCSPCertStatus.REVOKED
        response = (
            ocsp.OCSPResponseBuilder()
            .add_response(
                cert=cert,
                issuer=issuer.cert,
                algorithm=hashes.SHA256(),
                cert_status=status,
                this_update=now - dt.timedelta(minutes=1),
                next_update=now + dt.timedelta(hours=1),
                revocation_time=(GEN_TIME - dt.timedelta(days=1)) if revoked else None,
                revocation_reason=x509.ReasonFlags.key_compromise if revoked else None,
            )
            .responder_id(ocsp.OCSPResponderEncoding.HASH, issuer.cert)
            .sign(signer.key, hashes.SHA256())
        )
        return response.public_bytes(serialization.Encoding.DER)

    def fetcher(url: str, *, data: Optional[bytes], limit: int, content_type: str) -> bytes:
        calls.append(url)
        if url.endswith("/intermediate"):
            return _ocsp_bytes(intermediate.cert, root, ocsp.OCSPCertStatus.GOOD, root)
        return _ocsp_bytes(tsa.cert, intermediate, ocsp.OCSPCertStatus.GOOD, intermediate)

    verify_timestamp_token(token, DIGEST, [root.cert], revocation_fetcher=fetcher)
    assert calls == []
    facts = verify_timestamp_token(
        token,
        DIGEST,
        [root.cert],
        fetch_revocation=True,
        require_revocation_check=True,
        revocation_fetcher=fetcher,
    )
    assert facts["revocation"] == "good"
    assert calls == [
        "https://ocsp.example.invalid/status",
        "https://ocsp.example.invalid/intermediate",
    ]

    def revoked_fetcher(url: str, *, data: Optional[bytes], limit: int, content_type: str) -> bytes:
        if url.endswith("/intermediate"):
            return _ocsp_bytes(intermediate.cert, root, ocsp.OCSPCertStatus.GOOD, root)
        return _ocsp_bytes(tsa.cert, intermediate, ocsp.OCSPCertStatus.REVOKED, intermediate)

    with pytest.raises(TimestampError) as caught:
        verify_timestamp_token(
            token,
            DIGEST,
            [root.cert],
            fetch_revocation=True,
            revocation_fetcher=revoked_fetcher,
        )
    assert caught.value.code == "timestamp_revoked"


def test_fetch_failure_fails_closed_when_required() -> None:
    root, intermediate, tsa = _chain(ocsp_url="https://ocsp.example.invalid/status")
    token = _token(tsa, intermediate)

    def broken(url: str, *, data: Optional[bytes], limit: int, content_type: str) -> bytes:
        raise TimestampError("timestamp_revocation_unknown", "revocation fetch failed")

    with pytest.raises(TimestampError) as caught:
        verify_timestamp_token(
            token,
            DIGEST,
            [root.cert],
            fetch_revocation=True,
            require_revocation_check=True,
            revocation_fetcher=broken,
        )
    assert caught.value.code == "timestamp_revocation_unknown"


def _package(tmp_path: Path, *, key_file: Optional[Path] = None) -> tuple[Path, Path]:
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
        export_audit_package(
            ledger,
            package,
            manifest_signing_key_file=str(key_file) if key_file else "",
        )
    return package, ca_file


def _signing_key(tmp_path: Path) -> tuple[Path, Path, Ed25519PrivateKey]:
    key = Ed25519PrivateKey.generate()
    private_path = tmp_path / "manifest.pem"
    private_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_path = tmp_path / "manifest.pub"
    public_path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return private_path, public_path, key


def test_signed_manifest_verifies_and_wrong_key_fails(tmp_path: Path) -> None:
    private_path, public_path, _key = _signing_key(tmp_path)
    package, ca_file = _package(tmp_path, key_file=private_path)
    report = verify_package(
        package,
        trust_anchors=load_trust_anchors(ca_file),
        manifest_public_key=load_manifest_public_key(str(public_path)),
        require_signed_manifest=True,
    )
    assert report["ok"] is True, report
    assert report["manifest_signature"] == "verified"
    other = Ed25519PrivateKey.generate().public_key()
    bad = verify_package(
        package,
        trust_anchors=load_trust_anchors(ca_file),
        manifest_public_key=other,
        require_signed_manifest=True,
    )
    assert bad["ok"] is False
    assert bad["code"] == "manifest_signature_invalid"


def test_unsigned_manifest_fails_only_when_required(tmp_path: Path) -> None:
    package, _ca = _package(tmp_path)
    plain = verify_package(package)
    assert plain["ok"] is True
    assert plain["manifest_signature"] == "unsigned"
    _private, public_path, _key = _signing_key(tmp_path)
    required = verify_package(
        package,
        manifest_public_key=load_manifest_public_key(str(public_path)),
        require_signed_manifest=True,
    )
    assert required["ok"] is False
    assert required["code"] == "manifest_unsigned"


def test_stripped_tokens_and_rewritten_manifest_break_the_signature(tmp_path: Path) -> None:
    private_path, public_path, _key = _signing_key(tmp_path)
    package, ca_file = _package(tmp_path, key_file=private_path)
    checkpoints = json.loads((package / "checkpoints.json").read_text(encoding="utf-8"))
    checkpoints["checkpoints"][0].pop("independent_timestamp")
    (package / "checkpoints.json").write_text(json.dumps(checkpoints, indent=2) + "\n", encoding="utf-8")
    body = json.loads((package / "manifest.json").read_text(encoding="utf-8"))
    body.pop("independent_timestamp", None)
    files = {}
    for name in body["files"]:
        path = package / name
        files[name] = {"sha256": sha256_file(path), "bytes": path.stat().st_size}
    body["files"] = files
    body["package_sha256"] = sha256_bytes(
        canonical_json_bytes({name: meta["sha256"] for name, meta in files.items()})
    )
    (package / "manifest.json").write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
    downgraded = verify_package(package, trust_anchors=load_trust_anchors(ca_file))
    assert downgraded["ok"] is True
    assert downgraded["timestamps"]["status"] == "no_trusted_timestamp"
    assert downgraded["manifest_signature"] == "not_verified"
    required = verify_package(
        package,
        trust_anchors=load_trust_anchors(ca_file),
        manifest_public_key=load_manifest_public_key(str(public_path)),
        require_signed_manifest=True,
    )
    assert required["ok"] is False
    assert required["code"] == "manifest_signature_invalid"


def test_manifest_key_is_not_logged(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    private_path, _public, key = _signing_key(tmp_path)
    secret = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    caplog.set_level(logging.DEBUG)
    _package(tmp_path, key_file=private_path)
    assert secret not in caplog.text
    assert "BEGIN PRIVATE KEY" not in caplog.text


def test_package_crl_flag_and_config(tmp_path: Path) -> None:
    root, intermediate, tsa = _chain()
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(root.pem)
    crl_path = _write_crl(tmp_path / "tsa.crl", *_path_crls(root, intermediate))
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "ledger.db"))
    action = draft(ledger, task_id, keys, content={"subject": "fictional"})
    approve(ledger, action.action_id, keys)
    package = tmp_path / "package"
    with ledger:
        ledger.timestamp_client = TimestampClient(
            tsa_urls=["https://tsa.example.invalid/stamp"],
            ca_file=str(ca_file),
            crl_file=str(crl_path),
            required=True,
            urlopen=LocalTSA(tsa, embed=[tsa, intermediate]),
        )
        ledger.create_checkpoint(actor=keys["human_alex"])
        export_audit_package(ledger, package)
        live = ledger.verify_chain_report()
    assert live["ok"] is True, live
    report = verify_package(
        package,
        trust_anchors=load_trust_anchors(ca_file),
        crls=load_crls([crl_path]),
        require_revocation_check=True,
        require_timestamp=True,
    )
    assert report["ok"] is True, report
    assert report["timestamps"]["tokens"][0]["revocation"] == "good"
    cfg = FlowTroupeConfig.from_mapping(
        {
            "timestamping": {
                "tsa_urls": ["https://tsa.example.invalid/stamp"],
                "ca_file": "ca.pem",
                "crl_file": "tsa.crl",
            },
            "audit_package": {"manifest_signing_key_file": "manifest.pem"},
        }
    )
    assert cfg.timestamping.crl_file == "tsa.crl"
    assert cfg.audit_package.manifest_signing_key_file == "manifest.pem"


def test_der_crl_and_public_key_forms(tmp_path: Path) -> None:
    root, intermediate, tsa = _chain()
    token = _token(tsa, intermediate)
    der_path = tmp_path / "leaf.crl"
    der_path.write_bytes(_crl(intermediate).public_bytes(serialization.Encoding.DER))
    root_path = tmp_path / "root.crl"
    root_path.write_bytes(_crl(root).public_bytes(serialization.Encoding.DER))
    facts = verify_timestamp_token(
        token, DIGEST, [root.cert], crls=load_crls([der_path, root_path])
    )
    assert facts["revocation"] == "good"
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert load_manifest_public_key(raw.hex()).public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) == raw
    encoded = "ed25519:" + __import__("base64").b64encode(raw).decode("ascii")
    assert load_manifest_public_key(encoded).public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) == raw
    raw_file = tmp_path / "manifest.pub.raw"
    raw_file.write_text(encoded + "\n", encoding="ascii")
    assert load_manifest_public_key(str(raw_file)).public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) == raw
    with pytest.raises(ValueError, match="32 raw"):
        load_manifest_public_key("00")
    pem_ec = tmp_path / "ec.pub"
    pem_ec.write_bytes(
        ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    with pytest.raises(ValueError, match="Ed25519"):
        load_manifest_public_key(str(pem_ec))


def test_fetch_crl_and_reject_unsafe_urls() -> None:
    root = issue("Fictional Root", ca=True, key_usage={"key_cert_sign": True, "crl_sign": True})
    intermediate = issue(
        "Fictional Intermediate",
        root,
        ca=True,
        path_length=0,
        key_usage={"key_cert_sign": True, "crl_sign": True},
        crl_url="https://crl.example.invalid/intermediate.crl",
    )
    tsa = issue(
        "Fictional TSA",
        intermediate,
        ca=False,
        eku=[TIME_STAMPING],
        crl_url="https://crl.example.invalid/tsa.crl",
    )
    token = _token(tsa, intermediate)
    crls = {
        "https://crl.example.invalid/tsa.crl": _crl(intermediate).public_bytes(serialization.Encoding.DER),
        "https://crl.example.invalid/intermediate.crl": _crl(root).public_bytes(serialization.Encoding.DER),
    }

    def fetcher(url: str, *, data: Optional[bytes], limit: int, content_type: str) -> bytes:
        return crls[url]

    facts = verify_timestamp_token(
        token,
        DIGEST,
        [root.cert],
        fetch_revocation=True,
        require_revocation_check=True,
        revocation_fetcher=fetcher,
    )
    assert facts["revocation"] == "good"
    from flowtroupe_verify import _safe_revocation_url

    with pytest.raises(TimestampError, match="http or https"):
        _safe_revocation_url("file:///tmp/tsa.crl")
    with pytest.raises(TimestampError, match="credentials"):
        _safe_revocation_url("https://user:pass@crl.example.invalid/tsa.crl")


def test_bad_signing_key_leaves_no_package(tmp_path: Path) -> None:
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "ledger.db"))
    action = draft(ledger, task_id, keys, content={"subject": "fictional"})
    approve(ledger, action.action_id, keys)
    bad = tmp_path / "not-a-key.pem"
    bad.write_text("not a key\n", encoding="utf-8")
    package = tmp_path / "package"
    ec_key = tmp_path / "ec.pem"
    ec_key.write_bytes(
        ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    with ledger:
        with pytest.raises(ValueError, match="could not be loaded"):
            export_audit_package(ledger, package, manifest_signing_key_file=str(bad))
        assert not (package / "manifest.json").exists()
        with pytest.raises(ValueError, match="Ed25519"):
            export_audit_package(ledger, package, manifest_signing_key_file=str(ec_key))


def test_signing_key_path_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "flowtroupe.yaml"
    config.write_text(
        "audit_package:\n  manifest_signing_key_file: from-config.pem\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("FLOWTROUPE_MANIFEST_SIGNING_KEY_FILE", raising=False)
    assert resolve_manifest_signing_key_file(str(config)) == "from-config.pem"
    monkeypatch.setenv("FLOWTROUPE_MANIFEST_SIGNING_KEY_FILE", "from-env.pem")
    assert resolve_manifest_signing_key_file(str(config)) == "from-env.pem"
    with pytest.raises(ValueError, match="crl_file"):
        FlowTroupeConfig.from_mapping({"timestamping": {"crl_file": "tsa.crl"}})


def test_cli_revocation_and_manifest_flags(tmp_path: Path) -> None:
    private_path, public_path, _key = _signing_key(tmp_path)
    package, ca_file = _package(tmp_path, key_file=private_path)
    root, intermediate, _tsa = _chain()
    # The package TSA chain is not the chain above. Load the CA that signed the package.
    crl_dir = tmp_path / "unused"
    crl_dir.mkdir()
    runner = CliRunner()
    missing = runner.invoke(cli_main, ["audit", "verify", str(package), "--require-signed-manifest"])
    assert missing.exit_code != 0
    verified = runner.invoke(
        cli_main,
        [
            "audit",
            "verify",
            str(package),
            "--manifest-pubkey",
            str(public_path),
            "--require-signed-manifest",
            "--json",
        ],
    )
    assert verified.exit_code == 0, verified.output
    assert '"manifest_signature": "verified"' in verified.output
    assert verify_main(
        [
            str(package),
            "--manifest-pubkey",
            str(public_path),
            "--require-signed-manifest",
        ]
    ) == 0
    with pytest.raises(SystemExit) as required:
        verify_main([str(package), "--require-revocation-check", "--tsa-ca", str(ca_file)])
    assert required.value.code == 2
    with pytest.raises(SystemExit) as crl_without_ca:
        verify_main([str(package), "--tsa-crl", str(public_path)])
    assert crl_without_ca.value.code == 2
    # A CRL for an unrelated chain cannot establish status for this package.
    stranger_root, stranger_intermediate, _stranger_tsa = _chain()
    crl_path = _write_crl(tmp_path / "stranger.crl", *_path_crls(stranger_root, stranger_intermediate))
    rejected = verify_package(
        package,
        trust_anchors=load_trust_anchors(ca_file),
        crls=load_crls([crl_path]),
        require_revocation_check=True,
    )
    assert rejected["ok"] is False
    assert rejected["code"] == "timestamp_revocation_unknown"
    del root, intermediate, crl_dir


def test_missing_configured_crl_fails_live_verify(tmp_path: Path) -> None:
    root, intermediate, tsa = _chain()
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(root.pem)
    crl_path = _write_crl(tmp_path / "tsa.crl", *_path_crls(root, intermediate))
    ledger, task_id, keys = seeded_ledger(db=str(tmp_path / "ledger.db"))
    action = draft(ledger, task_id, keys, content={"subject": "fictional"})
    approve(ledger, action.action_id, keys)
    with ledger:
        ledger.timestamp_client = TimestampClient(
            tsa_urls=["https://tsa.example.invalid/stamp"],
            ca_file=str(ca_file),
            crl_file=str(crl_path),
            required=True,
            urlopen=LocalTSA(tsa, embed=[tsa, intermediate]),
        )
        ledger.create_checkpoint(actor=keys["human_alex"])
        crl_path.unlink()
        report = ledger.verify_chain_report()
    assert report["ok"] is False
    assert report["code"] == "timestamp_revocation_unknown"
