# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""A local RFC 3161 Time-Stamp Authority for tests. No network, and every name is fictional."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

from asn1crypto import cms, core, tsp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

GEN_TIME = dt.datetime(2027, 1, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
TIME_STAMPING = ExtendedKeyUsageOID.TIME_STAMPING
_HASHES = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
_NO_KEY_USAGE = dict.fromkeys(
    (
        "digital_signature",
        "content_commitment",
        "key_encipherment",
        "data_encipherment",
        "key_agreement",
        "key_cert_sign",
        "crl_sign",
        "encipher_only",
        "decipher_only",
    ),
    False,
)


@dataclass(frozen=True)
class Identity:
    """A certificate and its private key."""

    cert: x509.Certificate
    key: Any

    @property
    def der(self) -> bytes:
        return self.cert.public_bytes(Encoding.DER)

    @property
    def pem(self) -> bytes:
        return self.cert.public_bytes(Encoding.PEM)

    @property
    def key_pem(self) -> bytes:
        return self.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())


def issue(
    common_name: str,
    issuer: Optional[Identity] = None,
    *,
    ca: Optional[bool] = None,
    path_length: Optional[int] = None,
    eku: Sequence[x509.ObjectIdentifier] = (),
    eku_critical: bool = True,
    key_usage: Optional[Dict[str, bool]] = None,
    not_before: dt.datetime = GEN_TIME - dt.timedelta(days=365),
    not_after: dt.datetime = GEN_TIME + dt.timedelta(days=3650),
    key: Any = None,
    crl_url: Optional[str] = None,
    ocsp_url: Optional[str] = None,
) -> Identity:
    """Issue a certificate. It is self-signed when no issuer is given."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer.cert.subject if issuer else name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    if ca is not None:
        builder = builder.add_extension(x509.BasicConstraints(ca, path_length), critical=True)
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=eku_critical)
    if key_usage is not None:
        builder = builder.add_extension(x509.KeyUsage(**{**_NO_KEY_USAGE, **key_usage}), critical=True)
    builder = builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
    )
    if crl_url:
        builder = builder.add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[x509.UniformResourceIdentifier(crl_url)],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            critical=False,
        )
    if ocsp_url:
        builder = builder.add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        x509.oid.AuthorityInformationAccessOID.OCSP,
                        x509.UniformResourceIdentifier(ocsp_url),
                    )
                ]
            ),
            critical=False,
        )
    return Identity(builder.sign(issuer.key if issuer else key, hashes.SHA256()), key)


def rsa_key() -> Any:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _signing_certificate(version: str, named: Identity) -> Dict[str, Any]:
    if version == "v1":
        value = {"certs": [{"cert_hash": hashlib.sha1(named.der).digest()}]}
        return {"type": "signing_certificate", "values": [tsp.SigningCertificate(value)]}
    value = {"certs": [{"cert_hash": hashlib.sha256(named.der).digest()}]}
    return {"type": "signing_certificate_v2", "values": [tsp.SigningCertificateV2(value)]}


def _sign(key: Any, data: bytes, digest_name: str, pss: bool) -> tuple[Dict[str, Any], bytes]:
    chosen = _HASHES[digest_name]()
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return {"algorithm": digest_name + "_ecdsa"}, key.sign(data, ec.ECDSA(chosen))
    if pss:
        parameters = {
            "hash_algorithm": {"algorithm": digest_name},
            "mask_gen_algorithm": {"algorithm": "mgf1", "parameters": {"algorithm": digest_name}},
            "salt_length": 32,
        }
        signature = key.sign(data, padding.PSS(padding.MGF1(chosen), salt_length=32), chosen)
        return {"algorithm": "rsassa_pss", "parameters": parameters}, signature
    return {"algorithm": "rsassa_pkcs1v15"}, key.sign(data, padding.PKCS1v15(), chosen)


def make_token(
    digest: str,
    signer: Identity,
    *,
    embed: Optional[Sequence[Identity]] = None,
    gen_time: dt.datetime | bytes = GEN_TIME,
    accuracy: Optional[Dict[str, int]] = None,
    nonce: Optional[int] = None,
    digest_name: str = "sha256",
    pss: bool = False,
    certificate_ids: Sequence[str] = ("v2",),
    certificate_id_names: Optional[Identity] = None,
    signer_id_names: Optional[Identity] = None,
    signer_id_by_key: bool = False,
    extra_attributes: Sequence[Dict[str, Any]] = (),
    extensions: Sequence[Dict[str, Any]] = (),
    content_type: str = "tst_info",
    signatures: int = 1,
) -> bytes:
    """Build a DER TimeStampToken. The defaults are valid; each option breaks or varies one thing.

    ``certificate_id_names`` sets the certificate named by the signed hash, and
    ``signer_id_names`` the one named by the unsigned CMS signer identifier.
    """
    imprint_name, _, imprint = digest.partition(":")
    info = tsp.TSTInfo(
        {
            "version": "v1",
            "policy": "1.3.6.1.4.1.99999.1",
            "message_imprint": {
                "hash_algorithm": {"algorithm": imprint_name},
                "hashed_message": bytes.fromhex(imprint),
            },
            "serial_number": 42,
            "gen_time": core.GeneralizedTime(contents=gen_time)
            if isinstance(gen_time, bytes)
            else gen_time,
            **({"accuracy": accuracy} if accuracy else {}),
            **({"nonce": nonce} if nonce is not None else {}),
            **({"extensions": list(extensions)} if extensions else {}),
        }
    )
    content = info.dump()
    attributes = cms.CMSAttributes(
        [
            {"type": "content_type", "values": [content_type]},
            {"type": "message_digest", "values": [hashlib.new(digest_name, content).digest()]},
            *(_signing_certificate(version, certificate_id_names or signer) for version in certificate_ids),
            *extra_attributes,
        ]
    )
    algorithm, signature = _sign(signer.key, attributes.dump(), digest_name, pss)
    named = (signer_id_names or signer).cert
    signer_id = (
        cms.SignerIdentifier(
            "subject_key_identifier",
            named.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest,
        )
        if signer_id_by_key
        else cms.SignerIdentifier(
            "issuer_and_serial_number",
            {
                "issuer": asn1_x509.Name.load(named.issuer.public_bytes()),
                "serial_number": named.serial_number,
            },
        )
    )
    signer_info = {
        "version": "v1",
        "sid": signer_id,
        "digest_algorithm": {"algorithm": digest_name},
        "signed_attrs": attributes,
        "signature_algorithm": algorithm,
        "signature": signature,
    }
    certificates = [signer] if embed is None else embed
    signed_data = cms.SignedData(
        {
            "version": "v3",
            "digest_algorithms": [{"algorithm": digest_name}],
            "encap_content_info": {
                "content_type": "tst_info",
                "content": core.ParsableOctetString(content),
            },
            # Raw contents keep the given order. Real TSAs do not sort this SET.
            "certificates": cms.CertificateSet(contents=b"".join(item.der for item in certificates)),
            "signer_infos": [signer_info] * signatures,
        }
    )
    return cms.ContentInfo({"content_type": "signed_data", "content": signed_data}).dump()


class LocalTSA:
    """Answers RFC 3161 queries in process. Usable as the ``urlopen`` of a TimestampClient."""

    def __init__(self, signer: Identity, embed: Optional[Sequence[Identity]] = None, **options: Any) -> None:
        self.signer = signer
        self.embed = [signer] if embed is None else list(embed)
        self.options = options
        self.requests: List[Any] = []

    def reply(self, query: bytes) -> bytes:
        request = tsp.TimeStampReq.load(query, strict=True)
        imprint = request["message_imprint"]
        digest = imprint["hash_algorithm"]["algorithm"].native + ":" + imprint["hashed_message"].native.hex()
        options = {"nonce": request["nonce"].native, **self.options}
        return wrap_reply(make_token(options.pop("digest", digest), self.signer, embed=self.embed, **options))

    def __call__(self, request: Any, timeout: float) -> Any:
        self.requests.append(request)
        return io.BytesIO(self.reply(request.data))


def wrap_reply(token: bytes, status: str = "granted") -> bytes:
    """Wrap a token in a TimeStampResp."""
    return tsp.TimeStampResp(
        {"status": {"status": status}, "time_stamp_token": cms.ContentInfo.load(token)}
    ).dump()
