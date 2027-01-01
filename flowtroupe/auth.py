# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Ed25519 principal authentication, request signing, and ledger checkpoints.

Key handling notes:
- Private keys are stored in PKCS#8 PEM format with mode 0o600 when saved via SigningKey.save().
- SigningKey.save() refuses symlinks (checks is_symlink and opens with O_NOFOLLOW).
- SigningKey.__repr__ and __str__ never expose private key bytes.
- Public keys are encoded as 'ed25519:<base64>' over the raw 32-byte Ed25519 public key.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel

from flowtroupe.fsperm import fchmod_fd

ED25519_PREFIX = "ed25519:"


def canonical_json_bytes(data: Any) -> bytes:
    """Serialize any JSON-compatible value into canonical UTF-8 bytes."""
    return json.dumps(
        data, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def public_key_to_str(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return ED25519_PREFIX + base64.b64encode(raw).decode("ascii")


@functools.lru_cache(maxsize=512)
def parse_public_key(public_key_str: str) -> Ed25519PublicKey:
    if not isinstance(public_key_str, str) or not public_key_str.startswith(ED25519_PREFIX):
        raise ValueError("Invalid Ed25519 public key format (expected 'ed25519:<base64>')")
    b64 = public_key_str[len(ED25519_PREFIX) :]
    try:
        raw = base64.b64decode(b64, validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid base64 in Ed25519 public key: {exc}") from exc
    if len(raw) != 32:
        raise ValueError(f"Ed25519 public key must be 32 raw bytes, got {len(raw)}")
    return Ed25519PublicKey.from_public_bytes(raw)


def compute_key_id(public_key_str: str) -> str:
    pub = parse_public_key(public_key_str)
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


class SignatureEnvelope(BaseModel):
    """Detached Ed25519 signature over a canonicalized ledger operation."""

    principal_id: str
    key_id: str
    operation: str
    nonce: str
    signed_at: str
    signature: str


class Checkpoint(BaseModel):
    """Signed ledger head checkpoint exportable for external anchoring."""

    checkpoint_id: str
    head_seq: int
    event_count: int
    head_hash: str
    created_at: str
    signer_id: str
    key_id: str
    signature: str

    def signing_payload(self) -> Dict[str, Any]:
        return {
            "v": 1,
            "checkpoint_id": self.checkpoint_id,
            "head_seq": self.head_seq,
            "event_count": self.event_count,
            "head_hash": self.head_hash,
            "created_at": self.created_at,
            "signer_id": self.signer_id,
            "key_id": self.key_id,
        }


class SigningKey:
    """Ed25519 private key bound to a FlowTroupe principal_id.

    Private key material is never printed in repr/str or written to ledger events.
    """

    def __init__(self, principal_id: str, private_key: Ed25519PrivateKey) -> None:
        if not principal_id or not principal_id.strip():
            raise ValueError("principal_id must be a non-empty string")
        self.principal_id = principal_id.strip()
        self._private_key = private_key
        self._public_key_str = public_key_to_str(private_key.public_key())
        self._key_id = compute_key_id(self._public_key_str)

    @property
    def public_key(self) -> str:
        return self._public_key_str

    @property
    def key_id(self) -> str:
        return self._key_id

    def __repr__(self) -> str:
        return f"<SigningKey principal_id={self.principal_id!r} key_id={self._key_id!r}>"

    __str__ = __repr__

    @classmethod
    def generate(cls, principal_id: str) -> "SigningKey":
        return cls(principal_id, Ed25519PrivateKey.generate())

    @classmethod
    def from_pem(cls, principal_id: str, pem: str | bytes) -> "SigningKey":
        raw = pem.encode("utf-8") if isinstance(pem, str) else pem
        key = serialization.load_pem_private_key(raw, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Key file does not contain an Ed25519 private key")
        return cls(principal_id, key)

    @classmethod
    def from_file(cls, principal_id: str, path: str | Path) -> "SigningKey":
        p = Path(path)
        return cls.from_pem(principal_id, p.read_bytes())

    def to_pem(self) -> str:
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("ascii")

    def save(self, path: str | Path) -> Path:
        """Write private key in PKCS#8 PEM format with mode 0o600, refusing symlinks."""
        p = Path(path)
        if p.is_symlink():
            raise ValueError(f"Refusing to write private key to symlink: {p}")
        p.parent.mkdir(parents=True, exist_ok=True)
        pem_bytes = self.to_pem().encode("ascii")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(p), flags, 0o600)
        except OSError as exc:
            raise ValueError(f"Refusing to open key path {p}: {exc}") from exc
        try:
            fchmod_fd(fd, 0o600)
            os.write(fd, pem_bytes)
        finally:
            os.close(fd)
        return p

    def sign_bytes(self, message: bytes) -> str:
        sig = self._private_key.sign(message)
        return ED25519_PREFIX + base64.b64encode(sig).decode("ascii")

    def sign_operation(
        self,
        operation: str,
        payload: Dict[str, Any],
        *,
        nonce: Optional[str] = None,
        signed_at: Optional[str] = None,
    ) -> SignatureEnvelope:
        use_nonce = nonce or uuid.uuid4().hex
        use_ts = signed_at or datetime.now(timezone.utc).isoformat()
        msg = _envelope_signing_bytes(
            principal_id=self.principal_id,
            key_id=self._key_id,
            operation=operation,
            nonce=use_nonce,
            signed_at=use_ts,
            payload=payload,
        )
        return SignatureEnvelope(
            principal_id=self.principal_id,
            key_id=self._key_id,
            operation=operation,
            nonce=use_nonce,
            signed_at=use_ts,
            signature=self.sign_bytes(msg),
        )


def _envelope_signing_bytes(
    *,
    principal_id: str,
    key_id: str,
    operation: str,
    nonce: str,
    signed_at: str,
    payload: Dict[str, Any],
) -> bytes:
    return canonical_json_bytes(
        {
            "v": 1,
            "principal_id": principal_id,
            "key_id": key_id,
            "operation": operation,
            "nonce": nonce,
            "signed_at": signed_at,
            "payload": payload,
        }
    )


def verify_raw_signature(public_key_str: str, message: bytes, signature: str) -> bool:
    if not isinstance(signature, str) or not signature.startswith(ED25519_PREFIX):
        return False
    try:
        pub = parse_public_key(public_key_str)
        sig_bytes = base64.b64decode(signature[len(ED25519_PREFIX) :], validate=True)
        pub.verify(sig_bytes, message)
        return True
    except (ValueError, InvalidSignature):
        return False


def verify_envelope(
    public_key_str: str,
    envelope: SignatureEnvelope,
    expected_operation: str,
    payload: Dict[str, Any],
) -> bool:
    if envelope.operation != expected_operation:
        return False
    try:
        expected_key_id = compute_key_id(public_key_str)
    except ValueError:
        return False
    if envelope.key_id != expected_key_id:
        return False
    msg = _envelope_signing_bytes(
        principal_id=envelope.principal_id,
        key_id=envelope.key_id,
        operation=envelope.operation,
        nonce=envelope.nonce,
        signed_at=envelope.signed_at,
        payload=payload,
    )
    return verify_raw_signature(public_key_str, msg, envelope.signature)


def sign_http_body(
    signing_key: SigningKey,
    body_bytes: bytes,
    *,
    timestamp: Optional[str] = None,
    nonce: Optional[str] = None,
) -> Dict[str, str]:
    """Build Ed25519 HTTP authentication headers for an A2A POST body."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    n = nonce or uuid.uuid4().hex
    body_hash = hashlib.sha256(body_bytes).hexdigest()
    msg = canonical_json_bytes(
        {
            "v": 1,
            "kind": "a2a_http",
            "principal_id": signing_key.principal_id,
            "key_id": signing_key.key_id,
            "timestamp": ts,
            "nonce": n,
            "body_sha256": body_hash,
        }
    )
    sig = signing_key.sign_bytes(msg)
    return {
        "X-FlowTroupe-Principal": signing_key.principal_id,
        "X-FlowTroupe-Key-Id": signing_key.key_id,
        "X-FlowTroupe-Timestamp": ts,
        "X-FlowTroupe-Nonce": n,
        "X-FlowTroupe-Signature": sig,
    }


def verify_http_body_signature(
    public_key_str: str,
    *,
    principal_id: str,
    key_id: str,
    timestamp: str,
    nonce: str,
    signature: str,
    body_bytes: bytes,
) -> bool:
    try:
        if compute_key_id(public_key_str) != key_id:
            return False
    except ValueError:
        return False
    body_hash = hashlib.sha256(body_bytes).hexdigest()
    msg = canonical_json_bytes(
        {
            "v": 1,
            "kind": "a2a_http",
            "principal_id": principal_id,
            "key_id": key_id,
            "timestamp": timestamp,
            "nonce": nonce,
            "body_sha256": body_hash,
        }
    )
    return verify_raw_signature(public_key_str, msg, signature)
