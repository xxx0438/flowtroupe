# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Multi-user console authentication, RBAC, per-user encrypted Ed25519 keys,
persistent DB sessions, and scoped per-user API tokens.

Works identically on both SQLite and PostgreSQL ledger backends.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from flowtroupe.auth import SigningKey
from flowtroupe.errors import AuthenticationError, AuthorizationError, LedgerIntegrityError
from flowtroupe.ledger import RunLedger
from flowtroupe.models import PrincipalKind

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024

MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 900  # 15 minutes
DEFAULT_SESSION_TTL_SECONDS = 86400  # 24 hours
DEFAULT_SESSION_IDLE_SECONDS = 7200  # 2 hours
MAX_PASSWORD_LENGTH = 256
SCRYPT_N_MIN = 2**10
SCRYPT_N_MAX = 2**16
SCRYPT_R_MAX = 16
SCRYPT_P_MAX = 4
_SCRYPT_SLOTS = threading.BoundedSemaphore(4)
_GENERIC_AUTH_ERROR = "Invalid username or password."

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,62}$")


class UserRole(str, Enum):
    ADMIN = "admin"
    APPROVER = "approver"
    OPERATOR = "operator"
    VIEWER = "viewer"


ROLE_RANK: Dict[str, int] = {
    UserRole.VIEWER.value: 1,
    UserRole.OPERATOR.value: 2,
    UserRole.APPROVER.value: 3,
    UserRole.ADMIN.value: 4,
}

# Server-side RBAC: exact HumanOps operations allowed per role.
ROLE_ALLOWED_OPS: Dict[str, FrozenSet[str]] = {
    UserRole.VIEWER.value: frozenset(),
    UserRole.OPERATOR.value: frozenset(
        {
            "create_goal",
            "assign_task",
            "mark_untrusted",
            "feedback",
            "record_input",
            "record_outcome",
            "counterfactual",
            "preview_permission_template",
            "policy_dry_run",
        }
    ),
    UserRole.APPROVER.value: frozenset(
        {
            "create_goal",
            "assign_task",
            "mark_untrusted",
            "feedback",
            "record_input",
            "record_outcome",
            "counterfactual",
            "approve",
            "deny",
            "execute",
            "cancel",
            "set_budget",
            "preview_permission_template",
            "policy_dry_run",
        }
    ),
    UserRole.ADMIN.value: frozenset(
        {
            "create_goal",
            "assign_task",
            "mark_untrusted",
            "feedback",
            "record_input",
            "record_outcome",
            "counterfactual",
            "approve",
            "deny",
            "execute",
            "cancel",
            "set_budget",
            "grant_permission",
            "revoke_permission",
            "edit_permission",
            "register_principal",
            "change_principal_kind",
            "clear_taint",
            "rollback_memory",
            "checkpoint",
            "preview_permission_template",
            "apply_permission_template",
            "policy_dry_run",
            "register_coverage_item",
            "assert_coverage_class",
        }
    ),
}


def normalize_role(role: str | UserRole) -> str:
    val = role.value if isinstance(role, UserRole) else str(role).strip().lower()
    if val not in ROLE_RANK:
        raise ValueError(f"Unsupported role {role!r}. Expected one of: admin, approver, operator, viewer.")
    return val


def role_can_op(role: str, op: str) -> bool:
    return op in ROLE_ALLOWED_OPS.get(role, frozenset())


def validate_username(username: str) -> str:
    u = str(username or "").strip()
    if not _USERNAME_RE.match(u):
        raise ValueError(
            "Username must be 2-63 characters, start with a letter/digit, and contain only letters, digits, '.', '_', or '-'."
        )
    return u


def validate_password_policy(password: str, *, username: Optional[str] = None) -> None:
    if not isinstance(password, str) or len(password) < 10:
        raise ValueError("Password must be at least 10 characters long.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at most {MAX_PASSWORD_LENGTH} characters long.")
    if password.strip() != password or not password.strip():
        raise ValueError("Password must not start or end with whitespace.")
    if username and username.lower() in password.lower():
        raise ValueError("Password must not contain the username.")
    if len(password) >= 16:
        return
    classes = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 3:
        raise ValueError(
            "Password under 16 characters must include at least 3 of: lowercase, uppercase, digits, symbols."
        )


def _scrypt_derive(secret: str, salt: bytes) -> bytes:
    with _SCRYPT_SLOTS:
        return hashlib.scrypt(
            secret.encode("utf-8"),
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            maxmem=SCRYPT_MAXMEM,
            dklen=SCRYPT_DKLEN,
        )


def _password_too_long(password: str) -> bool:
    return (not isinstance(password, str)) or len(password) > MAX_PASSWORD_LENGTH


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = _scrypt_derive(password, salt)
    return "$".join(
        [
            "scrypt",
            str(SCRYPT_N),
            str(SCRYPT_R),
            str(SCRYPT_P),
            base64.b64encode(salt).decode("ascii"),
            base64.b64encode(dk).decode("ascii"),
        ]
    )


_DUMMY_PASSWORD_HASH: Optional[str] = None


def _dummy_password_hash() -> str:
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        _DUMMY_PASSWORD_HASH = hash_password("NotARealConsolePassword1!")
    return _DUMMY_PASSWORD_HASH


def verify_password(password: str, encoded: str) -> bool:
    try:
        alg, n_s, r_s, p_s, salt_b64, dk_b64 = encoded.split("$")
        if alg != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        n, r, p = int(n_s), int(r_s), int(p_s)
        if n < SCRYPT_N_MIN or n > SCRYPT_N_MAX or (n & (n - 1)) != 0:
            return False
        if r < 1 or r > SCRYPT_R_MAX or p < 1 or p > SCRYPT_P_MAX:
            return False
        if _password_too_long(password):
            return False
        with _SCRYPT_SLOTS:
            actual = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=n,
                r=r,
                p=p,
                maxmem=SCRYPT_MAXMEM,
                dklen=len(expected),
            )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def encrypt_private_key(signing_key: SigningKey, secret: str) -> str:
    """Encrypt an Ed25519 SigningKey PEM at rest using scrypt -> AES-256-GCM."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    aes_key = _scrypt_derive(secret, salt)
    pem_bytes = signing_key.to_pem()
    if isinstance(pem_bytes, str):
        pem_bytes = pem_bytes.encode("utf-8")
    ct = AESGCM(aes_key).encrypt(nonce, pem_bytes, b"flowtroupe-user-ed25519-v1")
    return "$".join(
        [
            "aes256gcm",
            str(SCRYPT_N),
            str(SCRYPT_R),
            str(SCRYPT_P),
            base64.b64encode(salt).decode("ascii"),
            base64.b64encode(nonce).decode("ascii"),
            base64.b64encode(ct).decode("ascii"),
        ]
    )


def decrypt_private_key(principal_id: str, encoded: str, secret: str) -> SigningKey:
    """Decrypt an encrypted Ed25519 private key in memory only."""
    try:
        alg, n_s, r_s, p_s, salt_b64, nonce_b64, ct_b64 = encoded.split("$")
        if alg != "aes256gcm":
            raise AuthenticationError("Unsupported key encryption format")
        salt = base64.b64decode(salt_b64)
        nonce = base64.b64decode(nonce_b64)
        ct = base64.b64decode(ct_b64)
        n, r, p = int(n_s), int(r_s), int(p_s)
        if n < SCRYPT_N_MIN or n > SCRYPT_N_MAX or (n & (n - 1)) != 0:
            raise AuthenticationError("Failed to unlock signing key")
        if r < 1 or r > SCRYPT_R_MAX or p < 1 or p > SCRYPT_P_MAX:
            raise AuthenticationError("Failed to unlock signing key")
        with _SCRYPT_SLOTS:
            aes_key = hashlib.scrypt(
                secret.encode("utf-8"),
                salt=salt,
                n=n,
                r=r,
                p=p,
                maxmem=SCRYPT_MAXMEM,
                dklen=SCRYPT_DKLEN,
            )
        pem_bytes = AESGCM(aes_key).decrypt(nonce, ct, b"flowtroupe-user-ed25519-v1")
        return SigningKey.from_pem(principal_id, pem_bytes)
    except AuthenticationError:
        raise
    except Exception as exc:
        raise AuthenticationError("Failed to unlock signing key") from exc


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _parse_iso(s: Optional[str]) -> Optional[datetime]:
    if not s:
        return None
    raw = str(s)
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    return datetime.fromisoformat(raw)


def _public_user(row: Any) -> Dict[str, Any]:
    return {
        "username": row["username"],
        "display_name": row["display_name"],
        "role": row["role"],
        "principal_id": row["principal_id"],
        "created_at": row["created_at"],
        "disabled_at": row["disabled_at"],
        "disabled": bool(row["disabled_at"]),
        "locked_until": row["locked_until"],
    }


class UserManager:
    """Manages human console accounts, encrypted Ed25519 keys, persistent DB sessions,
    scoped per-user API tokens, and audit records on top of RunLedger storage.
    """

    def __init__(self, ledger: RunLedger) -> None:
        self.ledger = ledger

    def _record_audit(
        self,
        event_type: str,
        *,
        username: Optional[str],
        actor_username: Optional[str] = None,
        client_ip: str = "",
        details: Optional[Dict[str, Any]] = None,
        signing_key: Optional[SigningKey] = None,
    ) -> None:
        now = _iso(_utc_now())
        audit_id = "aud_" + uuid.uuid4().hex[:16]
        payload = dict(details or {})
        if username:
            payload.setdefault("username", username)
        if actor_username:
            payload.setdefault("actor_username", actor_username)
        with self.ledger.storage.lock:
            self.ledger.storage.conn.execute(
                """
                INSERT INTO user_audit_log (audit_id, event_type, username, actor_username, client_ip, details_json, occurred_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (audit_id, event_type, username, actor_username, client_ip, json.dumps(payload, sort_keys=True), now),
            )
            self.ledger.storage.conn.commit()
        if signing_key is not None:
            try:
                self.ledger.append_console_audit_event(
                    event_type=event_type,
                    entity_id=username or audit_id,
                    payload=payload,
                    actor=signing_key,
                )
            except LedgerIntegrityError:
                if event_type != "user.login_succeeded":
                    raise

    def _assert_ledger_writable(self) -> None:
        if getattr(self.ledger.policy, "fail_closed_on_tamper", True):
            ok, _count, reason = self.ledger.verify_chain()
            if not ok:
                raise LedgerIntegrityError(
                    "ledger verification failed; operations are blocked until the ledger is restored (fail closed): "
                    + str(reason)
                )

    def _active_admin_count(self) -> int:
        return sum(1 for u in self.list_users() if u["role"] == "admin" and not u["disabled"])

    def has_users(self) -> bool:
        with self.ledger.storage.lock:
            row = self.ledger.storage.conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()
            return bool(row and int(row["n"]) > 0)

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        with self.ledger.storage.lock:
            row = self.ledger.storage.conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            return _public_user(row) if row else None

    def list_users(self) -> List[Dict[str, Any]]:
        with self.ledger.storage.lock:
            rows = self.ledger.storage.conn.execute(
                "SELECT * FROM users ORDER BY created_at ASC, username ASC"
            ).fetchall()
            return [_public_user(r) for r in rows]

    def _next_principal_id(self, username: str) -> str:
        base = "user_" + re.sub(r"[^a-zA-Z0-9_-]", "_", username)
        candidate = base
        idx = 2
        while self.ledger.get_principal(candidate) is not None:
            candidate = f"{base}_v{idx}"
            idx += 1
        return candidate

    def create_user(
        self,
        *,
        username: str,
        display_name: str,
        role: str | UserRole,
        password: str,
        acting_admin_key: Optional[SigningKey] = None,
        actor_username: Optional[str] = None,
        principal_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        uname = validate_username(username)
        dname = str(display_name or uname).strip() or uname
        norm_role = normalize_role(role)
        validate_password_policy(password, username=uname)
        self._assert_ledger_writable()

        if self.get_user(uname) is not None:
            raise ValueError(f"User {uname!r} already exists.")

        pid = principal_id or self._next_principal_id(uname)
        if self.ledger.get_principal(pid) is not None:
            raise ValueError(f"Principal {pid!r} already exists.")

        key = SigningKey.generate(pid)
        with self.ledger.storage.lock:
            hrow = self.ledger.storage.conn.execute(
                "SELECT COUNT(*) AS n FROM principals WHERE kind = ?",
                (PrincipalKind.HUMAN.value,),
            ).fetchone()
            has_any_human = bool(hrow and int(hrow["n"]) > 0)
        reg_actor = acting_admin_key if acting_admin_key is not None else (None if has_any_human else key)
        if has_any_human and reg_actor is None:
            raise AuthenticationError(
                "Creating additional users requires an authenticated admin signing key."
            )
        self.ledger.register_principal(
            principal_id=pid,
            name=dname,
            kind=PrincipalKind.HUMAN,
            public_key=key.public_key,
            platform="console",
            metadata={"username": uname, "role": norm_role},
            actor=reg_actor,
        )

        pw_hash = hash_password(password)
        enc_key = encrypt_private_key(key, password)
        now = _iso(_utc_now())
        with self.ledger.storage.lock:
            self.ledger.storage.conn.execute(
                """
                INSERT INTO users (
                    username, display_name, role, principal_id,
                    password_hash, encrypted_private_key, created_at,
                    disabled_at, failed_login_count, locked_until
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 0, NULL)
                """,
                (uname, dname, norm_role, pid, pw_hash, enc_key, now),
            )
            self.ledger.storage.conn.commit()

        self._record_audit(
            "user.created",
            username=uname,
            actor_username=actor_username or uname,
            details={"role": norm_role, "principal_id": pid, "display_name": dname},
            signing_key=acting_admin_key or key,
        )
        return self.get_user(uname)  # type: ignore[return-value]

    def disable_user(
        self,
        username: str,
        *,
        acting_admin_key: Optional[SigningKey] = None,
        actor_username: Optional[str] = None,
    ) -> Dict[str, Any]:
        u = self.get_user(username)
        if u is None:
            raise ValueError(f"Unknown user: {username!r}")
        self._assert_ledger_writable()
        if u["role"] == "admin" and not u["disabled"] and self._active_admin_count() <= 1:
            raise ValueError("Cannot disable the last active admin.")
        now = _iso(_utc_now())
        with self.ledger.storage.lock:
            self.ledger.storage.conn.execute(
                "UPDATE users SET disabled_at = ? WHERE username = ?", (now, username)
            )
            self.ledger.storage.conn.execute(
                "UPDATE user_sessions SET revoked_at = ? WHERE username = ? AND revoked_at IS NULL",
                (now, username),
            )
            self.ledger.storage.conn.execute(
                "UPDATE user_api_tokens SET revoked_at = ? WHERE username = ? AND revoked_at IS NULL",
                (now, username),
            )
            self.ledger.storage.conn.commit()
        self._record_audit(
            "user.disabled",
            username=username,
            actor_username=actor_username,
            details={"disabled_at": now},
            signing_key=acting_admin_key,
        )
        return self.get_user(username)  # type: ignore[return-value]

    def enable_user(
        self,
        username: str,
        *,
        acting_admin_key: Optional[SigningKey] = None,
        actor_username: Optional[str] = None,
    ) -> Dict[str, Any]:
        u = self.get_user(username)
        if u is None:
            raise ValueError(f"Unknown user: {username!r}")
        self._assert_ledger_writable()
        with self.ledger.storage.lock:
            self.ledger.storage.conn.execute(
                "UPDATE users SET disabled_at = NULL, failed_login_count = 0, locked_until = NULL WHERE username = ?",
                (username,),
            )
            self.ledger.storage.conn.commit()
        self._record_audit(
            "user.enabled",
            username=username,
            actor_username=actor_username,
            details={},
            signing_key=acting_admin_key,
        )
        return self.get_user(username)  # type: ignore[return-value]

    def set_role(
        self,
        username: str,
        new_role: str | UserRole,
        *,
        acting_admin_key: Optional[SigningKey] = None,
        actor_username: Optional[str] = None,
    ) -> Dict[str, Any]:
        u = self.get_user(username)
        if u is None:
            raise ValueError(f"Unknown user: {username!r}")
        self._assert_ledger_writable()
        norm = normalize_role(new_role)
        old_role = u["role"]
        if old_role == "admin" and norm != "admin" and not u["disabled"] and self._active_admin_count() <= 1:
            raise ValueError("Cannot demote the last active admin.")
        with self.ledger.storage.lock:
            self.ledger.storage.conn.execute(
                "UPDATE users SET role = ? WHERE username = ?", (norm, username)
            )
            self.ledger.storage.conn.commit()
        self._record_audit(
            "user.role_changed",
            username=username,
            actor_username=actor_username,
            details={"old_role": old_role, "new_role": norm},
            signing_key=acting_admin_key,
        )
        return self.get_user(username)  # type: ignore[return-value]

    def reset_password(
        self,
        username: str,
        new_password: str,
        *,
        current_password: Optional[str] = None,
        acting_admin_key: Optional[SigningKey] = None,
        actor_username: Optional[str] = None,
    ) -> Dict[str, Any]:
        validate_password_policy(new_password, username=username)
        self._assert_ledger_writable()
        with self.ledger.storage.lock:
            row = self.ledger.storage.conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
        if row is None:
            raise ValueError(f"Unknown user: {username!r}")

        old_pid = str(row["principal_id"])
        rotated = False
        if current_password is not None:
            if not verify_password(current_password, str(row["password_hash"])):
                raise AuthenticationError("Current password is incorrect.")
            key = decrypt_private_key(old_pid, str(row["encrypted_private_key"]), current_password)
            new_pid = old_pid
        else:
            if acting_admin_key is None:
                raise AuthenticationError("Admin signing key required to reset another user's password.")
            new_pid = self._next_principal_id(username)
            key = SigningKey.generate(new_pid)
            self.ledger.register_principal(
                principal_id=new_pid,
                name=str(row["display_name"]),
                kind=PrincipalKind.HUMAN,
                public_key=key.public_key,
                platform="console",
                metadata={"username": username, "role": str(row["role"]), "replaces_principal_id": old_pid},
                actor=acting_admin_key,
            )
            rotated = True

        pw_hash = hash_password(new_password)
        enc_key = encrypt_private_key(key, new_password)
        now = _iso(_utc_now())
        with self.ledger.storage.lock:
            self.ledger.storage.conn.execute(
                """
                UPDATE users
                SET password_hash = ?, encrypted_private_key = ?, principal_id = ?,
                    failed_login_count = 0, locked_until = NULL
                WHERE username = ?
                """,
                (pw_hash, enc_key, new_pid, username),
            )
            self.ledger.storage.conn.execute(
                "UPDATE user_sessions SET revoked_at = ? WHERE username = ? AND revoked_at IS NULL",
                (now, username),
            )
            self.ledger.storage.conn.execute(
                "UPDATE user_api_tokens SET revoked_at = ? WHERE username = ? AND revoked_at IS NULL",
                (now, username),
            )
            self.ledger.storage.conn.commit()

        self._record_audit(
            "user.password_reset",
            username=username,
            actor_username=actor_username or username,
            details={"key_rotated": rotated, "principal_id": new_pid},
            signing_key=acting_admin_key or key,
        )
        return self.get_user(username)  # type: ignore[return-value]

    def authenticate_password(
        self,
        username: str,
        password: str,
        *,
        client_ip: str = "",
    ) -> Tuple[Dict[str, Any], SigningKey]:
        uname = str(username or "").strip()
        with self.ledger.storage.lock:
            row = self.ledger.storage.conn.execute(
                "SELECT * FROM users WHERE username = ?", (uname,)
            ).fetchone()

        if row is None:
            verify_password(password if isinstance(password, str) else "", _dummy_password_hash())
            self._record_audit(
                "user.login_failed",
                username=uname or None,
                client_ip=client_ip,
                details={"reason": "unknown_user"},
            )
            raise AuthenticationError(_GENERIC_AUTH_ERROR)

        password_ok = verify_password(password, str(row["password_hash"]))

        if row["disabled_at"]:
            self._record_audit(
                "user.login_failed",
                username=uname,
                client_ip=client_ip,
                details={"reason": "disabled"},
            )
            raise AuthenticationError(_GENERIC_AUTH_ERROR)

        now_dt = _utc_now()
        locked_until = _parse_iso(row["locked_until"])
        if locked_until is not None and locked_until > now_dt:
            self._record_audit(
                "user.login_failed",
                username=uname,
                client_ip=client_ip,
                details={"reason": "locked"},
            )
            raise AuthenticationError(_GENERIC_AUTH_ERROR)

        principal = self.ledger.get_principal(str(row["principal_id"]))
        if principal is None or principal.kind != PrincipalKind.HUMAN:
            self._record_audit(
                "user.login_failed",
                username=uname,
                client_ip=client_ip,
                details={"reason": "non_human_principal"},
            )
            raise AuthenticationError(_GENERIC_AUTH_ERROR)

        if not password_ok:
            fails = int(row["failed_login_count"] or 0) + 1
            new_lock = _iso(now_dt + timedelta(seconds=LOCKOUT_SECONDS)) if fails >= MAX_FAILED_LOGINS else None
            with self.ledger.storage.lock:
                self.ledger.storage.conn.execute(
                    "UPDATE users SET failed_login_count = ?, locked_until = ? WHERE username = ?",
                    (fails, new_lock, uname),
                )
                self.ledger.storage.conn.commit()
            self._record_audit(
                "user.login_failed",
                username=uname,
                client_ip=client_ip,
                details={"reason": "bad_password", "failed_count": fails, "locked": bool(new_lock)},
            )
            raise AuthenticationError(_GENERIC_AUTH_ERROR)

        key = decrypt_private_key(str(row["principal_id"]), str(row["encrypted_private_key"]), password)
        with self.ledger.storage.lock:
            self.ledger.storage.conn.execute(
                "UPDATE users SET failed_login_count = 0, locked_until = NULL WHERE username = ?",
                (uname,),
            )
            self.ledger.storage.conn.commit()

        user = _public_user(row)
        self._record_audit(
            "user.login_succeeded",
            username=uname,
            actor_username=uname,
            client_ip=client_ip,
            details={"role": user["role"], "principal_id": user["principal_id"]},
            signing_key=key,
        )
        return user, key

    def create_session(
        self,
        username: str,
        *,
        ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
    ) -> Tuple[str, str, str, str]:
        raw_token = secrets.token_urlsafe(32)
        s_hash = _hash_token(raw_token)
        csrf = secrets.token_urlsafe(24)
        now = _utc_now()
        exp = _iso(now + timedelta(seconds=max(60, int(ttl_seconds))))
        now_s = _iso(now)
        with self.ledger.storage.lock:
            self.ledger.storage.conn.execute(
                """
                INSERT INTO user_sessions (session_hash, username, csrf_token, created_at, last_seen_at, expires_at, revoked_at)
                VALUES (?, ?, ?, ?, ?, ?, NULL)
                """,
                (s_hash, username, csrf, now_s, now_s, exp),
            )
            self.ledger.storage.conn.commit()
        return raw_token, s_hash, csrf, exp

    def validate_session(
        self,
        raw_token: str,
        *,
        idle_timeout_seconds: int = DEFAULT_SESSION_IDLE_SECONDS,
    ) -> Optional[Dict[str, Any]]:
        if not raw_token:
            return None
        s_hash = _hash_token(raw_token)
        now = _utc_now()
        with self.ledger.storage.lock:
            row = self.ledger.storage.conn.execute(
                "SELECT * FROM user_sessions WHERE session_hash = ?", (s_hash,)
            ).fetchone()
            if row is None or row["revoked_at"]:
                return None
            exp = _parse_iso(row["expires_at"])
            last_seen = _parse_iso(row["last_seen_at"])
            if exp is not None and exp <= now:
                return None
            if last_seen is not None and (now - last_seen).total_seconds() > idle_timeout_seconds:
                return None
            urow = self.ledger.storage.conn.execute(
                "SELECT * FROM users WHERE username = ?", (row["username"],)
            ).fetchone()
            if urow is None or urow["disabled_at"]:
                return None
            self.ledger.storage.conn.execute(
                "UPDATE user_sessions SET last_seen_at = ? WHERE session_hash = ?",
                (_iso(now), s_hash),
            )
            self.ledger.storage.conn.commit()
            return {
                "session_hash": s_hash,
                "csrf_token": str(row["csrf_token"]),
                "expires_at": str(row["expires_at"]),
                "user": _public_user(urow),
            }

    def revoke_session(self, raw_token: str) -> None:
        if not raw_token:
            return
        s_hash = _hash_token(raw_token)
        now = _iso(_utc_now())
        with self.ledger.storage.lock:
            self.ledger.storage.conn.execute(
                "UPDATE user_sessions SET revoked_at = ? WHERE session_hash = ? AND revoked_at IS NULL",
                (now, s_hash),
            )
            self.ledger.storage.conn.commit()

    def create_api_token(
        self,
        *,
        username: str,
        signing_key: SigningKey,
        label: str,
        role: Optional[str | UserRole] = None,
        expires_in_seconds: Optional[int] = None,
        acting_admin_key: Optional[SigningKey] = None,
        actor_username: Optional[str] = None,
    ) -> Tuple[str, Dict[str, Any]]:
        user = self.get_user(username)
        if user is None:
            raise ValueError(f"Unknown user: {username!r}")
        self._assert_ledger_writable()
        if user["disabled"]:
            raise ValueError("Cannot create API token for disabled user.")
        eff_role = normalize_role(role) if role is not None else str(user["role"])
        if ROLE_RANK[eff_role] > ROLE_RANK[str(user["role"])]:
            raise AuthorizationError(
                f"Token role {eff_role!r} cannot exceed user's own role {user['role']!r}."
            )
        raw_token = "ftk_" + secrets.token_urlsafe(32)
        t_hash = _hash_token(raw_token)
        token_id = "tok_" + uuid.uuid4().hex[:16]
        enc_key = encrypt_private_key(signing_key, raw_token)
        now = _utc_now()
        exp = _iso(now + timedelta(seconds=int(expires_in_seconds))) if expires_in_seconds else None
        now_s = _iso(now)
        with self.ledger.storage.lock:
            self.ledger.storage.conn.execute(
                """
                INSERT INTO user_api_tokens (
                    token_id, token_hash, username, role, label,
                    encrypted_private_key, created_at, expires_at, revoked_at, last_used_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (token_id, t_hash, username, eff_role, str(label or "automation"), enc_key, now_s, exp),
            )
            self.ledger.storage.conn.commit()
        self._record_audit(
            "user.token_created",
            username=username,
            actor_username=actor_username or username,
            details={"token_id": token_id, "role": eff_role, "label": str(label or "automation")},
            signing_key=acting_admin_key or signing_key,
        )
        rec = {
            "token_id": token_id,
            "username": username,
            "role": eff_role,
            "label": str(label or "automation"),
            "created_at": now_s,
            "expires_at": exp,
            "revoked_at": None,
        }
        return raw_token, rec

    def authenticate_api_token(self, raw_token: str) -> Optional[Tuple[Dict[str, Any], str, SigningKey]]:
        if not raw_token or not raw_token.startswith("ftk_"):
            return None
        t_hash = _hash_token(raw_token)
        now = _utc_now()
        with self.ledger.storage.lock:
            row = self.ledger.storage.conn.execute(
                "SELECT * FROM user_api_tokens WHERE token_hash = ?", (t_hash,)
            ).fetchone()
            if row is None or row["revoked_at"]:
                return None
            exp = _parse_iso(row["expires_at"])
            if exp is not None and exp <= now:
                return None
            urow = self.ledger.storage.conn.execute(
                "SELECT * FROM users WHERE username = ?", (row["username"],)
            ).fetchone()
            if urow is None or urow["disabled_at"]:
                return None
            principal = self.ledger.get_principal(str(urow["principal_id"]))
            if principal is None or principal.kind != PrincipalKind.HUMAN:
                return None
            key = decrypt_private_key(str(urow["principal_id"]), str(row["encrypted_private_key"]), raw_token)
            if principal.public_key != key.public_key:
                return None
            self.ledger.storage.conn.execute(
                "UPDATE user_api_tokens SET last_used_at = ? WHERE token_id = ?",
                (_iso(now), str(row["token_id"])),
            )
            self.ledger.storage.conn.commit()
            user = _public_user(urow)
            tok_role = str(row["role"])
            eff_role = tok_role if ROLE_RANK[tok_role] <= ROLE_RANK[user["role"]] else user["role"]
            return user, eff_role, key

    def list_api_tokens(self, username: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.ledger.storage.lock:
            if username:
                rows = self.ledger.storage.conn.execute(
                    "SELECT token_id, username, role, label, created_at, expires_at, revoked_at, last_used_at FROM user_api_tokens WHERE username = ? ORDER BY created_at DESC",
                    (username,),
                ).fetchall()
            else:
                rows = self.ledger.storage.conn.execute(
                    "SELECT token_id, username, role, label, created_at, expires_at, revoked_at, last_used_at FROM user_api_tokens ORDER BY created_at DESC"
                ).fetchall()
            return [dict(r) for r in rows]

    def revoke_api_token(
        self,
        token_id: str,
        *,
        acting_admin_key: Optional[SigningKey] = None,
        actor_username: Optional[str] = None,
    ) -> None:
        self._assert_ledger_writable()
        now = _iso(_utc_now())
        with self.ledger.storage.lock:
            row = self.ledger.storage.conn.execute(
                "SELECT username FROM user_api_tokens WHERE token_id = ?", (token_id,)
            ).fetchone()
            if row is None:
                raise ValueError(f"Unknown token_id: {token_id!r}")
            self.ledger.storage.conn.execute(
                "UPDATE user_api_tokens SET revoked_at = ? WHERE token_id = ?", (now, token_id)
            )
            self.ledger.storage.conn.commit()
        self._record_audit(
            "user.token_revoked",
            username=str(row["username"]),
            actor_username=actor_username,
            details={"token_id": token_id},
            signing_key=acting_admin_key,
        )

    def list_audit_log(self, *, limit: int = 100) -> List[Dict[str, Any]]:
        with self.ledger.storage.lock:
            rows = self.ledger.storage.conn.execute(
                "SELECT * FROM user_audit_log ORDER BY occurred_at DESC LIMIT ?", (int(limit),)
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                try:
                    item["details"] = json.loads(item.pop("details_json", "{}"))
                except Exception:
                    item["details"] = {}
                out.append(item)
            return out
