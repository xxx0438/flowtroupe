# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Optional RFC 3161 trusted timestamps for checkpoints and audit packages.

A Time-Stamp Authority (TSA) signs a digest together with its own clock. The
token shows that the digest existed no later than that time, without trusting
this host's clock or any FlowTroupe signing key. Only a SHA-256 digest is sent.

Timestamping is off until ``timestamping.tsa_urls`` is configured. A response is
stored only after it passes the same check an auditor runs offline with
``flowtroupe-verify --tsa-ca``.
"""

from __future__ import annotations

import base64
import logging
import secrets
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Sequence

from flowtroupe.errors import TimestampUnavailableError
from flowtroupe.redaction import redact_target_host_only
from flowtroupe_verify import (
    MAX_TIMESTAMP_TOKEN_BYTES,
    TIMESTAMP_FORMAT_ID,
    TIMESTAMP_FORMAT_VERSION,
    TimestampError,
    load_crls,
    load_trust_anchors,
    require_timestamp_support,
    verify_timestamp_token,
)

logger = logging.getLogger("flowtroupe.timestamping")

# A response wraps the token in a short status block.
_MAX_RESPONSE_BYTES = MAX_TIMESTAMP_TOKEN_BYTES + 4096


class TimestampClient:
    """Requests RFC 3161 tokens and returns only those that verify.

    ``tsa_urls`` are tried in order until one returns a token that chains to a
    certificate in ``ca_file``.
    """

    def __init__(
        self,
        *,
        tsa_urls: Sequence[str],
        ca_file: str,
        required: bool = False,
        timeout_seconds: float = 10.0,
        crl_file: str = "",
        event_batches: bool = False,
        per_event: bool = False,
        urlopen: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.tsa_urls = list(tsa_urls)
        self.ca_file = ca_file
        self.crl_file = crl_file
        self.event_batches = event_batches
        self.per_event = per_event
        self.required = required
        self.timeout_seconds = timeout_seconds
        self._urlopen = urlopen or _urlopen_no_redirect

    def revocation_crls(self) -> Optional[List[Any]]:
        """Load the configured CRL. None means revocation is not checked here."""
        if not (self.crl_file or "").strip():
            return None
        return load_crls([self.crl_file])

    def trust_anchors(self) -> List[Any]:
        """Load the configured TSA certificates. Raises when timestamps cannot be checked here."""
        require_timestamp_support()
        return load_trust_anchors(self.ca_file)

    def stamp(self, subject: str, digest: str) -> Optional[Dict[str, Any]]:
        """Return a verified token record for ``digest``.

        When no TSA gives a usable token, raises TimestampUnavailableError if
        timestamps are required, and otherwise logs a warning and returns None.
        """
        failures: List[str] = []
        try:
            anchors = self.trust_anchors()
        except (OSError, ValueError) as exc:
            failures.append(str(exc))
        else:
            for url in self.tsa_urls:
                # Host only: a TSA URL can carry an account key in its path or query.
                host = redact_target_host_only(url)
                try:
                    token = self._request_token(url, digest, anchors)
                except Exception as exc:
                    failures.append(host + ": " + _failure_reason(exc))
                    continue
                return {
                    "format": TIMESTAMP_FORMAT_ID,
                    "format_version": TIMESTAMP_FORMAT_VERSION,
                    "subject": subject,
                    "digest": digest,
                    "token": base64.b64encode(token).decode("ascii"),
                    "tsa": host,
                }
        reasons = "; ".join(failures)
        if self.required:
            raise TimestampUnavailableError(
                "Trusted timestamp required but not obtained (fail-closed): " + reasons
            )
        logger.warning(
            "WARNING: no trusted timestamp for this %s. Continuing without one because "
            "timestamping.required is false. Reason: %s",
            subject.replace("_", " "),
            reasons,
        )
        return None

    def _request_token(self, url: str, digest: str, anchors: Sequence[Any]) -> bytes:
        from asn1crypto import tsp

        nonce = secrets.randbits(64)
        query = tsp.TimeStampReq(
            {
                "version": "v1",
                "message_imprint": {
                    "hash_algorithm": {"algorithm": "sha256"},
                    "hashed_message": bytes.fromhex(digest.removeprefix("sha256:")),
                },
                "nonce": nonce,
                "cert_req": True,
            }
        )
        request = urllib.request.Request(
            url,
            data=query.dump(),
            headers={
                "Content-Type": "application/timestamp-query",
                "Accept": "application/timestamp-reply",
            },
            method="POST",
        )
        with self._urlopen(request, timeout=self.timeout_seconds) as response:
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
        if len(raw) > _MAX_RESPONSE_BYTES:
            raise TimestampError("timestamp_invalid", "response is too large")
        reply = tsp.TimeStampResp.load(raw, strict=True)
        status = reply["status"]["status"].native
        if status not in {"granted", "granted_with_mods"}:
            raise TimestampError("timestamp_invalid", "TSA refused the request: " + str(status))
        token = reply["time_stamp_token"].dump()
        crls = self.revocation_crls()
        verify_timestamp_token(
            token,
            digest,
            anchors,
            nonce=nonce,
            crls=crls,
            require_revocation_check=crls is not None,
        )
        return token


def _failure_reason(exc: Exception) -> str:
    """Describe a TSA failure without repeating the URL or any response body."""
    if isinstance(exc, TimestampError):
        return str(exc)
    if isinstance(exc, urllib.error.HTTPError):
        return "HTTP " + str(exc.code)
    if isinstance(exc, urllib.error.URLError):
        return str(exc.reason)
    if isinstance(exc, TimeoutError):
        return "timed out"
    return "unreadable response (" + type(exc).__name__ + ")"


def _urlopen_no_redirect(request: Any, timeout: float) -> Any:
    from flowtroupe.notify import _urlopen_no_redirect as open_without_redirects

    return open_without_redirects(request, timeout=timeout)


def attach_timestamping_from_config(ledger: Any, cfg: Any) -> None:
    """Attach a timestamp client when the operator config names at least one TSA."""
    settings = getattr(cfg, "timestamping", None)
    if settings is None or not settings.tsa_urls:
        return
    ledger.timestamp_client = TimestampClient(
        tsa_urls=settings.tsa_urls,
        ca_file=settings.ca_file,
        required=settings.required,
        timeout_seconds=settings.timeout_seconds,
        crl_file=settings.crl_file,
        event_batches=settings.event_batches,
        per_event=settings.per_event,
    )
