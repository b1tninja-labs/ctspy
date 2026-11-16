"""Issuers of a static CT log: the certificates a data-tile entry's chain names by fingerprint.

``c2sp:static-ct-api@09f3e51§Issuers`` (commit ``09f3e519fe79bcbdccadcf821182e3b488a14d71``): a log serves
each issuer at ``<monitoring prefix>/issuer/<fingerprint>`` with ``Content-Type: application/pkix-cert``,
where ``<fingerprint>`` is "the lowercase hex-encoded SHA-256 hash of the ASN.1 encoding of the
certificate", "The response MUST be a single ASN.1-encoded issuing certificate, hashing to the
fingerprint", and "Every issuer referred to by a ``TileLeaf`` MUST be exposed at this endpoint". A data
tile's ``TileLeaf.chain`` holds only the 32-byte fingerprints (:attr:`ctspy.tiles.TileLeaf.chain`); this
module turns them back into the certificates an RFC 6962 ``extra_data`` chain carries.

Nothing here touches the network: :func:`fetch_issuer` takes the same ``get(url)`` callable as
:func:`ctspy.tiles.fetch_tile`. The Content-Type is the transport's to look at; the body is judged on its
bytes alone. The endpoint is immutable and its caching headers SHOULD be long-lived, which is the
caller's cache to honour, not a check this module can make on a body.
Rate limiting, backoff and retry on a transport error are ``get``'s job too, as for every other sans-IO
function in this package.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Awaitable, Callable

from .certscan import CertScanError, split_certificate
from .errors import VerificationError
from .tiles import HASH_SIZE, TiledLog, TileLeaf, TileNotFoundError
from .transcript import TranscriptError

__all__ = ["chain_of", "fetch_issuer", "issuer_path"]

Getter = Callable[[str], Awaitable[bytes]]

_FINGERPRINT = re.compile(r"[0-9a-f]{64}")


def _hex(fingerprint: str | bytes) -> str:
    if isinstance(fingerprint, bytes):
        if len(fingerprint) != HASH_SIZE:
            raise ValueError(f"a fingerprint is {HASH_SIZE} bytes, this one is {len(fingerprint)}")
        return fingerprint.hex()
    if _FINGERPRINT.fullmatch(fingerprint) is None:
        raise ValueError("a fingerprint is 64 lowercase hex digits (static-ct-api §Issuers)")
    return fingerprint


def issuer_path(fingerprint: str | bytes) -> str:
    """The path below a prefix of an issuer: ``issuer/<fingerprint>``.

    ``fingerprint`` is the lowercase hex SHA-256 the text defines, or the 32 raw bytes a ``TileLeaf``
    carries (written as lowercase hex). Uppercase hex, any other length and anything not hex raise
    ``ValueError``.
    """
    return f"issuer/{_hex(fingerprint)}"


def _check(body: bytes, fingerprint: bytes) -> None:
    try:
        split_certificate(body)  # one strict DER certificate, no octet after it
    except CertScanError as error:
        raise TranscriptError(f"the issuer answer is not one DER certificate: {error}") from error
    if hashlib.sha256(body).digest() != fingerprint:
        raise VerificationError(
            f"the issuer answer does not hash to its fingerprint {fingerprint.hex()}"
        )


async def fetch_issuer(log: TiledLog, fingerprint: str | bytes, *, get: Getter) -> bytes:
    """Fetch the issuer certificate with ``fingerprint`` through ``get`` and return its checked DER.

    The fingerprint is validated by :func:`issuer_path` before ``get`` is called. ``get(url)`` is the
    caller's transport, with the contract of :func:`ctspy.tiles.fetch_tile`: it returns the body, raises
    :class:`~ctspy.tiles.TileNotFoundError` for an absent resource, and does not follow redirects. The log's
    URL prefixes are tried in order, and an absent resource, a body that is not one DER certificate
    (:class:`~ctspy.transcript.TranscriptError`) or a body that does not hash to the fingerprint
    (:class:`~ctspy.errors.VerificationError`) moves on to the next prefix, since the prefixes MUST serve the
    same content. When none answers, the last failure is raised. The certificate is returned only if it is
    exactly one strict DER certificate (:func:`ctspy.certscan.split_certificate`) whose SHA-256 is the
    fingerprint.
    """
    path = issuer_path(fingerprint)
    wanted = bytes.fromhex(_hex(fingerprint))
    failure: Exception = TileNotFoundError("no URL prefix served the issuer")
    for prefix in log.prefixes:
        try:
            body = await get(f"{prefix}/{path}")
        except TileNotFoundError as error:
            failure = error
            continue
        try:
            _check(body, wanted)
        except (TranscriptError, VerificationError) as error:
            failure = error
            continue
        return body
    raise failure


async def chain_of(log: TiledLog, leaf: TileLeaf, *, get: Getter) -> tuple[bytes, ...]:
    """The certificate chain of a data-tile entry: one checked DER certificate per fingerprint, in order.

    Each distinct fingerprint is fetched once, in the order it first appears; a repeat reuses the
    certificate already checked. An empty ``leaf.chain`` gives an empty tuple. Failures are those of
    :func:`fetch_issuer`.
    """
    fetched: dict[bytes, bytes] = {}
    for fingerprint in leaf.chain:
        if fingerprint not in fetched:
            fetched[fingerprint] = await fetch_issuer(log, fingerprint, get=get)
    return tuple(fetched[fingerprint] for fingerprint in leaf.chain)
