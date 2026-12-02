"""Submitting a chain to a v1 log: `add-chain` and `add-pre-chain` (RFC 6962 sections 4.1 and 4.2).

Every deployed log speaks v1, so this is the RFC 6962 shape even though RFC 9162 obsoletes it (its
section 5.1 `submit-entry` is v2, which no log in the list serves). The module is sans-IO, like
`tiles.fetch_tile`: the caller supplies `post(url, body)`, which sends the JSON body and returns the
response body, raising for anything but a success. Retries, timeouts and redirects are the transport's.

What it does on top of the transport is the part a client gets wrong:

- **The endpoint follows the chain.** A first element carrying the CT poison extension goes to
  `add-pre-chain`, anything else to `add-chain`.
- **Erratum 3686 (verified, section 4.2):** only the first element may be a precertificate. A chain with a
  precertificate anywhere after it is refused before anything is sent.
- **The response is read strictly** into a v1 `SignedCertificateTimestamp`: base64 that does not decode,
  a log ID that is not 32 bytes, or a signature that is not a `digitally-signed` struct are refused, not
  repaired.
- **A non-v1 `sct_version` is not an error.** Section 4.1 says a v1 client "MUST NOT construe this as an
  error", so it comes back as an undecided `Submission` with no SCT.
- **With the log's key, the SCT is verified** over the entry the log should have signed, rebuilt from the
  chain that was sent. A signature that does not verify raises `VerificationError`: the log answered, and
  what it answered is not what it was asked to sign.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from . import certscan
from .ecdsa import EcdsaKey
from .entry import MerkleTreeLeaf, PrecertEntry, TimestampedEntry, X509Entry
from .errors import CtspyError, VerificationError
from .sct import LOG_ID_BYTES, V1_SCT_VERSION, SignedCertificateTimestamp
from .sct import parse as parse_sct
from .sct import verify as verify_sct
from .transcript import TranscriptError, Writer

__all__ = [
    "ADD_CHAIN",
    "ADD_PRE_CHAIN",
    "Poster",
    "Submission",
    "SubmissionError",
    "add_chain",
]

ADD_CHAIN = "ct/v1/add-chain"
ADD_PRE_CHAIN = "ct/v1/add-pre-chain"
_UINT64_MAX = (1 << 64) - 1

Poster = Callable[[str, bytes], Awaitable[bytes]]
"""`post(url, body)`: send `body` (JSON, UTF-8) to `url` and return the response body, or raise."""


class SubmissionError(CtspyError, ValueError):
    """A chain that must not be sent, or a log response that is not a v1 `add-chain` answer."""


@dataclass(frozen=True, slots=True)
class Submission:
    """What a log answered to a submission.

    `sct` is None only when the log answered with a `sct_version` other than v1, which section 4.1
    forbids a v1 client to treat as an error. `verified` is True when the SCT verified under the key the
    caller offered, and None when it was not checked; `reason` says which and why. There is no False:
    a signature that fails raises `VerificationError` instead.
    """

    endpoint: str
    sct_version: int
    sct: SignedCertificateTimestamp | None
    verified: bool | None
    reason: str


def _b64(value: object, field: str) -> bytes:
    if not isinstance(value, str):
        raise SubmissionError(f"response field {field!r} is not a base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as error:
        raise SubmissionError(f"response field {field!r} is not valid base64") from error


def _integer(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _UINT64_MAX:
        raise SubmissionError(f"response field {field!r} is not a decimal uint64")
    return value


def _request(chain: Sequence[bytes]) -> tuple[str, bytes]:
    if not chain:
        raise SubmissionError("an empty chain has nothing to submit")
    for position, certificate in enumerate(chain[1:], start=1):
        if certscan.is_precertificate(certificate):
            raise SubmissionError(
                f"chain element {position} is a precertificate; RFC 6962 erratum 3686 (verified) allows "
                "only the first element to be one"
            )
    endpoint = ADD_PRE_CHAIN if certscan.is_precertificate(chain[0]) else ADD_CHAIN
    body = json.dumps({"chain": [base64.b64encode(item).decode("ascii") for item in chain]})
    return endpoint, body.encode("utf-8")


def _response(endpoint: str, body: bytes) -> Submission:
    try:
        answer = json.loads(body)
    except (
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as error:  # nesting too deep is not JSON either
        raise SubmissionError("the log's response is not JSON") from error
    if not isinstance(answer, dict):
        raise SubmissionError("the log's response is not a JSON object")
    missing = [
        key
        for key in ("sct_version", "id", "timestamp", "extensions", "signature")
        if key not in answer
    ]
    if "sct_version" in missing:
        raise SubmissionError("the log's response has no sct_version")
    version = _integer(answer["sct_version"], "sct_version")
    if version != V1_SCT_VERSION:
        return Submission(
            endpoint,
            version,
            None,
            None,
            f"sct_version {version} is not v1; RFC 6962 section 4.1 says not to treat that as an error",
        )
    if missing:
        raise SubmissionError("the log's response lacks " + ", ".join(missing))
    log_id = _b64(answer["id"], "id")
    if len(log_id) != LOG_ID_BYTES:
        raise SubmissionError(f"the log ID is {len(log_id)} bytes, not {LOG_ID_BYTES}")
    timestamp = _integer(answer["timestamp"], "timestamp")
    extensions = _b64(answer["extensions"], "extensions")
    signature = _b64(answer["signature"], "signature")
    try:
        wire = (
            Writer()
            .uint8(version)
            .raw(log_id)
            .uint64(timestamp)
            .opaque(extensions, length_bytes=2, minimum=0, maximum=65535)
            .raw(signature)
            .build()
        )
        sct = parse_sct(wire)
    except TranscriptError as error:
        raise SubmissionError(f"the log's SCT does not parse: {error}") from error
    return Submission(endpoint, version, sct, None, "not verified: no log key was offered")


def submitted_leaf(chain: Sequence[bytes], sct: SignedCertificateTimestamp) -> MerkleTreeLeaf | str:
    """The leaf a log signs for `chain` (RFC 6962 sections 3.1 and 3.2), or why it cannot be rebuilt here.

    For a certificate, `x509_entry` over `chain[0]`. For a precertificate, `precert_entry` over its TBS with
    the poison extension deleted and the SHA-256 of `chain[1]`'s `SubjectPublicKeyInfo`. When `chain[1]` is a
    Precertificate Signing Certificate (Extended Key Usage 1.3.6.1.4.1.11129.2.4.4), section 3.2 has the log
    rewrite the TBS's issuer and Authority Key Identifier to the final issuer's, which this module does not
    do, so it answers with the reason rather than a leaf that would make a genuine signature look forged.
    """
    first = chain[0]
    if not certscan.is_precertificate(first):
        entry: X509Entry | PrecertEntry = X509Entry(first)
    else:
        if len(chain) < 2:
            return (
                "a precertificate submitted without its issuer: issuer_key_hash cannot be computed"
            )
        purposes = certscan.extended_key_usage(chain[1]) or ()
        if certscan.PRECERT_SIGNING_OID in purposes:
            return (
                "chain[1] is a Precertificate Signing Certificate; the log rewrites the issuer and Authority "
                "Key Identifier (RFC 6962 section 3.2), which is not rebuilt here"
            )
        issuer_key_hash = hashlib.sha256(certscan.subject_public_key_info(chain[1])).digest()
        entry = PrecertEntry(issuer_key_hash, certscan.precert_tbs(first))
    stamped = TimestampedEntry(timestamp=sct.timestamp, entry=entry, extensions=sct.extensions)
    return MerkleTreeLeaf.parse(b"\x00\x00" + stamped.transcript())


async def add_chain(
    log: str, chain: Sequence[bytes], *, post: Poster, log_key: EcdsaKey | None = None
) -> Submission:
    """Submit `chain` (DER, end entity first) to the v1 log at URL prefix `log` (RFC 6962 sections 4.1, 4.2).

    RFC 9162 obsoletes this interface (its section 5.1 is v2), and every deployed log still serves it.
    The endpoint is `add-pre-chain` when `chain[0]` carries the poison extension, else `add-chain`; a chain
    with a precertificate after the first element is refused before sending (erratum 3686). `post(url, body)`
    is the caller's transport. With `log_key`, the returned SCT is verified over the entry rebuilt from
    `chain` and a failure raises `VerificationError`; without it, `verified` is None.
    """
    endpoint, body = _request(chain)
    submission = _response(endpoint, await post(f"{log.rstrip('/')}/{endpoint}", body))
    if submission.sct is None or log_key is None:
        return submission
    leaf = submitted_leaf(chain, submission.sct)
    if isinstance(leaf, str):
        return Submission(
            endpoint, submission.sct_version, submission.sct, None, "not verified: " + leaf
        )
    try:
        verify_sct(submission.sct, leaf, log_key)
    except VerificationError as error:
        raise VerificationError(f"the SCT {endpoint} returned does not verify: {error}") from error
    return Submission(endpoint, submission.sct_version, submission.sct, True, "signature verifies")
