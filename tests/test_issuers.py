"""Issuers of a static CT log: ``issuer/<fingerprint>`` at commit 09f3e519fe79bcbdccadcf821182e3b488a14d71.

The certificates are real: the leaf certificates captured from live services in ``live-scts.json``, used
here as stand-in issuers because the check is on bytes (one strict DER certificate hashing to the
fingerprint), not on what the certificate says. The transport is INVENTED: a dictionary standing in for
``get(url)``, and the responses are built here, since the specification gives no sample answer.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import pathlib
from typing import Any

import pytest

from ctspy import issuers, tiles
from ctspy.errors import VerificationError
from ctspy.tiles import TiledLog, TileNotFoundError
from ctspy.transcript import TranscriptError

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
DOCS = json.loads((FIXTURES / "live-scts.json").read_text("utf-8"))["documents"]
CERTS = [base64.b64decode(doc["cert_der"]) for doc in DOCS]
A, B = CERTS[0], CERTS[1]
PREFIXES = ("https://a.example/log", "https://b.example/log")
LOG = TiledLog([PREFIXES[0], PREFIXES[1] + "/"])


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def url(prefix: int, fingerprint: bytes) -> str:
    return f"{PREFIXES[prefix]}/issuer/{fingerprint.hex()}"


class Transport:
    """A ``get(url)`` over a dict; a missing URL is a 404. Records every URL asked for."""

    def __init__(self, resources: dict[str, bytes]) -> None:
        self.resources = resources
        self.asked: list[str] = []

    async def __call__(self, address: str) -> bytes:
        self.asked.append(address)
        if address not in self.resources:
            raise TileNotFoundError(address)
        return self.resources[address]


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def leaf_with(*fingerprints: bytes) -> tiles.TileLeaf:
    """A TileLeaf whose chain is ``fingerprints``; the rest is one INVENTED x509_entry."""
    import struct

    body = bytes([0x30, 0x03, 0x02, 0x01, 0x01])
    tile = (
        struct.pack(">QH", 1, 0)
        + len(body).to_bytes(3, "big")
        + body
        + struct.pack(">H", 0)
        + struct.pack(">H", 32 * len(fingerprints))
        + b"".join(fingerprints)
    )
    parsed = tiles.parse_data_tile(tile)[0]
    return tiles.TileLeaf(parsed.timestamped_entry, parsed.raw_entry, None, tuple(fingerprints))


def test_fixtures_are_real_certificates() -> None:
    assert len(CERTS) >= 2
    assert A != B


def test_issuer_path() -> None:
    fp = sha(A)
    assert issuers.issuer_path(fp.hex()) == f"issuer/{fp.hex()}"
    assert issuers.issuer_path(fp) == f"issuer/{fp.hex()}"


@pytest.mark.parametrize(
    "bad",
    ["", "ab", sha(A).hex().upper(), sha(A).hex() + "0", "g" * 64, sha(A).hex()[:-1], b"\x00" * 31],
)
def test_malformed_fingerprint_never_reaches_get(bad: str | bytes) -> None:
    get = Transport({})
    with pytest.raises(ValueError, match="fingerprint"):
        issuers.issuer_path(bad)
    with pytest.raises(ValueError, match="fingerprint"):
        run(issuers.fetch_issuer(LOG, bad, get=get))
    assert get.asked == []


def test_fetch_issuer() -> None:
    get = Transport({url(0, sha(A)): A})
    assert run(issuers.fetch_issuer(LOG, sha(A), get=get)) == A
    assert get.asked == [url(0, sha(A))]
    # the hex spelling names the same resource
    assert run(issuers.fetch_issuer(LOG, sha(A).hex(), get=get)) == A


def test_fetch_issuer_refuses_wrong_hash() -> None:
    get = Transport({url(0, sha(A)): B, url(1, sha(A)): B})
    with pytest.raises(VerificationError):
        run(issuers.fetch_issuer(LOG, sha(A), get=get))


def test_fetch_issuer_refuses_trailing_byte() -> None:
    # The fingerprint is that of the padded body, so only the structure check can refuse it.
    padded = A + b"\x00"
    get = Transport({url(0, sha(padded)): padded, url(1, sha(padded)): padded})
    with pytest.raises(TranscriptError):
        run(issuers.fetch_issuer(LOG, sha(padded), get=get))


def test_fetch_issuer_refuses_non_certificate() -> None:
    junk = b"-----BEGIN CERTIFICATE-----\n"
    get = Transport({url(0, sha(junk)): junk, url(1, sha(junk)): junk})
    with pytest.raises(TranscriptError):
        run(issuers.fetch_issuer(LOG, sha(junk), get=get))


def test_fetch_issuer_tries_second_prefix_after_404() -> None:
    get = Transport({url(1, sha(A)): A})
    assert run(issuers.fetch_issuer(LOG, sha(A), get=get)) == A
    assert get.asked == [url(0, sha(A)), url(1, sha(A))]


def test_fetch_issuer_recovers_from_bad_answer_on_first_prefix() -> None:
    get = Transport({url(0, sha(A)): B, url(1, sha(A)): A})
    assert run(issuers.fetch_issuer(LOG, sha(A), get=get)) == A
    assert len(get.asked) == 2


def test_fetch_issuer_not_served_raises_not_found() -> None:
    with pytest.raises(TileNotFoundError):
        run(issuers.fetch_issuer(LOG, sha(A), get=Transport({})))


def test_chain_of_in_order_each_once() -> None:
    get = Transport({url(0, sha(A)): A, url(0, sha(B)): B})
    chain = run(issuers.chain_of(LOG, leaf_with(sha(A), sha(B), sha(A)), get=get))
    assert chain == (A, B, A)
    assert get.asked == [url(0, sha(A)), url(0, sha(B))]


def test_chain_of_empty_and_failure() -> None:
    assert run(issuers.chain_of(LOG, leaf_with(), get=Transport({}))) == ()
    with pytest.raises(TileNotFoundError):
        run(issuers.chain_of(LOG, leaf_with(sha(A)), get=Transport({})))


def test_a_fingerprint_of_more_than_32_raw_bytes_is_refused() -> None:
    get = Transport({})
    for bad in (b"\x00" * 33, b"\x00" * 64):
        with pytest.raises(ValueError, match="fingerprint"):
            issuers.issuer_path(bad)
        with pytest.raises(ValueError, match="fingerprint"):
            run(issuers.fetch_issuer(LOG, bad, get=get))
    assert get.asked == []


def test_fetch_issuer_recovers_from_a_malformed_answer_on_the_first_prefix() -> None:
    # not a DER certificate at all (a structure failure, not a hash failure), then the real one
    for junk in (b"<html>moved</html>", A + b"\x00"):
        get = Transport({url(0, sha(A)): junk, url(1, sha(A)): A})
        assert run(issuers.fetch_issuer(LOG, sha(A), get=get)) == A
        assert get.asked == [url(0, sha(A)), url(1, sha(A))]
