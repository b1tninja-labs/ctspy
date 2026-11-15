"""ctspy.sctaudit: checking a static log's SCT by its ``leaf_index`` (``c2sp:static-ct-api@09f3e51§SCT Extension``).

Every byte of log data here is INVENTED: no real static-log data tile is checked in. The data tiles are
built with ``struct`` from static-ct-api's ``TileLeaf`` and RFC 6962 sec. 3.4, and the SCTs are signed
with a freshly generated P-256 key over bytes assembled here (``0x00 0x00`` then the entry), not through
ctspy's writer, so a wrong ``sct_transcript`` could not hide in both sides.
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import struct

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ctspy import sctaudit, tiles
from ctspy.ecdsa import EcdsaKey
from ctspy.sct import SignedCertificateTimestamp
from ctspy.tiles import TiledLog, TileNotFoundError

KEY = ec.generate_private_key(ec.SECP256R1())
LOG_KEY = EcdsaKey.from_spki(
    KEY.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
)
PINNED = {LOG_KEY.log_id: LOG_KEY}
TREE_SIZE = 300  # tile 0 is full, tile 1 is partial and 44 wide
INDEX = 259  # tile 1, position 3
BASE_TIME = 1_700_000_000_000


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_index_extension(index: int) -> bytes:
    body = index.to_bytes(5, "big")
    return b"\x00" + struct.pack(">H", len(body)) + body


def entry_bytes(n: int, *, precert: bool, extensions: bytes, timestamp: int | None = None) -> bytes:
    """A ``TimestampedEntry`` (RFC 6962 sec. 3.4) for entry ``n``."""
    cert = bytes([0x30, 0x03, 0x02, 0x01, n % 256])
    if precert:
        signed = struct.pack(">H", 1) + sha(b"issuer key") + struct.pack(">I", len(cert))[1:] + cert
    else:
        signed = struct.pack(">H", 0) + struct.pack(">I", len(cert))[1:] + cert
    stamp = BASE_TIME + n if timestamp is None else timestamp
    return struct.pack(">Q", stamp) + signed + struct.pack(">H", len(extensions)) + extensions


def tile_leaf(n: int, *, precert: bool, entry: bytes) -> bytes:
    out = entry
    if precert:
        pre = b"precert-" + bytes([n % 256])
        out += struct.pack(">I", len(pre))[1:] + pre
    fingerprint = sha(b"issuer 0")
    return out + struct.pack(">H", len(fingerprint)) + fingerprint


def is_precert(n: int) -> bool:
    return n % 2 == 1


def data_tile(first: int, count: int, *, replace: dict[int, bytes] | None = None) -> bytes:
    """The data tile of entries ``first`` to ``first + count - 1``; ``replace`` swaps a whole leaf."""
    replace = replace or {}
    out = b""
    for n in range(first, first + count):
        entry = entry_bytes(n, precert=is_precert(n), extensions=leaf_index_extension(n))
        out += replace.get(n, tile_leaf(n, precert=is_precert(n), entry=entry))
    return out


def make_sct(
    n: int = INDEX,
    *,
    timestamp: int | None = None,
    extensions: bytes | None = None,
    signed_over: bytes | None = None,
) -> SignedCertificateTimestamp:
    """An SCT for entry ``n``, signed by ``KEY`` over ``0x00 0x00 || TimestampedEntry``."""
    ext = leaf_index_extension(n) if extensions is None else extensions
    entry = entry_bytes(n, precert=is_precert(n), extensions=ext, timestamp=timestamp)
    signature = KEY.sign(
        b"\x00\x00" + entry if signed_over is None else signed_over, ec.ECDSA(hashes.SHA256())
    )
    return SignedCertificateTimestamp(
        version=0,
        log_id=LOG_KEY.log_id,
        timestamp=BASE_TIME + n if timestamp is None else timestamp,
        extensions=ext,
        signature=signature,
    )


TILE_1 = data_tile(256, 44)


def test_find_leaf_index_flags_absence() -> None:
    found = sctaudit.find_leaf_index(make_sct())
    assert found.present
    assert found.leaf_index == INDEX
    for bad in (b"", b"\x01\x00\x01\xff", b"\x00\x00\x04\x00\x00\x00\x01"):
        flagged = sctaudit.find_leaf_index(make_sct(extensions=bad))
        assert not flagged.present
        assert flagged.leaf_index is None
        assert flagged.reason


def test_locate() -> None:
    assert sctaudit.locate(0) == (0, 0)
    assert sctaudit.locate(INDEX) == (1, 3)
    assert sctaudit.locate(1_234_067) == (4820, 147)
    with pytest.raises(ValueError, match="negative"):
        sctaudit.locate(-1)


@pytest.mark.parametrize("n", [256, INDEX, 260, 299])
def test_audit_tile_verifies_x509_and_precert_entries(n: int) -> None:
    sct = make_sct(n)
    result = sctaudit.audit_tile(sct, TILE_1, PINNED)
    assert result.verified is True, result.reason
    assert result.leaf_index == n
    assert result.entry is not None
    assert result.entry.timestamped_entry.timestamp == BASE_TIME + n


def test_an_sct_without_leaf_index_is_flagged() -> None:
    sct = make_sct(extensions=b"")
    for result in (
        sctaudit.audit_tile(sct, TILE_1, PINNED),
        sctaudit.audit_leaf(sct, tiles.parse_data_tile(TILE_1)[3], PINNED),
    ):
        assert result.verified is False
        assert result.leaf_index is None
        assert "MUST" in result.reason


def test_an_index_pointing_at_a_different_entry_is_refused() -> None:
    # signed for entry 259 with its true index, but the tile entry at that position is another one
    sct = make_sct()
    other = tile_leaf(
        INDEX,
        precert=True,
        entry=entry_bytes(INDEX, precert=True, extensions=leaf_index_extension(INDEX + 1)),
    )
    result = sctaudit.audit_tile(sct, data_tile(256, 44, replace={INDEX: other}), PINNED)
    assert result.verified is False
    assert "extensions" in result.reason
    # the SCT's own index names position 4, whose entry is a different submission
    shifted = make_sct(INDEX + 1)
    forged = dataclasses.replace(shifted, timestamp=BASE_TIME + INDEX)
    refused = sctaudit.audit_tile(forged, TILE_1, PINNED)
    assert refused.verified is False
    assert "timestamp" in refused.reason
    # the wrong tile: tile 0's entry at that position is another submission
    wrong = sctaudit.audit_tile(make_sct(3 + 256), data_tile(0, 256), PINNED)
    assert wrong.verified is False
    assert "timestamp" in wrong.reason
    # an index past the end of the tile it was matched with
    past = sctaudit.audit_tile(make_sct(256 + 100), TILE_1, PINNED)
    assert past.verified is False
    assert "holds 44" in past.reason


def test_a_different_timestamp_is_refused() -> None:
    sct = make_sct(timestamp=BASE_TIME + INDEX + 1)
    result = sctaudit.audit_tile(sct, TILE_1, PINNED)
    assert result.verified is False
    assert "timestamp" in result.reason
    # with the log unpinned the timestamp is still compared: it is no signature question
    assert sctaudit.audit_tile(sct, TILE_1).verified is False


def test_a_tampered_signature_is_refused() -> None:
    sct = make_sct()
    flipped = bytearray(sct.signature)
    flipped[-1] ^= 0x01
    bad = dataclasses.replace(sct, signature=bytes(flipped))
    result = sctaudit.audit_tile(bad, TILE_1, PINNED)
    assert result.verified is False
    assert "signature" in result.reason
    # a signature over a different entry, valid in itself, is refused too
    elsewhere = make_sct(
        signed_over=b"\x00\x00" + entry_bytes(INDEX + 2, precert=True, extensions=b"")
    )
    assert sctaudit.audit_tile(elsewhere, TILE_1, PINNED).verified is False


def test_an_unpinned_log_is_undecided_never_success() -> None:
    sct = make_sct()
    for keys in (None, {}, {sha(b"another log"): LOG_KEY}):
        result = sctaudit.audit_tile(sct, TILE_1, keys)
        assert result.verified is None
        assert "not pinned" in result.reason
    odd = dataclasses.replace(sct, signature_algorithm=0x01)
    assert sctaudit.audit_tile(odd, TILE_1, PINNED).verified is None


def test_a_pinned_key_that_is_not_the_logs_is_refused() -> None:
    other = EcdsaKey.from_spki(
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    result = sctaudit.audit_tile(make_sct(), TILE_1, {LOG_KEY.log_id: other})
    assert result.verified is False
    assert "log id" in result.reason


class Transport:
    def __init__(self, served: dict[str, bytes]) -> None:
        self.served = served
        self.asked: list[str] = []

    async def __call__(self, url: str) -> bytes:
        self.asked.append(url)
        if url not in self.served:
            raise TileNotFoundError(url)
        return self.served[url]


def test_audit_sct() -> None:
    """audit_sct: the partial tile named by the checkpoint's size is fetched by index, and the SCT checked."""
    log = TiledLog(["https://log.example/"])
    url = "https://log.example/tile/data/001.p/44"
    transport = Transport({url: TILE_1})
    sct = make_sct()
    result = asyncio.run(
        sctaudit.audit_sct(log, sct, get=transport, tree_size=TREE_SIZE, log_keys=PINNED)
    )
    assert result.verified is True, result.reason
    assert result.leaf_index == INDEX
    assert transport.asked == [url]

    # not pinned: undecided, same fetch
    undecided = asyncio.run(
        sctaudit.audit_sct(log, sct, get=Transport({url: TILE_1}), tree_size=TREE_SIZE)
    )
    assert undecided.verified is None

    # no leaf_index: flagged before any fetch
    silent = Transport({})
    flagged = asyncio.run(
        sctaudit.audit_sct(log, make_sct(extensions=b""), get=silent, tree_size=TREE_SIZE)
    )
    assert flagged.verified is False
    assert silent.asked == []

    # an index outside the tree is refuted without a fetch
    outside = asyncio.run(
        sctaudit.audit_sct(log, make_sct(TREE_SIZE), get=silent, tree_size=TREE_SIZE)
    )
    assert outside.verified is False
    assert silent.asked == []

    # a tile that is gone is a transport failure, not a verdict on the SCT
    with pytest.raises(TileNotFoundError):
        asyncio.run(sctaudit.audit_sct(log, sct, get=Transport({}), tree_size=TREE_SIZE))

    # the full tile, for an SCT in tile 0
    full = Transport({"https://log.example/tile/data/000": data_tile(0, 256)})
    early = asyncio.run(
        sctaudit.audit_sct(log, make_sct(7), get=full, tree_size=TREE_SIZE, log_keys=PINNED)
    )
    assert early.verified is True, early.reason


def test_an_sct_for_entry_zero_has_a_leaf_index() -> None:
    """Index 0 is a real index: `present` must not be a truthiness test on it."""
    sct = make_sct(0)
    found = sctaudit.find_leaf_index(sct)
    assert found.present
    assert found.leaf_index == 0
    assert sctaudit.audit_tile(sct, data_tile(0, 256), PINNED).verified is True


def test_a_timestamp_earlier_than_the_entrys_is_refused_too() -> None:
    """The comparison is equality: an SCT dated before its entry is as wrong as one dated after it."""
    for skew in (-1, 1):
        sct = make_sct(timestamp=BASE_TIME + INDEX + skew)
        result = sctaudit.audit_tile(sct, TILE_1, PINNED)
        assert result.verified is False, skew
        assert "timestamp" in result.reason
        # unpinned, no signature check can stand in for the comparison
        unpinned = sctaudit.audit_tile(sct, TILE_1)
        assert unpinned.verified is False, skew
        assert f"has {BASE_TIME + INDEX}" in unpinned.reason


def test_the_first_position_past_the_end_of_a_partial_tile_is_refused() -> None:
    """Entry 300 of a 300-entry log is position 44 of a tile that holds 44: one past the end, not an IndexError."""
    result = sctaudit.audit_tile(make_sct(256 + 44), TILE_1, PINNED)
    assert result.verified is False
    assert result.leaf_index == 256 + 44
    assert "position 44" in result.reason
    assert "holds 44" in result.reason
