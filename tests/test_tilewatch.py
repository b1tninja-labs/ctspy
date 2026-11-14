"""`tilewatch.watch_tiles`: one pass of a tiled-log monitor, against logs INVENTED in this file.

No real tiled log's tiles or checkpoints are checked in (`docs/interop.md` records that), so every tile and
checkpoint here is built from a list of entries by the `SimLog` below, hashed with ctspy's own `merkle`
module and signed with an Ed25519 key generated per test. What these tests can show is the behaviour of the
monitor against the layout in `c2sp:tlog-tiles@09f3e51§Merkle Tree`, `§Partial Tiles` and
`c2sp:static-ct-api@09f3e51§Partial Tiles`; they cannot show that a real log's tiles parse, which
`tests/test_tiles.py` and the fetch tool are for.

Entries: a static-ct-api data-tile leaf is built field by field (RFC 6962 sec. 3.4 `TimestampedEntry`, an
empty extensions field, an empty chain), a tlog-tiles entry bundle holds opaque uint16-prefixed bytes.
"""

from __future__ import annotations

import base64
import hashlib
import struct
from collections.abc import Sequence

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ctspy import checkpoint, merkle, monitor, tilewatch
from ctspy.errors import VerificationError
from ctspy.tiles import TiledLog, TileNotFoundError
from ctspy.tilewatch import TileCursor, TileEntry

ORIGIN = "invented.example/log"
DASH = "—"


def static_entry(n: int) -> tuple[bytes, bytes]:
    """(the TimestampedEntry that is hashed, the whole TileLeaf), for an x509_entry with a 5-byte cert."""
    cert = bytes([0x30, 0x03, 0x02, 0x01, n % 256])
    signed = struct.pack(">H", 0) + struct.pack(">I", len(cert))[1:] + cert
    entry = struct.pack(">Q", 1_700_000_000_000 + n) + signed + struct.pack(">H", 0)
    return entry, entry + struct.pack(">H", 0)


class SimLog:
    """Serves `checkpoint` and tiles for the first `size` entries of `entries`, signed by `key`."""

    def __init__(self, spec: str, count: int, key: Ed25519PrivateKey) -> None:
        self.spec = spec
        self.key = key
        self.size = count
        self.leaf_inputs: list[bytes] = []
        self.wire: list[bytes] = []
        self.grow(count)
        self.asked: list[str] = []
        self.override: dict[str, bytes] = {}
        self.checkpoint_text: bytes | None = None

    def grow(self, count: int) -> None:
        for n in range(len(self.leaf_inputs), count):
            if self.spec == "static-ct-api":
                entry, whole = static_entry(n)
                self.leaf_inputs.append(b"\x00\x00" + entry)
                self.wire.append(whole)
            else:
                raw = b"invented entry %d" % n
                self.leaf_inputs.append(raw)
                self.wire.append(struct.pack(">H", len(raw)) + raw)
        self.size = count

    def root(self, size: int) -> bytes:
        return merkle.tree_hash(self.leaf_inputs[:size])

    def checkpoint(self, size: int | None = None, *, key: Ed25519PrivateKey | None = None) -> bytes:
        size = self.size if size is None else size
        text = f"{ORIGIN}\n{size}\n{base64.b64encode(self.root(size)).decode()}\n".encode()
        signer = key or self.key
        public = signer.public_key().public_bytes_raw()
        blob = checkpoint.key_id(ORIGIN, 1, public).to_bytes(4, "big") + signer.sign(text)
        return text + b"\n" + f"{DASH} {ORIGIN} {base64.b64encode(blob).decode()}\n".encode()

    def hash_tile(self, level: int, index: int, width: int) -> bytes:
        span = 256**level
        out = b""
        for j in range(width):
            start = (index * 256 + j) * span
            out += merkle.tree_hash(self.leaf_inputs[start : start + span])
        return out

    async def get(self, url: str) -> bytes:
        self.asked.append(url)
        if url in self.override:
            return self.override[url]
        path = url.removeprefix("https://log.invented.example/")
        if path == "checkpoint":
            return self.checkpoint_text or self.checkpoint()
        parts = path.split("/")  # tile/<L or data|entries>/<N...>[.p/<W>]
        width = 256
        if parts[-2].endswith(".p"):
            width = int(parts[-1])
            parts = [*parts[:-2], parts[-2].removesuffix(".p")]
        index = 0
        for element in parts[2:]:
            index = index * 1000 + int(element.removeprefix("x"))
        level = 0 if parts[1] in ("data", "entries") else int(parts[1])
        if (index * 256 + width) * 256**level > self.size:
            raise TileNotFoundError(path)
        if parts[1] in ("data", "entries"):
            return b"".join(self.wire[index * 256 : index * 256 + width])
        return self.hash_tile(level, index, width)


class Collect:
    def __init__(self) -> None:
        self.batches: list[list[TileEntry]] = []

    async def __call__(self, entries: Sequence[TileEntry]) -> None:
        self.batches.append(list(entries))

    @property
    def entries(self) -> list[TileEntry]:
        return [entry for batch in self.batches for entry in batch]


def make(spec: str, count: int) -> tuple[SimLog, TiledLog, list[checkpoint.Verifier]]:
    key = Ed25519PrivateKey.generate()
    log = SimLog(spec, count, key)
    verifier = checkpoint.ed25519_verifier(ORIGIN, key.public_key().public_bytes_raw())
    return log, TiledLog(["https://log.invented.example"], spec=spec), [verifier]  # type: ignore[arg-type]


async def step(
    log: SimLog,
    tiled: TiledLog,
    verifiers: list[checkpoint.Verifier],
    cursor: TileCursor,
    sink: Collect,
    **kw: int,
) -> tilewatch.TilePass:
    return await tilewatch.watch_tiles(
        tiled, cursor, sink, get=log.get, verifiers=verifiers, origin=ORIGIN, **kw
    )


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
async def test_watch_tiles(spec: str) -> None:
    """0 -> 300 -> 700 -> 700: each head verified, consistency by frontier, entries proven, cursor durable."""
    log, tiled, verifiers = make(spec, 300)
    sink = Collect()
    cursor = TileCursor()
    first = await step(log, tiled, verifiers, cursor, sink)
    assert first.cursor.tree_size == 300
    assert first.cursor.root_hash == log.root(300)
    assert (first.delivered, first.withheld) == (300, 0)
    cursor = TileCursor.from_json(first.cursor.to_json())  # through the durable form
    log.grow(700)
    second = await step(log, tiled, verifiers, cursor, sink)
    assert second.cursor.root_hash == log.root(700)
    assert (second.delivered, second.withheld) == (400, 0)
    assert [entry.index for entry in sink.entries] == list(range(700))
    assert [entry.leaf_input for entry in sink.entries] == log.leaf_inputs
    assert [len(batch) for batch in sink.batches] == [300, 400]
    assert (sink.entries[5].tile_leaf is not None) == (spec == "static-ct-api")
    log.asked.clear()
    third = await step(log, tiled, verifiers, second.cursor, sink)
    assert third.delivered == 0
    assert third.cursor == second.cursor
    assert log.asked == [
        "https://log.invented.example/checkpoint"
    ]  # nothing to fetch at an unchanged head


async def test_a_wrong_edge_tile_fails_and_nothing_reaches_the_sink() -> None:
    for url in (
        "tile/0/001.p/44",  # the partial level-0 tile at the edge
        "tile/0/000",  # a full level-0 tile that the frontier extends over
        "tile/1/000.p/1",  # a higher-level edge tile root_from_tiles reads
    ):
        log, tiled, verifiers = make("tlog-tiles", 300)
        good = await log.get(f"https://log.invented.example/{url}")
        log.override[f"https://log.invented.example/{url}"] = bytes([good[0] ^ 1]) + good[1:]
        sink = Collect()
        with pytest.raises(VerificationError):
            await step(log, tiled, verifiers, TileCursor(), sink)
        assert sink.batches == []


async def test_a_data_tile_that_does_not_hash_to_the_proven_tile_is_refused() -> None:
    log, tiled, verifiers = make("static-ct-api", 300)
    url = "https://log.invented.example/tile/data/000"
    _, whole = static_entry(9999)
    forged = [*log.wire[:5], whole, *log.wire[6:256]]
    log.override[url] = b"".join(forged)
    sink = Collect()
    with pytest.raises(VerificationError, match="entry 5 "):
        await step(log, tiled, verifiers, TileCursor(), sink)
    assert sink.batches == []


async def test_a_shrunk_or_forked_log_and_a_bad_signature_are_refused() -> None:
    log, tiled, verifiers = make("tlog-tiles", 300)
    sink = Collect()
    first = await step(log, tiled, verifiers, TileCursor(), sink)
    # shrink: a validly signed checkpoint of fewer entries
    log.checkpoint_text = log.checkpoint(100)
    with pytest.raises(VerificationError, match="after this monitor verified 300"):
        await step(log, tiled, verifiers, first.cursor, sink)
    # fork at the same size: other entries, signed by the same key
    other, _, _ = make("tlog-tiles", 300)
    other.leaf_inputs[10] = b"forked"
    other.key = log.key
    log.checkpoint_text = other.checkpoint()
    with pytest.raises(VerificationError, match="forked"):
        await step(log, tiled, verifiers, first.cursor, sink)
    # fork at a larger size: the new tree does not extend the old frontier
    log.leaf_inputs[10] = b"rewritten"
    log.grow(600)
    log.checkpoint_text = None
    log.wire[10] = struct.pack(">H", 9) + b"rewritten"
    with pytest.raises(VerificationError, match="not a prefix"):
        await step(log, tiled, verifiers, first.cursor, sink)
    # the signature: a checkpoint signed by a key the monitor does not trust
    log.checkpoint_text = log.checkpoint(key=Ed25519PrivateKey.generate())
    with pytest.raises(VerificationError):
        await step(log, tiled, verifiers, first.cursor, sink)
    # the origin: a head of another log, signed by the right key
    log.checkpoint_text = None
    with pytest.raises(VerificationError, match="origin"):
        await tilewatch.watch_tiles(
            tiled,
            TileCursor(),
            sink,
            get=log.get,
            verifiers=verifiers,
            origin="elsewhere.example/x",
        )
    assert len(sink.batches) == 1  # only the first, honest pass delivered


async def test_a_tampered_cursor_does_not_extend_to_the_signed_root() -> None:
    log, tiled, verifiers = make("tlog-tiles", 300)
    sink = Collect()
    first = await step(log, tiled, verifiers, TileCursor(), sink)
    log.grow(400)
    wrong = monitor.Cursor().extended([b"x"] * 300)
    bad = TileCursor(wrong, first.cursor.delivered, first.cursor.pending)
    with pytest.raises(VerificationError, match="not a prefix"):
        await step(log, tiled, verifiers, bad, sink)


async def test_a_partial_data_tile_is_withheld_for_at_most_defer_partial_passes() -> None:
    log, tiled, verifiers = make("static-ct-api", 300)  # data tile 1 is partial, 44 wide
    sink = Collect()
    partial = "https://log.invented.example/tile/data/001.p/44"
    cursor = TileCursor()
    one = await step(log, tiled, verifiers, cursor, sink, defer_partial=2)
    assert (one.delivered, one.withheld) == (256, 44)
    assert partial not in log.asked
    assert (
        "https://log.invented.example/tile/0/001.p/44" in log.asked
    )  # the level-0 tile is still verified
    cursor = TileCursor.from_json(one.cursor.to_json())  # the wait survives a restart
    two = await step(log, tiled, verifiers, cursor, sink, defer_partial=2)
    assert (two.delivered, two.withheld) == (0, 44)
    assert partial not in log.asked
    three = await step(log, tiled, verifiers, two.cursor, sink, defer_partial=2)
    assert (three.delivered, three.withheld) == (44, 0)
    assert partial in log.asked
    assert [entry.index for entry in sink.entries] == list(range(300))
    assert three.cursor.deferred_tile is None


async def test_a_withheld_tile_is_delivered_when_it_fills_and_the_log_grows() -> None:
    log, tiled, verifiers = make("tlog-tiles", 300)
    sink = Collect()
    one = await step(log, tiled, verifiers, TileCursor(), sink, defer_partial=5)
    assert one.withheld == 44
    log.grow(900)  # the held tile filled, and the next one is partial too
    two = await step(log, tiled, verifiers, one.cursor, sink, defer_partial=5)
    assert (two.delivered, two.withheld) == (768 - 256, 900 - 768)
    assert [entry.index for entry in sink.entries] == list(range(768))
    assert [entry.leaf_input for entry in sink.entries] == log.leaf_inputs[:768]
    assert two.cursor.deferred_passes == 1  # a new tile index, so a new wait


async def test_a_withheld_tile_does_not_deliver_unproven_entries_when_the_log_cheats() -> None:
    log, tiled, verifiers = make("tlog-tiles", 300)
    sink = Collect()
    one = await step(log, tiled, verifiers, TileCursor(), sink, defer_partial=1)
    log.wire[270] = (
        struct.pack(">H", 4) + b"evil"
    )  # the tile later served differs from the proven hashes
    with pytest.raises(VerificationError, match="entry 270 "):
        await step(log, tiled, verifiers, one.cursor, sink, defer_partial=1)
    assert len(sink.entries) == 256


def test_a_cursor_must_describe_a_tree() -> None:
    with pytest.raises(tilewatch.TilewatchError):
        TileCursor(monitor.Cursor(), delivered=1)
    with pytest.raises(tilewatch.TilewatchError):
        TileCursor.from_json("{}")
    assert hashlib.sha256(b"").digest() == TileCursor().root_hash
