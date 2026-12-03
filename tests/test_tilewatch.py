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
import json
import struct
from collections.abc import Sequence

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ctspy import checkpoint, merkle, monitor, tiles, tilewatch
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
    *,
    defer_partial: int = 0,
    max_tiles: int | None = None,
) -> tilewatch.TilePass:
    return await tilewatch.watch_tiles(
        tiled,
        cursor,
        sink,
        get=log.get,
        verifiers=verifiers,
        origin=ORIGIN,
        defer_partial=defer_partial,
        max_tiles=max_tiles,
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


# -- tests added after mutation testing: each pins a decision no earlier test depended on ---------------


def stored(count: int) -> tuple[monitor.Cursor, tuple[bytes, ...]]:
    """A frontier over `count` INVENTED entries and their level-0 hashes."""
    leaves = [b"stored %d" % n for n in range(count)]
    return monitor.Cursor().extended(leaves), tuple(merkle.leaf_hash(leaf) for leaf in leaves)


async def test_defer_partial_below_zero_is_refused() -> None:
    log, tiled, verifiers = make("tlog-tiles", 10)
    for bad in (-1, -5):
        with pytest.raises(ValueError, match="defer_partial"):
            await step(log, tiled, verifiers, TileCursor(), Collect(), defer_partial=bad)
    assert log.asked == []  # refused before anything is fetched


async def test_a_log_that_shrinks_by_one_entry_is_refused() -> None:
    log, tiled, verifiers = make("tlog-tiles", 300)
    sink = Collect()
    first = await step(log, tiled, verifiers, TileCursor(), sink)
    log.checkpoint_text = log.checkpoint(299)
    with pytest.raises(VerificationError, match="after this monitor verified 300"):
        await step(log, tiled, verifiers, first.cursor, sink)
    assert len(sink.batches) == 1


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
async def test_only_the_tiles_from_the_cursor_to_the_head_are_fetched(spec: str) -> None:
    """The level-0 tiles are read from the cursor's tile on: a tile wholly behind it is not fetched again."""
    log, tiled, verifiers = make(spec, 300)
    sink = Collect()
    first = await step(log, tiled, verifiers, TileCursor(), sink)
    log.grow(700)
    log.asked.clear()
    second = await step(log, tiled, verifiers, first.cursor, sink)
    assert second.delivered == 400
    behind = [
        url for url in log.asked if url.endswith(("/tile/0/000", "/data/000", "/entries/000"))
    ]
    assert behind == [], log.asked
    assert "https://log.invented.example/tile/0/001" in log.asked


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
@pytest.mark.parametrize("defer", [0, 3])
async def test_a_tree_that_ends_on_a_tile_boundary_has_no_partial_tile(
    spec: str, defer: int
) -> None:
    """512 entries are two full tiles: no third tile is asked for, and nothing is withheld, deferral or not."""
    log, tiled, verifiers = make(spec, 256)
    sink = Collect()
    first = await step(log, tiled, verifiers, TileCursor(), sink, defer_partial=defer)
    assert (first.delivered, first.withheld) == (256, 0)
    log.grow(512)
    log.asked.clear()
    second = await step(log, tiled, verifiers, first.cursor, sink, defer_partial=defer)
    assert (second.delivered, second.withheld) == (256, 0)
    assert second.cursor.deferred_tile is None
    assert [entry.index for entry in sink.entries] == list(range(512))
    assert not [url for url in log.asked if "/002" in url], log.asked


async def test_the_sink_is_not_called_with_nothing_to_deliver() -> None:
    log, tiled, verifiers = make("tlog-tiles", 300)
    sink = Collect()
    first = await step(log, tiled, verifiers, TileCursor(), sink, defer_partial=2)
    assert (first.delivered, first.withheld) == (256, 44)
    again = await step(log, tiled, verifiers, first.cursor, sink, defer_partial=2)
    assert (again.delivered, again.withheld) == (0, 44)  # withheld again, nothing to hand over
    last = await step(log, tiled, verifiers, again.cursor, sink, defer_partial=2)
    assert last.delivered == 44  # the third pass hands over the tile it held back
    quiet = await step(log, tiled, verifiers, last.cursor, sink)
    assert quiet.delivered == 0
    assert [len(batch) for batch in sink.batches] == [256, 44]


async def test_no_entry_reaches_the_sink_when_a_later_tile_of_the_pass_fails() -> None:
    """The first tile is sound and the second forged: the sink still receives nothing, since it is called once, last."""
    log, tiled, verifiers = make("tlog-tiles", 600)
    log.wire[300] = struct.pack(">H", 4) + b"evil"
    sink = Collect()
    with pytest.raises(VerificationError, match="entry 300 "):
        await step(log, tiled, verifiers, TileCursor(), sink)
    assert sink.batches == []


async def test_a_cursor_whose_pending_hashes_are_not_the_logs_is_refused() -> None:
    """The frontier alone does not cover `pending`: the level-0 tile must still hold what the cursor proved."""
    log, tiled, verifiers = make("tlog-tiles", 300)
    sink = Collect()
    first = await step(log, tiled, verifiers, TileCursor(), sink)
    log.grow(700)
    pending = first.cursor.pending
    bad = TileCursor(first.cursor.tree, first.cursor.delivered, (bytes(32), *pending[1:]))
    with pytest.raises(VerificationError, match="no longer holds"):
        await step(log, tiled, verifiers, bad, sink)
    assert len(sink.batches) == 1


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
async def test_a_log_that_replaced_its_partial_tiles_by_full_ones_is_followed(spec: str) -> None:
    """The checkpoint is of 300 but the log has grown and no longer serves `.p` tiles: the full ones are cut to 300."""
    log, tiled, verifiers = make(spec, 300)
    log.checkpoint_text = log.checkpoint(300)
    log.grow(700)

    async def get(url: str) -> bytes:
        if "001.p/" in url:
            raise TileNotFoundError(url)
        return await log.get(url)

    sink = Collect()
    result = await tilewatch.watch_tiles(
        tiled, TileCursor(), sink, get=get, verifiers=verifiers, origin=ORIGIN
    )
    assert (result.delivered, result.withheld) == (300, 0)
    assert result.cursor.tree_size == 300
    assert result.cursor.root_hash == log.root(300)
    assert [entry.index for entry in sink.entries] == list(range(300))
    assert [entry.leaf_input for entry in sink.entries] == log.leaf_inputs[:300]


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
async def test_the_next_url_prefix_serves_what_the_first_does_not(spec: str) -> None:
    log, _, verifiers = make(spec, 300)
    tiled = TiledLog(
        ["https://dead.invented.example", "https://log.invented.example"],
        spec=spec,  # type: ignore[arg-type]
    )
    asked: list[str] = []

    async def get(url: str) -> bytes:
        asked.append(url)
        if url.startswith("https://dead.invented.example/"):
            raise TileNotFoundError(url)
        return await log.get(url)

    sink = Collect()
    result = await tilewatch.watch_tiles(
        tiled, TileCursor(), sink, get=get, verifiers=verifiers, origin=ORIGIN
    )
    assert result.delivered == 300
    assert asked[:2] == [
        "https://dead.invented.example/checkpoint",
        "https://log.invented.example/checkpoint",
    ]

    async def nothing(url: str) -> bytes:
        raise TileNotFoundError(url)

    with pytest.raises(TileNotFoundError):
        await tilewatch.watch_tiles(
            tiled, TileCursor(), Collect(), get=nothing, verifiers=verifiers, origin=ORIGIN
        )


def test_a_data_tile_with_fewer_entries_than_are_proven_is_refused() -> None:
    """`fetch_tile` already rejects a short tile, so this is the second line of defence, tested where it is."""
    log = TiledLog(["https://log.invented.example"], spec="tlog-tiles")
    body = b"".join(struct.pack(">H", 1) + bytes([n]) for n in range(3))
    hashes = [merkle.leaf_hash(bytes([n])) for n in range(4)]
    with pytest.raises(VerificationError, match="3 entries, 4 are proven"):
        tilewatch._verified(log, body, 0, hashes)
    assert [e.index for e in tilewatch._verified(log, body, 0, hashes[:3])] == [0, 1, 2]


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
async def test_tiles_above_level_one_are_read_and_checked(spec: str) -> None:
    """A tree of 66819 entries has edge tiles at levels 0, 1 (index 1, width 5) and 2 (index 0, width 1)."""
    count = 65536 + 5 * 256 + 3
    log, tiled, verifiers = make(spec, count)
    sink = Collect()
    first = await step(log, tiled, verifiers, TileCursor(), sink)
    assert first.cursor.tree_size == count
    assert first.cursor.root_hash == log.root(count)
    assert first.delivered == count
    for url in ("tile/1/001.p/5", "tile/2/000.p/1"):
        assert f"https://log.invented.example/{url}" in log.asked
    for url in ("tile/1/001.p/5", "tile/2/000.p/1"):
        liar, tiled2, verifiers2 = make(spec, count)
        good = await liar.get(f"https://log.invented.example/{url}")
        liar.override[f"https://log.invented.example/{url}"] = bytes([good[0] ^ 1]) + good[1:]
        refused = Collect()
        with pytest.raises(VerificationError):
            await step(liar, tiled2, verifiers2, TileCursor(), refused)
        assert refused.batches == []


def test_a_stored_cursor_is_checked_as_it_is_loaded() -> None:
    tree, pending = stored(3)
    good = TileCursor(tree, 0, pending)
    assert TileCursor.from_json(good.to_json()) == good
    document = json.loads(good.to_json())

    def variant(**changes: object) -> str:
        return json.dumps({**document, **changes})

    for bad in (
        variant(delivered=False),  # a bool is an int in Python, and not a count
        variant(delivered=1.0),
        variant(delivered="0"),
        variant(deferred_passes=0.0),
        variant(deferred_tile=1.5, deferred_passes=1),
        variant(deferred_tile=True, deferred_passes=1),
        variant(pending=["!" + document["pending"][0], *document["pending"][1:]]),
    ):
        with pytest.raises(tilewatch.TilewatchError):
            TileCursor.from_json(bad)


def test_a_cursor_that_does_not_describe_a_tree_is_refused() -> None:
    tree, pending = stored(3)
    for bad in (
        lambda: TileCursor(tree, 0, ()),  # three leaves, no pending hashes
        lambda: TileCursor(tree, 0, pending[:2]),
        lambda: TileCursor(tree, 0, (*pending, bytes(32))),
        lambda: TileCursor(tree, 0, (*pending[:2], pending[2][:31])),  # a hash is 32 bytes
        lambda: TileCursor(tree, 4, pending),  # more delivered than the tree holds
        lambda: TileCursor(tree, 0, pending, deferred_tile=None, deferred_passes=1),
        lambda: TileCursor(tree, 0, pending, deferred_tile=0, deferred_passes=0),
        lambda: TileCursor(tree, 0, pending, deferred_tile=0, deferred_passes=-1),
    ):
        with pytest.raises(tilewatch.TilewatchError):
            bad()
    assert (
        TileCursor(tree, 3, pending).delivered == 3
    )  # pending runs from the start of the delivered tile
    assert TileCursor(tree, 0, pending, deferred_tile=0, deferred_passes=1).deferred_passes == 1


# -- max_tiles: a request budget, checked before any tile request -----------------------------------


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
async def test_max_tiles_refuses_a_gap_too_large_for_the_budget_before_any_tile_request(
    spec: str,
) -> None:
    """A gap of 700 entries needs several level-0 and data/entry tile fetches; a budget of 1 cannot afford it,
    and the refusal costs only the checkpoint request - nothing for the gap, and the cursor is unconsumed."""
    log, tiled, verifiers = make(spec, 700)
    sink = Collect()
    cursor = TileCursor()
    with pytest.raises(tilewatch.TilewatchError, match="max_tiles budget"):
        await step(log, tiled, verifiers, cursor, sink, max_tiles=1)
    assert log.asked == ["https://log.invented.example/checkpoint"]
    assert sink.batches == []


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
async def test_max_tiles_allows_a_gap_the_budget_covers(spec: str) -> None:
    """The same 700-entry gap succeeds, byte for byte as without a budget, once the budget is generous enough."""
    log, tiled, verifiers = make(spec, 700)
    sink = Collect()
    cursor = TileCursor()
    passed = await step(log, tiled, verifiers, cursor, sink, max_tiles=100)
    assert passed.cursor.tree_size == 700
    assert passed.delivered == 700


async def test_max_tiles_does_not_apply_when_the_log_has_not_grown() -> None:
    """The log is unchanged: the checkpoint matches the cursor exactly, there is no gap, and even max_tiles=0
    does not refuse (one checkpoint request, nothing for a gap that does not exist)."""
    log, tiled, verifiers = make("static-ct-api", 300)
    sink = Collect()
    cursor = TileCursor()
    first = await step(log, tiled, verifiers, cursor, sink)
    log.asked.clear()
    again = await step(log, tiled, verifiers, first.cursor, sink, max_tiles=0)
    assert again.delivered == 0
    assert again.cursor == first.cursor


async def test_max_tiles_is_not_negative() -> None:
    log, tiled, verifiers = make("static-ct-api", 300)
    with pytest.raises(ValueError, match="not negative"):
        await step(log, tiled, verifiers, TileCursor(), Collect(), max_tiles=-1)


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
async def test_max_tiles_lets_a_caller_widen_the_budget_and_retry(spec: str) -> None:
    """A budget too small for 700 entries, then exactly enough: the first call changes nothing, the second
    delivers everything from scratch (not a partial, resumed position - there is none to resume from)."""
    log, tiled, verifiers = make(spec, 700)
    sink = Collect()
    cursor = TileCursor()
    with pytest.raises(tilewatch.TilewatchError):
        await step(log, tiled, verifiers, cursor, sink, max_tiles=2)
    assert cursor.tree_size == 0  # the caller's cursor object is never mutated in place
    passed = await step(log, tiled, verifiers, cursor, sink, max_tiles=100)
    assert passed.delivered == 700


# -- historical_checkpoint: sound, budget-capped backfill through a log's own past checkpoints ------


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
async def test_a_backfill_through_historical_checkpoints_matches_one_pass_against_the_current_one(
    spec: str,
) -> None:
    """2000 entries, walked in three budget-capped hops through three of the log's own past checkpoints
    (sizes 500, 1200, 2000), end up exactly where one unbounded pass against the current checkpoint would."""
    log, tiled, verifiers = make(spec, 2000)
    cursor = TileCursor()
    sink = Collect()
    for stop in (500, 1200, 2000):
        historical = log.checkpoint(stop)
        passed = await tilewatch.watch_tiles(
            tiled,
            cursor,
            sink,
            get=log.get,
            verifiers=verifiers,
            origin=ORIGIN,
            max_tiles=40,
            historical_checkpoint=historical,
        )
        cursor = passed.cursor
    assert cursor.tree_size == 2000
    assert cursor.root_hash == log.root(2000)
    assert [entry.index for entry in sink.entries] == list(range(2000))
    assert [entry.leaf_input for entry in sink.entries] == log.leaf_inputs
    assert not any(
        url.endswith("/checkpoint") for url in log.asked
    )  # historical_checkpoint fetched none

    # the reference: one unbounded pass against the same log's live checkpoint, from scratch, lands on the
    # same state as the three budget-capped historical hops did
    reference_pass = await tilewatch.watch_tiles(
        tiled, TileCursor(), Collect(), get=log.get, verifiers=verifiers, origin=ORIGIN
    )
    assert reference_pass.cursor == cursor


async def test_historical_checkpoint_is_still_checked_for_origin_and_signature() -> None:
    log, tiled, verifiers = make("static-ct-api", 500)
    with pytest.raises(VerificationError, match="origin"):
        await tilewatch.watch_tiles(
            tiled,
            TileCursor(),
            Collect(),
            get=log.get,
            verifiers=verifiers,
            origin="other.example/log",
            historical_checkpoint=log.checkpoint(500),
        )
    stranger = Ed25519PrivateKey.generate()
    with pytest.raises(VerificationError):
        await tilewatch.watch_tiles(
            tiled,
            TileCursor(),
            Collect(),
            get=log.get,
            verifiers=verifiers,
            origin=ORIGIN,
            historical_checkpoint=log.checkpoint(500, key=stranger),
        )


async def test_a_forked_or_shrunk_historical_checkpoint_is_refused_the_same_way() -> None:
    """A supplied checkpoint is checked exactly like a fetched one: same size, different root (a fork, validly
    signed by the same key over different entries) and a genuinely smaller size are both refused."""
    log, tiled, verifiers = make("static-ct-api", 500)
    first = await tilewatch.watch_tiles(
        tiled,
        TileCursor(),
        Collect(),
        get=log.get,
        verifiers=verifiers,
        origin=ORIGIN,
        historical_checkpoint=log.checkpoint(500),
    )
    other, _, _ = make("static-ct-api", 500)
    other.leaf_inputs[10] = b"forked"
    other.key = log.key
    with pytest.raises(VerificationError, match="forked"):
        await tilewatch.watch_tiles(
            tiled,
            first.cursor,
            Collect(),
            get=log.get,
            verifiers=verifiers,
            origin=ORIGIN,
            historical_checkpoint=other.checkpoint(),
        )
    with pytest.raises(VerificationError, match="after this monitor verified"):
        await tilewatch.watch_tiles(
            tiled,
            first.cursor,
            Collect(),
            get=log.get,
            verifiers=verifiers,
            origin=ORIGIN,
            historical_checkpoint=log.checkpoint(200),
        )


def test_a_deeply_nested_stored_tile_cursor_is_a_tilewatch_error() -> None:
    """The stored cursor is the caller's own record, but a corrupted or hostile file must still be refused with
    the package's error and not a bare RecursionError."""
    for text in ("[" * 200_000 + "]" * 200_000, "{" * 200_000):
        with pytest.raises(tilewatch.TilewatchError, match="not a stored tile cursor"):
            TileCursor.from_json(text)


# -- backfill: a cold start walked in budget-capped steps, each tile authenticated by tileproof ----------


async def backfill_steps(
    log: SimLog,
    tiled: TiledLog,
    verifiers: list[checkpoint.Verifier],
    sink: Collect,
    *,
    max_tiles: int,
    first_cursor: TileCursor | None = None,
    stop_after: int = 1000,
) -> tuple[list[tilewatch.TilePass], list[int]]:
    """Run backfill steps against one fixed checkpoint until nothing is withheld; the tile requests per step."""
    historical = log.checkpoint()
    cursor = first_cursor or TileCursor()
    passes: list[tilewatch.TilePass] = []
    costs: list[int] = []
    while len(passes) < stop_after:
        before = len(log.asked)
        passed = await tilewatch.watch_tiles(
            tiled,
            cursor,
            sink,
            get=log.get,
            verifiers=verifiers,
            origin=ORIGIN,
            max_tiles=max_tiles,
            historical_checkpoint=historical,
            backfill=True,
        )
        costs.append(len(log.asked) - before)
        passes.append(passed)
        cursor = passed.cursor
        if not passed.withheld:
            break
    return passes, costs


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
@pytest.mark.parametrize("count", [1, 255, 256, 257, 600, 5000])
async def test_a_cold_backfill_in_steps_ends_where_one_unbounded_pass_ends(
    spec: str, count: int
) -> None:
    log, tiled, verifiers = make(spec, count)
    sink = Collect()
    passes, costs = await backfill_steps(log, tiled, verifiers, sink, max_tiles=8)
    assert [entry.index for entry in sink.entries] == list(range(count))
    assert [entry.leaf_input for entry in sink.entries] == log.leaf_inputs
    assert all(cost <= 8 for cost in costs), costs
    assert not passes[-1].cursor.backfill
    reference = await tilewatch.watch_tiles(
        tiled, TileCursor(), Collect(), get=log.get, verifiers=verifiers, origin=ORIGIN
    )
    assert passes[-1].cursor == reference.cursor
    if count >= 5000:
        assert len(passes) > 1
        assert all(step.cursor.backfill for step in passes[:-1])


async def test_a_backfill_step_reads_the_chain_and_not_every_hash_tile() -> None:
    """5,000 entries are 20 data tiles; each step stays within 8 requests, and the hash tiles above level 0
    are fetched once for the whole walk, not once per tile."""
    log, tiled, verifiers = make("static-ct-api", 5000)
    _, costs = await backfill_steps(log, tiled, verifiers, Collect(), max_tiles=8)
    assert max(costs) <= 8
    # each step re-reads the two edge tiles (levels 0 and 1) to re-derive the frontier; nothing else above level 0
    assert sum("/tile/1/" in url for url in log.asked) == len(costs)
    assert sum("/tile/0/" in url for url in log.asked) == 19 + len(
        costs
    )  # 19 full tiles once, the partial one each step


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
async def test_a_forged_level_zero_tile_is_refused_and_earlier_steps_stay_delivered(
    spec: str,
) -> None:
    log, tiled, verifiers = make(spec, 5000)
    real = log.hash_tile

    def forged(level: int, index: int, width: int) -> bytes:
        body = real(level, index, width)
        if (level, index) == (0, 12):
            body = bytes([body[0] ^ 1]) + body[1:]
        return body

    log.hash_tile = forged  # type: ignore[method-assign]
    sink = Collect()
    with pytest.raises(VerificationError):
        await backfill_steps(log, tiled, verifiers, sink, max_tiles=8)
    assert sink.entries, "steps before the forged tile delivered"
    assert max(entry.index for entry in sink.entries) < 12 * 256


async def test_a_forged_edge_tile_is_refused_before_any_entry_is_delivered() -> None:
    log, tiled, verifiers = make("static-ct-api", 5000)
    real = log.hash_tile

    def forged(level: int, index: int, width: int) -> bytes:
        body = real(level, index, width)
        if width < 256:  # the edge tile of a level
            body = body[:-1] + bytes([body[-1] ^ 1])
        return body

    log.hash_tile = forged  # type: ignore[method-assign]
    sink = Collect()
    with pytest.raises(VerificationError):
        await backfill_steps(log, tiled, verifiers, sink, max_tiles=8)
    assert not sink.entries


async def test_a_forged_data_tile_is_refused_in_a_backfill() -> None:
    log, tiled, verifiers = make("static-ct-api", 600)
    real = log.get

    async def get(url: str) -> bytes:
        body = await real(url)
        if "/data/" in url and url.endswith("/000"):
            body = body[:15] + bytes([body[15] ^ 1]) + body[16:]
        return body

    log.get = get  # type: ignore[method-assign]
    with pytest.raises(VerificationError):
        await backfill_steps(log, tiled, verifiers, Collect(), max_tiles=8)


async def test_a_continuing_backfill_refuses_a_checkpoint_other_than_the_one_it_began_from() -> (
    None
):
    log, tiled, verifiers = make("static-ct-api", 5000)
    passes, _ = await backfill_steps(log, tiled, verifiers, Collect(), max_tiles=8, stop_after=1)
    cursor = passes[0].cursor
    assert cursor.backfill
    log.grow(5100)
    with pytest.raises(tilewatch.TilewatchError, match="historical_checkpoint"):
        await tilewatch.watch_tiles(
            tiled, cursor, Collect(), get=log.get, verifiers=verifiers, origin=ORIGIN, max_tiles=8
        )


async def test_a_stored_backfill_cursor_is_only_a_position() -> None:
    """Round-trip through JSON, then resume; a cursor claiming more delivered than the tree holds, or a
    backfill flag that is not a boolean, is refused on load."""
    log, tiled, verifiers = make("tlog-tiles", 5000)
    sink = Collect()
    passes, _ = await backfill_steps(log, tiled, verifiers, sink, max_tiles=8, stop_after=2)
    stored = TileCursor.from_json(passes[-1].cursor.to_json())
    assert stored == passes[-1].cursor
    assert stored.backfill
    rest, _ = await backfill_steps(log, tiled, verifiers, sink, max_tiles=8, first_cursor=stored)
    assert [entry.index for entry in sink.entries] == list(range(5000))
    assert not rest[-1].cursor.backfill
    document = json.loads(stored.to_json())
    document["delivered"] = 5000
    with pytest.raises(tilewatch.TilewatchError):
        TileCursor.from_json(json.dumps(document))
    document["delivered"], document["backfill"] = 1, "yes"
    with pytest.raises(tilewatch.TilewatchError):
        TileCursor.from_json(json.dumps(document))


async def test_a_finished_backfill_is_followed_by_ordinary_passes() -> None:
    log, tiled, verifiers = make("static-ct-api", 600)
    sink = Collect()
    passes, _ = await backfill_steps(log, tiled, verifiers, sink, max_tiles=6)
    log.grow(900)
    follow = await step(log, tiled, verifiers, passes[-1].cursor, sink)
    assert follow.cursor.tree_size == 900
    assert [entry.index for entry in sink.entries] == list(range(900))


async def test_a_budget_that_cannot_afford_one_tile_is_refused_not_looped() -> None:
    log, tiled, verifiers = make("static-ct-api", 5000)
    with pytest.raises(tilewatch.TilewatchError, match="max_tiles"):
        await backfill_steps(log, tiled, verifiers, Collect(), max_tiles=2)


async def test_backfill_arguments_are_checked() -> None:
    log, tiled, verifiers = make("static-ct-api", 600)
    common = {"get": log.get, "verifiers": verifiers, "origin": ORIGIN}
    with pytest.raises(ValueError, match="max_tiles"):
        await tilewatch.watch_tiles(tiled, TileCursor(), Collect(), backfill=True, **common)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="defer_partial"):
        await tilewatch.watch_tiles(
            tiled,
            TileCursor(),
            Collect(),
            backfill=True,
            max_tiles=9,
            defer_partial=1,
            **common,  # type: ignore[arg-type]
        )
    warm = (await step(log, tiled, verifiers, TileCursor(), Collect())).cursor
    with pytest.raises(tilewatch.TilewatchError, match="cold"):
        await tilewatch.watch_tiles(
            tiled,
            warm,
            Collect(),
            backfill=True,
            max_tiles=9,
            **common,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize("spec", ["static-ct-api", "tlog-tiles"])
async def test_a_consistently_forged_tile_pair_is_caught_by_its_ancestors(spec: str) -> None:
    """The data tile and its level-0 hash tile agree with each other (entry 3100 is another entry), so the
    per-entry hash check passes; only the chain up to the signed frontier can tell, and does."""
    log, tiled, verifiers = make(spec, 5000)
    evil, _, _ = make(spec, 5000)
    evil.leaf_inputs[3100], evil.wire[3100] = evil.leaf_inputs[3101], evil.wire[3101]
    real = log.get

    async def get(url: str) -> bytes:
        if url.endswith(("/tile/0/012", "/tile/data/012", "/tile/entries/012")):
            return await evil.get(url)
        return await real(url)

    log.get = get  # type: ignore[method-assign]
    sink = Collect()
    with pytest.raises(VerificationError, match="does not hash to entry 12"):
        await backfill_steps(log, tiled, verifiers, sink, max_tiles=8)
    assert max((entry.index for entry in sink.entries), default=-1) < 12 * 256


class FastLog(SimLog):
    """`SimLog` for logs of tens of thousands of entries: every hash tile is cut from level hashes built once."""

    def __init__(self, count: int, key: Ed25519PrivateKey) -> None:
        super().__init__("tlog-tiles", count, key)
        self._roots: dict[int, bytes] = {}
        level = [merkle.leaf_hash(entry) for entry in self.leaf_inputs]
        self.levels = [level]
        while len(level) >= 256:
            level = [
                tiles.subtree_hash(level[start : start + 256])
                for start in range(0, len(level) - 255, 256)
            ]
            self.levels.append(level)

    def root(self, size: int) -> bytes:
        if size not in self._roots:
            self._roots[size] = merkle.tree_hash(self.leaf_inputs[:size])
        return self._roots[size]

    def hash_tile(self, level: int, index: int, width: int) -> bytes:
        return b"".join(self.levels[level][index * 256 : index * 256 + width])


async def test_a_backfill_through_a_chain_three_hash_levels_deep() -> None:
    """70,000 entries: a level-0 tile's parent is a full level-1 tile, whose parent is the partial level-2
    edge tile, so authenticating tile 0 walks 0 -> 1 -> 2, and the edge tile is checked against the frontier."""
    key = Ed25519PrivateKey.generate()
    log = FastLog(70_000, key)
    verifiers = [checkpoint.ed25519_verifier(ORIGIN, key.public_key().public_bytes_raw())]
    tiled = TiledLog(["https://log.invented.example"], spec="tlog-tiles")
    sink = Collect()
    passes, costs = await backfill_steps(log, tiled, verifiers, sink, max_tiles=12)
    assert [entry.index for entry in sink.entries] == list(range(70_000))
    assert all(cost <= 12 for cost in costs)
    assert any("/tile/2/" in url for url in log.asked)
    assert not passes[-1].cursor.backfill
    assert passes[-1].cursor.root_hash == log.root(70_000)
