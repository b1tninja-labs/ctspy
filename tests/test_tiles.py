"""Tiled logs: C2SP tlog-tiles and static-ct-api at commit 09f3e519fe79bcbdccadcf821182e3b488a14d71.

The specifications' own examples are used as the vectors: index 1234067 is ``x001/x234/067``, and a tree of
70,000 leaves is 273 full level-0 tiles, a partial one 112 wide, a full and a partial (17) level-1 tile and a
partial (1) level-2 tile. The tile contents are INVENTED: neither specification has a sample tile, the
entries are built here with ``struct`` (not ctspy's writer) from RFC 6962 sec. 3.4 and static-ct-api's
``TileLeaf``, and the hashes are cross-checked against ctspy's independent Merkle code.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import struct
import zlib

import pytest

from ctspy import merkle, tiles
from ctspy.errors import VerificationError
from ctspy.tiles import TiledLog, TileNotFoundError
from ctspy.transcript import TranscriptError


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_index_extension(index: int) -> bytes:
    body = index.to_bytes(5, "big")
    return b"\x00" + struct.pack(">H", len(body)) + body


def tile_leaf(
    n: int, *, precert: bool = False, chain: int = 2, extensions: bytes | None = None
) -> bytes:
    """Bytes of one TileLeaf, built field by field from static-ct-api and RFC 6962 sec. 3.4."""
    ext = leaf_index_extension(n) if extensions is None else extensions
    cert = bytes([0x30, 0x03, 0x02, 0x01, n % 256])
    if precert:
        signed = (
            struct.pack(">H", 1)
            + sha(b"issuer key %d" % n)
            + struct.pack(">I", len(cert))[1:]
            + cert
        )
    else:
        signed = struct.pack(">H", 0) + struct.pack(">I", len(cert))[1:] + cert
    entry = struct.pack(">Q", 1_700_000_000_000 + n) + signed + struct.pack(">H", len(ext)) + ext
    out = entry
    if precert:
        pre = b"precert-" + cert
        out += struct.pack(">I", len(pre))[1:] + pre
    fingerprints = b"".join(sha(b"issuer %d" % i) for i in range(chain))
    return out + struct.pack(">H", len(fingerprints)) + fingerprints


# ---- paths -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("index", "text"),
    [
        (0, "000"),
        (67, "067"),
        (999, "999"),
        (1000, "x001/000"),
        (1234067, "x001/x234/067"),  # tlog-tiles' example
        (1_000_000, "x001/x000/000"),
    ],
)
def test_tile_index_paths(index: int, text: str) -> None:
    assert tiles.format_index(index) == text
    assert tiles.parse_index(text) == index


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "1",
        "0001",
        "x001",
        "001/002",
        "x000/001",
        "x001/x234/x067",
        "x01/001",
        "001/",
        "X001/001",
    ],
)
def test_malformed_index_paths_are_refused(bad: str) -> None:
    with pytest.raises(TranscriptError):
        tiles.parse_index(bad)


def test_tile_paths_for_hash_data_and_entry_tiles() -> None:
    assert tiles.tile_path(0, 0) == "tile/0/000"
    assert tiles.tile_path(2, 1234067, 17) == "tile/2/x001/x234/067.p/17"
    assert tiles.tile_path(0, 5, kind="data") == "tile/data/005"
    assert tiles.tile_path(0, 5, 255, kind="data") == "tile/data/005.p/255"
    assert tiles.tile_path(0, 5, kind="entries") == "tile/entries/005"
    for bad in (
        lambda: tiles.tile_path(6, 0),  # static-ct-api: levels 0 to 5
        lambda: tiles.tile_path(-1, 0),
        lambda: tiles.tile_path(0, 0, 0),
        lambda: tiles.tile_path(0, 0, 257),
        lambda: tiles.tile_path(1, 0, kind="data"),
        lambda: tiles.tile_path(0, -1),
    ):
        with pytest.raises(ValueError, match=r"."):
            bad()
    assert tiles.tile_path(63, 0, max_level=63) == "tile/63/000"  # tlog-tiles allows 63
    with pytest.raises(ValueError, match=r"."):
        tiles.tile_path(64, 0, max_level=63)


@pytest.mark.parametrize(
    "path",
    [
        "tile/0/000",
        "tile/3/x001/x234/067.p/1",
        "tile/data/x001/000.p/255",
        "tile/entries/012",
    ],
)
def test_parse_tile_path_inverts_tile_path(path: str) -> None:
    ref = tiles.parse_tile_path(path)
    assert tiles.tile_path(ref.level, ref.index, ref.width, kind=ref.kind) == path
    assert ref.partial == (".p/" in path)


@pytest.mark.parametrize(
    "bad",
    [
        "tile/00/000",  # leading zero in the level
        "tile/6/000",  # past static-ct-api's levels
        "tile/0/000.p/0",
        "tile/0/000.p/256",  # a full tile has no suffix
        "tile/0/000.p/01",
        "tile/0/000.p/",
        "tile/data/000/extra",
        "tiles/0/000",
        "tile/0/x000/001",
    ],
)
def test_malformed_tile_paths_are_refused(bad: str) -> None:
    with pytest.raises(TranscriptError):
        tiles.parse_tile_path(bad)


def test_the_specifications_example_tree_of_70000_leaves() -> None:
    refs = list(tiles.tiles_for_tree(70_000))
    level0 = [r for r in refs if r.level == 0]
    assert sum(not r.partial for r in level0) == 273
    assert [r.width for r in level0 if r.partial] == [112]
    level1 = [r for r in refs if r.level == 1]
    assert [r.width for r in level1] == [256, 17]
    assert [r.width for r in refs if r.level == 2] == [1]
    assert not [r for r in refs if r.level > 2]
    assert tiles.tile_width(70_000, 0, 272) == 256
    assert tiles.tile_width(70_000, 0, 273) == 112
    assert tiles.tile_width(70_000, 1, 1) == 17
    assert tiles.tile_width(70_000, 2, 0) == 1
    with pytest.raises(ValueError, match="does not exist"):
        tiles.tile_width(70_000, 0, 274)


def test_a_tree_of_256_is_a_full_level_0_tile_and_a_partial_level_1_tile_of_width_1() -> None:
    refs = list(tiles.tiles_for_tree(256))
    assert [(r.level, r.index, r.width) for r in refs] == [(0, 0, 256), (1, 0, 1)]
    assert list(tiles.tiles_for_tree(0)) == []
    assert [(r.level, r.width) for r in tiles.tiles_for_tree(1)] == [(0, 1)]


# ---- hash tiles --------------------------------------------------------------------------------


def test_a_tile_hash_is_the_merkle_tree_hash_of_the_leaf_range() -> None:
    entries = [b"entry %d" % i for i in range(300)]
    leaf_hashes = [merkle.leaf_hash(e) for e in entries]
    full = tiles.parse_hash_tile(b"".join(leaf_hashes[:256]), 256)
    assert tiles.subtree_hash(full) == merkle.tree_hash(entries[:256])
    partial = tiles.parse_hash_tile(b"".join(leaf_hashes[256:300]), 44)
    assert tiles.subtree_hash(partial) == merkle.tree_hash(entries[256:300])
    for count in (1, 2, 3, 5, 8, 9):
        assert tiles.subtree_hash(leaf_hashes[:count]) == merkle.tree_hash(entries[:count])
    with pytest.raises(ValueError, match="empty"):
        tiles.subtree_hash([])


def test_hash_tiles_have_exactly_the_width_they_claim() -> None:
    assert len(tiles.parse_hash_tile(bytes(8192), 256)) == 256
    for data, width in ((bytes(8191), 256), (bytes(33), 1), (b"", 1), (bytes(64), 1)):
        with pytest.raises(TranscriptError):
            tiles.parse_hash_tile(data, width)


# ---- data tiles --------------------------------------------------------------------------------


def test_a_data_tile_is_parsed_and_each_entry_hashes_to_the_level_0_tile() -> None:
    parts = [tile_leaf(n, precert=n % 2 == 1, chain=n % 3) for n in range(7)]
    data = b"".join(parts)
    leaves = tiles.parse_data_tile(data)
    assert len(leaves) == 7
    assert [leaf.leaf_index for leaf in leaves] == list(range(7))
    assert [len(leaf.chain) for leaf in leaves] == [n % 3 for n in range(7)]
    assert [leaf.pre_certificate is not None for leaf in leaves] == [n % 2 == 1 for n in range(7)]
    assert leaves[1].pre_certificate == b"precert-" + bytes([0x30, 0x03, 0x02, 0x01, 1])
    assert leaves[2].chain == (sha(b"issuer 0"), sha(b"issuer 1"))
    # the Merkle leaf is 0x00 0x00 then the TimestampedEntry: the bytes up to the precertificate and chain
    for leaf in leaves:
        assert leaf.raw_entry == leaf.timestamped_entry.transcript()
        assert leaf.merkle_tree_leaf == b"\x00\x00" + leaf.raw_entry
        assert leaf.leaf_hash() == merkle.leaf_hash(leaf.merkle_tree_leaf)
    hash_tile = b"".join(leaf.leaf_hash() for leaf in leaves)
    assert len(tiles.verify_data_tile(data, hash_tile)) == 7
    # a different entry, a different order and a different count all fail
    tampered = bytearray(data)
    tampered[8 + 2 + 6] ^= 1  # inside the first certificate
    with pytest.raises(VerificationError, match="entry 0"):
        tiles.verify_data_tile(bytes(tampered), hash_tile)
    swapped = hash_tile[32:64] + hash_tile[:32] + hash_tile[64:]
    with pytest.raises(VerificationError, match="entry 0"):
        tiles.verify_data_tile(data, swapped)
    with pytest.raises(VerificationError, match="7 entries"):
        tiles.verify_data_tile(data, hash_tile[:-32])


@pytest.mark.parametrize("chain_bytes", [1, 31, 33, 65])
def test_a_certificate_chain_that_is_not_whole_fingerprints_is_refused(chain_bytes: int) -> None:
    good = tile_leaf(0, chain=0)
    bad = good[:-2] + struct.pack(">H", chain_bytes) + bytes(chain_bytes)
    with pytest.raises(TranscriptError, match="fingerprints"):
        tiles.parse_data_tile(bad)


def test_malformed_data_tiles_are_refused() -> None:
    good = tile_leaf(3, precert=True)
    assert len(tiles.parse_data_tile(good)) == 1
    for cut in range(1, len(good)):
        with pytest.raises(TranscriptError):
            tiles.parse_data_tile(good[:cut])  # every truncation, including between leaves' fields
    with pytest.raises(TranscriptError, match=r"unconsumed|wanted"):
        tiles.parse_data_tile(good + b"\x00")
    with pytest.raises(TranscriptError, match="at least one"):
        tiles.parse_data_tile(b"")
    undefined = bytearray(good)
    undefined[9] = 2  # entry_type 2 is not defined by RFC 6962
    with pytest.raises(TranscriptError, match="not defined"):
        tiles.parse_data_tile(bytes(undefined))


def entry_bundle(entries: list[bytes]) -> bytes:
    """Bytes of a tlog-tiles entry bundle (INVENTED), built with ``struct`` from "Log entries"."""
    return b"".join(struct.pack(">H", len(e)) + e for e in entries)


def test_an_entry_bundle_is_uint16_length_prefixed_entries() -> None:
    entries = [b"entry %d" % i for i in range(5)] + [b"", bytes(0xFFFF)]
    data = entry_bundle(entries)
    assert tiles.parse_entry_bundle(data) == tuple(entries)
    two = entry_bundle(entries[:2])
    boundary = len(entry_bundle(entries[:1]))
    for cut in range(1, len(two)):
        if cut == boundary:
            continue
        with pytest.raises(TranscriptError):
            tiles.parse_entry_bundle(two[:cut])  # every truncation inside an entry or its prefix
    # a cut between entries is a well-formed shorter bundle: only the count against the width catches it
    assert tiles.parse_entry_bundle(two[:boundary]) == (entries[0],)
    with pytest.raises(TranscriptError):
        tiles.parse_entry_bundle(data + b"\x00")  # a trailing byte is a cut length prefix
    with pytest.raises(TranscriptError):
        tiles.parse_entry_bundle(data + b"\x00\x05abc")  # a trailing entry shorter than its prefix
    with pytest.raises(TranscriptError, match="at least one"):
        tiles.parse_entry_bundle(b"")


def test_data_tiles_and_entry_bundles_refuse_each_others_bytes() -> None:
    data_tile = b"".join(tile_leaf(n) for n in range(3))
    bundle = entry_bundle([b"entry %d" % i for i in range(3)])
    with pytest.raises(TranscriptError):
        tiles.parse_entry_bundle(data_tile)
    with pytest.raises(TranscriptError):
        tiles.parse_data_tile(bundle)


def test_leaf_index_extension_rules() -> None:
    assert tiles.leaf_index_of(b"") is None
    assert tiles.leaf_index_of(leaf_index_extension(2**40 - 1)) == 2**40 - 1
    other = b"\x07\x00\x01\xff"
    assert (
        tiles.leaf_index_of(other + leaf_index_extension(9)) == 9
    )  # order is arbitrary and ignored
    with pytest.raises(TranscriptError, match="twice"):
        tiles.leaf_index_of(leaf_index_extension(1) + leaf_index_extension(2))
    with pytest.raises(TranscriptError, match="40-bit"):
        tiles.leaf_index_of(b"\x00\x00\x04\x00\x00\x00\x01")
    with pytest.raises(TranscriptError):
        tiles.leaf_index_of(b"\x00\x00")  # a type with no length


# ---- fetching ----------------------------------------------------------------------------------


class Transport:
    """A ``get`` made of a dict; records every URL asked for."""

    def __init__(self, served: dict[str, bytes]) -> None:
        self.served = served
        self.asked: list[str] = []

    async def __call__(self, url: str) -> bytes:
        self.asked.append(url)
        if url not in self.served:
            raise TileNotFoundError(url)
        return self.served[url]


def run(coroutine):
    return asyncio.run(coroutine)


def test_fetch_tile() -> None:
    """tiles.fetch_tile: the spec's path, the width check, the fallback prefix and the full-tile fallback."""
    log = TiledLog(["https://a.example/log/", "https://b.example/log"])
    hashes = b"".join(sha(b"%d" % i) for i in range(17))
    path = "tile/1/x001/000.p/17"
    transport = Transport({f"https://a.example/log/{path}": hashes})
    assert run(tiles.fetch_tile(log, 1000, 17, get=transport, level=1)) == hashes
    assert transport.asked == [f"https://a.example/log/{path}"]  # the trailing slash is not doubled
    # the first prefix is down: the second is tried, with the same path
    transport = Transport({f"https://b.example/log/{path}": hashes})
    assert run(tiles.fetch_tile(log, 1000, 17, get=transport, level=1)) == hashes
    assert transport.asked == [f"https://a.example/log/{path}", f"https://b.example/log/{path}"]
    # a prefix that answers a body of the wrong width is not believed
    liar = Transport(
        {f"https://a.example/log/{path}": hashes[:-32], f"https://b.example/log/{path}": hashes}
    )
    assert run(tiles.fetch_tile(log, 1000, 17, get=liar, level=1)) == hashes
    assert len(liar.asked) == 2


def test_fetch_tile_falls_back_to_the_full_tile_when_the_partial_is_gone() -> None:
    log = TiledLog(["https://a.example"])
    full = bytes(8192)
    transport = Transport({"https://a.example/tile/0/005": full})
    assert run(tiles.fetch_tile(log, 5, 100, get=transport)) == full
    assert transport.asked == ["https://a.example/tile/0/005.p/100", "https://a.example/tile/0/005"]
    nothing = Transport({})
    with pytest.raises(TileNotFoundError):
        run(tiles.fetch_tile(log, 5, 100, get=nothing))
    assert len(nothing.asked) == 2
    with pytest.raises(TileNotFoundError):  # a full tile has no fallback
        run(tiles.fetch_tile(log, 5, 256, get=Transport({})))


def test_fetch_tile_checks_data_tiles_by_entry_count() -> None:
    log = TiledLog(["https://a.example"])
    data = b"".join(tile_leaf(n) for n in range(3))
    transport = Transport({"https://a.example/tile/data/007.p/3": data})
    assert run(tiles.fetch_tile(log, 7, 3, get=transport, kind="data")) == data
    wrong = Transport({"https://a.example/tile/data/007.p/2": data})
    with pytest.raises(TileNotFoundError):  # the body was refused, then the full tile was not there
        run(tiles.fetch_tile(log, 7, 2, get=wrong, kind="data"))
    assert wrong.asked == ["https://a.example/tile/data/007.p/2", "https://a.example/tile/data/007"]
    with pytest.raises(ValueError, match="level"):
        run(tiles.fetch_tile(log, 0, 256, get=Transport({}), level=6))
    with pytest.raises(ValueError, match="prefix"):
        TiledLog([])


def test_tiled_log_binds_level_range_and_entry_directory_to_its_spec() -> None:
    """TiledLog.spec: static-ct-api (default) is levels 0-5 and ``data``; tlog-tiles is 0-63 and ``entries``."""
    static = TiledLog(["https://a.example"])
    assert (static.spec, static.max_level, static.entry_kind) == ("static-ct-api", 5, "data")
    tlog = TiledLog(["https://a.example"], spec="tlog-tiles")
    assert (tlog.spec, tlog.max_level, tlog.entry_kind) == ("tlog-tiles", 63, "entries")
    assert TiledLog(["https://a.example"], spec="tlog-tiles", max_level=10).max_level == 10
    for bad in (
        lambda: TiledLog(["https://a.example"], max_level=63),  # static-ct-api stops at 5
        lambda: TiledLog(["https://a.example"], max_level=6),
        lambda: TiledLog(["https://a.example"], spec="tlog-tiles", max_level=64),
        lambda: TiledLog(["https://a.example"], max_level=-1),
        lambda: TiledLog(["https://a.example"], spec="rfc6962"),  # type: ignore[arg-type]
    ):
        with pytest.raises(ValueError, match=r"."):
            bad()
    # the other document's directory is refused before any request is made
    for log, foreign in ((static, "entries"), (tlog, "data")):
        transport = Transport({})
        with pytest.raises(ValueError, match="serves its entries as"):
            run(tiles.fetch_tile(log, 0, 3, get=transport, kind=foreign))  # type: ignore[arg-type]
        assert transport.asked == []
    # levels 6 to 63 exist only in tlog-tiles
    for level in (6, 63):
        refused = Transport({})
        with pytest.raises(ValueError, match="level"):
            run(tiles.fetch_tile(static, 0, 1, get=refused, level=level))
        assert refused.asked == []
        hashes = sha(b"top")
        url = f"https://a.example/tile/{level}/000.p/1"
        assert (
            run(tiles.fetch_tile(tlog, 0, 1, get=Transport({url: hashes}), level=level)) == hashes
        )
    with pytest.raises(ValueError, match="level"):
        run(tiles.fetch_tile(tlog, 0, 1, get=Transport({}), level=64))


def test_fetch_tile_checks_entry_bundles_with_the_bundle_parser() -> None:
    """A tlog-tiles ``entries`` tile is parsed as an entry bundle; a data-tile body is refused for it."""
    log = TiledLog(["https://a.example", "https://b.example"], spec="tlog-tiles")
    bundle = entry_bundle([b"entry %d" % i for i in range(3)])
    data_tile = b"".join(tile_leaf(n) for n in range(3))
    path = "tile/entries/007.p/3"
    transport = Transport({f"https://a.example/{path}": bundle})
    assert run(tiles.fetch_tile(log, 7, 3, get=transport, kind="entries")) == bundle
    assert transport.asked == [f"https://a.example/{path}"]
    # a data tile served under entries is not believed; the next prefix's bundle is
    mixed = Transport({f"https://a.example/{path}": data_tile, f"https://b.example/{path}": bundle})
    assert run(tiles.fetch_tile(log, 7, 3, get=mixed, kind="entries")) == bundle
    assert len(mixed.asked) == 2
    # full tiles (no fallback, so the parse failure is what is raised): a bundle of the wrong count is
    # refused, and so is a data tile on every prefix
    full = "tile/entries/007"
    for body in (entry_bundle([b"a"] * 255), data_tile):
        served = {f"https://{h}.example/{full}": body for h in "ab"}
        with pytest.raises(TranscriptError):
            run(tiles.fetch_tile(log, 7, 256, get=Transport(served), kind="entries"))
    assert len(tiles.parse_entry_bundle(entry_bundle([b"a"] * 256))) == 256
    # and the reverse: a static-ct-api data tile request refuses a bundle body
    static = TiledLog(["https://a.example"])
    served = {"https://a.example/tile/data/007": entry_bundle([b"a"] * 256)}
    with pytest.raises(TranscriptError):
        run(tiles.fetch_tile(static, 7, 256, get=Transport(served), kind="data"))


# ---- the checkpoint root from the tiles --------------------------------------------------------


def tile_store(size: int) -> tuple[dict[tuple[int, int, int], bytes], bytes]:
    """Every hash tile of a tree of ``size`` entries, built level by level, and the tree's own root."""
    entries = [b"e%d" % i for i in range(size)]
    level_hashes = [[merkle.leaf_hash(e) for e in entries]]
    while len(level_hashes[-1]) >= 256:
        below = level_hashes[-1]
        level_hashes.append(
            [tiles.subtree_hash(below[i : i + 256]) for i in range(0, len(below) - 255, 256)]
        )
    store = {}
    for ref in tiles.tiles_for_tree(size):
        start = ref.index * 256
        store[(ref.level, ref.index, ref.width)] = b"".join(
            level_hashes[ref.level][start : start + ref.width]
        )
    return store, merkle.tree_hash(entries)


class Store:
    def __init__(self, store: dict[tuple[int, int, int], bytes]) -> None:
        self.store = store
        self.asked: list[tuple[int, int, int]] = []

    def __call__(self, level: int, index: int, width: int) -> bytes:
        self.asked.append((level, index, width))
        return self.store[(level, index, width)]


@pytest.mark.parametrize("size", [1, 2, 3, 255, 256, 257, 511, 513, 65_535, 65_536, 65_537, 70_000])
def test_tiles_rebuild_the_checkpoint_root(size: int) -> None:
    store, root = tile_store(size)
    source = Store(store)
    assert tiles.root_from_tiles(size, source) == root
    # only the partial tile at each level is read, which is all a verified checkpoint requires
    assert all(width < 256 for _, _, width in source.asked)
    assert len(source.asked) == len({level for level, _, _ in source.asked})


def test_an_empty_tree_has_the_hash_of_nothing_as_its_root() -> None:
    assert tiles.root_from_tiles(0, Store({})) == sha(b"")


def test_a_wrong_edge_tile_changes_the_root_and_a_short_one_is_refused() -> None:
    store, root = tile_store(300)
    forged = dict(store)
    forged[(0, 1, 44)] = bytes(32) + forged[(0, 1, 44)][32:]
    assert tiles.root_from_tiles(300, Store(forged)) != root
    short = dict(store)
    short[(0, 1, 44)] = short[(0, 1, 44)][:-32]
    with pytest.raises(TranscriptError):
        tiles.root_from_tiles(300, Store(short))
    with pytest.raises(ValueError, match="negative"):
        tiles.root_from_tiles(-1, Store({}))


def test_full_tiles_are_checked_against_the_level_above() -> None:
    store, _ = tile_store(70_000)
    assert tiles.check_full_tiles(70_000, Store(store)) == 273 + 1
    forged = dict(store)
    tile = forged[(0, 5, 256)]
    forged[(0, 5, 256)] = tile[:-32] + bytes(32)
    with pytest.raises(VerificationError, match="tile 0/5 does not hash"):
        tiles.check_full_tiles(70_000, Store(forged))


# ---- entry bundles against their level-0 tile, gzip, balancing and the parallel fallback -------
# Every body below is INVENTED (no real tile is checked in), as above.


def bundle_and_hashes(count: int) -> tuple[bytes, bytes, list[bytes]]:
    entries = [b"bundle entry %d" % i for i in range(count)]
    return entry_bundle(entries), b"".join(merkle.leaf_hash(e) for e in entries), entries


def test_entry_bundle_entries_are_hashed_against_the_level_0_tile() -> None:
    bundle, hashes, entries = bundle_and_hashes(5)
    assert list(tiles.verify_entry_bundle(bundle, hashes)) == entries
    # a flipped byte inside entry 3 fails, and names the position
    at = bundle.index(entries[3]) + 2
    flipped = bundle[:at] + bytes([bundle[at] ^ 1]) + bundle[at + 1 :]
    with pytest.raises(VerificationError, match="entry 3"):
        tiles.verify_entry_bundle(flipped, hashes)
    # the first disagreement is reported, not a later one
    swapped = hashes[32:64] + hashes[:32] + hashes[64:]
    with pytest.raises(VerificationError, match="entry 0"):
        tiles.verify_entry_bundle(bundle, swapped)
    # a count mismatch either way
    with pytest.raises(VerificationError, match="5 entries, the hash tile 4"):
        tiles.verify_entry_bundle(bundle, hashes[:-32])
    with pytest.raises(VerificationError, match="5 entries, the hash tile 6"):
        tiles.verify_entry_bundle(bundle, hashes + bytes(32))
    # the leaf prefix matters: a hash without the 0x00 domain separation is not the tile's hash
    plain = b"".join(sha(e) for e in entries)
    with pytest.raises(VerificationError):
        tiles.verify_entry_bundle(bundle, plain)
    # malformed input is a parse error, not a verification one
    with pytest.raises(TranscriptError):
        tiles.verify_entry_bundle(bundle[:-1], hashes)


def gz(data: bytes) -> bytes:
    return gzip.compress(data, mtime=0)


def test_gzip_body_decodes_and_identity_passes_through() -> None:
    raw = bytes(range(256)) * 32
    assert tiles.decode_body(gz(raw), "gzip") == raw
    assert tiles.decode_body(gz(raw), " GZip ") == raw
    assert tiles.decode_body(gz(raw), "x-gzip") == raw
    assert tiles.decode_body(raw) == raw
    assert tiles.decode_body(raw, None) == raw
    assert tiles.decode_body(raw, "") == raw
    assert tiles.decode_body(raw, "identity") == raw
    assert tiles.decode_body(gz(gz(raw)), "gzip, gzip") == raw  # codings undone last to first
    assert tiles.decode_body(gz(raw), "identity, gzip") == raw


def test_gzip_decompression_bomb_is_refused_at_the_limit() -> None:
    bomb = gz(bytes(10_000_000))
    assert len(bomb) < 20_000  # about 1000:1
    with pytest.raises(tiles.ContentEncodingError, match="limit"):
        tiles.decode_body(bomb, "gzip", limit=1_000_000)
    assert (
        len(tiles.decode_body(bomb, "gzip", limit=10_000_000)) == 10_000_000
    )  # exactly at the cap
    with pytest.raises(tiles.ContentEncodingError):
        tiles.decode_body(bomb, "gzip", limit=9_999_999)
    with pytest.raises(tiles.ContentEncodingError, match="limit"):
        tiles.decode_body(bytes(101), None, limit=100)  # the cap holds for an unencoded body too
    assert tiles.MAX_DECODED_BODY == 64 * 1024 * 1024


@pytest.mark.parametrize("encoding", ["br", "deflate", "zstd", "gzip, br", "compress"])
def test_unknown_content_encoding_raises_loudly(encoding: str) -> None:
    with pytest.raises(tiles.ContentEncodingError, match="not supported"):
        tiles.decode_body(b"whatever", encoding)


def test_corrupt_and_truncated_gzip_is_refused() -> None:
    good = gz(b"x" * 1000)
    with pytest.raises(tiles.ContentEncodingError):
        tiles.decode_body(good[:-10], "gzip")  # truncated
    with pytest.raises(tiles.ContentEncodingError):
        tiles.decode_body(b"not gzip at all", "gzip")
    with pytest.raises(tiles.ContentEncodingError):
        tiles.decode_body(b"", "gzip")


class EncodedTransport:
    """A ``get`` returning ``(body, content_encoding)`` pairs."""

    def __init__(self, served: dict[str, tuple[bytes, str | None]]) -> None:
        self.served = served
        self.asked: list[str] = []

    async def __call__(self, url: str) -> tuple[bytes, str | None]:
        self.asked.append(url)
        if url not in self.served:
            raise TileNotFoundError(url)
        return self.served[url]


def test_fetch_tile_decodes_gzip_and_the_legacy_get_still_works() -> None:
    log = TiledLog(["https://a.example", "https://b.example"], spec="tlog-tiles")
    bundle, hashes, _ = bundle_and_hashes(3)
    path = "tile/entries/007.p/3"
    # a gzip body sent without negotiation is decoded and then checked as a bundle
    pairs = EncodedTransport({f"https://a.example/{path}": (gz(bundle), "gzip")})
    assert run(tiles.fetch_tile(log, 7, 3, get=pairs, kind="entries")) == bundle
    # the same compressed bytes with no header are not a bundle, so the prefix is not believed
    hidden = EncodedTransport(
        {
            f"https://a.example/{path}": (gz(bundle), None),
            f"https://b.example/{path}": (bundle, None),
        }
    )
    assert run(tiles.fetch_tile(log, 7, 3, get=hidden, kind="entries")) == bundle
    assert len(hidden.asked) == 2
    # an unknown coding is a failure of that prefix; the next one is tried
    odd = EncodedTransport(
        {f"https://a.example/{path}": (bundle, "br"), f"https://b.example/{path}": (bundle, None)}
    )
    assert run(tiles.fetch_tile(log, 7, 3, get=odd, kind="entries")) == bundle
    # and when no prefix has a usable body the coding error is what is raised
    lone = TiledLog(["https://a.example"], spec="tlog-tiles")
    only_odd = EncodedTransport({"https://a.example/tile/entries/007": (bundle, "br")})
    with pytest.raises(tiles.ContentEncodingError):
        run(tiles.fetch_tile(lone, 7, 256, get=only_odd, kind="entries"))
    # a bomb served as a hash tile is refused, not inflated
    hash_log = TiledLog(["https://a.example"])
    bomb = EncodedTransport({"https://a.example/tile/0/001": (gz(bytes(100_000_000)), "gzip")})
    with pytest.raises(tiles.ContentEncodingError):
        run(tiles.fetch_tile(hash_log, 1, 256, get=bomb))
    # the legacy contract: a plain ``async def get(url) -> bytes``
    legacy = Transport({f"https://a.example/{path}": bundle})
    assert run(tiles.fetch_tile(log, 7, 3, get=legacy, kind="entries")) == bundle
    assert tiles.verify_entry_bundle(bundle, hashes)


def test_balanced_prefixes_rotate_per_request_and_default_order_is_unchanged() -> None:
    names = ["https://a.example", "https://b.example", "https://c.example"]
    plain = TiledLog(names)
    assert plain.order_prefixes() == plain.order_prefixes() == plain.prefixes
    balanced = TiledLog(names, balance=True)
    firsts = [balanced.order_prefixes()[0] for _ in range(6)]
    assert firsts == [f"https://{h}.example" for h in "abcabc"]
    assert set(balanced.order_prefixes()) == set(balanced.prefixes)  # every prefix stays reachable
    # through fetch_tile: each tile starts on the next prefix, and a failure still falls through
    log = TiledLog(["https://a.example", "https://b.example"], balance=True)
    body = bytes(32)
    served = {f"https://{h}.example/tile/0/00{i}.p/1": body for h in "ab" for i in range(4)}
    transport = Transport(served)
    for i in range(4):
        assert run(tiles.fetch_tile(log, i, 1, get=transport)) == body
    assert [u.split("/")[2] for u in transport.asked] == [
        "a.example",
        "b.example",
        "a.example",
        "b.example",
    ]
    down = Transport({"https://b.example/tile/0/009.p/1": body})
    assert run(tiles.fetch_tile(log, 9, 1, get=down)) == body  # cursor sits on a; a is down
    assert len(down.asked) == 2


class Gate:
    """A ``get`` that records overlap: both fallback requests must be in flight before either answers."""

    def __init__(self, served: dict[str, bytes]) -> None:
        self.served = served
        self.asked: list[str] = []
        self.inflight = 0
        self.peak = 0

    async def __call__(self, url: str) -> bytes:
        self.asked.append(url)
        self.inflight += 1
        self.peak = max(self.peak, self.inflight)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.inflight -= 1
        if url not in self.served:
            raise TileNotFoundError(url)
        return self.served[url]


def test_parallel_fallback_requests_the_full_tile_without_waiting_for_the_partial() -> None:
    log = TiledLog(["https://a.example"])
    full = bytes(8192)
    partial = bytes(32 * 100)
    # partial gone: the full tile is what comes back, and both were asked at once
    gate = Gate({"https://a.example/tile/0/005": full})
    assert run(tiles.fetch_tile(log, 5, 100, get=gate, parallel_fallback=True)) == full
    assert gate.peak == 2
    # both there: the partial wins
    url = "https://a.example/tile/0/005"
    both = Gate({url: full, url + ".p/100": partial})
    assert run(tiles.fetch_tile(log, 5, 100, get=both, parallel_fallback=True)) == partial
    # neither: the failure is raised, as in the sequential path
    with pytest.raises(TileNotFoundError):
        run(tiles.fetch_tile(log, 5, 100, get=Gate({}), parallel_fallback=True))
    # a full tile has no fallback to race
    one = Gate({url: full})
    assert run(tiles.fetch_tile(log, 5, 256, get=one, parallel_fallback=True)) == full
    assert one.peak == 1
    # the default stays sequential: the full tile is not asked for while the partial is served
    sequential = Gate({url + ".p/100": partial})
    assert run(tiles.fetch_tile(log, 5, 100, get=sequential)) == partial
    assert sequential.asked == [url + ".p/100"]


# ---- mutation-testing additions: boundaries the tests above left unpinned ----------------------
# Every body below is INVENTED (no real tile is checked in), as above.


def test_tile_width_at_the_exact_edges_of_the_tree() -> None:
    # a tree of exactly 256 leaves: level 0 tile 0 is full, there is no level 0 tile 1, and level 1
    # has one partial tile of width 1
    assert tiles.tile_width(256, 0, 0) == 256
    assert tiles.tile_width(256, 1, 0) == 1
    with pytest.raises(ValueError, match="does not exist"):
        tiles.tile_width(256, 0, 1)
    # the tile at the edge of a tree that ends on a tile boundary would be empty: "Empty tiles MUST NOT
    # be served", so it does not exist, however the edge index is reached
    with pytest.raises(ValueError, match="does not exist"):
        tiles.tile_width(512, 0, 2)
    with pytest.raises(ValueError, match="does not exist"):
        tiles.tile_width(65_536, 1, 1)
    assert tiles.tile_width(65_536, 1, 0) == 256
    assert tiles.tile_width(65_536, 2, 0) == 1


def test_a_leaf_index_extension_is_exactly_five_bytes_and_a_precertificate_is_not_empty() -> None:
    for size in (4, 6):
        body = bytes(size)
        with pytest.raises(TranscriptError, match="40-bit"):
            tiles.leaf_index_of(b"\x00" + struct.pack(">H", size) + body)
    good = tile_leaf(3, precert=True, chain=0)
    pre = b"precert-" + bytes([0x30, 0x03, 0x02, 0x01, 3])
    tail = struct.pack(">I", len(pre))[1:] + pre + b"\x00\x00"
    assert good.endswith(tail)
    assert tiles.parse_data_tile(good)[0].pre_certificate == pre
    empty = good[: -len(tail)] + b"\x00\x00\x00" + b"\x00\x00"
    with pytest.raises(TranscriptError):
        tiles.parse_data_tile(empty)


def test_each_position_of_a_data_tile_and_a_bundle_is_checked_and_both_counts_are_refused() -> None:
    parts = [tile_leaf(n, chain=1) for n in range(4)]
    data = b"".join(parts)
    leaves = tiles.parse_data_tile(data)
    hash_tile = b"".join(leaf.leaf_hash() for leaf in leaves)
    bundle, bundle_hashes, _ = bundle_and_hashes(4)
    for position in range(4):
        bad = (
            hash_tile[: 32 * position] + bytes(32) + hash_tile[32 * position + 32 :]
        )  # only this position disagrees
        with pytest.raises(VerificationError, match=f"entry {position} "):
            tiles.verify_data_tile(data, bad)
        bad = bundle_hashes[: 32 * position] + bytes(32) + bundle_hashes[32 * position + 32 :]
        with pytest.raises(VerificationError, match=f"entry {position} "):
            tiles.verify_entry_bundle(bundle, bad)
    # the first of two disagreements is the one named
    two = bytes(32) * 2
    with pytest.raises(VerificationError, match="entry 1 "):
        tiles.verify_data_tile(data, hash_tile[:32] + two + hash_tile[96:])
    # a hash tile with more hashes than the data tile has entries is refused too (the other direction
    # is in the data-tile test above)
    with pytest.raises(VerificationError, match="4 entries, the hash tile 5"):
        tiles.verify_data_tile(data, hash_tile + bytes(32))
    with pytest.raises(VerificationError, match="4 entries, the hash tile 3"):
        tiles.verify_data_tile(data, hash_tile[:-32])


def test_gzip_means_a_gzip_wrapper_and_not_a_zlib_one() -> None:
    raw = b"x" * 1000
    assert tiles.decode_body(gz(raw), "gzip") == raw
    with pytest.raises(tiles.ContentEncodingError):
        tiles.decode_body(zlib.compress(raw), "gzip")  # that is "deflate", which is not supported
    with pytest.raises(tiles.ContentEncodingError):
        tiles.decode_body(zlib.compress(raw), "x-gzip")


def test_fetch_tile_refuses_a_body_with_too_few_data_entries_and_too_many_bundle_entries() -> None:
    log = TiledLog(["https://a.example"])
    three = b"".join(tile_leaf(n) for n in range(3))
    short = Transport({"https://a.example/tile/data/007.p/5": three})
    with pytest.raises(TileNotFoundError):  # refused, then no full tile
        run(tiles.fetch_tile(log, 7, 5, get=short, kind="data"))
    assert short.asked == ["https://a.example/tile/data/007.p/5", "https://a.example/tile/data/007"]
    tlog = TiledLog(["https://a.example"], spec="tlog-tiles")
    four = entry_bundle([b"entry %d" % i for i in range(4)])
    long = Transport({"https://a.example/tile/entries/007.p/3": four})
    with pytest.raises(TileNotFoundError):
        run(tiles.fetch_tile(tlog, 7, 3, get=long, kind="entries"))
    assert long.asked == [
        "https://a.example/tile/entries/007.p/3",
        "https://a.example/tile/entries/007",
    ]


def test_the_error_raised_after_a_parallel_fallback_is_the_full_tiles() -> None:
    log = TiledLog(["https://a.example"])
    # the partial is absent (a 404) and the full tile answers a wrong-sized body: the last failure,
    # the full tile's, is raised, as the sequential path does
    gate = Gate({"https://a.example/tile/0/005": bytes(100)})
    with pytest.raises(TranscriptError):
        run(tiles.fetch_tile(log, 5, 100, get=gate, parallel_fallback=True))
    seq = Gate({"https://a.example/tile/0/005": bytes(100)})
    with pytest.raises(TranscriptError):
        run(tiles.fetch_tile(log, 5, 100, get=seq))


class Faulty:
    """A ``get`` that fails with a transport fault (not a 404) for chosen URLs, and serves the others."""

    def __init__(self, served: dict[str, bytes], broken: set[str]) -> None:
        self.served = served
        self.broken = broken

    async def __call__(self, url: str) -> bytes:
        await asyncio.sleep(0)
        if url in self.broken:
            raise ConnectionResetError(url)
        if url not in self.served:
            raise TileNotFoundError(url)
        return self.served[url]


@pytest.mark.parametrize("parallel", [False, True], ids=["sequential", "parallel"])
def test_a_transport_fault_is_raised_the_same_way_on_both_fallback_paths(parallel: bool) -> None:
    """A fault that is neither a 404 nor a malformed tile (a reset connection, a bug in the caller's `get`) is
    not a tile that is absent. The sequential path raises it when the partial request hits it; the parallel one
    used to swallow it whenever the full tile answered, returning a tile the caller never asked to prefer.
    INVENTED tile bytes."""
    log = TiledLog(["https://a.example"])
    url = "https://a.example/tile/0/005"
    full, partial = bytes(8192), bytes(32 * 100)
    # the partial request faults and the full tile is served: the fault is the answer, not the full tile
    get = Faulty({url: full}, {url + ".p/100"})
    with pytest.raises(ConnectionResetError):
        run(tiles.fetch_tile(log, 5, 100, get=get, parallel_fallback=parallel))
    # the partial is absent (a 404) and the full request faults: that fault is raised too
    get = Faulty({}, {url})
    with pytest.raises(ConnectionResetError):
        run(tiles.fetch_tile(log, 5, 100, get=get, parallel_fallback=parallel))
    # the partial is served: nothing else matters, and in the parallel path a fault on the extra full-tile
    # request cannot fail a fetch that has its answer (the sequential path never asks for it)
    get = Faulty({url + ".p/100": partial}, {url})
    assert run(tiles.fetch_tile(log, 5, 100, get=get, parallel_fallback=parallel)) == partial


def test_a_tiled_log_may_stop_at_level_0_and_balancing_rotates_whole_lists() -> None:
    flat = TiledLog(["https://a.example"], max_level=0)
    assert flat.max_level == 0
    assert tiles.tile_path(0, 3, max_level=flat.max_level) == "tile/0/003"
    with pytest.raises(ValueError, match="level"):
        run(tiles.fetch_tile(flat, 0, 1, get=Transport({}), level=1))
    names = ("https://a.example", "https://b.example", "https://c.example")
    balanced = TiledLog(names, balance=True)
    orders = [balanced.order_prefixes() for _ in range(4)]
    assert orders == [
        names,
        (names[1], names[2], names[0]),
        (names[2], names[0], names[1]),
        names,
    ]


@pytest.mark.parametrize(
    "path",
    [
        "tile/" + "9" * 4301 + "/000",
        "tile/0/000.p/" + "9" * 4301,
        "tile/0/000.p/9999",
        "tile/000/000",
    ],
    ids=["level-4301-digits", "width-4301-digits", "width-4-digits", "level-leading-zeros"],
)
def test_a_tile_path_with_a_run_of_digits_is_refused_not_leaked_as_a_valueerror(path: str) -> None:
    """Python's `int()` raises a bare ValueError for more than 4,300 digits; a hostile path must get the
    package's own error, as every other malformed path does (and four digits is not a width at all)."""
    with pytest.raises(TranscriptError):
        tiles.parse_tile_path(path)
