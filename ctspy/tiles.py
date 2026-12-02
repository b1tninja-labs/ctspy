"""Tiled logs: tile paths, data-tile parsing and tile fetching as functions of bytes.

C2SP's ``tlog-tiles`` (the layout) and ``static-ct-api`` (what a Certificate Transparency log puts in it),
both read at commit ``09f3e519fe79bcbdccadcf821182e3b488a14d71`` from the editor's copies, files pinned by
sha256 (``951b7c96...`` and ``e7173ca6...``). Neither is an RFC; RFC 9162 specifies no tiles (its outline
has no tile section), and RFC 6962 only supplies the hashing, which both specifications adopt: "all Merkle
tree cryptographic operations are as specified by RFC 6962" with SHA-256 (``c2sp:tlog-tiles@09f3e51§APIs``,
``c2sp:static-ct-api@09f3e51§Monitoring APIs``).

Nothing here touches the network. Paths and widths are computed, bytes are parsed and checked, and
:func:`fetch_tile` gets its bytes from a ``get`` callable the caller supplies, so the policy of the
specification (try another URL prefix on failure, never follow redirects, fall back to the full tile when a
partial one is gone) is testable without a socket. What is *not* done here is verification of a tile against
a checkpoint; :func:`verify_data_tile` ties a data tile to its level-0 hash tile, and
:func:`subtree_hash` computes the hash a tile contributes to the level above.

The layout, as the two documents state it (``c2sp:tlog-tiles@09f3e51§Merkle Tree``,
``c2sp:static-ct-api@09f3e51§Merkle Tree``, and the "Log entries" section of each):

* ``<prefix>/tile/<L>/<N>[.p/<W>]`` holds ``W`` (1..255, partial) or 256 consecutive Merkle Tree Hashes of
  32 bytes. ``L`` is 0 to 63 in tlog-tiles and 0 to 5 in static-ct-api. ``N`` is a path of 3-digit elements,
  all but the last prefixed ``x``. The bytes of a hash tile are the same in both documents.
* The entries whose hashes the level-0 tile at the same ``N`` and ``W`` holds are where the two differ. A
  static-ct-api log serves *data tiles* at ``<prefix>/tile/data/<N>[.p/<W>]``, each a sequence of
  ``TileLeaf`` structures; a tlog-tiles log serves *entry bundles* at ``<prefix>/tile/entries/<N>[.p/<W>]``,
  each a sequence of uint16 length-prefixed entries. :class:`TiledLog` records which document a log follows,
  and :func:`fetch_tile` refuses the other one's directory.
"""

from __future__ import annotations

import asyncio
import re
import zlib
from collections.abc import Awaitable, Callable, Iterator, Sequence
from dataclasses import dataclass
from typing import Literal

from . import merkle
from .entry import MAX_ENTRY, V1_LEAF_TYPE, V1_PRECERT_ENTRY, V1_VERSION, TimestampedEntry
from .errors import CtspyError, VerificationError
from .transcript import Reader, TranscriptError

__all__ = [
    "FULL_WIDTH",
    "HASH_SIZE",
    "MAX_DECODED_BODY",
    "ContentEncodingError",
    "TileLeaf",
    "TileNotFoundError",
    "TileRef",
    "TiledLog",
    "check_full_tiles",
    "decode_body",
    "fetch_tile",
    "format_index",
    "leaf_index_of",
    "parse_data_tile",
    "parse_entry_bundle",
    "parse_hash_tile",
    "parse_index",
    "parse_tile_path",
    "root_from_tiles",
    "subtree_hash",
    "tile_path",
    "tile_width",
    "tiles_for_tree",
    "verify_data_tile",
    "verify_entry_bundle",
]

FULL_WIDTH = 256  # c2sp:tlog-tiles@09f3e51§Merkle Tree: full tiles are exactly 256 hashes wide
HASH_SIZE = 32  # SHA-256
MAX_LEVEL_TLOG_TILES = 63  # c2sp:tlog-tiles@09f3e51§Merkle Tree: "between 0 and 63"
MAX_LEVEL_STATIC_CT = 5  # c2sp:static-ct-api@09f3e51§Merkle Tree: "between 0 and 5"
# The most a decoded tile body may be. A full hash tile is 8,192 bytes and a full data tile or bundle is
# 256 entries; 64 MiB is far above any real tile and far below what a gzip bomb (about 1000:1) inflates to.
MAX_DECODED_BODY = 64 * 1024 * 1024

Kind = Literal["hash", "data", "entries"]
Spec = Literal["static-ct-api", "tlog-tiles"]

# Per document: the highest tile level it allows, and the directory (and format) of its level-0 entries.
_MAX_LEVEL: dict[str, int] = {
    "static-ct-api": MAX_LEVEL_STATIC_CT,
    "tlog-tiles": MAX_LEVEL_TLOG_TILES,
}
_ENTRY_KIND: dict[str, Kind] = {"static-ct-api": "data", "tlog-tiles": "entries"}


class TileNotFoundError(CtspyError):
    """A ``get`` callable raises this for a tile the log does not serve (a 404, a pruned tile)."""


class TiledLog:
    """The parameters of a tiled log that fetching needs: its URL prefixes and which document it follows.

    ``prefixes`` are the log's alternate serving URLs, each without a trailing slash ("The resources at
    each URL prefix MUST serve the same content", ``c2sp:tlog-tiles@09f3e51§APIs``).

    ``spec`` is the document the log implements, and it decides the two things the documents disagree on:

    * ``"static-ct-api"`` (the default): tile levels 0 to 5 (``c2sp:static-ct-api@09f3e51§Merkle Tree``),
      entries in *data tiles* under ``tile/data`` (``c2sp:static-ct-api@09f3e51§Log entries``).
    * ``"tlog-tiles"``: tile levels 0 to 63 (``c2sp:tlog-tiles@09f3e51§Merkle Tree``), entries in *entry
      bundles* under ``tile/entries`` (``c2sp:tlog-tiles@09f3e51§Log entries``).

    ``max_level`` defaults to the document's maximum and may be lowered, never raised past it: a
    static-ct-api log with ``max_level=63`` is refused (``ValueError``) rather than read as a tlog-tiles log,
    because the level range and the entry format change together. :attr:`entry_kind` is the one non-hash
    ``kind`` :func:`fetch_tile` accepts for the log. The checkpoint origin and keys are the checkpoint
    module's business.

    ``balance`` (default off, so the prefixes are tried in the order given) makes :meth:`order_prefixes`
    rotate its starting prefix on every call, which :func:`fetch_tile` makes once per tile: "Clients SHOULD
    balance fetches between configured URL prefixes" (``c2sp:tlog-tiles@09f3e51§APIs``). The rotation is
    the only state a :class:`TiledLog` keeps, and it is a counter, not a clock or a random source.
    """

    __slots__ = ("_cursor", "balance", "max_level", "prefixes", "spec")

    def __init__(
        self,
        prefixes: Sequence[str],
        *,
        max_level: int | None = None,
        spec: Spec = "static-ct-api",
        balance: bool = False,
    ) -> None:
        if not prefixes:
            raise ValueError("a tiled log has at least one URL prefix")
        if spec not in _MAX_LEVEL:
            raise ValueError(f"spec {spec!r} is neither 'static-ct-api' nor 'tlog-tiles'")
        ceiling = _MAX_LEVEL[spec]
        if max_level is None:
            max_level = ceiling
        if not 0 <= max_level <= ceiling:
            raise ValueError(
                f"max_level {max_level} is outside 0..{ceiling}, the levels {spec} allows"
            )
        self.prefixes = tuple(prefix.rstrip("/") for prefix in prefixes)
        self.max_level = max_level
        self.spec: Spec = spec
        self.balance = balance
        self._cursor = 0

    def order_prefixes(self) -> tuple[str, ...]:
        """The prefixes in the order one request should try them: as given, or rotated when ``balance``.

        With ``balance`` the first prefix advances by one per call (round robin) and the others follow in
        cyclic order, so a failure still reaches every prefix ("If fetching a resource fails, clients
        SHOULD try fetching the corresponding resource on another URL prefix").
        """
        if not self.balance:
            return self.prefixes
        start = self._cursor % len(self.prefixes)
        self._cursor += 1
        return self.prefixes[start:] + self.prefixes[:start]

    @property
    def entry_kind(self) -> Kind:
        """``"data"`` for a static-ct-api log, ``"entries"`` for a tlog-tiles log."""
        return _ENTRY_KIND[self.spec]


# ---- paths ---------------------------------------------------------------------------------------


def format_index(index: int) -> str:
    """The ``<N>`` path of tile ``index``: 3-digit elements, all but the last prefixed ``x``.

    tlog-tiles' example: 1234067 is ``x001/x234/067``.
    """
    if index < 0:
        raise ValueError("a tile index is a non-negative integer")
    elements = []
    while True:
        elements.append(f"{index % 1000:03d}")
        index //= 1000
        if index == 0:
            break
    elements.reverse()
    return "/".join([*(f"x{e}" for e in elements[:-1]), elements[-1]])


def parse_index(text: str) -> int:
    """The index a ``<N>`` path names; anything but the one canonical spelling is refused.

    Canonical means no leading zero element (index 1 is ``001``, never ``x000/001``), which is this
    library's reading: the text asks for "zero-padded 3-digit path elements" and gives one encoding.
    """
    elements = text.split("/")
    if not all(re.fullmatch(r"x?[0-9]{3}", element) for element in elements):
        raise TranscriptError(f"{text!r} is not a tile index path of 3-digit elements")
    if elements[-1].startswith("x") or not all(e.startswith("x") for e in elements[:-1]):
        raise TranscriptError(
            f"{text!r}: every element but the last begins with x, and the last does not"
        )
    if len(elements) > 1 and elements[0] == "x000":
        raise TranscriptError(f"{text!r} has a leading zero element; the index has one spelling")
    return int("".join(e.removeprefix("x") for e in elements))


def tile_path(
    level: int,
    index: int,
    width: int = FULL_WIDTH,
    *,
    kind: Kind = "hash",
    max_level: int = MAX_LEVEL_STATIC_CT,
) -> str:
    """The path below a prefix of a tile: ``tile/<L>/<N>`` or ``tile/data/<N>``, ``.p/<W>`` if partial.

    ``kind`` is ``hash`` for a Merkle tile, ``data`` for static-ct-api's data tile and ``entries`` for
    tlog-tiles' entry bundle (the same position, a different directory name). Data and entry tiles have no level.
    """
    if not 1 <= width <= FULL_WIDTH:
        raise ValueError(f"a tile is 1 to {FULL_WIDTH} hashes wide, not {width}")
    suffix = "" if width == FULL_WIDTH else f".p/{width}"
    if kind == "hash":
        if not 0 <= level <= max_level:
            raise ValueError(f"level {level} is outside 0..{max_level}")
        return f"tile/{level}/{format_index(index)}{suffix}"
    if level != 0:
        raise ValueError("data tiles and entry bundles are level 0")
    return f"tile/{kind}/{format_index(index)}{suffix}"


@dataclass(frozen=True, slots=True)
class TileRef:
    """A parsed tile path: which tile, and how wide."""

    kind: Kind
    level: int
    index: int
    width: int

    @property
    def partial(self) -> bool:
        return self.width != FULL_WIDTH


def parse_tile_path(path: str, *, max_level: int = MAX_LEVEL_STATIC_CT) -> TileRef:
    """The inverse of :func:`tile_path`, strict: a width of ``256``, a leading zero or a stray level fail."""
    match = re.fullmatch(
        r"tile/(?P<kind>data|entries|[0-9]+)/(?P<index>[x0-9/]+?)(?:\.p/(?P<width>[0-9]+))?", path
    )
    if match is None:
        raise TranscriptError(f"{path!r} is not a tile path")
    width = FULL_WIDTH
    if match["width"] is not None:
        text = match["width"]
        # a width is 1 to 255, so at most 3 digits; the length test also keeps int() clear of Python's
        # 4300-digit conversion limit, which raises a bare ValueError on a hostile run of digits
        if len(text) > 3 or text != str(int(text)) or not 1 <= int(text) <= FULL_WIDTH - 1:
            raise TranscriptError(
                f"{path!r}: a partial tile is 1 to 255 hashes wide, no leading zero"
            )
        width = int(text)
    index = parse_index(match["index"])
    name = match["kind"]
    if name == "data":
        return TileRef("data", 0, index, width)
    if name == "entries":
        return TileRef("entries", 0, index, width)
    if len(name) > len(str(max_level)) or name != str(int(name)) or int(name) > max_level:
        raise TranscriptError(
            f"{path!r}: level {name} is not 0..{max_level} without leading zeroes"
        )
    return TileRef("hash", int(name), index, width)


def tile_width(tree_size: int, level: int, index: int) -> int:
    """The width the tile ``(level, index)`` has in a tree of ``tree_size`` leaves (``c2sp:tlog-tiles@09f3e51§Partial Tiles``).

    A tile whose entries all lie inside the tree is full; the one tile at the edge has
    ``floor(size / 256**level) mod 256`` hashes; a tile beyond the edge does not exist (``ValueError``),
    because "Empty tiles MUST NOT be served".
    """
    span = FULL_WIDTH**level
    if (index + 1) * FULL_WIDTH * span <= tree_size:
        return FULL_WIDTH
    edge = tree_size // (FULL_WIDTH * span)
    width = (tree_size // span) % FULL_WIDTH
    if index != edge or width == 0:
        raise ValueError(f"tile {level}/{index} does not exist in a tree of {tree_size} leaves")
    return width


def tiles_for_tree(tree_size: int, *, max_level: int = MAX_LEVEL_STATIC_CT) -> Iterator[TileRef]:
    """Every hash tile a tree of ``tree_size`` leaves is made of, full tiles then the partial one, per level.

    tlog-tiles' example: 70,000 leaves is 273 full and one partial (112 wide) at level 0, one full and one
    partial (17) at level 1, one partial (1) at level 2.
    """
    for level in range(max_level + 1):
        span = FULL_WIDTH**level
        full = tree_size // (FULL_WIDTH * span)
        for index in range(full):
            yield TileRef("hash", level, index, FULL_WIDTH)
        partial = (tree_size // span) % FULL_WIDTH
        if partial:
            yield TileRef("hash", level, full, partial)
        if tree_size < span:
            break


# ---- hash tiles ----------------------------------------------------------------------------------


def parse_hash_tile(data: bytes, width: int) -> list[bytes]:
    """The ``width`` 32-byte hashes of a tile; any other length is refused (full: 8,192 bytes)."""
    if len(data) != width * HASH_SIZE:
        raise TranscriptError(
            f"a tile {width} hashes wide is {width * HASH_SIZE} bytes, this one is {len(data)}"
        )
    return [data[i : i + HASH_SIZE] for i in range(0, len(data), HASH_SIZE)]


def subtree_hash(hashes: Sequence[bytes]) -> bytes:
    """The Merkle Tree Hash of the subtree whose leaves are ``hashes`` (RFC 6962 sec. 2.1, SHA-256).

    For the hashes of a *full* level-``l`` tile this is the hash that sits in the tile above ("each hash in a
    tile is the Merkle Tree Hash of a full tile at the level below"); a partial tile is never hashed upward.
    """
    if not hashes:
        raise ValueError("an empty tile has no subtree hash")
    if len(hashes) == 1:
        return hashes[0]
    split = 1 << ((len(hashes) - 1).bit_length() - 1)
    return merkle.node_hash(subtree_hash(hashes[:split]), subtree_hash(hashes[split:]))


TileSource = Callable[[int, int, int], bytes]


def root_from_tiles(tree_size: int, get_tile: TileSource) -> bytes:
    """Rebuild the root hash of a tree of ``tree_size`` leaves from its edge tiles (``c2sp:tlog-tiles@09f3e51§Merkle Tree``).

    ``get_tile(level, index, width)`` returns the bytes of that hash tile; it is the caller's (a cache, or
    :func:`fetch_tile` run by the caller's loop), and what it returns is checked here for length. Compare the
    result with the root of a *verified* checkpoint of the same size: that comparison is what ties the tiles to
    the log's signature.

    Only the partial tile at each level is read. The peaks of a tree of ``s`` leaves are one perfect subtree
    per set bit of ``s``; the bits ``8l`` to ``8l+7`` are the digit ``floor(s / 256**l) mod 256``, which is
    exactly the width of the partial tile at level ``l``, and each of those peaks is the Merkle Tree Hash of an
    aligned run of that tile's hashes. The peaks are then folded right to left (RFC 6962 section 2.1). A tree
    of 256 leaves is therefore a partial tile of width 1 at level 1, as the specification's example says.

    The full tiles are not needed for the root. :func:`check_full_tiles` checks them against the level above.

    No level bound is applied: hash tiles have the same bytes in both documents, the levels read are the ones
    ``tree_size`` implies, and a level the log's document does not allow is refused where it is turned into a
    path (:func:`tile_path` through :func:`fetch_tile`).
    """
    if tree_size < 0:
        raise ValueError("a tree has no negative size")
    if tree_size == 0:
        return merkle.tree_hash([])
    edges: dict[int, list[bytes]] = {}
    peaks: list[bytes] = []
    for height in range(tree_size.bit_length() - 1, -1, -1):
        if not (tree_size >> height) & 1:
            continue
        level, within = divmod(height, 8)
        if level not in edges:
            width = (tree_size >> (8 * level)) % FULL_WIDTH
            index = (tree_size >> (8 * level)) // FULL_WIDTH
            edges[level] = parse_hash_tile(get_tile(level, index, width), width)
        start = (tree_size >> (height + 1)) << (height + 1)  # leaf offset of this peak
        position = (start >> (8 * level)) % FULL_WIDTH
        peaks.append(subtree_hash(edges[level][position : position + (1 << within)]))
    root = peaks[-1]
    for peak in reversed(peaks[:-1]):
        root = merkle.node_hash(peak, root)
    return root


def check_full_tiles(tree_size: int, get_tile: TileSource) -> int:
    """Check every full tile of a tree against the hash that stands for it one level up; return how many.

    "At level 1 and above, each hash in a tile is the Merkle Tree Hash of a full tile at the level below":
    full tile ``(l, n)`` must hash (by :func:`subtree_hash`) to hash ``n mod 256`` of tile
    ``(l + 1, n // 256)``, full or partial. A mismatch raises :class:`VerificationError`. Together with
    :func:`root_from_tiles` matching a verified checkpoint this ties the whole tile set to the root, which the
    edge tiles alone do not do for the interior.

    The walk is bounded by ``tree_size`` (:func:`tiles_for_tree` stops at the first level the tree does not
    reach), not by a document's level range; as in :func:`root_from_tiles`, the range is enforced where a
    path is built.
    """
    checked = 0
    for ref in tiles_for_tree(tree_size, max_level=MAX_LEVEL_TLOG_TILES):
        if ref.partial:
            continue
        parent_index, slot = divmod(ref.index, FULL_WIDTH)
        parent_width = tile_width(tree_size, ref.level + 1, parent_index)
        parent = parse_hash_tile(get_tile(ref.level + 1, parent_index, parent_width), parent_width)
        child = parse_hash_tile(get_tile(ref.level, ref.index, FULL_WIDTH), FULL_WIDTH)
        if subtree_hash(child) != parent[slot]:
            raise VerificationError(
                f"tile {ref.level}/{ref.index} does not hash to entry {slot} of tile "
                f"{ref.level + 1}/{parent_index}"
            )
        checked += 1
    return checked


# ---- data tiles ----------------------------------------------------------------------------------


def leaf_index_of(extensions: bytes) -> int | None:
    """Read a ``CtExtensions`` body as static-ct-api defines it: one-byte type, two-byte length.

    ``leaf_index`` (type 0) carries a big-endian 40-bit index. Duplicate types and a ``leaf_index`` of any
    other length are refused (``MUST NOT``, ``MUST``); other types are skipped, their order ignored.
    """
    reader = Reader(extensions, what="CtExtensions")
    seen: set[int] = set()
    found: int | None = None
    while reader.remaining():
        kind = reader.uint8()
        body = reader.opaque(length_bytes=2, minimum=0, maximum=0xFFFF)
        if kind in seen:
            raise TranscriptError(f"CtExtensions: extension type {kind} appears twice")
        seen.add(kind)
        if kind == 0:
            if len(body) != 5:
                raise TranscriptError(
                    f"a leaf_index is a 40-bit integer, this one is {len(body)} bytes"
                )
            found = int.from_bytes(body, "big")
    return found


@dataclass(frozen=True, slots=True)
class TileLeaf:
    """One ``TileLeaf`` of static-ct-api's data tile.

    ``timestamped_entry`` is RFC 6962's ``TimestampedEntry``, ``raw_entry`` the exact bytes it was parsed from
    (the hash is over those, not over a re-encoding), ``pre_certificate`` the submitted precertificate when
    the entry is a ``precert_entry`` and ``None`` for an ``x509_entry`` ("Empty"), and ``chain`` the SHA-256
    fingerprints of the issuers, each of which the log serves at ``issuer/<fingerprint>``.
    """

    timestamped_entry: TimestampedEntry
    raw_entry: bytes
    pre_certificate: bytes | None
    chain: tuple[bytes, ...]

    @property
    def merkle_tree_leaf(self) -> bytes:
        """The ``MerkleTreeLeaf`` of RFC 6962 sec. 3.4: version v1, ``timestamped_entry``, then the entry."""
        return bytes([V1_VERSION, V1_LEAF_TYPE]) + self.raw_entry

    def leaf_hash(self) -> bytes:
        """The hash the level-0 tile holds for this entry: ``SHA-256(0x00 || MerkleTreeLeaf)``."""
        return merkle.leaf_hash(self.merkle_tree_leaf)

    @property
    def leaf_index(self) -> int | None:
        """The ``leaf_index`` extension of static-ct-api in the entry's extensions, if there is one."""
        return leaf_index_of(self.timestamped_entry.extensions)


def parse_data_tile(data: bytes) -> tuple[TileLeaf, ...]:
    """Every ``TileLeaf`` of a data tile (``c2sp:static-ct-api@09f3e51§Log entries``), strictly.

    A tile is a bare sequence of leaves with no count and no padding, so the parse runs to the last byte; a
    truncated leaf, an undefined ``entry_type``, an empty certificate, a chain that is not whole
    fingerprints or trailing bytes raise :class:`~ctspy.transcript.TranscriptError`. An empty tile is
    refused: "Empty tiles MUST NOT be served".
    """
    if not data:
        raise TranscriptError("a data tile has at least one entry")
    reader = Reader(data, what="data tile")
    leaves: list[TileLeaf] = []
    while reader.remaining():
        start = len(data) - reader.remaining()
        entry = TimestampedEntry.parse(reader)
        raw_entry = data[start : len(data) - reader.remaining()]
        pre_certificate = None
        if entry.entry.entry_type == V1_PRECERT_ENTRY:
            pre_certificate = reader.opaque(length_bytes=3, minimum=1, maximum=MAX_ENTRY)
        chain_bytes = reader.opaque(length_bytes=2, minimum=0, maximum=0xFFFF)
        if len(chain_bytes) % HASH_SIZE:
            raise TranscriptError(
                f"certificate_chain is {len(chain_bytes)} bytes, not whole 32-byte fingerprints"
            )
        chain = tuple(chain_bytes[i : i + HASH_SIZE] for i in range(0, len(chain_bytes), HASH_SIZE))
        leaves.append(TileLeaf(entry, raw_entry, pre_certificate, chain))
    return tuple(leaves)


def parse_entry_bundle(data: bytes) -> tuple[bytes, ...]:
    """Every entry of a tlog-tiles entry bundle (``c2sp:tlog-tiles@09f3e51§Log entries``), strictly.

    "Entry bundles are sequences of big-endian uint16 length-prefixed log entries": each entry is a two-byte
    length then that many bytes, with no count, no padding and no trailer, so the parse runs to the last
    byte. A length prefix cut short, an entry shorter than its prefix says, and therefore any trailing bytes
    raise :class:`~ctspy.transcript.TranscriptError`. An empty bundle is refused ("Empty tiles MUST NOT be
    served", ``c2sp:tlog-tiles@09f3e51§Partial Tiles``). A zero-length entry is accepted: the encoding admits
    length 0 and the text does not forbid it. The entries are returned as opaque bytes, because tlog-tiles
    leaves their content to the application; each hashes as an RFC 6962 sec. 2.1 leaf.
    """
    if not data:
        raise TranscriptError("an entry bundle has at least one entry")
    reader = Reader(data, what="entry bundle")
    entries: list[bytes] = []
    while reader.remaining():
        entries.append(reader.opaque(length_bytes=2, minimum=0, maximum=0xFFFF))
    return tuple(entries)


def verify_data_tile(data: bytes, level0_hashes: bytes) -> tuple[TileLeaf, ...]:
    """Parse a data tile and check each entry hashes to the hash the level-0 tile holds at its position.

    "Each entry in a bundle hashes to the corresponding entry in the corresponding level 0 Merkle Tree
    tile." Both arguments are the raw bytes of the tiles at the same index and width. Raises
    :class:`~ctspy.errors.VerificationError` on the first position that disagrees, and when the tiles
    differ in width. This ties the entries to the hashes; tying the hashes to a checkpoint is the caller's
    (and needs the level-above tiles and a verified checkpoint).
    """
    leaves = parse_data_tile(data)
    hashes = parse_hash_tile(level0_hashes, len(level0_hashes) // HASH_SIZE)
    if len(leaves) != len(hashes):
        raise VerificationError(
            f"the data tile has {len(leaves)} entries, the hash tile {len(hashes)}"
        )
    for position, (leaf, expected) in enumerate(zip(leaves, hashes, strict=True)):
        if leaf.leaf_hash() != expected:
            raise VerificationError(f"entry {position} does not hash to the level-0 tile's hash")
    return leaves


def verify_entry_bundle(data: bytes, level0_hashes: bytes) -> tuple[bytes, ...]:
    """Parse an entry bundle and check each entry hashes to the hash the level-0 tile holds at its position.

    "Each entry in a bundle hashes to the corresponding entry in the corresponding level 0 Merkle Tree
    tile. Hashing of entries is performed according to RFC 6962, Section 2.1"
    (``c2sp:tlog-tiles@09f3e51§Log entries``): the hash of entry ``d`` is the leaf hash
    ``SHA-256(0x00 || d)`` (RFC 6962 sec. 2.1, ``MTH({d(0)})``), taken over the entry's bytes without
    the uint16 length prefix. This is the counterpart of :func:`verify_data_tile`; an entry here is opaque,
    so the hash is over the entry as served.

    Both arguments are the raw bytes of the tiles at the same index and width. Raises
    :class:`~ctspy.errors.VerificationError` on the first position that disagrees and when the entry count
    and the hash count differ; a malformed bundle or hash tile raises
    :class:`~ctspy.transcript.TranscriptError`. Tying the hashes to a checkpoint stays the caller's.
    """
    entries = parse_entry_bundle(data)
    hashes = parse_hash_tile(level0_hashes, len(level0_hashes) // HASH_SIZE)
    if len(entries) != len(hashes):
        raise VerificationError(
            f"the entry bundle has {len(entries)} entries, the hash tile {len(hashes)}"
        )
    for position, (entry, expected) in enumerate(zip(entries, hashes, strict=True)):
        if merkle.leaf_hash(entry) != expected:
            raise VerificationError(f"entry {position} does not hash to the level-0 tile's hash")
    return entries


# ---- fetching ------------------------------------------------------------------------------------


class ContentEncodingError(TranscriptError):
    """A body could not be decoded: an unknown ``Content-Encoding``, bad gzip, or output over the cap."""


def decode_body(
    body: bytes, content_encoding: str | None = None, *, limit: int = MAX_DECODED_BODY
) -> bytes:
    """Undo the HTTP ``Content-Encoding`` of a tile body; a pure function of its arguments.

    "Clients MUST support ``Content-Encoding: gzip`` and logs MAY use it with no negotiation"
    (``c2sp:static-ct-api@09f3e51§Log entries``; ``c2sp:tlog-tiles@09f3e51§Log entries`` says the same of
    entry bundles), so a gzip body can arrive though the request never asked for one. ``content_encoding``
    is the response header's value or ``None``: ``identity`` and the empty value return ``body``; ``gzip``
    (and its alias ``x-gzip``) is decompressed; a comma-separated list is undone last to first, as HTTP
    applies codings in the order listed. Any other coding raises :class:`ContentEncodingError` rather than
    passing compressed bytes on to a parser.

    The output is capped at ``limit`` bytes (:data:`MAX_DECODED_BODY`), counted while inflating, so a
    decompression bomb is refused after at most ``limit + 1`` bytes of work and memory instead of expanding
    without bound; the cap holds at every stage of a list. Truncated or corrupt gzip raises too.
    """
    codings = [c.strip().lower() for c in (content_encoding or "").split(",")]
    for coding in reversed([c for c in codings if c]):
        if coding == "identity":
            continue
        if coding not in ("gzip", "x-gzip"):
            raise ContentEncodingError(f"Content-Encoding {coding!r} is not supported")
        inflater = zlib.decompressobj(wbits=31)  # 16 + 15: a gzip wrapper only
        try:
            out = inflater.decompress(body, limit + 1)
        except zlib.error as error:
            raise ContentEncodingError(f"a gzip body is corrupt: {error}") from error
        if len(out) > limit:
            raise ContentEncodingError(f"a gzip body inflates past the {limit} byte limit")
        if not inflater.eof:
            raise ContentEncodingError("a gzip body is truncated")
        body = out
    if len(body) > limit:
        raise ContentEncodingError(f"a body of {len(body)} bytes is past the {limit} byte limit")
    return body


type Response = bytes | tuple[bytes, str | None]
Getter = Callable[[str], Awaitable[Response]]


async def fetch_tile(
    log: TiledLog,
    index: int,
    width: int,
    *,
    get: Getter,
    level: int = 0,
    kind: Kind = "hash",
    parallel_fallback: bool = False,
) -> bytes:
    """Fetch tile ``index`` of ``level`` through ``get`` and return its decoded, checked bytes (C2SP tiles, not RFC 9162).

    ``kind`` is ``"hash"`` or the log's :attr:`TiledLog.entry_kind`: ``"data"`` for a static-ct-api log,
    ``"entries"`` for a tlog-tiles log. The other one, and a ``level`` past the log's ``max_level``, raise
    ``ValueError`` before ``get`` is called, since the two documents put different formats under the two
    directories.

    ``get(url)`` is the caller's transport: it returns the body, raises :class:`TileNotFoundError` when the
    resource is absent, and must not follow redirects ("MUST NOT serve redirect responses",
    ``c2sp:tlog-tiles@09f3e51§APIs``). It returns either the body ``bytes`` (the original contract, taken
    as already decoded) or a ``(body, content_encoding)`` pair, ``content_encoding`` being the response's
    ``Content-Encoding`` header or ``None``. Decoding belongs here and not in the transport because the MUST
    is on the *client* and a log may gzip without being asked
    (``c2sp:static-ct-api@09f3e51§Log entries``): a transport that returns the pair gets :func:`decode_body`
    for free, one that decodes itself returns bytes, and compressed bytes reach a parser only if the
    transport hid the header. A body that fails to decode (unknown coding, corrupt gzip, past
    :data:`MAX_DECODED_BODY`) is a failure of that prefix like any other bad body. A transport should send
    ``Accept-Encoding: gzip, identity`` ("Clients SHOULD include ``gzip`` and ``identity``").

    The URL prefixes are tried in :meth:`TiledLog.order_prefixes` order, which is the order given unless the
    log was built with ``balance=True`` (rotating the start per tile, "Clients SHOULD balance fetches
    between configured URL prefixes"); on failure the next is tried ("If fetching a resource fails, clients
    SHOULD try fetching the corresponding resource on another URL prefix"). A partial tile (``width`` under
    256) that no prefix serves is looked for as the full tile, which ``c2sp:tlog-tiles@09f3e51§Partial
    Tiles`` allows a log to have replaced it with; the caller tells which it got by the length. With
    ``parallel_fallback`` (default off) the full tile is requested at the same time as the partial one,
    through ``asyncio.gather``, rather than after the partial fails ("SHOULD fetch the full tile in
    parallel as a fallback", ``c2sp:static-ct-api@09f3e51§Partial Tiles``; tlog-tiles says MAY); the partial
    tile is preferred when both arrive, a fault that is neither a 404 nor a malformed tile on the partial
    request is raised as the sequential path would (not hidden by the full tile), and the cost is one full-tile
    download wasted when the partial was there. A hash tile must be ``32 * width`` bytes, and a data tile (:func:`parse_data_tile`) or an entry
    bundle (:func:`parse_entry_bundle`) must parse to ``width`` entries, or the answer is rejected and the
    next prefix tried. When every prefix fails, the last failure is raised.

    Only call this for a partial tile when a verified checkpoint requires it: "Clients MUST NOT fetch
    arbitrary partial tiles without verifying a checkpoint with a size that requires their existence".
    """
    if kind not in ("hash", log.entry_kind):
        raise ValueError(
            f"a {log.spec} log serves its entries as {log.entry_kind!r} tiles, not {kind!r}"
        )
    wanted = [width] if width == FULL_WIDTH else [width, FULL_WIDTH]
    paths = [tile_path(level, index, w, kind=kind, max_level=log.max_level) for w in wanted]
    order = log.order_prefixes()
    if parallel_fallback and len(wanted) == 2:
        outcomes = await asyncio.gather(
            *(_try(order, path, w, kind, get) for path, w in zip(paths, wanted, strict=True)),
            return_exceptions=True,
        )
        # The sequential path asks for the full tile only after the partial failed as an absent or malformed tile,
        # and raises anything else at once. The same rules here: the partial wins when it arrived; a fault that
        # is neither a 404 nor a malformed tile is raised, not hidden by the full tile; otherwise the full tile's
        # outcome decides, and a fault on the extra request cannot fail a fetch that already has its answer.
        partial_outcome, full_outcome = outcomes
        if isinstance(partial_outcome, bytes):
            return partial_outcome
        if not isinstance(partial_outcome, (TileNotFoundError, TranscriptError)):
            raise partial_outcome
        if isinstance(full_outcome, bytes):
            return full_outcome
        raise full_outcome
    failure: Exception = TileNotFoundError("no URL prefix served the tile")
    for path, attempt in zip(paths, wanted, strict=True):
        try:
            return await _try(order, path, attempt, kind, get)
        except (TileNotFoundError, TranscriptError) as error:
            failure = error
    raise failure


async def _try(order: Sequence[str], path: str, width: int, kind: Kind, get: Getter) -> bytes:
    """One tile's path on each prefix in turn: the first body that decodes and checks, else the last failure."""
    failure: Exception = TileNotFoundError("no URL prefix served the tile")
    for prefix in order:
        try:
            response = await get(f"{prefix}/{path}")
        except TileNotFoundError as error:
            failure = error
            continue
        body, encoding = (response, None) if isinstance(response, bytes) else response
        try:
            body = decode_body(body, encoding)
            _check(body, width, kind)
        except TranscriptError as error:
            failure = error
            continue
        return body
    raise failure


def _check(body: bytes, width: int, kind: Kind) -> None:
    if kind == "hash":
        parse_hash_tile(body, width)
        return
    if kind == "entries":
        count = len(parse_entry_bundle(body))
        if count != width:
            raise TranscriptError(f"an entry bundle of width {width} holds {count} entries")
        return
    count = len(parse_data_tile(body))
    if count != width:
        raise TranscriptError(f"a data tile of width {width} holds {count} entries")
