"""Verify tiles from the edge inward: a frontier in O(log N) reads, and one tile at a time top-down.

Both functions are sans-IO and take the same ``get_tile(level, index, width) -> bytes`` callable as
:func:`ctspy.tiles.root_from_tiles`. Nothing here fetches, retries or caches by itself. The layout is
``c2sp:tlog-tiles@09f3e51§Merkle Tree`` and ``c2sp:tlog-tiles@09f3e51§Partial Tiles``; the hashing is
RFC 6962's, through :func:`ctspy.tiles.subtree_hash` and :func:`ctspy.merkle.node_hash`.

**Notation.** For a tree of ``s`` leaves let ``N(l) = floor(s / 256**l)``: the number of level-``l`` hashes,
each the Merkle Tree Hash of an aligned run of ``256**l`` leaves. Hash tile ``(l, n)`` holds the level-``l``
hashes ``256n .. 256n+255``. The tile is *full* when all 256 exist, and otherwise it is the one *edge* tile of
its level, ``(l, N(l+1))``, of width ``w(l) = N(l) mod 256``; there is no tile at a level where ``w(l) = 0``
(``tile_width``, "Empty tiles MUST NOT be served"). So a tile is partial exactly when it is an edge tile.

**Why the edge tiles pin the frontier.** The set bits of ``s`` in positions ``8l .. 8l+7`` are the bits of
``w(l)``. The peak of height ``8l + j`` (one per set bit ``j`` of ``w(l)``) is the Merkle Tree Hash of the
aligned run of ``2**j`` hashes of edge tile ``l`` starting at position ``(w(l) >> (j+1)) << (j+1)``. These runs
are the binary decomposition of ``[0, w(l))``: they are disjoint and cover *every* entry of the edge tile. A
peak is a function of its run and nothing else, so the frontier fixes every entry of every edge tile (up to
SHA-256 collisions), and the frontier folded right to left is the root (:attr:`ctspy.monitor.Cursor.root_hash`).

**The chain rule.** A full tile ``(l, n)`` is authentic when ``subtree_hash(its 256 hashes)`` equals entry
``n mod 256`` of tile ``(l+1, n // 256)``, and that parent is authentic. Does the parent exist? ``(l, n)`` is
full, so ``N(l+1) >= n + 1``, hash ``n`` of level ``l+1`` exists, and so does the tile holding it. The parent is
either full (and is checked against *its* parent in turn) or partial. A partial tile is an edge tile, and every
edge tile is covered by the peaks as above, so **the walk ends at the first partial tile**. It always ends:
at the top level ``L`` that has any hash, ``N(L) < 256``, so ``(L, 0)`` is partial. That is the whole rule:
read the target, then parents until one is partial, and check each full child against its parent's slot. It is
exactly the test :func:`ctspy.tiles.check_full_tiles` applies to every full tile of the tree, applied to the
tiles on one chain. Nothing below the edge is left unchecked: every full tile is either an edge tile's
descendant through full tiles, each hop checked, or it is the target of its own check. A full tile that is *not*
on the chain is not read, and so not authenticated; that is the point.

**What "verified" means.** The proof is relative to ``tree_size``: the caller must have tied it to a signed
checkpoint, by comparing ``Cursor(tree_size, peaks_from_tiles(...)).root_hash`` or
:func:`ctspy.tiles.root_from_tiles` with the checkpoint's root. A ``tree_size`` the caller has not verified gets
a meaningless answer, however well the chain checks out: the tiles may describe a different tree than the log
signed. The edge tile the chain ends on is bound to the verified tree only if it is the *same bytes* that the
frontier was built from, and a ``get_tile`` that answers differently the second time defeats that, because a
log can then serve a forged level-0 tile together with a forged edge tile that is consistent with it and the
chain check passes. So :func:`authenticate_tile` *requires* the verified frontier as ``peaks`` and checks the edge
tile against it, rather than trusting bytes it read a second time (:func:`cached` still saves the reads).
"""

from __future__ import annotations

from collections.abc import Sequence

from . import tiles
from .errors import CtspyError, VerificationError
from .tiles import FULL_WIDTH, TileSource

__all__ = [
    "TileProofError",
    "authenticate_tile",
    "cached",
    "peaks_from_tiles",
]


class TileProofError(CtspyError, ValueError):
    """The request cannot be answered: a tile outside the tree, or a frontier of the wrong length."""


def cached(get_tile: TileSource) -> TileSource:
    """``get_tile`` remembering its answers, so repeated reads of one tile are one fetch of the same bytes.

    Several calls sharing one cache also share the edge tiles and ancestors they have in common. Bytes are held
    for the life of the returned callable; make a new one per verified tree size.
    """
    seen: dict[tuple[int, int, int], bytes] = {}

    def get(level: int, index: int, width: int) -> bytes:
        key = (level, index, width)
        if key not in seen:
            seen[key] = get_tile(level, index, width)
        return seen[key]

    return get


def _edge_peaks(tree_size: int, level: int, hashes: Sequence[bytes]) -> list[tuple[int, bytes]]:
    """``(frontier position, peak)`` for every peak the edge tile at ``level`` holds, largest first.

    ``hashes`` is the whole edge tile, ``tree_size`` the tree it is the edge of.
    """
    width = len(hashes)
    out: list[tuple[int, bytes]] = []
    for j in range(width.bit_length() - 1, -1, -1):
        if not (width >> j) & 1:
            continue
        start = (width >> (j + 1)) << (j + 1)
        height = 8 * level + j
        # peaks above this one are the set bits of tree_size above `height`
        out.append(
            (
                (tree_size >> (height + 1)).bit_count(),
                tiles.subtree_hash(hashes[start : start + (1 << j)]),
            )
        )
    return out


def _edge_width(tree_size: int, level: int) -> int:
    return (tree_size >> (8 * level)) % FULL_WIDTH


def peaks_from_tiles(tree_size: int, get_tile: TileSource) -> tuple[bytes, ...]:
    """The frontier of a tree of ``tree_size`` leaves, rebuilt from its edge tiles only.

    The peaks come back largest first, one per set bit of ``tree_size``, the order and fold of
    :attr:`ctspy.monitor.Cursor.frontier`: ``Cursor(tree_size, peaks).root_hash`` equals
    :func:`ctspy.tiles.root_from_tiles` and the root of the tree built leaf by leaf. Only the partial tile at
    each level whose ``floor(tree_size / 256**level) mod 256`` is not zero is read, at most one read per level,
    about ``log256(tree_size)`` in all, and no leaf is folded (``c2sp:tlog-tiles@09f3e51§Partial Tiles``).

    ``tree_size == 0`` has no peaks. Nothing is checked against a signature here: compare the fold with a
    verified checkpoint's root before relying on the result. A negative size is a :class:`TileProofError`; a
    tile of the wrong length is a :class:`~ctspy.transcript.TranscriptError`.
    """
    if tree_size < 0:
        raise TileProofError("a tree has no negative size")
    found: dict[int, bytes] = {}
    level = 0
    while tree_size >> (8 * level):
        width = _edge_width(tree_size, level)
        if width:
            index = (tree_size >> (8 * level)) // FULL_WIDTH
            edge = tiles.parse_hash_tile(get_tile(level, index, width), width)
            found.update(_edge_peaks(tree_size, level, edge))
        level += 1
    return tuple(found[position] for position in range(tree_size.bit_count()))


def _width(tree_size: int, level: int, index: int) -> int:
    """``tile_width``, with every way it can refuse (or wrongly accept) turned into one error."""
    if tree_size < 0 or level < 0 or index < 0:
        raise TileProofError(f"tile {level}/{index} of a tree of {tree_size} leaves is not a tile")
    if 8 * level >= tree_size.bit_length():  # no hash at this level; also keeps 256**level small
        raise TileProofError(f"tile {level}/{index} does not exist in a tree of {tree_size} leaves")
    try:
        return tiles.tile_width(tree_size, level, index)
    except ValueError as error:
        raise TileProofError(str(error)) from error


def _check_edge(
    tree_size: int, level: int, hashes: Sequence[bytes], peaks: Sequence[bytes], where: str
) -> None:
    if len(peaks) != tree_size.bit_count():
        raise TileProofError(
            f"a tree of {tree_size} leaves has {tree_size.bit_count()} peaks, not {len(peaks)}"
        )
    for position, peak in _edge_peaks(tree_size, level, hashes):
        if peaks[position] != peak:
            raise VerificationError(
                f"edge tile {where} does not hold peak {position} of the verified frontier"
            )


def authenticate_tile(
    tree_size: int,
    level: int,
    index: int,
    get_tile: TileSource,
    *,
    peaks: Sequence[bytes],
) -> tuple[bytes, ...]:
    """The hashes of tile ``(level, index)``, authenticated by the chain of ancestors up to the edge.

    ``tree_size`` must already be verified (see the module docstring); the answer is relative to it and means
    nothing for a size the caller has not tied to a signed checkpoint. The target is read, then its parent,
    and so on. At each hop the full child's :func:`ctspy.tiles.subtree_hash` must equal the parent's slot
    ``child_index % 256``; a mismatch is a :class:`~ctspy.errors.VerificationError`. The walk ends at the first
    partial tile, which is the edge tile of its level and is covered by the frontier; see the module docstring
    for the rule and why it leaves nothing unchecked. Cost: the target plus one read per ancestor, at most
    ``ceil(log256(tree_size))`` in all (3 for a level-0 tile of a 70,000-leaf tree).

    ``peaks`` is required: the verified frontier (``Cursor.frontier``, largest first), whose fold the caller has
    compared with a signed checkpoint's root. The edge tile that ends the chain is checked against the peaks it
    holds, so it cannot differ from the one the frontier came from even if ``get_tile`` answers differently on a
    second read. It has no default on purpose: a version where it could be omitted trusted that tile, and a
    self-consistent tree of another log then authenticated (a forgery the tests used to document as a
    limitation, which is a worse thing to leave a caller to remember than a required argument).

    A partial target tile is itself an edge tile and is never hashed upward, so its authenticity is the
    frontier alone: it is checked against ``peaks`` and returned. A tile beyond the tree (or a negative
    coordinate, or a ``peaks`` of the wrong length) is a :class:`TileProofError`; a tile of the wrong length is
    a :class:`~ctspy.transcript.TranscriptError`.
    """
    width = _width(tree_size, level, index)
    target = tiles.parse_hash_tile(get_tile(level, index, width), width)
    if width < FULL_WIDTH:
        _check_edge(tree_size, level, target, peaks, f"{level}/{index}")
        return tuple(target)
    child, child_level, child_index = target, level, index
    while True:
        parent_level, parent_index = child_level + 1, child_index // FULL_WIDTH
        parent_width = _width(tree_size, parent_level, parent_index)
        parent = tiles.parse_hash_tile(
            get_tile(parent_level, parent_index, parent_width), parent_width
        )
        if tiles.subtree_hash(child) != parent[child_index % FULL_WIDTH]:
            raise VerificationError(
                f"tile {child_level}/{child_index} does not hash to entry {child_index % FULL_WIDTH} "
                f"of tile {parent_level}/{parent_index}"
            )
        if parent_width < FULL_WIDTH:
            _check_edge(tree_size, parent_level, parent, peaks, f"{parent_level}/{parent_index}")
            return tuple(target)
        child, child_level, child_index = parent, parent_level, parent_index
