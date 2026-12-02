"""`ctspy.tileproof`: a frontier from the edge tiles, and one tile authenticated by the chain up to the edge.

Every tile here is INVENTED: no real log's tiles are checked in, and neither C2SP specification has a sample
tile (the sizes and widths come from ``c2sp:tlog-tiles@09f3e51§Partial Tiles``: 70,000 leaves is 273 full level-0
tiles, a partial one 112 wide, one full level-1 tile, a partial one 17 wide and a partial level-2 tile of width 1).

Two kinds of tree are used, and the difference matters to what a test can claim.

* **Distinct leaves** (``Tree``): leaf ``i`` is ``b"leaf %d" % i``, so any tile served at the wrong index, or from
  another tree, hashes differently and is caught. The levels are built here by pairwise reduction with
  ``merkle.node_hash`` (not ``tiles.subtree_hash``, which is the code the module under test leans on), and a
  tree of any smaller size is a prefix of the same level lists. These go to 200,000 leaves, which is levels 0 to 2.
* **Constant leaves** (``Constant``): every leaf is the same, so the hash of ``2**k`` leaves is one memoised
  value and any tile of any tree is computed in O(1), however large. That reaches levels 3 and up (16.7 million
  leaves and more), but it checks **structure, not positions**: a tile served at the wrong index looks right, so
  no swap or wrong-index test is made there. What it can show is the arithmetic: which tiles exist, which
  ancestor is the edge, how many reads, and that a changed ancestor entry is caught.

The oracle for "what the answer must be" is never the module itself: the frontier comes from
``monitor.Cursor.extended`` over the leaves, the tile contents from the level lists, and the claim that the chain
check equals what ``tiles.check_full_tiles`` establishes is tested by tampering with one tile and comparing the set
of full tiles whose authentication fails with the set that must fail (the tile and everything under it).
"""

from __future__ import annotations

import functools
import math
import random
import time
from collections.abc import Callable

import pytest

from ctspy import merkle, monitor, tileproof, tiles
from ctspy.errors import CtspyError, VerificationError
from ctspy.tiles import FULL_WIDTH, TileNotFoundError
from ctspy.transcript import TranscriptError

BIG = 200_000
SIZES = [
    1,
    2,
    3,
    255,
    256,
    257,
    300,
    511,
    512,
    513,
    65_535,
    65_536,
    65_537,
    65_536 + 255,
    65_536 + 256,
    65_536 + 257,
    70_000,
    131_071,
    131_072,
    131_073,
    BIG - 1,
    BIG,
]


def _reduce(hashes: list[bytes]) -> bytes:
    while len(hashes) > 1:
        hashes = [merkle.node_hash(hashes[i], hashes[i + 1]) for i in range(0, len(hashes), 2)]
    return hashes[0]


class Tree:
    """INVENTED distinct-leaf tree; ``levels[l][k]`` is the hash of leaves ``k*256**l .. (k+1)*256**l``."""

    def __init__(self, tag: bytes, count: int) -> None:
        self.inputs = [tag + b" %d" % i for i in range(count)]
        self.levels: list[list[bytes]] = [[merkle.leaf_hash(x) for x in self.inputs]]
        while len(self.levels[-1]) >= FULL_WIDTH:
            below = self.levels[-1]
            self.levels.append(
                [_reduce(below[i : i + FULL_WIDTH]) for i in range(0, len(below) - 255, FULL_WIDTH)]
            )

    def tile(self, level: int, index: int, width: int) -> bytes:
        return b"".join(self.levels[level][index * FULL_WIDTH : index * FULL_WIDTH + width])


@functools.cache
def tree_a() -> Tree:
    return Tree(b"leaf", BIG)


@functools.cache
def tree_b() -> Tree:
    return Tree(b"other", 70_001)


@functools.cache
def cursors() -> dict[int, monitor.Cursor]:
    """``Cursor.extended`` over the leaves, one pass, read at every size in SIZES."""
    out: dict[int, monitor.Cursor] = {0: monitor.Cursor()}
    cursor, done = monitor.Cursor(), 0
    for size in sorted(SIZES):
        cursor = cursor.extended(tree_a().inputs[done:size])
        done = size
        out[size] = cursor
    return out


class Source:
    """A ``get_tile`` for a tree of ``size`` leaves that logs reads and can tamper.

    ``override`` replaces the bytes of ``(level, index)``; ``redirect`` serves another tile's bytes instead.
    """

    def __init__(
        self,
        tree: Tree,
        size: int,
        *,
        override: dict[tuple[int, int], bytes] | None = None,
        redirect: dict[tuple[int, int], tuple[int, int]] | None = None,
    ) -> None:
        self.tree, self.size = tree, size
        self.override = override or {}
        self.redirect = redirect or {}
        self.reads: list[tuple[int, int, int]] = []

    def __call__(self, level: int, index: int, width: int) -> bytes:
        self.reads.append((level, index, width))
        assert width == tiles.tile_width(self.size, level, index), (
            "the caller asked for a wrong width"
        )
        if (level, index) in self.override:
            return self.override[(level, index)]
        src_level, src_index = self.redirect.get((level, index), (level, index))
        return self.tree.tile(src_level, src_index, width)


def flip(data: bytes, at: int = 0) -> bytes:
    return data[:at] + bytes([data[at] ^ 1]) + data[at + 1 :]


def full_tiles(size: int, max_level: int = 2) -> list[tuple[int, int]]:
    return [
        (r.level, r.index) for r in tiles.tiles_for_tree(size, max_level=max_level) if not r.partial
    ]


def chain_length(size: int, level: int, index: int) -> int:
    """Tiles an authentication must read: the target and parents up to the first partial one."""
    count = 1
    while (index + 1) * FULL_WIDTH <= size >> (8 * level):  # the tile at (level, index) is full
        level, index, count = level + 1, index // FULL_WIDTH, count + 1
    return count


def descendants(level: int, index: int) -> set[tuple[int, int]]:
    out: set[tuple[int, int]] = set()
    frontier = {(level, index)}
    while frontier:
        out |= frontier
        frontier = {
            (lv - 1, i * FULL_WIDTH + k) for lv, i in frontier if lv > 0 for k in range(FULL_WIDTH)
        }
    return out


def failing(
    source_factory: Callable[[], Source],
    size: int,
    peaks: tuple[bytes, ...],
    targets: list[tuple[int, int]],
) -> set[tuple[int, int]]:
    bad: set[tuple[int, int]] = set()
    for level, index in targets:
        try:
            tileproof.authenticate_tile(size, level, index, source_factory(), peaks=peaks)
        except VerificationError:
            bad.add((level, index))
    return bad


# ---- peaks_from_tiles ----------------------------------------------------------------------------


def test_no_peaks_for_an_empty_tree() -> None:
    assert tileproof.peaks_from_tiles(0, Source(tree_a(), 0)) == ()


@pytest.mark.parametrize("size", SIZES)
def test_peaks_are_the_cursor_frontier_and_fold_to_the_root(size: int) -> None:
    source = Source(tree_a(), size)
    peaks = tileproof.peaks_from_tiles(size, source)
    expected = cursors()[size]
    assert peaks == expected.frontier  # same peaks, same order (largest first)
    assert monitor.Cursor(size, peaks).root_hash == expected.root_hash
    assert monitor.Cursor(size, peaks).root_hash == tiles.root_from_tiles(
        size, Source(tree_a(), size)
    )
    assert monitor.Cursor(size, peaks).root_hash == merkle.tree_hash(tree_a().inputs[:size])
    # only partial tiles, one per level with a non-zero digit
    assert all(width < FULL_WIDTH for _, _, width in source.reads)
    assert len(source.reads) == len({level for level, _, _ in source.reads})
    assert len(source.reads) == sum(1 for k in range(8) if (size >> (8 * k)) % FULL_WIDTH)


def test_peaks_refuse_a_negative_size_and_a_short_tile() -> None:
    with pytest.raises(tileproof.TileProofError):
        tileproof.peaks_from_tiles(-1, Source(tree_a(), 0))
    short = Source(tree_a(), 300, override={(0, 1): bytes(32 * 43)})
    with pytest.raises(TranscriptError):
        tileproof.peaks_from_tiles(300, short)


def test_a_forged_edge_tile_moves_the_peaks() -> None:
    honest = tileproof.peaks_from_tiles(300, Source(tree_a(), 300))
    forged = tileproof.peaks_from_tiles(
        300, Source(tree_a(), 300, override={(0, 1): flip(tree_a().tile(0, 1, 44), 40)})
    )
    assert forged != honest


# ---- authenticate_tile: every full tile --------------------------------------------------------


@pytest.mark.parametrize("size", SIZES)
def test_every_full_tile_authenticates_and_is_what_brute_force_says(size: int) -> None:
    tree = tree_a()
    peaks = cursors()[size].frontier
    targets = full_tiles(size)
    if size > 70_001:
        targets = (
            targets[::7] + targets[-1:]
        )  # a stride sample of the biggest trees; the chain is the same code
    for level, index in targets:
        got = tileproof.authenticate_tile(size, level, index, Source(tree, size), peaks=peaks)
        assert b"".join(got) == tree.tile(level, index, FULL_WIDTH)
        assert len(got) == FULL_WIDTH
        # and through a shared cache, the same answer
        assert (
            tileproof.authenticate_tile(
                size, level, index, tileproof.cached(Source(tree, size)), peaks=peaks
            )
            == got
        )


@pytest.mark.parametrize("size", [1, 257, 70_000, 131_073])
def test_brute_force_check_of_the_whole_tree_agrees_with_the_per_tile_chain(size: int) -> None:
    source = Source(tree_a(), size)
    checked = tiles.check_full_tiles(size, source)
    targets = full_tiles(size, max_level=63)
    assert checked == len(targets)
    peaks = cursors()[size].frontier
    for level, index in targets:
        tileproof.authenticate_tile(size, level, index, Source(tree_a(), size), peaks=peaks)


def test_partial_tiles_are_returned_only_against_the_frontier() -> None:
    size = 70_000
    peaks = cursors()[size].frontier
    for level, index, width in [(0, 273, 112), (1, 1, 17), (2, 0, 1)]:
        got = tileproof.authenticate_tile(size, level, index, Source(tree_a(), size), peaks=peaks)
        assert b"".join(got) == tree_a().tile(level, index, width)
        with pytest.raises(
            TypeError, match="peaks"
        ):  # the frontier is required, there is no unchecked path
            tileproof.authenticate_tile(size, level, index, Source(tree_a(), size))  # type: ignore[call-arg]
        bad = Source(
            tree_a(), size, override={(level, index): flip(tree_a().tile(level, index, width), 31)}
        )
        with pytest.raises(VerificationError, match="frontier"):
            tileproof.authenticate_tile(size, level, index, bad, peaks=peaks)


@pytest.mark.parametrize("size", [70_000, 65_793, 131_071])
def test_every_entry_of_every_edge_tile_is_bound_to_the_frontier(size: int) -> None:
    """The coverage claim: the peaks' runs partition each edge tile, so a change anywhere in it is refused."""
    peaks = cursors()[size].frontier
    for ref in tiles.tiles_for_tree(size):
        if not ref.partial:
            continue
        honest = tree_a().tile(ref.level, ref.index, ref.width)
        for entry in range(ref.width):
            bad = Source(
                tree_a(), size, override={(ref.level, ref.index): flip(honest, entry * 32 + 9)}
            )
            with pytest.raises(VerificationError, match="does not hold peak"):
                tileproof.authenticate_tile(size, ref.level, ref.index, bad, peaks=peaks)


def test_the_boundary_sizes_have_the_widths_the_chain_rule_assumes() -> None:
    """256 leaves: a full level-0 tile under a partial level-1 tile of width 1; 65,536: the edge is level 2."""
    peaks = cursors()[256].frontier
    source = Source(tree_a(), 256)
    got = tileproof.authenticate_tile(256, 0, 0, source, peaks=peaks)
    assert b"".join(got) == tree_a().tile(0, 0, FULL_WIDTH)
    assert source.reads == [(0, 0, 256), (1, 0, 1)]
    source = Source(tree_a(), 65_536)
    tileproof.authenticate_tile(65_536, 1, 0, source, peaks=cursors()[65_536].frontier)
    assert source.reads == [(1, 0, 256), (2, 0, 1)]


# ---- cost ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("size", [257, 70_000, 131_073, BIG])
def test_the_reads_of_a_call_are_the_chain_and_nothing_else(size: int) -> None:
    peaks = cursors()[size].frontier
    worst = 0
    for level, index in full_tiles(size)[:: max(1, len(full_tiles(size)) // 60)]:
        source = Source(tree_a(), size)
        tileproof.authenticate_tile(size, level, index, source, peaks=peaks)
        expected = chain_length(size, level, index)
        assert len(source.reads) == expected
        assert len(set(source.reads)) == expected  # no tile read twice
        worst = max(worst, expected)
        assert worst <= math.ceil(math.log(size, FULL_WIDTH)) + 1
    if size == 70_000:
        assert worst <= 3  # the 70,000-leaf tree: target, level 1 and level 2 at the most
    # the whole frontier costs one read per non-zero digit, not a walk of the leaves
    source = Source(tree_a(), size)
    tileproof.peaks_from_tiles(size, source)
    assert len(source.reads) <= math.ceil(math.log(size + 1, FULL_WIDTH))


def test_a_tile_off_the_chain_is_never_read_and_so_cannot_fail_the_call() -> None:
    size = 70_000
    peaks = cursors()[size].frontier
    off = {(0, 200): flip(tree_a().tile(0, 200, FULL_WIDTH)), (1, 1): flip(tree_a().tile(1, 1, 17))}
    # (0, 5) -> (1, 0) -> (2, 0); (0, 200) is under (1, 0) too but is not on its chain; (1, 1) is another subtree
    source = Source(tree_a(), size, override=off)
    got = tileproof.authenticate_tile(size, 0, 5, source, peaks=peaks)
    assert b"".join(got) == tree_a().tile(0, 5, FULL_WIDTH)
    assert {(level, index) for level, index, _ in source.reads} == {(0, 5), (1, 0), (2, 0)}
    # the same corruption is caught, for the right target, by the call that does read it
    with pytest.raises(
        VerificationError, match="tile 0/200 does not hash to entry 200 of tile 1/0"
    ):
        tileproof.authenticate_tile(size, 0, 200, Source(tree_a(), size, override=off), peaks=peaks)


def test_cached_fetches_each_tile_once_across_calls() -> None:
    size = 70_000
    peaks = cursors()[size].frontier
    source = Source(tree_a(), size)
    get = tileproof.cached(source)
    for index in (0, 1, 2, 3):
        tileproof.authenticate_tile(size, 0, index, get, peaks=peaks)
    assert (
        len(source.reads) == len(set(source.reads)) == 4 + 2
    )  # four targets, tile 1/0 and tile 2/0 once
    assert tileproof.peaks_from_tiles(size, get) == peaks
    assert len(source.reads) == 4 + 2 + 2  # (0, 273) and (1, 1) are new, (2, 0) was already held
    assert len(set(source.reads)) == len(source.reads)


# ---- negative tests: the important half ---------------------------------------------------------


def test_a_flipped_byte_in_the_target_is_caught_at_the_parents_slot() -> None:
    size, peaks = 70_000, cursors()[70_000].frontier
    for at in (0, 31, 32, 4096, 8191):
        bad = Source(tree_a(), size, override={(0, 40): flip(tree_a().tile(0, 40, FULL_WIDTH), at)})
        with pytest.raises(
            VerificationError, match=r"tile 0/40 does not hash to entry 40 of tile 1/0"
        ):
            tileproof.authenticate_tile(size, 0, 40, bad, peaks=peaks)


def test_a_flipped_byte_in_an_ancestor_fails_every_child_under_it_and_only_those() -> None:
    """The model: tampering with tile X fails exactly X and the full tiles beneath X.

    This is the equivalence with ``check_full_tiles``: that function raises for a tampered tile set, and the
    per-tile chain fails the same tiles, so a bulk corpus authenticated tile by tile is as good as the whole walk.
    """
    size = BIG
    peaks = cursors()[size].frontier
    targets = full_tiles(size)
    universe = set(targets)
    for x, at in [
        ((1, 1), 5 * 32 + 3),
        ((1, 0), 0),
        ((0, 300), 17),
        ((0, 0), 8191),
        ((1, 2), 255 * 32),
    ]:
        override = {x: flip(tree_a().tile(*x, FULL_WIDTH), at)}

        def make(override: dict[tuple[int, int], bytes] = override) -> Source:
            return Source(tree_a(), size, override=override)

        bad = failing(make, size, peaks, targets)
        assert bad == descendants(*x) & universe, x
        with pytest.raises(VerificationError):  # the whole-tree walk sees the same tampering
            tiles.check_full_tiles(size, make())
    # a level-1 child entry hit in slot k of (1, 1) is reported at that hop for the child that owns the slot
    x = (1, 1)
    bad_parent = Source(
        tree_a(), size, override={x: flip(tree_a().tile(*x, FULL_WIDTH), 5 * 32 + 3)}
    )
    with pytest.raises(VerificationError, match=r"tile 0/261 does not hash to entry 5 of tile 1/1"):
        tileproof.authenticate_tile(size, 0, 261, bad_parent, peaks=peaks)
    with pytest.raises(VerificationError, match=r"tile 1/1 does not hash to entry 1 of tile 2/0"):
        tileproof.authenticate_tile(size, 0, 262, bad_parent, peaks=peaks)


def test_a_forged_edge_tile_fails_its_descendants_against_the_frontier() -> None:
    size = BIG
    peaks = cursors()[size].frontier
    universe = set(full_tiles(size))
    edge = (1, 3)  # width 13; the full level-0 tiles 768..780 are what its entries stand for
    forged = {edge: flip(tree_a().tile(1, 3, 13), 7 * 32 + 1)}

    def make() -> Source:
        return Source(tree_a(), size, override=forged)

    bad = failing(make, size, peaks, full_tiles(size))
    assert bad == {(0, 768 + k) for k in range(13)} & universe
    with pytest.raises(VerificationError, match="does not hold peak"):
        tileproof.authenticate_tile(size, 0, 768, make(), peaks=peaks)
    # the hop check fires first for the child the forged slot stands for; an edge tile forged *consistently*
    # with a forged child would only be caught by the frontier, which is why `peaks` is required
    with pytest.raises(VerificationError, match="does not hash to entry 7"):
        tileproof.authenticate_tile(size, 0, 768 + 7, make(), peaks=peaks)


def test_the_frontier_is_required_and_a_self_consistent_forgery_does_not_pass_it() -> None:
    """A tree of another log, self-consistent from leaf to edge, is exactly what a chain check alone accepts
    (every hop and the edge tile agree with each other). An earlier version let `peaks` be omitted and trusted
    the edge tile then; this one cannot be called that way, and the forgery fails against the verified frontier
    of the honest tree. The other tree still authenticates against *its own* frontier: the chain is sound, it
    is the binding to a signed size that needs the frontier."""
    size = 70_000
    other = tree_b()  # a different tree of the same size, self-consistent
    with pytest.raises(TypeError, match="peaks"):
        tileproof.authenticate_tile(size, 0, 5, Source(other, size))  # type: ignore[call-arg]
    own = monitor.Cursor().extended(other.inputs[:size]).frontier
    assert (
        len(tileproof.authenticate_tile(size, 0, 5, Source(other, size), peaks=own)) == FULL_WIDTH
    )
    with pytest.raises(VerificationError, match="does not hold peak"):
        tileproof.authenticate_tile(size, 0, 5, Source(other, size), peaks=cursors()[size].frontier)


def test_two_full_tiles_swapped_at_one_level_are_both_refused() -> None:
    size, peaks = 70_000, cursors()[70_000].frontier
    swapped = Source(tree_a(), size, redirect={(0, 3): (0, 4), (0, 4): (0, 3)})
    for index in (3, 4):
        with pytest.raises(
            VerificationError, match=rf"tile 0/{index} does not hash to entry {index} of tile 1/0"
        ):
            tileproof.authenticate_tile(size, 0, index, swapped, peaks=peaks)
    tileproof.authenticate_tile(size, 0, 5, swapped, peaks=peaks)  # not on those chains
    swapped_l1 = Source(tree_a(), BIG, redirect={(1, 0): (1, 1), (1, 1): (1, 0)})
    with pytest.raises(VerificationError, match=r"tile 1/0 does not hash to entry 0 of tile 2/0"):
        tileproof.authenticate_tile(BIG, 1, 0, swapped_l1, peaks=cursors()[BIG].frontier)


def test_the_right_bytes_at_the_wrong_index_are_refused() -> None:
    size, peaks = 70_000, cursors()[70_000].frontier
    wrong = Source(tree_a(), size, redirect={(0, 4): (0, 5)})
    with pytest.raises(VerificationError, match=r"tile 0/4 does not hash to entry 4"):
        tileproof.authenticate_tile(size, 0, 4, wrong, peaks=peaks)
    wrong_edge = Source(
        tree_a(), size, redirect={(1, 1): (1, 0)}
    )  # a full tile's bytes where the edge is
    with pytest.raises(VerificationError, match="frontier"):  # the first 17 hashes of a full tile
        tileproof.authenticate_tile(size, 1, 1, wrong_edge, peaks=peaks)
    wrong_level = Source(
        tree_a(), size, redirect={(0, 272): (0, 273)}
    )  # the next tile's bytes in the last full tile's place
    with pytest.raises(VerificationError, match="tile 0/272 does not hash to entry 16 of tile 1/1"):
        tileproof.authenticate_tile(size, 0, 272, wrong_level, peaks=peaks)


def test_a_tile_from_a_different_tree_of_the_same_size_is_refused() -> None:
    size, peaks = 70_000, cursors()[70_000].frontier
    # every tile from the other tree: the edge no longer matches the verified frontier
    with pytest.raises(VerificationError, match="does not hold peak"):
        tileproof.authenticate_tile(size, 0, 5, Source(tree_b(), size), peaks=peaks)
    # only the target from the other tree, the rest honest: the parent's slot does not match
    mixed = Source(tree_a(), size, override={(0, 5): tree_b().tile(0, 5, FULL_WIDTH)})
    with pytest.raises(VerificationError, match="tile 0/5 does not hash to entry 5 of tile 1/0"):
        tileproof.authenticate_tile(size, 0, 5, mixed, peaks=peaks)
    # honest tiles with another tree's frontier
    with pytest.raises(VerificationError, match="does not hold peak"):
        tileproof.authenticate_tile(
            size,
            0,
            5,
            Source(tree_a(), size),
            peaks=monitor.Cursor().extended(tree_b().inputs[:size]).frontier,
        )


def test_a_tile_of_the_wrong_length_is_a_parse_error_not_a_verification_failure() -> None:
    size, peaks = 70_000, cursors()[70_000].frontier
    for data in (b"", bytes(32 * 255), bytes(32 * 256 + 1), bytes(32 * 257)):
        with pytest.raises(TranscriptError):
            tileproof.authenticate_tile(
                size, 0, 3, Source(tree_a(), size, override={(0, 3): data}), peaks=peaks
            )
    with pytest.raises(TranscriptError):  # the ancestor
        tileproof.authenticate_tile(
            size, 0, 3, Source(tree_a(), size, override={(1, 0): bytes(32 * 255)}), peaks=peaks
        )


def test_a_frontier_of_the_wrong_length_is_refused() -> None:
    size, peaks = 70_000, cursors()[70_000].frontier
    with pytest.raises(tileproof.TileProofError, match="peaks"):
        tileproof.authenticate_tile(size, 0, 5, Source(tree_a(), size), peaks=peaks[:-1])


# ---- requests that are not answerable ---------------------------------------------------------


@pytest.mark.parametrize(
    ("size", "level", "index"),
    [
        (0, 0, 0),
        (255, 0, 1),  # the only tile is (0, 0), partial
        (255, 1, 0),
        (256, 1, 1),
        (256, 2, 0),
        (70_000, 0, 274),  # beyond the partial tile
        (70_000, 1, 2),
        (70_000, 3, 0),
        (65_536, 0, 256),
        (65_536, 1, 1),
        (70_000, -1, 0),
        (70_000, 0, -1),
        (-5, 0, 0),
        (70_000, 10**9, 0),
    ],
)
def test_a_tile_outside_the_tree_is_a_tileproof_error(size: int, level: int, index: int) -> None:
    started = time.monotonic()
    with pytest.raises(tileproof.TileProofError) as caught:
        tileproof.authenticate_tile(size, level, index, Source(tree_a(), 0), peaks=())
    assert isinstance(caught.value, CtspyError)
    assert isinstance(caught.value, ValueError)
    assert time.monotonic() - started < 1


# ---- levels 3 and above: constant leaves, structure only --------------------------------------


class Constant:
    """INVENTED. Every leaf is identical, so every level-``l`` hash is ``P[8l]`` and any tile is ``P[8l] * width``.

    Positions are not checked here (see the module docstring). ``tamper`` maps a tile to a function of its bytes.
    """

    LEAF = merkle.leaf_hash(b"same")

    def __init__(
        self, size: int, tamper: dict[tuple[int, int], Callable[[bytes], bytes]] | None = None
    ) -> None:
        self.size = size
        self.tamper = tamper or {}
        self.reads: list[tuple[int, int, int]] = []

    @staticmethod
    @functools.cache
    def perfect(height: int) -> bytes:
        return (
            Constant.LEAF
            if height == 0
            else merkle.node_hash(*(2 * [Constant.perfect(height - 1)]))
        )

    def __call__(self, level: int, index: int, width: int) -> bytes:
        self.reads.append((level, index, width))
        assert width == tiles.tile_width(self.size, level, index)
        data = self.perfect(8 * level) * width
        return self.tamper[(level, index)](data) if (level, index) in self.tamper else data

    def frontier(self) -> tuple[bytes, ...]:
        return tuple(
            self.perfect(h)
            for h in range(self.size.bit_length() - 1, -1, -1)
            if (self.size >> h) & 1
        )


def constant_sizes() -> list[int]:
    out = {
        2**24 - 1,
        2**24,
        2**24 + 1,
        2**24 + 2**16,
        2**32 - 1,
        2**32,
        2**32 + 1,
        2**40 + 2**24 + 5,
        2**64 - 1,
    }
    for k in range(1, 6):
        out |= {256**k - 1, 256**k, 256**k + 1, 2 * 256**k - 1, 255 * 256**k + 255}
    return sorted(out)


def constant_fold(size: int) -> bytes:
    peaks = Constant(size).frontier()
    root = peaks[-1]
    for peak in reversed(peaks[:-1]):
        root = merkle.node_hash(peak, root)
    return root


@pytest.mark.parametrize("size", constant_sizes())
def test_constant_trees_at_every_boundary_have_the_frontier_and_the_chain_the_arithmetic_says(
    size: int,
) -> None:
    source = Constant(size)
    peaks = tileproof.peaks_from_tiles(size, source)
    assert peaks == source.frontier()
    assert (
        monitor.Cursor(size, peaks).root_hash
        == constant_fold(size)
        == tiles.root_from_tiles(size, Constant(size))
    )
    assert len(source.reads) <= (size.bit_length() + 7) // 8
    levels = (size.bit_length() - 1) // 8 + 1
    for level in range(min(levels, 5)):
        full = size >> (8 * (level + 1))  # full tiles at this level
        for index in sorted(i for i in {0, full // 2, full - 1} if 0 <= i < full):
            counted = Constant(size)
            got = tileproof.authenticate_tile(size, level, index, counted, peaks=peaks)
            assert b"".join(got) == Constant.perfect(8 * level) * FULL_WIDTH
            assert len(counted.reads) == chain_length(size, level, index) <= levels - level
            assert len(counted.reads) <= math.ceil(math.log(size + 1, FULL_WIDTH)) + 1


@pytest.mark.parametrize("size", [2**24 + 1, 2**32 + 1, 2**32 + 2**16 + 3, 2**40 + 1])
def test_a_changed_entry_in_any_ancestor_level_fails_the_target_below_it(size: int) -> None:
    peaks = Constant(size).frontier()
    levels = (size.bit_length() - 1) // 8 + 1
    for level in range(min(levels - 1, 4)):
        index = (size >> (8 * (level + 1))) - 1
        if index < 0:
            continue
        for ancestor in range(level + 1, levels):
            a_index = index >> (8 * (ancestor - level))
            if (a_index + 1) * FULL_WIDTH > size >> (8 * ancestor):
                break  # the ancestor is the edge tile; that is the next test
            source = Constant(size, tamper={(ancestor, a_index): lambda d: flip(d, 40)})
            with pytest.raises(VerificationError):
                tileproof.authenticate_tile(size, level, index, source, peaks=peaks)


def test_a_forged_edge_at_a_high_level_is_refused_by_the_frontier() -> None:
    size = 2**32 + 2**24 + 7  # edge at level 3 has width 1, level 4 has width 1
    peaks = Constant(size).frontier()
    source = Constant(size, tamper={(4, 0): lambda d: flip(d, 0)})
    with pytest.raises(VerificationError):
        tileproof.authenticate_tile(size, 3, 0, source, peaks=peaks)
    with pytest.raises(VerificationError, match="frontier"):
        tileproof.authenticate_tile(size, 4, 0, source, peaks=peaks)


# ---- hostile bytes: only CtspyError, and no hang -----------------------------------------------


def _garbage(rng: random.Random) -> Callable[[int, int, int], bytes]:
    def get(level: int, index: int, width: int) -> bytes:
        kind = rng.randrange(5)
        if kind == 0:
            return rng.randbytes(width * 32)  # the right length, random content
        if kind == 1:
            return rng.randbytes(rng.randrange(0, 9000))
        if kind == 2:
            return b""
        data = tree_a().tile(level, index, width) if level < 3 else b""
        if kind == 3:
            return data or bytes(width * 32)
        return flip(data, rng.randrange(len(data))) if data else b"\x00"

    return get


def test_garbage_tiles_raise_only_ctspy_errors_and_never_hang() -> None:
    rng = random.Random(0x7115)
    sizes = [*SIZES, 2**24 + 1, 2**33 + 5, 1 << 63]
    escaped: list[str] = []
    started = time.monotonic()
    for _ in range(600):
        size = rng.choice(sizes)
        level, index = rng.randrange(-1, 5), rng.randrange(-1, 600)
        peaks = rng.choice(
            [cursors()[min(size, BIG)].frontier, (), (bytes(32),) * rng.randrange(0, 5)]
        )
        for which in ("peaks", "authenticate"):
            t = time.monotonic()
            try:
                if which == "peaks":
                    tileproof.peaks_from_tiles(size, _garbage(rng))
                else:
                    tileproof.authenticate_tile(size, level, index, _garbage(rng), peaks=peaks)
            except CtspyError:
                pass
            except Exception as error:
                escaped.append(f"{which} {size} {level} {index}: {type(error).__name__}: {error}")
            assert time.monotonic() - t < 1
    assert not escaped, escaped[:5]
    assert time.monotonic() - started < 5


def test_a_get_tile_that_never_answers_with_the_right_size_still_ends() -> None:
    """A source returning one fixed, valid-looking tile for everything: the walk is bounded by the tree, not the log."""
    full = bytes(32) * FULL_WIDTH
    for size in (BIG, 2**40 + 3):

        def get(level: int, index: int, width: int) -> bytes:
            return full[: width * 32]

        with pytest.raises(VerificationError):
            tileproof.authenticate_tile(size, 0, 0, get, peaks=Constant(size).frontier())


def test_tile_not_found_from_the_source_is_the_callers_to_handle() -> None:
    def gone(level: int, index: int, width: int) -> bytes:
        raise TileNotFoundError(f"{level}/{index}")

    with pytest.raises(TileNotFoundError):
        tileproof.authenticate_tile(70_000, 0, 5, gone, peaks=cursors()[70_000].frontier)
    with pytest.raises(TileNotFoundError):
        tileproof.peaks_from_tiles(70_000, gone)
