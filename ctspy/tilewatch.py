"""A tiled-log monitor: one pass of "tailing" a static-ct-api or tlog-tiles log, with a durable cursor.

`monitor.watch` is RFC 6962's `get-entries` loop, and a tiled log has no `get-entries`. What a client that
follows a growing tiled log must do is in two C2SP documents read at commit 09f3e51, not in any RFC:

* ``c2sp:static-ct-api@09f3e51§Partial Tiles`` and ``c2sp:tlog-tiles@09f3e51§Log entries``: a monitor that
  tails a log "SHOULD, as an optimization, avoid fetching partial data tiles when possible. If applying this
  optimization, the client MUST fetch the corresponding partial "level 0" tile, and use that to verify the
  current checkpoint. When fetching a subsequent checkpoint, the client MUST verify its consistency with the
  current checkpoint. If a data tile remains partial for too long (as defined by client policy), the client
  MUST fetch it" (tlog-tiles words it for entry bundles and for a log growing faster than 200 entries per
  checkpoint).
* ``c2sp:tlog-tiles@09f3e51§Merkle Tree``: "Clients MUST NOT fetch arbitrary partial tiles without verifying a
  checkpoint with a size that requires their existence".
* ``c2sp:static-ct-api@09f3e51§Checkpoints``: the checkpoint is served at ``<monitoring prefix>/checkpoint``.

:func:`watch_tiles` is sans-IO like `monitor.watch`: the caller supplies ``get(url)``, which returns a body or
raises :class:`~ctspy.tiles.TileNotFoundError`, and a ``sink`` for entries. One call is one pass; the
caller's loop is the loop and the sleep.
Rate limiting, backoff and retry on a transport error are ``get``'s job; nothing here sleeps or retries,
so a 429 or a timeout is ``get``'s to absorb before returning or re-raising.

**Order of a pass.** The checkpoint is fetched and verified (:func:`ctspy.checkpoint.verify_checkpoint`,
then the origin line); a smaller tree and a same-size tree with another root are refused. Then the level-0
hash tiles from the cursor's size to the new size are fetched (the partial one included, which is what the
text asks for and is permitted because the verified checkpoint requires it), and every hash tile that
:func:`ctspy.tiles.root_from_tiles` reads is fetched too. Only then are entries fetched.

**Consistency by the frontier, not by a proof.** The cursor holds the compact frontier of the last verified
tree (the peaks of its perfect subtrees, as `monitor.Cursor` does). Extending that frontier by the level-0
hashes of the new leaves and folding it must give the new checkpoint's root: that is exactly the statement
that the old tree is a prefix of the new one (the new leaf hashes are the only thing the old frontier has to
be combined with), so it *is* the RFC 9162 section 2.1.4 consistency check, computed from tiles instead of
requested from the log. A tiled log serves no consistency proofs, and a proof computed from tiles would need
the same level-0 hashes. The root rebuilt from the edge tiles of every level (`root_from_tiles`) must also
equal the checkpoint, which checks the higher-level tiles the frontier does not read. Either mismatch is a
:class:`~ctspy.errors.VerificationError`.

**Nothing reaches the sink before it is proven.** Entries are checked against level-0 hashes that the
frontier has tied to the signed root (data tiles with ``tiles.parse_data_tile`` or ``parse_entry_bundle``
and the RFC 6962 leaf hash), and `sink` is called once, after every tile of the pass verified, in index
order. A failed pass leaves the caller's stored cursor where it was; a retry may therefore deliver again.

**The tailing optimisation, and exactly what ``defer_partial`` does.** With ``defer_partial=0`` (default)
the trailing partial data tile is fetched like any other. With ``defer_partial=k`` it is *not* fetched on a
pass while that same tile (same index) has been skipped on fewer than ``k`` earlier passes, so its entries
are held back (the pass reports them as ``withheld``) and delivered later, when the tile is full, or at the
latest on the pass after the ``k``-th skip, whichever comes first. The level-0 hash tile is always fetched
and the checkpoint always verified, so the two MUSTs on the optimisation are met on every pass. A skipped
tile's hashes are kept in the cursor (at most 255 of them) so the tile can later be verified without the
hashes ever being fetched unproven. "Too long" is a count of passes because this module has no clock.
After a partial tile is fetched and delivered the entries after it are a new wait: they can be held back
for up to ``k`` further passes. The counter is per tile index, so a fast log whose partial tile changes
every pass is never held back more than that tile's own fill time.

The state is :class:`TileCursor`. Its :meth:`~TileCursor.to_json` form carries the frontier (which
`monitor.Cursor` already checks against its own root), the number of entries delivered, the withheld hashes
and the deferral counter. A cursor is the caller's record and is not authenticated; a tampered one raises on
the next pass because its root will not extend to the signed one.

**Cold-start backfill (``backfill=True``).** A normal pass reads every level-0 hash tile from the cursor to the
head, so a first pass over a large log is linear in the log and delivers in one call. A tiled log serves no
proof for an intermediate size, but a first visit does not need one: with nothing yet trusted, the root of the
signed checkpoint is rebuilt from the edge tiles alone (:func:`ctspy.tileproof.peaks_from_tiles`, O(log256 N)
reads), and every data tile is then authenticated on its own by the chain of ancestor hash tiles up to the
first partial one, which is checked against those verified peaks (:func:`ctspy.tileproof.authenticate_tile`).
That lets the walk be cut into calls of at most ``max_tiles`` tile requests each. A backfill cursor
(``TileCursor.backfill``) holds the peaks and the number delivered and no hashes. A later call must be given
the checkpoint the backfill began from (``historical_checkpoint``, because the log's current one is larger);
it re-reads the edge tiles and checks them against that checkpoint, so a stored cursor is a position and
nothing more: its peaks are not trusted. When the last entry is delivered the cursor becomes an ordinary one
and later passes use the old-frontier fold above. A backfill has no earlier tree, so it makes no append-only
check. ``defer_partial`` does not apply: the trailing partial tile is fetched like any other.

Without ``backfill`` a pass whose gap exceeds ``max_tiles`` is refused before any tile request, and
``historical_checkpoint`` still lets a caller who holds a log's past checkpoints step through them. Nothing
here fetches the full tile "in parallel" as the fallback the text suggests; `tiles.fetch_tile` falls back
sequentially.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field

from . import merkle, monitor, tileproof, tiles
from .checkpoint import Checkpoint, VerifiedSignature, Verifier, verify_checkpoint
from .errors import CtspyError, VerificationError
from .tiles import FULL_WIDTH, HASH_SIZE, TiledLog, TileLeaf, TileNotFoundError
from .transcript import TranscriptError

__all__ = [
    "Getter",
    "Sink",
    "TileCursor",
    "TileEntry",
    "TilePass",
    "TilewatchError",
    "watch_tiles",
]

Getter = Callable[[str], Awaitable[bytes]]
"""`get(url)`: the body of a successful GET; raises `TileNotFoundError` for an absent resource."""


class TilewatchError(CtspyError, ValueError):
    """A stored cursor that does not describe a tree, or a checkpoint response that cannot be read."""


@dataclass(frozen=True, slots=True)
class TileEntry:
    """One entry delivered by a tiled log, proven to be in the tree the checkpoint signs.

    ``leaf_input`` is exactly what was hashed as an RFC 6962 leaf: for a static-ct-api log the
    ``MerkleTreeLeaf`` rebuilt from the ``TileLeaf``, for a tlog-tiles log the entry bytes of the bundle.
    ``tile_leaf`` is the parsed static-ct-api leaf (with its precertificate and chain fingerprints) and is
    ``None`` for a tlog-tiles log, whose entry format is the application's.
    """

    index: int
    leaf_input: bytes
    tile_leaf: TileLeaf | None = None


Sink = Callable[[Sequence[TileEntry]], Awaitable[None]]
"""`sink(entries)`: receives the pass's verified entries in index order before `watch_tiles` returns."""


@dataclass(frozen=True, slots=True)
class TileCursor:
    """What a tile monitor remembers: the verified tree, how many of its entries were delivered, and the wait.

    ``tree`` is the frontier of the last verified tree. ``delivered`` is the number of entries already handed
    to a sink; it is at most ``tree.tree_size`` and falls short only while a partial data tile is withheld.
    ``pending`` are the level-0 hashes from the start of the tile that holds position ``delivered`` up to
    ``tree.tree_size`` (fewer than 256), which are what a later pass verifies that tile against.
    ``deferred_tile``/``deferred_passes`` record which partial data tile has been skipped and for how many
    passes. ``backfill`` marks a cold-start walk in progress: ``tree`` is the frontier read from the edge
    tiles of the checkpoint the walk began from, ``delivered`` is how far it got, and ``pending`` is empty.
    """

    tree: monitor.Cursor = field(default_factory=monitor.Cursor)
    delivered: int = 0
    pending: tuple[bytes, ...] = ()
    deferred_tile: int | None = None
    deferred_passes: int = 0
    backfill: bool = False

    def __post_init__(self) -> None:
        size = self.tree.tree_size
        if not 0 <= self.delivered <= size:
            raise TilewatchError(f"{self.delivered} entries delivered of a tree of {size}")
        base = self.delivered // FULL_WIDTH * FULL_WIDTH
        if self.backfill:
            if self.delivered >= size or self.pending or self.deferred_tile is not None:
                raise TilewatchError(
                    "a backfill cursor has entries still to deliver, no pending hashes and no deferral"
                )
        elif len(self.pending) != size - base:
            raise TilewatchError(
                f"a cursor with {self.delivered} of {size} delivered holds {size - base} "
                f"pending hashes, not {len(self.pending)}"
            )
        if any(len(node) != HASH_SIZE for node in self.pending):
            raise TilewatchError("every pending hash is 32 bytes")
        if self.deferred_passes < 0 or (self.deferred_tile is None) != (self.deferred_passes == 0):
            raise TilewatchError(
                "the deferral state names a tile and a positive pass count, or neither"
            )

    @property
    def tree_size(self) -> int:
        return self.tree.tree_size

    @property
    def root_hash(self) -> bytes:
        return self.tree.root_hash

    def to_json(self) -> str:
        return json.dumps(
            {
                "tree": json.loads(self.tree.to_json()),
                "delivered": self.delivered,
                "pending": [base64.b64encode(node).decode("ascii") for node in self.pending],
                "deferred_tile": self.deferred_tile,
                "deferred_passes": self.deferred_passes,
                "backfill": self.backfill,
            }
        )

    @classmethod
    def from_json(cls, text: str) -> TileCursor:
        try:
            data = json.loads(text)
            tree = monitor.Cursor.from_json(json.dumps(data["tree"]))
            pending = tuple(base64.b64decode(node, validate=True) for node in data["pending"])
            delivered, tile, passes = (
                data["delivered"],
                data["deferred_tile"],
                data["deferred_passes"],
            )
            backfill = data.get("backfill", False)
        except (
            ValueError,
            KeyError,
            TypeError,
            binascii.Error,
            monitor.MonitorError,
            RecursionError,
        ) as error:
            raise TilewatchError(f"not a stored tile cursor: {error}") from error
        for number in (delivered, passes, *(() if tile is None else (tile,))):
            if isinstance(number, bool) or not isinstance(number, int):
                raise TilewatchError("a stored count is not an integer")
        if not isinstance(backfill, bool):
            raise TilewatchError("a stored backfill flag is not a boolean")
        return cls(tree, delivered, pending, tile, passes, backfill)


@dataclass(frozen=True, slots=True)
class TilePass:
    """One pass: the cursor to persist, the checkpoint it was checked against, and what moved.

    ``delivered`` is the number of entries handed to the sink this pass; ``withheld`` the number of verified
    tree leaves not yet delivered because their partial data tile was skipped.
    """

    cursor: TileCursor
    checkpoint: Checkpoint
    signatures: tuple[VerifiedSignature, ...]
    delivered: int
    withheld: int


async def _first(log: TiledLog, path: str, get: Getter) -> bytes:
    failure: Exception = TileNotFoundError(f"no URL prefix served {path}")
    for prefix in log.prefixes:
        try:
            return await get(f"{prefix}/{path}")
        except TileNotFoundError as error:
            failure = error
    raise failure


def _extend(frontier: monitor.Cursor, leaf_hashes: Sequence[bytes]) -> monitor.Cursor:
    """`frontier` with `leaf_hashes` appended: `Cursor.extended`, but the leaves are already hashed."""
    stack = list(frontier.frontier)
    size = frontier.tree_size
    for node in leaf_hashes:
        carry = size
        while carry & 1:
            node = merkle.node_hash(stack.pop(), node)
            carry >>= 1
        stack.append(node)
        size += 1
    return monitor.Cursor(size, tuple(stack))


async def _hash_tile(log: TiledLog, level: int, index: int, width: int, get: Getter) -> bytes:
    """A hash tile's first `width` hashes; a log that replaced the partial tile by the full one is accepted."""
    body = await tiles.fetch_tile(log, index, width, get=get, level=level)
    return body[: width * HASH_SIZE]


async def watch_tiles(
    log: TiledLog,
    cursor: TileCursor,
    sink: Sink,
    *,
    get: Getter,
    verifiers: Sequence[Verifier],
    origin: str,
    defer_partial: int = 0,
    max_tiles: int | None = None,
    historical_checkpoint: bytes | None = None,
    backfill: bool = False,
) -> TilePass:
    """One pass over the tiled log `log`; see the module docstring for the order, the proof and the policy.

    `verifiers` are the log's keys (`checkpoint.static_log_verifier` for a static-ct-api log, or
    `ed25519_verifier`); `origin` is the checkpoint origin line the log must carry
    (`checkpoint.static_log_origin(submission_prefix)`), checked because a type-0x05 signature does not cover
    it. `defer_partial` is the number of passes a trailing partial data tile may be skipped (0: never).
    Refuses a smaller tree and a same-size tree with another root (`VerificationError`).

    `max_tiles`, when given, bounds the number of level-0 and data/entry tile requests this call may make to
    close the gap between `cursor` and the checkpoint. A tiled log serves no consistency proof for an
    intermediate size (unlike RFC 6962's `get-sth-consistency`, section 4.4), so this call either proves the
    whole gap against the checkpoint it is given or none of it - there is no partial, verified position to
    stop at and persist mid-gap. So the check runs before any tile request: if the gap would need more tile
    requests than `max_tiles` allows, this raises `TilewatchError` naming the estimate, having spent only the
    one checkpoint request (or none, with `historical_checkpoint`), and `cursor` is unconsumed.

    `historical_checkpoint`, when given, is used as the checkpoint for this pass instead of fetching
    `<prefix>/checkpoint` - a checkpoint the caller already holds, from an earlier pass of its own or from
    some other source it trusts enough to hand in (tlog-witness's `Monitor Retrieval Mechanism` serves only
    the *current* cosigned checkpoint, not a history, so where that history comes from is the caller's).
    This is what makes a bulk backfill against an already-large log affordable: stepping through a sequence
    of a log's own past checkpoints (sizes `s_1 < s_2 < ... < s_n`, each one real and signed) in several
    `max_tiles`-sized calls proves the same thing a single call against the current checkpoint would, in
    pieces a budget can afford, with no new cryptographic machinery - each call is exactly the frontier
    extension this module already does, just against an older target. Without such a history (the ordinary
    case for a log nobody has tailed from early on) a normal pass is one call, and `max_tiles` can only let
    the caller refuse it cleanly rather than spend the budget finding out the hard way.
    `backfill` is the way out of that.

    `backfill=True` (needs `max_tiles`, refuses `defer_partial`) starts a cold backfill from a cursor with
    nothing verified or delivered, or continues one (a cursor with `backfill` set continues whether or not the
    argument is passed). Each call makes at most `max_tiles` tile requests after the checkpoint, delivers what
    it authenticated, and returns a cursor to persist; call again with the same `historical_checkpoint` until
    `TilePass.withheld` is 0. A call that cannot afford one tile raises `TilewatchError`. A continuing call
    refuses a checkpoint whose size or root is not the one the backfill began from.
    """
    if defer_partial < 0:
        raise ValueError("defer_partial is not negative")
    if max_tiles is not None and max_tiles < 0:
        raise ValueError("max_tiles is not negative")
    if backfill or cursor.backfill:
        if max_tiles is None:
            raise ValueError("a backfill needs max_tiles, the size of each step")
        if defer_partial:
            raise ValueError("defer_partial does not apply to a backfill")
        if not cursor.backfill and (cursor.tree_size or cursor.delivered):
            raise TilewatchError(
                "a backfill starts from a cold cursor: nothing verified, nothing delivered"
            )
    text = (
        historical_checkpoint
        if historical_checkpoint is not None
        else await _first(log, "checkpoint", get)
    )
    verified, signatures = verify_checkpoint(text, tuple(verifiers))
    if verified.origin != origin:
        raise VerificationError(
            f"the checkpoint names the origin {verified.origin!r}, not {origin!r}"
        )
    if backfill or cursor.backfill:
        return await _backfill_pass(log, cursor, sink, get, verified, signatures, max_tiles or 0)
    old = cursor.tree
    size = verified.size
    if size < old.tree_size:
        raise VerificationError(
            f"the log signed a checkpoint of {size} entries after this monitor verified {old.tree_size}"
        )
    if size == old.tree_size and verified.root_hash != old.root_hash:
        raise VerificationError(
            f"two different roots for a tree of {size} entries: the log has forked"
        )
    if max_tiles is not None and size > old.tree_size:
        # cursor.delivered <= old.tree_size always, so starting there overcounts rather than undercounts.
        first_tile = cursor.delivered // FULL_WIDTH
        last_tile = (size - 1) // FULL_WIDTH
        tile_count = last_tile - first_tile + 1
        estimate = 2 * tile_count + 8  # level-0 + data/entry tiles, plus a margin for the edges
        if estimate > max_tiles:
            raise TilewatchError(
                f"advancing from {old.tree_size} to the checkpoint's {size} entries needs about {estimate} "
                f"tile requests, over the max_tiles budget of {max_tiles}; nothing was requested for the gap"
            )

    base = cursor.delivered // FULL_WIDTH * FULL_WIDTH
    leaf_hashes = list(cursor.pending)  # level-0 hashes of positions base .. old size
    tree = old
    if size > old.tree_size:
        new_hashes: list[bytes] = []
        edge: dict[tuple[int, int, int], bytes] = {}
        for index in range(old.tree_size // FULL_WIDTH, (size - 1) // FULL_WIDTH + 1):
            width = tiles.tile_width(size, 0, index)
            hashes = tiles.parse_hash_tile(await _hash_tile(log, 0, index, width, get), width)
            held = hashes[: old.tree_size - base] if index * FULL_WIDTH == base else []
            if held != list(cursor.pending[: len(held)]):
                raise VerificationError(
                    "the log's level-0 tile no longer holds the hashes proven earlier"
                )
            edge[(0, index, width)] = b"".join(hashes)
            new_hashes.extend(hashes[max(0, old.tree_size - index * FULL_WIDTH) :])
        tree = _extend(old, new_hashes)
        for level in range(1, 8):
            width = (size >> (8 * level)) % FULL_WIDTH
            if width:
                index = (size >> (8 * level)) // FULL_WIDTH
                edge[(level, index, width)] = await _hash_tile(log, level, index, width, get)

        def get_tile(level: int, index: int, width: int) -> bytes:
            return edge[(level, index, width)]

        if tree.root_hash != verified.root_hash:
            raise VerificationError(
                f"the tree of {old.tree_size} entries is not a prefix of the {size} the checkpoint "
                "signs: the new level-0 hashes do not extend the old frontier to its root"
            )
        if tiles.root_from_tiles(size, get_tile) != verified.root_hash:
            raise VerificationError("the edge tiles do not rebuild the root the checkpoint signs")
        leaf_hashes.extend(new_hashes)

    entries: list[TileEntry] = []
    delivered = cursor.delivered
    deferred_tile, deferred_passes = cursor.deferred_tile, cursor.deferred_passes
    if delivered < size:
        first, last = delivered // FULL_WIDTH, (size - 1) // FULL_WIDTH
        for index in range(first, last + 1):
            width = tiles.tile_width(size, 0, index)
            if width < FULL_WIDTH and index == last and defer_partial:
                if deferred_tile != index:
                    deferred_tile, deferred_passes = index, 0
                if deferred_passes < defer_partial:
                    deferred_passes += 1
                    break
            offset = index * FULL_WIDTH - base
            body = await tiles.fetch_tile(log, index, width, get=get, kind=log.entry_kind)
            entries.extend(_verified(log, body, index, leaf_hashes[offset : offset + width]))
            delivered = index * FULL_WIDTH + width
        else:
            deferred_tile, deferred_passes = None, 0
        entries = [entry for entry in entries if entry.index >= cursor.delivered]
    if entries:
        await sink(entries)
    new_base = delivered // FULL_WIDTH * FULL_WIDTH
    kept = tuple(leaf_hashes[new_base - base :])
    result = TileCursor(tree, delivered, kept, deferred_tile, deferred_passes)
    return TilePass(result, verified, signatures, len(entries), size - delivered)


async def _backfill_pass(
    log: TiledLog,
    cursor: TileCursor,
    sink: Sink,
    get: Getter,
    verified: Checkpoint,
    signatures: tuple[VerifiedSignature, ...],
    max_tiles: int,
) -> TilePass:
    """One step of a cold backfill; ``verified`` is already signature- and origin-checked."""
    size = verified.size
    if cursor.backfill and (size != cursor.tree_size or verified.root_hash != cursor.root_hash):
        raise TilewatchError(
            f"the backfill began at a tree of {cursor.tree_size} entries and the checkpoint now has {size}; "
            "pass the checkpoint it began from as historical_checkpoint"
        )
    if size == 0:
        return TilePass(TileCursor(), verified, signatures, 0, 0)
    cache: dict[tuple[int, int, int], bytes] = {}
    used = 0

    async def fetch(level: int, index: int, width: int) -> None:
        nonlocal used
        key = (level, index, width)
        if key not in cache:
            cache[key] = await _hash_tile(log, level, index, width, get)
            used += 1

    def get_tile(level: int, index: int, width: int) -> bytes:
        return cache[(level, index, width)]

    for level in range(1 + (size.bit_length() - 1) // 8):
        width = (size >> (8 * level)) % FULL_WIDTH
        if width:
            await fetch(level, (size >> (8 * level)) // FULL_WIDTH, width)
    if used > max_tiles:
        raise TilewatchError(
            f"the edge tiles of a tree of {size} entries are {used} requests, "
            f"over the max_tiles budget of {max_tiles}"
        )
    peaks = tileproof.peaks_from_tiles(size, get_tile)
    frontier = monitor.Cursor(size, peaks)
    if frontier.root_hash != verified.root_hash:
        raise VerificationError("the edge tiles do not rebuild the root the checkpoint signs")
    start = cursor.delivered
    entries: list[TileEntry] = []
    delivered = start
    for index in range(start // FULL_WIDTH, (size - 1) // FULL_WIDTH + 1):
        width = tiles.tile_width(size, 0, index)
        chain = [(0, index, width)]
        while chain[-1][2] == FULL_WIDTH:
            level = chain[-1][0] + 1
            parent = index >> (8 * level)
            chain.append((level, parent, tiles.tile_width(size, level, parent)))
        cost = 1 + sum(1 for key in chain if key not in cache)
        if used + cost > max_tiles:
            if delivered == start:
                raise TilewatchError(
                    f"one tile of a tree of {size} entries needs {cost} more requests with {used} used, "
                    f"over the max_tiles budget of {max_tiles}"
                )
            break
        for key in chain:
            await fetch(*key)
        hashes = tileproof.authenticate_tile(size, 0, index, get_tile, peaks=peaks)
        body = await tiles.fetch_tile(log, index, width, get=get, kind=log.entry_kind)
        used += 1
        entries.extend(_verified(log, body, index, hashes))
        delivered = index * FULL_WIDTH + width
        if width == FULL_WIDTH:
            del cache[(0, index, width)]
    entries = [entry for entry in entries if entry.index >= start]
    if entries:
        await sink(entries)
    if delivered < size:
        result = TileCursor(frontier, delivered, (), None, 0, True)
    else:
        tail = size % FULL_WIDTH
        pending = (
            tuple(tiles.parse_hash_tile(cache[(0, size // FULL_WIDTH, tail)], tail)) if tail else ()
        )
        result = TileCursor(frontier, size, pending)
    return TilePass(result, verified, signatures, len(entries), size - delivered)


def _verified(log: TiledLog, body: bytes, index: int, hashes: Sequence[bytes]) -> list[TileEntry]:
    """The entries of one data tile or entry bundle, each checked against its proven level-0 hash.

    `body` may be the full tile where a partial one was asked for; only the first `len(hashes)` entries are
    covered by the checkpoint, so only those are returned.
    """
    out: list[TileEntry] = []
    try:
        if log.entry_kind == "data":
            leaves = tiles.parse_data_tile(body)
            items: list[tuple[bytes, TileLeaf | None]] = [
                (leaf.merkle_tree_leaf, leaf) for leaf in leaves
            ]
        else:
            items = [(entry, None) for entry in tiles.parse_entry_bundle(body)]
    except TranscriptError as error:
        raise VerificationError(f"data tile {index} is malformed: {error}") from error
    if len(items) < len(hashes):
        raise VerificationError(
            f"data tile {index} has {len(items)} entries, {len(hashes)} are proven"
        )
    for position, ((leaf_input, leaf), expected) in enumerate(zip(items, hashes, strict=False)):
        if merkle.leaf_hash(leaf_input) != expected:
            raise VerificationError(
                f"entry {index * FULL_WIDTH + position} does not hash to the level-0 tile's hash"
            )
        out.append(TileEntry(index * FULL_WIDTH + position, leaf_input, leaf))
    return out
