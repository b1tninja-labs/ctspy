"""A v1 log monitor: RFC 6962 section 5.3, one step at a time, with a cursor that survives a restart.

RFC 9162 obsoletes RFC 6962 and describes a v2 monitor (section 8.2); no log in the list serves v2, so
this follows the deployed v1 interface: `get-sth` (section 4.3), `get-sth-consistency` (section 4.4) and
`get-entries` (section 4.6). It is sans-IO: the caller supplies `get(url)`, which returns a response body
or raises. `watch` performs one pass of section 5.3's loop - fetch and verify the STH, fetch the new
entries, confirm they hash to the signed root - and returns the cursor to persist. "Go to step 5" is the
caller's loop, and so is the sleep between passes.

Rate limiting, backoff and retry on a transport error are `get`'s job, the same as for `tiles.fetch_tile`: nothing here sleeps or retries, so a 429 or a timeout is `get`'s to absorb before returning or re-raising.

**The cursor is the compact frontier, not the log.** Section 5.3 step 8 lets a monitor either keep every
entry and recompute the tree or keep nothing and check a consistency proof. The frontier - the roots of the
perfect subtrees that make up the tree, one per set bit of its size - is enough to extend the tree by new
leaves and recompute its root exactly, so this monitor does step 8.1 (the new entries generate the tree
whose hash the STH signs) while storing 32 bytes per set bit of the tree size.

**Nothing reaches the sink before it is proven.** Entries are hashed into the frontier first, and are handed
to the sink only after the resulting root matches the signed head, or, with `max_entries`, after the log's
own consistency proof ties that intermediate root to the signed head. A sink therefore never sees an entry
the log has not committed to, and a failed pass leaves the caller's stored cursor where it was.

`max_entries` relies on deployed behaviour, not on the specification: section 4.4 says both sizes "must be
from existing v1 STHs", and an intermediate size is not one. The logs measured in `docs/interop.md` serve such
proofs (the `production-tree.json` fixture was captured that way), and without `max_entries` the monitor only
ever compares against a signed head, which is the reading the text supports.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from . import merkle
from .ecdsa import EcdsaKey
from .errors import CtspyError, VerificationError
from .sth import SignedTreeHeadV1
from .sth import verify as verify_sth
from .transcript import TranscriptError

__all__ = [
    "Cursor",
    "Entry",
    "Getter",
    "MonitorError",
    "Pass",
    "Sink",
    "watch",
]

Getter = Callable[[str], Awaitable[bytes]]
"""`get(url)`: return the response body for a successful GET, or raise."""


class MonitorError(CtspyError, ValueError):
    """A log response that is not what section 4 defines, or a cursor that does not describe a tree."""


@dataclass(frozen=True, slots=True)
class Entry:
    """One log entry as served: `leaf_input` is hashed into the tree as opaque bytes (section 4.6).

    Section 4.6 forbids a v1 client to treat an unrecognised `MerkleLeafType` or `LogEntryType` as an
    error, so the monitor does not parse leaves; `entry.MerkleTreeLeaf.parse` and
    `entry.parse_extra_data` are the sink's to call.
    """

    index: int
    leaf_input: bytes
    extra_data: bytes


Sink = Callable[[Sequence[Entry]], Awaitable[None]]
"""`sink(entries)`: receives each verified batch in index order before `watch` returns."""

_EMPTY_ROOT = hashlib.sha256(b"").digest()


@dataclass(frozen=True, slots=True)
class Cursor:
    """A tree of `tree_size` leaves, held as its frontier: the perfect-subtree roots, largest first."""

    tree_size: int = 0
    frontier: tuple[bytes, ...] = ()

    def __post_init__(self) -> None:
        if self.tree_size < 0:
            raise MonitorError("a tree size is not negative")
        if len(self.frontier) != self.tree_size.bit_count():
            raise MonitorError(
                f"a tree of {self.tree_size} leaves has {self.tree_size.bit_count()} frontier nodes, "
                f"not {len(self.frontier)}"
            )
        if any(len(node) != merkle.HASH_SIZE for node in self.frontier):
            raise MonitorError("every frontier node is a 32-byte hash")

    @property
    def root_hash(self) -> bytes:
        """The Merkle Tree Hash of the tree (RFC 9162 section 2.1.1): the frontier folded right to left."""
        if not self.frontier:
            return _EMPTY_ROOT
        root = self.frontier[-1]
        for node in reversed(self.frontier[:-1]):
            root = merkle.node_hash(node, root)
        return root

    def extended(self, leaf_inputs: Sequence[bytes]) -> Cursor:
        """The cursor after appending `leaf_inputs`, each hashed as a leaf."""
        stack = list(self.frontier)
        size = self.tree_size
        for leaf_input in leaf_inputs:
            node = merkle.leaf_hash(leaf_input)
            carry = size
            while carry & 1:
                node = merkle.node_hash(stack.pop(), node)
                carry >>= 1
            stack.append(node)
            size += 1
        return Cursor(size, tuple(stack))

    def to_json(self) -> str:
        """The durable form: the size, the frontier and the root, so a corrupted file is caught on load."""
        return json.dumps(
            {
                "tree_size": self.tree_size,
                "frontier": [base64.b64encode(node).decode("ascii") for node in self.frontier],
                "root_hash": base64.b64encode(self.root_hash).decode("ascii"),
            }
        )

    @classmethod
    def from_json(cls, text: str) -> Cursor:
        """Read `to_json`'s output, refusing a frontier whose fold is not the stored root.

        The fold does not depend on the size, so a stored size altered to another with the same number of set
        bits loads; the next `watch` pass then appends at the wrong positions and its root misses the signed
        head, which raises. A cursor is the caller's record, not something this check can authenticate.
        """
        try:
            data = json.loads(text)
            size = data["tree_size"]
            frontier = tuple(base64.b64decode(node, validate=True) for node in data["frontier"])
            stored_root = base64.b64decode(data["root_hash"], validate=True)
        except (ValueError, KeyError, TypeError, binascii.Error, RecursionError) as error:
            raise MonitorError(f"not a stored cursor: {error}") from error
        if isinstance(size, bool) or not isinstance(size, int):
            raise MonitorError("the stored tree_size is not an integer")
        cursor = cls(size, frontier)
        if cursor.root_hash != stored_root:
            raise MonitorError("the stored frontier does not fold to the stored root")
        return cursor


@dataclass(frozen=True, slots=True)
class Pass:
    """The result of one `watch` pass: the cursor to persist, the head it was checked against, and how far it moved."""

    cursor: Cursor
    sth: SignedTreeHeadV1
    delivered: int


def _json(body: bytes, what: str) -> dict[str, object]:
    try:
        value = json.loads(body)
    except (
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as error:  # nesting too deep is not JSON either
        raise MonitorError(f"the {what} response is not JSON") from error
    if not isinstance(value, dict):
        raise MonitorError(f"the {what} response is not a JSON object")
    return value


def _b64(value: object, what: str) -> bytes:
    if not isinstance(value, str):
        raise MonitorError(f"{what} is not a base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as error:
        raise MonitorError(f"{what} is not valid base64") from error


async def _entries(
    get: Getter, base: str, start: int, stop: int, page: int
) -> list[tuple[bytes, bytes]]:
    """Entries `start` to `stop - 1`, paged, accepting the short answers section 4.6 permits."""
    out: list[tuple[bytes, bytes]] = []
    while start + len(out) < stop:
        first = start + len(out)
        last = min(stop, first + page) - 1
        answer = _json(
            await get(f"{base}/ct/v1/get-entries?start={first}&end={last}"), "get-entries"
        )
        served = answer.get("entries")
        if not isinstance(served, list):
            raise MonitorError("the get-entries response has no entries array")
        if not served:
            raise MonitorError(
                f"get-entries for {first}-{last} returned nothing; section 5.3 step 7 calls a lasting "
                "absence misbehaviour, so this pass stops rather than skipping"
            )
        if len(served) > last - first + 1:
            raise MonitorError(
                f"get-entries returned {len(served)} entries for {last - first + 1} asked"
            )
        for item in served:
            if not isinstance(item, dict):
                raise MonitorError("a get-entries entry is not an object")
            out.append(
                (
                    _b64(item.get("leaf_input"), "leaf_input"),
                    _b64(item.get("extra_data"), "extra_data"),
                )
            )
    return out


async def watch(
    log: str,
    cursor: Cursor,
    sink: Sink,
    *,
    get: Getter,
    log_key: EcdsaKey,
    max_entries: int | None = None,
    page: int = 1000,
) -> Pass:
    """One pass of the RFC 6962 section 5.3 monitor loop over the v1 log at URL prefix `log` (RFC 9162 section 8.2 is v2).

    Fetches `get-sth` and verifies it under `log_key`; refuses a head smaller than `cursor` and a head of the
    same size with a different root (`VerificationError`); fetches the entries after `cursor`, at most `page`
    per request and as many per answer as the log chooses to return; and confirms them. Without
    `max_entries` every entry up to the head is fetched and the extended frontier must fold to the signed
    root. With it, at most `max_entries` are fetched and the log's `get-sth-consistency` proof from that size
    to the head must verify against the computed root (deployed behaviour; see the module docstring).
    Verified entries go to `sink` in index order; the returned `Pass.cursor` is what to persist.
    """
    if max_entries is not None and max_entries < 1:
        raise ValueError("max_entries, when given, is at least 1")
    if page < 1:
        raise ValueError("page is at least 1")
    base = log.rstrip("/")
    try:
        sth = SignedTreeHeadV1.from_v1_json(_json(await get(f"{base}/ct/v1/get-sth"), "get-sth"))
    except TranscriptError as error:
        raise MonitorError(f"the get-sth response is malformed: {error}") from error
    verify_sth(sth, log_key)
    if sth.tree_size < cursor.tree_size:
        raise VerificationError(
            f"the log signed a head of {sth.tree_size} entries after this monitor verified {cursor.tree_size}"
        )
    if sth.tree_size == cursor.tree_size:
        if sth.root_hash != cursor.root_hash:
            raise VerificationError(
                f"two different roots for a tree of {sth.tree_size} entries: the log has forked"
            )
        return Pass(cursor, sth, 0)
    target = (
        sth.tree_size if max_entries is None else min(sth.tree_size, cursor.tree_size + max_entries)
    )
    served = await _entries(get, base, cursor.tree_size, target, page)
    advanced = cursor.extended([leaf for leaf, _ in served])
    if target == sth.tree_size:
        if advanced.root_hash != sth.root_hash:
            raise VerificationError(
                f"entries {cursor.tree_size} to {target - 1} do not hash to the root the log signed"
            )
    else:
        answer = _json(
            await get(f"{base}/ct/v1/get-sth-consistency?first={target}&second={sth.tree_size}"),
            "get-sth-consistency",
        )
        nodes = answer.get("consistency")
        if not isinstance(nodes, list):
            raise MonitorError("the get-sth-consistency response has no consistency array")
        proof = [_b64(node, "a consistency node") for node in nodes]
        if not merkle.verify_consistency(
            target, sth.tree_size, proof, advanced.root_hash, sth.root_hash
        ):
            raise VerificationError(
                f"the log's consistency proof does not tie the tree of the first {target} entries to its head"
            )
    entries = [
        Entry(cursor.tree_size + offset, leaf, extra) for offset, (leaf, extra) in enumerate(served)
    ]
    await sink(entries)
    return Pass(advanced, sth, len(entries))
