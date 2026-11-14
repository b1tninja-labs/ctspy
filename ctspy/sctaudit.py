"""Auditing a static log's SCT by its ``leaf_index``: fetch the entry by index, compare, verify.

``c2sp:static-ct-api@09f3e51§SCT Extension`` says a static-ct-api log "MUST include a `leaf_index`
extension in the `extensions` field of `SignedCertificateTimestamp`", a big-endian 40-bit integer
"specifying the 0-based index of the included entry in the log", and that this "makes it possible for
auditors to verify inclusion of an SCT in the log by fetching the entry by index, rather than by hash".
This module is that auditor's half. It is sans-IO except :func:`audit_sct`, which fetches through
:func:`ctspy.tiles.fetch_tile` and so through the caller's transport.

**What the SCT signs.** RFC 6962 sec. 3.2's signed struct and sec. 3.4's ``MerkleTreeLeaf`` share their
fields (``ctspy.sct`` explains why), and ``c2sp:static-ct-api@09f3e51§Log entries`` says a data tile's
``timestamped_entry`` is "the ``TimestampedEntry`` sub-structure of a ``MerkleTreeLeaf``". So the entry the
SCT signature covers is the tile leaf's own ``timestamped_entry`` bytes, extensions included, and
:attr:`ctspy.tiles.TileLeaf.merkle_tree_leaf` is exactly the leaf ``ctspy.sct.verify`` wants. Nothing is
re-encoded: the signature is checked over the bytes the log served.

**The answer's shape** is ``ctspy.sct.EmbeddedResult``'s: :attr:`SctAudit.verified` is ``True`` (the entry
is at the index, timestamp and extensions agree, the signature verifies under a pinned key), ``False`` (the
SCT is refuted: no ``leaf_index``, the index is outside the tile or tree, the entry's timestamp,
or extensions differ, or the signature does not verify) or ``None`` (not decidable
here: the log is not pinned, or the SCT declares an algorithm ``ctspy.sct`` does not verify). ``None`` is
never success and never failure. An SCT with no ``leaf_index`` is ``False`` because the log broke a MUST;
:func:`find_leaf_index` reports that alone, as a :class:`LeafIndexFinding` whose ``present`` is false,
so a caller with no tile can still flag it.

Without a pinned key the entry cannot be compared beyond timestamp, extensions and index: an SCT holds
no copy of the certificate. A caller holding the certificate compares it with the returned
``SctAudit.entry`` itself.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from . import sct as sctmod
from .ecdsa import EcdsaKey
from .entry import MerkleTreeLeaf
from .errors import VerificationError
from .sct import SignedCertificateTimestamp
from .tiles import (
    FULL_WIDTH,
    Getter,
    TiledLog,
    TileLeaf,
    fetch_tile,
    leaf_index_of,
    parse_data_tile,
    tile_width,
)
from .transcript import TranscriptError

__all__ = [
    "LeafIndexFinding",
    "SctAudit",
    "audit_leaf",
    "audit_sct",
    "audit_tile",
    "find_leaf_index",
    "locate",
]

# RFC 5246 section 7.4.1.4.1: sha256(4) with ecdsa(3), the only pair ctspy.sct verifies.
_SUPPORTED_ALGORITHM = (0x04, 0x03)


@dataclass(frozen=True, slots=True)
class LeafIndexFinding:
    """Whether a static log's SCT carries the ``leaf_index`` it MUST, and what it says.

    ``present`` is the flag: false means the SCT breaks the MUST (no extension, or an extensions field
    that does not parse as ``CtExtensions`` with one 40-bit ``leaf_index``), and ``leaf_index`` is then
    ``None`` and ``reason`` says which. There is no ``None``-that-means-fine: check ``present``.
    """

    sct: SignedCertificateTimestamp
    leaf_index: int | None
    reason: str

    @property
    def present(self) -> bool:
        return self.leaf_index is not None


def find_leaf_index(sct: SignedCertificateTimestamp) -> LeafIndexFinding:
    """Read the ``leaf_index`` out of ``sct.extensions``, or flag its absence (a typed result, never raises)."""
    try:
        index = leaf_index_of(sct.extensions)
    except TranscriptError as error:
        return LeafIndexFinding(sct, None, f"extensions are not a valid CtExtensions: {error}")
    if index is None:
        return LeafIndexFinding(
            sct,
            None,
            "a static-ct-api log MUST include a leaf_index extension, and this SCT has none",
        )
    return LeafIndexFinding(sct, index, "leaf_index present")


def locate(index: int) -> tuple[int, int]:
    """``(data tile index, position in the tile)`` of entry ``index``: 256 entries to a tile."""
    if index < 0:
        raise ValueError(f"a leaf index is not negative, not {index}")
    return divmod(index, FULL_WIDTH)


@dataclass(frozen=True, slots=True)
class SctAudit:
    """The verdict on one SCT: ``verified`` is ``True``, ``False`` or ``None`` as the module docstring says.

    ``leaf_index`` is the SCT's (``None`` if it has none) and ``entry`` the tile leaf found there, when one
    was found. ``reason`` always says why, including on ``True``.
    """

    sct: SignedCertificateTimestamp
    leaf_index: int | None
    verified: bool | None
    reason: str
    entry: TileLeaf | None = None


def audit_leaf(
    sct: SignedCertificateTimestamp,
    leaf: TileLeaf,
    log_keys: Mapping[bytes, EcdsaKey] | None = None,
) -> SctAudit:
    """Compare ``sct`` with ``leaf``, the entry found at the SCT's index, and verify the signature if pinned.

    ``log_keys`` maps a log id to its pinned key, as ``ctspy.sct.verify_embedded`` takes it. In order: the
    timestamp and the extensions (byte for byte, so the entry's ``leaf_index`` too) must equal the SCT's
    (each a ``False`` on difference); then an unpinned log id or an unsupported algorithm is ``None``; then
    ``ctspy.sct.verify`` over ``leaf.merkle_tree_leaf``, ``True`` or ``False`` with its reason.
    """
    finding = find_leaf_index(sct)
    if finding.leaf_index is None:
        return SctAudit(sct, None, False, finding.reason, leaf)
    index = finding.leaf_index
    stored = leaf.timestamped_entry
    if stored.timestamp != sct.timestamp:
        return SctAudit(
            sct,
            index,
            False,
            f"SCT timestamp {sct.timestamp} but the entry at index {index} has {stored.timestamp}",
            leaf,
        )
    if stored.extensions != sct.extensions:
        return SctAudit(
            sct, index, False, f"the entry at index {index} has different extensions", leaf
        )
    key = None if log_keys is None else log_keys.get(sct.log_id)
    if key is None:
        return SctAudit(
            sct,
            index,
            None,
            f"log {sct.log_id.hex()} is not pinned: timestamp, extensions and index agree, "
            "the signature is unchecked",
            leaf,
        )
    if (sct.hash_algorithm, sct.signature_algorithm) != _SUPPORTED_ALGORITHM:
        return SctAudit(sct, index, None, "the SCT declares an unsupported algorithm", leaf)
    try:
        sctmod.verify(sct, MerkleTreeLeaf.parse(leaf.merkle_tree_leaf), key)
    except VerificationError as error:
        return SctAudit(sct, index, False, str(error), leaf)
    return SctAudit(sct, index, True, f"entry {index} matches and the signature verifies", leaf)


def audit_tile(
    sct: SignedCertificateTimestamp,
    data_tile: bytes,
    log_keys: Mapping[bytes, EcdsaKey] | None = None,
) -> SctAudit:
    """Audit ``sct`` against ``data_tile``, the bytes of data tile ``index // 256`` (the caller's fetch).

    The tile is parsed with :func:`ctspy.tiles.parse_data_tile` (a malformed tile raises
    ``TranscriptError``: that is a bad log answer, not a verdict on the SCT). A position the tile does not
    reach is ``False``. Handing over the wrong tile surfaces as a ``False`` too, because the entry found
    is another submission (a different timestamp or extensions). Tying the tile to a checkpoint is
    :func:`ctspy.tiles.verify_data_tile`'s and the caller's.
    """
    finding = find_leaf_index(sct)
    if finding.leaf_index is None:
        return SctAudit(sct, None, False, finding.reason)
    _, position = locate(finding.leaf_index)
    leaves = parse_data_tile(data_tile)
    if position >= len(leaves):
        return SctAudit(
            sct,
            finding.leaf_index,
            False,
            f"index {finding.leaf_index} is position {position} of its tile, which holds {len(leaves)}",
        )
    return audit_leaf(sct, leaves[position], log_keys)


async def audit_sct(
    log: TiledLog,
    sct: SignedCertificateTimestamp,
    *,
    get: Getter,
    tree_size: int,
    log_keys: Mapping[bytes, EcdsaKey] | None = None,
) -> SctAudit:
    """Fetch the data tile holding the SCT's entry through ``get`` and :func:`audit_tile` it.

    ``tree_size`` is from a checkpoint the caller has verified: it fixes the tile's width, and "Clients
    MUST NOT fetch arbitrary partial tiles without verifying a checkpoint with a size that requires
    their existence" (``ctspy.tiles.fetch_tile``). An SCT with no ``leaf_index`` is ``False`` without any
    fetch, and an index at or past ``tree_size`` is ``False`` too (the entry is not in this tree).
    Transport failures (``TileNotFoundError``, ``TranscriptError`` from a tile no prefix served well) are
    raised, since they say nothing about the SCT. Only static-ct-api logs have data tiles; any other
    ``TiledLog`` makes ``fetch_tile`` raise ``ValueError``.
    """
    finding = find_leaf_index(sct)
    if finding.leaf_index is None:
        return SctAudit(sct, None, False, finding.reason)
    if finding.leaf_index >= tree_size:
        return SctAudit(
            sct,
            finding.leaf_index,
            False,
            f"index {finding.leaf_index} is not in a tree of {tree_size} entries",
        )
    tile_index, _ = locate(finding.leaf_index)
    width = tile_width(tree_size, 0, tile_index)
    tile = await fetch_tile(log, tile_index, width, get=get, kind="data")
    return audit_tile(sct, tile, log_keys)
