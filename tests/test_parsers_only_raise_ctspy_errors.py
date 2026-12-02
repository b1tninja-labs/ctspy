"""Every parser entry point, fed hostile bytes, raises a `CtspyError` or returns: nothing else escapes, nothing hangs.

`errors.py` promises that one `except CtspyError` catches whatever the package rejects, and a consumer such as
certledger relies on it when it parses what a log or a server sent. This file checks the promise by input rather
than by reading code: for each entry point below, a seeded generator makes random bytes and mutations of **real**
captured inputs (a live certificate and its issuer, an SCT, a leaf, a signed note, a vkey, an SPKI, a stored cursor;
a few tile bodies are built here and marked INVENTED) with bit flips, byte overwrites, truncations, insertions and
deletions, and any exception that is not a `CtspyError` fails the test, as does a call that takes over a second.

The first run of this idea (about 96,000 inputs over 32 entry points) found one class that escaped,
`loglist.LogListFormatError`, which was a bare `ValueError`; it is fixed and
`test_public_api.py::test_every_exception_class_defined_in_this_package_is_a_ctspyerror` guards the class list.
The count here is small so the suite stays fast; the seed is fixed so a failure reproduces.

The second pass (2026-12) widened the net to the readers added since, and to four shapes of input the first pass
could not make: JSON documents (a parsed value with one field replaced by a wrong type, a huge or negative integer,
a non-base64 string, a nested container), argument ranges (an integer or length outside what a field holds), deeply
nested JSON (200,000 levels, which once escaped as a bare `RecursionError`), and the async functions, driven through a
hostile `get`/`post`. For those, the caller's own exception is the one thing allowed out unchanged: a
`ConnectionResetError` raised by the transport is the caller's to handle, so it must arrive as the same object, not
wrapped in a `CtspyError`. Every byte of log data built here is INVENTED (or SYNTHETIC: a key generated here and a
signature made with it); real data is the captured certificates, SCTs, leaves, STH and `extra_data` named above.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import dataclasses
import gzip
import hashlib
import itertools
import json
import pathlib
import random
import re
import struct
import time
from collections.abc import Awaitable, Callable, Iterable
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sigwire.verify.errors import Unsupported

from ctspy import (
    anchors,
    certscan,
    checkpoint,
    client,
    ecdsa,
    entry,
    issuers,
    loglist,
    merkle,
    monitor,
    sct,
    sctaudit,
    sth,
    tiles,
    tilewatch,
    transcript,
)
from ctspy.errors import CtspyError

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
LIVE = json.loads((FIXTURES / "live-sct-signatures.json").read_text("utf-8"))["cases"][0]
TREE = json.loads((FIXTURES / "production-tree.json").read_text("utf-8"))
CERT = base64.b64decode(LIVE["certificate"])
ISSUER = base64.b64decode(LIVE["issuer_certificate"])
SCT = base64.b64decode(LIVE["sct"])
SPKI = base64.b64decode(LIVE["log_key"])
LEAF = base64.b64decode(TREE["leaf_inputs"][0])
PARSED_LEAF = entry.MerkleTreeLeaf.parse(LEAF)
NOTE = (
    b"example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n\n"
    + "— example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n".encode()
)
VKEY = "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k"
CURSOR = monitor.Cursor().extended([b"a", b"b", b"c"]).to_json()
SIGNATURE_DER = bytes.fromhex("3045022100" + "11" * 32 + "0220" + "22" * 32)
PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    + base64.b64encode(SPKI).decode()
    + "\n-----END PUBLIC KEY-----\n"
)
CASES_PER_ENTRY_POINT = 250
# Entry points whose call is dear (public-key verification) get fewer inputs; the count is per entry point.
CASES: dict[str, int] = {
    "sct.verify_embedded[certificate]": 120,
    "sct.verify_embedded[issuer]": 120,
    "checkpoint.verify_static_log_checkpoint": 120,
    "checkpoint.verify_subtree_cosignature[signature]": 60,
    "checkpoint.verify_note[ml-dsa-44 cosigner]": 60,
    "sctaudit.audit_tile[sct]": 150,
}

# ---- real data added by the second pass (the first block above is the first pass's) -----------------
ARGON = json.loads((FIXTURES / "argon2026h2-sth.json").read_text("utf-8"))
ARGON_BODY: dict[str, Any] = ARGON["responses"][0]
ARGON_SPKI = base64.b64decode(ARGON["key"])
ARGON_KEY = ecdsa.EcdsaKey.from_spki(ARGON_SPKI)
LIVE_KEY = ecdsa.EcdsaKey.from_spki(SPKI)
PREFIX = "https://invented.example/argon/"
ORIGIN = checkpoint.static_log_origin(PREFIX)
# A type-0x05 note around a real STH signature, with the origin line the prefix gives: it verifies.
STATIC_NOTE = checkpoint.from_sth(
    sth.SignedTreeHeadV1.from_v1_json(ARGON_BODY), ORIGIN, ARGON_KEY.log_id
)
EXTRA_DATA = json.loads((FIXTURES / "extra-data-layout.json").read_text("utf-8"))["entries"]
X509_EXTRA = next(item for item in EXTRA_DATA if item["kind"] == "x509")
PRECERT_EXTRA = next(item for item in EXTRA_DATA if item["kind"] == "precert")
SCT_OBJECT = sct.parse(SCT)
MULTI_NOTE = NOTE + (NOTE.rstrip(b"\n").rsplit(b"\n", 1)[1] + b"\n") * 19
VERIFIER = checkpoint.parse_vkey(VKEY)
# INVENTED: a cosigner key of the right length with no private half, and a modulus with no factorisation known.
MLDSA_VERIFIER = checkpoint.mldsa44_cosigner_verifier(
    "invented.example/cosigner", (bytes(range(256)) * 6)[:1312]
)
RSA_MODULUS = (1 << 2047) | 0x1234567890ABCDEF1234567890ABCDEF | 1


# ---- SYNTHETIC static-log data for sctaudit and the tile verifiers: a key made here signs over bytes built here
AUDIT_KEY = ec.derive_private_key(0x5EED, ec.SECP256R1())
AUDIT_ECKEY = ecdsa.EcdsaKey.from_spki(
    AUDIT_KEY.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
)
AUDIT_KEYS = {AUDIT_ECKEY.log_id: AUDIT_ECKEY}
BASE_TIME = 1_700_000_000_000


def _timestamped(n: int, extensions: bytes) -> bytes:
    """A `TimestampedEntry` for entry `n`: x509 for even `n`, precert for odd."""
    cert = bytes([0x30, 0x03, 0x02, 0x01, n % 256])
    if n % 2:
        signed = struct.pack(">H", 1) + hashlib.sha256(b"issuer key").digest()
        signed += struct.pack(">I", len(cert))[1:] + cert
    else:
        signed = struct.pack(">H", 0) + struct.pack(">I", len(cert))[1:] + cert
    return (
        struct.pack(">Q", BASE_TIME + n) + signed + struct.pack(">H", len(extensions)) + extensions
    )


def _tile_leaf(n: int) -> bytes:
    index = n.to_bytes(5, "big")
    out = _timestamped(n, b"\x00" + struct.pack(">H", len(index)) + index)
    if n % 2:
        out += struct.pack(">I", 9)[1:] + b"precert-" + bytes([n])
    return out + struct.pack(">H", 32) + hashlib.sha256(b"issuer 0").digest()


AUDIT_TILE = b"".join(_tile_leaf(n) for n in range(4))
AUDIT_HASHES = b"".join(
    hashlib.sha256(
        b"\x00\x00\x00" + _timestamped(n, b"\x00\x00\x05" + n.to_bytes(5, "big"))
    ).digest()
    for n in range(4)
)
_EXT3 = b"\x00\x00\x05" + (3).to_bytes(5, "big")
_SIGNATURE3 = AUDIT_KEY.sign(b"\x00\x00" + _timestamped(3, _EXT3), ec.ECDSA(hashes.SHA256()))
AUDIT_SCT_WIRE = (
    b"\x00"
    + AUDIT_ECKEY.log_id
    + struct.pack(">Q", BASE_TIME + 3)
    + struct.pack(">H", len(_EXT3))
    + _EXT3
    + b"\x04\x03"
    + struct.pack(">H", len(_SIGNATURE3))
    + _SIGNATURE3
)
AUDIT_SCT = sct.parse(AUDIT_SCT_WIRE)
BUNDLE_ENTRIES = [b"invented entry %d" % n for n in range(4)]
BUNDLE = b"".join(struct.pack(">H", len(item)) + item for item in BUNDLE_ENTRIES)
BUNDLE_HASHES = b"".join(hashlib.sha256(b"\x00" + item).digest() for item in BUNDLE_ENTRIES)
TILE_CURSOR = tilewatch.TileCursor(
    monitor.Cursor().extended([b"a", b"b", b"c"]),
    3,
    tuple(merkle.leaf_hash(item) for item in (b"a", b"b", b"c")),
).to_json()
SUBTREE_SIGNATURE = bytes(2420)
TRANSITEM = (
    struct.pack(">H", sth.SIGNED_TREE_HEAD_V2)
    + b"\x04abcd"
    + struct.pack(">QQ", 1, 2)
    + b"\x20"
    + bytes(32)
    + struct.pack(">H", 6)
    + b"\x00\x01\x00\x02ab"
    + struct.pack(">H", 4)
    + b"sign"
)
GZIPPED = gzip.compress(b"hello" * 50)
# Seeds that reach a branch random mutation of the others almost never does.
STATIC_NOTE_OTHER_ORIGIN = STATIC_NOTE.replace(ORIGIN.encode(), b"other.example/log", 1)
AUDIT_TILE_TWO_ENTRIES = b"".join(_tile_leaf(n) for n in range(2))
TRANSITEM_LONG_ROOT = TRANSITEM.replace(b"\x20" + bytes(32), b"\x21" + bytes(33), 1)
DESCENDING_EXTENSIONS = struct.pack(">H", 8) + b"\x00\x02\x00\x00" + b"\x00\x01\x00\x00"


def _hash_blob(blob: bytes, width: int) -> bytes:
    """A tile body for `get_tile`: the fuzzed bytes, cut or padded to the width asked when their parity says so."""
    size = width * 32
    return (blob + bytes(size))[:size] if len(blob) % 2 == 0 else blob


def _find_leaf_index_never_raises(extensions: bytes) -> object:
    try:
        return sctaudit.find_leaf_index(dataclasses.replace(SCT_OBJECT, extensions=extensions))
    except CtspyError as error:  # documented: "a typed result, never raises"
        raise AssertionError(f"find_leaf_index raised {error!r}") from error


# name -> (callable taking one bytes or str argument, seed inputs)
BYTES: dict[str, tuple[Callable[[bytes], object], list[bytes]]] = {
    "certscan.split_certificate": (certscan.split_certificate, [CERT, ISSUER]),
    "certscan.embedded_sct_list": (certscan.embedded_sct_list, [CERT]),
    "certscan.tbs_without_sct": (certscan.tbs_without_sct, [CERT]),
    "certscan.precert_tbs": (certscan.precert_tbs, [CERT]),
    "certscan.subject_public_key_info": (certscan.subject_public_key_info, [CERT, ISSUER]),
    "certscan.extended_key_usage": (certscan.extended_key_usage, [CERT, ISSUER]),
    "certscan.issuer_name": (certscan.issuer_name, [CERT]),
    "certscan.subject_name": (certscan.subject_name, [CERT]),
    "sct.parse": (sct.parse, [SCT]),
    "sct.parse_list": (sct.parse_list, [b"\x00\x2a\x00\x28" + SCT[:40]]),
    "sth.parse_sth_transitem": (sth.parse_sth_transitem, [bytes(40)]),
    "entry.MerkleTreeLeaf.parse": (entry.MerkleTreeLeaf.parse, [LEAF]),
    "entry.parse_extra_data": (
        lambda data: entry.parse_extra_data(PARSED_LEAF, data),
        [bytes.fromhex("000003000001000000"), b"\x00\x00\x00"],
    ),
    "checkpoint.parse_note": (checkpoint.parse_note, [NOTE]),
    "checkpoint.parse_checkpoint": (checkpoint.parse_checkpoint, [NOTE.split(b"\n\n")[0] + b"\n"]),
    "checkpoint.verify_checkpoint": (
        lambda data: checkpoint.verify_checkpoint(data, [checkpoint.parse_vkey(VKEY)]),
        [NOTE],
    ),
    "ecdsa.parse_der_signature": (ecdsa.parse_der_signature, [SIGNATURE_DER]),
    "ecdsa.EcdsaKey.from_spki": (ecdsa.EcdsaKey.from_spki, [SPKI]),
    "loglist.rsa_public_from_spki": (loglist.rsa_public_from_spki, [SPKI]),
    # INVENTED tile bodies: no real tile is checked in.
    "tiles.parse_hash_tile": (
        lambda data: tiles.parse_hash_tile(data, len(data) // 32 or 1),
        [bytes(64)],
    ),
    "tiles.parse_data_tile": (tiles.parse_data_tile, [bytes(3), bytes(20)]),
    "tiles.parse_entry_bundle": (tiles.parse_entry_bundle, [b"\x00\x02ab\x00\x01c"]),
    "tiles.decode_body": (
        lambda data: tiles.decode_body(data, "gzip"),
        [gzip.compress(b"hello" * 50)],
    ),
    "tiles.leaf_index_of": (tiles.leaf_index_of, [b"\x00\x00\x05" + bytes(5)]),
    # ---- second pass: the readers added, or never covered, since 2026-11-15 ----
    "anchors.parse_anchor_list": (
        anchors.parse_anchor_list,
        [json.dumps({"certificates": [LIVE["certificate"]], "max_chain_length": 3}).encode()],
    ),
    "certscan.is_precertificate": (certscan.is_precertificate, [CERT, ISSUER]),
    "certscan.tbs_without_extension": (
        lambda data: certscan.tbs_without_extension(data, "1.3.6.1.4.1.11129.2.4.2"),
        [CERT],
    ),
    "sct.parse_list[real list]": (
        sct.parse_list,
        [struct.pack(">HH", len(SCT) + 2, len(SCT)) + SCT],
    ),
    "sct.verify[sct]": (
        lambda data: sct.verify(sct.parse(data), PARSED_LEAF, LIVE_KEY),
        [SCT, SCT[:43] + b"\x05\x03" + SCT[45:]],
    ),
    "sct.verify_embedded[certificate]": (
        lambda data: sct.verify_embedded([data, ISSUER], {LIVE_KEY.log_id: LIVE_KEY}),
        [CERT],
    ),
    "sct.verify_embedded[issuer]": (
        lambda data: sct.verify_embedded([CERT, data], {LIVE_KEY.log_id: LIVE_KEY}),
        [ISSUER],
    ),
    "client.submitted_leaf[certificate]": (
        lambda data: client.submitted_leaf([data, ISSUER], SCT_OBJECT),
        [CERT],
    ),
    "client.submitted_leaf[sct]": (
        lambda data: client.submitted_leaf([CERT, ISSUER], sct.parse(data)),
        [SCT],
    ),
    "ecdsa.verify_sha256[signature]": (
        lambda data: ecdsa.verify_sha256(LIVE_KEY, b"message", data),
        [SIGNATURE_DER],
    ),
    "ecdsa.verify_sha256[message]": (
        lambda data: ecdsa.verify_sha256(LIVE_KEY, data, SIGNATURE_DER),
        [b"message"],
    ),
    "loglist.verify_pkcs1_sha256[signature]": (
        lambda data: loglist.verify_pkcs1_sha256(b"message", data, RSA_MODULUS, 65537),
        [bytes(256), b"\x00\x01" + b"\xff" * 253 + b"\x00"],
    ),
    "loglist.fingerprint[der]": (loglist.fingerprint, [SPKI]),
    "entry.TimestampedEntry.parse": (
        lambda data: entry.TimestampedEntry.parse(transcript.Reader(data, what="entry")),
        [LEAF[2:]],
    ),
    "entry.parse_extra_data[x509 real]": (
        lambda data: entry.parse_extra_data(
            entry.MerkleTreeLeaf.parse(base64.b64decode(X509_EXTRA["leaf_input"])), data
        ),
        [base64.b64decode(X509_EXTRA["extra_data"])],
    ),
    "entry.parse_extra_data[precert real]": (
        lambda data: entry.parse_extra_data(
            entry.MerkleTreeLeaf.parse(base64.b64decode(PRECERT_EXTRA["leaf_input"])), data
        ),
        [base64.b64decode(PRECERT_EXTRA["extra_data"])],
    ),
    "transcript.parse_extensions": (
        lambda data: transcript.parse_extensions(transcript.Reader(data, what="extensions")),
        [struct.pack(">H", 6) + b"\x00\x01\x00\x02ab", DESCENDING_EXTENSIONS],
    ),
    "sth.parse_sth_transitem[valid shape]": (
        sth.parse_sth_transitem,
        [TRANSITEM, TRANSITEM_LONG_ROOT],
    ),
    "checkpoint.parse_note[max_signatures=16]": (
        lambda data: checkpoint.parse_note(data, max_signatures=16),
        [MULTI_NOTE, NOTE],
    ),
    "checkpoint.verify_note": (lambda data: checkpoint.verify_note(data, [VERIFIER]), [NOTE]),
    "checkpoint.to_sth": (
        lambda data: checkpoint.to_sth(data, ORIGIN, ARGON_KEY.log_id),
        [STATIC_NOTE],
    ),
    "checkpoint.verify_static_log_checkpoint": (
        lambda data: checkpoint.verify_static_log_checkpoint(data, PREFIX, ARGON_SPKI),
        [STATIC_NOTE, STATIC_NOTE_OTHER_ORIGIN],
    ),
    "checkpoint.verify_subtree_cosignature[signature]": (
        lambda data: checkpoint.verify_subtree_cosignature(
            MLDSA_VERIFIER, ORIGIN, 0, 5, bytes(32), data
        ),
        [SUBTREE_SIGNATURE],
    ),
    "checkpoint.verify_note[ml-dsa-44 cosigner]": (
        lambda data: checkpoint.verify_note(data, [MLDSA_VERIFIER]),
        [
            b"o\n3\n"
            + base64.b64encode(bytes(32))
            + b"\n\n"
            + "— invented.example/cosigner ".encode()
            + base64.b64encode(
                MLDSA_VERIFIER.key_id.to_bytes(4, "big") + bytes(8) + SUBTREE_SIGNATURE
            )
            + b"\n"
        ],
    ),
    "issuers.issuer_path[bytes]": (issuers.issuer_path, [hashlib.sha256(ISSUER).digest()]),
    "tiles.verify_entry_bundle[body]": (
        lambda data: tiles.verify_entry_bundle(data, BUNDLE_HASHES),
        [BUNDLE],
    ),
    "tiles.verify_entry_bundle[hashes]": (
        lambda data: tiles.verify_entry_bundle(BUNDLE, data),
        [BUNDLE_HASHES],
    ),
    "tiles.verify_data_tile[body]": (
        lambda data: tiles.verify_data_tile(data, AUDIT_HASHES),
        [AUDIT_TILE],
    ),
    "tiles.verify_data_tile[hashes]": (
        lambda data: tiles.verify_data_tile(AUDIT_TILE, data),
        [AUDIT_HASHES],
    ),
    "tiles.root_from_tiles": (
        lambda data: tiles.root_from_tiles(300, lambda _l, _i, width: _hash_blob(data, width)),
        [bytes(range(256)) * 32],
    ),
    "tiles.check_full_tiles": (
        lambda data: tiles.check_full_tiles(512, lambda _l, _i, width: _hash_blob(data, width)),
        [bytes(range(256)) * 32],
    ),
    "sctaudit.find_leaf_index": (
        _find_leaf_index_never_raises,
        [_EXT3, b"\x00\x00\x05" + bytes(5)],
    ),
    "sctaudit.audit_tile[tile]": (
        lambda data: sctaudit.audit_tile(AUDIT_SCT, data, AUDIT_KEYS),
        [AUDIT_TILE, AUDIT_TILE_TWO_ENTRIES],
    ),
    "sctaudit.audit_tile[sct]": (
        lambda data: sctaudit.audit_tile(sct.parse(data), AUDIT_TILE, AUDIT_KEYS),
        [AUDIT_SCT_WIRE],
    ),
}
TEXT: dict[str, tuple[Callable[[str], object], list[str]]] = {
    "checkpoint.parse_vkey": (checkpoint.parse_vkey, [VKEY]),
    "monitor.Cursor.from_json": (monitor.Cursor.from_json, [CURSOR]),
    "tiles.parse_index": (tiles.parse_index, ["x001/x234/067", "000"]),
    "tiles.parse_tile_path": (tiles.parse_tile_path, ["tile/0/000", "tile/data/x001/000.p/255"]),
    "loglist.public_key_from_pem": (loglist.public_key_from_pem, [PEM]),
    # ---- second pass ----
    "tilewatch.TileCursor.from_json": (tilewatch.TileCursor.from_json, [TILE_CURSOR]),
    "issuers.issuer_path": (issuers.issuer_path, [hashlib.sha256(ISSUER).hexdigest()]),
    "checkpoint.static_log_origin": (checkpoint.static_log_origin, [PREFIX, "https://a/b"]),
    "tiles.parse_tile_path[max_level=0]": (
        lambda text: tiles.parse_tile_path(text, max_level=0),
        ["tile/0/000", "tile/1/x001/234", "tile/entries/000.p/9"],
    ),
    "tiles.parse_tile_path[max_level=63]": (
        lambda text: tiles.parse_tile_path(text, max_level=tiles.MAX_LEVEL_TLOG_TILES),
        ["tile/63/000", "tile/64/000", "tile/9/x001/234.p/1"],
    ),
    "tiles.decode_body[content_encoding]": (
        lambda text: tiles.decode_body(GZIPPED, text),
        ["gzip", "identity, gzip", "x-gzip", ""],
    ),
    "loglist.fingerprint[pem]": (loglist.fingerprint, [PEM]),
}


def mutate(rng: random.Random, seed: bytes) -> bytes:
    data = bytearray(seed)
    for _ in range(rng.choice([1, 1, 2, 3, 6])):
        operation = rng.randrange(7)
        if operation == 0 and data:
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        elif operation == 1 and data:
            data[rng.randrange(len(data))] = rng.randrange(256)
        elif operation == 2 and data:
            del data[rng.randrange(len(data)) :]
        elif operation == 3:
            at = rng.randrange(len(data) + 1)
            data[at:at] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 5)))
        elif operation == 4 and data:
            at = rng.randrange(len(data))
            del data[at : at + rng.randrange(1, 8)]
        elif operation == 5 and data:
            data[rng.randrange(len(data))] = rng.choice([0, 0x7F, 0x80, 0x81, 0x82, 0xFF])
        else:
            data += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 4)))
    return bytes(data)


def inputs(
    rng: random.Random, seeds: list[bytes], cases: int = CASES_PER_ENTRY_POINT
) -> list[bytes]:
    out = [b"", b"\x00", b"\xff" * 9, *seeds]  # the seeds themselves too, unmutated
    for _ in range(cases):
        if rng.random() < 0.25:
            out.append(bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80))))
        else:
            out.append(mutate(rng, rng.choice(seeds)))
    return out


def check(name: str, call: Callable[[object], object], argument: object) -> None:
    started = time.perf_counter()
    try:
        call(argument)
    except CtspyError:
        pass
    except ALLOWED.get(name, ()):
        pass  # the documented contract of this one entry point, see ALLOWED
    except Exception as error:
        raise AssertionError(
            f"{name} raised {type(error).__module__}.{type(error).__name__} ({error}) on {argument!r:.200}"
        ) from error
    assert time.perf_counter() - started < 1.0, f"{name} took over a second on {argument!r:.200}"


# Exceptions that are not a `CtspyError` and are still right, each by a documented contract, each for one entry
# point only (any other exception from it, and any non-CtspyError anywhere else, fails the test):
#
# * `issuers.issuer_path` checks its own argument and raises a plain `ValueError` for a fingerprint that is not 64
#   lowercase hex digits or 32 bytes, as `tile_path` does for a bad level: the caller wrote the argument. What a log
#   sends reaches it only through `chain_of`, as 32 bytes already length-checked by `tiles.parse_data_tile`.
# * Type 0x06 verification needs ML-DSA-44, which `cryptography` has from 48.0.0. On an older backend `sigwire`
#   raises its `Unsupported`, and ctspy lets it through on purpose: "this environment cannot decide" is not a
#   verdict about the input, and reporting it as a forgery or as a CtspyError verdict would be a lie either way.
#   `tests/test_mldsa_cosignature.py::test_an_old_backend_is_a_loud_unsupported_not_a_forgery` pins it.
ALLOWED: dict[str, tuple[type[Exception], ...]] = {
    "issuers.issuer_path": (ValueError,),
    "issuers.issuer_path[bytes]": (ValueError,),
    "checkpoint.verify_subtree_cosignature[signature]": (Unsupported,),
    "checkpoint.verify_note[ml-dsa-44 cosigner]": (Unsupported,),
}

# Findings that stay visible: an entry point that escapes with something other than a `CtspyError` on real input,
# and is not an allowed contract above, goes here as `name: (condition, reason)` and runs `xfail(strict=True)`, so
# the day it is fixed is a red test that says to delete the entry. Empty now: `tiles.parse_tile_path` leaked a
# bare ValueError on a run of more than 4,300 digits (Python's int() limit) and was fixed with this change.
XFAIL: dict[str, tuple[bool, str]] = {}
FLOOD_XFAIL: dict[str, tuple[bool, str]] = {}


def listed(names: Iterable[str], findings: dict[str, tuple[bool, str]] | None = None) -> list[Any]:
    """The parameters for `names`, with the known findings marked `xfail(strict=True)`."""
    out: list[Any] = []
    for name in sorted(names):
        condition, reason = (XFAIL if findings is None else findings).get(name, (False, ""))
        out.append(
            pytest.param(name, marks=pytest.mark.xfail(condition, reason=reason, strict=True))
        )
    return out


@pytest.mark.parametrize("name", listed(BYTES))
def test_a_bytes_parser_raises_only_ctspy_errors_on_hostile_input(name: str) -> None:
    call, seeds = BYTES[name]
    rng = random.Random(f"ctspy-parsers-{name}")
    for argument in inputs(rng, seeds, CASES.get(name, CASES_PER_ENTRY_POINT)):
        check(name, call, argument)  # type: ignore[arg-type]


@pytest.mark.parametrize("name", listed(TEXT))
def test_a_text_parser_raises_only_ctspy_errors_on_hostile_input(name: str) -> None:
    call, seeds = TEXT[name]
    rng = random.Random(f"ctspy-parsers-{name}")
    for argument in inputs(
        rng, [seed.encode() for seed in seeds], CASES.get(name, CASES_PER_ENTRY_POINT)
    ):
        check(name, call, argument.decode("utf-8", "replace"))  # type: ignore[arg-type]


# ---- digit floods: `int()` of a long digit run is a ValueError past 4,300 digits -------------------------------


def _floods(seed: str) -> list[str]:
    runs = list(re.finditer(r"[0-9]+", seed))
    out = [re.sub(r"[0-9]+", lambda _match: "9" * 5000, seed)]
    for run in runs:
        out.append(seed[: run.start()] + "9" * 5000 + seed[run.end() :])
        out.append(seed[: run.start()] + "1" + "0" * 5000 + seed[run.end() :])
    return out or [seed + "9" * 5000]


@pytest.mark.parametrize("name", listed(TEXT, FLOOD_XFAIL))
def test_a_text_parser_raises_only_ctspy_errors_on_a_flood_of_digits(name: str) -> None:
    call, seeds = TEXT[name]
    for seed in seeds:
        for argument in _floods(seed):
            check(name, call, argument)  # type: ignore[arg-type]


# ---- deeply nested JSON: json.loads raises RecursionError, which is no ValueError ---------------------------------

DEPTH = 200_000
DEEP_DOCUMENTS = {
    "array": "[" * DEPTH + "]" * DEPTH,
    "array, unterminated": "[" * DEPTH,
    "object": '{"a":' * DEPTH + "1" + "}" * DEPTH,
    "object, in a field": '{"certificates":' + "[" * DEPTH + "]" * DEPTH + "}",
    "cursor, in a field": '{"tree_size": 0, "frontier": ' + "[" * DEPTH + "]" * DEPTH + "}",
    "tile cursor, in a field": '{"tree": ' + "[" * DEPTH + "]" * DEPTH + "}",
}
DEEP: dict[str, tuple[Callable[[Any], object], str]] = {
    "monitor.Cursor.from_json": (monitor.Cursor.from_json, "text"),
    "tilewatch.TileCursor.from_json": (tilewatch.TileCursor.from_json, "text"),
    "anchors.parse_anchor_list": (anchors.parse_anchor_list, "bytes"),
}


@pytest.mark.parametrize("shape", sorted(DEEP_DOCUMENTS))
@pytest.mark.parametrize("name", sorted(DEEP))
def test_deeply_nested_json_raises_only_ctspy_errors(name: str, shape: str) -> None:
    call, kind = DEEP[name]
    document = DEEP_DOCUMENTS[shape]
    check(name, call, document if kind == "text" else document.encode())


# ---- JSON documents: a parsed value with one field made hostile --------------------------------------------------

HOSTILE_VALUES: list[Any] = [
    None, True, False, 0, -1, 1, 255, 2**31, 2**63, 2**64, 2**64 - 1, 10**400, -(10**400), 1.5, -0.0,
    float("inf"), float("nan"), "", " ", "AAAA", "A", "=", "!!!!", "AAAA\n", "A" * 5000, "é", "\x00",
    "9" * 5000, [], [[]], [None], [1, 2], {}, {"a": {"a": []}}, {"tree_size": 1},
]  # fmt: skip


def _slots(document: Any) -> list[tuple[Any, Any]]:
    out: list[tuple[Any, Any]] = []
    if isinstance(document, dict):
        keys: Iterable[Any] = list(document)
    elif isinstance(document, list):
        keys = range(len(document))
    else:
        return out
    for key in keys:
        out.append((document, key))
        out.extend(_slots(document[key]))
    return out


def _mutate_string(rng: random.Random, value: str) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        return mutate(rng, value.encode()).decode("utf-8", "replace")
    return base64.b64encode(mutate(rng, raw)).decode("ascii")


def mutate_document(rng: random.Random, document: dict[str, Any]) -> dict[str, Any]:
    """`document` with one to three fields made hostile: another type, a huge or negative integer, bad base64."""
    out = copy.deepcopy(document)
    for _ in range(rng.choice([1, 1, 2, 3])):
        slots = _slots(out)
        if not slots:
            break
        container, key = rng.choice(slots)
        value, operation = container[key], rng.randrange(5)
        if operation == 1 and isinstance(container, dict):
            del container[key]
        elif operation == 2 and isinstance(value, str):
            container[key] = _mutate_string(rng, value)
        elif operation == 3 and isinstance(value, int) and not isinstance(value, bool):
            container[key] = rng.choice(
                [
                    value + 1,
                    value - 1,
                    -value,
                    value << 64,
                    value >> 1,
                    value ^ (1 << rng.randrange(64)),
                ]
            )
        else:
            container[key] = copy.deepcopy(rng.choice(HOSTILE_VALUES))
    return out


DOCUMENTS: dict[str, tuple[Callable[[dict[str, Any]], object], dict[str, Any]]] = {
    "sth.SignedTreeHeadV1.from_v1_json": (sth.SignedTreeHeadV1.from_v1_json, ARGON_BODY),
    "sth.verify[from_v1_json]": (
        lambda body: sth.verify(sth.SignedTreeHeadV1.from_v1_json(body), ARGON_KEY),
        ARGON_BODY,
    ),
    "checkpoint.from_sth[from_v1_json]": (
        lambda body: checkpoint.from_sth(
            sth.SignedTreeHeadV1.from_v1_json(body), ORIGIN, ARGON_KEY.log_id
        ),
        ARGON_BODY,
    ),
    "monitor.Cursor.from_json[document]": (
        lambda body: monitor.Cursor.from_json(json.dumps(body)),
        json.loads(CURSOR),
    ),
    "tilewatch.TileCursor.from_json[document]": (
        lambda body: tilewatch.TileCursor.from_json(json.dumps(body)),
        json.loads(TILE_CURSOR),
    ),
    "anchors.parse_anchor_list[document]": (
        lambda body: anchors.parse_anchor_list(json.dumps(body).encode()),
        {"certificates": [LIVE["certificate"], LIVE["issuer_certificate"]], "max_chain_length": 3},
    ),
}


@pytest.mark.parametrize("name", listed(DOCUMENTS))
def test_a_json_reader_raises_only_ctspy_errors_on_hostile_documents(name: str) -> None:
    call, base = DOCUMENTS[name]
    rng = random.Random(f"ctspy-parsers-{name}")
    check(name, call, base)  # type: ignore[arg-type]  # the unmutated document is the control
    for _ in range(CASES_PER_ENTRY_POINT):
        check(name, call, mutate_document(rng, base))  # type: ignore[arg-type]


# ---- argument ranges: an integer or a length outside what the field holds ----------------------------------------

INTS: list[int] = [-1, 0, 1, 255, 256, 65535, 2**32, 2**63, 2**64 - 1, 2**64, 2**200]
HASHES: list[bytes] = [bytes(32), b"", bytes(31), bytes(33)]
NAMES: list[str] = ["n", "", "x" * 255, "x" * 256, "é" * 128, "é" * 129, "a b", "a+b"]
PROOFS: list[tuple[bytes, ...]] = [
    (),
    (bytes(32),),
    (bytes(32),) * 3,
    (b"",),
    (bytes(33),) * 5,
    (bytes(32),) * 70,
]
ED_VERIFIER = checkpoint.ed25519_verifier("invented.example/ed", bytes(32))
TREE_HEAD_VERIFIER = checkpoint.static_log_verifier(PREFIX, ARGON_SPKI)

ARGUMENTS: dict[str, tuple[Callable[..., object], list[list[Any]]]] = {
    "checkpoint.cosigned_subtree": (
        checkpoint.cosigned_subtree,
        [NAMES, INTS, NAMES, INTS, INTS, HASHES],
    ),
    "checkpoint.verify_subtree_cosignature[arguments]": (
        checkpoint.verify_subtree_cosignature,
        [
            [MLDSA_VERIFIER, ED_VERIFIER, TREE_HEAD_VERIFIER],
            NAMES,
            INTS,
            INTS,
            HASHES,
            [b"", bytes(2419), bytes(2421), b"x"],  # no 2420: that would reach ML-DSA itself,
        ],
    ),
    "checkpoint.from_sth[fields]": (
        lambda timestamp, size, root, signature, origin, log_id: checkpoint.from_sth(
            sth.SignedTreeHeadV1(timestamp, size, root, signature), origin, log_id
        ),
        [INTS, INTS, HASHES, [b"", b"x", bytes(65535), bytes(65536)], NAMES, HASHES],
    ),
    "merkle.verify_inclusion": (
        merkle.verify_inclusion,
        [HASHES, INTS, INTS, PROOFS, HASHES],
    ),
    "merkle.verify_consistency": (
        merkle.verify_consistency,
        [INTS, INTS, PROOFS, HASHES, HASHES],
    ),
    "merkle.inclusion_path": (merkle.inclusion_path, [INTS, [[], [b"a"], [b"a"] * 5]]),
    "merkle.consistency_path": (merkle.consistency_path, [INTS, [[], [b"a"], [b"a"] * 5]]),
    "transcript.Writer": (
        lambda method, value: getattr(transcript.Writer(), method)(value),
        [["uint8", "uint16", "uint24", "uint64"], INTS],
    ),
    "transcript.Writer.opaque": (
        lambda data, width, low, high: transcript.Writer().opaque(
            data, length_bytes=width, minimum=low, maximum=high
        ),
        [[b"", b"ab", bytes(300)], [1, 2], [0, 1, 3], [2, 255, 65535]],
    ),
}


@pytest.mark.parametrize("name", listed(ARGUMENTS))
def test_arguments_outside_their_range_raise_only_ctspy_errors(name: str) -> None:
    call, pools = ARGUMENTS[name]
    rng = random.Random(f"ctspy-parsers-{name}")

    def run(arguments: Any) -> object:
        return call(*arguments)

    combinations = list(itertools.product(*pools))
    if len(combinations) > CASES_PER_ENTRY_POINT:
        combinations = rng.sample(combinations, CASES_PER_ENTRY_POINT)
    for combination in combinations:
        check(name, run, combination)


# ---- the async functions, through a hostile transport -------------------------------------------------------------

ASYNC_ORIGIN = "invented.example/watched"
TWO = tiles.TiledLog(["https://a.invented.example", "https://b.invented.example"])
ENTRIES_LOG = tiles.TiledLog(["https://a.invented.example"], spec="tlog-tiles")
ISSUER_FINGERPRINT = hashlib.sha256(ISSUER).hexdigest()
MONITOR_KEY = ec.derive_private_key(0xFEED, ec.SECP256R1())
MONITOR_ECKEY = ecdsa.EcdsaKey.from_spki(
    MONITOR_KEY.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
)
MONITOR_LEAVES = [b"invented leaf %d" % n for n in range(3)]
MONITOR_ROOT = merkle.tree_hash(MONITOR_LEAVES)


def _monitor_sth() -> dict[str, Any]:
    signed = bytes([0, 1]) + struct.pack(">QQ", BASE_TIME, 3) + MONITOR_ROOT
    der = MONITOR_KEY.sign(signed, ec.ECDSA(hashes.SHA256()))
    wrapper = b"\x04\x03" + struct.pack(">H", len(der)) + der
    return {
        "tree_size": 3,
        "timestamp": BASE_TIME,
        "sha256_root_hash": base64.b64encode(MONITOR_ROOT).decode(),
        "tree_head_signature": base64.b64encode(wrapper).decode(),
    }


MONITOR_STH = _monitor_sth()


def _monitor_valid(url: str) -> bytes:
    if url.endswith("get-sth"):
        return json.dumps(MONITOR_STH).encode()
    if "get-entries" in url:
        first, last = (int(x) for x in re.findall(r"=(\d+)", url))
        items = [
            {
                "leaf_input": base64.b64encode(MONITOR_LEAVES[n]).decode(),
                "extra_data": base64.b64encode(b"extra").decode(),
            }
            for n in range(first, last + 1)
        ]
        return json.dumps({"entries": items}).encode()
    return json.dumps({"consistency": [base64.b64encode(bytes(32)).decode()]}).encode()


WATCH_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
WATCH_VERIFIER = checkpoint.ed25519_verifier(
    ASYNC_ORIGIN, WATCH_KEY.public_key().public_bytes_raw()
)
WATCH_ENTRIES = [
    struct.pack(">Q", BASE_TIME + n)
    + struct.pack(">H", 0)
    + struct.pack(">I", 5)[1:]
    + bytes([0x30, 0x03, 0x02, 0x01, n])
    + struct.pack(">H", 0)
    for n in range(3)
]
WATCH_LEAF_INPUTS = [b"\x00\x00" + item for item in WATCH_ENTRIES]
WATCH_DATA_TILE = b"".join(item + struct.pack(">H", 0) for item in WATCH_ENTRIES)
WATCH_HASH_TILE = b"".join(merkle.leaf_hash(item) for item in WATCH_LEAF_INPUTS)


def _watch_checkpoint() -> bytes:
    root = base64.b64encode(merkle.tree_hash(WATCH_LEAF_INPUTS)).decode()
    text = f"{ASYNC_ORIGIN}\n3\n{root}\n".encode()
    public = WATCH_KEY.public_key().public_bytes_raw()
    blob = checkpoint.key_id(ASYNC_ORIGIN, 1, public).to_bytes(4, "big") + WATCH_KEY.sign(text)
    return text + b"\n" + f"— {ASYNC_ORIGIN} {base64.b64encode(blob).decode()}\n".encode()


WATCH_CHECKPOINT = _watch_checkpoint()


def _watch_valid(url: str) -> bytes:
    if url.endswith("/checkpoint"):
        return WATCH_CHECKPOINT
    if url.endswith("tile/0/000.p/3"):
        return WATCH_HASH_TILE
    if url.endswith("tile/data/000.p/3"):
        return WATCH_DATA_TILE
    raise tiles.TileNotFoundError(url)


async def _nothing(entries: Any) -> None:
    return None


def _live_response() -> dict[str, Any]:
    signature = bytes([SCT_OBJECT.hash_algorithm, SCT_OBJECT.signature_algorithm])
    signature += struct.pack(">H", len(SCT_OBJECT.signature)) + SCT_OBJECT.signature
    return {
        "sct_version": 0,
        "id": base64.b64encode(SCT_OBJECT.log_id).decode(),
        "timestamp": SCT_OBJECT.timestamp,
        "extensions": base64.b64encode(SCT_OBJECT.extensions).decode(),
        "signature": base64.b64encode(signature).decode(),
    }


class Scenario:
    """One async function under test: how to run it with a transport, and which requests the hostile answer hits."""

    def __init__(
        self,
        run: Callable[[Any], Awaitable[object]],
        *,
        hostile: Callable[[str], bool] | None = None,
        valid: Callable[[str], bytes] | None = None,
        tuples: bool = False,
    ) -> None:
        self.run = run
        self.hostile = hostile or (lambda _url: True)
        self.valid = valid
        self.tuples = tuples


LOG_URL = "https://log.invented.example"
SCENARIOS: dict[str, Scenario] = {
    "tiles.fetch_tile[hash]": Scenario(
        lambda get: tiles.fetch_tile(TWO, 0, 3, get=get), tuples=True
    ),
    "tiles.fetch_tile[data, parallel_fallback]": Scenario(
        lambda get: tiles.fetch_tile(TWO, 1, 5, get=get, kind="data", parallel_fallback=True),
        tuples=True,
    ),
    "tiles.fetch_tile[entries]": Scenario(
        lambda get: tiles.fetch_tile(ENTRIES_LOG, 2, 256, get=get, kind="entries"),
        tuples=True,
    ),
    "issuers.fetch_issuer": Scenario(
        lambda get: issuers.fetch_issuer(TWO, ISSUER_FINGERPRINT, get=get)
    ),
    "issuers.chain_of": Scenario(
        lambda get: issuers.chain_of(
            TWO,
            dataclasses.replace(
                tiles.parse_data_tile(AUDIT_TILE)[0], chain=(hashlib.sha256(ISSUER).digest(),) * 2
            ),
            get=get,
        )
    ),
    "sctaudit.audit_sct": Scenario(
        lambda get: sctaudit.audit_sct(TWO, AUDIT_SCT, get=get, tree_size=4, log_keys=AUDIT_KEYS),
        tuples=True,
    ),
    "client.add_chain": Scenario(lambda post: client.add_chain(LOG_URL, [CERT, ISSUER], post=post)),
    "client.add_chain[log_key]": Scenario(
        lambda post: client.add_chain(LOG_URL, [CERT, ISSUER], post=post, log_key=LIVE_KEY)
    ),
    "monitor.watch[get-sth]": Scenario(
        lambda get: monitor.watch(
            LOG_URL, monitor.Cursor(), _nothing, get=get, log_key=MONITOR_ECKEY
        )
    ),
    "monitor.watch[get-entries]": Scenario(
        lambda get: monitor.watch(
            LOG_URL, monitor.Cursor(), _nothing, get=get, log_key=MONITOR_ECKEY
        ),
        hostile=lambda url: "get-entries" in url,
        valid=_monitor_valid,
    ),
    "monitor.watch[get-sth-consistency]": Scenario(
        lambda get: monitor.watch(
            LOG_URL, monitor.Cursor(), _nothing, get=get, log_key=MONITOR_ECKEY, max_entries=1
        ),
        hostile=lambda url: "consistency" in url,
        valid=_monitor_valid,
    ),
    "tilewatch.watch_tiles[checkpoint]": Scenario(
        lambda get: tilewatch.watch_tiles(
            TWO,
            tilewatch.TileCursor(),
            _nothing,
            get=get,
            verifiers=[WATCH_VERIFIER],
            origin=ASYNC_ORIGIN,
        )
    ),
    "tilewatch.watch_tiles[hash tile]": Scenario(
        lambda get: tilewatch.watch_tiles(
            TWO,
            tilewatch.TileCursor(),
            _nothing,
            get=get,
            verifiers=[WATCH_VERIFIER],
            origin=ASYNC_ORIGIN,
        ),
        hostile=lambda url: "tile/0/" in url,
        valid=_watch_valid,
    ),
    "tilewatch.watch_tiles[data tile]": Scenario(
        lambda get: tilewatch.watch_tiles(
            TWO,
            tilewatch.TileCursor(),
            _nothing,
            get=get,
            verifiers=[WATCH_VERIFIER],
            origin=ASYNC_ORIGIN,
        ),
        hostile=lambda url: "tile/data/" in url,
        valid=_watch_valid,
    ),
}

# name -> (how the transport misbehaves, the body or the exception, whether the body is a (body, encoding) pair)
BEHAVIOURS: dict[str, tuple[str, Any, bool]] = {
    "empty body": ("body", b"", False),
    "random bytes": ("body", random.Random("ctspy-async").randbytes(300), False),
    "html": ("body", b"<html><body>404</body></html>", False),
    "zeros": ("body", bytes(8192), False),
    "invalid utf-8": ("body", b"\xff\xfe\x80{", False),
    "json array": ("body", b"[]", False),
    "json null": ("body", b"null", False),
    "json string": ("body", b'"AAAA"', False),
    "json wrong types": (
        "body",
        b'{"sct_version": "0", "tree_size": "3", "timestamp": [], "entries": {}, "consistency": 7,'
        b' "certificates": 1, "id": 5, "signature": null, "extensions": false}',
        False,
    ),
    "json huge integers": (
        "body",
        b'{"sct_version": 0, "tree_size": 1' + b"0" * 4000 + b', "timestamp": -1}',
        False,
    ),
    "sct with a short id": ("body", json.dumps({**_live_response(), "id": "AAAA"}).encode(), False),
    "entries without leaf_input": (
        "body",
        b'{"entries": [{}, {"leaf_input": 1}, null], "consistency": [null, 1]}',
        False,
    ),
    "deep array": ("body", b"[" * DEPTH + b"]" * DEPTH, False),
    "deep object": ("body", b'{"a":' * DEPTH + b"1" + b"}" * DEPTH, False),
    "certificate with a trailing byte": ("body", ISSUER + b"\x00", False),
    "truncated certificate": ("body", ISSUER[:-1], False),
    "a certificate with the wrong hash": ("body", CERT, False),
    "gzip, corrupt": ("body", (b"\x1f\x8b\x08\x00garbage", "gzip"), True),
    "gzip, truncated": ("body", (GZIPPED[:20], "gzip"), True),
    "unknown content-encoding": ("body", (b"x" * 8192, "br"), True),
    "hangs briefly, then random bytes": ("hang", random.Random("ctspy-hang").randbytes(64), False),
    "tile not found": ("raise", tiles.TileNotFoundError("invented 404"), False),
    "connection reset": ("raise", ConnectionResetError("invented reset"), False),
}
ASYNC_PAIRS = [
    (function, behaviour)
    for function in sorted(SCENARIOS)
    for behaviour in sorted(BEHAVIOURS)
    if SCENARIOS[function].tuples or not BEHAVIOURS[behaviour][2]
]


def _transport(scenario: Scenario, mode: str, value: Any) -> Callable[..., Awaitable[Any]]:
    async def transport(url: str, *rest: object) -> Any:
        if scenario.valid is not None and not scenario.hostile(url):
            return scenario.valid(url)
        if mode == "raise":
            raise value
        if mode == "hang":
            await asyncio.sleep(0.05)
        return value

    return transport


@pytest.mark.parametrize(("function", "behaviour"), ASYNC_PAIRS)
async def test_an_async_function_survives_a_hostile_transport(
    function: str, behaviour: str
) -> None:
    scenario = SCENARIOS[function]
    mode, value, _ = BEHAVIOURS[behaviour]
    transport = _transport(scenario, mode, value)
    reset = behaviour == "connection reset"
    started = time.perf_counter()
    try:
        await scenario.run(transport)
    except Exception as error:
        # A reset is the caller's own exception: it must come out as itself, never wrapped in a ctspy error.
        if reset and error is not value:
            raise AssertionError(f"{function} wrapped the caller's reset as {error!r}") from error
        if not isinstance(error, CtspyError) and error is not value:
            raise AssertionError(
                f"{function} raised {type(error).__module__}.{type(error).__name__} ({error}) on {behaviour}"
            ) from error
    else:
        assert not reset, f"{function} swallowed the caller's reset"
    assert time.perf_counter() - started < 1.0, f"{function} took over a second on {behaviour}"


async def test_the_valid_fakes_are_accepted() -> None:
    """The hostile cases above mean something only if the valid answers they replace are accepted."""
    never = Scenario(lambda get: get, valid=_monitor_valid, hostile=lambda _url: False)
    seen: list[Any] = []

    async def sink(entries: Any) -> None:
        seen.extend(entries)

    result = await monitor.watch(
        LOG_URL, monitor.Cursor(), sink, get=_transport(never, "body", b""), log_key=MONITOR_ECKEY
    )
    assert result.delivered == 3 == len(seen)
    served = Scenario(lambda get: get, valid=_watch_valid, hostile=lambda _url: False)
    passed = await tilewatch.watch_tiles(
        TWO,
        tilewatch.TileCursor(),
        sink,
        get=_transport(served, "body", b""),
        verifiers=[WATCH_VERIFIER],
        origin=ASYNC_ORIGIN,
    )
    assert passed.delivered == 3


@pytest.mark.parametrize(
    "name", ["client.add_chain[mutated response]", "monitor.watch[mutated get-sth]"]
)
async def test_mutated_valid_responses_raise_only_ctspy_errors(name: str) -> None:
    rng = random.Random(f"ctspy-parsers-{name}")
    is_client = name.startswith("client")
    base = _live_response() if is_client else MONITOR_STH
    for _ in range(CASES_PER_ENTRY_POINT):
        body = json.dumps(mutate_document(rng, base)).encode()
        if rng.random() < 0.25:
            body = mutate(rng, body)

        async def answer(url: str, *rest: object, body: bytes = body) -> bytes:
            return body if url.endswith(("add-chain", "get-sth")) else _monitor_valid(url)

        started = time.perf_counter()
        try:
            if is_client:
                await client.add_chain(LOG_URL, [CERT, ISSUER], post=answer, log_key=LIVE_KEY)
            else:
                await monitor.watch(
                    LOG_URL, monitor.Cursor(), _nothing, get=answer, log_key=MONITOR_ECKEY
                )
        except CtspyError:
            pass
        except Exception as error:
            raise AssertionError(
                f"{name} raised {type(error).__name__} ({error}) on {body!r:.200}"
            ) from error
        assert time.perf_counter() - started < 1.0
