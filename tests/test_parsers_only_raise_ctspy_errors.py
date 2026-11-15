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
"""

from __future__ import annotations

import base64
import gzip
import json
import pathlib
import random
import time
from collections.abc import Callable

import pytest

from ctspy import certscan, checkpoint, ecdsa, entry, loglist, monitor, sct, sth, tiles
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
}
TEXT: dict[str, tuple[Callable[[str], object], list[str]]] = {
    "checkpoint.parse_vkey": (checkpoint.parse_vkey, [VKEY]),
    "monitor.Cursor.from_json": (monitor.Cursor.from_json, [CURSOR]),
    "tiles.parse_index": (tiles.parse_index, ["x001/x234/067", "000"]),
    "tiles.parse_tile_path": (tiles.parse_tile_path, ["tile/0/000", "tile/data/x001/000.p/255"]),
    "loglist.public_key_from_pem": (loglist.public_key_from_pem, [PEM]),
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


def inputs(rng: random.Random, seeds: list[bytes]) -> list[bytes]:
    out = [b"", b"\x00", b"\xff" * 9]
    for _ in range(CASES_PER_ENTRY_POINT):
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
    except Exception as error:
        raise AssertionError(
            f"{name} raised {type(error).__module__}.{type(error).__name__} ({error}) on {argument!r:.200}"
        ) from error
    assert time.perf_counter() - started < 1.0, f"{name} took over a second on {argument!r:.200}"


@pytest.mark.parametrize("name", sorted(BYTES))
def test_a_bytes_parser_raises_only_ctspy_errors_on_hostile_input(name: str) -> None:
    call, seeds = BYTES[name]
    rng = random.Random(f"ctspy-parsers-{name}")
    for argument in inputs(rng, seeds):
        check(name, call, argument)  # type: ignore[arg-type]


@pytest.mark.parametrize("name", sorted(TEXT))
def test_a_text_parser_raises_only_ctspy_errors_on_hostile_input(name: str) -> None:
    call, seeds = TEXT[name]
    rng = random.Random(f"ctspy-parsers-{name}")
    for argument in inputs(rng, [seed.encode() for seed in seeds]):
        check(name, call, argument.decode("utf-8", "replace"))  # type: ignore[arg-type]
