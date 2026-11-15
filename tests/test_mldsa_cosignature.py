"""Signature type 0x06: ML-DSA-44 checkpoint and subtree cosignatures, verified through `sigwire.verify.mldsa`.

`c2sp:tlog-cosignature@09f3e51§ML-DSA-44` defines the signed `CosignedSubtree`, and
`c2sp:tlog-checkpoint@09f3e51§ML-DSA-44 Checkpoint Cosignatures` the note line and key ID. Neither document (nor
tlog-witness, signed-note or tlog-proof) publishes a 0x06 signature, so every signature here is SYNTHETIC: made in
the test with a generated ML-DSA-44 key. The primitive itself is pinned by sigwire against Wycheproof's ML-DSA-44
vectors; what this file pins is ctspy's part, the message encoding, the note body and the key ID.

ML-DSA-44 needs `cryptography` 48.0.0 or newer. On an older backend the signing tests skip with that reason and
the refusal test runs instead; with `CTSPY_REQUIRE_MLDSA=1` (set in CI) a missing backend fails rather than skips.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import os
from typing import Any

import pytest
from sigwire.verify.errors import Unsupported

from ctspy import checkpoint
from ctspy.checkpoint import NoteError
from ctspy.errors import VerificationError

DASH = "—"
NAME = "witness.example/ml1"
TEXT = b"example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"
ORIGIN = "example.com/behind-the-sofa"
SIZE = 20852163
ROOT = base64.b64decode("CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=")


def _mldsa() -> Any:
    """`cryptography`'s mldsa module, loaded by name so the type check does not depend on the installed release."""
    return importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")


def _backend_reason() -> str | None:
    """Why ML-DSA-44 cannot be signed here, or None when it can."""
    import cryptography

    try:
        module = _mldsa()
    except ImportError:
        return f"cryptography {cryptography.__version__} has no mldsa module; ML-DSA-44 needs 48.0.0 or newer"
    try:
        module.MLDSA44PrivateKey.generate()
    except Exception as exc:  # UnsupportedAlgorithm on 47.0.0's backend
        return f"cryptography {cryptography.__version__} refuses ML-DSA-44 ({exc}); it needs 48.0.0 or newer"
    return None


REASON = _backend_reason()
REQUIRED = os.environ.get("CTSPY_REQUIRE_MLDSA") == "1"


@pytest.fixture
def signer() -> Any:
    """A generated ML-DSA-44 key, or a skip naming why the backend has none (a failure under CTSPY_REQUIRE_MLDSA)."""
    if REASON is not None:
        if REQUIRED:
            pytest.fail(f"CTSPY_REQUIRE_MLDSA=1 but {REASON}")
        pytest.skip(REASON)
    return _mldsa().MLDSA44PrivateKey.generate()


def _public(private: Any) -> bytes:
    return bytes(private.public_key().public_bytes_raw())


def _cosign_line(
    private: Any, name: str, text: bytes, timestamp: int, *, origin_text: bytes | None = None
) -> bytes:
    lines = (origin_text or text).split(b"\n")
    message = checkpoint.cosigned_subtree(
        name, timestamp, lines[0].decode(), 0, int(lines[1]), base64.b64decode(lines[2])
    )
    body = timestamp.to_bytes(8, "big") + private.sign(message)
    blob = checkpoint.key_id(name, 6, _public(private)).to_bytes(4, "big") + body
    return f"{DASH} {name} {base64.b64encode(blob).decode()}\n".encode()


# -- the encoding, which needs no backend -----------------------------------------------------------


def test_the_cosigned_subtree_is_laid_out_as_the_specification_declares() -> None:
    """`label[12]`, name<1..255>, uint64 timestamp, origin<1..255>, uint64 start, uint64 end, hash[32]."""
    built = checkpoint.cosigned_subtree(NAME, 1700000000, ORIGIN, 0, SIZE, ROOT)
    expected = (
        b"subtree/v1\n\x00"
        + bytes([len(NAME)])
        + NAME.encode()
        + (1700000000).to_bytes(8, "big")
        + bytes([len(ORIGIN)])
        + ORIGIN.encode()
        + (0).to_bytes(8, "big")
        + SIZE.to_bytes(8, "big")
        + ROOT
    )
    assert built == expected
    assert len(b"subtree/v1\n\x00") == 12
    for bad in (
        lambda: checkpoint.cosigned_subtree("", 0, ORIGIN, 0, 1, ROOT),
        lambda: checkpoint.cosigned_subtree(NAME, 0, "x" * 256, 0, 1, ROOT),
        lambda: checkpoint.cosigned_subtree(
            NAME, 5, ORIGIN, 1, 2, ROOT
        ),  # start > 0 means timestamp 0
        lambda: checkpoint.cosigned_subtree(NAME, 0, ORIGIN, 3, 2, ROOT),
        lambda: checkpoint.cosigned_subtree(NAME, 0, ORIGIN, 0, 1, ROOT[:31]),
        lambda: checkpoint.cosigned_subtree(NAME, 2**64, ORIGIN, 0, 1, ROOT),
    ):
        with pytest.raises(NoteError):
            bad()


def test_the_key_id_uses_type_byte_six_and_the_vkey_round_trips() -> None:
    public = bytes(range(256)) * 5 + bytes(32)  # 1312 bytes; no signing needed
    verifier = checkpoint.mldsa44_cosigner_verifier(NAME, public)
    expected = hashlib.sha256(NAME.encode() + b"\n" + b"\x06" + public).digest()[:4]
    assert verifier.key_id == int.from_bytes(expected, "big")
    assert checkpoint.parse_vkey(verifier.vkey()) == verifier
    with pytest.raises(NoteError, match="1312"):
        checkpoint.mldsa44_cosigner_verifier(NAME, public[:-1])


def test_a_type_six_body_of_the_wrong_length_is_malformed_not_unverified() -> None:
    public = bytes(1312)
    blob = checkpoint.key_id(NAME, 6, public).to_bytes(4, "big") + bytes(8 + 2419)
    data = TEXT + b"\n" + f"{DASH} {NAME} {base64.b64encode(blob).decode()}\n".encode()
    with pytest.raises(NoteError, match="2420 bytes"):
        checkpoint.verify_checkpoint(data, [checkpoint.mldsa44_cosigner_verifier(NAME, public)])


def test_an_old_backend_is_a_loud_unsupported_not_a_forgery() -> None:
    """Where the backend lacks ML-DSA-44, sigwire's `Unsupported` (naming 48.0.0) comes through unchanged."""
    if REASON is None:
        pytest.skip("this backend has ML-DSA-44; the refusal path is exercised on older backends")
    public = bytes(1312)
    blob = checkpoint.key_id(NAME, 6, public).to_bytes(4, "big") + bytes(8 + 2420)
    data = TEXT + b"\n" + f"{DASH} {NAME} {base64.b64encode(blob).decode()}\n".encode()
    with pytest.raises(Unsupported, match=r"48\.0\.0"):
        checkpoint.verify_checkpoint(data, [checkpoint.mldsa44_cosigner_verifier(NAME, public)])


# -- signatures, which need a backend with ML-DSA-44 ------------------------------------------------


def test_an_mldsa44_checkpoint_cosignature_verifies(signer: Any) -> None:
    """The row's evidence: a 0x06 line over a checkpoint verifies, and its timestamp comes back."""
    verifier = checkpoint.mldsa44_cosigner_verifier(NAME, _public(signer))
    data = TEXT + b"\n" + _cosign_line(signer, NAME, TEXT, 1700000000)
    parsed, verified = checkpoint.verify_checkpoint(data, [verifier])
    assert parsed.size == SIZE
    assert [(item.verifier, item.timestamp) for item in verified] == [(verifier, 1700000000)]


def test_the_cosignature_ignores_extension_lines_but_covers_name_time_and_head(signer: Any) -> None:
    """Extension lines are "not covered by the signature"; the timestamp, cosigner name and root are."""
    verifier = checkpoint.mldsa44_cosigner_verifier(NAME, _public(signer))
    with_extension = TEXT + b"an extension line\n"
    line = _cosign_line(signer, NAME, with_extension, 1700000000, origin_text=TEXT)
    checkpoint.verify_checkpoint(with_extension + b"\n" + line, [verifier])
    blob = base64.b64decode(line.split(b" ")[2])
    later = blob[:4] + (1700000001).to_bytes(8, "big") + blob[12:]
    forged = f"{DASH} {NAME} {base64.b64encode(later).decode()}\n".encode()
    with pytest.raises(VerificationError, match="does not verify"):
        checkpoint.verify_checkpoint(TEXT + b"\n" + forged, [verifier])
    other_root = TEXT.replace(b"CsUYap", b"DsUYap")
    with pytest.raises(VerificationError, match="does not verify"):
        checkpoint.verify_checkpoint(
            other_root + b"\n" + _cosign_line(signer, NAME, TEXT, 1), [verifier]
        )
    # The same key under another name is another key ID, so the note has no known signer at all.
    renamed = checkpoint.mldsa44_cosigner_verifier("witness.example/ml2", _public(signer))
    with pytest.raises(VerificationError, match="no signature"):
        checkpoint.verify_checkpoint(TEXT + b"\n" + _cosign_line(signer, NAME, TEXT, 1), [renamed])


def test_a_subtree_cosignature_has_no_timestamp_and_covers_its_range(signer: Any) -> None:
    verifier = checkpoint.mldsa44_cosigner_verifier(NAME, _public(signer))
    signature = signer.sign(checkpoint.cosigned_subtree(NAME, 0, ORIGIN, 256, 512, ROOT))
    assert checkpoint.verify_subtree_cosignature(verifier, ORIGIN, 256, 512, ROOT, signature)
    assert not checkpoint.verify_subtree_cosignature(verifier, ORIGIN, 256, 513, ROOT, signature)
    assert not checkpoint.verify_subtree_cosignature(
        verifier, "other.example/log", 256, 512, ROOT, signature
    )
    flipped = bytes([signature[0] ^ 1]) + signature[1:]
    assert not checkpoint.verify_subtree_cosignature(verifier, ORIGIN, 256, 512, ROOT, flipped)
    ed25519 = checkpoint.ed25519_cosigner_verifier(NAME, bytes(32))
    with pytest.raises(NoteError, match="0x06"):
        checkpoint.verify_subtree_cosignature(ed25519, ORIGIN, 256, 512, ROOT, signature)


# -- boundaries of the encoding and of the vkey, which need no backend --------------------------------


def test_the_cosigned_subtree_encodes_start_and_end_big_endian() -> None:
    """A non-zero `start` (so timestamp 0) pinned byte for byte, since the signing tests build theirs with the same function."""
    start, end = bytes.fromhex("0102030405060708"), bytes.fromhex("1112131415161718")
    built = checkpoint.cosigned_subtree(
        NAME, 0, ORIGIN, int.from_bytes(start, "big"), int.from_bytes(end, "big"), ROOT
    )
    expected = (
        b"subtree/v1\n\x00"
        + bytes([len(NAME)])
        + NAME.encode()
        + bytes(8)
        + bytes([len(ORIGIN)])
        + ORIGIN.encode()
        + start
        + end
        + ROOT
    )
    assert built == expected


def test_the_cosigned_subtree_limits_are_exact() -> None:
    """Names and origins are 1 to 255 bytes; timestamp, start and end are uint64; an empty range is not reversed."""
    top = 2**64 - 1
    longest = "n" * 255
    built = checkpoint.cosigned_subtree(longest, 0, longest, 0, 1, ROOT)
    assert built[12] == 255
    assert built[13 : 13 + 255] == longest.encode()
    with pytest.raises(NoteError):
        checkpoint.cosigned_subtree("n" * 256, 0, ORIGIN, 0, 1, ROOT)
    with pytest.raises(NoteError):
        checkpoint.cosigned_subtree(NAME, 0, "o" * 256, 0, 1, ROOT)
    with pytest.raises(NoteError):
        checkpoint.cosigned_subtree(NAME, 0, "", 0, 1, ROOT)
    # the largest value of each field is accepted, and one more is NoteError, not OverflowError
    assert checkpoint.cosigned_subtree(NAME, top, ORIGIN, 0, 1, ROOT).count(b"\xff" * 8) == 1
    assert checkpoint.cosigned_subtree(NAME, 0, ORIGIN, top, top, ROOT).count(b"\xff" * 8) == 2
    assert checkpoint.cosigned_subtree(NAME, 0, ORIGIN, 0, top, ROOT).count(b"\xff" * 8) == 1
    for bad in (
        lambda: checkpoint.cosigned_subtree(NAME, top + 1, ORIGIN, 0, 1, ROOT),
        lambda: checkpoint.cosigned_subtree(NAME, 0, ORIGIN, top + 1, top + 1, ROOT),
        lambda: checkpoint.cosigned_subtree(NAME, 0, ORIGIN, 0, top + 1, ROOT),
        lambda: checkpoint.cosigned_subtree(NAME, 0, ORIGIN, 0, -1, ROOT),
    ):
        with pytest.raises(NoteError):
            bad()
    # only a reversed range is refused: [7, 7) is empty, not reversed
    assert checkpoint.cosigned_subtree(NAME, 0, ORIGIN, 7, 7, ROOT)


def test_a_vkey_whose_stated_key_id_does_not_follow_from_its_key_is_refused() -> None:
    public = bytes(range(256)) * 5 + bytes(32)
    verifier = checkpoint.mldsa44_cosigner_verifier(NAME, public)
    wrong = verifier.vkey().replace(f"+{verifier.key_id:08x}+", f"+{verifier.key_id ^ 1:08x}+")
    assert wrong != verifier.vkey()
    with pytest.raises(NoteError, match="stated key ID"):
        checkpoint.parse_vkey(wrong)


def test_a_type_six_body_that_is_too_long_is_malformed_not_unverified() -> None:
    public = bytes(1312)
    blob = checkpoint.key_id(NAME, 6, public).to_bytes(4, "big") + bytes(8 + 2421)
    data = TEXT + b"\n" + f"{DASH} {NAME} {base64.b64encode(blob).decode()}\n".encode()
    with pytest.raises(NoteError, match="2420 bytes"):
        checkpoint.verify_checkpoint(data, [checkpoint.mldsa44_cosigner_verifier(NAME, public)])
