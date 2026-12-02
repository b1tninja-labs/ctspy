"""get-roots and get-anchors share one unsigned certificates array."""

from __future__ import annotations

import base64
import json

import pytest

from ctspy.anchors import AnchorFormatError, parse_anchor_list


def tlv(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 0x80:
        head = bytes([length])
    else:
        size = length.to_bytes((length.bit_length() + 7) // 8, "big")
        head = bytes([0x80 | len(size)]) + size
    return bytes([tag]) + head + content


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def one_certificate(subject: bytes = b"example") -> bytes:
    name = seq(tlv(0x31, seq(bytes.fromhex("0603550403"), tlv(0x0C, subject))))
    tbs = seq(
        tlv(0xA0, tlv(0x02, b"\x02")),
        tlv(0x02, b"\x01"),
        seq(bytes.fromhex("06082A8648CE3D040302")),
        name,
        seq(tlv(0x17, b"250101000000Z"), tlv(0x17, b"260101000000Z")),
        name,
        seq(seq(bytes.fromhex("06072A8648CE3D0201")), tlv(0x03, b"\x00\x04")),
    )
    return seq(tbs, seq(bytes.fromhex("06082A8648CE3D040302")), tlv(0x03, b"\x00\x00"))


def body(certs: list[bytes], **extra: object) -> bytes:
    document: dict[str, object] = {
        "certificates": [base64.b64encode(cert).decode() for cert in certs]
    }
    document.update(extra)
    return json.dumps(document).encode()


def test_get_roots_keeps_each_certificate_in_order() -> None:
    first, second = one_certificate(b"one"), one_certificate(b"two")
    parsed = parse_anchor_list(body([first, second]))
    assert parsed.certificates == (first, second)
    assert parsed.max_chain_length is None


def test_get_anchors_keeps_the_chain_limit() -> None:
    parsed = parse_anchor_list(body([one_certificate()], max_chain_length=3))
    assert parsed.max_chain_length == 3


def test_an_omitted_chain_limit_stays_absent() -> None:
    parsed = parse_anchor_list(body([]))
    assert parsed.certificates == ()
    assert parsed.max_chain_length is None


def test_a_certificate_with_trailing_octets_is_refused() -> None:
    der = one_certificate() + b"\x00"
    with pytest.raises(AnchorFormatError, match="not one DER certificate"):
        parse_anchor_list(body([der]))


def test_a_non_object_and_a_bad_limit_are_refused() -> None:
    with pytest.raises(AnchorFormatError, match="not a JSON object"):
        parse_anchor_list(b"[]")
    with pytest.raises(AnchorFormatError, match="max_chain_length"):
        parse_anchor_list(body([], max_chain_length=-1))
    with pytest.raises(AnchorFormatError, match="max_chain_length"):
        parse_anchor_list(body([], max_chain_length=True))


# -- hostile bodies: only AnchorFormatError (a CtspyError) may come out ------------------------------------------

DEEP = b"[" * 200_000 + b"]" * 200_000  # json.loads raises RecursionError here, not JSONDecodeError


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"", "not JSON"),
        (b"not json", "not JSON"),
        (
            b"\x80\x80",
            "not JSON",
        ),  # not UTF-8: json.loads raises UnicodeDecodeError before it parses anything
        (b'{"certificates": ["\xff"]}', "not JSON"),
        (DEEP, "not JSON"),  # a hostile log can send nesting that exhausts the recursion limit
        (b"{" * 200_000, "not JSON"),
        (b"null", "not a JSON object"),
        (b'"certificates"', "not a JSON object"),
        (b"{}", "certificates is not an array"),
        (b'{"certificates": null}', "certificates is not an array"),
        (b'{"certificates": {}}', "certificates is not an array"),
        (b'{"certificates": "AAAA"}', "certificates is not an array"),
        (b'{"certificates": [1]}', "not a base64 string"),
        (b'{"certificates": [null]}', "not a base64 string"),
        (b'{"certificates": [""]}', "not a base64 string"),
        (b'{"certificates": ["not base64!"]}', "is not base64"),
        (b'{"certificates": ["AAA"]}', "is not base64"),  # bad padding
        (
            b'{"certificates": ["AAAA"]}',
            "not one DER certificate",
        ),  # valid base64, not a certificate
    ],
    ids=[
        "empty",
        "not-json",
        "not-utf8",
        "not-utf8-in-a-string",
        "deeply-nested-arrays",
        "deeply-nested-objects",
        "null",
        "a-string",
        "no-certificates",
        "certificates-null",
        "certificates-object",
        "certificates-string",
        "element-int",
        "element-null",
        "element-empty",
        "element-not-base64",
        "element-bad-padding",
        "element-not-a-certificate",
    ],
)
def test_a_malformed_body_is_refused_with_the_modules_own_error(raw: bytes, message: str) -> None:
    with pytest.raises(AnchorFormatError, match=message):
        parse_anchor_list(raw)


@pytest.mark.parametrize("limit", ["3", 3.5, None, [3], {"n": 3}, float("nan"), -1, True, False])
def test_a_chain_limit_that_is_not_a_non_negative_integer_is_refused(limit: object) -> None:
    raw = json.dumps({"certificates": [], "max_chain_length": limit}, allow_nan=True).encode()
    with pytest.raises(AnchorFormatError, match="max_chain_length"):
        parse_anchor_list(raw)


def test_the_index_of_the_bad_element_is_named() -> None:
    good = base64.b64encode(one_certificate()).decode()
    raw = json.dumps({"certificates": [good, good, "###"]}).encode()
    with pytest.raises(AnchorFormatError, match=r"certificates\[2\]"):
        parse_anchor_list(raw)


def test_a_zero_chain_limit_is_kept_not_dropped() -> None:
    """`0` is falsy; a truthiness test would turn a stated limit of zero into 'no limit stated'."""
    assert parse_anchor_list(body([], max_chain_length=0)).max_chain_length == 0


def test_duplicate_certificates_are_kept_as_listed() -> None:
    cert = one_certificate()
    assert parse_anchor_list(body([cert, cert])).certificates == (cert, cert)


@pytest.mark.parametrize("junk", ["\n", " ", "!", "\t", "\u00e9"])
def test_junk_inside_valid_base64_is_refused_not_skipped(junk: str) -> None:
    """`b64decode` without `validate=True` silently drops characters outside the alphabet, so a certificate with
    a newline or a stray `!` in its text would decode to the same bytes and the list would look clean."""
    good = base64.b64encode(one_certificate()).decode()
    assert good.isascii()
    middle = len(good) // 2
    raw = json.dumps(
        {"certificates": [good[:middle] + junk + good[middle:]]}, ensure_ascii=False
    ).encode()
    with pytest.raises(AnchorFormatError, match="is not base64"):
        parse_anchor_list(raw)


def test_each_failure_names_the_index_it_happened_at() -> None:
    good = base64.b64encode(one_certificate()).decode()
    for element, message in (
        (7, "a base64 string"),
        ("###", "not base64"),
        ("AAAA", "one DER certificate"),
    ):
        raw = json.dumps({"certificates": [good, element]}).encode()
        with pytest.raises(AnchorFormatError, match=rf"certificates\[1\].*{message}"):
            parse_anchor_list(raw)
