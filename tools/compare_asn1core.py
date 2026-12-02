# ruff: noqa: S311, S603, S607
"""Measure where ctspy's in-tree DER readers and asn1core agree, on the same inputs.

    python tools/compare_asn1core.py [--seed 20261202] [--count 20000]

This is a measurement, not a gate: it always exits 0 and takes no side. For each ctspy function that
asn1core's ROADMAP maps onto an asn1core counterpart, it runs both over the same inputs and puts every
input in one class:

    SAME           both accept and return the same value
    BOTH-REFUSE    both refuse (the error types are tallied, and they are different classes by construction)
    CTSPY-REFUSES  ctspy refuses and asn1core accepts
    ASN1-REFUSES   asn1core refuses and ctspy accepts
    DIFFER         both accept and return different values (the serious class: printed in full)

asn1core is run in each reading mode it offers for a certificate: `strict` is `der=True`, `lenient` is
`der=True, lenient_values=True`, and `ber` is `der=False, lenient_values=True`. Inputs are the real
certificates in `tests/fixtures` (the live-sct-signatures, live-scts and extra-data-layout evidence), a seeded
mutation corpus over them, and a hand-built set of the hazards ctspy's tests pin. The script reads fixtures
and imports two libraries; it opens no socket. Diagnostics (elapsed time, the asn1core checkout state) go to
stderr, so stdout is a pure function of the seed, the count, ctspy and asn1core.

The pairs are exactly the ones asn1core's `ROADMAP.md` names for ctspy; where asn1core has no single call
for a ctspy function the glue is written out in `_asn1_*` below so the reader can see what was assumed.
"""

from __future__ import annotations

import argparse
import base64
import json
import pathlib
import random
import re
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
for _path in (ROOT, ROOT.parent / "asn1core", ROOT.parent / "sigwire"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import asn1core  # noqa: E402
from asn1core import extensions as a_ext  # noqa: E402
from asn1core import keys as a_keys  # noqa: E402

from ctspy import certscan, ecdsa, entry, sct  # noqa: E402
from ctspy.errors import CtspyError  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
SCT_OID = "1.3.6.1.4.1.11129.2.4.2"
POISON_OID = "1.3.6.1.4.1.11129.2.4.3"
EKU_OID = "2.5.29.37"
GENERIC_OID = (
    "2.5.29.17"  # subjectAltName: present in the live certificates, so never the only extension
)

MODES: dict[str, dict[str, bool]] = {
    "strict": {"der": True, "lenient_values": False},
    "lenient": {"der": True, "lenient_values": True},
    "ber": {"der": False, "lenient_values": True},
}
CLASSES = ("SAME", "BOTH-REFUSE", "CTSPY-REFUSES", "ASN1-REFUSES", "DIFFER")
CODE = {"SAME": "=", "BOTH-REFUSE": "x", "CTSPY-REFUSES": "c", "ASN1-REFUSES": "a", "DIFFER": "!"}


# --------------------------------------------------------------------------------------------------------
# outcomes


@dataclass(frozen=True)
class Outcome:
    ok: bool
    value: Any = None
    error: str = ""  # class name, with `[rule]` for an asn1core CertificateError that names one
    message: str = ""
    expected: bool = True  # False when the exception is not one the library promises to raise


def _call(fn: Callable[..., Any], *args: Any, library: str, **kwargs: Any) -> Outcome:
    try:
        return Outcome(True, fn(*args, **kwargs))
    except Exception as exc:
        name = type(exc).__name__
        rule = getattr(exc, "rule", None)
        if rule:
            name += f"[{rule}]"
        expected = isinstance(exc, CtspyError if library == "ctspy" else asn1core.Asn1Error)
        return Outcome(False, None, name, str(exc), expected)


class _CallerCheckError(Exception):
    """A refusal written in this script's glue, standing for a check the caller must add itself."""


def _normal(message: str) -> str:
    return re.sub(r"\d+", "#", message)


# --------------------------------------------------------------------------------------------------------
# the two sides of each pair


def _ctspy_split(der: bytes) -> tuple[bytes, tuple[tuple[str, bool, bytes, bytes], ...]]:
    tbs, extensions = certscan.split_certificate(der)
    return tbs, tuple((e.oid, e.critical, e.value, der[e.span[0] : e.span[1]]) for e in extensions)


def _asn1_split(cert: Any) -> tuple[bytes, tuple[tuple[str, bool, bytes, bytes], ...]]:
    return cert.tbs_certificate, tuple(
        (e.dotted_oid, e.critical, e.value, e.raw) for e in cert.extensions
    )


def _asn1_eku(cert: Any) -> tuple[str, ...] | None:
    found = cert.extension(EKU_OID)
    if found is None:
        return None
    return tuple(".".join(map(str, arcs)) for arcs in a_ext.parse_extended_key_usage(found.value))


def _asn1_sct(cert: Any) -> bytes | None:
    found = cert.extension(SCT_OID)
    return None if found is None else a_ext.parse_sct_list(found.value)


def _asn1_is_precert(cert: Any) -> bool:
    found = cert.extension(POISON_OID)
    if found is None:
        return False
    return a_ext.parse_ct_poison(found.value)


# ROADMAP pairs, in the order printed. Each: (name, ctspy callable, asn1 kind). The asn1 side is built per
# input in `asn1_outcomes` because most of them share one `parse_certificate` call.
PAIRS = (
    "split_certificate ~ parse_certificate(...).extensions",
    "subject_public_key_info ~ x509.subject_public_key_info",
    "extended_key_usage ~ extension(2.5.29.37)+parse_extended_key_usage",
    "embedded_sct_list ~ extension(SCT)+parse_sct_list",
    "is_precertificate ~ extension(poison)+parse_ct_poison",
    "tbs_without_sct ~ x509.tbs_without_extension(SCT)",
    "precert_tbs ~ is-precert check+x509.tbs_without_extension(poison)",
    "tbs_without_extension(2.5.29.17) ~ x509.tbs_without_extension",
)
ECDSA_PAIR = "parse_der_signature ~ keys.parse_ecdsa_signature"


def ctspy_outcomes(der: bytes) -> list[Outcome]:
    return [
        _call(_ctspy_split, der, library="ctspy"),
        _call(certscan.subject_public_key_info, der, library="ctspy"),
        _call(certscan.extended_key_usage, der, library="ctspy"),
        _call(certscan.embedded_sct_list, der, library="ctspy"),
        _call(certscan.is_precertificate, der, library="ctspy"),
        _call(certscan.tbs_without_sct, der, library="ctspy"),
        _call(certscan.precert_tbs, der, library="ctspy"),
        _call(certscan.tbs_without_extension, der, GENERIC_OID, library="ctspy"),
    ]


def asn1_outcomes(der: bytes, mode: dict[str, bool]) -> list[Outcome]:
    parsed = _call(asn1core.parse_certificate, der, library="asn1core", **mode)

    def via(fn: Callable[[Any], Any]) -> Outcome:
        if not parsed.ok:
            return parsed
        return _call(fn, parsed.value, library="asn1core")

    def precert_tbs(_cert: Any) -> bytes:
        if not _asn1_is_precert(_cert):
            raise _CallerCheckError(
                "not a precertificate (glue check, asn1core would return the TBS unchanged)"
            )
        return asn1core.tbs_without_extension(der, POISON_OID, **mode)

    precert = via(precert_tbs)
    if not precert.ok and precert.error == "_CallerCheckError":
        precert = Outcome(False, None, "(glue: not-precert)", precert.message, True)
    return [
        via(_asn1_split),
        _call(asn1core.subject_public_key_info, der, library="asn1core", **mode),
        via(_asn1_eku),
        via(_asn1_sct),
        via(_asn1_is_precert),
        _call(asn1core.tbs_without_extension, der, SCT_OID, library="asn1core", **mode),
        precert,
        _call(asn1core.tbs_without_extension, der, GENERIC_OID, library="asn1core", **mode),
    ]


def ecdsa_outcomes(raw: bytes) -> tuple[Outcome, Outcome]:
    return (
        _call(ecdsa.parse_der_signature, raw, library="ctspy"),
        _call(a_keys.parse_ecdsa_signature, raw, library="asn1core"),
    )


# --------------------------------------------------------------------------------------------------------
# classification


def _flatten(value: Any, label: str = "") -> dict[str, Any]:
    if isinstance(value, tuple) and value and isinstance(value[0], (bytes, tuple)):
        out: dict[str, Any] = {}
        for index, item in enumerate(value):
            out.update(_flatten(item, f"{label}[{index}]"))
        return out
    return {label: value}


def _first_difference(left: Any, right: Any) -> str:
    """A short, index-free label for what differs, so differing inputs of one kind group together."""
    if isinstance(left, tuple) and isinstance(right, tuple) and left and right:
        if len(left) != len(right) and isinstance(left[0], bytes):
            pass
        if len(left) != len(right):
            return (
                f"count {len(left)} vs {len(right)}"
                if len(left) < 4 and len(right) < 4
                else "count"
            )
        for index, (lv, rv) in enumerate(zip(left, right, strict=True)):
            if lv != rv:
                return (
                    f"item {_first_difference(lv, rv)}"
                    if isinstance(lv, tuple)
                    else f"item {index}"
                )
        return "?"
    if isinstance(left, bytes) and isinstance(right, bytes):
        return "bytes (length differs)" if len(left) != len(right) else "bytes (same length)"
    return f"{type(left).__name__} vs {type(right).__name__}"


def classify(ours: Outcome, theirs: Outcome) -> tuple[str, str]:
    """(class, grouping signature)."""
    if ours.ok and theirs.ok:
        if ours.value == theirs.value:
            return "SAME", ""
        return "DIFFER", _first_difference(ours.value, theirs.value)
    if not ours.ok and not theirs.ok:
        mark = "" if ours.expected and theirs.expected else " (UNEXPECTED exception class)"
        return "BOTH-REFUSE", f"ctspy {ours.error} / asn1core {theirs.error}{mark}"
    if not ours.ok:
        mark = "" if ours.expected else " UNEXPECTED"
        return "CTSPY-REFUSES", f"{ours.error}{mark}: {_normal(ours.message)}"
    mark = "" if theirs.expected else " UNEXPECTED"
    return "ASN1-REFUSES", f"{theirs.error}{mark}: {_normal(theirs.message)}"


@dataclass
class Cell:
    """The counts and smallest examples for one pair in one mode."""

    counts: Counter[str] = field(default_factory=Counter)
    groups: dict[tuple[str, str], int] = field(default_factory=dict)
    smallest: dict[tuple[str, str], tuple[bytes, Outcome, Outcome, str]] = field(
        default_factory=dict
    )
    unexpected: Counter[str] = field(default_factory=Counter)

    def add(self, data: bytes, ours: Outcome, theirs: Outcome, label: str = "") -> str:
        klass, signature = classify(ours, theirs)
        self.counts[klass] += 1
        key = (klass, signature)
        self.groups[key] = self.groups.get(key, 0) + 1
        if klass != "SAME":
            best = self.smallest.get(key)
            if best is None or (len(data), data) < (len(best[0]), best[0]):
                self.smallest[key] = (data, ours, theirs, label)
        for side, outcome in (("ctspy", ours), ("asn1core", theirs)):
            if not outcome.ok and not outcome.expected:
                self.unexpected[f"{side}:{outcome.error}"] += 1
        return klass


# --------------------------------------------------------------------------------------------------------
# DER building blocks, for the hazards and the structure-aware mutator


def der_length(value: int) -> bytes:
    if value < 0x80:
        return bytes([value])
    body = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + der_length(len(content)) + content


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


SCT_OID_DER = bytes.fromhex("060A2B06010401D679020402")
POISON_OID_DER = bytes.fromhex("060A2B06010401D679020403")
KEY_USAGE_OID_DER = bytes.fromhex("0603551D0F")
EKU_OID_DER = bytes.fromhex("0603551D25")
SERVER_AUTH_DER = bytes.fromhex("06082B06010505070301")
SIG_ALG = bytes.fromhex("06082A8648CE3D040302")


def ext(oid_der: bytes, value: bytes, flag: bytes = b"") -> bytes:
    return seq(oid_der, flag, tlv(0x04, value))


TRUE = tlv(0x01, b"\xff")


def name(text: bytes = b"example", string_tag: int = 0x0C) -> bytes:
    return seq(tlv(0x31, seq(bytes.fromhex("0603550403"), tlv(string_tag, text))))


def tbs_body(
    extensions: bytes | None,
    *,
    version: bytes | None = None,
    subject: bytes | None = None,
    pre_extensions: bytes = b"",
    order: str = "normal",
) -> bytes:
    version = tlv(0xA0, tlv(0x02, b"\x02")) if version is None else version
    subject = name() if subject is None else subject
    fields = [
        tlv(0x02, b"\x01"),
        seq(SIG_ALG),
        name(),
        seq(tlv(0x17, b"250101000000Z"), tlv(0x17, b"260101000000Z")),
        subject,
        seq(seq(bytes.fromhex("06072A8648CE3D0201")), tlv(0x03, b"\x00\x04")),
    ]
    if order == "swapped":
        fields[0], fields[1] = fields[1], fields[0]
    parts = [version, *fields, pre_extensions]
    if extensions is not None:
        parts.append(extensions)
    return b"".join(parts)


def extensions_field(*items: bytes) -> bytes:
    return tlv(0xA3, seq(*items))


def certificate(tbs_contents: bytes, signature: bytes | None = None) -> bytes:
    signature = tlv(0x03, b"\x00\x00") if signature is None else signature
    return seq(seq(tbs_contents), seq(SIG_ALG), signature)


def hazards() -> list[tuple[str, bytes]]:
    san = ext(bytes.fromhex("0603551D11"), seq(tlv(0x82, b"example.test")))
    sct_ext = ext(SCT_OID_DER, tlv(0x04, b"\x00\x00"))
    poison = ext(POISON_OID_DER, b"\x05\x00", TRUE)
    eku_good = ext(EKU_OID_DER, seq(SERVER_AUTH_DER))

    def cert(*items: bytes, **kw: Any) -> bytes:
        return certificate(tbs_body(extensions_field(*items) if items else None, **kw))

    base = cert(san, sct_ext)
    outer_header = 2 if base[1] < 0x80 else 2 + (base[1] & 0x7F)
    outer_len = len(base) - outer_header
    padded_outer = b"\x30\x83" + outer_len.to_bytes(3, "big") + base[outer_header:]
    serial_padded = base.replace(tlv(0x02, b"\x01"), b"\x02\x81\x01\x01", 1)
    return [
        ("baseline: SAN + SCT list", base),
        ("baseline: SAN + poison", cert(san, poison)),
        ("duplicated SCT extension", cert(san, sct_ext, sct_ext)),
        ("duplicated poison extension", cert(san, poison, poison)),
        ("duplicated unrelated extension (SAN twice)", cert(san, san, sct_ext)),
        (
            "critical flag encoded 01 01 01, not FF",
            cert(san, ext(SCT_OID_DER, tlv(0x04, b"\x00\x00"), tlv(1, b"\x01"))),
        ),
        (
            "critical FALSE encoded 01 01 00 (a DER default)",
            cert(san, ext(SCT_OID_DER, tlv(0x04, b"\x00\x00"), tlv(1, b"\x00"))),
        ),
        ("trailing byte after the certificate", base + b"\x00"),
        ("trailing 3 bytes after the certificate", base + b"\x30\x00\x00"),
        ("outer SEQUENCE length non-minimal (83 form)", padded_outer),
        ("serial INTEGER length non-minimal (81 01)", serial_padded),
        (
            "extensions field present but empty ([3] { SEQUENCE {} })",
            certificate(tbs_body(tlv(0xA3, seq()))),
        ),
        ("the only extension is the SCT list", cert(sct_ext)),
        ("the only extension is the poison", cert(poison)),
        ("EKU serverAuth", cert(san, eku_good)),
        (
            "EKU value is an INTEGER, not a SEQUENCE",
            cert(san, ext(EKU_OID_DER, tlv(0x02, b"\x01"))),
        ),
        ("EKU is an empty SEQUENCE", cert(san, ext(EKU_OID_DER, seq()))),
        (
            "EKU SEQUENCE holds an INTEGER",
            cert(san, ext(EKU_OID_DER, seq(tlv(0x02, SERVER_AUTH_DER[2:])))),
        ),
        (
            "EKU SEQUENCE then a trailing byte",
            cert(san, ext(EKU_OID_DER, seq(SERVER_AUTH_DER) + b"\x00")),
        ),
        (
            "EKU holds an OID with a non-minimal arc (80 prefix)",
            cert(san, ext(EKU_OID_DER, seq(tlv(6, bytes.fromhex("2B8001"))))),
        ),
        ("EKU holds an empty OID", cert(san, ext(EKU_OID_DER, seq(tlv(6, b""))))),
        (
            "EKU holds a 2.999 OID (first arc 2, second 999)",
            cert(san, ext(EKU_OID_DER, seq(tlv(6, bytes.fromhex("8837"))))),
        ),
        ("certificate with no extensions field (v3)", certificate(tbs_body(None))),
        ("v1 certificate: no version, no extensions", certificate(tbs_body(None, version=b""))),
        ("v1 certificate that carries an extensions field", cert(san, sct_ext, version=b"")),
        (
            "version INTEGER 3 (v4, undefined)",
            cert(san, sct_ext, version=tlv(0xA0, tlv(0x02, b"\x03"))),
        ),
        ("version slot holds no INTEGER", cert(san, sct_ext, version=tlv(0xA0, b""))),
        (
            "v2 certificate with issuerUniqueID",
            certificate(
                tbs_body(
                    extensions_field(san),
                    version=tlv(0xA0, tlv(0x02, b"\x01")),
                    pre_extensions=tlv(0x81, b"\x00\x01"),
                )
            ),
        ),
        ("TBS fields swapped (signature before serial)", cert(san, sct_ext, order="swapped")),
        (
            "a second extensions field",
            certificate(
                tbs_body(extensions_field(san, sct_ext), pre_extensions=b"") + extensions_field(san)
            ),
        ),
        (
            "SCT extension value is not wrapped in an inner OCTET STRING",
            cert(san, ext(SCT_OID_DER, b"\x00\x00")),
        ),
        (
            "SCT extension inner OCTET STRING then a trailing byte",
            cert(san, ext(SCT_OID_DER, tlv(0x04, b"\x00\x00") + b"\x00")),
        ),
        ("SCT extension inner OCTET STRING is empty", cert(san, ext(SCT_OID_DER, tlv(0x04, b"")))),
        ("SCT extension value is an empty SEQUENCE", cert(san, ext(SCT_OID_DER, seq()))),
        ("poison value is 30 00, not NULL", cert(san, ext(POISON_OID_DER, seq(), TRUE))),
        ("poison value is 05 00 but not critical", cert(san, ext(POISON_OID_DER, b"\x05\x00"))),
        ("poison value is empty", cert(san, ext(POISON_OID_DER, b"", TRUE))),
        (
            "subject PrintableString holding '&' (outside its alphabet)",
            cert(san, sct_ext, subject=name(b"a&b", 0x13)),
        ),
        (
            "subject IA5String holding a byte >= 0x80",
            cert(san, sct_ext, subject=name(b"a\xe9b", 0x16)),
        ),
        (
            "subject UTF8String holding invalid UTF-8",
            cert(san, sct_ext, subject=name(b"a\xffb", 0x0C)),
        ),
        (
            "signature BIT STRING with 1 unused bit",
            certificate(tbs_body(extensions_field(san, sct_ext)), tlv(0x03, b"\x01\x00")),
        ),
        (
            "signature value is an OCTET STRING",
            certificate(tbs_body(extensions_field(san, sct_ext)), tlv(0x04, b"\x00")),
        ),
        (
            "extension OID is an empty OBJECT IDENTIFIER",
            cert(san, seq(tlv(6, b""), tlv(4, b"\x00"))),
        ),
        ("extension is only an OID", cert(san, seq(SCT_OID_DER))),
        ("extension has four members", cert(san, seq(SCT_OID_DER, TRUE, TRUE, tlv(4, b"")))),
        (
            "extension critical flag is not a BOOLEAN",
            cert(san, seq(SCT_OID_DER, tlv(2, b"\xff"), tlv(4, b"\x00\x00"))),
        ),
        ("outer SEQUENCE with indefinite length", b"\x30\x80" + base[outer_header:] + b"\x00\x00"),
        (
            "multi-byte tag on the extensions field",
            certificate(tbs_body(b"\xbf\x03" + extensions_field(san, sct_ext)[1:])),
        ),
        ("empty input", b""),
        ("one byte", b"\x30"),
        (
            "outer SEQUENCE holds only the TBSCertificate (no algorithm, no signature)",
            seq(seq(tbs_body(extensions_field(san, sct_ext)))),
        ),
        (
            "outer SEQUENCE: TBSCertificate then a stray NULL",
            seq(seq(tbs_body(extensions_field(san, sct_ext))), tlv(0x05, b"")),
        ),
        ("empty SEQUENCE", b"\x30\x00"),
        (
            "validity holds an unparseable UTCTime",
            certificate(
                tbs_body(extensions_field(san, sct_ext)).replace(b"250101000000Z", b"259999999999Z")
            ),
        ),
    ]


# --------------------------------------------------------------------------------------------------------
# the corpus


def real_certificates() -> list[tuple[str, bytes]]:
    seen: dict[bytes, str] = {}

    def add(label: str, der: bytes) -> None:
        seen.setdefault(der, label)

    signed = json.loads((FIXTURES / "live-sct-signatures.json").read_text("utf-8"))["cases"]
    for index, case in enumerate(signed):
        add(f"live-sct-signatures[{index}].certificate", base64.b64decode(case["certificate"]))
        add(
            f"live-sct-signatures[{index}].issuer_certificate",
            base64.b64decode(case["issuer_certificate"]),
        )
    for index, doc in enumerate(
        json.loads((FIXTURES / "live-scts.json").read_text("utf-8"))["documents"]
    ):
        if "cert_der" in doc:
            add(f"live-scts[{index}].cert_der", base64.b64decode(doc["cert_der"]))
    layout = json.loads((FIXTURES / "extra-data-layout.json").read_text("utf-8"))["entries"]
    for index, item in enumerate(layout):
        leaf = entry.MerkleTreeLeaf.parse(base64.b64decode(item["leaf_input"]))
        stored = entry.parse_extra_data(leaf, base64.b64decode(item["extra_data"]))
        add(f"extra-data-layout[{index}].{item['kind']}", stored.certificate)
        for position, link in enumerate(stored.chain):
            add(f"extra-data-layout[{index}].chain[{position}]", link)
    return [(label, der) for der, label in seen.items()]


def real_signatures() -> list[tuple[str, bytes]]:
    out = []
    for index, case in enumerate(
        json.loads((FIXTURES / "live-sct-signatures.json").read_text("utf-8"))["cases"]
    ):
        out.append(
            (
                f"live-sct-signatures[{index}].sct.signature",
                sct.parse(base64.b64decode(case["sct"])).signature,
            )
        )
    return out


@dataclass
class Node:
    tag: int
    children: list[Node] | None = None
    content: bytes = b""
    pad: int = 0
    indefinite: bool = False

    def encode(self) -> bytes:
        body = (
            b"".join(c.encode() for c in self.children)
            if self.children is not None
            else self.content
        )
        if self.indefinite:
            return bytes([self.tag, 0x80]) + body + b"\x00\x00"
        if self.pad == 0:
            return tlv(self.tag, body)
        count = max(1, (len(body).bit_length() + 7) // 8) + self.pad
        return bytes([self.tag, 0x80 | count]) + len(body).to_bytes(count, "big") + body


def _read_nodes(data: bytes, depth: int) -> list[Node] | None:
    """The whole of `data` as definite-length TLVs with one-byte tags, or None."""
    out: list[Node] = []
    cursor = 0
    while cursor < len(data):
        if cursor + 2 > len(data):
            return None
        tag = data[cursor]
        if tag & 0x1F == 0x1F:
            return None
        first = data[cursor + 1]
        position = cursor + 2
        if first < 0x80:
            length, pad = first, 0
        else:
            count = first & 0x7F
            if count == 0 or count > 3 or position + count > len(data):
                return None
            length = int.from_bytes(data[position : position + count], "big")
            position += count
            minimal = max(1, (length.bit_length() + 7) // 8) if length >= 0x80 else 0
            pad = count if length < 0x80 else count - minimal
        if position + length > len(data):
            return None
        content = data[position : position + length]
        node = Node(tag, None, content, pad)
        if depth < 12 and (tag & 0x20 or tag == 0x04) and content:
            children = _read_nodes(content, depth + 1)
            if children is not None:
                node.children = children
        out.append(node)
        cursor = position + length
    return out


def read_tree(data: bytes) -> Node | None:
    nodes = _read_nodes(data, 0)
    if nodes is None or len(nodes) != 1:
        return None
    return nodes[0] if nodes[0].encode() == data else None


def _all_nodes(root: Node) -> list[Node]:
    out = [root]
    for child in root.children or []:
        out.extend(_all_nodes(child))
    return out


TAGS = (
    0x30,
    0x31,
    0x02,
    0x04,
    0x06,
    0x01,
    0x03,
    0x05,
    0x0C,
    0x13,
    0x16,
    0x17,
    0xA0,
    0xA1,
    0xA2,
    0xA3,
    0x81,
    0x82,
)


def mutate_bytes(rng: random.Random, seed: bytes) -> bytes:
    """The mutator of tests/test_parsers_only_raise_ctspy_errors.py, kept operation for operation."""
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
            data[rng.randrange(len(data))] = rng.choice([0, 0x7F, 0x80, 0x81, 0xFF])
        else:
            data += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 4)))
    return bytes(data)


def mutate_tree(rng: random.Random, seed: bytes) -> bytes:
    """A structure-aware mutant: change the shape, then re-encode every enclosing length correctly."""
    root = read_tree(seed)
    if root is None:
        return mutate_bytes(rng, seed)
    for _ in range(rng.choice([1, 1, 1, 2, 3])):
        nodes = _all_nodes(root)
        target = rng.choice(nodes)
        kind = rng.randrange(8)
        if kind == 0:
            target.tag = rng.choice(TAGS)
        elif kind == 1 and target.children:
            target.children.insert(
                rng.randrange(len(target.children) + 1), rng.choice(target.children)
            )
        elif kind == 2 and target.children:
            del target.children[rng.randrange(len(target.children))]
        elif kind == 3 and target.children and len(target.children) > 1:
            i = rng.randrange(len(target.children) - 1)
            target.children[i], target.children[i + 1] = target.children[i + 1], target.children[i]
        elif kind == 4:
            target.pad = rng.choice([1, 1, 2])
        elif kind == 5 and target.children is None:
            body = bytearray(target.content)
            choice = rng.randrange(4)
            if choice == 0 and body:
                body[rng.randrange(len(body))] ^= 1 << rng.randrange(8)
            elif choice == 1:
                body = bytearray()
            elif choice == 2:
                body += bytes([rng.randrange(256)])
            elif body:
                del body[-1]
            target.content = bytes(body)
        elif kind == 6:
            target.indefinite = True
        elif (
            kind == 7 and target.children is not None and target.tag == 0x30 and target is not root
        ):
            target.children = []
    out = root.encode()
    return mutate_bytes(rng, out) if rng.random() < 0.15 else out


def mutants(rng: random.Random, seeds: list[bytes], count: int) -> list[bytes]:
    out = []
    for _ in range(count):
        seed = rng.choice(seeds)
        out.append(mutate_bytes(rng, seed) if rng.random() < 0.4 else mutate_tree(rng, seed))
    return out


def ecdsa_hazards(rng: random.Random) -> list[tuple[str, bytes]]:
    def integer(octets: bytes) -> bytes:
        return tlv(0x02, octets)

    def padded(value: int) -> bytes:
        return value.to_bytes(32, "big")

    r = padded(rng.getrandbits(255) | (1 << 254))  # high bit clear, 32 octets
    s = padded(rng.getrandbits(255) | (1 << 254))
    high = bytes([0x81]) + r[1:]  # a top bit set, so DER needs a 00 pad
    good = seq(integer(r), integer(s))
    return [
        ("r and s, 32 octets, high bit clear", good),
        (
            "r with its top bit set, correctly padded with 00",
            seq(integer(b"\x00" + high), integer(s)),
        ),
        ("r with its top bit set, NOT padded (a negative INTEGER)", seq(integer(high), integer(s))),
        ("r with a redundant 00 pad", seq(integer(b"\x00" + r), integer(s))),
        ("r is zero", seq(integer(b"\x00"), integer(s))),
        ("s is zero", seq(integer(r), integer(b"\x00"))),
        ("r is -1 (FF)", seq(integer(b"\xff"), integer(s))),
        ("r is empty INTEGER", seq(integer(b""), integer(s))),
        ("r is 1 and s is 1", seq(integer(b"\x01"), integer(b"\x01"))),
        (
            "r and s 40 octets (larger than a P-256 order)",
            seq(integer(b"\x01" + bytes(39)), integer(b"\x01" + bytes(39))),
        ),
        ("trailing byte after the SEQUENCE", good + b"\x00"),
        ("one INTEGER only", seq(integer(r))),
        ("three INTEGERs", seq(integer(r), integer(s), integer(b"\x01"))),
        ("a byte after s inside the SEQUENCE", seq(integer(r), integer(s), b"\x00")),
        ("r is an OCTET STRING", seq(tlv(0x04, r), integer(s))),
        ("outer length as 81 xx, below 128 (non-minimal)", b"\x30\x81" + good[1:2] + good[2:]),
        ("outer length as 82 00 xx (non-minimal)", b"\x30\x82\x00" + good[1:2] + good[2:]),
        ("indefinite outer length", b"\x30\x80" + good[2:] + b"\x00\x00"),
        ("not a SEQUENCE: a SET", b"\x31" + good[1:]),
        ("empty input", b""),
        ("empty SEQUENCE", b"\x30\x00"),
    ]


# --------------------------------------------------------------------------------------------------------
# reporting


def hexs(data: bytes) -> str:
    return data.hex() if data else "(empty)"


def show(value: Any, full: bool) -> str:
    if isinstance(value, bytes):
        text = value.hex() if full or len(value) <= 48 else value.hex()[:96] + "..."
        return f"bytes[{len(value)}] {text}"
    if isinstance(value, tuple):
        return "(" + ", ".join(show(v, full) for v in value) + ")"
    return repr(value)


def describe(outcome: Outcome, full: bool = False) -> str:
    if outcome.ok:
        return show(outcome.value, full)
    return f"REFUSES {outcome.error}: {outcome.message}"


def print_table(title: str, rows: list[tuple[str, dict[str, Cell]]], modes: list[str]) -> None:
    print(title)
    print(f"{'pair':<70} {'asn1core':<8} " + " ".join(f"{c:>13}" for c in CLASSES))
    for pair, cells in rows:
        for mode in modes:
            cell = cells[mode]
            counts = " ".join(f"{cell.counts[c]:>13}" for c in CLASSES)
            print(f"{pair:<70} {mode:<8} {counts}")
    print()


def print_groups(
    title: str, rows: list[tuple[str, dict[str, Cell]]], modes: list[str], limit: int
) -> None:
    """Each non-SAME class, grouped by signature, with the smallest example of each group."""
    print(title)
    for pair, cells in rows:
        for mode in modes:
            cell = cells[mode]
            keys = [k for k in cell.groups if k[0] != "SAME"]
            if not keys:
                continue
            print(f"-- {pair} [asn1core {mode}]")
            for klass in CLASSES[1:]:
                group = sorted(
                    ((count, key) for key, count in cell.groups.items() if key[0] == klass),
                    key=lambda item: (-item[0], item[1][1]),
                )
                for rank, (count, key) in enumerate(group):
                    data, ours, theirs, label = cell.smallest[key]
                    full = klass == "DIFFER"
                    if klass == "BOTH-REFUSE" and rank >= limit:
                        continue
                    if rank >= limit and klass != "DIFFER":
                        continue
                    print(f"   {klass}  x{count}  {key[1]}")
                    if klass == "BOTH-REFUSE":
                        continue
                    print(
                        f"      smallest input ({len(data)} octets): {hexs(data) if len(data) <= 400 else hexs(data[:400]) + '...'}"
                    )
                    if label:
                        print(f"      hazard: {label}")
                    print(f"      ctspy:    {describe(ours, full)}")
                    print(f"      asn1core: {describe(theirs, full)}")
            if cell.unexpected:
                print(f"   unexpected exception classes: {dict(sorted(cell.unexpected.items()))}")
    print()


def git_state(path: pathlib.Path) -> str:
    try:
        head = subprocess.run(
            ["git", "-C", str(path), "log", "-1", "--format=%H"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "-C", str(path), "status", "--short"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
    except OSError:
        return "git unavailable"
    return f"{head} dirty={'yes: ' + dirty.replace(chr(10), '; ') if dirty else 'no'}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--seed", type=int, default=20261202, help="seed of the mutation corpus (default 20261202)"
    )
    parser.add_argument(
        "--count", type=int, default=20000, help="mutants per function pair (default 20000)"
    )
    parser.add_argument(
        "--examples", type=int, default=3, help="groups per class shown for the mutation corpus"
    )
    args = parser.parse_args()
    started = time.perf_counter()
    print(
        f"seed={args.seed} count={args.count} asn1core modes: "
        + ", ".join(f"{k}={v}" for k, v in MODES.items())
    )
    print(
        f"asn1core imported from {pathlib.Path(asn1core.__file__).parent.name}/ (state on stderr)"
    )
    print(f"asn1core.__version__={asn1core.__version__}")
    print(file=sys.stdout)
    print(f"asn1core: {git_state(ROOT.parent / 'asn1core')}", file=sys.stderr)
    print(f"ctspy: {git_state(ROOT)}", file=sys.stderr)

    mode_names = list(MODES)
    certs = real_certificates()
    seeds = [der for _, der in certs]
    print(
        f"real certificates: {len(certs)} distinct DER blobs (live-sct-signatures, live-scts, extra-data-layout)"
    )
    corpus_rng = random.Random(args.seed)

    def fresh() -> list[tuple[str, dict[str, Cell]]]:
        return [(pair, {m: Cell() for m in mode_names}) for pair in PAIRS]

    def feed(
        rows: list[tuple[str, dict[str, Cell]]],
        data: bytes,
        ours: list[Outcome],
        label: str = "",
    ) -> list[str]:
        """Run asn1core in every mode on `data`; return the class code row for the hazard table."""
        codes = [[] for _ in PAIRS]
        for mode_name, mode in MODES.items():
            theirs = asn1_outcomes(data, mode)
            for index, (_, cells) in enumerate(rows):
                klass = cells[mode_name].add(data, ours[index], theirs[index], label)
                codes[index].append(CODE[klass])
        return ["/".join(c) for c in codes]

    # 1. the real certificates
    real_rows = fresh()
    for label, der in certs:
        feed(real_rows, der, ctspy_outcomes(der), label)
    print_table("== real certificates (all inputs, counts of inputs)", real_rows, mode_names)
    print_groups("== real certificates: disagreements", real_rows, mode_names, 3)

    # 2. hand-built hazards
    haz = hazards()
    haz_rows = fresh()
    print(
        "== hand-built hazards: class per pair, asn1core strict/lenient/ber  (= same, x both refuse, c ctspy refuses only, a asn1core refuses only, ! differ)"
    )
    short = ["split", "spki", "eku", "sct", "isprec", "tbs-sct", "precert", "tbs-san"]
    print(f"{'hazard':<72} " + " ".join(f"{s:<9}" for s in short))
    for label, der in haz:
        row = feed(haz_rows, der, ctspy_outcomes(der), label)
        print(f"{label:<72} " + " ".join(f"{c:<9}" for c in row))
    print()
    print_table("== hand-built hazards (counts of inputs)", haz_rows, mode_names)
    print_groups(
        "== hand-built hazards: disagreements, smallest example per group", haz_rows, mode_names, 6
    )

    # 3. the mutation corpus
    mutated = mutants(corpus_rng, seeds, args.count)
    mut_rows = fresh()
    for data in mutated:
        feed(mut_rows, data, ctspy_outcomes(data))
    print_table(
        f"== mutation corpus (seed {args.seed}, {args.count} mutants of the real certificates, same mutants for every pair)",
        mut_rows,
        mode_names,
    )
    print_groups(
        "== mutation corpus: disagreements, most frequent groups, smallest example of each",
        mut_rows,
        mode_names,
        args.examples,
    )

    # 4. ecdsa signatures
    sig_rng = random.Random(args.seed + 1)
    sig_seeds = [raw for _, raw in real_signatures()] + [raw for _, raw in ecdsa_hazards(sig_rng)]
    cells = {"default": Cell()}
    print(
        "== ecdsa.parse_der_signature ~ keys.parse_ecdsa_signature (asn1core has no mode switch here)"
    )
    print(
        "real SCT signatures and hand-built hazards (class code, ctspy result / asn1core result):"
    )
    for label, raw in real_signatures() + ecdsa_hazards(random.Random(args.seed + 1)):
        ours, theirs = ecdsa_outcomes(raw)
        klass = cells["default"].add(raw, ours, theirs, label)
        print(
            f"  {CODE[klass]} {label:<62} ctspy: {describe(ours)[:60]:<60} asn1core: {describe(theirs)[:70]}"
        )
    ecdsa_total = Cell()
    for _ in range(args.count):
        raw = (
            mutate_bytes(sig_rng, sig_rng.choice(sig_seeds))
            if sig_rng.random() < 0.5
            else mutate_tree(sig_rng, sig_rng.choice(sig_seeds))
        )
        ours, theirs = ecdsa_outcomes(raw)
        ecdsa_total.add(raw, ours, theirs)
    print()
    print_table(
        "== ecdsa real signatures and hazards (counts of inputs)",
        [(ECDSA_PAIR, cells)],
        ["default"],
    )
    print_table(
        f"== ecdsa mutation corpus ({args.count} mutants of the real and hand-built signatures)",
        [(ECDSA_PAIR, {"default": ecdsa_total})],
        ["default"],
    )
    print_groups(
        "== ecdsa mutation corpus: disagreements",
        [(ECDSA_PAIR, {"default": ecdsa_total})],
        ["default"],
        args.examples,
    )

    print(
        "unexpected exception classes (not CtspyError / Asn1Error): none seen"
        if not any(
            c.unexpected for _, cells_ in real_rows + haz_rows + mut_rows for c in cells_.values()
        )
        and not ecdsa_total.unexpected
        else "unexpected exception classes were seen; see the groups above marked UNEXPECTED"
    )
    print(f"elapsed {time.perf_counter() - started:.1f}s", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
