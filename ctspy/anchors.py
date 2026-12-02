"""The log's accepted roots: RFC 6962 §4.7 get-roots and RFC 9162 §5.7 get-anchors.

Both answers are a JSON object whose `certificates` member is an array of base64 DER
certificates. get-anchors may also carry `max_chain_length`. Neither object has a signature
field, and RFC 9162 §5.7 states that this data is not signed. A caller that treats a parsed
list as authentic has gone past what these bytes can support.

The RFC section numbers and the "not signed" statement above are the module author's and have not been re-read
against the RFC text (the RFC library was empty on 2026-12-02); the ROADMAP row says so until they are.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass

from .certscan import CertScanError, split_certificate
from .errors import CtspyError

__all__ = ["AnchorFormatError", "AnchorList", "parse_anchor_list"]


class AnchorFormatError(CtspyError, ValueError):
    """The body is not the certificates array those two endpoints define."""


@dataclass(frozen=True)
class AnchorList:
    """One get-roots or get-anchors body, decoded and framed as certificates.

    `certificates` are the original DER bytes, in the order the array listed them.
    `max_chain_length` is set only when the object carries that member.
    """

    certificates: tuple[bytes, ...]
    max_chain_length: int | None


def parse_anchor_list(body: bytes) -> AnchorList:
    """Decode one get-roots or get-anchors body.

    Each array element must be standard base64 of exactly one DER certificate. A
    certificate the structure walk cannot place is refused rather than skipped, because
    a hole in the list is a different artifact from the list the log sent.
    """
    try:
        document = json.loads(body)
    except (ValueError, RecursionError) as exc:
        # ValueError covers JSONDecodeError and the UnicodeDecodeError that bytes which are not UTF-8 raise
        # first; RecursionError is what a deeply nested body raises, and a hostile log may send one.
        raise AnchorFormatError("the anchor list is not JSON") from exc
    if not isinstance(document, dict):
        raise AnchorFormatError("the anchor list is not a JSON object")
    encoded = document.get("certificates")
    if not isinstance(encoded, list):
        raise AnchorFormatError("certificates is not an array")
    certificates: list[bytes] = []
    for index, item in enumerate(encoded):
        if not isinstance(item, str) or item == "":
            raise AnchorFormatError(f"certificates[{index}] is not a base64 string")
        try:
            der = base64.b64decode(item, validate=True)
        except ValueError as exc:  # binascii.Error, and the plain ValueError a non-ASCII str raises
            raise AnchorFormatError(f"certificates[{index}] is not base64") from exc
        try:
            split_certificate(der)
        except CertScanError as exc:
            raise AnchorFormatError(f"certificates[{index}] is not one DER certificate") from exc
        certificates.append(der)
    return AnchorList(tuple(certificates), _chain_limit(document))


def _chain_limit(document: dict[str, object]) -> int | None:
    if "max_chain_length" not in document:
        return None
    limit = document["max_chain_length"]
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise AnchorFormatError("max_chain_length is not a non-negative integer")
    return limit
