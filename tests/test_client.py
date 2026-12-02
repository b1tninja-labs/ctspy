"""`client.add_chain`: the v1 submission endpoints of RFC 6962 sections 4.1 and 4.2, sans-IO.

The precertificate cases carry **real log signatures**: the six SCTs in `live-sct-signatures.json` were
issued by six production logs for the precertificates of six live certificates. Those precertificates
were not captured, so each one is rebuilt here from its final certificate: the SCT extension is replaced by
the poison extension, and the test asserts that the rebuilt precertificate's poison-stripped TBS is byte for
byte the final certificate's SCT-stripped TBS, which is exactly what RFC 6962 section 3.2 says the log signed.
Its CA signature is left as the final certificate's and is not checked by anything here. The log's JSON answer
is re-serialised from the real SCT's fields, so what is exercised is the response decoding and the leaf
rebuild against a genuine signature.

The `add-chain` (x509) case and the Precertificate Signing Certificate case are SYNTHETIC: keys and
certificates generated in the test, because no captured `add-chain` response exists in the fixtures.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import pathlib
import secrets

import pytest
from asn1core import build
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ctspy import certscan, client, sct
from ctspy.ecdsa import EcdsaKey
from ctspy.entry import MerkleTreeLeaf, PrecertEntry, TimestampedEntry, X509Entry
from ctspy.errors import VerificationError

FIXTURE = json.loads(
    (pathlib.Path(__file__).parent / "fixtures" / "live-sct-signatures.json").read_text(
        encoding="utf-8"
    )
)
CASES = FIXTURE["cases"]
LOG = "https://log.example/prefix/"
# RFC 5758 section 3.2: ecdsa-with-SHA256, parameters absent.
ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2"
# RFC 6962 section 3.1 paragraph 2: critical extension 1.3.6.1.4.1.11129.2.4.3 whose value is ASN.1 NULL.
POISON = bytes.fromhex("3013060a2b06010401d679020403" + "0101ff" + "04020500")


def _length(value: int) -> bytes:
    if value < 0x80:
        return bytes([value])
    body = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(data: bytes, at: int) -> tuple[int, int]:
    """(content_start, element_end) of the DER element at `at`."""
    first = data[at + 1]
    if first < 0x80:
        return at + 2, at + 2 + first
    count = first & 0x7F
    start = at + 2 + count
    return start, start + int.from_bytes(data[at + 2 : start], "big")


def precert_from_final(final: bytes) -> bytes:
    """The final certificate with its SCT extension swapped for the poison extension, appended last."""
    tbs = certscan.tbs_without_sct(final)
    body_start, body_end = _tlv(tbs, 0)
    cursor = body_start
    while tbs[cursor] != 0xA3:
        cursor = _tlv(tbs, cursor)[1]
    a3_content, a3_end = _tlv(tbs, cursor)
    seq_content, seq_end = _tlv(tbs, a3_content)
    extensions = tbs[seq_content:seq_end] + POISON
    sequence = b"\x30" + _length(len(extensions)) + extensions
    wrapper = b"\xa3" + _length(len(sequence)) + sequence
    body = tbs[body_start:cursor] + wrapper + tbs[a3_end:body_end]
    new_tbs = b"\x30" + _length(len(body)) + body
    cert_content, cert_end = _tlv(final, 0)
    tail = final[_tlv(final, cert_content)[1] : cert_end]  # signatureAlgorithm and signatureValue
    content = new_tbs + tail
    return b"\x30" + _length(len(content)) + content


def response_for(item: sct.SignedCertificateTimestamp, **override: object) -> bytes:
    """The JSON body section 4.1 defines, carrying `item`'s fields."""
    signed = (
        bytes([item.hash_algorithm, item.signature_algorithm])
        + len(item.signature).to_bytes(2, "big")
        + item.signature
    )
    answer: dict[str, object] = {
        "sct_version": item.version,
        "id": base64.b64encode(item.log_id).decode(),
        "timestamp": item.timestamp,
        "extensions": base64.b64encode(item.extensions).decode(),
        "signature": base64.b64encode(signed).decode(),
    }
    answer.update(override)
    return json.dumps(answer).encode()


class Log:
    """A transport that records what was sent and answers with a fixed body."""

    def __init__(self, body: bytes) -> None:
        self.body = body
        self.sent: list[tuple[str, bytes]] = []

    async def post(self, url: str, body: bytes) -> bytes:
        self.sent.append((url, body))
        return self.body


def case_id(case: dict) -> str:
    return f"{case['host']}-{case['log'].split()[0]}"


@pytest.mark.parametrize("case", CASES, ids=case_id)
async def test_add_chain(case: dict) -> None:
    """A real log's SCT for a precertificate verifies through `add-pre-chain`, and the request is section 4.2's."""
    final = base64.b64decode(case["certificate"])
    issuer = base64.b64decode(case["issuer_certificate"])
    precert = precert_from_final(final)
    assert certscan.is_precertificate(precert)
    assert certscan.precert_tbs(precert) == certscan.tbs_without_sct(final)
    real = sct.parse(base64.b64decode(case["sct"]))
    log = Log(response_for(real))
    key = EcdsaKey.from_spki(base64.b64decode(case["log_key"]))

    result = await client.add_chain(LOG, [precert, issuer], post=log.post, log_key=key)

    assert result.verified is True, result.reason
    assert result.endpoint == client.ADD_PRE_CHAIN
    assert result.sct == real
    [(url, body)] = log.sent
    assert url == "https://log.example/prefix/ct/v1/add-pre-chain"
    assert [base64.b64decode(item) for item in json.loads(body)["chain"]] == [precert, issuer]


@pytest.mark.parametrize("case", CASES[:2], ids=case_id)
async def test_a_tampered_sct_from_the_log_raises(case: dict) -> None:
    final = base64.b64decode(case["certificate"])
    issuer = base64.b64decode(case["issuer_certificate"])
    real = sct.parse(base64.b64decode(case["sct"]))
    key = EcdsaKey.from_spki(base64.b64decode(case["log_key"]))
    later = Log(response_for(real, timestamp=real.timestamp + 1))
    with pytest.raises(VerificationError):
        await client.add_chain(
            LOG, [precert_from_final(final), issuer], post=later.post, log_key=key
        )
    # Without a key nothing is checked, and the answer says so rather than claiming success.
    unchecked = await client.add_chain(LOG, [precert_from_final(final), issuer], post=later.post)
    assert unchecked.verified is None
    assert unchecked.sct is not None


def _certificate(
    subject: str,
    key: ec.EllipticCurvePrivateKey,
    signer: ec.EllipticCurvePrivateKey,
    *,
    eku: list[str] | None = None,
    poison: bool = False,
) -> bytes:
    """SYNTHETIC: a P-256 certificate built with `asn1core.build` and signed with a generated key.

    asn1core encodes and never signs: `cryptography` only makes the ECDSA signature over the TBS bytes.
    """
    now = datetime.datetime(2026, 11, 1, tzinfo=datetime.UTC)
    name = build.name(("CN", subject))
    extensions = [build.basic_constraints(critical=True)]
    if eku:
        extensions.append(build.extended_key_usage(*eku))
    if poison:
        # RFC 6962 section 3.1 paragraph 2: critical, extnValue an ASN.1 NULL.
        extensions.append(build.extension(certscan.POISON_OID, build.null(), critical=True))
    algorithm = build.algorithm_identifier(ECDSA_WITH_SHA256)
    tbs = build.tbs_certificate(
        serial=secrets.randbits(63) | 1,
        signature_algorithm=algorithm,
        issuer=name,
        not_before=now,
        not_after=now + datetime.timedelta(days=30),
        subject=name,
        subject_public_key_info=key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        extensions=extensions,
    )
    return build.certificate(tbs, algorithm, signer.sign(tbs, ec.ECDSA(hashes.SHA256())))


def _signed_sct(
    log_key: ec.EllipticCurvePrivateKey,
    leaf_entry: X509Entry | PrecertEntry,
    extensions: bytes = b"",
) -> sct.SignedCertificateTimestamp:
    spki = log_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    stamped = TimestampedEntry(timestamp=1_762_000_000_000, entry=leaf_entry, extensions=extensions)
    leaf = MerkleTreeLeaf.parse(b"\x00\x00" + stamped.transcript())
    signature = log_key.sign(leaf.sct_transcript(), ec.ECDSA(hashes.SHA256()))
    return sct.SignedCertificateTimestamp(
        version=0,
        log_id=hashlib.sha256(spki).digest(),
        timestamp=stamped.timestamp,
        extensions=extensions,
        signature=signature,
    )


def _ecdsa_key(private: ec.EllipticCurvePrivateKey) -> EcdsaKey:
    return EcdsaKey.from_spki(
        private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


async def test_a_certificate_goes_to_add_chain_and_its_sct_verifies() -> None:
    """SYNTHETIC: an x509_entry SCT signed by a generated log key."""
    ca = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    certificate = _certificate("leaf.example", leaf_key, ca)
    issuer = _certificate("ca.example", ca, ca)
    log_private = ec.generate_private_key(ec.SECP256R1())
    log = Log(response_for(_signed_sct(log_private, X509Entry(certificate))))

    result = await client.add_chain(
        LOG.rstrip("/"), [certificate, issuer], post=log.post, log_key=_ecdsa_key(log_private)
    )

    assert result.verified is True
    assert result.endpoint == client.ADD_CHAIN
    assert log.sent[0][0] == "https://log.example/prefix/ct/v1/add-chain"
    # A different log's key is a different log ID: refused, not credited.
    other = _ecdsa_key(ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(VerificationError):
        await client.add_chain(LOG, [certificate, issuer], post=log.post, log_key=other)


async def test_a_precertificate_after_the_first_element_is_refused_before_sending() -> None:
    """RFC 6962 erratum 3686 (verified): only the first element of an add-pre-chain may be a precertificate."""
    ca = ec.generate_private_key(ec.SECP256R1())
    precert = _certificate("leaf.example", ec.generate_private_key(ec.SECP256R1()), ca, poison=True)
    log = Log(b"{}")
    with pytest.raises(client.SubmissionError, match="erratum 3686"):
        await client.add_chain(LOG, [precert, precert], post=log.post)
    with pytest.raises(client.SubmissionError):
        await client.add_chain(LOG, [], post=log.post)
    assert log.sent == []


async def test_a_precertificate_signing_certificate_leaves_the_sct_undecided() -> None:
    """SYNTHETIC: with a section 3.1 Precertificate Signing Certificate as chain[1] the log rewrites the TBS."""
    psc_oid = certscan.PRECERT_SIGNING_OID
    ca = ec.generate_private_key(ec.SECP256R1())
    psc_key = ec.generate_private_key(ec.SECP256R1())
    psc = _certificate("psc.example", psc_key, ca, eku=[psc_oid])
    precert = _certificate(
        "leaf.example", ec.generate_private_key(ec.SECP256R1()), psc_key, poison=True
    )
    assert certscan.extended_key_usage(psc) == (certscan.PRECERT_SIGNING_OID,)
    assert certscan.extended_key_usage(precert) is None
    log_private = ec.generate_private_key(ec.SECP256R1())
    log = Log(response_for(_signed_sct(log_private, X509Entry(precert))))

    result = await client.add_chain(
        LOG, [precert, psc], post=log.post, log_key=_ecdsa_key(log_private)
    )

    assert result.endpoint == client.ADD_PRE_CHAIN
    assert result.verified is None
    assert "Precertificate Signing Certificate" in result.reason


async def test_a_version_other_than_v1_is_not_an_error() -> None:
    """RFC 6962 section 4.1: a v1 client "MUST NOT construe this as an error"."""
    ca = ec.generate_private_key(ec.SECP256R1())
    certificate = _certificate("leaf.example", ec.generate_private_key(ec.SECP256R1()), ca)
    log = Log(json.dumps({"sct_version": 1, "anything": "else"}).encode())
    result = await client.add_chain(LOG, [certificate], post=log.post)
    assert result.sct_version == 1
    assert result.sct is None
    assert result.verified is None


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        json.dumps({"id": "AA=="}).encode(),
        json.dumps(
            {
                "sct_version": 0,
                "id": "AA==",
                "timestamp": 1,
                "extensions": "",
                "signature": "BAMAAQA=",
            }
        ).encode(),
        json.dumps(
            {
                "sct_version": 0,
                "id": base64.b64encode(bytes(32)).decode(),
                "timestamp": 1,
                "extensions": "",
                "signature": "!!",
            }
        ).encode(),
        json.dumps(
            {
                "sct_version": 0,
                "id": base64.b64encode(bytes(32)).decode(),
                "timestamp": True,
                "extensions": "",
                "signature": "BAMAAQA=",
            }
        ).encode(),
        json.dumps(
            {
                "sct_version": 0,
                "id": base64.b64encode(bytes(32)).decode(),
                "timestamp": 1,
                "extensions": "",
                "signature": "BAMAAgA=",
            }
        ).encode(),
        json.dumps(
            {"sct_version": 0, "id": base64.b64encode(bytes(32)).decode(), "timestamp": 1}
        ).encode(),
    ],
    ids=[
        "not-json",
        "not-an-object",
        "no-version",
        "short-log-id",
        "bad-base64",
        "boolean-timestamp",
        "signature-length-overruns",
        "missing-fields",
    ],
)
async def test_a_malformed_response_is_refused(body: bytes) -> None:
    ca = ec.generate_private_key(ec.SECP256R1())
    certificate = _certificate("leaf.example", ec.generate_private_key(ec.SECP256R1()), ca)
    with pytest.raises(client.SubmissionError):
        await client.add_chain(LOG, [certificate], post=Log(body).post)


def test_an_extended_key_usage_that_is_not_a_sequence_of_oids_is_refused() -> None:
    ca = ec.generate_private_key(ec.SECP256R1())
    good = _certificate("eku.example", ca, ca, eku=["1.3.6.1.5.5.7.3.1"])
    assert certscan.extended_key_usage(good) == ("1.3.6.1.5.5.7.3.1",)
    # 06 08 2b06010505070301 is the serverAuth OID; turn its tag into an INTEGER inside the EKU SEQUENCE.
    value = bytes.fromhex("300a06082b06010505070301")
    assert value in good
    broken = good.replace(value, bytes.fromhex("300a02082b06010505070301"), 1)
    with pytest.raises(certscan.CertScanError):
        certscan.extended_key_usage(broken)


# SYNTHETIC from here: response bodies and chains invented for the decisions the cases above do not reach.

OK_ID = base64.b64encode(bytes(32)).decode()
# digitally-signed: hash 4 (sha256), signature 3 (ecdsa), a one-byte signature. Not a valid ECDSA signature,
# which does not matter where no key is offered.
OK_SIGNATURE = "BAMAAQA="


def _answer(**override: object) -> bytes:
    answer: dict[str, object] = {
        "sct_version": 0,
        "id": OK_ID,
        "timestamp": 1,
        "extensions": "",
        "signature": OK_SIGNATURE,
    }
    answer.update(override)
    return json.dumps(answer).encode()


async def _submit(body: bytes) -> client.Submission:
    ca = ec.generate_private_key(ec.SECP256R1())
    certificate = _certificate("leaf.example", ec.generate_private_key(ec.SECP256R1()), ca)
    return await client.add_chain(LOG, [certificate], post=Log(body).post)


async def test_the_edges_of_a_valid_response_are_accepted() -> None:
    """A uint64 timestamp of 2**64-1 and a 65535-byte extensions vector are the largest section 3.2 allows."""
    top = await _submit(_answer(timestamp=(1 << 64) - 1))
    assert top.sct is not None
    assert top.sct.timestamp == (1 << 64) - 1
    wide = bytes(range(256)) * 255 + bytes(255)
    assert len(wide) == 65535
    full = await _submit(_answer(extensions=base64.b64encode(wide).decode()))
    assert full.sct is not None
    assert full.sct.extensions == wide


def _shifted(id_length: int) -> bytes:
    """A body whose fields, once concatenated, parse as an SCT only because the log ID is not 32 bytes.

    The SCT is rebuilt by joining the fields, so a log ID of 31 or 33 bytes moves every later field by one
    byte; these two bodies are arranged so that the shifted bytes still read as a well-formed SCT. Only the
    explicit length check on the log ID refuses them.
    """
    if id_length == 33:
        # Read as: id(32) | timestamp | extensions<0> | hash 5, signature 3, signature<2> = aa bb.
        return _answer(
            id=base64.b64encode(bytes(33)).decode(),
            timestamp=0,
            extensions=base64.b64encode(bytes.fromhex("0300" + "02aabb")).decode(),
            signature="",
        )
    # Read as: id(32) | timestamp | extensions<0> | hash 4, signature 3, signature<1> = aa.
    return _answer(
        id=base64.b64encode(bytes(31)).decode(),
        extensions="",
        signature=base64.b64encode(bytes.fromhex("0004030001aa")).decode(),
    )


@pytest.mark.parametrize(
    "body",
    [
        _answer(id=OK_ID[:4] + "!" + OK_ID[4:]),
        _answer(id=5),
        _answer(timestamp=-1),
        _answer(timestamp=1 << 64),
        _answer(timestamp=1.5),
        _answer(timestamp="1"),
        _answer(sct_version=-1),
        _answer(sct_version=1 << 64),
        _answer(sct_version=1.5),
        _answer(sct_version="0"),
        _answer(sct_version=True),
        json.dumps(["sct_version", "id", "timestamp", "extensions", "signature"]).encode(),
        _shifted(33),
        _shifted(31),
    ],
    ids=[
        "junk-inside-base64",
        "id-not-a-string",
        "negative-timestamp",
        "timestamp-past-uint64",
        "fractional-timestamp",
        "string-timestamp",
        "negative-version",
        "version-past-uint64",
        "fractional-version",
        "string-version",
        "boolean-version",
        "array-naming-the-keys",
        "log-id-33-bytes",
        "log-id-31-bytes",
    ],
)
async def test_a_response_field_that_is_not_what_section_4_1_says_is_refused(body: bytes) -> None:
    """Each body is accepted by exactly one relaxed reading of the response; the strict reader refuses all."""
    with pytest.raises(client.SubmissionError):
        await _submit(body)


async def test_a_precertificate_submitted_alone_has_no_issuer_to_hash() -> None:
    """With a key but no `chain[1]` the leaf cannot be rebuilt: the answer says so, it does not index past the end."""
    ca = ec.generate_private_key(ec.SECP256R1())
    precert = _certificate("leaf.example", ec.generate_private_key(ec.SECP256R1()), ca, poison=True)
    log_private = ec.generate_private_key(ec.SECP256R1())
    log = Log(response_for(_signed_sct(log_private, X509Entry(precert))))

    result = await client.add_chain(LOG, [precert], post=log.post, log_key=_ecdsa_key(log_private))

    assert result.endpoint == client.ADD_PRE_CHAIN
    assert result.sct is not None
    assert result.verified is None
    assert "without its issuer" in result.reason


async def test_a_precertificate_signed_for_an_issuer_without_extended_key_usage_verifies() -> None:
    """SYNTHETIC: chain[1] has no Extended Key Usage extension at all (`extended_key_usage` answers None)."""
    ca = ec.generate_private_key(ec.SECP256R1())
    issuer = _certificate("ca.example", ca, ca)
    precert = _certificate("leaf.example", ec.generate_private_key(ec.SECP256R1()), ca, poison=True)
    assert certscan.extended_key_usage(issuer) is None
    entry = PrecertEntry(
        hashlib.sha256(certscan.subject_public_key_info(issuer)).digest(),
        certscan.precert_tbs(precert),
    )
    log_private = ec.generate_private_key(ec.SECP256R1())
    log = Log(response_for(_signed_sct(log_private, entry)))

    result = await client.add_chain(
        LOG, [precert, issuer], post=log.post, log_key=_ecdsa_key(log_private)
    )

    assert result.verified is True, result.reason
    assert result.endpoint == client.ADD_PRE_CHAIN


async def test_the_sct_extensions_the_log_returned_are_part_of_what_it_signed() -> None:
    """SYNTHETIC: the log signed over its own non-empty extensions; the rebuilt leaf must carry them."""
    ca = ec.generate_private_key(ec.SECP256R1())
    certificate = _certificate("leaf.example", ec.generate_private_key(ec.SECP256R1()), ca)
    log_private = ec.generate_private_key(ec.SECP256R1())
    item = _signed_sct(log_private, X509Entry(certificate), extensions=b"INVENTED-extension")
    log = Log(response_for(item))

    result = await client.add_chain(
        LOG, [certificate], post=log.post, log_key=_ecdsa_key(log_private)
    )

    assert result.verified is True, result.reason
    assert result.sct is not None
    assert result.sct.extensions == b"INVENTED-extension"


@pytest.mark.parametrize(
    "deep",
    [b"[" * 200_000 + b"]" * 200_000, b"{" * 200_000],
    ids=["array", "object"],
)
async def test_deeply_nested_json_from_the_log_is_a_submission_error(deep: bytes) -> None:
    """`json.loads` raises RecursionError on nesting past the recursion limit; it used to escape `add_chain`
    as a bare RecursionError instead of `SubmissionError`. SYNTHETIC body."""
    ca = ec.generate_private_key(ec.SECP256R1())
    certificate = _certificate("leaf.example", ec.generate_private_key(ec.SECP256R1()), ca)
    with pytest.raises(client.SubmissionError, match="not JSON"):
        await client.add_chain(LOG, [certificate], post=Log(deep).post)
