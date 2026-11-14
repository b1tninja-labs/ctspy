"""`sct.verify_embedded`: the embedded SCTs of a served chain, checked end to end.

The cases are the six live (leaf, issuer, log key) triples in `fixtures/live-sct-signatures.json`, each
captured from a public host on 2026-11-06. Nothing here supplies a transcript: the leaf's TBS, the issuer
key hash and the SCT list are all read from the certificates by `certscan`, so a pass means the whole
chain-to-signature path reproduces what a real log signed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib

import pytest

from ctspy import certscan, sct
from ctspy.ecdsa import EcdsaKey

FIXTURE = json.loads(
    (pathlib.Path(__file__).parent / "fixtures" / "live-sct-signatures.json").read_text("utf-8")
)
CASES = FIXTURE["cases"]


def case_id(case: dict) -> str:
    return f"{case['host']}-{case['log'].split()[0]}"


def chain_of(case: dict) -> list[bytes]:
    return [base64.b64decode(case["certificate"]), base64.b64decode(case["issuer_certificate"])]


def key_of(case: dict) -> EcdsaKey:
    return EcdsaKey.from_spki(base64.b64decode(case["log_key"]))


@pytest.mark.parametrize("case", CASES, ids=case_id)
def test_production_embedded_scts_verify_from_a_served_chain(case: dict) -> None:
    key = key_of(case)
    results = sct.verify_embedded(chain_of(case), {key.log_id: key})
    mine = [item for item in results if item.sct.log_id == key.log_id]
    assert [item.verified for item in mine] == [True]
    # Every other SCT in the same certificate is for a log nobody pinned: undecided, never refuted.
    assert all(item.verified is None for item in results if item not in mine)
    assert not any(item.verified is False for item in results)


def test_an_unpinned_log_is_unknown_and_never_false() -> None:
    case = CASES[0]
    results = sct.verify_embedded(chain_of(case), {})
    assert results
    assert all(item.verified is None for item in results)
    assert all("not pinned" in item.reason for item in results)


@pytest.mark.parametrize("case", CASES[:3], ids=case_id)
def test_a_certificate_that_is_not_the_issuer_leaves_the_sct_undecided(case: dict) -> None:
    """The leaf offered as its own issuer is not named as the leaf's issuer, and no key of the chain is the one
    the log signed over. Nothing refutes the SCT, so the answer is None, never False (it used to be False,
    which called a chain with an omitted or reordered issuer a forgery)."""
    key = key_of(case)
    leaf = chain_of(case)[0]
    assert certscan.subject_name(leaf) != certscan.issuer_name(leaf)
    result = sct.verify_embedded([leaf, leaf], {key.log_id: key})
    assert [item.verified for item in result if item.sct.log_id == key.log_id] == [None]
    assert any("named as the leaf's issuer" in item.reason for item in result)


@pytest.mark.parametrize("case", CASES[:3], ids=case_id)
def test_a_misordered_or_padded_chain_still_verifies(case: dict) -> None:
    """RFC 9846 section 4.5.1 paragraph 7: each following certificate only SHOULD certify the one before it, and
    paragraph 8: be prepared for extraneous certificates and arbitrary orderings, the end-entity first."""
    key = key_of(case)
    leaf, issuer = chain_of(case)
    stranger = chain_of(CASES[3] if case is not CASES[3] else CASES[4])[1]
    assert stranger != issuer
    for chain in (
        [leaf, stranger, issuer],
        [leaf, stranger, issuer, stranger],
        [leaf, issuer, stranger],
    ):
        mine = [
            item
            for item in sct.verify_embedded(chain, {key.log_id: key})
            if item.sct.log_id == key.log_id
        ]
        assert [item.verified for item in mine] == [True], chain.index(issuer)


@pytest.mark.parametrize("case", CASES[:3], ids=case_id)
def test_an_omitted_issuer_cannot_refute_and_a_named_issuer_that_fails_does(case: dict) -> None:
    key = key_of(case)
    leaf, issuer = chain_of(case)
    stranger = chain_of(CASES[3] if case is not CASES[3] else CASES[4])[1]
    assert certscan.subject_name(issuer) == certscan.issuer_name(leaf)
    omitted = sct.verify_embedded([leaf, stranger], {key.log_id: key})
    assert [item.verified for item in omitted if item.sct.log_id == key.log_id] == [None]
    # Change a byte of the leaf's public key: its TBS is no longer what the log signed, the issuer that the leaf
    # names is present, and so the SCT is refuted.
    spki = certscan.subject_public_key_info(leaf)
    altered = leaf.replace(spki, spki[:-1] + bytes([spki[-1] ^ 1]), 1)
    refuted = sct.verify_embedded([altered, issuer], {key.log_id: key})
    assert [item.verified for item in refuted if item.sct.log_id == key.log_id] == [False]


def test_a_chain_without_an_issuer_cannot_decide() -> None:
    case = CASES[0]
    key = key_of(case)
    results = sct.verify_embedded(chain_of(case)[:1], {key.log_id: key})
    assert all(item.verified is None for item in results)
    assert any("no issuer" in item.reason for item in results)


def test_a_certificate_with_no_sct_extension_returns_nothing() -> None:
    case = CASES[0]
    issuer = chain_of(case)[1]
    assert certscan.embedded_sct_list(issuer) is None
    assert sct.verify_embedded([issuer], {}) == ()


def test_an_empty_chain_is_refused() -> None:
    with pytest.raises(sct.VerificationError):
        sct.verify_embedded([], {})


def test_the_issuer_spki_helper_returns_the_exact_bytes_the_log_hashed() -> None:
    for case in CASES:
        issuer = chain_of(case)[1]
        spki = certscan.subject_public_key_info(issuer)
        assert hashlib.sha256(spki).hexdigest() == case["issuer_key_hash"]
        assert issuer.find(spki) > 0
