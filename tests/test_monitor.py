"""`monitor.watch`: RFC 6962 section 5.3, one pass at a time, against a production log's own bytes.

`production-tree.json` holds the first 41 `get-entries` leaves of xenon2026h2, verbatim and paged at the 32
the log capped each answer at, the signed head of its 3,024,290,326-entry tree, and the log's own
`get-sth-consistency` answers from sizes 2, 3, 8, 13 and 41 to that head. A fake transport serves exactly
those bytes, so a monitor pass that reaches 13 entries has computed the root of the log's first 13 entries
itself and had the log prove it is a prefix of the tree it signed. `extra_data` is not in that fixture, so the
transport serves it empty; the monitor treats it as opaque and the test says so here.

The pass-to-the-head, no-change, shrink and fork cases are SYNTHETIC: a seven-entry log signed with a key
generated in the test, because a real head covering a tree small enough to fetch whole is not in the
fixtures.
"""

from __future__ import annotations

import base64
import json
import pathlib
from collections.abc import Sequence
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ctspy import merkle, monitor
from ctspy.ecdsa import EcdsaKey
from ctspy.errors import VerificationError
from ctspy.sth import SignedTreeHeadV1

FIXTURE = json.loads(
    (pathlib.Path(__file__).parent / "fixtures" / "production-tree.json").read_text(
        encoding="utf-8"
    )
)
LEAVES = [base64.b64decode(item) for item in FIXTURE["leaf_inputs"]]
KEY = EcdsaKey.from_spki(base64.b64decode(FIXTURE["key"]))
SIZE = int(FIXTURE["tree_size"])
CAP = int(FIXTURE["entries_page_cap"])
ORIGIN = FIXTURE["origin"]


class Log:
    """Serves `get-sth`, `get-entries` (capped at `cap` per answer) and `get-sth-consistency` from fixed data."""

    def __init__(
        self,
        head: dict[str, object],
        leaves: Sequence[bytes],
        proofs: dict[int, list[str]],
        cap: int,
    ) -> None:
        self.head = head
        self.leaves = list(leaves)
        self.proofs = proofs
        self.cap = cap
        self.asked: list[str] = []

    async def get(self, url: str) -> bytes:
        self.asked.append(url)
        parts = urlsplit(url)
        assert parts.path.startswith(urlsplit(ORIGIN).path + "/ct/v1/"), url
        query = {key: int(value[0]) for key, value in parse_qs(parts.query).items()}
        if parts.path.endswith("/get-sth"):
            return json.dumps(self.head).encode()
        if parts.path.endswith("/get-entries"):
            start, end = query["start"], min(query["end"], query["start"] + self.cap - 1)
            served = [
                {"leaf_input": base64.b64encode(leaf).decode(), "extra_data": ""}
                for leaf in self.leaves[start : end + 1]
            ]
            return json.dumps({"entries": served}).encode()
        if parts.path.endswith("/get-sth-consistency"):
            assert query["second"] == self.head["tree_size"]
            return json.dumps({"consistency": self.proofs[query["first"]]}).encode()
        raise AssertionError(f"unexpected request {url}")


class Collect:
    def __init__(self) -> None:
        self.entries: list[monitor.Entry] = []

    async def __call__(self, entries: Sequence[monitor.Entry]) -> None:
        self.entries.extend(entries)


def production_log() -> Log:
    proofs = {int(size): record["nodes"] for size, record in FIXTURE["proofs"].items()}
    return Log(FIXTURE["head"], LEAVES, proofs, CAP)


async def test_watch() -> None:
    """Section 5.3 against xenon2026h2's bytes: 0 -> 2 -> 3 -> 8 -> 13 -> 41, each proven to its signed head."""
    log = production_log()
    sink = Collect()
    cursor = monitor.Cursor()
    for size in (2, 3, 8, 13, 41):
        step = await monitor.watch(
            ORIGIN,
            cursor,
            sink,
            get=log.get,
            log_key=KEY,
            max_entries=size - cursor.tree_size,
        )
        assert step.sth.tree_size == SIZE
        assert step.cursor.tree_size == size
        assert step.cursor.root_hash == merkle.tree_hash(LEAVES[:size])
        assert step.delivered == size - cursor.tree_size
        cursor = monitor.Cursor.from_json(
            step.cursor.to_json()
        )  # through the durable form every time
    assert [entry.index for entry in sink.entries] == list(range(41))
    assert [entry.leaf_input for entry in sink.entries] == LEAVES


async def test_a_backlog_is_paged_at_the_logs_cap() -> None:
    """0 -> 41 in one pass: the log answers 32, then 9, and the monitor asks again from where it stopped."""
    log = production_log()
    sink = Collect()
    step = await monitor.watch(
        ORIGIN, monitor.Cursor(), sink, get=log.get, log_key=KEY, max_entries=41, page=1000
    )
    assert step.cursor.root_hash == merkle.tree_hash(LEAVES)
    pages = [url for url in log.asked if "get-entries" in url]
    assert [parse_qs(urlsplit(url).query)["start"] for url in pages] == [["0"], ["32"]]


async def test_a_changed_leaf_is_refused_and_nothing_reaches_the_sink() -> None:
    log = production_log()
    log.leaves[5] = log.leaves[5][:-1] + bytes([log.leaves[5][-1] ^ 1])
    sink = Collect()
    with pytest.raises(VerificationError, match="consistency proof"):
        await monitor.watch(ORIGIN, monitor.Cursor(), sink, get=log.get, log_key=KEY, max_entries=8)
    assert sink.entries == []


async def test_a_head_signed_by_another_key_is_refused() -> None:
    log = production_log()
    other = ec.generate_private_key(ec.SECP256R1()).public_key()
    stranger = EcdsaKey.from_spki(
        other.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    with pytest.raises(VerificationError):
        await monitor.watch(
            ORIGIN, monitor.Cursor(), Collect(), get=log.get, log_key=stranger, max_entries=2
        )


# SYNTHETIC from here: a seven-entry log signed by a generated key.

PRIVATE = ec.generate_private_key(ec.SECP256R1())
SYNTHETIC_KEY = EcdsaKey.from_spki(
    PRIVATE.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
)
SEVEN = [f"synthetic-leaf-{index}".encode() for index in range(7)]


def signed_head(size: int, root: bytes, timestamp: int = 1_763_000_000_000) -> dict[str, object]:
    unsigned = SignedTreeHeadV1(timestamp, size, root, b"")
    signature = PRIVATE.sign(unsigned.transcript(), ec.ECDSA(hashes.SHA256()))
    wrapper = bytes([4, 3]) + len(signature).to_bytes(2, "big") + signature
    return {
        "tree_size": size,
        "timestamp": timestamp,
        "sha256_root_hash": base64.b64encode(root).decode(),
        "tree_head_signature": base64.b64encode(wrapper).decode(),
    }


async def test_a_pass_to_the_head_checks_the_signed_root_and_an_unchanged_head_is_a_no_op() -> None:
    log = Log(signed_head(7, merkle.tree_hash(SEVEN)), SEVEN, {}, cap=3)
    sink = Collect()
    first = await monitor.watch(ORIGIN, monitor.Cursor(), sink, get=log.get, log_key=SYNTHETIC_KEY)
    assert first.cursor.tree_size == 7
    assert first.delivered == 7
    assert not any("get-sth-consistency" in url for url in log.asked)
    again = await monitor.watch(ORIGIN, first.cursor, sink, get=log.get, log_key=SYNTHETIC_KEY)
    assert again.delivered == 0
    assert again.cursor == first.cursor
    assert len(sink.entries) == 7


async def test_a_shrunk_or_forked_log_is_refused() -> None:
    ahead = monitor.Cursor().extended(SEVEN)
    shrunk = Log(signed_head(5, merkle.tree_hash(SEVEN[:5])), SEVEN, {}, cap=7)
    with pytest.raises(VerificationError, match="after this monitor verified 7"):
        await monitor.watch(ORIGIN, ahead, Collect(), get=shrunk.get, log_key=SYNTHETIC_KEY)
    forked = Log(signed_head(7, merkle.tree_hash([b"other", *SEVEN[1:]])), SEVEN, {}, cap=7)
    with pytest.raises(VerificationError, match="forked"):
        await monitor.watch(ORIGIN, ahead, Collect(), get=forked.get, log_key=SYNTHETIC_KEY)
    wrong = Log(signed_head(7, merkle.tree_hash(SEVEN)), [b"x", *SEVEN[1:]], {}, cap=7)
    sink = Collect()
    with pytest.raises(VerificationError, match="do not hash to the root"):
        await monitor.watch(ORIGIN, monitor.Cursor(), sink, get=wrong.get, log_key=SYNTHETIC_KEY)
    assert sink.entries == []


async def test_a_log_that_serves_nothing_or_too_much_is_refused() -> None:
    head = signed_head(7, merkle.tree_hash(SEVEN))

    async def empty(url: str) -> bytes:
        if "get-sth" in url:
            return json.dumps(head).encode()
        return b'{"entries": []}'

    async def flood(url: str) -> bytes:
        if "get-sth" in url:
            return json.dumps(head).encode()
        served = [
            {"leaf_input": base64.b64encode(leaf).decode(), "extra_data": ""} for leaf in SEVEN
        ]
        return json.dumps({"entries": served}).encode()

    with pytest.raises(monitor.MonitorError, match="returned nothing"):
        await monitor.watch(ORIGIN, monitor.Cursor(), Collect(), get=empty, log_key=SYNTHETIC_KEY)
    with pytest.raises(monitor.MonitorError, match="for 2 asked"):
        await monitor.watch(
            ORIGIN, monitor.Cursor(), Collect(), get=flood, log_key=SYNTHETIC_KEY, page=2
        )


@pytest.mark.parametrize("size", [0, 1, 2, 3, 7, 8, 13, 41])
def test_the_frontier_folds_to_the_tree_hash(size: int) -> None:
    """The cursor's root is RFC 9162 section 2.1.1's MTH for every shape, built one leaf or many at a time."""
    leaves = LEAVES[:size]
    whole = monitor.Cursor().extended(leaves)
    stepped = monitor.Cursor()
    for leaf in leaves:
        stepped = stepped.extended([leaf])
    assert whole == stepped
    assert whole.root_hash == merkle.tree_hash(leaves)
    assert len(whole.frontier) == size.bit_count()


def test_a_stored_cursor_that_does_not_describe_a_tree_is_refused() -> None:
    good = json.loads(monitor.Cursor().extended(LEAVES[:13]).to_json())
    for broken in (
        {**good, "root_hash": base64.b64encode(bytes(32)).decode()},
        # 12 has two set bits where 13 has three. A size with the same count (14) folds to the same root and
        # is caught only by the next pass, whose extended root then misses the signed head.
        {**good, "tree_size": 12},
        {**good, "frontier": good["frontier"][:-1]},
        {**good, "tree_size": True},
        {key: value for key, value in good.items() if key != "frontier"},
    ):
        with pytest.raises(monitor.MonitorError):
            monitor.Cursor.from_json(json.dumps(broken))
    with pytest.raises(monitor.MonitorError):
        monitor.Cursor.from_json("not json")


# SYNTHETIC from here: malformed answers and cursors invented for the refusals the cases above do not reach.


def overriding(log: Log, **bodies: bytes) -> monitor.Getter:
    """A transport that serves `log` except where `bodies` fixes the answer for an endpoint (`get_entries=`)."""

    async def get(url: str) -> bytes:
        path = urlsplit(url).path
        for name, body in bodies.items():
            if path.endswith("/" + name.replace("_", "-")):
                return body
        return await log.get(url)

    return get


def seven_log(cap: int = 7) -> Log:
    return Log(signed_head(7, merkle.tree_hash(SEVEN)), SEVEN, {}, cap=cap)


class ExtraLog(Log):
    """Serves each entry's `extra_data` as `b"extra-" + leaf_input`, which the monitor must pass through."""

    async def get(self, url: str) -> bytes:
        body = await super().get(url)
        if "get-entries" not in url:
            return body
        answer = json.loads(body)
        for item in answer["entries"]:
            leaf = base64.b64decode(item["leaf_input"])
            item["extra_data"] = base64.b64encode(b"extra-" + leaf).decode()
        return json.dumps(answer).encode()


async def test_extra_data_reaches_the_sink_beside_its_own_leaf() -> None:
    log = ExtraLog(signed_head(7, merkle.tree_hash(SEVEN)), SEVEN, {}, cap=3)
    sink = Collect()
    await monitor.watch(ORIGIN, monitor.Cursor(), sink, get=log.get, log_key=SYNTHETIC_KEY)
    assert [entry.leaf_input for entry in sink.entries] == SEVEN
    assert [entry.extra_data for entry in sink.entries] == [b"extra-" + leaf for leaf in SEVEN]


async def test_a_trailing_slash_on_the_log_url_does_not_double_the_separator() -> None:
    log = seven_log()
    await monitor.watch(
        ORIGIN + "/", monitor.Cursor(), Collect(), get=log.get, log_key=SYNTHETIC_KEY
    )
    assert log.asked
    assert not any("//ct/v1" in url for url in log.asked)


@pytest.mark.parametrize(
    ("body", "match"),
    [
        (b"not json", "not JSON"),
        (b"[]", "not a JSON object"),
        (b"{}", "no entries array"),
        (b'{"entries": 5}', "no entries array"),
        (b'{"entries": {"leaf_input": "", "extra_data": ""}}', "no entries array"),
        (b'{"entries": [1]}', "not an object"),
        (b'{"entries": [{"extra_data": ""}]}', "leaf_input is not a base64 string"),
        (b'{"entries": [{"leaf_input": 5, "extra_data": ""}]}', "leaf_input is not a base64"),
        (b'{"entries": [{"leaf_input": "AAAA"}]}', "extra_data is not a base64 string"),
        (b'{"entries": [{"leaf_input": "AA!AA", "extra_data": ""}]}', "not valid base64"),
        (b'{"entries": [{"leaf_input": "AAAA", "extra_data": "AA!AA"}]}', "not valid base64"),
    ],
    ids=[
        "not-json",
        "not-an-object",
        "no-entries",
        "entries-is-a-number",
        "entries-is-an-object",
        "entry-is-a-number",
        "no-leaf-input",
        "leaf-input-is-a-number",
        "no-extra-data",
        "junk-in-leaf-input",
        "junk-in-extra-data",
    ],
)
async def test_a_malformed_get_entries_answer_is_a_monitor_error(body: bytes, match: str) -> None:
    sink = Collect()
    get = overriding(seven_log(), get_entries=body)
    with pytest.raises(monitor.MonitorError, match=match):
        await monitor.watch(ORIGIN, monitor.Cursor(), sink, get=get, log_key=SYNTHETIC_KEY)
    assert sink.entries == []


@pytest.mark.parametrize(
    ("body", "match"),
    [(b"not json", "not JSON"), (b"[]", "not a JSON object"), (b"{}", "malformed")],
    ids=["not-json", "not-an-object", "no-fields"],
)
async def test_a_malformed_get_sth_answer_is_a_monitor_error(body: bytes, match: str) -> None:
    get = overriding(seven_log(), get_sth=body)
    with pytest.raises(monitor.MonitorError, match=match):
        await monitor.watch(ORIGIN, monitor.Cursor(), Collect(), get=get, log_key=SYNTHETIC_KEY)


@pytest.mark.parametrize(
    ("body", "match"),
    [
        (b"[]", "not a JSON object"),
        (b"{}", "no consistency array"),
        (b'{"consistency": "AAAA"}', "no consistency array"),
        (b'{"consistency": {"a": "AAAA"}}', "no consistency array"),
        (b'{"consistency": [5]}', "consistency node is not a base64 string"),
        (b'{"consistency": ["AA!AA"]}', "not valid base64"),
    ],
    ids=[
        "not-an-object",
        "no-array",
        "array-is-a-string",
        "array-is-an-object",
        "node-is-a-number",
        "junk-in-a-node",
    ],
)
async def test_a_malformed_consistency_answer_is_a_monitor_error(body: bytes, match: str) -> None:
    sink = Collect()
    get = overriding(seven_log(), get_sth_consistency=body)
    with pytest.raises(monitor.MonitorError, match=match):
        await monitor.watch(
            ORIGIN, monitor.Cursor(), sink, get=get, log_key=SYNTHETIC_KEY, max_entries=3
        )
    assert sink.entries == []


async def test_a_log_that_returns_one_entry_more_than_asked_is_refused() -> None:
    """Asked for two (`page=2`), the log serves three: one too many is as wrong as seven."""
    log = seven_log()

    async def get(url: str) -> bytes:
        if "get-entries" not in url:
            return await log.get(url)
        served = [
            {"leaf_input": base64.b64encode(leaf).decode(), "extra_data": ""} for leaf in SEVEN[:3]
        ]
        return json.dumps({"entries": served}).encode()

    with pytest.raises(monitor.MonitorError, match="3 entries for 2 asked"):
        await monitor.watch(
            ORIGIN, monitor.Cursor(), Collect(), get=get, log_key=SYNTHETIC_KEY, page=2
        )


async def test_a_page_or_a_cap_that_asks_for_no_entries_is_refused_before_any_request() -> None:
    log = seven_log()
    with pytest.raises(ValueError, match="max_entries"):
        await monitor.watch(
            ORIGIN, monitor.Cursor(), Collect(), get=log.get, log_key=SYNTHETIC_KEY, max_entries=0
        )
    with pytest.raises(ValueError, match="page"):
        await monitor.watch(
            ORIGIN, monitor.Cursor(), Collect(), get=log.get, log_key=SYNTHETIC_KEY, page=0
        )
    assert log.asked == []


def test_a_cursor_that_is_not_a_tree_is_refused_when_built() -> None:
    node = bytes(32)
    with pytest.raises(monitor.MonitorError, match="not negative"):
        monitor.Cursor(
            -1, (node,)
        )  # (-1).bit_count() is 1, so the node count alone would not catch it
    with pytest.raises(monitor.MonitorError, match="frontier nodes"):
        monitor.Cursor(1, (node, node))
    with pytest.raises(monitor.MonitorError, match="frontier nodes"):
        monitor.Cursor(3, (node,))
    for wrong in (bytes(31), bytes(33), b""):
        with pytest.raises(monitor.MonitorError, match="32-byte"):
            monitor.Cursor(1, (wrong,))


def _stored() -> dict[str, object]:
    return json.loads(monitor.Cursor().extended(LEAVES[:1]).to_json())


def _with_junk(text: str) -> str:
    """The same base64 with a character outside the alphabet inserted: a lenient decoder drops it silently."""
    return text[:4] + "!" + text[4:]


@pytest.mark.parametrize(
    "stored",
    [
        {**_stored(), "frontier": [_with_junk(_stored()["frontier"][0])]},  # type: ignore[index]
        {**_stored(), "root_hash": _with_junk(_stored()["root_hash"])},  # type: ignore[arg-type]
        {**_stored(), "tree_size": True},
        {**_stored(), "tree_size": 1.0},
        {**_stored(), "tree_size": "1"},
        {**_stored(), "tree_size": None},
        {**_stored(), "frontier": 5},
        {**_stored(), "frontier": [5]},
        {**_stored(), "root_hash": 5},
        {key: value for key, value in _stored().items() if key != "tree_size"},
        {key: value for key, value in _stored().items() if key != "root_hash"},
    ],
    ids=[
        "junk-in-a-node",
        "junk-in-the-root",
        "size-is-true",
        "size-is-a-float",
        "size-is-a-string",
        "size-is-null",
        "frontier-is-a-number",
        "node-is-a-number",
        "root-is-a-number",
        "no-size",
        "no-root",
    ],
)
def test_a_stored_cursor_with_a_field_of_the_wrong_kind_is_refused(
    stored: dict[str, object],
) -> None:
    """Each value is one a lenient loader would take for the real cursor of one leaf (`True` is 1)."""
    assert monitor.Cursor.from_json(json.dumps(_stored())).tree_size == 1
    with pytest.raises(monitor.MonitorError):
        monitor.Cursor.from_json(json.dumps(stored))


@pytest.mark.parametrize("text", ["[]", "null", "5", '"cursor"'])
def test_a_stored_cursor_that_is_not_an_object_is_refused(text: str) -> None:
    with pytest.raises(monitor.MonitorError, match="not a stored cursor"):
        monitor.Cursor.from_json(text)


# -- a hostile log's deeply nested JSON must not escape as RecursionError ----------------------------------------


@pytest.mark.parametrize(
    "deep",
    [b"[" * 200_000 + b"]" * 200_000, b"{" * 200_000],
    ids=["array", "object"],
)
async def test_deeply_nested_json_from_the_log_is_a_monitor_error(deep: bytes) -> None:
    """`json.loads` raises RecursionError (not ValueError) on nesting past the recursion limit, which used to
    escape `watch` as a bare RecursionError instead of the package's own error. SYNTHETIC body."""

    async def get(url: str) -> bytes:
        return deep

    with pytest.raises(monitor.MonitorError, match="not JSON"):
        await monitor.watch(ORIGIN, monitor.Cursor(), Collect(), get=get, log_key=KEY)


def test_a_deeply_nested_stored_cursor_is_a_monitor_error() -> None:
    with pytest.raises(monitor.MonitorError, match="not a stored cursor"):
        monitor.Cursor.from_json("[" * 200_000 + "]" * 200_000)
