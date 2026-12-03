# Changelog

The format follows Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased

### Added

- `tests/test_tilewatch.py`: a 70,000-entry invented log walked by `backfill=True`, so the chain of ancestors is three hash levels deep (level 0, 1, 2), which the smaller logs cannot reach. `README.md` lists the backfill.
- `ctspy.tileproof`: `peaks_from_tiles` reads a tree's compact frontier from its edge tiles alone, and `authenticate_tile` authenticates one full tile through its ancestor chain against that frontier (required), so a cold backfill can be delivered in chunks. Sans-IO; invented trees checked exhaustively and by mutation. Not yet used by `tilewatch`, and it corrects the earlier ROADMAP claim that a cold start has no sound smaller target.
- `ctspy.anchors.parse_anchor_list`: a log's `get-roots` (RFC 6962) or `get-anchors` (RFC 9162) answer as a tuple of DER
  certificates and an optional `max_chain_length`, each element checked to be one DER certificate and refused rather
  than skipped. The list is unauthenticated and the result says nothing about trust. Hand-built certificates only;
  never run against a real log, and the RFC section text was not re-read (the RFC library is empty here), so its
  ROADMAP row is `[part]`.
- `tilewatch.watch_tiles(..., max_tiles=...)`: refuses a pass whose gap would need more tile requests than
  `max_tiles` allows, checked before any of them.
- `tilewatch.watch_tiles(..., historical_checkpoint=...)`: verifies against a checkpoint the caller already
  holds instead of fetching the current one, so a sequence of a log's own past checkpoints can be walked in
  several `max_tiles`-capped calls - a sound, budget-capped backfill, with no new cryptographic machinery,
  for a log whose checkpoint history the caller has. Both were raised while scoping certledger's planned CT
  corpus walk (owner decision 2026-11-15). A log with no history is covered by `backfill=True`, below.
- `tilewatch.watch_tiles(..., backfill=True, max_tiles=N)`: a cold-start backfill in steps of at most `N` tile
  requests. The root is rebuilt from the edge tiles, each data tile is authenticated by its ancestor chain
  against that frontier (`ctspy.tileproof`), and later steps are given the checkpoint the walk began from
  and re-derive the frontier from the tiles, so the stored `TileCursor` (new `backfill` field, absent in
  older stored cursors, read as false) is only a position. Invented logs only.
- `ctspy.tiles` (round 8): tile paths and widths, the strict data-tile (`TileLeaf`) parse, the data-tile to level-0-hash-tile check,
  the subtree hash a tile contributes upward, and a sans-IO `fetch_tile` over a caller-supplied `get`, from C2SP
  tlog-tiles and static-ct-api at commit `09f3e51`. Invented tile vectors; no production tile yet.
- `ctspy.checkpoint`: C2SP signed notes and transparency-log checkpoints (signed-note, tlog-checkpoint and
  static-ct-api "Checkpoints", read at commit `09f3e51`): strict note and checkpoint parsing, vkeys, and
  verification with Ed25519 (type 0x01) and RFC 6962 tree head (type 0x05) signatures, applying the specification's
  rules for unknown, failing and absent signers. Type 0x02 is refused by name, not skipped; 0x04 and 0x06 are below.
- `checkpoint`: type 0x04, the timestamped Ed25519 checkpoint cosignature (`ed25519_cosigner_verifier`; the signed
  message is `cosignature/v1`, `time <decimal>`, then the note text), and type 0x06, the timestamped ML-DSA-44
  cosignature (`mldsa44_cosigner_verifier`; a 1312-byte key, a uint64 timestamp and a 2420-byte signature over the
  cosigned subtree from 0 to the tree size), plus `verify_subtree_cosignature` for the subtree form that travels
  outside a note. `parse_vkey` reads all three key types. ML-DSA-44 needs `cryptography` 48.0.0 or newer under
  `sigwire[verify]`; on an older backend sigwire's `Unsupported` comes through rather than a forgery verdict, the
  0x06 tests skip with the backend's reason, and CI sets `CTSPY_REQUIRE_MLDSA=1` so a skip there fails. No C2SP
  document or witness publishes a 0x06 signature, so those signatures are made in the tests (only the primitive
  has third-party vectors, in `sigwire`); the row stays partial in ROADMAP.md.
- `client.add_chain` (`add-chain` and `add-pre-chain`, RFC 6962 sections 4.1 and 4.2 with erratum 3686): sans-IO,
  the caller supplies `post(url, body)`. The endpoint follows the poison extension, a precertificate after the
  first chain element is refused before anything is sent, the answer is read strictly into a v1 SCT, a non-v1
  `sct_version` comes back undecided, and with the log's key the SCT is verified over the leaf rebuilt from the
  chain, raising on failure. A Precertificate Signing Certificate as `chain[1]` leaves the SCT `verified=None`
  because the section 3.2 TBS rewrite is not rebuilt. The six real SCTs of `live-sct-signatures.json` are
  verified through `add-pre-chain` over precertificates rebuilt from their final certificates; the x509 and
  signing-certificate cases are synthetic, and no live submission was made.
- `monitor.watch`: one pass of the RFC 6962 section 5.3 loop. It verifies `get-sth`, refuses a smaller head or a
  same-size head with another root, pages through `get-entries` accepting the short answers section 4.6 permits,
  and hands entries to the sink only after they fold to the signed root. The cursor is the compact frontier (one
  hash per set bit of the size) as JSON, checked on load; `max_entries` bounds a backlog with a consistency proof
  from an intermediate size, which Xenon2026h2 serves although section 4.4 says both sizes must be from existing
  STHs (`docs/interop.md`). Tested by replaying 41 real Xenon2026h2 leaves and the log's own consistency proofs;
  the shrink, fork and pass-to-head cases are synthetic. Not run against a live log.
- `tilewatch.watch_tiles`: the equivalent for a static-ct-api or tlog-tiles log, which has no `get-entries`. It
  verifies the checkpoint (the origin is required, since a type-0x05 signature does not cover it), fetches the
  level-0 hash tiles, proves consistency by extending the previous frontier over the new hashes and folding to
  the signed root, rebuilds the root from the edge tiles, and delivers entries only after proof.
  `defer_partial=k` withholds a trailing partial data tile for at most `k` passes. Checkpoints and tiles are
  invented; a first pass is linear in the size of the log.
- `issuers`: `issuer_path`, `fetch_issuer` and `chain_of` for a static log's issuer certificates by SHA-256
  fingerprint (static-ct-api "Issuers"). The fingerprint is validated before a request, each URL prefix is tried
  in order, and only one strict DER certificate that hashes to the fingerprint is accepted. The test
  certificates are real leaves standing in for issuers; the transport is invented.
- `sctaudit`: `find_leaf_index`, `audit_tile`, `audit_leaf` and `audit_sct` check an SCT from a static log
  against the data-tile entry its `leaf_index` names (timestamp, extensions and, under a pinned key, the
  signature over the tile's own `timestamped_entry`). The verdict is the `sct.EmbeddedResult` triple: an unpinned
  log is undecided, never success. It does not tie the tile to a checkpoint, which is the caller's or
  `tilewatch`'s. All tile data is invented and the key generated.
- `tiles`: `TiledLog.spec` binds a log to `"static-ct-api"` (levels 0 to 5, data tiles) or `"tlog-tiles"` (levels 0
  to 63, entry bundles), `fetch_tile` refuses the other document's entry kind before any request, and
  `parse_entry_bundle` reads uint16 length-prefixed bundles strictly to the last byte. `verify_entry_bundle`
  checks each bundle entry's leaf hash against the level-0 tile. `decode_body` gunzips `gzip` and `x-gzip` bodies
  (refusing unknown codings, corrupt gzip and anything over 64 MiB), and `fetch_tile` accepts `get` returning
  bytes or `(body, content_encoding)`. Prefix balancing (`TiledLog(balance=True)`) and the parallel full-tile
  fallback (`fetch_tile(parallel_fallback=True)`) are opt-in and off by default, so existing callers keep their
  first-prefix order and download cost. All tile data is invented.
- `certscan`: `extended_key_usage` (strict, RFC 5280 section 4.2.1.12), `issuer_name` and `subject_name` (the exact
  DER octets of the names).
- `sct.verify_embedded`: checks every embedded SCT of a served chain, rebuilding the signed entry from the chain
  alone; an unpinned log is `verified=None`, never false. `certscan.subject_public_key_info` supplies the issuer key
  hash input.
- `docs/rfc-map.md`: RFC 5246's ten verified errata read against the code (none changes a byte ctspy handles).

### Changed

- A deeply nested JSON body from a log (about 1,000 levels is enough) made `json.loads` raise a bare `RecursionError`,
  which escaped `monitor.watch`, `client.add_chain`, `monitor.Cursor.from_json`, `tilewatch.TileCursor.from_json`
  and `anchors.parse_anchor_list` instead of the package's own error; `anchors` also leaked `UnicodeDecodeError` for
  bytes that are not UTF-8 and a plain `ValueError` for base64 text with a non-ASCII character. All now raise their module's error, each with a regression test.
- `loglist.LogListFormatError` is now a `CtspyError` as well as a `ValueError`, so one `except CtspyError` catches
  what the log-list reader rejects, as `errors.py` always said it would; code that catches `ValueError` is unaffected.
  Found by fuzzing every parser entry point (about 96,000 inputs, none hung, no other class escaped), and
  `test_every_exception_class_defined_in_this_package_is_a_ctspyerror` now finds the classes instead of naming them.
- `sct.verify_embedded` no longer takes `chain[1]` as the leaf's issuer, because RFC 9846 section 4.5.1 says a
  following certificate only SHOULD certify the one before it and that extraneous certificates and arbitrary
  orderings are to be tolerated; a misordered chain used to read as a forged SCT. Every other certificate of the
  chain is tried as the issuer. If one verifies the result is `True`. If none does it is `False` only when a
  certificate named as the leaf's issuer (`certscan.issuer_name`, `subject_name`) is present and is not what the log
  signed over; otherwise the issuer may have been omitted and the result is `None`, never `False`. A `[leaf, leaf]`
  chain that was `False` is now `None`.
- `merkle.verify_inclusion` refuses a negative `leaf_index`; before, leaf 2 of 4 verified at -2.
- The tests read and build X.509 with `asn1core` rather than `cryptography.x509`. `asn1core` is a sibling checkout
  and a test dependency only; the installed package does not import it.
- `tests/fixtures/xenon2026h2-sth.json` and `argon2026h2-sth.json` carried a `fetched_utc` that predates their signed
  heads, so it was impossible; it is now `null` with a note giving the bounds. The responses are unchanged.

- ECDSA verification moved to `sigwire.verify` (`sigwire[verify]`, now the one runtime dependency; a sibling
  checkout found through `pyproject.toml`). `ctspy/ecdsa.py` keeps the CT-specific SPKI and DER readers; the
  pure-Python curve arithmetic is deleted. `tools/fetch_evidence.py` and `tools/check_precert_reconstruction.py`
  call `certscan` instead of their own DER helpers.

- `ctspy.certscan`: finds the embedded SCT list and the precertificate `TBSCertificate` by walking the certificate's
  DER (strict: minimal lengths, no trailing bytes, one extensions field) instead of searching its bytes for the OID,
  which a crafted certificate could fool. `entry.parse_extra_data` now refuses a precert chain with a second
  precertificate (RFC 6962 erratum 3686). `docs/rfc-map.md` records the RFC 6962 errata and the C2SP specs.

- `ctspy.loglist`: verifies Chrome's signed CT log list (RSASSA-PKCS1-v1_5 with SHA-256) using only the standard
  library, parses the RSA key out of its armoured SPKI, and exposes the key's DER fingerprint for pinning. The
  signature is over the exact octets served - newline included - so snapshots must be written in binary; tests
  cover the captured document from `tests/fixtures/loglist/`, the byte-level and newline-level tamper cases,
  refusal of non-RSA and malformed keys, and agreement with OpenSSL on signatures it generates.
- `tools/log_list_journal.py`: snapshots both lists, both signatures and the key into a date-stamped directory,
  verifies on write, re-verifies offline, refuses to rewrite an existing day, and takes `--expect-key-sha256` for
  an out-of-band key pin.

Otherwise unchanged: parts of the public surface remain typed stubs that raise
`NotImplementedError`, and [ROADMAP.md](ROADMAP.md) lists what has to happen first.

## 0.0.0 - 2026-11-05

### Added

- Package skeleton, obligation matrix and CI gates for ctspy.
- `ctspy.apps` namespace reserved for composition that is not protocol behaviour.
