# Specification completeness -- and the roadmap it implies

This is the project's north star: every protocol obligation ctspy could plausibly take on,
with an honest status against the code at `HEAD`. It is blunt about gaps on purpose. A
roadmap that overstates its coverage is not a plan, it is marketing.

**The honesty rule:** a row may read `[ok]` only when a named test would fail if the
behaviour regressed. Reading the code and agreeing with it is not enough. That is how
"decoded but never sent" quietly becomes "implemented".

Legend: `[ok]` implemented and pinned by a named test -- `[part]` partial, with what is
missing stated -- `[ ]` not implemented -- `[no]` deliberate non-goal.

Update the affected row in the same commit that changes the behaviour. A row and its test
drift apart within one release, and the document becomes useless exactly when it is needed.

## 1. Obligations

| Obligation | Spec | Status | Where | Milestone |
|---|---|---|---|---|
| `sct.parse()` | RFC 6962 section 3.2 (v1, deployed; obsoleted by RFC 9162, whose section 4.8 v2 shape this is not) | `[ok]` | `tests/test_scts.py::test_the_wire_format_offsets_are_what_section_32_declares` | M2 |
| `sct.verify()` | RFC 6962 section 3.2 (v1); RFC 9162 obsoletes the format and v2 is unimplemented | `[ok]` | `tests/test_production_sct_signatures.py::test_a_real_log_signed_this_transcript` | M2 |
| `sth.verify()` | RFC 9162 section 4.10 | `[ok]` | `tests/test_sth.py::test_production_sths_verify_against_their_published_keys` | M2 |
| `merkle.verify_inclusion()` | RFC 9162 section 2.1.3.2 | `[ok]` | `tests/test_merkle.py::test_the_published_inclusion_proofs_verify` | M1 |
| `merkle.verify-inclusion-negative-index`: a negative `leaf_index` is refused. Step 1 fails only `leaf_index >= tree_size`, because section 4.12 declares the field `uint64`, so a negative index has no wire form; a Python caller can still pass one, and before this leaf 2 of 4 verified at index -2 and leaf 1 at -3 (round-16 review D1 finding 6). RFC 9162 erratum 8670 is editorial and does not touch step 1 | RFC 9162 section 2.1.3.2 | `[ok]` | `tests/test_merkle.py::test_a_negative_leaf_index_is_refused` | M1 |
| `merkle.verify_consistency()` | RFC 9162 section 2.1.4.2 | `[ok]` | `tests/test_merkle.py::test_the_published_consistency_proofs_verify` | M1 |
| `entry.parse_extra_data()` | RFC 6962 sections 3.1, 3.2, 4.6 (v1, deployed) | `[ok]` | `tests/test_production_extra_data.py::test_rereading_an_entry_rebuilds_the_exact_octets_the_log_sent` | M6 |
| `tiles.fetch_tile()` | static-ct-api and tlog-tiles (C2SP, outside the RFC series; `docs/rfc-map.md`), read at commit `09f3e519fe79bcbdccadcf821182e3b488a14d71`; sans-IO, the caller supplies `get(url)`, and no checkpoint verification (the caller's, with `tiles.verify_data_tile` and `tiles.subtree_hash`) | `[ok]` | `tests/test_tiles.py::test_fetch_tile` | M3 |
| `client.add_chain()` | RFC 6962 sections 4.1, 4.2 with erratum 3686 (every deployed log speaks v1; RFC 9162 section 5.1 is v2), read 2026-11-14. Sans-IO: the caller supplies `post(url, body)`. The endpoint follows the poison extension; a precertificate after the first element is refused before sending; the response is read strictly into a v1 SCT; a non-v1 `sct_version` comes back undecided, not as an error (section 4.1); with the log's key the SCT is verified over the leaf rebuilt from the chain and a failure raises. A Precertificate Signing Certificate as `chain[1]` (EKU 1.3.6.1.4.1.11129.2.4.4, section 3.1; read by `certscan.extended_key_usage`, RFC 5280 section 4.2.1.12) leaves the SCT `verified=None`, because the TBS rewrite of section 3.2 is not rebuilt. Real log signatures over precertificates rebuilt from their final certificates; the x509 and PSC cases are SYNTHETIC; **no live submission was made**. The refusals are pinned beside it in the same file (tampered SCT, erratum 3686, non-v1 version, eight malformed responses) | `[ok]` | `tests/test_client.py::test_add_chain` | M4 |
| `monitor.watch()` | RFC 6962 section 5.3 (the deployed monitor; RFC 9162 section 8.2 is v2) over sections 4.3, 4.4 and 4.6, read 2026-11-14. One pass of the loop, sans-IO (`get(url)` is the caller's). The durable cursor is the compact frontier (`Cursor.to_json`/`from_json`), which is step 8.1 without keeping the log: the new entries must fold to the signed root. Entries reach the sink only after that check; a smaller head, or a same-size head with another root, raises; short `get-entries` answers are paged through, an empty one stops the pass. `max_entries` bounds a backlog by asking the log for a consistency proof from an intermediate size, which section 4.4 does not promise ("must be from existing v1 STHs") and production serves (`docs/interop.md`). Diff output and alerting on certificates of interest are the sink's; **not run live** | `[ok]` | `tests/test_monitor.py::test_watch` | M5 |
| `policy.acceptable()` | design | `[ ]` | `tests/test_policy.py::test_acceptable` (to be written) | - (open question, section 5) |
| `certscan.embedded_sct_list()` | RFC 6962 section 3.3 paragraph 4 (extension 1.3.6.1.4.1.11129.2.4.2, two OCTET STRING layers) | `[ok]` | `tests/test_certscan.py::test_the_six_live_certificates_yield_the_fixture_lists` | M2 |
| `certscan.tbs_without_sct()` | RFC 6962 section 3.2 paragraph 9 (delete the SCT extension, re-encode lengths) | `[ok]` | `tests/test_certscan.py::test_an_extension_that_merely_contains_the_oid_bytes_is_kept` | M2 |
| `certscan.precert_tbs()` | RFC 6962 section 3.2 paragraph 9 (delete the poison extension); equals the logged TBS when the issuer did not change | `[ok]` | `tests/test_certscan.py::test_precert_tbs_equals_the_logged_precert_tbs` | M2 |
| `certscan.subject_public_key_info()` | RFC 6962 section 3.2 paragraph 8 (`issuer_key_hash` is SHA-256 over the issuer's DER `SubjectPublicKeyInfo`, so the certificate's own octets) | `[ok]` | `tests/test_embedded_verify.py::test_the_issuer_spki_helper_returns_the_exact_bytes_the_log_hashed` | M2 |
| `sct.verify_embedded()` | RFC 6962 section 3.2 paragraph 9 and section 3.3: the embedded SCTs of a served chain, rebuilt from the chain alone; an unpinned log is `verified=None`, never false | `[ok]` | `tests/test_embedded_verify.py::test_production_embedded_scts_verify_from_a_served_chain` | M2 |
| `checkpoint.parse_note()` | C2SP signed-note, "Format" (commit `09f3e51`) | `[ok]` | `tests/test_checkpoint.py::test_malformed_notes_are_refused` | M3 |
| `checkpoint.verify_note()` | C2SP signed-note, "Signatures": unknown (name, ID) ignored, a known key that fails rejects the note, no known signer rejects it; Ed25519 (0x01) and RFC 6962 tree head (0x05) | `[ok]` | `tests/test_checkpoint.py::test_the_signed_note_spec_example_verifies_under_its_vkey` | M3 |
| `checkpoint.parse_checkpoint()` | C2SP tlog-checkpoint, "Note text" | `[ok]` | `tests/test_checkpoint.py::test_the_checkpoint_spec_example_text_parses` | M3 |
| `checkpoint.verify_checkpoint()` | C2SP tlog-checkpoint "Signatures" and static-ct-api "Checkpoints" (type 0x05, against a production STH re-wrapped; a static log's own checkpoint is not in the fixtures) | `[ok]` | `tests/test_checkpoint.py::test_a_production_sth_rewrapped_as_a_type_5_checkpoint_verifies` | M3 |
| `certscan.split_certificate()` | RFC 5280 `Certificate`/`TBSCertificate` field order, strict DER; a substring lookup is the defect it replaces | `[ok]` | `tests/test_certscan.py::test_an_oid_inside_another_value_is_not_the_extension` | M2 |

Rows that name no callable are decisions, migrations and prerequisites rather than functions; the matrix tests
skip them, and the same honesty rule binds them.

| Item | Spec | Status | Where | Milestone |
|---|---|---|---|---|
| `sct.verify_embedded` over a served chain: compose `certscan.tbs_without_sct`, the issuer SPKI hash of whichever other chain element the log's signature identifies (RFC 9846 section 4.5.1 paragraphs 7 and 8: order is only a SHOULD, extraneous certificates and arbitrary orderings must be tolerated), and `sct.verify`; an unpinned log is `verified=None`, never false, and neither is a chain that omits the leaf's issuer (`certscan.issuer_name` against `subject_name`): `False` only when the certificate the leaf names as its issuer is present and is not what the log signed over | RFC 6962 sections 3.2, 3.3 | `[ok]` | `tests/test_embedded_verify.py::test_production_embedded_scts_verify_from_a_served_chain` (the six live captures; every other SCT in those certificates is for an unpinned log and comes back `None`) | M2 |
| Move the private P-256 verifier (`ctspy/ecdsa.py`) into the sibling seam `sigwire[verify]` and delete the copy here | FIPS 186-5; the portfolio rule on cryptographic primitives | `[ok]` | `tests/test_signatures.py::test_a_hundred_random_signatures_agree_with_openssl`, and the 23-log fleet in `tests/test_production_sths.py`, stay green through the move; the suite went from 3.2 s to 0.7 s. `ctspy/ecdsa.py` keeps `EcdsaKey`, the strict SPKI and DER readers and `verify_sha256`'s False-not-raise contract; `P256` and `Curve` are re-exported. `sigwire[verify]` is now ctspy's one runtime dependency (`docs/strategy.md`) | - |
| Signed-note and checkpoint parsing and verification (the missing half of `tools/tile_probe.py`'s `checkpoint_verified: false`) | C2SP signed-note, tlog-checkpoint, static-ct-api "Checkpoints" at commit `09f3e519fe79bcbdccadcf821182e3b488a14d71`, read in full 2026-11-13 | `[ok]` | `tests/test_checkpoint.py`: the signed-note example vector verifies, 12 malformed notes and 9 malformed checkpoints are refused, and the unknown-key, known-failing-key and name-or-ID-alone rules are each pinned. Code in `ctspy/checkpoint.py` | M3 |
| `tools/tile_probe.py` records `checkpoint_verified` from `checkpoint.verify_static_log_checkpoint`, fed the key and submission prefix the log list declares (`verify_log_checkpoint`, a pure function the networked tool calls; the origin line is checked against the prefix because the type-0x05 signature does not cover it). **Not run live** (no request to a third-party host was made in writing this); the tile data is still not tied to the root by an inclusion proof | C2SP static-ct-api "Checkpoints" | `[ok]` | `tests/test_tile_probe_checkpoint.py::test_a_checkpoint_signed_by_the_declared_key_under_the_declared_origin_is_verified`, `::test_a_checkpoint_from_a_log_the_list_does_not_declare_is_not_verified`, and `tests/test_checkpoint.py::test_a_valid_signature_under_a_different_origin_line_is_a_forgery`. A genuine static log's own checkpoint is still absent from the fixtures: the positive case re-wraps a dynamic log's STH | M3 |
| Signature type 0x04 (timestamped Ed25519 cosignature): signed message `cosignature/v1`, `time <decimal>`, then the checkpoint lines including extension lines; body is `uint64 timestamp` and 64 bytes; key ID over type byte 0x04. Read in tlog-cosignature and tlog-checkpoint at commit `09f3e51`. The spec prints the signature *input* for an example but no signature, so the test signs that input with a generated key; no third-party vector. A future timestamp is returned, not rejected (the spec's MAY; the caller owns the clock) | C2SP tlog-cosignature "Ed25519", tlog-checkpoint "Ed25519 Checkpoint Cosignatures" | `[ok]` | `tests/test_checkpoint.py::test_the_cosignature_message_is_the_specifications_example_input`, `::test_a_cosignature_covers_the_extension_lines_and_the_timestamp`, `::test_the_cosignature_key_id_uses_type_byte_four_and_its_vkey_round_trips` | M3 |
| Signature type 0x06 (timestamped ML-DSA-44) and subtree cosignatures: `checkpoint.mldsa44_cosigner_verifier` and `parse_vkey` take a 1312-byte key with the key ID over type byte 0x06; a note line is `uint64 timestamp` and the 2420-byte signature over `checkpoint.cosigned_subtree` (label `subtree/v1\n\0`, cosigner name, timestamp, origin, start 0, end the tree size, root; extension lines not covered); `checkpoint.verify_subtree_cosignature` checks the timestamp-0 subtree form. Verified through `sigwire.verify.mldsa.verify_mldsa44` (sigwire 13d98c7), which needs `cryptography` 48.0.0 or newer: on an older backend sigwire's `Unsupported` comes through, and the signing tests skip with that reason (`CTSPY_REQUIRE_MLDSA=1` in CI makes a skip fail). Evidence run in a scratch venv with `cryptography` 48.0.0. **Still missing:** no C2SP document or witness publishes a 0x06 signature, so every signature here is made in the test with a generated key; the primitive is pinned by sigwire against Wycheproof's ML-DSA-44 vectors, but nothing outside ctspy pins the `CosignedSubtree` encoding. Close with a cosignature from a deployed ML-DSA-44 witness (fetching one is the owner's call, like other third-party traffic) | `c2sp:tlog-cosignature@09f3e51§ML-DSA-44`, `§Subtree cosignatures`; `c2sp:tlog-checkpoint@09f3e51§ML-DSA-44 Checkpoint Cosignatures`, read 2026-11-14 | `[part]` | `tests/test_mldsa_cosignature.py::test_an_mldsa44_checkpoint_cosignature_verifies` | M3 |
| Signature type 0x02 (ECDSA note signatures "as implemented by github.com/transparency-dev/witness"): defined by code, not by a C2SP document; decide whether to implement from that source | signed-note "Signature types" | `[ ]` | owner decision | - |
| A `get-sth` response to a checkpoint and back: static-ct-api says it is possible "with knowledge of the origin line" and no private key. `checkpoint.from_sth(sth, origin, log_id)` and `checkpoint.to_sth(data, origin, log_id)` do it (the log ID is needed because it is hashed into the key ID); neither verifies. `to_sth` refuses a missing or duplicated signature line, extension lines and a different origin line | C2SP static-ct-api "Checkpoints" | `[ok]` | `tests/test_checkpoint.py::test_a_checkpoint_made_from_a_production_sth_verifies_and_converts_back_to_the_same_sth` (a real Argon2026h2 STH, byte-equal to the hand-built form and back to an equal STH that `sth.verify` accepts), `::test_from_sth_produces_exactly_the_checkpoint_built_by_hand`, `::test_to_sth_ignores_other_signature_lines_and_refuses_ambiguity` | M3 |
| Data-tile parse and leaf layout of a static-CT log | C2SP static-ct-api, tlog-tiles at commit `09f3e519fe79bcbdccadcf821182e3b488a14d71`, read raw 2026-11-13 (sha256 `951b7c96...` and `e7173ca6...`, matching primarysource's catalogue); INVENTED tiles, since neither specification has a sample and no real production tile is checked in | `[ok]` | `tests/test_tiles.py::test_a_data_tile_is_parsed_and_each_entry_hashes_to_the_level_0_tile` | M3 |
| Tile hashes to a checkpoint: rebuild the root of a tree from the tiles of each level (full tiles hashed with `tiles.subtree_hash`, the partial tile at the edge folded in) and compare it to a verified checkpoint's root; fetch only the partial tiles the checkpoint's size requires | C2SP tlog-tiles, "Merkle Tree" and "Partial Tiles", re-read raw 2026-11-13 at the pinned commit (sha256 `951b7c96...` matches). `tiles.root_from_tiles(size, get_tile)` reads only the partial tile at each level (the peaks of a tree are the set bits of its size, and bits 8l to 8l+7 are exactly that level's partial-tile width) and folds the peaks; `tiles.check_full_tiles` checks each full tile against the entry that stands for it one level up. INVENTED tile sets built from the tree in the test; no real log's tiles, and the comparison with a verified checkpoint's root is the caller's | `[ok]` | `tests/test_tiles.py::test_tiles_rebuild_the_checkpoint_root` (12 sizes from 1 to 70,000 against `merkle.tree_hash`, and only partial tiles read), `::test_full_tiles_are_checked_against_the_level_above`, `::test_a_wrong_edge_tile_changes_the_root_and_a_short_one_is_refused` | M3 |
| `tools/tile_probe.py` parses with `tiles.parse_data_tile` instead of its own `iter_tile_leaves`, and reports `leaf_index`. The library parser is strict, so a tile that does not parse to its last byte now yields no entries and a note, where the old parser kept the entries before the first doubt; **not run live** | static-ct-api, "Log entries" | `[ok]` | `tests/test_tile_probe_checkpoint.py::test_the_probe_uses_the_library_parser`, `::test_a_tile_the_library_refuses_yields_no_entries_and_a_note` | M3 |
| A real data tile and its level-0 hash tile of a production log in `tests/fixtures`, so the layout is pinned to a log's output and not only to the text; needs one GET per tile from a third-party log, not done (this round may not observe third-party hosts) | static-ct-api | `[ ]` | `tests/test_tiles.py::test_a_production_data_tile_hashes_to_its_hash_tile` (to be written) | M3 |
| The tile-level range differs between the two documents (static-ct-api 0 to 5, tlog-tiles 0 to 63) and so do the entry directory and format (`data` holds `TileLeaf` data tiles, `entries` holds uint16 length-prefixed entry bundles). `TiledLog.spec` (default `static-ct-api`) fixes `max_level` and `entry_kind`; `fetch_tile` refuses the other document's `kind` before any request; `entries` tiles are checked with `tiles.parse_entry_bundle`, strict to the last byte (a zero-length entry is accepted: the encoding admits it and the text does not forbid it). Hash tiles are the same in both documents, so `root_from_tiles` and `check_full_tiles` need no flavour. INVENTED bundles; no real tile is checked in. Also pinned: `::test_fetch_tile_checks_entry_bundles_with_the_bundle_parser`, `::test_an_entry_bundle_is_uint16_length_prefixed_entries` | `c2sp:tlog-tiles@09f3e51§Log entries`, `§Merkle Tree`, `§Partial Tiles`; `c2sp:static-ct-api@09f3e51§Log entries`, `§Merkle Tree`, read 2026-11-14 from the local collection | `[ok]` | `tests/test_tiles.py::test_tiled_log_binds_level_range_and_entry_directory_to_its_spec` | M3 |
| C2SP specifications cited by primarysource `c2sp` collection refs (`c2sp:<doc>@09f3e51§<Section>`), one publisher URL per document kept in the table | `docs/rfc-map.md`, "Documents outside the RFC series" | `[ok]` | Collection imported 2026-11-14: 31 files at `09f3e519fe79bcbdccadcf821182e3b488a14d71`, sha256-checked by the importer and on every read, CC BY 4.0; reached through the CLI, because the workspace's primarysource MCP server has no `c2sp` tool. signed-note, tlog-checkpoint, tlog-cosignature, and static-ct-api and tlog-tiles in full are read; every ref in `docs/rfc-map.md`, `ctspy/checkpoint.py` and `tests/test_checkpoint.py` resolves with `cite`. rfc-map maps each static-ct-api and tlog-tiles section's client obligations to ctspy and lists the gaps, filed as the four rows below. A documentation row, so it has no test | - |
| Entry bundles hashed against their level-0 tile: `tiles.verify_entry_bundle` parses a bundle (`parse_entry_bundle`) and requires each entry's RFC 6962 section 2.1 leaf hash (`merkle.leaf_hash`) to equal the level-0 tile's hash at its position; `VerificationError` names the first disagreement and a count mismatch in either direction. INVENTED bundles; no real tile is checked in | `c2sp:tlog-tiles@09f3e51§Log entries` | `[ok]` | `tests/test_tiles.py::test_entry_bundle_entries_are_hashed_against_the_level_0_tile` | M3 |
| gzip-encoded tiles: `tiles.decode_body` gunzips `gzip` and `x-gzip` (a comma-separated list undone last to first), refuses an unknown coding, corrupt or truncated gzip and a body over `MAX_DECODED_BODY` (64 MiB, decompressed incrementally so a bomb stops at the limit) with `ContentEncodingError`; `fetch_tile` accepts `get` returning bytes (taken as already decoded) or `(body, content_encoding)` and treats a bad body as that prefix's failure; `tools/tile_probe.py` still sends `Accept-Encoding: identity`, reads `Content-Encoding` and never parses compressed bytes. **Missing:** ctspy ships no transport, so sending `Accept-Encoding: gzip, identity` (the SHOULD) is the caller's and no test pins it; the probe measures stored bytes by design. The probe's decoding is not run live | `c2sp:static-ct-api@09f3e51§Log entries` ("Clients MUST support `Content-Encoding: gzip`"), `c2sp:tlog-tiles@09f3e51§Log entries` | `[part]` | `tests/test_tiles.py::test_fetch_tile_decodes_gzip_and_the_legacy_get_still_works`, `::test_gzip_body_decodes_and_identity_passes_through`, `::test_gzip_decompression_bomb_is_refused_at_the_limit`, `::test_unknown_content_encoding_raises_loudly`, `tests/test_tile_probe_checkpoint.py::test_the_probe_decodes_a_gzip_body_it_did_not_ask_for` | M3 |
| Prefix balancing and the parallel full-tile fallback (both SHOULD): `TiledLog(..., balance=True)` rotates the starting prefix round-robin per tile (`order_prefixes`, every prefix stays reachable on failure), and `fetch_tile(..., parallel_fallback=True)` requests the partial and the full tile at once, preferring the partial, and raises a transport fault on the partial request exactly as the sequential path does (`::test_a_transport_fault_is_raised_the_same_way_on_both_fallback_paths`). **Both are off by default**, because rotating by default breaks the first-prefix order existing callers rely on and a default parallel fallback costs an extra full-tile download on every partial fetch; a caller meets the SHOULDs only by opting in. The balancing is a counter, not load- or latency-aware, which the text does not require | `c2sp:tlog-tiles@09f3e51§APIs`, `§Partial Tiles`; `c2sp:static-ct-api@09f3e51§Partial Tiles` | `[part]` | `tests/test_tiles.py::test_balanced_prefixes_rotate_per_request_and_default_order_is_unchanged`, `::test_parallel_fallback_requests_the_full_tile_without_waiting_for_the_partial` | M3 |
| Issuers: `issuers.issuer_path`, `fetch_issuer` and `chain_of` build `issuer/<lowercase hex SHA-256>`, try each URL prefix in order (also after a malformed or mismatching answer, since prefixes MUST serve the same content), and accept only one strict DER certificate (`certscan.split_certificate`) hashing to the fingerprint; `chain_of` turns `TileLeaf.chain` back into certificates, fetching each fingerprint once. No Content-Type or caching check (the transport's). The certificates in the tests are real leaf certificates from `live-scts.json` standing in for issuers, not captured issuer responses; the transport is invented | `c2sp:static-ct-api@09f3e51§Issuers`, read 2026-11-14 | `[ok]` | `tests/test_issuers.py::test_fetch_issuer` | M3 |
| Checking an SCT by its `leaf_index`: `sctaudit.find_leaf_index` flags a static-log SCT that lacks it (never raises; the log MUST include it), `locate` and `audit_tile` / `audit_leaf` find the entry in its data tile, and `audit_sct` fetches the tile through `tiles.fetch_tile`. The entry is compared with the SCT (timestamp and extensions; under a pinned key the signature over the tile's own `timestamped_entry`, which `c2sp:static-ct-api@09f3e51§Log entries` says is the leaf's sub-structure). `SctAudit.verified` is `True`, `False` or `None` as `sct.EmbeddedResult`: an unpinned log is undecided, never success. The data tile is not tied to a checkpoint inside `audit_sct`; all tile data is invented and the key generated | `c2sp:static-ct-api@09f3e51§SCT Extension`, `§Log entries`, read 2026-11-14 | `[ok]` | `tests/test_sctaudit.py::test_audit_sct` | M2 |
| Following a growing tiled log: `tilewatch.watch_tiles` verifies the checkpoint (`origin` is required, because a type-0x05 signature does not cover the origin line), fetches the level-0 hash tiles up to the head including the partial one, proves consistency with the last position by extending its frontier over the new level-0 hashes and folding to the signed root (a tiled log serves no consistency proofs), rebuilds the root from the edge tiles of every level, and only then delivers entries to the sink. A smaller tree and a same-size different root raise. `defer_partial=k` withholds a trailing partial data tile for at most `k` passes (a count, the module has no clock) while still verifying the partial level-0 tile each pass. Both documents work through `TiledLog.spec`. **Not met:** the parallel full-tile fallback inside a pass (`fetch_tile`'s is opt-in, `parallel_fallback`); a first pass over a large log fetches every level-0 tile and is linear; a checkpoint that fails verification is not retried on another prefix. INVENTED tiles and checkpoints signed with a generated key; not run against a live log. A mutation pass (frontier comparison, edge-root comparison and the same-size fork check each disabled) fails the suite, run 2026-11-14 | `c2sp:static-ct-api@09f3e51§Partial Tiles`, `§Checkpoints`; `c2sp:tlog-tiles@09f3e51§Log entries`, `§Merkle Tree`, `§Partial Tiles` | `[ok]` | `tests/test_tilewatch.py::test_watch_tiles` | M5 |
| RFC 5246's 10 verified errata read against `DigitallySigned` and the registry bytes in `sct.py` | RFC 5246 (obsolete; frozen into CT v1) | `[ok]` | read 2026-11-13, table in `docs/rfc-map.md`: none touches section 4.7 or 7.4.1.4.1 and none changes a byte ctspy reads; 4109 (`ASN.1Cert<1..2^24-1>`) is already what `entry.py` does. A documentation row, so it has no test | - |
| Where the ECDSA signature body inside `DigitallySigned` is defined: RFC 5246 section 4.7 specifies RSA and DSA only. Found and cited from `ecdsa.parse_der_signature`: RFC 4492 section 5.4 (DER `Ecdsa-Sig-Value` in the opaque vector), unchanged in RFC 8422 section 5.4 and referenced by RFC 9846 section 4.3.3; the five verified errata of RFC 4492 and RFC 8422 read, none touches it | RFC 5246 section 4.7; RFC 4492, RFC 8422, RFC 9846, read 2026-11-14 | `[ok]` | `docs/rfc-map.md`, "Where the ECDSA body of `DigitallySigned` is defined". A documentation row, so it has no test | - |
| Ed25519 (0x0807): `[no]` until a log in Chrome's list declares it; the guard is a test that fails when any log key in the signed list (`logs` and `tiled_logs`, 89 logs in list version 96.2) is not P-256 or its `log_id` is not the key's hash, and that an Ed25519 SPKI is refused at pin-load | RFC 8032 (6 verified errata); RFC 9162 section 10.2.2 | `[ok]` | `tests/test_signatures.py::test_every_log_in_the_signed_list_declares_a_p256_key` | - |
| Log key algorithms beyond ECDSA P-256 in `sth.verify` and `sct.verify` (both take an `EcdsaKey` only). RFC 6962 section 2.1.4 paragraph 1 lets a v1 log use "RSASSA-PKCS1-V1_5 with SHA-256 ... a key of at least 2048 bits" as well as P-256, and RFC 9162 section 10.2.2's registry has `ed25519 (0x0807)` beside `ecdsa_secp256r1_sha256 (0x0403)`; neither a v1 RSA log nor a v2 Ed25519 log can be watched today. Measured 2026-11-14 against the signed log list (89 `logs` and `tiled_logs`): every key is P-256, which `tests/test_signatures.py::test_every_log_in_the_signed_list_declares_a_p256_key` pins and which fails the day a listed log declares anything else. **Deferred on purpose** until then: a key type accepted by both verifiers would be an API with no log to test it against (README non-goals; v2 has no deployed log). Pieces exist for the day: `loglist.verify_pkcs1_sha256`, `sigwire.verify.eddsa` and `rsa`. Reported by certledger's standards pass | RFC 6962 section 2.1.4; RFC 9162 sections 2.2, 10.2.2 | `[ ]` | `tests/test_signatures.py::test_every_log_in_the_signed_list_declares_a_p256_key` is the trigger; the verifier tests are to be written | - |
| `tools/fetch_evidence.py` carried its own DER helpers (`sct_extension_payload` found the OID by substring, `strip_extension` deleted any extension whose bytes merely contain it). They are deleted and `fetch_evidence.py` and `check_precert_reconstruction.py` call `certscan`; this is its own step, separate from the library work, so the evidence stays byte-comparable. Before the edit the old helpers and `certscan` were compared on the six live fixtures: payload, reconstructed TBS and issuer SPKI were identical in all six. **Not run live**: both tools are networked, so the owner runs `python tools/check_precert_reconstruction.py` once to see 29 of 29 again | RFC 6962 section 3.2 | `[part]` | `tools/check_precert_reconstruction.py` (networked; not a gate) | - |
| `policy.acceptable()`: resolve to `[no]` and delete the stub (it contradicts the README non-goal) | owner decision | `[ ]` | `tests/test_public_api.py::test_stubs_are_loud` | - |

The `Where` column used to name `tests/test_obligations.py`, a file this repository never had. That
was the row lying about being checkable, which is worse than an honest gap.

An open row's `Where` names the test that will pin it, marked `(to be written)`: none of those files
exists yet. The `Milestone` column places each row on the section 2 ladder; `entry.parse_extra_data()`
at M6 is a judgement (production-entry reconstruction is cross-checked against live logs), the others
quote the ladder. Section numbers in the `Spec` column were read from RFC 9162's outline through rfclib
on 2026-11-07.


## 2. Milestones

- M1 static Merkle trees and both proof types against published vectors
- M2 SCT and STH parsing plus signature verification
- M3 tile fetching with caching and a mirror fallback
- M4 the submission client for chains and pre-certificates
- M5 a monitor with a durable cursor and diff output
- M6 publication: 0.1.0 with cross checks against a production log

Every milestone is accepted by its rows above flipping to `[ok]` with a named test, not by
the code existing. Coverage in `pyproject.toml` ratchets in the same commit.

## 3. Errata watch

- RFC 9162 is Experimental with 1 erratum on file and none verified: expect variation between implementations and pin tests to real logs.
- **Measured against the deployed fleet, 2026-11-05** (`tools/fetch_evidence.py`, 23 operational logs
  across 5 operators): every log signs its own head as section 4.4 predicts, and a production
  consistency proof from a 3-billion-entry tree verifies, as do proofs for five prefixes of a 41-entry
  block whose roots `ctspy` computed itself - which checks the tree hash, not only the proof verifier.
  Two facts matter for a client, and one retired finding had to be corrected. `get-entries` hands back at
  most 32 entries whatever was asked - which RFC 9162 section 5.6 paragraph 8 *permits*, and which silently
  produces a wrong tree root in a client that assumes it received what it requested - and `get-sth`'s
  `tree_head_signature` is RFC 5246's `DigitallySigned`, so the transcript was signed over the inner bytes
  and a verifier handed the served value fails against the whole fleet. The third item in this list used to
  read "no operational log serves inclusion proofs" (20 answered 404, two 403, one 429); the sweep had asked
  a path no RFC defines and omitted a required input, and asked correctly every log in the list served a proof
  that verified - see `tests/test_production_inclusion.py`. The `consistency` field name, also once listed as a
  discrepancy, matches both specifications. All of it is recorded in `docs/interop.md` with the fixtures that
  show it, because "the RFC says X" stops being sufficient evidence the moment the fleet says Y - and, as this
  correction shows, so does "the fleet says Y" stop being evidence once someone has misread the question.

- **RFC 6962 errata, read through rfclib on 2026-11-13.** Erratum 3686 (**verified**, section 4.2): in a
  precertificate chain only the first element may be a precertificate. It is applied: `entry.parse_extra_data`
  refuses a stored chain with a second one, pinned by
  `tests/test_certscan.py::test_a_chain_element_that_is_a_precertificate_is_refused`, and it binds
  `client.add_chain`. Erratum 4204 (reported, section 3.1): the first `precertificate_chain` certificate must
  certify the Precertificate, not "the first certificate". Erratum 4286 (reported, editorial, section 3). Only a
  verified erratum is applied; the details are in `docs/rfc-map.md`.
- **Erratum 8670** (editorial, held for document update) touches the shift loops of sections 2.1.3.2
  step 4.b.ii and 2.1.4.2 step 6.b.iii: the printed text ends the loop on "until either LSB(fn) is
  set or fn is 0", and the corrector deletes the second clause because `fn == 0` is unreachable
  (step 4.a fails on `sn == 0`, and `fn <= sn` is invariant). Both readings compute the same thing
  provided the implementation does not *accept* `fn == 0` as an exit; `ctspy/merkle.py` shifts until
  the bit is set and `test_the_rightmost_leaf_consumes_exactly_two_path_nodes` pins the case.
- RFC 9162 obsoletes RFC 6962; log artifacts from 2013 deployments still follow 6962 shapes, so the reader must accept both.


## 4. Deliberate non-goals

| Non-goal | Status | Revisit when |
|---|---|---|
| running a log: the audit trail needs independent operators, not another client library | `[no]` | a named document requires it |
| browser policy decisions about which logs are accepted, which belong to the platform | `[no]` | a named document requires it |
| certificate issuance, which is enrollkit and pkix | `[no]` | a named document requires it |

## 5. Open questions

- **Static-merge logs appeared to store something the specification does not describe.** Resolved, and the
  question was wrong in both of its halves. Three of the ten entries at Argon2026h2 indices 0-9 are x509
  entries, whose
  `extra_data` contains no precertificate at all (section 4.6), so part of the "11-byte divergence" was a
  real `TBSCertificate` compared against an issuer's. The precerts that fail to reconstruct are not a merge
  artefact either: they fail in live logs at the same rate, because they were signed by a Precertificate
  Signing Certificate, and RFC 6962 section 3.2 paragraph 9 rewrites the issuer and the Authority Key
  Identifier of the logged `TBSCertificate` in exactly that case. Cross-tabulated over 494 precerts in five
  logs, poison-only reconstruction and `issuer_key_hash == SHA256(chain[0].SPKI)` are perfectly diagonal -
  321 entries both - and the other 173 match `chain[1]`. `docs/interop.md` carries the measurement and the
  consequence: an issuer graph must key on `issuer_key_hash`, because a third of `chain[0]` values are
  CT-only signing certificates that are not CAs.
- **v2 has no one to interoperate with.** `TransItem`, v2 SCTs and tile fetching are specified in
  RFC 9162 and unimplemented or untested against a server here, because no v2 log is in the log list.
  Writing them first means writing code nobody has confirmed reads the same bytes.
- **Ed25519** is registered by section 10.2.2 (0x0807) and deliberately unimplemented; a log declaring it
  currently fails at pin-load, loudly. Is loud refusal enough until a log actually uses it?
- **The precert transcript rule was verified, the poison-vs-SCT question was not generalised.** Six
  signatures from six logs all reconstruct with "delete the SCT extension from the final certificate", and
  thirteen logged precert entries all reconstruct with "delete the poison extension from the stored
  precert". Those are the two shapes deployed logs emit today; whether a log exists that logs a precert
  whose TBS keeps an SCT list is unknown, and `certledger` should refuse rather than guess if it meets one.
- **Where does `policy.acceptable()` sit?** The row is `design` with no ladder rung. Two readings: M6, as
  part of publication, or `[no]` under the section 4 non-goal that browser log-acceptance policy belongs
  to the platform. The row keeps its meaning until that is decided (portfolio decision D24).
- **Which document does `tiles.fetch_tile()` cite?** Settled for now: the C2SP specifications, by URL and commit, in `docs/rfc-map.md`; the owner may still prefer a snapshot. The row used to say RFC 9162, whose outline has no
  tile section (read through rfclib, 2026-11-07); the tile layout deployed logs serve is specified outside
  the RFC series, and the row now cites it.

## 6. Publication checklist

- [ ] every `[ ]` row above either `[ok]` or moved to a named later milestone
- [ ] `docs/research.md` claims re-verified and the dated ones either promoted or deleted
- [x] interoperability evidence recorded in `docs/` against a non-Python implementation
      (`docs/interop.md`: 23 operational logs across 5 operators, production consistency proofs against
      roots this library computed itself, 15 SCTs from live certificates)
- [x] `tools/check_dist.py` proves the wheel and sdist ship what the README promises (run 2026-11-14 against a build made
      outside the repository: 28 wheel entries, 77 sdist files, all 14 fixtures; it fails on a wheel without `py.typed` or
      a module, on a stale or altered module, on wrong dependency metadata, on scratch files, on an sdist without a
      fixture, and on a missing or empty directory)
- [ ] version 0.1.0 tagged, trusted publisher configured, README badges uncommented

## Board projection

`py sdk-forge/sync_roadmap.py --project ctspy --check` projects section 1 onto GitHub issues, collected on
Project V2 **#4 "Protocol SDK portfolio"**, the only board. Read with `gh project item-list 4` on 2026-11-07:
**7 items** from this repository, all in Backlog: 4 row issues (`tiles.fetch_tile`, `client.add_chain`,
`monitor.watch`, `policy.acceptable`, each `status:unimplemented`) and 3 milestone issues (M3, M4, M5).
The matrix holds 13 rows: 6 `[ok]` and 3 `[no]` are deliberately not filed, which is why four rows out of
thirteen appear on the board.

A dated snapshot, not a live count. The board is the live view; this file is the source of truth.
