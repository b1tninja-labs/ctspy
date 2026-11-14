# Where every claim in this repository comes from

| Document | Status | Published | Verified against the publisher record on |
|---|---|---|---|
| RFC 9162 | Experimental | 2021-12 | 2026-11-05 |
| RFC 6962 | Obsolete | 2013-07 | 2026-11-05 |
| RFC 5246 | Obsolete (RFC 8446, RFC 9846) | 2008-08 | 2026-11-13 |
| RFC 8017 | Informational, current | 2016-11 | 2026-11-13 |
| RFC 4492 | Informational, obsolete (RFC 8422) | 2006-05 | 2026-11-14 |
| RFC 8422 | Proposed Standard, obsolete (RFC 9846) | 2018-08 | 2026-11-14 |
| RFC 9846 | Proposed Standard, current | 2026-07 | 2026-11-14 |
| RFC 8032 | Informational, current | 2017-01 | 2026-11-13 |
| RFC 9942 | Proposed Standard, current | 2026-06 | 2026-11-13 |

Citation rules, in the order they most often get broken:

1. Cite the document. A secondary write-up is a lead, not a source.
2. A section number is cited only if that section was read in full.
3. Errata are checked at each milestone freeze, not once at the start.
4. Where a claim came from a body outside the RFC series, that body is named here.

Re-verify with the RFC library rather than memory: `info('RFCnnnn')` for current status, `errata('RFCnnnn')` for corrections, and `read('RFCnnnn', view='normative')` for the MUST and SHOULD statements that become obligation rows.

## Why each document is here

- **RFC 9162** (obsoletes RFC 6962): CT 2.0, the Merkle tree and proof algorithms `merkle` and `sth` implement.
- **RFC 6962** (obsoleted by RFC 9162, still what every deployed log speaks): the v1 SCT, `MerkleTreeLeaf`,
  `extra_data` layouts, the X.509 SCT extension and the precertificate rules in `sct`, `entry` and `certscan`.
- **RFC 5246** (obsolete): still cited because CT v1 freezes the TLS 1.2 `digitally-signed` encoding and the
  hash and signature registry bytes (`sct`, `sth`). 10 verified errata on file, all read against the code on
  2026-11-13 (table below): none changes a byte ctspy reads or writes.
- **RFC 8017** (PKCS #1 v2.2): RSASSA-PKCS1-v1_5 for `loglist`'s check of Chrome's log-list signature. Errata
  read 2026-11-13 (5 verified, 1 held): A.2.3, A.2.4 (a SHA-224 label), 8.1.1, B.1 and 11.2/7.2 are naming and
  typography. None touches RSASSA-PKCS1-v1_5 verification with SHA-256.
- **RFC 8032** (EdDSA): not implemented. Ed25519 (0x0807) is refused at pin-load; its 6 verified errata must
  be read before it is ever built.
- **RFC 9942** (COSE Receipts, new 2026-06) and RFC 9943 (SCITT): tracked, not built. A second published
  encoding of Merkle inclusion and consistency proofs; no CT log serves it.
- ECDSA P-256 (FIPS 186-5) is verified by `sigwire.verify` since 2026-11-13; `ctspy/ecdsa.py` keeps only the
  CT-specific reading of the SPKI and the DER signature. The NIST source has no entry here yet (roadmap row).

## Errata, as the RFC Editor recorded them (read through rfclib, 2026-11-13)

| Document | Erratum | Status | Section | Effect on ctspy |
|---|---|---|---|---|
| RFC 6962 | 3686 | **Verified**, technical | 4.2 | In an `add-pre-chain` chain only the first element may be a precertificate; the rest are proper certificates. **Applied**: `entry.parse_extra_data` refuses a precert entry whose chain holds a second precertificate (`tests/test_certscan.py::test_a_chain_element_that_is_a_precertificate_is_refused`). Binds `client.add_chain` when it is written. |
| RFC 6962 | 4204 | Reported, technical | 3.1 | `precertificate_chain`'s first certificate MUST certify the Precertificate, not "the first certificate" (a cut-and-paste error). Not applied: unverified, and checking it needs a signature check along the chain. Read it this way when writing `client.add_chain`. |
| RFC 6962 | 4286 | Reported, editorial | 3 | The SCT promise covers a Precertificate as well as a certificate. No code effect. |
| RFC 9162 | 8670 | Held for Document Update, editorial | 2.1.3.2 | The shift loop's `or fn is 0` is unreachable; `merkle.py` exits only on the bit (ROADMAP section 3). |

### RFC 5246, ten verified errata read against `sct.py`, `sth.py` and `entry.py` (rfclib, 2026-11-13)

RFC 5246 is Obsolete (RFC 8446, RFC 9846) and is updated by RFC 5746, 5878, 6176, 7465, 7507, 7568, 7627, 7685,
7905, 7919, 8447, 9155 and 10015, none of which touches `digitally-signed`. ctspy uses three things from it: the
`DigitallySigned` structure (section 4.7), the `SignatureAndHashAlgorithm` code points (section 7.4.1.4.1:
sha256 = 4, ecdsa = 3, which `sct.py` and `sth.py` pin) and the vector rules (section 4.3). Neither section 4.7
nor section 7.4.1.4.1 has an erratum. Of the ten verified:

| Erratum | Section | Effect on ctspy |
|---|---|---|
| 4109 | A.4.2 | `ASN.1Cert` is `<1..2^24-1>`, not `<2^24-1>`. `entry.py` already reads it with `minimum=1` (`MAX_ENTRY`), as RFC 6962 section 3.1 also writes it. No change. |
| 4750 | 4.3 | A vector's length is a *whole* multiple of its element size, not an "even" one. ctspy reads vectors of length-prefixed opaque elements and checks every length against its container (`Reader.opaque`, `parse_list`). No change. |
| 1585, 2864, 2865, 4912 | A.4.2, 7.4.4, A.4.1 | `CertificateRequest.supported_signature_algorithms` bounds `<2..2^16-2>`. ctspy sends no handshake. Not applicable. |
| 3122, 3123 | A.4, A.4.2 | A missing comma and a missing `};` in the grammar appendix. Not applicable. |
| 2643 | E.3 | An inverted SSL 2.0 rollback check. Not applicable. |
| 4507 | 7.4.1.2 | A ServerHello after a ClientHello is not an error. Not applicable. |

One difference from the text, not an erratum: section 4.7 gives `DigitallySigned.signature` as
`opaque<0..2^16-1>`, and `sct.py` and `sth.py` read it as `<1..2^16-1>`. A zero-length signature cannot verify,
so refusing it early is deliberate strictness. Section 4.7 specifies RSA and DSA signature bodies only.

### Where the ECDSA body of `DigitallySigned` is defined (rfclib, 2026-11-14)

RFC 4492 section 5.4 paragraph 43, the ECC-in-TLS document in force when RFC 6962 was written: "The digitally-signed
element is encoded as an opaque vector <0..2^16-1>, the contents of which are the DER encoding" of
`Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` (paragraph 44). Its successor RFC 8422 (Proposed Standard,
2018) keeps the same sentence and structure in section 5.4 paragraphs 28-29, and RFC 9846 (TLS 1.3, 2026-07, which
obsoletes RFC 8422 and RFC 5246) section 4.3.3 paragraph 7 still defines the ECDSA signature as "a DER-encoded
[X690] ECDSA-Sig-Value structure as defined in [RFC4492]". So all three agree, and `ecdsa.parse_der_signature`
cites RFC 4492 section 5.4. RFC 6962 itself cites only RFC 5246 for the encoding; the link to RFC 4492 is RFC
5246's (RFC 4492 is updated by RFC 5246).

Verified errata: RFC 4492 has three (2389 and 3652 on `ECBasisType` in section 5.4, 4783 on wording in section
5.7) and RFC 8422 has two (5703 on the RSA reference in section 5.10, 6002 on IANA's DTLS-OK flag). None touches
`Ecdsa-Sig-Value` or how it sits inside `digitally-signed`. The DER strictness `parse_der_signature` adds (minimal
lengths, no leading zero bytes, no trailing data) follows from "DER encoding"; BER would allow the alternatives.

## Documents outside the RFC series

Neither rfclib nor itulib holds these. The primarysource `c2sp` collection does, and they are cited by its refs,
`c2sp:<document>@09f3e51§<Section>`: for example `c2sp:static-ct-api@09f3e51§Checkpoints`. Every ref in this
file resolves with `cite` (checked 2026-11-14). Commit `09f3e519fe79bcbdccadcf821182e3b488a14d71` is the tip of
`main` of <https://github.com/C2SP/C2SP> as read on 2026-11-13 (`git ls-remote`). Before the collection was imported, the
files were fetched raw from `raw.githubusercontent.com` at that commit on 2026-11-13 and their sha256 checked against
the collection catalogue; the imported copies hash to the same values (below). Rule 2 above applies as it does to
an RFC.

**The corpus on this machine.** Imported 2026-11-14 (`install.json` records `2026-11-14T22:20:05+00:00`) under
`%LOCALAPPDATA%\primarysource\c2sp\09f3e519fe79bcbdccadcf821182e3b488a14d71\`: 31 specification files at that
commit. The importer writes a file only if its sha256 equals the collection catalogue's pin, and the reader checks
the sha256 again on every load. The five files ctspy uses hash to `signed-note` `bd9bf002...`,
`tlog-checkpoint` `528317ad...`, `tlog-cosignature` `9cf3f0ef...`, `static-ct-api` `e7173ca6...` and `tlog-tiles`
`951b7c96...`; the last three are the values `ROADMAP.md` recorded from the raw fetches of 2026-11-13. Licence: CC BY 4.0, as `cite` prints for each ref. The
collection is reached through its command line:

    python -c "import sys; from primarysource.c2sp.cli import main; sys.exit(main(sys.argv[1:]))" read "static-ct-api@09f3e51§Log entries"

(`docs`, `outline <doc>`, `read <ref>`, `search "<words>" --doc <doc>` and `cite <ref>` are the subcommands.) The
`primarysource` MCP server in this workspace's sessions serves the `rfc`, `itu`, `nist` and `usb` tools and no
`c2sp` tool (checked 2026-11-14), so an agent that looks only at its MCP tools will not find these documents.

The table keeps one URL per document as the publisher record. The URLs are not used as citations.

| Specification | Publisher record (URL at the commit) | Needed for |
|---|---|---|
| static-ct-api | <https://github.com/C2SP/C2SP/blob/09f3e519fe79bcbdccadcf821182e3b488a14d71/static-ct-api.md> | the checkpoint a static log signs (`checkpoint.verify_static_log_checkpoint`), the tile layout, data tiles and `TileLeaf` (`tiles`), the `leaf_index` SCT extension (`tiles.leaf_index_of`); read in full 2026-11-14 |
| tlog-tiles | <https://github.com/C2SP/C2SP/blob/09f3e519fe79bcbdccadcf821182e3b488a14d71/tlog-tiles.md> | the tile paths, hash tiles, partial tiles, entry bundles and pruning static-ct-api builds on (`tiles`); read in full 2026-11-14 |
| tlog-checkpoint | <https://github.com/C2SP/C2SP/blob/09f3e519fe79bcbdccadcf821182e3b488a14d71/tlog-checkpoint.md> | the checkpoint a static log signs in place of an STH (`checkpoint.parse_checkpoint`; read) |
| tlog-cosignature | <https://github.com/C2SP/C2SP/blob/09f3e519fe79bcbdccadcf821182e3b488a14d71/tlog-cosignature.md> | the definition of "origin", and the Ed25519 checkpoint cosignature (type 0x04: `checkpoint.ed25519_cosigner_verifier`; read; the ML-DSA-44 half is read but not implemented) |
| signed-note | <https://github.com/C2SP/C2SP/blob/09f3e519fe79bcbdccadcf821182e3b488a14d71/signed-note.md> | the signature container a checkpoint is wrapped in (`checkpoint.parse_note`, `verify_note`; read) |

Read and implemented from these on 2026-11-13: `c2sp:signed-note@09f3e51§Format` (UTF-8, no control characters,
text ends with a newline, the last empty line separates the signatures, at least 16 signatures accepted),
`c2sp:signed-note@09f3e51§Signatures` (unknown (name, ID) pairs ignored; a known key that fails rejects the note; no
verifying known key rejects it), `c2sp:signed-note@09f3e51§Signature types` (0x01 Ed25519, 0x05 RFC 6962
`TreeHeadSignature`; 0x02, 0x04, 0x06 assigned but defined elsewhere) and `c2sp:signed-note@09f3e51§Verifier keys`;
`c2sp:tlog-checkpoint@09f3e51§Note text` (origin, decimal size without leading zeros, base64 root, opaque extension
lines) and `c2sp:tlog-checkpoint@09f3e51§Signatures` (no repeated name and key ID);
`c2sp:static-ct-api@09f3e51§Checkpoints` (type 0x05: key ID over the log ID, body `uint64 timestamp` then the
`TreeHeadSignature`, no extension lines). The example in `c2sp:signed-note@09f3e51§Example` is a test vector.
tlog-cosignature was read the same day: the "origin" is the checkpoint's first line
(`c2sp:tlog-cosignature@09f3e51§Cosigners`; for a static CT log the submission prefix,
`checkpoint.static_log_origin`); the Ed25519 cosignature (0x04, `c2sp:tlog-cosignature@09f3e51§Ed25519` and
`c2sp:tlog-checkpoint@09f3e51§Ed25519 Checkpoint Cosignatures`) signs `cosignature/v1`, `time <decimal>` and then
the checkpoint lines, extension lines included, and is implemented; the ML-DSA-44 cosignature (0x06,
`c2sp:tlog-cosignature@09f3e51§ML-DSA-44`) signs a `CosignedSubtree` and is not, because `cryptography` 46.0.7 has
no ML-DSA. The specification prints the 0x04 signature input for an example and no signature, so no third-party
vector exists.

Chrome's CT log list (`loglist`) is the other non-RFC source; its signature scheme is RFC 8017 above, and the
list's own format is Chrome's published schema, recorded in `docs/interop.md`.

### static-ct-api and tlog-tiles, section by section (read through the collection, 2026-11-14)

Both documents were read in full through the collection. The table gives what each section obliges a *client* (a
monitor, an auditor, a verifier of SCTs) to do and what in ctspy meets it; an obligation on the log alone is noted
only where a client relies on it.

| Ref | What it obliges a client to do | ctspy |
|---|---|---|
| `c2sp:static-ct-api@09f3e51§Parameters` | Tell the *submission prefix* (write APIs, and the checkpoint origin) from the *monitoring prefix* (read APIs); a log may use one value for both | `checkpoint.verify_static_log_checkpoint` takes the submission prefix, `tiles.TiledLog` the monitoring prefixes |
| `c2sp:static-ct-api@09f3e51§Submission APIs` | Nothing beyond RFC 6962: `add-chain`, `add-pre-chain` and `get-roots` are RFC 6962's, and the SCT and its signature are RFC 6962 section 3.2's. A log may refuse precertificates issued with a Precertificate Signing Certificate | `client.add_chain` (both endpoints; it already refuses a Precertificate Signing Certificate chain), `sct.verify`. No `get-roots` call exists; a client does not need one |
| `c2sp:static-ct-api@09f3e51§SCT Extension` | Read `CtExtensions` as a list of one-byte type and two-byte-length data, ignore the order, and expect no duplicated type. `leaf_index` (type 0) is a big-endian 40-bit index; the field is 8 bytes when it holds only that. TLS clients still include the field in the signed message (RFC 6962) | `tiles.leaf_index_of` (a duplicate and a `leaf_index` not 5 bytes long are refused, other types skipped), `TileLeaf.leaf_index`; `sct.verify` signs over the extensions as received. The index is not used for anything: gap 6 |
| `c2sp:static-ct-api@09f3e51§Monitoring APIs` | The cryptography is RFC 6962's; the tiles are another encoding of the same data | `merkle`, `tiles.subtree_hash` |
| `c2sp:static-ct-api@09f3e51§Merkle Tree` | Tile path `tile/<L>/<N>[.p/<W>]`, `L` 0 to 5, `N` in 3-digit elements with `x` on all but the last, `W` 1 to 255; a full tile is 256 hashes (8,192 bytes); a hash at level 1 or above is the MTH of a full tile below | `tiles.tile_path`, `parse_tile_path`, `format_index`, `parse_index`, `parse_hash_tile`, `subtree_hash`, `check_full_tiles`, `root_from_tiles`; `TiledLog.max_level` 5 |
| `c2sp:static-ct-api@09f3e51§Partial Tiles` | A partial tile at level `l` of a size-`s` tree is `floor(s / 256**l) mod 256` wide and is never hashed upward. MUST NOT fetch a partial tile without a verified checkpoint whose size requires it; SHOULD fetch the full tile in parallel as a fallback. A tailing client that skips partial data tiles MUST fetch the partial level-0 tile and verify the current checkpoint with it, MUST verify the next checkpoint's consistency with the current one, and MUST fetch a data tile that stays partial too long | `tiles.tile_width`, `tiles_for_tree`, `root_from_tiles` (asks only for the partial tiles the size needs); `fetch_tile` falls back to the full tile, one after the other, and its docstring leaves the verified-checkpoint precondition to the caller. Tailing: gap 4; parallel fallback: gap 5 |
| `c2sp:static-ct-api@09f3e51§Log entries` | Data tile `tile/data/<N>[.p/<W>]`: a sequence of `TileLeaf` (RFC 6962 `TimestampedEntry`; the submitted precertificate for a `precert_entry`; issuer fingerprints of 32 bytes in `<0..2^16-1>`), each matching the level-0 tile at its position. Clients MUST support `Content-Encoding: gzip`, which a log may use without negotiation, and SHOULD send `gzip` and `identity` in `Accept-Encoding` | `tiles.parse_data_tile`, `TileLeaf`, `verify_data_tile`, `fetch_tile(kind="data")`. gzip: gap 2 |
| `c2sp:static-ct-api@09f3e51§Issuers` | Each fingerprint a `TileLeaf` names is served at `issuer/<lowercase hex SHA-256>` as one DER certificate hashing to it | `TileLeaf.chain` holds the fingerprints; nothing fetches or checks an issuer: gap 3 |
| `c2sp:tlog-tiles@09f3e51§Parameters` | The origin line SHOULD be a URL prefix without scheme or trailing slash | `checkpoint.static_log_origin` (static-ct-api's stronger rule: the submission prefix) |
| `c2sp:tlog-tiles@09f3e51§APIs` | A log MUST NOT serve redirects; clients SHOULD balance fetches between the URL prefixes and SHOULD try another prefix when a fetch fails | `fetch_tile` tries the prefixes in order and requires its `get` not to follow redirects. Balancing: gap 5 |
| `c2sp:tlog-tiles@09f3e51§Checkpoints` | The checkpoint carries at least one signature from the log and may carry cosignatures | `checkpoint.verify_checkpoint`, `verify_note` (no known signer: rejected) |
| `c2sp:tlog-tiles@09f3e51§Merkle Tree` | As static-ct-api, with `L` 0 to 63, and a tile's start and end index `n * 256**(l+1)` and `(n + 1) * 256**(l+1)` | `TiledLog(max_level=63)`, `tiles.MAX_LEVEL_TLOG_TILES` |
| `c2sp:tlog-tiles@09f3e51§Partial Tiles` | As static-ct-api, except that fetching the full tile as a fallback is a MAY | as for static-ct-api |
| `c2sp:tlog-tiles@09f3e51§Log entries` | Entry bundle `tile/entries/<N>[.p/<W>]`: big-endian uint16 length-prefixed entries, each hashing (RFC 6962 section 2.1) to the level-0 tile; the same tailing MUSTs as static-ct-api; SHOULD send `gzip` and `identity` | `tile_path(kind="entries")`, `parse_tile_path`. The body: gap 1 |
| `c2sp:tlog-tiles@09f3e51§Pruning` | A log may refuse a full tile or bundle whose end index is at or below its *minimum index*; everything at or above it stays obtainable | `TileNotFoundError` is how a `get` reports the refusal; ctspy has no notion of a minimum index |
| `c2sp:tlog-tiles@09f3e51§Retention Policies` | Policy for log ecosystems; it suggests that relying parties reject entries below a per-log lower bound. No client MUST | nothing |

#### Gaps: obligations ctspy does not meet

1. **Entry bundles are parsed but not hashed against their level-0 tile.** `c2sp:tlog-tiles@09f3e51§Log entries`
   defines a bundle as uint16 length-prefixed entries, each hashing to the corresponding level-0 tile entry. Until
   8d0284f `fetch_tile(kind="entries")` checked bundles with the data-tile parser; it now uses
   `tiles.parse_entry_bundle` and `TiledLog.spec` keeps the two documents apart. What is still missing is the
   bundle counterpart of `verify_data_tile`: no function hashes a bundle's entries against the level-0 tile.
2. **gzip.** `c2sp:static-ct-api@09f3e51§Log entries` says clients MUST support `Content-Encoding: gzip`. Nothing in
   `ctspy/` decodes it, and `fetch_tile`'s docstring does not make it the `get` callable's job.
   `tools/tile_probe.py` sends `Accept-Encoding: identity` (on purpose, to measure stored bytes) and does not read
   `Content-Encoding`, so a log that compresses without negotiation would hand it gzip bytes that then fail to parse.
3. **Issuers.** `c2sp:static-ct-api@09f3e51§Issuers`: no function builds `issuer/<fingerprint>`, fetches it, or
   checks that the answer is one DER certificate hashing to the fingerprint, so a data-tile entry cannot be turned
   back into the chain RFC 6962's `extra_data` would carry.
4. **Tailing a tiled log.** `c2sp:static-ct-api@09f3e51§Partial Tiles` and `c2sp:tlog-tiles@09f3e51§Log entries`:
   `monitor.watch` is the RFC 6962 `get-entries` loop. There is no tiled monitor, and no function checks the
   consistency of two checkpoints from tiles, which a client that skips partial data tiles MUST do.
5. **Prefix balancing and the parallel fallback** (both SHOULD). `c2sp:tlog-tiles@09f3e51§APIs`: `fetch_tile`
   always tries `TiledLog.prefixes` in order and its `get` sees one full URL at a time, so its docstring's "balancing
   between them is the transport's" cannot be acted on. `c2sp:static-ct-api@09f3e51§Partial Tiles`: the full-tile
   fallback runs after the partial tile fails on every prefix, not in parallel.
6. **Checking an SCT by its index.** `c2sp:static-ct-api@09f3e51§SCT Extension` gives `leaf_index` so that auditors
   can check an SCT's inclusion by fetching the entry by index. `leaf_index_of` reads the index, but nothing fetches
   that entry and compares it with the SCT, and nothing flags an SCT from a static log that lacks `leaf_index`,
   which the log MUST include.
