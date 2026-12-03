# ctspy

<!-- PyPI badges go live with the first release. Until then a version badge renders
     "no version" on the landing page, which reads as a defect rather than a date, so
     the badges stay commented out until the tag exists.
-->

**Pre-alpha.** SCT, signed-tree-head, Merkle-proof, log-entry, certificate-scan and log-list-signature
code is implemented and tested against real logs, and so are tile fetching (sans-IO, against the C2SP
static-ct-api and tlog-tiles layouts) and the v1 submission client (`client.add_chain`, sans-IO, its SCT
verified against the chain sent), and one pass of the v1 monitor loop (`monitor.watch`, with a durable
compact-frontier cursor), and the tiled-log counterparts: `tilewatch` (follow a static-ct-api or tlog-tiles log from verified checkpoints and tiles), `issuers` (a data-tile entry's chain by fingerprint) and `sctaudit` (an SCT checked by its `leaf_index`). The policy stub and the command line are not: they refuse (`NotImplementedError`, and a non-zero exit) rather than answering. Read
[ROADMAP.md](ROADMAP.md) for which rows are done and which test pins each.

ctspy -- certificate transparency verification in Python

CT is the audit trail for the whole Web PKI and Python cannot read it. Verifying that a certificate really is in a log means parsing an SCT, checking a signed tree head, and validating Merkle inclusion and consistency proofs over the tile layout logs publish. RFC 9162 defines version 2.0 and it is worth saying plainly that the RFC Editor records it as Experimental, obsoleting RFC 6962, which is why deployment policy rather than the RFC is the real compatibility target. Nothing on PyPI does any of this: ctlog is a combinatorial testing tool, ctkit is medical image processing, sct is a radar calibration toolbox, and transparency is a model explanation library.

## The gap, with a date

PyPI was queried on 2026-11-05 for this name and for every neighbouring project. Landscape
claims rot quickly: two projects in this portfolio shipped within five days of the survey,
which is why the table below carries dates instead of adjectives.

| Project | Version | Last release | Why it is not this project |
|---|---|---|---|
| ctlog | 0.7.1 | 2026-06-14 | SAT based combinatorial testing, unrelated |
| ctkit | 0.1.1 | 2026-09-11 | CT image processing, unrelated |
| Trillian, tombstone, ct-go | - | - | the Go tooling that actually runs the logs; no Python equivalent |

What this project intends to add:

- SCT parsing from the TLS extension, from X.509 and from OCSP, and signature verification against log keys
- signed tree head verification and the static Merkle tree with hashed leaf prefixes
- inclusion and consistency proof validation, including the empty tree and single leaf edges
- log storage tile fetching with mirror fallback (cache control is the transport's)
- a monitor that watches issued certificates and diffs them against what logs claim

What works today, as of 2026-11-05 - the list above is the plan, this is the code:

- v1 and v2 signed tree heads, parsed and verified: transcript, and ECDSA P-256 through `sigwire.verify` (the
  curve arithmetic is `cryptography`'s, not ours)
- the static Merkle tree, both algorithms the specification gives, plus inclusion and consistency proof
  validation with the ragged-tree edges covered
- v1 tree leaves (`MerkleTreeLeaf`, x509 and precert entries) and v1 SCTs: wire parsing, list parsing,
  and signature verification against a log key
- evidence rather than assertions: 23 operational logs' heads verified under their published keys,
  consistency proofs tying roots this library computed to a signed 3-billion-entry tree, six SCT
  signatures from six logs across four operators, and the precert reconstruction checked against entries
  three independent implementations serve. See [docs/interop.md](docs/interop.md).
- certificate scanning (`certscan`): the embedded SCT list and the precertificate `TBSCertificate`, found by
  walking the certificate's DER rather than searching its bytes, so a certificate that spells the extension's
  OID in a name or in another extension is not mistaken for one that has it
- Chrome's signed CT log list, verified offline: `loglist` checks the published RSASSA-PKCS1-v1_5/SHA-256
  signature with a pure-Python RSA public operation, so a journaled snapshot stays checkable without trusting the
  transport. It verifies a document and says nothing about whether a certificate is compliant - deciding that is
  the platform's job, see "What it does not do".
- C2SP signed notes and checkpoints (`checkpoint`): Ed25519 (0x01), the timestamped Ed25519 cosignature (0x04),
  RFC 6962 tree head signatures (0x05) and ML-DSA-44 cosignatures (0x06, which needs `cryptography` 48.0.0 or
  newer under `sigwire`). The 0x06 signatures are made in the tests: no log or witness publishes one yet.
- tile hashing and decoding (`tiles`): entry bundles checked against level-0 tiles, gzip bodies decoded, and opt-in
  prefix balancing and parallel full-tile fallback. The tile, checkpoint, `tilewatch`, `issuers` and `sctaudit`
  data is invented; no live tiled log has been read.

Not built: v2 `TransItem` and v2 SCTs, v2 submission and monitoring, and policy - partly
because RFC 9162's v2 has no deployed log to verify against yet.

## Specification spine

Status and publication dates below were read from the RFC Editor record on 2026-11-05. A
section number is cited only where that section was read in full; everything else cites the
document, which is the honest grain size for a plan. See [docs/rfc-map.md](docs/rfc-map.md).

| Document | Status | Published | What it gives this project |
|---|---|---|---|
| RFC 9162 | Experimental | 2021-12 | CT 2.0: SCTs, signed tree heads, the two proof types and the TLS extension |
| RFC 6962 | Obsolete | 2013-07 | version 1.0, still what many logs and captures emit |

### Errata watch

- RFC 9162 is Experimental with 1 erratum on file and none verified: expect variation between implementations and pin tests to real logs.
- RFC 9162 obsoletes RFC 6962; log artifacts from 2013 deployments still follow 6962 shapes, so the reader must accept both.

## Module layout

| Module | Responsibility |
|---|---|
| `sct` | v1 timestamp structure, list parsing, signature verification and `verify_embedded` over a served chain (RFC 6962 section 3.2; RFC 9162's v2 is not implemented) |
| `checkpoint` | C2SP signed notes and checkpoints: parsing, vkeys, Ed25519 (0x01, 0x04), RFC 6962 tree head (0x05) and ML-DSA-44 (0x06) signatures, subtree cosignatures |
| `certscan` | the embedded SCT list and precertificate TBS, plus the SPKI, issuer and subject names and extended key usage, located by DER structure (RFC 6962 sections 3.2, 3.3) |
| `entry` | `MerkleTreeLeaf`, leaf hashes and `extra_data` (RFC 6962 sections 3.1, 4.6) |
| `sth` | signed tree heads, timestamps and the STH consistency rule (RFC 9162) |
| `merkle` | static Merkle trees, leaf and node hash prefixes, proof validation (RFC 9162) |
| `transcript` | the TLS-style wire reader and writer every artifact is parsed with: strict integer widths and length prefixes, no trailing bytes |
| `errors` | `CtspyError`, and `VerificationError` (understood and not genuine) kept apart from the parse errors (never an artifact) |
| `ecdsa` | the CT edge around `sigwire.verify`: strict SPKI and DER-signature reading, `log_id`, and `verify_sha256` |
| `tiles` | log storage tiles: paths, sans-IO fetching, data-tile parsing and tile hashes to a root (static-ct-api and tlog-tiles, outside the RFC series) |
| `client` | `add-chain` and `add-pre-chain`, sans-IO, with the returned SCT verified over the chain sent (RFC 6962 sections 4.1, 4.2) |
| `monitor` | one pass of the RFC 6962 section 5.3 loop, sans-IO, with a durable frontier cursor; what to alert on is the sink's |
| `tilewatch` | one pass over a tiled log: verified checkpoint, level-0 hash tiles, frontier consistency, entries to the sink only after proof (static-ct-api, tlog-tiles); `backfill=True` walks a log nobody has tailed in `max_tiles`-capped steps, each tile authenticated through its ancestors |
| `tileproof` | a tree's frontier from its edge tiles, and one tile authenticated through its ancestor chain against it (sans-IO) |
| `anchors` | a log's `get-roots` / `get-anchors` answer, decoded as a list of DER certificates (unauthenticated: the list says nothing about trust) |
| `issuers` | a static log's issuer certificates by fingerprint, checked to hash to it |
| `sctaudit` | an SCT from a static log checked against the entry its `leaf_index` names |
| `policy` | stub: which logs and artifacts a deployment will accept (a non-goal below; see ROADMAP) |
| `cli` | the `ctspy` command: a stub that prints usage and exits 2 |
| `loglist` | verifying Chrome's signed log list (not RFC 9162 - a platform mechanism a monitor has to check) |

## What it does not do

- running a log: the audit trail needs independent operators, not another client library
- browser policy decisions about which logs are accepted, which belong to the platform
- certificate issuance, which is enrollkit and pkix


## Dependencies

One runtime dependency, `sigwire[verify]` (a sibling checkout until it is published), which is a strict seam
over the `cryptography` package for ECDSA verification: the portfolio rule is that cryptographic primitives
may come from `cryptography` and that ASN.1, X.509 and every wire format stay our own code. Certificate
walking is in-tree (`certscan`), and so are the SPKI and signature readers in `ecdsa`. `cryptography` is
also a development dependency, the oracle for the tests, and `asn1core` (a sibling checkout) is a test-only
dependency, the independent X.509 reader and builder; the installed package does not import it.

## Install

```bash
git clone https://github.com/b1tninja/ctspy ctspy
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\\Scripts\\Activate.ps1
pip install -e ".[dev]"
```

Not published to PyPI yet. The name is reserved for this repository's trusted publisher at
the moment of the first release.

## Development

Every gate in [AGENTS.md](AGENTS.md) must pass, on Linux and Windows alike:

```bash
ruff check . && ruff format --check .
mypy ctspy tests
pytest -q --cov
python -O -m pytest -q
```

The last line is the one that matters most in a protocol library. `-O` strips `assert`, and a
parser whose bounds checks were asserts stops being a parser under production flags. Wire
paths raise named exceptions; asserts belong in tests and nowhere else.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
