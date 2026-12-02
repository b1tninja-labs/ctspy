# ctspy certscan and ecdsa against asn1core: where the two readers agree

Measured 2026-12-02. This is a measurement of two DER readers on one corpus. It takes no side on the
open question of whether ctspy's in-tree DER code should be replaced by `asn1core`, and it does not
recommend an answer.

## What was measured

| | |
|---|---|
| ctspy commit | `f3a412605a6bc5a12cff178d6d8b2bcf2c81ea0b` (`main`), working tree dirty with other people's uncommitted work; none of it is under `ctspy/certscan.py` or `ctspy/ecdsa.py` |
| asn1core commit | `8bb7442d8041bb5169e7030c0b5748ebf4b52e6f` when the final run started; `main` moved to `f4de81ffb0282c4ac59d7cbcd3afb3ba55590e11` while it ran (another session was merging). The working tree was clean apart from untracked `.claude/`, though earlier in the session `git status` showed a merge in progress (`UU ROADMAP.md`, staged `asn1core/build/tnauthlist.py`). The mutation-corpus table printed at `8e1656c0` (the first full run) is identical to the one at `8bb7442d`; the commits in between were not compared |
| asn1core import | editable, `D:\code\asn1core\asn1core\__init__.py`, `__version__ = "0.0.1"` |
| command | `python tools/compare_asn1core.py` (defaults: `--seed 20261202 --count 20000`) |
| determinism | two consecutive runs gave byte-identical stdout (md5 `4fb9fa78fb5469c858456d84799472c8`); run time 40 to 57 s |
| inputs | 57 distinct real DER certificates (`live-sct-signatures.json` certificate and issuer, six cases; `live-scts.json` `cert_der`; every certificate and chain element in `extra-data-layout.json`, 18 of them precertificates), 54 hand-built hazard certificates, 20,000 seeded mutants of the real certificates (the same mutants for every pair), and for ECDSA 6 real SCT signatures, 21 hand-built signatures and 20,000 mutants |
| asn1core modes | `strict` is `der=True`; `lenient` is `der=True, lenient_values=True`; `ber` is `der=False, lenient_values=True` |

`tests/fixtures/loglist` was not used: it holds log keys (SPKIs) and a signature over the list, not
certificates or ECDSA signatures, so it feeds neither pair.

The mutation corpus is 40% the byte mutator of `tests/test_parsers_only_raise_ctspy_errors.py`
(bit flips, byte overwrites, truncations, insertions, deletions, special length octets, appended bytes)
and 60% a structure-aware mutator that parses a certificate into a TLV tree (descending into OCTET
STRING contents where they parse, so extension values are reached), retags, duplicates, deletes or
swaps nodes, pads lengths non-minimally, makes lengths indefinite or scrambles a primitive, and then
re-encodes every enclosing length correctly.

## The pairs, and how each was mapped

Taken from asn1core's `ROADMAP.md` (the `ctspy (measured 2026-11-14)` row and the `dk.ext-ct`,
`dk.tbs-without-extension`, `dk.ecdsa-sig-value` rows). Where asn1core has no single call the glue is
in `tools/compare_asn1core.py` (`_asn1_*`, `asn1_outcomes`) so a reader can see what was assumed.

| ctspy | asn1core call used | glue and caveats |
|---|---|---|
| `certscan.split_certificate` | `parse_certificate(der, ...)`, compared on `.tbs_certificate` and `.extensions` as `(dotted_oid, critical, value, raw)` | ctspy's `CertExtension.span` has no field of that name; `Extension.raw` is the same octets (`der[span[0]:span[1]]`) and that is what is compared |
| `certscan.subject_public_key_info` | `x509.subject_public_key_info(der, ...)` | none |
| `certscan.extended_key_usage` | `cert.extension("2.5.29.37")` then `extensions.parse_extended_key_usage(ext.value)` | returns arc tuples; the glue joins them to dotted strings to compare with ctspy's `tuple[str, ...]`. `None` when the extension is absent |
| `certscan.embedded_sct_list` | `cert.extension(SCT_OID)` then `extensions.parse_sct_list(ext.value)` | none |
| `certscan.is_precertificate` | `cert.extension(POISON_OID)`; if present, `extensions.parse_ct_poison(ext.value)` | see "Differences in what a function means" |
| `certscan.tbs_without_sct` | `x509.tbs_without_extension(der, SCT_OID, ...)` | none |
| `certscan.precert_tbs` | the `is_precertificate` mapping above, then `x509.tbs_without_extension(der, POISON_OID, ...)` | no single asn1core call: see below |
| `certscan.tbs_without_extension` | `x509.tbs_without_extension(der, oid, ...)`, measured with `oid = 2.5.29.17` (SubjectAltName, never the only extension in a real certificate) | none |
| `ecdsa.parse_der_signature` | `keys.parse_ecdsa_signature(buffer)` | no `der=` or lenient option exists on this function |

Every function named in the ROADMAP line exists in the asn1core checkout measured, with the
signature the ROADMAP implies. Nothing was unmappable. Two notes on the mapping itself:

- `precert_tbs` does not map onto one asn1core function. ctspy's refuses a certificate with no poison
  extension ("returning it unchanged would hide a caller's mistake", as its docstring says);
  `x509.tbs_without_extension` returns the TBS unchanged when the OID is absent. The measurement adds the
  poison check in the glue and labels that refusal `(glue: not-precert)` in the output.
- `issuer_name` and `subject_name` exist in certscan but are not in the ROADMAP line. asn1core has
  `x509.issuer`/`x509.subject` (returning `Name`) and `certificate_parts(...).issuer`/`.subject` (raw
  octets). They were not measured.
- The ROADMAP row says `certscan.py (310 lines)`; the file is 353 lines now.

## Classes

| class | meaning |
|---|---|
| SAME | both accept and return equal values |
| BOTH-REFUSE | both refuse (the error classes always differ, see below) |
| CTSPY-REFUSES | ctspy refuses and asn1core accepts |
| ASN1-REFUSES | asn1core refuses and ctspy accepts |
| DIFFER | both accept and return different values |

## Headline

- DIFFER is **0** in every cell: real certificates, hazards and 20,000 mutants, all eight certificate
  pairs, all three asn1core modes, and the ECDSA pair. Whenever both readers accepted an input they
  returned equal values. (A zero in this class means none was found in this corpus, not that none
  exists.)
- The two readers disagree about **whether to accept** often, in both directions, and the direction
  depends on the mode. Details follow.
- On the 57 real certificates every pair is SAME in every mode (the only other outcome is the 39
  non-precertificates on which `precert_tbs` is refused by both).

## Real certificates

```
pair                                                                   asn1core          SAME   BOTH-REFUSE CTSPY-REFUSES  ASN1-REFUSES        DIFFER
split_certificate ~ parse_certificate(...).extensions                  strict              57             0             0             0             0
split_certificate ~ parse_certificate(...).extensions                  lenient             57             0             0             0             0
split_certificate ~ parse_certificate(...).extensions                  ber                 57             0             0             0             0
subject_public_key_info ~ x509.subject_public_key_info                 strict              57             0             0             0             0
subject_public_key_info ~ x509.subject_public_key_info                 lenient             57             0             0             0             0
subject_public_key_info ~ x509.subject_public_key_info                 ber                 57             0             0             0             0
extended_key_usage ~ extension(2.5.29.37)+parse_extended_key_usage     strict              57             0             0             0             0
extended_key_usage ~ extension(2.5.29.37)+parse_extended_key_usage     lenient             57             0             0             0             0
extended_key_usage ~ extension(2.5.29.37)+parse_extended_key_usage     ber                 57             0             0             0             0
embedded_sct_list ~ extension(SCT)+parse_sct_list                      strict              57             0             0             0             0
embedded_sct_list ~ extension(SCT)+parse_sct_list                      lenient             57             0             0             0             0
embedded_sct_list ~ extension(SCT)+parse_sct_list                      ber                 57             0             0             0             0
is_precertificate ~ extension(poison)+parse_ct_poison                  strict              57             0             0             0             0
is_precertificate ~ extension(poison)+parse_ct_poison                  lenient             57             0             0             0             0
is_precertificate ~ extension(poison)+parse_ct_poison                  ber                 57             0             0             0             0
tbs_without_sct ~ x509.tbs_without_extension(SCT)                      strict              57             0             0             0             0
tbs_without_sct ~ x509.tbs_without_extension(SCT)                      lenient             57             0             0             0             0
tbs_without_sct ~ x509.tbs_without_extension(SCT)                      ber                 57             0             0             0             0
precert_tbs ~ is-precert check+x509.tbs_without_extension(poison)      strict              18            39             0             0             0
precert_tbs ~ is-precert check+x509.tbs_without_extension(poison)      lenient             18            39             0             0             0
precert_tbs ~ is-precert check+x509.tbs_without_extension(poison)      ber                 18            39             0             0             0
tbs_without_extension(2.5.29.17) ~ x509.tbs_without_extension          strict              57             0             0             0             0
tbs_without_extension(2.5.29.17) ~ x509.tbs_without_extension          lenient             57             0             0             0             0
tbs_without_extension(2.5.29.17) ~ x509.tbs_without_extension          ber                 57             0             0             0             0
```

## Hand-built hazards

One row per hazard, one column per pair, three cells per column for asn1core `strict/lenient/ber`.
`=` same, `x` both refuse, `c` ctspy refuses only, `a` asn1core refuses only, `!` differ.

```
hazard                                                                   split     spki      eku       sct       isprec    tbs-sct   precert   tbs-san
baseline: SAN + SCT list                                                 =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
baseline: SAN + poison                                                   =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=
duplicated SCT extension                                                 a/=/=     =/=/=     a/=/=     x/x/x     a/=/=     x/x/x     x/x/x     =/=/=
duplicated poison extension                                              a/=/=     =/=/=     a/=/=     a/=/=     x/x/x     =/=/=     x/x/x     =/=/=
duplicated unrelated extension (SAN twice)                               a/=/=     =/=/=     a/=/=     a/=/=     a/=/=     =/=/=     x/x/x     x/x/x
critical flag encoded 01 01 01, not FF                                   x/x/x     x/x/c     x/x/x     x/x/x     x/x/x     x/x/c     x/x/x     x/x/c
critical FALSE encoded 01 01 00 (a DER default)                          x/c/c     c/c/c     x/c/c     x/c/c     x/c/c     c/c/c     x/x/x     c/c/c
trailing byte after the certificate                                      x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x
trailing 3 bytes after the certificate                                   x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x
outer SEQUENCE length non-minimal (83 form)                              x/x/c     x/x/c     x/x/c     x/x/c     x/x/c     x/x/c     x/x/x     x/x/c
serial INTEGER length non-minimal (81 01)                                x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x
extensions field present but empty ([3] { SEQUENCE {} })                 c/c/c     c/c/c     c/c/c     c/c/c     c/c/c     c/c/c     x/x/x     c/c/c
the only extension is the SCT list                                       =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     x/x/x     x/x/x     =/=/=
the only extension is the poison                                         =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
EKU serverAuth                                                           =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
EKU value is an INTEGER, not a SEQUENCE                                  =/=/=     =/=/=     x/x/x     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
EKU is an empty SEQUENCE                                                 =/=/=     =/=/=     x/x/x     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
EKU SEQUENCE holds an INTEGER                                            =/=/=     =/=/=     x/x/x     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
EKU SEQUENCE then a trailing byte                                        =/=/=     =/=/=     x/x/x     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
EKU holds an OID with a non-minimal arc (80 prefix)                      =/=/=     =/=/=     x/x/x     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
EKU holds an empty OID                                                   =/=/=     =/=/=     x/x/x     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
EKU holds a 2.999 OID (first arc 2, second 999)                          =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
certificate with no extensions field (v3)                                =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
v1 certificate: no version, no extensions                                =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
v1 certificate that carries an extensions field                          a/=/=     =/=/=     a/=/=     a/=/=     a/=/=     =/=/=     x/x/x     =/=/=
version INTEGER 3 (v4, undefined)                                        a/a/a     a/a/a     a/a/a     a/a/a     a/a/a     =/=/=     x/x/x     =/=/=
version slot holds no INTEGER                                            a/a/a     a/a/a     a/a/a     a/a/a     a/a/a     =/=/=     x/x/x     =/=/=
v2 certificate with issuerUniqueID                                       a/=/=     =/=/=     a/=/=     a/=/=     a/=/=     =/=/=     x/x/x     x/x/x
TBS fields swapped (signature before serial)                             x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     c/c/c     x/x/x     c/c/c
a second extensions field                                                c/c/c     c/c/c     c/c/c     c/c/c     c/c/c     x/x/x     x/x/x     x/x/x
SCT extension value is not wrapped in an inner OCTET STRING              =/=/=     =/=/=     =/=/=     x/x/x     =/=/=     =/=/=     x/x/x     =/=/=
SCT extension inner OCTET STRING then a trailing byte                    =/=/=     =/=/=     =/=/=     x/x/x     =/=/=     =/=/=     x/x/x     =/=/=
SCT extension inner OCTET STRING is empty                                =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     x/x/x     =/=/=
SCT extension value is an empty SEQUENCE                                 =/=/=     =/=/=     =/=/=     x/x/x     =/=/=     =/=/=     x/x/x     =/=/=
poison value is 30 00, not NULL                                          =/=/=     =/=/=     =/=/=     =/=/=     a/a/a     =/=/=     a/a/a     =/=/=
poison value is 05 00 but not critical                                   =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=     =/=/=
poison value is empty                                                    =/=/=     =/=/=     =/=/=     =/=/=     a/a/a     =/=/=     a/a/a     =/=/=
subject PrintableString holding '&' (outside its alphabet)               a/=/=     a/=/=     a/=/=     a/=/=     a/=/=     a/=/=     x/x/x     a/=/=
subject IA5String holding a byte >= 0x80                                 a/=/=     a/=/=     a/=/=     a/=/=     a/=/=     a/=/=     x/x/x     a/=/=
subject UTF8String holding invalid UTF-8                                 a/a/a     =/=/=     a/a/a     a/a/a     a/a/a     =/=/=     x/x/x     =/=/=
signature BIT STRING with 1 unused bit                                   a/a/a     a/a/a     a/a/a     a/a/a     a/a/a     a/a/a     x/x/x     a/a/a
signature value is an OCTET STRING                                       a/a/a     a/a/a     a/a/a     a/a/a     a/a/a     a/a/a     x/x/x     a/a/a
extension OID is an empty OBJECT IDENTIFIER                              x/x/x     x/x/c     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x
extension is only an OID                                                 x/x/x     c/c/c     x/x/x     x/x/x     x/x/x     c/c/c     x/x/x     c/c/c
extension has four members                                               x/x/x     c/c/c     x/x/x     x/x/x     x/x/x     c/c/c     x/x/x     c/c/c
extension critical flag is not a BOOLEAN                                 x/x/x     c/c/c     x/x/x     x/x/x     x/x/x     c/c/c     x/x/x     c/c/c
outer SEQUENCE with indefinite length                                    x/x/c     x/x/c     x/x/c     x/x/c     x/x/c     x/x/c     x/x/x     x/x/c
multi-byte tag on the extensions field                                   x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x
empty input                                                              x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x
one byte                                                                 x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x
outer SEQUENCE holds only the TBSCertificate (no algorithm, no signature) a/a/a     a/a/a     a/a/a     a/a/a     a/a/a     a/a/a     x/x/x     a/a/a
outer SEQUENCE: TBSCertificate then a stray NULL                         a/a/a     a/a/a     a/a/a     a/a/a     a/a/a     a/a/a     x/x/x     a/a/a
empty SEQUENCE                                                           x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x     x/x/x
validity holds an unparseable UTCTime                                    a/a/a     a/a/=     a/a/a     a/a/a     a/a/a     a/a/=     x/x/x     a/a/=
```

Counts of the same table:

```
pair                                                                   asn1core          SAME   BOTH-REFUSE CTSPY-REFUSES  ASN1-REFUSES        DIFFER
split_certificate ~ parse_certificate(...).extensions                  strict              21            16             2            15             0
split_certificate ~ parse_certificate(...).extensions                  lenient             28            15             3             8             0
split_certificate ~ parse_certificate(...).extensions                  ber                 28            13             5             8             0
subject_public_key_info ~ x509.subject_public_key_info                 strict              27            12             6             9             0
subject_public_key_info ~ x509.subject_public_key_info                 lenient             29            12             6             7             0
subject_public_key_info ~ x509.subject_public_key_info                 ber                 30             8            10             6             0
extended_key_usage ~ extension(2.5.29.37)+parse_extended_key_usage     strict              15            22             2            15             0
extended_key_usage ~ extension(2.5.29.37)+parse_extended_key_usage     lenient             22            21             3             8             0
extended_key_usage ~ extension(2.5.29.37)+parse_extended_key_usage     ber                 22            19             5             8             0
embedded_sct_list ~ extension(SCT)+parse_sct_list                      strict              18            20             2            14             0
embedded_sct_list ~ extension(SCT)+parse_sct_list                      lenient             24            19             3             8             0
embedded_sct_list ~ extension(SCT)+parse_sct_list                      ber                 24            17             5             8             0
is_precertificate ~ extension(poison)+parse_ct_poison                  strict              19            17             2            16             0
is_precertificate ~ extension(poison)+parse_ct_poison                  lenient             25            16             3            10             0
is_precertificate ~ extension(poison)+parse_ct_poison                  ber                 25            14             5            10             0
tbs_without_sct ~ x509.tbs_without_extension(SCT)                      strict              27            14             6             7             0
tbs_without_sct ~ x509.tbs_without_extension(SCT)                      lenient             29            14             6             5             0
tbs_without_sct ~ x509.tbs_without_extension(SCT)                      ber                 30            11             9             4             0
precert_tbs ~ is-precert check+x509.tbs_without_extension(poison)      strict               2            50             0             2             0
precert_tbs ~ is-precert check+x509.tbs_without_extension(poison)      lenient              2            50             0             2             0
precert_tbs ~ is-precert check+x509.tbs_without_extension(poison)      ber                  2            50             0             2             0
tbs_without_extension(2.5.29.17) ~ x509.tbs_without_extension          strict              27            14             6             7             0
tbs_without_extension(2.5.29.17) ~ x509.tbs_without_extension          lenient             29            14             6             5             0
tbs_without_extension(2.5.29.17) ~ x509.tbs_without_extension          ber                 30            11             9             4             0
```

## Mutation corpus

20,000 mutants of the 57 real certificates, seed 20261202, identical mutants for every pair.

```
pair                                                                   asn1core          SAME   BOTH-REFUSE CTSPY-REFUSES  ASN1-REFUSES        DIFFER
split_certificate ~ parse_certificate(...).extensions                  strict            5699         10439            13          3849             0
split_certificate ~ parse_certificate(...).extensions                  lenient           5767         10439            13          3781             0
split_certificate ~ parse_certificate(...).extensions                  ber               6773          9660           792          2775             0
subject_public_key_info ~ x509.subject_public_key_info                 strict            7078          9781           671          2470             0
subject_public_key_info ~ x509.subject_public_key_info                 lenient           7177          9747           705          2371             0
subject_public_key_info ~ x509.subject_public_key_info                 ber               8597          8532          1920           951             0
extended_key_usage ~ extension(2.5.29.37)+parse_extended_key_usage     strict            5547         10631            13          3809             0
extended_key_usage ~ extension(2.5.29.37)+parse_extended_key_usage     lenient           5613         10631            13          3743             0
extended_key_usage ~ extension(2.5.29.37)+parse_extended_key_usage     ber               6609          9863           781          2747             0
embedded_sct_list ~ extension(SCT)+parse_sct_list                      strict            5691         10450            13          3846             0
embedded_sct_list ~ extension(SCT)+parse_sct_list                      lenient           5758         10450            13          3779             0
embedded_sct_list ~ extension(SCT)+parse_sct_list                      ber               6763          9671           792          2774             0
is_precertificate ~ extension(poison)+parse_ct_poison                  strict            5670         10439            13          3878             0
is_precertificate ~ extension(poison)+parse_ct_poison                  lenient           5738         10439            13          3810             0
is_precertificate ~ extension(poison)+parse_ct_poison                  ber               6742          9664           788          2806             0
tbs_without_sct ~ x509.tbs_without_extension(SCT)                      strict            7131         10067           386          2416             0
tbs_without_sct ~ x509.tbs_without_extension(SCT)                      lenient           7231         10044           409          2316             0
tbs_without_sct ~ x509.tbs_without_extension(SCT)                      ber               8665          8962          1491           882             0
precert_tbs ~ is-precert check+x509.tbs_without_extension(poison)      strict            1754         16952             0          1294             0
precert_tbs ~ is-precert check+x509.tbs_without_extension(poison)      lenient           1777         16952             0          1271             0
precert_tbs ~ is-precert check+x509.tbs_without_extension(poison)      ber               2102         16702           250           946             0
tbs_without_extension(2.5.29.17) ~ x509.tbs_without_extension          strict            7132         10068           386          2414             0
tbs_without_extension(2.5.29.17) ~ x509.tbs_without_extension          lenient           7232         10045           409          2314             0
tbs_without_extension(2.5.29.17) ~ x509.tbs_without_extension          ber               8664          8963          1491           882             0
```

## ECDSA signatures

```
class code per input (= same, x both refuse, c ctspy refuses only, a asn1core refuses only):
  = live-sct-signatures[0].sct.signature
  = live-sct-signatures[1].sct.signature
  = live-sct-signatures[2].sct.signature
  = live-sct-signatures[3].sct.signature
  = live-sct-signatures[4].sct.signature
  = live-sct-signatures[5].sct.signature
  = r and s, 32 octets, high bit clear
  = r with its top bit set, correctly padded with 00
  x r with its top bit set, NOT padded (a negative INTEGER)
  x r with a redundant 00 pad
  a r is zero
  a s is zero
  x r is -1 (FF)
  x r is empty INTEGER
  = r is 1 and s is 1
  = r and s 40 octets (larger than a P-256 order)
  x trailing byte after the SEQUENCE
  x one INTEGER only
  x three INTEGERs
  x a byte after s inside the SEQUENCE
  x r is an OCTET STRING
  x outer length as 81 xx, below 128 (non-minimal)
  x outer length as 82 00 xx (non-minimal)
  x indefinite outer length
  x not a SEQUENCE: a SET
  x empty input
  x empty SEQUENCE

pair                                                                   asn1core          SAME   BOTH-REFUSE CTSPY-REFUSES  ASN1-REFUSES        DIFFER
parse_der_signature ~ keys.parse_ecdsa_signature                       default             10            15             0             2             0

pair                                                                   asn1core          SAME   BOTH-REFUSE CTSPY-REFUSES  ASN1-REFUSES        DIFFER
parse_der_signature ~ keys.parse_ecdsa_signature                       default           2134         17507             0           359             0
```

## Examples of each disagreement class

Hex is the smallest hand-built input of the class (the hazards are built, the mutants are larger); the
mutation corpus finds the same causes at the counts in the table above. "strict", "lenient", "ber" are
the asn1core modes.

### ASN1-REFUSES: asn1core refuses, ctspy accepts

**Duplicated extension** (SubjectAltName twice; 205 octets).

```
205 octets
3081ca3081b7a003020102020101300a06082a8648ce3d04030230123110300e06035504030c076578616d706c65301e
170d3235303130313030303030305a170d3236303130313030303030305a30123110300e06035504030c076578616d70
6c65300f300906072a8648ce3d020103020004a348304630170603551d110410300e820c6578616d706c652e74657374
30170603551d110410300e820c6578616d706c652e746573743012060a2b06010401d679020402040404020000300a06
082a8648ce3d04030203020000
```

ctspy `split_certificate` returns both entries and refuses only when a caller looks up the duplicated
OID (`_only`). asn1core strict refuses the whole certificate with `CertificateError[duplicate-extension]`
(columns `split`, `eku`, `sct`, `isprec` show `a` in strict mode); lenient and ber accept it and list both
entries. `x509.tbs_without_extension` for a different OID accepts it in every mode, as ctspy does, and
refuses when the target OID is the duplicated one (column `tbs-san` is `x`, `tbs-sct` is `=`). A
duplicated SCT extension is refused by both for `embedded_sct_list` in every mode, because
`Certificate.extension(oid)` raises on a duplicate regardless of mode.

**Anything after the TBSCertificate inside the outer SEQUENCE is never read by ctspy** (166 octets: a
TBSCertificate followed by a stray NULL where `signatureAlgorithm` and `signatureValue` belong; the same
holds when both are missing).

```
166 octets
3081a330819ea003020102020101300a06082a8648ce3d04030230123110300e06035504030c076578616d706c65301e
170d3235303130313030303030305a170d3236303130313030303030305a30123110300e06035504030c076578616d70
6c65300f300906072a8648ce3d020103020004a32f302d30170603551d110410300e820c6578616d706c652e74657374
3012060a2b06010401d6790204020404040200000500
```

ctspy `_walk` reads the TBS and checks that the outer SEQUENCE ends the buffer, but never looks at the
remaining members of the outer SEQUENCE, so every ctspy function above accepts it. asn1core refuses in
every mode with `CertificateError: a certificate has three fields, found 2`. The same applies to a
signature BIT STRING declaring unused bits and to a signature that is an OCTET STRING (hazard rows
"signature BIT STRING with 1 unused bit", "signature value is an OCTET STRING").

**Version slot** (`[0] INTEGER 3`, i.e. the undefined "v4"; 180 octets).

```
180 octets
3081b130819ea003020103020101300a06082a8648ce3d04030230123110300e06035504030c076578616d706c65301e
170d3235303130313030303030305a170d3236303130313030303030305a30123110300e06035504030c076578616d70
6c65300f300906072a8648ce3d020103020004a32f302d30170603551d110410300e820c6578616d706c652e74657374
3012060a2b06010401d679020402040404020000300a06082a8648ce3d04030203020000
```

ctspy never reads the version value. asn1core refuses in every mode (`certificate version 3 is not one
of v1, v2 or v3`), except from `x509.tbs_without_extension`, which accepts it. A v1 certificate that
carries an extensions field is accepted by ctspy and refused by asn1core strict
(`CertificateError[version-extensions]`), accepted by lenient and ber (175 octets):

```
175 octets
3081ac308199020101300a06082a8648ce3d04030230123110300e06035504030c076578616d706c65301e170d323530
3130313030303030305a170d3236303130313030303030305a30123110300e06035504030c076578616d706c65300f30
0906072a8648ce3d020103020004a32f302d30170603551d110410300e820c6578616d706c652e746573743012060a2b
06010401d679020402040404020000300a06082a8648ce3d04030203020000
```

**String alphabets** (subject `PrintableString` holding `&`; 176 octets). asn1core strict refuses with
`DerViolation[printable-charset]`; lenient and ber accept (and record a defect); ctspy never reads names.
`IA5String` with a byte of 0x80 or more behaves the same. Invalid UTF-8 in a `UTF8String` is refused by
`parse_certificate` in all three modes (`CertificateError`), while `subject_public_key_info` and
`tbs_without_extension` do not decode names and accept it.

```
176 octets
3081ad30819aa003020102020101300a06082a8648ce3d04030230123110300e06035504030c076578616d706c65301e
170d3235303130313030303030305a170d3236303130313030303030305a300e310c300a06035504031303612662300f
300906072a8648ce3d020103020004a32f302d30170603551d110410300e820c6578616d706c652e746573743012060a
2b06010401d679020402040404020000300a06082a8648ce3d04030203020000
```

**Poison extension whose value is not NULL** (value `30 00`, critical; 181 octets).

```
181 octets
3081b230819fa003020102020101300a06082a8648ce3d04030230123110300e06035504030c076578616d706c65301e
170d3235303130313030303030305a170d3236303130313030303030305a30123110300e06035504030c076578616d70
6c65300f300906072a8648ce3d020103020004a330302e30170603551d110410300e820c6578616d706c652e74657374
3013060a2b06010401d6790204030101ff04023000300a06082a8648ce3d04030203020000
```

ctspy `is_precertificate` is presence-only and answers True; `precert_tbs` strips it. The asn1core
mapping (`parse_ct_poison`) raises `ExtensionError` because the value is not `05 00`, in every mode.
The same holds for an empty poison value. A poison that is not marked critical is accepted by both.

**Non-minimal lengths and indefinite lengths in places ctspy does not walk.** In the mutation corpus
this is the largest ASN1-REFUSES group in strict and lenient mode: for `split_certificate` 835 inputs fail
`DerViolation[length-not-minimal]` and 800 fail `DerViolation[indefinite-length]`, where the offending
element sits inside a name, a validity, a public key or a signature that ctspy skips by length. 396 more
fail `CertificateError: an AttributeTypeAndValue has two fields`.

**ECDSA signature with r = 0 or s = 0.** Smallest input, 8 octets: `3006020100020101`. ctspy
`parse_der_signature` returns `(0, 1)`; asn1core raises `SignatureValueError: r must be at least 1,
found 0`. The same for `3006020101020100` (`s`). 183 + 176 of the 20,000 ECDSA mutants. (ctspy's
`verify_sha256` then rejects an out-of-range `r` or `s` through `sigwire`, per the comment in
`ctspy/ecdsa.py`; this measurement does not exercise `verify_sha256`.)

### CTSPY-REFUSES: ctspy refuses, asn1core accepts

**An empty extensions field** (`[3] { SEQUENCE {} }`; 134 octets). ctspy: `an extensions field with no
extensions`. asn1core returns the TBS and an empty extensions tuple in all three modes, and its
`tbs_without_extension` returns the TBS unchanged. This is the only CTSPY-REFUSES cause in strict mode
for four of the pairs (13 of 20,000 mutants).

```
134 octets
3081833071a003020102020101300a06082a8648ce3d04030230123110300e06035504030c076578616d706c65301e17
0d3235303130313030303030305a170d3236303130313030303030305a30123110300e06035504030c076578616d706c
65300f300906072a8648ce3d020103020004a3023000300a06082a8648ce3d04030203020000
```

**A critical flag spelled `01 01 00`** (explicit FALSE, a DER default; 183 octets). ctspy refuses
(`the critical flag is not a DER TRUE`). asn1core strict refuses as well (`CertificateError[default-encoded]`,
so `split` is BOTH-REFUSE in strict mode), while lenient and ber accept it and record a
`default-encoded` defect. `x509.subject_public_key_info` and `x509.tbs_without_extension` decode the document under DER (every
length, boolean and string is checked) but do not interpret the extension structure, so they accept it in
strict mode too (class `c` in the `spki` and `tbs-*` columns).

```
183 octets
3081b43081a1a003020102020101300a06082a8648ce3d04030230123110300e06035504030c076578616d706c65301e
170d3235303130313030303030305a170d3236303130313030303030305a30123110300e06035504030c076578616d70
6c65300f300906072a8648ce3d020103020004a332303030170603551d110410300e820c6578616d706c652e74657374
3015060a2b06010401d679020402010100040404020000300a06082a8648ce3d04030203020000
```

**A critical flag spelled `01 01 01` (TRUE not as `FF`).** Both refuse in strict and lenient mode; in ber
mode asn1core accepts for `spki`, `tbs-sct` and `tbs-san`. ctspy's DER-strict reading of the flag agrees
with asn1core strict.

**ctspy reads every extension even when only the SPKI or the TBS is asked for.** An extension that is
only an OID, has four members, or has a critical flag that is not a BOOLEAN makes ctspy's
`subject_public_key_info` and `tbs_without_extension` refuse (`an extension is not OID, optional BOOLEAN,
OCTET STRING`); asn1core's `x509.subject_public_key_info` and `x509.tbs_without_extension` decode but do not
interpret extensions, and return the bytes. In the mutation corpus the three largest groups for
`subject_public_key_info` in strict mode are 474, 64 and 56 inputs of the 671 in that cell.
(`parse_certificate` does read the extensions, so for the `split`, `eku`, `sct` and `isprec` columns
the two readers agree that these are refused.)

```
174 octets
3081ab308198a003020102020101300a06082a8648ce3d04030230123110300e06035504030c076578616d706c65301e
170d3235303130313030303030305a170d3236303130313030303030305a30123110300e06035504030c076578616d70
6c65300f300906072a8648ce3d020103020004a329302730170603551d110410300e820c6578616d706c652e74657374
300c060a2b06010401d679020402300a06082a8648ce3d04030203020000
```

**TBS fields out of order** (serial and signature swapped). ctspy's walk refuses (`the TBSCertificate
fields are not in the RFC 5280 order`) and asn1core's `x509.tbs_without_extension` returns the TBS
without the SCT: `c` in the `tbs-sct` and `tbs-san` columns (the 141 to 212 mutants of this group in the
`tbs_*` rows). `parse_certificate` refuses it, as ctspy does.

**A second `[3]` extensions field.** ctspy refuses (`fields after the extensions, or a second extensions
field`). asn1core `parse_certificate` accepts and returns the first field's extensions only, silently
ignoring the second; `x509.tbs_without_extension` refuses it (`tbsCertificate carries more than one [3]
extensions field`). So inside asn1core the two entry points disagree with each other here: the `split`, `spki`, `eku`, `sct`
and `isprec` columns show `c`, the `tbs-*` columns show `x`.

**`ber` mode only.** With `der=False` asn1core accepts a non-minimal length (outer SEQUENCE in the `83`
form) and an indefinite-length SEQUENCE, which ctspy refuses everywhere it walks. In the mutation corpus
this is the CTSPY-REFUSES column for `ber` (792 for `split_certificate`: 496 `non-minimal length`, 279
`indefinite length`, 14 `empty extensions`, and so on). The strict and lenient modes refuse them as ctspy
does.

### DIFFER: both accept, different results

None found. The table cells above are zero for every pair and mode.

### BOTH-REFUSE: the error types

ctspy raises one class per function family, `CertScanError` (a `CtspyError` and a `ValueError`) for
certscan and `SignatureDecodeError` for ecdsa. asn1core raises, depending on the cause:

- `TruncatedError` and `DecodeError`: framing (truncation, an indefinite length on a primitive, an element
  that overruns its parent);
- `DerViolation` with a `rule` attribute in the message (`length-not-minimal`, `indefinite-length`,
  `boolean-not-canonical`, `tag-number-not-minimal`, `printable-charset`, `ia5-charset`,
  `integer-not-minimal`, `integer-empty`, `set-of-unsorted`...);
- `CertificateError`, sometimes with a `rule` (`duplicate-extension`, `only-extension`,
  `version-extensions`, `default-encoded`), for structure;
- `ExtensionError` (a `CertificateError`) from `parse_extended_key_usage`, `parse_sct_list` and
  `parse_ct_poison`;
- `SignatureValueError` (a `CertificateError`) from `parse_ecdsa_signature`.

`DerViolation` derives from `Asn1Error` directly and not from `DecodeError`, so a caller that catches
`CertificateError` or `DecodeError` does not catch it; the base class for all of them is `Asn1Error`.
No exception that is not a `CtspyError` / `Asn1Error` escaped either side in any cell (the script prints
`none seen`).

The most frequent BOTH-REFUSE pairings in the mutation corpus (strict mode, `split_certificate`) were
`CertScanError` against `TruncatedError` (4,718), and then against `DerViolation[...]`, `CertificateError`
and `DecodeError`; the full lists are in the script output. In the ECDSA corpus: `SignatureDecodeError`
against `TruncatedError` 6,040, against `SignatureValueError` 3,897, against
`DerViolation[indefinite-length]` 2,126.

## Differences in what a function means

These are not input-by-input disagreements but differences in the question each side answers, visible
only on the hazards:

- `is_precertificate` (ctspy) is "the poison OID is present"; the asn1core mapping is "present and its
  value is `05 00`", and refuses otherwise.
- `precert_tbs` (ctspy) refuses a certificate with no poison; `x509.tbs_without_extension` does not.
- `extended_key_usage` returns dotted strings; `parse_extended_key_usage` returns arc tuples.
- `CertExtension.span` (offsets into the certificate) has no asn1core field; `Extension.raw` carries the
  octets those offsets select.
- ctspy's functions each walk the whole certificate once per call; asn1core's `subject_public_key_info`
  and `tbs_without_extension` read less of it than `parse_certificate` does, so the asn1core entry points
  are not equally strict (the hazard table shows `parse_certificate`-based columns refusing where the
  `spki` and `tbs-*` columns accept).

## What this does not show

- It is a measurement of two readers on a corpus, not a proof of equivalence in either direction. A zero
  in DIFFER means none was found among 57 real certificates, 55 hazards and 20,000 mutants per pair; the
  mutators reach what they reach.
- The real certificates are the ones in this repository's fixtures: 6 live leaf and issuer pairs, and
  the certificates and chains of 34 log entries. They are not a sample of the web PKI.
- It says nothing about performance (the script's run time is dominated by asn1core's full certificate
  parse and is not a benchmark), memory, packaging, release status, the stability of asn1core's API
  (the checkout changed under the measurement), or the dependency rule in `AGENTS.md` invariant 4. Those
  are the owner's to weigh.
- Only the pairs in asn1core's ROADMAP line were measured. `issuer_name`, `subject_name`,
  `ecdsa.EcdsaKey.from_spki` and `sct`/`entry` parsing are out of scope.
- Strictness is not correctness: where asn1core refuses and ctspy accepts, or the reverse, this document
  does not say which is right for Certificate Transparency.
- It measures what each side returns, not whether the callers' tests (`tests/test_certscan.py`,
  `tests/test_embedded_verify.py`) would pass unchanged on asn1core.
