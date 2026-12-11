# FK-CERT/1 — Threshold-Crossing Certificate Specification

Version: **1.0** · Interpolation spec identifier: **`piecewise-linear-v1`**
Reference implementation: `src/fkpp/` (C++20, header-only library used by
`bin/cert_verifier` and `bin/fkpp_solve`). Independent oracle:
`scripts/acceptance.py` (Python 3 stdlib `fractions.Fraction`).

## 1. Scope and guarantee boundary

An FK-CERT/1 certificate describes threshold intersections of the
**piecewise-linear interpolation of the decimal-encoded probe samples carried
in the certificate**. It is a discrete-data artifact:

```json
"claim": {
  "scope": "discrete-interpolation-only",
  "continuous_pde_guarantee": false,
  "statement": "This certificate encloses threshold intersections of the declared piecewise-linear interpolation of the encoded discrete samples only. It is NOT an error bound or accuracy guarantee for the solution of the continuous Fisher-KPP partial differential equation."
}
```

The verifier recomputes the level set of that interpolation exactly (or with an
independent directed-rounding kernel) and checks the declared enclosures. It
does **not** infer anything about the continuous PDE solution beyond what the
separate, explicitly-diagnostic discretization record in the solver output
reports. Any consumer MUST keep `continuous_pde_guarantee: false` attached to
the interpretation.

## 2. Certificate document (JSON)

A certificate is a UTF-8 JSON object with the following top-level keys. The
canonical checksum covers every key except `checksum` itself (see §4).

| key | type | required | meaning |
|---|---|:---:|---|
| `format` | string | yes | must be `"fkpp-crossing-cert"` (`kCertFormat`) |
| `schema_version` | string | yes | `"1.0"` (`kSchemaVersion`) |
| `cert_id` | string | yes | globally unique certificate id; distinct for duplicate probe lines |
| `probe_id` | string | yes | probe/line id; defaults the `probe_line.id` |
| `probe_line` | object | yes | the encoded samples (§3) |
| `interpolation` | object | yes | must declare `spec: "piecewise-linear-v1"` |
| `metric` | object | yes | metric name/version and the **exact embedded threshold** |
| `enclosures` | array | yes | one or more claimed intervals `{id, lo, hi}` (§6) |
| `claim` | object | recommended | scope block (§1); missing/non-discrete scope yields a warning, not a parse failure |
| `checksum` | hex string | yes | lowercase SHA-256 of the canonical payload (§4) |

`metric` fields:

- `name` (string), `version` (string, e.g. `"v1"`),
  `threshold` (**decimal-exact string**, e.g. `"0.5"`; a JSON number token is
  also accepted and its raw spelling is used),
- `threshold_encoding` (convention `"decimal-exact-string"`),
  `adjudication` (convention `"certificate-embedded-threshold-pinned"`).

The embedded threshold is the authoritative adjudication threshold. The
optional `--metrics` registry only cross-checks known versions (§8).

All decimal tokens (`coordinates`, `values`, `metric.threshold`,
`enclosures[].lo/hi`) are parsed by the reference implementation into exact
arbitrary-precision rationals (`Rat`, unreduced sign-magnitude numerator over a
positive denominator, base-2³² limbs). Accepted spellings include sign,
optional decimal point, and exponent (`1e-3`); `-0.0` parses to exact zero.

### 2.1 Serializations of the same document

The toolkit emits the same logical certificate in three byte-level containers;
the verifier adjudicates all three identically:

1. **Pretty document** `<probeId>.fkcert.json` — `jsonDump(root, 0)` with
   two-space indentation plus trailing newline (human review).
2. **JSONL line** `certificates.jsonl` — one **canonical compact** JSON object
   per line, including its `checksum`, terminated by `\n`.
3. **FKCB bundle frame** inside `certs.fkcb` (§5) — the pretty document
   bytes (CRC32-protected).

A single framed document may also be stored as an `.fkc1` file.

## 3. Declared interpolation: `piecewise-linear-v1`

Let the probe carry strictly increasing coordinate tokens
`x_0 < x_1 < … < x_{n-1}` and equally-indexed value tokens `v_i`, and let the
metric threshold be the exact decimal `T`. On each closed segment
`[x_i, x_{i+1}]` the declared interpolant is

\[
f(x)=v_i+(v_{i+1}-v_i)\frac{x-x_i}{x_{i+1}-x_i}.
\]

The certified set is the connected-component decomposition of
`{ x in [x_0,x_{n-1}] : f(x) = T }`, computed with **exact rational
arithmetic** from the tokens:

- **Node touch (`node-touch`)** — a sample with `v_i == T` contributes the
  point `x_i`.
- **Threshold plateau (`threshold-plateau`)** — two adjacent samples with
  `v_i == v_{i+1} == T` contribute the closed span `[x_i, x_{i+1}]` (a whole
  contiguous segment exactly at the threshold). Longer runs produce one span
  over the full run after merging.
- **Interior crossing (`interior-crossing`)** — for a segment whose endpoints
  are both non-`T` and lie on opposite sides of `T` (exact sign comparison),
  the unique root is

\[
r_i = x_i + \frac{(T-v_i)(x_{i+1}-x_i)}{v_{i+1}-v_i}.
\]

A segment with exactly one endpoint equal to `T` needs no interior event: the
level set is the node event at that endpoint.

### 3.1 Sorting and merging

All events are sorted by `(left, right)` with exact rational comparison.
Events whose closed intervals touch or overlap are unioned into one component;
the merged span is `[min left, max right]`, the sample-index span is
`[min firstIndex, max lastIndex]`, and the component kind follows the
precedence

```
threshold-plateau  >  node-touch  >  interior-crossing
```

(Plateau wins over any merged node/root; a node touch wins over a merged
interior root.) This makes a one-step graze with one overshoot sample and two
flanking strict crossings appear as **two separate `interior-crossing`
components** (the overshoot sample itself is not at `T`), while an exact
`v_i = T` between two opposite-side segments appears as one `node-touch`.

The independent Python oracle in `scripts/acceptance.py`
(`pl_components`) is a line-by-line Fractions replica of these rules and is
used to check every verdict token.

## 4. Canonical JSON and SHA-256 checksum

Canonicalization (`fkpp::jsonCanonical` / `jsonCanonicalAppend`) is defined to
be byte-equivalent to

```python
json.dumps(obj, sort_keys=True, separators=(",", ":"),
           ensure_ascii=False, allow_nan=False).encode("utf-8")
```

Rules:

- object keys sorted by UTF-8 byte order;
- compact separators (no insignificant whitespace);
- JSON string escaping as produced by the reference serializer (quotes,
  backslash, and control escapes; UTF-8 passes through);
- **numbers are emitted from their preserved raw tokens** (the parser keeps
  `numRaw`), so a decimal spelling such as `0.500` is not renormalized;
- the top-level key `checksum` is skipped when building the signed payload
  (append-style serializer with an optional skip key; no tree copy).

The certificate checksum is

```
checksum = lowercase_hex( SHA-256( canonical_json(payload_without_checksum) ) )
```

using the FIPS 180-4 SHA-256 implementation in `src/fkpp/sha256.hpp` (streaming,
tested against the standard vector). Verification recomputes the same digest
from the parsed document and compares case-insensitively; a mismatch is a
`corrupt` verdict with reason `checksum mismatch …`. The acceptance suite
independently reproduces every embedded checksum with Python `hashlib` and the
canonicalization above (verified byte-identical on all shipped certificates).

## 5. Binary containers and CRC32

All multi-certificate containers use little-endian integer encodings.

### 5.1 FKCB bundle (`.fkcb`)

```
offset  size  field
0       4     magic "FKCB"
4       2     version, u16 LE = 1
6       4     frame count N, u32 LE
10      …     N frames, each:
              u32 LE payload length L
              L bytes  certificate document (canonical JSON bytes)
              u32 LE CRC32 of the L payload bytes
```

CRC32 is the IEEE polynomial (`0xEDB88320` reflected), slice-by-8 tables,
initial register `0xFFFFFFFF`, final XOR `0xFFFFFFFF`; the standard check
vector `"123456789"` yields `0xCBF43926`. CRCs are verified **inside worker
threads** against the frame payload before parsing. A bad CRC yields
`corrupt` with reason `crc32 mismatch (frame corrupted)` and source
`<path>#frame-<i>`; a frame whose length overruns the mapping yields
`corrupt` with `truncated frame length` / `truncated frame payload` at the
frame source and the scan stops.

The verifier memory-maps FKCB/FKC1 files read-only (`MappedFile`, `MAP_PRIVATE`)
and hands each frame a `std::string_view` into the mapping; a shared
`MappedFile` keep-alive is held by every queued unit, so the 100k corpus is
zero-copy apart from JSON parsing.

### 5.2 FKC1 single frame (`.fkc1`)

```
0..3   magic "FKC1"
4..5   version u16 LE
6..9   payload length L u32 LE
10..10+L-1  JSON document
10+L .. +3  u32 LE CRC32 of payload
```

### 5.3 JSONL (`.jsonl`)

One certificate object per physical line (CR stripped); blank lines skipped.
The verdict source is `<path>#line-<1-based line number>`. Each line is owned
by its unit and parsed independently.

### 5.4 Directory inputs

A directory is enumerated non-recursively (use `--recursive` for recursion) and
every regular file is classified by its first four bytes (`FKCB`/`FKC1`) or
extension (`.jsonl`); remaining files are treated as one JSON certificate per
file. Recognized certificate extensions include `.json`, `.fkcert.json`,
`.fkcert`, `.cert`.

## 6. Enclosure adjudication

For each certificate the verifier recomputes the exact component list
`C_0 … C_{m-1}` with endpoints `[l_k, r_k]` (Rats) and the declared claims
`A_i = [lo_i, hi_i]` (Rats from the tokens).

1. **Parse/integrity first.** Format id, checksum, required blocks, token
   decodability, equal coordinate/value lengths, strictly increasing
   coordinates (recomputed), and `lo <= hi` for every claim are validated.
   Any failure → `status = "corrupt"` (per unit; batch continues).
2. **Registry cross-check** (if `--metrics` given and the cert carries a known
   version): threshold equality (§8). Failure → `rejected`
   (`metric-registry-mismatch`).
3. **Completeness.** Every recomputed component must be contained in at least
   one claim: `lo_i <= l_k && r_k <= hi_i`. Otherwise → `rejected` with
   `missing-enclosure: recomputed <kind> component [<p18 lo>, <p18 hi>] is
   not covered by any accepted interval`.
4. **Soundness.** Every claim must contain at least one recomputed component
   with the same containment test. Otherwise → `rejected` with
   `spurious-interval: claimed [<lo>, <hi>] contains no threshold component
   under piecewise-linear-v1`.
5. **Optional directed cross-check** (`--engine directed|both`; `both` is used
   for evidence): the independent float kernel must enclose every exact
   component (§7). Failure → `rejected` with
   `directed enclosure not consistent with exact component k …` and
   `directed_consistent = false` on the verdict.

A certificate is `accepted` only when all applicable checks pass. Warnings
(non-discrete scope, `continuous_pde_guarantee: true`, missing statement) are
recorded on the verdict but do not by themselves reject a certificate; the
shipped corpus never triggers them.

### 6.1 Outward decimal bounds (p = 18)

For every exact endpoint `q` the rational engine emits a sound decimal bracket
with 18 digits after the decimal point using signed floor for the lower bound
and signed ceil for the upper:

```
loTok = floor18(q)   // loTok (as Rat) <= q
hiTok = ceil18(q)    // hiTok (as Rat) >= q
```

The formatting is exact integer scaling (`q = num/den`, scale `10^18`,
Python-style floor division for negative numerators) and is replicated
independently by `outward_token()` in the acceptance oracle. These tokens are
the `recomputed[].lo/hi` fields of streamed verdicts and the claim bounds
issued by the solver (`issuer.hpp` emits exactly one claim per component with
these tokens, ids `C1..Cm`).

## 7. Directed-rounding kernel (independent arithmetic)

`DirectedEngine` in `src/fkpp/crossing.hpp` is a second, independently coded
kernel:

- each decimal token becomes a `long double` interval
  `[parseDown(t), parseUp(t)]`, where `parseDown` sets `FE_DOWNWARD`, calls
  `strtold`, restores the rounding mode, and applies one `nextafterl` toward
  −∞ (and symmetrically `parseUp` toward +∞);
- interval addition/subtraction/multiplication/division evaluate the four
  corner combinations with directed endpoint rounding; the root formula
  `x_i + (T-v_i)(x_{i+1}-x_i)/(v_{i+1}-v_i)` is evaluated as interval
  arithmetic, followed by four additional `nextafterl` ulp widenings on each
  side;
- topology (event classification and sign changes) is decided by **exact
  rational** comparison of the tokens against the exact threshold, so the
  float kernel cannot disagree about which segments carry events;
- events merge on the raw `long double` boxes with conservative union; the raw
  boxes are carried on `CrossingComponent.dirLo/dirHi/hasDirBox` (the
  `%.17Lg` strings are only a human rendering and are never used for
  soundness decisions).

The sound cross-kernel predicate uses a **p=40 exact-Rat outward
refinement** as the reference (`directedRatRefBounds`,
`kCrossRefPrecision = 40`):

```
refLoTok = floor_40(l)   (exact Rat decimal, signed floor)
refHiTok = ceil_40(r)     (exact Rat decimal, signed ceil)
refLo    = parseDown(refLoTok)   // FE_DOWNWARD strtold + one nextafterl(-inf)
refHi    = parseUp(refHiTok)    // FE_UPWARD   strtold + one nextafterl(+inf)
dlo <= refLo  AND  dhi >= refHi
```

for each paired component. The p=40 grid is far below the 80-bit long-double
ulp at every coordinate magnitude the fixtures and the randomized oracle use
(near `x ≈ 0.09`, one ulp is ≈ 7.3e-21 while the p=18 grid step is 1e-18,
i.e. ≈ 137 ulps; at flagship magnitudes x≈224–799 the p=18 grid is already
sub-ulp). Using the issued p=18 claim tokens as the cross-check reference at
small magnitudes would therefore compare a sound ~5–20-ulp directed box
against an artificially wide bracket tens of ulps outside the exact endpoint
and produce false rejections — the 240-certificate fuzz corpus caught exactly
three such cases before the refinement was raised to p=40. Because both
sides are outward-built, the p=40 test is a genuine enclosure check with
positive observed slack (flagship `directed_mismatches = 0` over 16
components); it is not a string-tolerance comparison. The solver's rounding
record reports the same p=40 predicate per component with signed outward
slacks (`lower_outward_slack = refLo - dlo >= 0`,
`upper_outward_slack = dhi - refHi >= 0`, plus the emitted
`cross_reference_lo/hi` tokens) and `worst_directed_outward_slack_abs`.

The default high-throughput gate (`--engine rational` without `--results`) uses
the exact Rat fast path with `formatBounds=false`; `--engine both` or
`--results` materializes p=18 bounds and runs the directed cross-check.

## 8. Metric versioning and pinning

A metric registry JSON has the form

```json
{ "current": "v2",
  "versions": { "v1": { "threshold": "0.5" },
                "v2": { "threshold": "0.7" } } }
```

or `versions` entries may be plain threshold strings. The rule:

1. Adjudication always uses `metric.threshold` **embedded in the
   certificate** — an online metric change never re-judges old certificates
   at the new threshold.
2. If `--metrics` is supplied and the certificate's `metric.version` is
   **known** to the registry, the embedded threshold must equal the registry
   threshold exactly (rational comparison); mismatch →
   `rejected / metric-registry-mismatch`.
3. If the version is **unknown** (e.g. a registry that has retired v1 and
   only lists v2), the registry does not cross-check and the embedded
   threshold remains pinned and authoritative — old v1 certificates still
   verify.

This is exercised by the acceptance suite with `metrics_v1.json`
(v1=0.5), `metrics_v2.json` (v1=0.5 retained, v2=0.7),
`metrics_v2_retired_v1.json` (only v2=0.7), and a generated conflict registry
listing v1=0.7 (all 27 flagship units must reject with
`metric-registry-mismatch`).

## 9. Verdict schema (JSONL from `--results` / `--list`)

One compact canonical JSON object per unit:

```json
{
  "source": "/path/certs.fkcb#frame-3",
  "cert_id": "EDGE-E2A-GRAZE-OVERSHOOT",
  "probe_id": "E2a-graze-overshoot",
  "status": "accepted",            // accepted | rejected | corrupt
  "engine": "rational+directed",   // rational | directed | rational+directed
  "directed_consistent": true,
  "reasons": [],
  "warnings": [],
  "recomputed": [
    {"kind": "interior-crossing",
     "lo": "0.437500000000000000", "hi": "0.437500000000000000",
     "exact_lo": "0.375", "exact_hi": "0.5",
     "first_index": 1, "last_index": 2}
  ],
  "elapsed_ns": 12345
}
```

Notes:

- `lo`/`hi` are the p=18 outward tokens of the recomputed component;
  `exact_lo`/`exact_hi` are present only for degenerate components where the
  endpoint is an original sample coordinate token.
- `status="corrupt"` covers unreadable/ malformed documents, checksum and CRC
  failures, container truncation, and verifier exceptions for that unit;
  `status="rejected"` covers semantically valid but non-adjudicable
  certificates (missing/spurious enclosures, registry mismatch, directed
  inconsistency).
- The aggregate `--json` summary is
  `{tool, engine, jobs, files, certificates, accepted, rejected, corrupt,
  wall_seconds, throughput_per_second, peak_rss_bytes, all_accepted}`.
- Process exit code: `0` iff `certificates > 0` and `rejected == corrupt == 0`;
  `2` otherwise (batch completed with failures); `1` for argument or fatal
  I/O errors.

## 10. Determinism and reproducibility

- The Fisher–KPP solver is deterministic for fixed config/seed (the `bench`
  generator defaults to seed `2611`); thread parallelism is over row strips
  with double-buffered fields and no reduction-order dependence in the
  certificate path.
- Certificate ids and checksums are content-derived; regenerating the same
  fixtures yields the same canonical bytes and checksums.
- The acceptance suite (`scripts/acceptance.py`) is the executable
  specification conformance test: it rebuilds, runs both selftests, generates
  E1–E4, checksums every certificate with Python, compares every component
  against the Fraction oracle, fuzzes 240 deterministic signed random
  certificates under both engines (seed `2611011`), exercises every
  corruption/isolation class, all three
  pinning registries plus the conflict registry, the 520 MiB RSS gate for the
  flagship round, and the ≤ 3.0 s median gate for three pinned 100k runs.
  Child RSS is measured as `/proc/<pid>/status VmHWM` sampled at 10 ms
  (child-local per-mm high-water, immune to driver-side `ru_maxrss`
  inheritance across `fork`); the dated run shipped in
  `out/ACCEPTANCE_REPORT.{json,md}` (2026-12-11T07:12Z) records 87/87 checks
  passing with flagship VmHWM ≈ 51.9 MiB, 100k walls
  `[2.217, 2.187, 2.471] s` (median 2.217 s) and verifier VmHWM ≈ 177.8 MiB;
  across the five consecutive fully-green pinned runs the 100k medians were
  1.953–2.217 s (all individual walls 1.868–2.471 s), always under the 3.0 s
  gate.
  It writes `out/ACCEPTANCE_REPORT.json` and `out/ACCEPTANCE_REPORT.md` and
  exits non-zero if any check fails; the same suite is reachable via
  `make acceptance`.
