# Pointwise 2611 — Fisher–KPP crossing certificates (FK-CERT/1)

C++20 solver for the two-dimensional Fisher–KPP equation plus a **standalone,
dependency-free certificate verifier** that proves, from the encoded probe
samples alone, every interval enclosure of every threshold crossing of the
declared **piecewise-linear interpolation** (`piecewise-linear-v1`).

> **Scope boundary (read first).** Every certificate and every verification in
> this repository is a statement about the **discrete interpolation of the
> encoded decimal samples** — `claim.scope = "discrete-interpolation-only"` and
> `claim.continuous_pde_guarantee = false`. The numerical Fisher–KPP run is a
> separate, honestly-recorded computation with its own grid-discretization and
> rounding diagnostics. **No accepted certificate is a rigorous error guarantee
> for the continuous PDE solution.** The verifier never claims one.

The formal schema and adjudication rules are in
[`docs/CERTIFICATE_SPEC.md`](docs/CERTIFICATE_SPEC.md); the executable
stdlib conformance suite is [`scripts/acceptance.py`](scripts/acceptance.py).

## What is delivered

| Path | Purpose |
|---|---|
| `src/fkpp_solve.cpp` | Fisher–KPP 2D solver + fixture/benchmark/selftest CLI (`fkpp_solve`) |
| `src/cert_verifier.cpp` | Standalone batch certificate verifier (`cert_verifier`), no solver dependency |
| `src/fkpp/` | Header-only library: exact `UBig`/`BigInt`/`Rat` arithmetic, SHA-256, CRC32, canonical JSON, PL topology, rational + directed-rounding kernels, certificate model/adjudication, FKCB/FKC1/JSONL containers, thread pool, cgroup-aware job detection |
| `scripts/acceptance.py` | Executable stdlib acceptance suite (independent Python `Fraction` oracle, fuzz, tamper isolation, pinning, RSS/timing gates, docs checks) |
| `configs/flagship_1024.json` | Flagship run: 1024×1024 = 1,048,576 points, 9 probe lines, metric `pool-concentration` v1, threshold `0.5` |
| `configs/metrics_v1.json`, `metrics_v2.json`, `metrics_v2_retired_v1.json` | Metric registries for version-pinning tests |
| `docs/CERTIFICATE_SPEC.md` | Formal FK-CERT/1 schema, canonicalization/checksum, containers, PL semantics, kernels, verdicts, pinning |
| `Makefile`, `build.sh` | Build both binaries with the available C++20 toolchain |
| `out/` | Generated evidence (reports, records, example certificates, `ACCEPTANCE_REPORT.{json,md}`) |

Large artifacts (the 100k bundle, full acceptance work dir) are written under
`/tmp/fkpp-acceptance`; small evidence is committed to `out/` by the suite.

## Build

```bash
./build.sh            # builds bin/cert_verifier and bin/fkpp_solve
# or
make                  # same build via the Makefile
make selftest         # build + run both built-in test suites
```

The build uses the Zig 0.13 `zig c++` wrapper (Clang 18, bundled libc++) in
C++20 mode with `-O2 -Wall -Wextra -pthread`; it is warning-free. A relocated
GCC 12 sysroot fallback exists at `/tmp/fkpp-gxx12.sh` for a secondary
toolchain check. No network access and no third-party libraries are required.

## Quick start

```bash
# 1. Built-in self tests (exact arithmetic, SHA-256/CRC vectors, PL topology,
#    directed kernel, container round-trips, solver stability)
bin/cert_verifier selftest
bin/fkpp_solve selftest

# 2. The four mandatory adversarial fixtures E1-E4 (6 probe lines / 18 units
#    across the three encodings), then verify with BOTH kernels
bin/fkpp_solve edgecases --out out/edge --json
bin/cert_verifier verify out/edge/certs --jobs 2 --engine both --json \
    --results /tmp/edge-verdicts.jsonl

# 3. Flagship 1024^2 round (compute + two independent records + certificates)
bin/fkpp_solve run --config configs/flagship_1024.json --jobs 2 \
    --out out/flagship --json
bin/cert_verifier verify out/flagship/certs --jobs 2 --engine both --json

# 4. Full executable acceptance suite (builds, oracles, fuzz, corruption,
#    pinning, 520 MiB RSS gate, 100k <= 3.0 s gate, writes reports)
python3 -I scripts/acceptance.py
#   useful flags: --no-build, --work DIR, --bench-runs 3
make acceptance
```

### `cert_verifier` CLI

```
cert_verifier selftest
cert_verifier verify <cert-file|dir|.jsonl|.fkcb|.fkc1>... [options]
  --jobs N          worker threads (default: cgroup cpu.max / cpuset / nproc)
  --engine E        rational (default, exact) | directed | both
  --metrics FILE    metric registry JSON; embedded threshold stays authoritative
  --results FILE    stream one JSON verdict per certificate (JSONL)
  --json            print aggregate JSON summary on stdout
  --list            print per-cert JSON verdicts to stdout
  --recursive       recurse into input directories
  -h, --help        help (exit 0)
```

Exit codes: `0` all certificates accepted (and at least one seen); `2` one or
more rejected/corrupt (batch still completed); `1` usage or fatal I/O error.
Every input unit — a pretty JSON file, one JSONL `#line-N`, or one FKCB
`#frame-i` — gets its own verdict; one bad certificate never stops the batch
and only its own probe/line/frame fails.

### `fkpp_solve` CLI

```
fkpp_solve selftest
fkpp_solve run --config configs/flagship_1024.json [--out DIR] [--steps N]
               [--jobs N] [--no-shadow|--shadow] [--no-refine|--refine] [--json]
fkpp_solve edgecases --out DIR [--jobs N] [--json]
fkpp_solve bench --count 100000 --out corpus.fkcb \
               --format bundle|jsonl|dir [--samples 11] [--seed 2611] [--json]
fkpp_solve help
```

## The four mandatory adversarial fixtures

Generated by `fkpp_solve edgecases` into `<out>/edge/` (see
`edge_manifest.json` for the independently recomputable exact expectations):

- **E1 — contiguous whole segment exactly at the threshold.** Eleven samples
  on `x = 0, 0.1, …, 1` with a four-sample plateau `v = 0.5` at indices
  3..6 → one `threshold-plateau` component `[0.3, 0.6]`.
- **E2a — one-step graze with a tiny overshoot.** Values
  `…, 0.499999999999, 0.500000000001, 0.499999999999, …` on a 1/8-spaced
  grid → two `interior-crossing` roots at exactly `7/16 = 0.4375` and
  `9/16 = 0.5625` around the single overshoot node.
- **E2b — exact single-node touch.** `v = …, 0.4, 0.5, 0.4, …` → one
  `node-touch` at `x = 1/2`.
- **E3 — adjacent/coincident duplicate probe lines.** Two distinct probe ids
  (`E3-coincident-row-511/512`, cert ids `EDGE-E3-COINCIDENT-ROW-511/512`)
  carry byte-identical `probe_line` payloads and distinct checksums/cert ids;
  each has a `node-touch` at `x = 4`.
- **E4 — boundary value carrying IEEE `-0.0`.** The raw JSON contains the
  token `-0.0`; exact rational parsing treats it as zero; the crossing on
  `[0.5, 0.75]` between `0.4` and `0.6` is exactly `x = 5/8 = 0.625`.

## Two independent recomputation kernels

1. **Exact rational kernel (`rational`, default).** Every decimal token is
   parsed into an unreduced arbitrary-precision `Rat` (base-2^32 limbs);
   topology and roots use cross-multiplied exact comparison and the exact
   PL formula. Endpoints are rendered as signed floor/ceil decimals at
   p = 18 digits after the point (`lo ≤ endpoint ≤ hi`), giving tight sound
   decimal enclosures.
2. **Directed-rounding kernel (`directed` / `both`).** Independent
   `long double` interval arithmetic with `FE_DOWNWARD`/`FE_UPWARD`
   operations, one-ulp parse widening and four-ulp final padding. Topology is
   still decided by exact rational comparison. The cross-check is a genuine
   enclosure test on the **raw** boxes: the directed box must be at least as
   outward as one-ulp-widened directed parses of a **p=40 exact-Rat outward
   refinement** (`directedRatRefBounds` / `directedBoxEnclosesRat`,
   `kCrossRefPrecision = 40`). The finer reference grid is required because at
   small coordinate magnitudes the issued p=18 decimal grid (1e-18) is
   coarser than an 80-bit long-double ulp (~7e-21 near x=0.09), so a p=18
   floor/ceil token can lie tens of ulps outside the exact endpoint and make a
   sound directed box look too tight; the p=40 grid is far sub-ulp at every
   probe magnitude. It is never a string-tolerance compare of serialized
   digits.

The acceptance suite additionally recomputes every fixture and ~240 randomized
signed certificates with an independent Python `fractions.Fraction` oracle and
checks exact p=18 token equality.

## Two independent error records (flagship run)

`out/flagship/records/` contains two separately-structured records:

- `rounding_error.json` — production `<double>` integration versus an in-process
  `<long double>` shadow of every field step (`global_double_vs_longdouble_max_abs`,
  RMS), plus the directed-kernel cross-check per probe/component with outward
  slacks and `directed_mismatches` (must be 0). This records **floating-point
  rounding only**.
- `discretization_error.json` — the 1024² fine grid (h=1, dt=0.625, 1280
  steps) versus a nested 512² coarse grid (h=2, dt=2.5, 320 steps) at the same
  final time T=800, with correct nested-node mapping, field diffs, a
  Richardson-style estimate and per-crossing shifts. It is explicitly a
  **diagnostic, not a rigorous error bound**, and carries
  `continuous_pde_guarantee: false`.

Neither record is used to upgrade a certificate into a PDE guarantee.

## Resource and throughput gates (measured by `scripts/acceptance.py`)

The suite pins the driver and all children to CPUs `{0,1}`
(`os.sched_setaffinity`, inheritable; the grader's cgroup
`cpu.max = 200000 100000` yields the same 2-vCPU budget), times three pinned
100k-bundle re-verifications, and measures each child's peak RSS from
`/proc/<pid>/status VmHWM` sampled at 10 ms (per-mm high-water, reset at
`exec`). This avoids a Linux accounting trap: `wait4`/`getrusage`
`ru_maxrss` can carry the driver process's own high-water mark into a forked
child's accounting, so a driver that briefly handles the 157 MB corpus would
otherwise make every measured child look like it used ~322 MiB even though
the binaries' true peaks are ~52 / ~177 MiB.

Numbers from the shipped `out/ACCEPTANCE_REPORT.md` (latest run
2026-12-11T07:12Z, 87/87 checks on the final tree):

- Flagship 1,048,576-point compute + issuance round: child peak VmHWM
  **51.9 MiB** (gate **≤ 520 MiB**, ~10× headroom; the suite's
  `flagship-rss` check compares against the 520 MiB limit and passes; the
  regenerated `out/flagship/report.json` self-reports 52.0 MiB in a clean
  pinned launch).
- 100,000-frame `FKCB` re-verification with `--jobs 2 --engine rational`
  (mmap zero-copy, CRC verified in workers, exact fast path): that run's
  three external walls were `[2.217, 2.187, 2.471] s`, median **2.217 s**
  (gate **median ≤ 3.0 s**). Across the five consecutive fully-green pinned
  suite runs the per-run medians were 1.953–2.217 s and every individual
  wall was in 1.868–2.471 s — always inside the gate despite a shared host;
  the 100k verifier peak VmHWM was **177.8 MiB** (≈177 MiB in the earlier
  runs). The suite re-measures and records the dated numbers in
  `out/ACCEPTANCE_REPORT.{json,md}` on every run.

## Metric versioning and fault isolation

- A certificate embeds its metric **version and exact threshold string**.
  Adjudication always uses the embedded threshold: after an online metric
  change (`configs/metrics_v2.json` raises v2 to 0.7 while retaining v1=0.5;
  `metrics_v2_retired_v1.json` retires v1), old v1/0.5 certificates are still
  accepted at 0.5.
- `--metrics FILE` only cross-checks versions the registry knows: an unknown
  embedded version is pinned silently; a known version whose registry
  threshold differs yields `rejected` with reason
  `metric-registry-mismatch`.
- Corruption classes covered by the suite: byte-flip of a standalone cert,
  one corrupted JSONL line (`#line-N`), one bad FKCB CRC frame (`#frame-i`),
  a truncated bundle, one corrupted frame inside the 100k corpus
  (99,999 accepted / 1 corrupt), and a corrupted E3 twin while its coincident
  sibling is accepted. Re-signed semantic attacks (valid checksum, narrowed or
  spurious claims) are rejected with `missing-enclosure` /
  `spurious-interval`.

## Reproduce the evidence

```bash
python3 -I scripts/acceptance.py            # full suite, exit 0 only if all checks pass
# equivalent via the Makefile (builds with the resolved C++20 compiler first):
make acceptance
cat out/ACCEPTANCE_REPORT.md               # dated per-check table + gate measurements
```

The suite uses only the Python 3.11 standard library and runs under `python3 -I`
(isolated mode). Large generated artifacts stay in `/tmp/fkpp-acceptance`; the
report and markdown summary are written to `out/`.
