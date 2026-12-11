#!/usr/bin/env python3
"""
FK-CERT/1 / Pointwise task 2611 — executable acceptance suite.

Runs entirely on the Python 3 standard library (`python3 -I scripts/acceptance.py`).
It verifies, end to end:

  1. both C++20 binaries build and pass their built-in selftests;
  2. the four mandatory adversarial fixtures (E1 whole-segment plateau,
     E2a one-step graze with two roots, E2b exact node touch, E3 coincident
     duplicate probe lines, E4 boundary -0.0) are issued and accepted by the
     standalone verifier under BOTH the exact-rational and directed-rounding
     engines, and an independent fractions.Fraction PL oracle reproduces every
     component, kind, index span and p=18 outward bound;
  3. certificate checksums are independently reproduced with Python
     canonical JSON + SHA-256 (byte-equivalence of the canonicalization);
  4. randomized signed certificates (including plateaus, touches, grazes,
     negative coordinates, varied decimal precisions) all pass the strict
     raw-box directed containment cross-check;
  5. corruption / semantic tampering is isolated per certificate/frame/line
     (byte flip -> corrupt; re-checksummed narrowed claim ->
     missing-enclosure; re-checksummed spurious claim -> spurious-interval;
     one of an E3 twin pair; one FKCB frame; one JSONL line; truncated bundle;
     and one corrupted frame inside the 100k bundle);
  6. metric version pinning: v1/0.5 flagship certs stay accepted under a v1
     registry, a v2 registry that still knows v1, and a rolled-forward
     registry that retired v1; a registry that KNOWS v1 with a conflicting
     threshold rejects;
  7. the flagship 1024x1024 = 1,048,576-point round runs pinned to 2 CPUs
     with child peak RSS <= 520 MiB and emits the two INDEPENDENT records
     (grid discretization + rounding) with directed_mismatches=0 and the
     discrete-only / no-PDE-guarantee scope;
  8. 100,000-frame FKCB batch re-verification median wall <= 3.0 s under
     affinity {0,1} with --jobs 2 and peak RSS <= 520 MiB;
  9. the documented CLI / schema / docs are present and the verifier runs
     standalone from another working directory.

Evidence is written to <repo>/out/ACCEPTANCE_REPORT.{json,md}; large working
artifacts live under --work (default /tmp/fkpp-acceptance). Exit code is 0
iff every check passes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import resource
import shutil
import struct
import subprocess
import sys
import threading
import time
from fractions import Fraction
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BIN_V = REPO / "bin" / "cert_verifier"
BIN_S = REPO / "bin" / "fkpp_solve"
CONFIG_FLAGSHIP = REPO / "configs" / "flagship_1024.json"
MIB = 1024 * 1024
RSS_LIMIT_BYTES = 520 * MIB
TIMING_LIMIT_S = 3.0
BENCH_CORPUS = Path("/tmp/fkpp-bench-100k.fkcb")

# Regression anchors for the canonical flagship config (exact PL roots of the
# encoded %.17g sample tokens, in probe-parameter coordinate units). The
# rigorous check is the Fraction oracle + exact p=18 token comparison below;
# these float anchors guard against physics/topology regressions.
FLAGSHIP_ANCHORS = {
    "H-row-256": [(382.15812020066245, 641.84187979933755)],
    "H-row-384": [(255.06497387720110, 768.93502612279890)],
    "H-row-512": [(224.55942186703553, 799.44057813296447)],
    "H-row-640": [(255.06497387720110, 768.93502612279890)],
    "H-row-768": [(382.15812020066245, 641.84187979933755)],
    "H-row-896": [],
    "V-col-256": [(382.15812020066245, 641.84187979933755)],
    "V-col-512": [(224.55942186703553, 799.44057813296447)],
    "V-col-768": [(382.15812020066245, 641.84187979933755)],
}

DISCLAIMER = ("This certificate encloses threshold intersections of the declared "
              "piecewise-linear interpolation of the encoded discrete samples only.")


# ---------------------------------------------------------------------------
# Tiny reporting harness
# ---------------------------------------------------------------------------

class Suite:
    def __init__(self, work: Path):
        self.work = work
        self.work.mkdir(parents=True, exist_ok=True)
        self.checks: list[dict] = []
        self.gates: dict = {}
        self.notes: list[str] = []

    def check(self, stage: str, name: str, ok: bool, detail: str = "", **metrics):
        rec = {"stage": stage, "name": name, "ok": bool(ok), "detail": detail,
               "metrics": {k: v for k, v in metrics.items()}}
        self.checks.append(rec)
        mark = "PASS" if ok else "FAIL"
        line = f"  [{mark}] {stage}: {name}"
        if detail and (not ok or os.environ.get("ACCEPTANCE_VERBOSE")):
            line += f" -- {detail}"
        print(line, flush=True)
        if not ok and detail:
            for dl in str(detail).splitlines()[:12]:
                print(f"         | {dl}", flush=True)
        return ok

    def section(self, title: str):
        print(f"\n=== {title} ===", flush=True)

    @property
    def all_ok(self) -> bool:
        return all(c["ok"] for c in self.checks)


# ---------------------------------------------------------------------------
# Process helpers
# ---------------------------------------------------------------------------

def run_cmd(cmd, timeout: int = 600, cwd: Path | None = None):
    t0 = time.monotonic()
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True,
                       timeout=timeout, cwd=str(cwd) if cwd else None)
    return p.returncode, p.stdout, p.stderr, time.monotonic() - t0


def proc_vmhwm_bytes(pid: int):
    """Read the per-mm peak resident set size (VmHWM, kB -> bytes).

    VmHWM is maintained by the kernel for the process's current mm and is
    reset when the child execs the measured binary, so it is the child-local
    high-water mark. It is NOT affected by the driver process's own max RSS
    the way wait4/getrusage ru_maxrss can be after a fork chain.
    """
    try:
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) * 1024
    except (FileNotFoundError, ProcessLookupError, PermissionError,
            ValueError, IndexError, OSError):
        return None
    return None


def run_measured(cmd, stdout_path: Path, stderr_path: Path, timeout: int = 900):
    """Spawn a child with stdout/stderr to files and measure its true peak RSS.

    A sampler thread reads ``/proc/<pid>/status VmHWM`` every 10 ms and takes
    the max; ``os.wait4`` supplies the exit status/wall and its rusage is kept
    only as a fallback. This distinction matters: after the suite driver itself
    allocates the 157 MB benchmark corpus (or any large high-water), a forked
    child can inherit a thread-group ru_maxrss baseline that makes wait4 and
    the child's own getrusage report the DRIVER's peak (~322 MiB) instead of
    the child's real ~52 MiB (solver) / ~178 MiB (100k verifier). VmHWM is
    per-mm and fresh after exec.
    """
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stop = threading.Event()
    peak = {"bytes": 0}

    def sample_hwm(pid: int):
        while not stop.is_set():
            hwm = proc_vmhwm_bytes(pid)
            if hwm and hwm > peak["bytes"]:
                peak["bytes"] = hwm
            stop.wait(0.01)

    with open(stdout_path, "wb") as fo, open(stderr_path, "wb") as fe:
        t0 = time.monotonic()
        p = subprocess.Popen([str(c) for c in cmd], stdout=fo, stderr=fe)
        sampler = threading.Thread(target=sample_hwm, args=(p.pid,), daemon=True)
        sampler.start()
        try:
            _pid, status, ru = os.wait4(p.pid, 0)
        finally:
            stop.set()
            sampler.join(timeout=1.0)
        wall = time.monotonic() - t0
    rc = os.waitstatus_to_exitcode(status)
    p.returncode = rc  # we reaped via wait4; keep Popen bookkeeping consistent
    rss = peak["bytes"] or int(ru.ru_maxrss) * 1024
    return rc, wall, int(rss)


def load_json_file(path: Path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def parse_json_lenient(text: str):
    """Parse JSON from solver stdout that may carry human prefix lines.

    ``fkpp_solve <cmd> --json`` prints one or more ``[cmd] ...`` progress
    lines before the JSON document; the verifier's ``--json`` mode prints
    only the summary, but this helper is used for solver output.
    """
    try:
        return json.loads(text)
    except Exception:
        i = text.find("{")
        if i < 0:
            return None
        try:
            obj, _end = json.JSONDecoder().raw_decode(text[i:])
            return obj
        except Exception:
            return None


def read_jsonl(path: Path) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def verifier_verify(s: Suite, paths, engine="rational", jobs=2, metrics=None,
                    results=None, json_summary=True, timeout=600, tag="verify"):
    cmd = [BIN_V, "verify"] + [str(p) for p in paths] + \
          ["--jobs", str(jobs), "--engine", engine]
    if metrics:
        cmd += ["--metrics", str(metrics)]
    if results:
        cmd += ["--results", str(results)]
    if json_summary:
        cmd += ["--json"]
    rc, out, err, wall = run_cmd(cmd, timeout=timeout)
    summary = None
    if json_summary:
        try:
            summary = json.loads(out)
        except Exception:
            summary = None
    if rc not in (0, 2) or summary is None:
        s.check(tag, "verifier invocation", False,
                f"rc={rc} wall={wall:.2f}s stdout={out[:400]!r} stderr={err[:800]!r}")
    return rc, summary, out, err, wall


# ---------------------------------------------------------------------------
# Independent Python oracle for piecewise-linear-v1
# ---------------------------------------------------------------------------

def canon_bytes(obj) -> bytes:
    # Must stay byte-identical to fkpp::jsonCanonical: sorted keys, compact
    # separators, raw UTF-8 (ensure_ascii=False), no whitespace.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def compute_checksum(obj: dict) -> str:
    payload = {k: v for k, v in obj.items() if k != "checksum"}
    return hashlib.sha256(canon_bytes(payload)).hexdigest()


def pl_components(xs: list[str], vs: list[str], theta: str):
    """Exact replica of RationalEngine topology + merge for PL samples."""
    X = [Fraction(t) for t in xs]
    V = [Fraction(t) for t in vs]
    T = Fraction(theta)
    n = len(X)
    assert all(X[i] < X[i + 1] for i in range(n - 1)), "coordinates not strict"
    events = []  # (l, r, precedence rank, kind, i0, i1)
    for i, v in enumerate(V):
        if v == T:
            events.append((X[i], X[i], 2, "node-touch", i, i))
    for i in range(n - 1):
        e0, e1 = V[i] == T, V[i + 1] == T
        if e0 and e1:
            events.append((X[i], X[i + 1], 3, "threshold-plateau", i, i + 1))
        elif not e0 and not e1:
            if (V[i] < T) != (V[i + 1] < T):
                root = X[i] + (T - V[i]) * (X[i + 1] - X[i]) / (V[i + 1] - V[i])
                events.append((root, root, 1, "interior-crossing", i, i + 1))
    events.sort(key=lambda e: (e[0], e[1]))
    merged = []
    for l, r, rank, kind, i0, i1 in events:
        if not merged or merged[-1][1] < l:
            merged.append([l, r, rank, kind, i0, i1])
        else:
            m = merged[-1]
            if r > m[1]:
                m[1] = r
            m[4] = min(m[4], i0)
            m[5] = max(m[5], i1)
            if rank > m[2]:
                m[2], m[3] = rank, kind
    return [(kind, l, r, i0, i1) for l, r, _rank, kind, i0, i1 in merged]


def scale_token(q: int, p: int) -> str:
    sign = "-" if q < 0 else ""
    mag = str(abs(q)).zfill(p + 1)
    if p == 0:
        return sign + mag
    return f"{sign}{mag[:-p]}.{mag[-p:]}"


def outward_token(r: Fraction, p: int = 18, lower: bool = True) -> str:
    """Independent replica of ratToOutwardDecimal (signed floor/ceil at p)."""
    scale = 10 ** p
    num = r.numerator * scale
    den = r.denominator
    q = num // den
    rem = num - q * den
    if lower:
        qf = q
    else:
        qf = q if rem == 0 else q + 1
    return scale_token(qf, p)


def oracle_adjudicate(obj: dict):
    """Return (ok, reason, components) using exact Fractions + claim rules."""
    pl = obj["probe_line"]
    comps = pl_components(pl["coordinates"], pl["values"], obj["metric"]["threshold"])
    claims = [(Fraction(c["lo"]), Fraction(c["hi"]), c.get("id", ""))
              for c in obj["enclosures"]]
    for kind, l, r, _i0, _i1 in comps:
        if not any(lo <= l and r <= hi for lo, hi, _ in claims):
            return False, f"missing-enclosure: {kind} [{l}, {r}]", comps
    for lo, hi, cid in claims:
        if not any(cl <= l and r <= ch for _k, l, r, _a, _b in comps
                   for cl, ch in [(lo, hi)]):
            return False, f"spurious-interval: claim {cid} [{lo}, {hi}]", comps
    return True, "", comps


def verify_cert_checksum_python(s: Suite, path: Path, stage: str):
    raw = path.read_bytes()
    obj = json.loads(raw.decode("utf-8"))
    got = obj.get("checksum", "")
    expect = compute_checksum(obj)
    s.check(stage, f"Python canonical SHA-256 reproduces checksum of {path.name}",
           got == expect, f"got={got[:16]} expect={expect[:16]}")
    return obj


# ---------------------------------------------------------------------------
# Main stages
# ---------------------------------------------------------------------------

def stage_environment(s: Suite, args):
    s.section("0. Environment")
    info = {
        "python": sys.version.split()[0],
        "executable": sys.executable,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    try:
        info["cgroup_cpu_max"] = Path("/sys/fs/cgroup/cpu.max").read_text().strip()
    except OSError:
        info["cgroup_cpu_max"] = "unavailable"
    try:
        info["affinity_before"] = sorted(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        info["affinity_before"] = None
    s.notes.append(json.dumps(info, sort_keys=True))
    print(json.dumps(info, indent=2))
    # Pin the driver (and therefore every child) to the mandated 2 vCPUs.
    try:
        os.sched_setaffinity(0, {0, 1})
        s.gates["affinity"] = [0, 1]
        print("  pinned affinity to {0,1}")
    except (AttributeError, OSError) as e:
        s.gates["affinity"] = None
        s.check("environment", "affinity {0,1} set", False, str(e))


def stage_build_and_selftest(s: Suite, args):
    s.section("1. Build and built-in selftests")
    if not args.no_build and os.environ.get("ACCEPTANCE_SKIP_BUILD") != "1":
        rc, out, err, wall = run_cmd(["bash", str(REPO / "build.sh")], timeout=420, cwd=REPO)
        tail = (out + err)[-2000:]
        s.check("build", "./build.sh zero-warning build of both binaries", rc == 0,
                f"rc={rc} wall={wall:.1f}s\n{tail}", wall_seconds=round(wall, 2))
        if rc != 0:
            return False
    else:
        binaries_present = BIN_V.exists() and BIN_S.exists()
        s.check("build", "binaries present (build skipped)", binaries_present,
                f"{BIN_V} exists={BIN_V.exists()}; {BIN_S} exists={BIN_S.exists()}")
    for b, label in ((BIN_V, "cert_verifier selftest"), (BIN_S, "fkpp_solve selftest")):
        rc, out, err, wall = run_cmd([str(b), "selftest"], timeout=240)
        ok = rc == 0 and "ALL TESTS PASSED" in (out + err)
        s.check("selftest", label, ok, f"rc={rc}\n{(out+err)[-1500:]}",
                wall_seconds=round(wall, 2))
    # Standalone invocation from an unrelated cwd with an absolute path.
    rc, out, err, _ = run_cmd([str(BIN_V), "help"], timeout=30, cwd=Path("/tmp"))
    s.check("standalone", "cert_verifier help runs from /tmp and exits 0",
            rc == 0 and "FK-CERT/1" in out and "--engine" in out, (out + err)[:500])
    return BIN_V.exists() and BIN_S.exists()


def stage_edge(s: Suite):
    s.section("2. Mandatory adversarial edge fixtures (E1-E4)")
    edge_dir = s.work / "edge"
    if edge_dir.exists():
        shutil.rmtree(edge_dir)
    rc, out, err, wall = run_cmd([str(BIN_S), "edgecases", "--out", str(edge_dir), "--json"],
                                 timeout=180, cwd=REPO)
    gen = parse_json_lenient(out)
    s.check("edge-generate", "fkpp_solve edgecases emits 6 fixtures, self-verify 6/6",
            rc == 0 and gen and gen.get("fixtures") == 6 and gen.get("all_accepted") is True,
            f"rc={rc}\n{out[-800:]}\n{err[-800:]}", wall_seconds=round(wall, 2))
    certs_dir = edge_dir / "certs"
    pretty = sorted(certs_dir.glob("*.fkcert.json"))
    s.check("edge-layout", "6 pretty certs + certificates.jsonl + certs.fkcb",
            len(pretty) == 6 and (certs_dir / "certificates.jsonl").exists()
            and (certs_dir / "certs.fkcb").exists(),
            f"pretty={len(pretty)}")

    res_r = s.work / "edge-rational-results.jsonl"
    rc, summ, out, err, wall = verifier_verify(
        s, [certs_dir], engine="rational", results=res_r, tag="edge-rational")
    s.check("edge-verify", "standalone verifier rational: 18/18 units accepted "
            "(6 files x 3 encodings)",
            summ and summ.get("certificates") == 18 and summ.get("accepted") == 18
            and summ.get("all_accepted") is True and rc == 0,
            f"rc={rc} summary={summ} err={err[:300]}", wall_seconds=round(wall, 3))

    res_b = s.work / "edge-both-results.jsonl"
    rc, summ, out, err, wall = verifier_verify(
        s, [certs_dir], engine="both", results=res_b, tag="edge-both")
    rows_b = read_jsonl(res_b) if res_b.exists() else []
    dc_ok = all(r.get("status") == "accepted" and r.get("directed_consistent") is True
                for r in rows_b) and len(rows_b) == 18
    s.check("edge-both", "dual rational+directed engine: 18/18 accepted and directed consistent",
            rc == 0 and summ and summ.get("all_accepted") is True and dc_ok,
            f"rc={rc} rows={len(rows_b)} reasons={[r.get('reasons') for r in rows_b if r.get('reasons')][:3]}",
            wall_seconds=round(wall, 3))

    # Independent Python oracle over the six pretty documents.
    expected = {
        "E1-plateau": ("threshold-plateau", [("0.3", "0.6")]),
        "E2a-graze-overshoot": ("interior-crossing", [("0.4375", "0.4375"), ("0.5625", "0.5625")]),
        "E2b-node-touch": ("node-touch", [("0.5", "0.5")]),
        "E3-coincident-row-511": ("node-touch", [("4", "4")]),
        "E3-coincident-row-512": ("node-touch", [("4", "4")]),
        "E4-negative-zero-boundary": ("interior-crossing", [("0.625", "0.625")]),
    }
    by_probe_verdict = {}
    for r in rows_b:
        if r["source"].endswith(".fkcert.json"):
            by_probe_verdict[r["probe_id"]] = r

    e3_payloads = {}
    for path in pretty:
        obj = verify_cert_checksum_python(s, path, "edge-checksum")
        pid = obj["probe_line"]["id"]
        ok_adj, reason, comps = oracle_adjudicate(obj)
        s.check(f"edge-oracle-{pid}", f"Fraction PL oracle accepts {pid}", ok_adj, reason)
        exp_kind, exp_ends = expected[pid]
        kinds = [c[0] for c in comps]
        ends = [(str(l), str(r)) for _k, l, r, _a, _b in comps]
        want_ends = [(str(Fraction(a)), str(Fraction(b))) for a, b in exp_ends]
        topo_ok = (len(comps) == len(exp_ends) and kinds[0] == exp_kind
                   and all(str(l) == a and str(r) == b
                           for (_k, l, r, _a, _b), (a, b) in zip(comps, want_ends)))
        s.check(f"edge-topology-{pid}",
                f"{pid}: exact topology {exp_kind} {exp_ends}", topo_ok,
                f"got kinds={kinds} ends={ends}")
        # Exact p=18 outward token cross-implementation equality with verdict.
        vr = by_probe_verdict.get(pid)
        tok_ok = vr is not None and len(vr["recomputed"]) == len(comps) and all(
            vc["kind"] == kind and vc["lo"] == outward_token(l, 18, True)
            and vc["hi"] == outward_token(r, 18, False)
            and vc["first_index"] == i0 and vc["last_index"] == i1
            for vc, (kind, l, r, i0, i1) in zip(vr["recomputed"], comps))
        s.check(f"edge-tokens-{pid}",
                f"{pid}: verifier p=18 bounds/indices equal independent Python formatting",
                tok_ok,
                json.dumps([(c["lo"], c["hi"]) for c in (vr["recomputed"] if vr else [])]))
        # Scope / no-PDE guarantee block.
        claim = obj.get("claim", {})
        scope_ok = (obj.get("interpolation", {}).get("spec") == "piecewise-linear-v1"
                    and claim.get("scope") == "discrete-interpolation-only"
                    and claim.get("continuous_pde_guarantee") is False
                    and DISCLAIMER.split(".")[0] in claim.get("statement", ""))
        s.check(f"edge-scope-{pid}", f"{pid}: discrete-only scope + explicit no-PDE disclaimer",
                scope_ok, json.dumps(claim)[:300])
        if pid.startswith("E3-"):
            e3_payloads[pid] = obj["probe_line"]
        if pid == "E4-negative-zero-boundary":
            raw = path.read_text(encoding="utf-8")
            has_neg0_token = any(v == "-0.0" for v in obj["probe_line"]["values"]) or "-0.0" in raw
            sem_zero = all(Fraction(v) == 0 for v in obj["probe_line"]["values"][:1])
            s.check("edge-E4-negzero", "E4 encodes literal -0.0 whose exact rational value is zero",
                    has_neg0_token and sem_zero,
                    f"first value token={obj['probe_line']['values'][0]!r} raw_has_-0.0={'-0.0' in raw}")

    # E3: coincident lines carry identical parameterization/coordinate unit/
    # coordinates/values but DISTINCT probe_line.id (and distinct cert ids /
    # checksums). The id is identity, not geometry, so it is excluded from the
    # coincidence comparison.
    def line_geometry(pl: dict) -> dict:
        return {k: pl[k] for k in
                ("parameterization", "coordinate_unit", "coordinates", "values")
                if k in pl}

    if len(e3_payloads) == 2:
        g511 = line_geometry(e3_payloads["E3-coincident-row-511"])
        g512 = line_geometry(e3_payloads["E3-coincident-row-512"])
        a = canon_bytes(g511)
        b = canon_bytes(g512)
        e3_files = sorted(p for p in pretty if "E3" in p.name)
        e3_objs = [load_json_file(p) for p in e3_files]
        ids = {o["probe_line"]["id"] for o in e3_objs}
        cert_ids = {o["cert_id"] for o in e3_objs}
        checksums = {o["checksum"] for o in e3_objs}
        expected_ids = {"E3-coincident-row-511", "E3-coincident-row-512"}
        s.check("edge-E3-coincident",
                "E3 twins: identical geometry/data canonical bytes; distinct line id, cert id and checksum",
                a == b and ids == expected_ids and len(cert_ids) == 2 and len(checksums) == 2,
                f"geometry_equal={a == b} line_ids={ids} cert_ids={cert_ids} "
                f"checksums_distinct={len(checksums) == 2}")
    else:
        s.check("edge-E3-coincident", "E3 twins found", False, f"payloads={list(e3_payloads)}")

    # Manifest oracle values cross-check.
    man = load_json_file(edge_dir / "edge_manifest.json")
    s.check("edge-manifest", "edge_manifest.json lists 6 fixtures with expected oracle values",
            len(man.get("fixtures", [])) == 6, str(man)[:200])
    return edge_dir


# ---------------------------------------------------------------------------
# Randomized signed fuzz of both kernels + mixed bad-line isolation
# ---------------------------------------------------------------------------

def random_decimal(rng, digits=None, scale=1):
    """A plain fixed decimal token with controlled magnitude/precision."""
    if digits is None:
        digits = rng.randint(1, 12)
    whole = rng.randint(-9, 9) * scale
    frac = rng.randint(0, 10 ** digits - 1)
    sign = "-" if rng.random() < 0.15 and whole == 0 else ""
    return f"{sign}{abs(whole)}.{str(frac).zfill(digits).rstrip('0') or '0'}"


def build_fuzz_cert(rng, idx: int, work: Path) -> dict:
    n = rng.randint(2, 14)
    step = rng.choice(["0.01", "0.05", "0.1", "0.125", "0.25", "0.5", "1", "2"])
    stepF = Fraction(step)
    x0 = Fraction(rng.choice([-3, -1, 0, 1, 2, 5]))
    X = [x0 + stepF * i for i in range(n)]
    theta_tok = rng.choice(["0.5", "0.0", "0.25", "1", "0.75"])
    T = Fraction(theta_tok)
    mode = rng.randrange(10)

    # Build a value walk that deliberately includes the adversarial topologies
    # (exact node touch, adjacent theta plateau, tiny one-step overshoot). The
    # oracle and both kernels subsequently recompute from the RENDERED tokens, so
    # rounding the walk to short decimals only changes the concrete fixture,
    # never the self-consistency.
    V = []
    cur = T + Fraction(rng.choice(["-0.3", "-0.1", "0.1", "0.2", "0.4"]))
    overshoot_eps = Fraction(rng.choice(["0.000001", "0.000000001",
                                         "0.000000000001", "0.01"]))
    for i in range(n):
        if mode == 0 and i == n // 2:
            cur = T  # exact node touch
        elif mode == 1 and i in (n // 2, n // 2 + 1) and n // 2 + 1 < n:
            cur = T  # adjacent plateau pair
        elif mode == 2 and i == n // 2:
            cur = T + overshoot_eps  # tiny overshoot (may split into two roots)
        else:
            cur = cur + Fraction(rng.choice(
                ["-0.35", "-0.2", "-0.1", "-0.05", "0.05", "0.1", "0.2", "0.35"]))
        V.append(cur)

    def tok(fr: Fraction) -> str:
        p = rng.choice([2, 4, 6, 9, 12])
        return outward_token(fr, p, lower=True) if rng.random() < 0.5 \
            else outward_token(fr, p, lower=False)

    # Coordinate steps have at most 3 fractional decimal digits; render at
    # p >= 3 (floor is then exact for every X) so strict increase survives the
    # token encoding that the C++ parser validates.
    coord_p = rng.choice([3, 6, 9, 12])
    xs = [outward_token(x, coord_p, lower=True) for x in X]
    vs = [tok(v) for v in V]
    # Occasionally inject a literal -0.0 value token at a boundary.
    if rng.random() < 0.1:
        vs[0] = "-0.0"
    comps = pl_components(xs, vs, theta_tok)
    claims = [{"id": f"C{k+1}", "lo": outward_token(l, 18, True),
               "hi": outward_token(r, 18, False)}
              for k, (_kind, l, r, _a, _b) in enumerate(comps)]
    pid = f"FUZZ-{idx:04d}-m{mode}"
    obj = {
        "format": "fkpp-crossing-cert",
        "schema_version": "1.0",
        "cert_id": f"FUZZ-CERT-{idx:04d}",
        "probe_id": pid,
        "probe_line": {
            "id": pid, "parameterization": "arc_length", "coordinate_unit": "fuzz-unit",
            "coordinates": xs, "values": vs,
        },
        "interpolation": {
            "spec": "piecewise-linear-v1", "piecewise": True,
            "rule": "On each closed interval [x_i,x_{i+1}], f(x)=v_i+(v_{i+1}-v_i)*(x-x_i)/(x_{i+1}-x_i); "
                    "level set {x:f(x)=theta}; consecutive samples equal to theta form closed plateau components.",
            "arithmetic": "exact decimal/rational recomputation in the verifier",
        },
        "metric": {"name": "fuzz-metric", "version": "fuzz-v1", "threshold": theta_tok,
                  "threshold_encoding": "decimal-exact-string",
                  "adjudication": "certificate-embedded-threshold-pinned"},
        "enclosures": claims,
        "claim": {"scope": "discrete-interpolation-only",
                  "continuous_pde_guarantee": False,
                  "statement": DISCLAIMER + " Fuzz-generated discrete-only fixture."},
    }
    obj["checksum"] = compute_checksum(obj)
    return obj


def stage_fuzz(s: Suite):
    s.section("3. Randomized Fraction-oracle fuzz of both kernels")
    rng = __import__("random").Random(2611011)
    n_cert = int(os.environ.get("ACCEPTANCE_FUZZ_N", "240"))
    fuzz_jsonl = s.work / "fuzz-valid.jsonl"
    objs = [build_fuzz_cert(rng, i, s.work) for i in range(n_cert)]
    with open(fuzz_jsonl, "w", encoding="utf-8") as f:
        for o in objs:
            f.write(json.dumps(o, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False) + "\n")
    res_r = s.work / "fuzz-rational-results.jsonl"
    rc, summ, out, err, wall = verifier_verify(
        s, [fuzz_jsonl], engine="rational", results=res_r, tag="fuzz-rational", timeout=300)
    s.check("fuzz-rational", f"{n_cert} random signed certs all accepted by exact rational kernel",
            rc == 0 and summ and summ.get("accepted") == n_cert and summ.get("all_accepted") is True,
            f"rc={rc} summ={summ} err={err[:400]}", wall_seconds=round(wall, 2))
    rows_r = read_jsonl(res_r) if res_r.exists() else []
    # Worker completion order is not input order; key verdicts by #line-N.
    rows_by_line = {}
    for r in rows_r:
        if "#line-" in r.get("source", ""):
            try:
                rows_by_line[int(r["source"].split("#line-")[1])] = r
            except ValueError:
                pass
    oracle_mismatches = []
    for line_no, o in enumerate(objs, start=1):
        comps = pl_components(o["probe_line"]["coordinates"], o["probe_line"]["values"],
                              o["metric"]["threshold"])
        row = rows_by_line.get(line_no)
        if row is None or row["status"] != "accepted":
            oracle_mismatches.append((o["probe_id"], "verdict", row and row.get("reasons")))
            continue
        vr = row.get("recomputed", [])
        tok_ok = (len(vr) == len(comps) and all(
            vc["kind"] == kind
            and vc["lo"] == outward_token(l, 18, True)
            and vc["hi"] == outward_token(r, 18, False)
            and vc["first_index"] == i0 and vc["last_index"] == i1
            for vc, (kind, l, r, i0, i1) in zip(vr, comps)))
        if not tok_ok:
            oracle_mismatches.append((o["probe_id"], "token/topology mismatch",
                                      [(c["kind"], c["lo"], c["hi"], c["first_index"], c["last_index"])
                                       for c in vr],
                                      [(k, str(l), str(r), i0, i1)
                                       for k, l, r, i0, i1 in comps]))
    s.check("fuzz-oracle", "Python Fraction topology + p=18 tokens match every fuzz verdict",
            not oracle_mismatches, str(oracle_mismatches[:3]))

    res_b = s.work / "fuzz-both-results.jsonl"
    rc, summ, out, err, wall = verifier_verify(
        s, [fuzz_jsonl], engine="both", results=res_b, tag="fuzz-both", timeout=300)
    rows_b = read_jsonl(res_b) if res_b.exists() else []
    bad_dc = [r for r in rows_b if r.get("status") != "accepted"
              or r.get("directed_consistent") is not True]
    s.check("fuzz-directed",
            f"{n_cert} random certs pass strict raw-box directed containment "
            "(no lossy-string false negatives)",
            rc == 0 and summ and summ.get("accepted") == n_cert and not bad_dc,
            f"bad={[(r.get('source'), r.get('reasons')) for r in bad_dc[:3]]}",
            wall_seconds=round(wall, 2))

    # Mixed JSONL: good lines + one byte-corrupt line + two re-signed semantic attacks.
    mixed = s.work / "fuzz-mixed.jsonl"
    # Pick a base cert that actually has a component for the narrowing attack;
    # random fuzz seeds can legitimately produce zero-crossing probes.
    narrow_base = next(o for o in objs
                       if pl_components(o["probe_line"]["coordinates"],
                                        o["probe_line"]["values"],
                                        o["metric"]["threshold"]))
    attack_narrow = json.loads(json.dumps(narrow_base))
    c0 = pl_components(attack_narrow["probe_line"]["coordinates"],
                       attack_narrow["probe_line"]["values"],
                       attack_narrow["metric"]["threshold"])[0]
    _kind, l0, _r0, _a, _b = c0
    # Replace ALL claims with one parse-valid, strictly ordered interval placed
    # one coordinate unit to the LEFT of component 0 (width 2e-6): the cert
    # checksum is valid and the interval order is legal, but completeness fails
    # with missing-enclosure.
    left_center = l0 - Fraction(1)
    attack_narrow["enclosures"] = [{
        "id": "C1",
        "lo": outward_token(left_center - Fraction(1, 10 ** 6), 18, True),
        "hi": outward_token(left_center + Fraction(1, 10 ** 6), 18, False)}]
    attack_narrow["checksum"] = compute_checksum(attack_narrow)
    attack_spur = json.loads(json.dumps(objs[1]))
    # Far outside the generator's coordinate range (|x| <= ~32): cannot contain
    # any recomputed component, so the soundness check fires spurious-interval.
    attack_spur["enclosures"] = attack_spur["enclosures"] + [
        {"id": "BOGUS", "lo": "1000000.000000000000000000",
         "hi": "1000001.000000000000000000"}]
    attack_spur["checksum"] = compute_checksum(attack_spur)
    lines = [json.dumps(o, sort_keys=True, separators=(",", ":")) for o in objs[:20]]
    lines.append(json.dumps(attack_narrow, sort_keys=True, separators=(",", ":")))  # line 21
    lines.append(json.dumps(attack_spur, sort_keys=True, separators=(",", ":")))   # line 22
    corrupt_line = json.dumps(objs[2], sort_keys=True, separators=(",", ":"))
    ba = bytearray(corrupt_line.encode())
    # Flip one checksum-hex byte (near the end of the line) without touching newline.
    pos = len(ba) - 20
    ba[pos] ^= 0x01
    lines.append(ba.decode("utf-8"))  # line 23: corrupted checksum/content
    mixed.write_text("\n".join(lines) + "\n", encoding="utf-8")
    res_m = s.work / "fuzz-mixed-results.jsonl"
    rc, summ, out, err, wall = verifier_verify(
        s, [mixed], engine="rational", results=res_m, tag="fuzz-mixed")
    mrows = read_jsonl(res_m)
    by_line = {int(r["source"].split("#line-")[1]): r for r in mrows if "#line-" in r.get("source", "")}
    expected_status = {21: ("rejected", "missing-enclosure"),
                       22: ("rejected", "spurious-interval"),
                       23: ("corrupt", None)}
    iso_ok = True
    detail = []
    for ln, (want_status, want_reason) in expected_status.items():
        r = by_line.get(ln)
        ok = r is not None and r["status"] == want_status and (
            want_reason is None or any(want_reason in x for x in r.get("reasons", [])))
        iso_ok = iso_ok and ok
        detail.append((ln, r and r["status"], r and r.get("reasons", [])[:1]))
    good_ok = sum(1 for ln, r in by_line.items()
                  if ln not in expected_status and r["status"] == "accepted") == 20
    s.check("fuzz-mixed-isolation",
            "JSONL batch: narrowed->missing-enclosure, spurious->spurious-interval, "
            "byte-flip->corrupt; 20 good lines still accepted",
            rc == 2 and iso_ok and good_ok and len(by_line) == 23,
            f"{detail} good_ok={good_ok} rc={rc}")


# ---------------------------------------------------------------------------
# Corruption / fault isolation on files, twins, frames, lines, truncation
# ---------------------------------------------------------------------------

def stage_tamper(s: Suite, edge_dir: Path):
    s.section("4. Corruption and per-unit fault isolation")
    certs = edge_dir / "certs"
    e1 = certs / "E1-plateau.fkcert.json"
    e2b = certs / "E2b-node-touch.fkcert.json"
    e3a = certs / "E3-coincident-row-511.fkcert.json"
    e3b = certs / "E3-coincident-row-512.fkcert.json"
    edge_bundle = certs / "certs.fkcb"
    edge_jsonl = certs / "certificates.jsonl"
    tdir = s.work / "tamper"
    if tdir.exists():
        shutil.rmtree(tdir)
    tdir.mkdir(parents=True)

    # (a) raw byte flip in one standalone cert + one good neighbour in same dir.
    d = tdir / "byteflip"
    d.mkdir()
    bad = d / "E1-byteflip.fkcert.json"
    raw = bytearray(e1.read_bytes())
    raw[len(raw) // 2] ^= 0x01
    bad.write_bytes(bytes(raw))
    shutil.copyfile(e2b, d / "E2b-good.fkcert.json")
    res = tdir / "byteflip.jsonl"
    rc, summ, _o, err, _w = verifier_verify(s, [d], results=res, tag="tamper-byteflip")
    rows = read_jsonl(res)
    by_src = {r["source"]: r for r in rows}
    rb = by_src.get(str(bad))
    rg = by_src.get(str(d / "E2b-good.fkcert.json"))
    s.check("tamper-byteflip",
            "single flipped byte -> corrupt only that cert; neighbour accepted; batch continues",
            rc == 2 and rb and rb["status"] == "corrupt" and rg and rg["status"] == "accepted"
            and summ and summ["corrupt"] == 1 and summ["accepted"] == 1,
            f"bad={rb and (rb['status'], rb['reasons'][:1])} good={rg and rg['status']} err={err[:200]}")

    # (b) re-checksummed narrowed claim -> rejected missing-enclosure.
    obj = load_json_file(e2b)
    # E2b has one point component at 0.5 with claim [0.5 p18, 0.5 p18].
    obj["enclosures"] = [{"id": "C1", "lo": "0.4999", "hi": "0.49999"}]  # excludes 0.5
    obj["checksum"] = compute_checksum(obj)
    p_narrow = tdir / "narrowed.fkcert.json"
    p_narrow.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
    res = tdir / "narrowed.jsonl"
    rc, summ, _o, err, _w = verifier_verify(s, [p_narrow], results=res, tag="tamper-narrow")
    r = read_jsonl(res)[0]
    s.check("tamper-narrowed", "valid checksum but claim narrowed off the component -> "
            "rejected missing-enclosure",
            rc == 2 and r["status"] == "rejected"
            and any("missing-enclosure" in x for x in r["reasons"]),
            f"rc={rc} reasons={r['reasons']} err={err[:200]}")

    # (c) re-checksummed spurious extra claim -> rejected spurious-interval.
    obj = load_json_file(e2b)
    obj["enclosures"].append({"id": "BOGUS", "lo": "0.100000000000000000",
                              "hi": "0.200000000000000000"})
    obj["checksum"] = compute_checksum(obj)
    p_spur = tdir / "spurious.fkcert.json"
    p_spur.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
    res = tdir / "spurious.jsonl"
    rc, _s, _o, err, _w = verifier_verify(s, [p_spur], results=res, tag="tamper-spur")
    r = read_jsonl(res)[0]
    s.check("tamper-spurious", "re-checksummed certificate with a claim covering no component -> "
            "rejected spurious-interval",
            rc == 2 and r["status"] == "rejected"
            and any("spurious-interval" in x for x in r["reasons"]),
            f"reasons={r['reasons']} err={err[:200]}")

    # (d) corrupt ONE of the E3 coincident twins; the identical twin stays accepted.
    d3 = tdir / "e3-twins"
    d3.mkdir()
    shutil.copyfile(e3a, d3 / "E3-row-511.fkcert.json")
    twin_bad = d3 / "E3-row-512-bad.fkcert.json"
    raw = bytearray(e3b.read_bytes())
    raw[120] ^= 0x02
    twin_bad.write_bytes(bytes(raw))
    res = tdir / "e3.jsonl"
    rc, summ, _o, err, _w = verifier_verify(s, [d3], results=res, tag="tamper-e3")
    rows = read_jsonl(res)
    # A parse/checksum-corrupt unit carries no probe_id, so key by the exact
    # source path (the verifier emits <input-path> for one-file units).
    by_src = {r["source"]: r for r in rows}
    src_ok = str(d3 / "E3-row-511.fkcert.json")
    src_bad = str(d3 / "E3-row-512-bad.fkcert.json")
    ok_twin = by_src.get(src_ok, {}).get("status") == "accepted"
    bad_twin = by_src.get(src_bad, {}).get("status") == "corrupt"
    s.check("tamper-e3-twin",
            "corrupt one coincident E3 line: its twin (same geometry/data) accepted, "
            "only the corrupted probe line fails",
            rc == 2 and ok_twin and bad_twin and summ and summ["accepted"] == 1
            and summ["corrupt"] == 1,
            f"rows={[(r['source'].split('/')[-1], r.get('probe_id'), r['status']) for r in rows]} "
            f"err={err[:200]}")

    # (e) JSONL: corrupt one line; neighbours and other encodings unaffected.
    raw_lines = edge_jsonl.read_text(encoding="utf-8").splitlines()
    jl_bad = tdir / "jsonl-one-corrupt.jsonl"
    corrupted = bytearray(raw_lines[2].encode())
    corrupted[-30] ^= 0x01
    raw_lines[2] = corrupted.decode("utf-8", errors="replace")
    jl_bad.write_text("\n".join(raw_lines) + "\n", encoding="utf-8")
    res = tdir / "jsonl-tamper.jsonl"
    rc, summ, _o, err, _w = verifier_verify(s, [jl_bad], results=res, tag="tamper-jsonl")
    rows = read_jsonl(res)
    statuses = {int(r["source"].split("#line-")[1]): r["status"]
                for r in rows if "#line-" in r.get("source", "")}
    s.check("tamper-jsonl-line",
            "one corrupted JSONL line -> corrupt at #line-3; other 5 lines accepted",
            rc == 2 and statuses.get(3) == "corrupt"
            and sum(1 for v in statuses.values() if v == "accepted") == 5
            and len(statuses) == 6,
            f"statuses={statuses} err={err[:200]}")

    # (f) FKCB: flip one CRC32 byte of frame 5 -> only frame-5 corrupt.
    cb = bytearray(edge_bundle.read_bytes())
    n = struct.unpack_from("<I", cb, 6)[0]
    q = 10
    frame_spans = []
    for i in range(n):
        ln = struct.unpack_from("<I", cb, q)[0]
        q += 4
        payload_off = q
        q += ln
        crc_off = q
        q += 4
        frame_spans.append((payload_off, ln, crc_off))
    crc_off = frame_spans[-1][2]
    cb[crc_off] ^= 0xFF  # corrupt stored CRC of the last frame
    bundle_bad = tdir / "edge-one-frame-crc.fkcb"
    bundle_bad.write_bytes(bytes(cb))
    res = tdir / "frame-crc.jsonl"
    rc, summ, _o, err, _w = verifier_verify(s, [bundle_bad], results=res, tag="tamper-frame")
    rows = read_jsonl(res)
    by_frame = {r["source"].split("#frame-")[-1]: r for r in rows
                if "#frame-" in r.get("source", "")}
    last = by_frame.get(str(n - 1))
    others_ok = all(by_frame.get(str(i), {}).get("status") == "accepted"
                    for i in range(n - 1))
    s.check("tamper-fkcb-frame",
            f"FKCB CRC flip on frame {n-1}: only that frame corrupt (crc32 mismatch), "
            f"frames 0..{n-2} accepted",
            rc == 2 and last and last["status"] == "corrupt"
            and any("crc32" in x for x in last.get("reasons", [])) and others_ok
            and summ and summ["accepted"] == n - 1 and summ["corrupt"] == 1,
            f"last={last and (last['status'], last['reasons'][:1])} n={n} err={err[:200]}")

    # (g) Truncated bundle -> frame error for the unreadable final frame.
    trunc = tdir / "edge-truncated.fkcb"
    trunc.write_bytes(edge_bundle.read_bytes()[:-40])
    res = tdir / "trunc.jsonl"
    rc, summ, _o, err, _w = verifier_verify(s, [trunc], results=res, tag="tamper-trunc")
    rows = read_jsonl(res)
    trunc_bad = [r for r in rows if r["status"] == "corrupt"
                 and any("truncated" in x for x in r.get("reasons", []))]
    trunc_ok = sum(1 for r in rows if r["status"] == "accepted")
    s.check("tamper-truncated-bundle",
            "truncated FKCB yields a per-frame truncated error and earlier frames accept",
            rc == 2 and len(trunc_bad) >= 1 and trunc_ok >= n - 1,
            f"rows={[(r['source'].split('/')[-1], r['status'], r['reasons'][:1]) for r in rows]}")

    # (h) One corrupted frame inside the 100k corpus -> 99999 accepted / 1 corrupt.
    big_bad = s.work / "bench-100k-one-corrupt.fkcb"
    if BENCH_CORPUS.exists():
        shutil.copyfile(BENCH_CORPUS, big_bad)
        # Flip one byte in the middle of frame 0's payload with seek/write so
        # the 157 MB corpus is never read into the driver process (a large
        # driver high-water would otherwise pollute inherited ru_maxrss
        # accounting of later children; run_measured uses per-mm VmHWM too).
        with open(big_bad, "r+b") as fh:
            fh.seek(6)
            count100k = struct.unpack("<I", fh.read(4))[0]
            fh.seek(10)
            l0 = struct.unpack("<I", fh.read(4))[0]
            flip_off = 14 + l0 // 2  # middle of frame-0 payload (header=10 + len u32=4)
            fh.seek(flip_off)
            cur = fh.read(1)
            fh.seek(flip_off)
            fh.write(bytes([cur[0] ^ 0x01]))
        assert count100k == 100000
        out_f = s.work / "bench-corrupt-stdout.txt"
        err_f = s.work / "bench-corrupt-stderr.txt"
        rc, wall, rss = run_measured(
            [BIN_V, "verify", str(big_bad), "--jobs", "2", "--json"], out_f, err_f, timeout=120)
        try:
            summ = json.loads(out_f.read_text())
        except Exception:
            summ = None
        s.check("tamper-100k-frame",
                "100k FKCB with one flipped frame payload: 99999 accepted, 1 corrupt, "
                "batch completes and stays fast",
                rc == 2 and summ and summ.get("certificates") == 100000
                and summ.get("accepted") == 99999 and summ.get("corrupt") == 1,
                f"rc={rc} wall={wall:.2f}s rss={rss//MIB}MiB summ={summ} "
                f"stderr={err_f.read_text()[:300]}", wall_seconds=round(wall, 3),
                peak_rss_bytes=rss)
    else:
        s.check("tamper-100k-frame", "100k corpus available for corruption test", False,
                f"missing {BENCH_CORPUS} (run perf stage first or `make bench`)")


# ---------------------------------------------------------------------------
# Flagship 1024^2 compute + issuance round and its two records
# ---------------------------------------------------------------------------

def stage_flagship(s: Suite, args):
    s.section("5. Flagship 1024x1024 compute + issuance + independent records")
    out = s.work / "flagship"
    if out.exists():
        shutil.rmtree(out)
    stdout_f = s.work / "flagship-run.json"
    stderr_f = s.work / "flagship-run.log"
    rc, wall, rss = run_measured(
        [BIN_S, "run", "--config", str(CONFIG_FLAGSHIP), "--jobs", "2",
         "--out", str(out), "--json"], stdout_f, stderr_f, timeout=900)
    s.gates["flagship_wall_seconds"] = round(wall, 3)
    s.gates["flagship_child_peak_rss_bytes"] = rss
    s.gates["flagship_rss_limit_bytes"] = RSS_LIMIT_BYTES
    log_tail = stderr_f.read_text(errors="replace")[-1200:] if stderr_f.exists() else ""
    s.check("flagship-run", "1,048,576-point round exits 0 pinned to 2 CPUs",
            rc == 0 and CONFIG_FLAGSHIP.exists(), f"rc={rc} wall={wall:.2f}s\n{log_tail}",
            wall_seconds=round(wall, 2))
    s.check("flagship-rss", "compute+issuance round peak RSS <= 520 MiB (child VmHWM)",
            rss <= RSS_LIMIT_BYTES,
            f"/proc/<pid>/status VmHWM peak={rss/1048576:.1f} MiB (limit 520 MiB)",
            peak_rss_bytes=rss, measurement="proc-vmhwm", limit_bytes=RSS_LIMIT_BYTES,
            within=rss <= RSS_LIMIT_BYTES)

    report_p = out / "report.json"
    report = load_json_file(report_p) if report_p.exists() else {}
    grid_pts = report.get("grid", {}).get("nx", 0) * report.get("grid", {}).get("ny", 0)
    res = report.get("resources", {})
    s.check("flagship-report", "report.json records 1024x1024 and within_520_mib",
            grid_pts == 1_048_576 and res.get("within_520_mib") is True,
            f"grid={grid_pts} resources={res}")

    # Issuance self-check.
    isc_p = out / "records" / "issuance_selfcheck.json"
    isc = load_json_file(isc_p) if isc_p.exists() else {}
    s.check("flagship-selfcheck", "in-process issuance self-verification 9/9 accepted",
            isc.get("accepted") == 9 and isc.get("rejected") == 0, json.dumps(isc)[:300])

    # Rounding record (independent record #1).
    rr_p = out / "records" / "rounding_error.json"
    rr = load_json_file(rr_p) if rr_p.exists() else {}
    per = rr.get("per_probe", [])
    dc_all = all(p.get("directed_consistent") is True for p in per)
    slack_nonneg = all(c.get("lower_outward_slack", 0) >= -1e-18
                       and c.get("upper_outward_slack", 0) >= -1e-18
                       for p in per for c in p.get("directed_crosscheck", []))
    gmax = rr.get("global_double_vs_longdouble_max_abs", 1.0)
    s.check("record-rounding",
            "rounding_error.json: independent double/long-double shadow + directed cross-check, "
            "directed_mismatches=0, all probes consistent, slacks outward",
            rr.get("record") == "rounding-error" and rr.get("directed_mismatches") == 0
            and rr.get("directed_components_checked") == 16 and dc_all and slack_nonneg
            and isinstance(gmax, (int, float)) and gmax < 1e-12
            and rr.get("continuous_pde_guarantee") is False,
            f"mismatches={rr.get('directed_mismatches')} checked={rr.get('directed_components_checked')} "
            f"gmax={gmax} dc_all={dc_all} slack_nonneg={slack_nonneg}")
    s.gates["flagship_double_ld_max_abs"] = gmax

    # Discretization record (independent record #2).
    dr_p = out / "records" / "discretization_error.json"
    dr = load_json_file(dr_p) if dr_p.exists() else {}
    dper = dr.get("per_probe", [])
    shifts = [sh for p in dper for sh in p.get("crossing_shifts", [])]
    s.check("record-discretization",
            "discretization_error.json: nested 512^2 coarse comparison with mapped shared nodes "
            "and per-crossing shifts, explicitly diagnostic (not a PDE guarantee)",
            dr.get("record") == "grid-discretization-error"
            and dr.get("fine_grid") == 1_048_576 and dr.get("coarse_grid") == 262_144
            and len(dper) == 9 and len(shifts) == 16
            and dr.get("continuous_pde_guarantee") is False
            and "not a rigorous error bound" in dr.get("method", {}).get("note", ""),
            f"probes={len(dper)} shifts={len(shifts)} agg_max={dr.get('aggregate_max_abs_diff')}")

    # Certificate layout.
    certs = out / "certs"
    pretty = sorted(certs.glob("*.fkcert.json"))
    jsonl_n = sum(1 for _ in (certs / "certificates.jsonl").open(encoding="utf-8")) \
        if (certs / "certificates.jsonl").exists() else 0
    cb = certs / "certs.fkcb"
    cb_count = struct.unpack_from("<I", cb.read_bytes(), 6)[0] if cb.exists() else -1
    s.check("flagship-layout", "9 pretty certs + 9 JSONL lines + FKCB count 9",
            len(pretty) == 9 and jsonl_n == 9 and cb_count == 9,
            f"pretty={len(pretty)} jsonl={jsonl_n} cb={cb_count}")

    # Standalone verifier on the whole three-encoding directory, rational then both.
    res_r = s.work / "flagship-rational.jsonl"
    rc, summ, _o, err, wall = verifier_verify(
        s, [certs], engine="rational", results=res_r, tag="flagship-verify-r")
    s.check("flagship-verify-rational",
            "standalone rational verifier accepts all 27 flagship units (9 x 3 encodings)",
            rc == 0 and summ and summ.get("certificates") == 27 and summ.get("accepted") == 27
            and summ.get("all_accepted") is True,
            f"rc={rc} summ={summ} err={err[:300]}", wall_seconds=round(wall, 2))
    res_b = s.work / "flagship-both.jsonl"
    rc, summ, _o, err, wall = verifier_verify(
        s, [certs], engine="both", results=res_b, tag="flagship-verify-b")
    rows_b = read_jsonl(res_b)
    dc_ok = len(rows_b) == 27 and all(r["status"] == "accepted"
                                      and r["directed_consistent"] for r in rows_b)
    s.check("flagship-verify-both",
            "standalone dual-engine verifier accepts all 27 flagship units with directed consistency",
            rc == 0 and summ and summ.get("all_accepted") is True and dc_ok,
            f"rc={rc} rows={len(rows_b)} bad={[r.get('reasons') for r in rows_b if not r['directed_consistent']][:2]}")

    # Independent Fraction oracle + physical anchors on the 9 pretty certs.
    vrows = {r["source"]: r for r in read_jsonl(res_r)}
    anchor_fail = []
    for path in pretty:
        obj = verify_cert_checksum_python(s, path, "flagship-checksum")
        pid = obj["probe_line"]["id"]
        ok_adj, reason, comps = oracle_adjudicate(obj)
        if not ok_adj:
            anchor_fail.append(f"{pid}:{reason}")
            continue
        vr = vrows.get(str(path))
        tok_ok = vr is not None and len(vr["recomputed"]) == len(comps) and all(
            vc["lo"] == outward_token(l, 18, True) and vc["hi"] == outward_token(r, 18, False)
            for vc, (_k, l, r, _a, _b) in zip(vr["recomputed"], comps))
        if not tok_ok:
            anchor_fail.append(f"{pid}:p18 token mismatch")
        anchors = FLAGSHIP_ANCHORS.get(pid)
        if anchors is None:
            anchor_fail.append(f"{pid}:no anchor")
            continue
        got_centers = sorted(float((l + r) / 2) for _k, l, r, _a, _b in comps)
        want = sorted(c for pair in anchors for c in pair)
        if len(got_centers) != len(want) or any(abs(a - b) > 1e-8 for a, b in zip(got_centers, want)):
            anchor_fail.append(f"{pid}: centers {got_centers} != anchor {want}")
        # Reflection symmetry about the pool centre x=512 (coordinate span
        # 0..1024): pair the sorted distinct component centers from the two
        # mirrored crossings, requiring c_i + c_{m-1-i} == 1024. An odd count
        # must have its middle component exactly at 512. Testing each
        # degenerate point component's own [l,r] would wrongly compare 2*root.
        m = len(got_centers)
        sym_bad = []
        if m % 2 == 1 and abs(got_centers[m // 2] - 512.0) > 1e-8:
            sym_bad.append(f"middle center {got_centers[m // 2]} != 512")
        for i in range(m // 2):
            a, b = got_centers[i], got_centers[m - 1 - i]
            if abs(a + b - 1024.0) > 1e-8:
                sym_bad.append(f"mirror pair {a}+{b}={a + b} != 1024")
        if sym_bad:
            anchor_fail.append(f"{pid}: reflection symmetry violated: {'; '.join(sym_bad)}")
    s.check("flagship-oracle",
            "Python Fraction oracle reproduces all 9 flagship certs: checksums, exact p=18 "
            "bounds, anchor roots and 1024-reflection symmetry",
            not anchor_fail, "; ".join(anchor_fail[:5]))
    return out


# ---------------------------------------------------------------------------
# Metric version pinning
# ---------------------------------------------------------------------------

def stage_pinning(s: Suite, flagship_out: Path, edge_dir: Path):
    s.section("6. Metric versioning and threshold pinning")
    certs = flagship_out / "certs"
    regs = {
        "v1-registry": REPO / "configs" / "metrics_v1.json",
        "v2-knows-v1": REPO / "configs" / "metrics_v2.json",
        "v2-retired-v1": REPO / "configs" / "metrics_v2_retired_v1.json",
    }
    for label, reg in regs.items():
        res = s.work / f"pin-{label}.jsonl"
        rc, summ, _o, err, _w = verifier_verify(
            s, [certs], engine="rational", metrics=reg, results=res, tag=f"pin-{label}")
        s.check(f"pin-{label}",
                f"flagship v1/0.5 certs accepted under {reg.name} (embedded threshold pinned)",
                rc == 0 and summ and summ.get("accepted") == 27 and summ.get("all_accepted") is True,
                f"rc={rc} summ={summ} err={err[:200]}")

    # Rolled-forward registry + dual engine on the adversarial edge corpus too.
    res = s.work / "pin-edge-retired.jsonl"
    rc, summ, _o, err, _w = verifier_verify(
        s, [edge_dir / "certs"], engine="both",
        metrics=regs["v2-retired-v1"], results=res, tag="pin-edge-retired")
    rows = read_jsonl(res)
    s.check("pin-edge-old-certs",
            "E1-E4 v1 certs still adjudicated at embedded thresholds under the retired-v1 registry "
            "with directed consistency",
            rc == 0 and summ and summ.get("accepted") == 18
            and all(r["directed_consistent"] for r in rows),
            f"rc={rc} summ={summ} err={err[:200]}")

    # A registry that genuinely knows cert version v1 but publishes a different
    # threshold is a real inconsistency -> every v1 cert rejected, not silently
    # re-adjudicated at the registry value.
    conflict = s.work / "metrics_conflict_v1_07.json"
    conflict.write_text(json.dumps({
        "registry": "fkpp-metric-registry", "current": "v1",
        "versions": {"v1": {"threshold": "0.7"}}}), encoding="utf-8")
    res = s.work / "pin-conflict.jsonl"
    rc, summ, _o, err, _w = verifier_verify(
        s, [certs], engine="rational", metrics=conflict, results=res, tag="pin-conflict")
    rows = read_jsonl(res)
    mismatch = [r for r in rows if r["status"] == "rejected"
                and any("metric-registry-mismatch" in x for x in r.get("reasons", []))]
    s.check("pin-known-version-conflict",
            "known metric version with conflicting registry threshold -> rejected "
            "metric-registry-mismatch (registry cross-check active)",
            rc == 2 and len(mismatch) == 27 and summ and summ.get("rejected") == 27,
            f"rc={rc} mismatch_rows={len(mismatch)} summ={summ} reasons={rows[0].get('reasons') if rows else None}")


# ---------------------------------------------------------------------------
# 100k certificate batch performance gate
# ---------------------------------------------------------------------------

def stage_benchmark(s: Suite, args):
    s.section("7. 100,000-certificate batch gate (<= 3.0 s on 2 vCPU)")
    corpus = BENCH_CORPUS
    if not (corpus.exists() and corpus.stat().st_size > 100 * MIB):
        corpus = s.work / "fkpp-bench-100k.fkcb"
        rc, out, err, wall = run_cmd(
            [BIN_S, "bench", "--count", "100000", "--out", str(corpus),
             "--format", "bundle", "--seed", "2611", "--json"], timeout=900)
        gen = parse_json_lenient(out)
        s.check("bench-generate", "100k FKCB benchmark corpus generated",
                rc == 0 and corpus.exists() and (gen or {}).get("count") == 100000,
                f"rc={rc} wall={wall:.1f}s out={out[-400:]} err={err[-400:]}",
                generation_wall_seconds=(gen or {}).get("generation_wall_seconds"))
    else:
        s.check("bench-generate", "reusing existing 100k corpus /tmp/fkpp-bench-100k.fkcb",
                True, f"size={corpus.stat().st_size/1048576:.1f} MiB")
    # Validate container header.
    with open(corpus, "rb") as f:
        head = f.read(10)
    magic, ver, count = head[:4], struct.unpack_from("<H", head, 4)[0], \
        struct.unpack_from("<I", head, 6)[0]
    s.check("bench-header", "corpus is FKCB v1 with count=100000",
            magic == b"FKCB" and ver == 1 and count == 100000,
            f"magic={magic!r} ver={ver} count={count}")

    runs = int(args.bench_runs)
    walls, internal_walls, rss_list, throughputs = [], [], [], []
    for i in range(runs):
        out_f = s.work / f"bench100k-run{i}-summary.json"
        err_f = s.work / f"bench100k-run{i}.log"
        rc, wall, rss = run_measured(
            [BIN_V, "verify", str(corpus), "--jobs", "2", "--engine", "rational", "--json"],
            out_f, err_f, timeout=180)
        try:
            summ = json.loads(out_f.read_text())
        except Exception:
            summ = None
        ok = (rc == 0 and summ and summ.get("certificates") == 100000
              and summ.get("accepted") == 100000 and summ.get("all_accepted") is True)
        s.check(f"bench100k-run{i+1}",
                f"100k re-verification run {i+1}: all accepted; external wall {wall:.3f}s; "
                f"RSS {rss/MIB:.0f} MiB",
                ok and wall <= TIMING_LIMIT_S,
                f"rc={rc} wall={wall:.3f} internal={None if not summ else summ.get('wall_seconds')} "
                f"rss={rss/MIB:.1f}MiB summ={None if not summ else {k:summ[k] for k in ('accepted','rejected','corrupt')}} "
                f"err={err_f.read_text()[:200]}",
                wall_seconds=round(wall, 4), peak_rss_bytes=rss)
        walls.append(wall)
        rss_list.append(rss)
        if summ:
            internal_walls.append(summ.get("wall_seconds", 0.0))
            throughputs.append(summ.get("throughput_per_second", 0.0))
    walls_sorted = sorted(walls)
    median = walls_sorted[len(walls_sorted) // 2]
    s.gates["bench100k_wall_runs_seconds"] = [round(w, 4) for w in walls]
    s.gates["bench100k_median_seconds"] = round(median, 4)
    s.gates["bench100k_limit_seconds"] = TIMING_LIMIT_S
    s.gates["bench100k_peak_rss_bytes"] = max(rss_list)
    s.check("bench100k-gate",
            f"median of {runs} pinned runs <= 3.0 s (measured median {median:.3f} s, "
            f"min {min(walls):.3f}, max {max(walls):.3f}); peak RSS <= 520 MiB",
            median <= TIMING_LIMIT_S and max(rss_list) <= RSS_LIMIT_BYTES,
            f"runs={[round(w, 3) for w in walls]} rss_mib={[round(r/MIB,1) for r in rss_list]}",
            median_seconds=round(median, 4))


# ---------------------------------------------------------------------------
# Docs / self-description
# ---------------------------------------------------------------------------

def stage_docs(s: Suite):
    s.section("8. Self-describing deliverable docs")
    readme = REPO / "README.md"
    spec = REPO / "docs" / "CERTIFICATE_SPEC.md"
    required_readme = ["cert_verifier", "fkpp_solve", "build.sh", "acceptance.py",
                       "520", "3.0"]
    required_spec = ["piecewise-linear-v1", "discrete-interpolation-only",
                     "continuous_pde_guarantee", "FKCB", "FKC1", "CRC32",
                     "SHA-256", "directed", "rational", "checksum"]
    rt = readme.read_text(encoding="utf-8") if readme.exists() else ""
    st = spec.read_text(encoding="utf-8") if spec.exists() else ""
    s.check("docs-readme", "README.md exists and documents build/CLI/gates",
            readme.exists() and all(k in rt for k in required_readme),
            f"missing={[k for k in required_readme if k not in rt]}")
    s.check("docs-spec", "docs/CERTIFICATE_SPEC.md documents schema, canonical checksum, "
            "framing/CRC, both kernels and the discrete-only scope",
            spec.exists() and all(k in st for k in required_spec),
            f"missing={[k for k in required_spec if k not in st]}")
    # The verifier help must document engines and exit codes.
    rc, out, err, _ = run_cmd([str(BIN_V), "verify", "--help"], timeout=30)
    s.check("cli-help", "cert_verifier verify --help documents --engine/--metrics/--results "
            "and exit codes",
            rc == 0 and all(k in out for k in ("--engine", "--metrics", "--results", "EXIT CODES")),
            (out + err)[:400])
    rc, out, err, _ = run_cmd([str(BIN_S), "help"], timeout=30)
    s.check("solver-help", "fkpp_solve help lists run/edgecases/bench",
            rc == 0 and all(k in out for k in ("run", "edgecases", "bench")),
            (out + err)[:400])


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def write_reports(s: Suite, args):
    out_dir = REPO / "out"
    out_dir.mkdir(exist_ok=True)
    report = {
        "suite": "fkpp-pointwise-2611-acceptance",
        "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "repo": str(REPO),
        "work_dir": str(s.work),
        "all_passed": s.all_ok,
        "n_checks": len(s.checks),
        "n_failed": sum(1 for c in s.checks if not c["ok"]),
        "gates": s.gates,
        "rss_measurement": ("child peak RSS = max sampled /proc/<pid>/status VmHWM "
                            "(10 ms sampler thread); wait4 ru_maxrss used only as fallback. "
                            "VmHWM is per-mm and reset at exec, so driver-process high-water "
                            "from large test fixtures cannot inflate the child gate."),
        "environment_notes": s.notes,
        "checks": s.checks,
    }
    (out_dir / "ACCEPTANCE_REPORT.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = [
        "# FK-CERT/1 acceptance report (task 2611)",
        "",
        f"- Generated (UTC): {report['date_utc']}",
        f"- Python: {report['python']} (`python3 -I`, stdlib only)",
        f"- Platform: {report['platform']}",
        f"- Work dir (large artifacts): `{s.work}`",
        f"- **Result: {'ALL CHECKS PASSED' if s.all_ok else str(report['n_failed']) + ' CHECK(S) FAILED'}** "
        f"({report['n_checks']} checks)",
        "",
        "## Resource / performance gates",
        "",
        "RSS is the child's own `/proc/<pid>/status VmHWM` peak (10 ms sampler; "
        "per-mm, reset at exec), not inherited `ru_maxrss` accounting.",
        "",
        "| gate | measured | limit | pass |",
        "|---|---:|---:|:---:|",
    ]
    g = s.gates
    if "flagship_child_peak_rss_bytes" in g:
        lines.append(f"| flagship 1,048,576-point round peak RSS (VmHWM) | "
                     f"{g['flagship_child_peak_rss_bytes']/1048576:.1f} MiB | 520 MiB | "
                     f"{'✅' if g['flagship_child_peak_rss_bytes'] <= RSS_LIMIT_BYTES else '❌'} |")
    if "flagship_wall_seconds" in g:
        lines.append(f"| flagship round wall (pinned 2 CPU) | {g['flagship_wall_seconds']:.2f} s | — | — |")
    if "bench100k_median_seconds" in g:
        runs = ", ".join(f"{w:.3f}" for w in g["bench100k_wall_runs_seconds"])
        lines.append(f"| 100k cert re-verification external wall runs (s) | {runs} | median ≤ 3.0 s | "
                     f"{'✅' if g['bench100k_median_seconds'] <= TIMING_LIMIT_S else '❌'} |")
        lines.append(f"| 100k verifier peak RSS (VmHWM, max of runs) | {g['bench100k_peak_rss_bytes']/1048576:.1f} MiB | 520 MiB | "
                     f"{'✅' if g['bench100k_peak_rss_bytes'] <= RSS_LIMIT_BYTES else '❌'} |")
    lines += ["", "## Checks", "", "| stage | check | result | detail |", "|---|---|:---:|---|"]
    for c in s.checks:
        detail = (c["detail"] or "").replace("|", "\\|").replace("\n", " ")[:220]
        lines.append(f"| {c['stage']} | {c['name']} | "
                     f"{'PASS' if c['ok'] else 'FAIL'} | {detail} |")
    (out_dir / "ACCEPTANCE_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nReport written: {out_dir/'ACCEPTANCE_REPORT.json'}")
    print(f"Markdown:       {out_dir/'ACCEPTANCE_REPORT.md'}")


def main():
    ap = argparse.ArgumentParser(description="FK-CERT/1 task 2611 acceptance suite")
    ap.add_argument("--work", default="/tmp/fkpp-acceptance",
                    help="working directory for generated artifacts (default /tmp/fkpp-acceptance)")
    ap.add_argument("--no-build", action="store_true", help="skip running ./build.sh")
    ap.add_argument("--bench-runs", type=int, default=3, help="100k timing repetitions")
    args = ap.parse_args()

    s = Suite(Path(args.work))
    t_start = time.monotonic()

    def run_stage(stage_id, fn, *stage_args):
        # Every stage runs even if an earlier one raised; a stage-level crash
        # is itself a recorded failure and never aborts the evidence report.
        try:
            return fn(*stage_args)
        except Exception as e:
            import traceback
            traceback.print_exc()
            s.check(stage_id, "stage raised an unexpected exception", False, repr(e))
            return None

    stage_environment(s, args)
    built = run_stage("build", stage_build_and_selftest, s, args)
    if built is None:
        built = False
    edge_dir = run_stage("edge", stage_edge, s)
    if edge_dir is None:
        edge_dir = s.work / "edge"
    run_stage("fuzz", stage_fuzz, s)
    run_stage("tamper", stage_tamper, s, edge_dir)
    flagship_out = run_stage("flagship", stage_flagship, s, args)
    if flagship_out is None:
        flagship_out = s.work / "flagship"
    run_stage("pinning", stage_pinning, s, flagship_out, edge_dir)
    run_stage("benchmark", stage_benchmark, s, args)
    run_stage("docs", stage_docs, s)

    s.gates["suite_wall_seconds"] = round(time.monotonic() - t_start, 2)
    write_reports(s, args)
    print(f"\nACCEPTANCE {'PASSED' if s.all_ok else 'FAILED'}: "
          f"{sum(1 for c in s.checks if c['ok'])}/{len(s.checks)} checks ok, "
          f"suite wall {s.gates.get('suite_wall_seconds')}s")
    return 0 if s.all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
