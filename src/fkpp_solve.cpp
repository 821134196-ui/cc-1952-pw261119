// fkpp_solve — Fisher-KPP 2D solver, certificate issuer and benchmark
// corpus generator for the FK-CERT/1 crossing-certificate contract.
//
// Subcommands:
//   selftest                         arithmetic / crossing / cert self-tests
//   run --config C --out D [opts]    solve 1024^2 Fisher-KPP, extract probe
//                                    lines, issue certificates and write the
//                                    discretization / rounding records + report
//   edgecases --out D                emit the four mandatory adversarial
//                                    fixtures (plateau, one-step graze x2,
//                                    coincident duplicate lines, -0.0 boundary)
//   bench --count N --out P ...      generate N deterministic valid certs for
//                                    the 100k-certificate verification gate
//   help
//
// Every certificate proves only the declared piecewise-linear interpolation
// of its encoded decimal samples. Nothing here is a guarantee for the
// continuous PDE solution.
#include "fkpp/issuer.hpp"
#include "fkpp/fkpp_sim.hpp"
#include "fkpp/selftest.hpp"
#include "fkpp/solver_selftest.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <ctime>
#include <iostream>
#include <iomanip>
#include <fstream>
#include <numeric>
#include <sstream>
#include <vector>
#include <string>
#include <cstdio>
#include <cstdlib>
#include <cmath>

using namespace fkpp;

namespace {

struct RunArgs {
    std::string config;
    std::string out = "out/flagship";
    int stepsOverride = -1;
    unsigned jobs = 0;
    bool shadow = true;
    bool refine = true;
    bool shadowCli = false; // --no-shadow was passed explicitly
    bool refineCli = false; // --no-refine was passed explicitly
    bool asJson = false;
};

void printHelp() {
    std::cout <<
        "fkpp_solve — Fisher-KPP 2D solver + FK-CERT/1 issuer\n\n"
        "USAGE\n"
        "  fkpp_solve selftest\n"
        "  fkpp_solve run --config <config.json> --out <dir> [options]\n"
        "  fkpp_solve edgecases --out <dir> [--jobs N] [--json]\n"
        "  fkpp_solve bench --count N --out <path> [--format bundle|jsonl|dir]\n"
        "                  [--samples K] [--seed S] [--json]\n"
        "  fkpp_solve help\n\n"
        "RUN OPTIONS\n"
        "  --config F        JSON run configuration (grid/PDE/initial/probes)\n"
        "  --out DIR         output directory (default out/flagship)\n"
        "  --steps N         override configured step count\n"
        "  --jobs N          worker threads (default: cgroup/CPU detection)\n"
        "  --no-shadow       skip the long-double rounding shadow record\n"
        "  --no-refine       skip the coarse-grid discretization record\n"
        "  --json            print an aggregate JSON result to stdout\n\n"
        "The standalone verifier is the companion binary `cert_verifier`.\n";
}

std::string isoNowUtc() {
    std::time_t t = std::time(nullptr);
    std::tm tmv{};
#if defined(_POSIX_VERSION)
    gmtime_r(&t, &tmv);
#else
    std::tm* g = std::gmtime(&t);
    if (g) tmv = *g;
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tmv);
    return std::string(buf);
}

const Json* jFind(const Json& o, const char* k) { return o.find(k); }
double cfgNum(const Json& o, const char* k, double def) {
    const Json* p = o.find(k);
    return (p && p->isNum()) ? p->num : def;
}
long long cfgInt(const Json& o, const char* k, long long def) {
    const Json* p = o.find(k);
    return (p && p->isNum()) ? (long long)p->num : def;
}
std::string cfgStr(const Json& o, const char* k, const std::string& def) {
    const Json* p = o.find(k);
    return (p && p->isStr()) ? p->str : def;
}
bool cfgBool(const Json& o, const char* k, bool def) {
    const Json* p = o.find(k);
    return (p && p->isBool()) ? p->b : def;
}

std::string fixedDecimal(double x, int digits) {
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%.*f", digits, x);
    return std::string(buf);
}

// ---------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------

int cmdRun(const RunArgs& a) {
    if (a.config.empty()) throw std::runtime_error("run requires --config");
    Json cfg = jsonParse(readFile(a.config));

    FkppParams p;
    if (const Json* g = jFind(cfg, "grid"); g && g->isObj()) {
        p.nx = (int)cfgInt(*g, "nx", p.nx);
        p.ny = (int)cfgInt(*g, "ny", p.ny);
        p.hx = cfgNum(*g, "hx", p.hx);
        p.hy = cfgNum(*g, "hy", p.hy);
    }
    if (const Json* q = jFind(cfg, "pde"); q && q->isObj()) {
        p.D = cfgNum(*q, "D", p.D);
        p.r = cfgNum(*q, "r", p.r);
        p.cflSafety = cfgNum(*q, "cfl_safety", p.cflSafety);
        p.steps = (int)cfgInt(*q, "steps", p.steps);
    }
    if (a.stepsOverride >= 0) p.steps = a.stepsOverride;
    if (p.nx <= 1 || p.ny <= 1 || p.steps <= 0)
        throw std::runtime_error("bad grid/step configuration");

    PoolInit init;
    if (const Json* ini = jFind(cfg, "initial"); ini && ini->isObj()) {
        init.cx = cfgNum(*ini, "cx", init.cx);
        init.cy = cfgNum(*ini, "cy", init.cy);
        init.radius = cfgNum(*ini, "radius", init.radius);
        init.width = cfgNum(*ini, "width", init.width);
        init.amplitude = cfgNum(*ini, "amplitude", init.amplitude);
        init.background = cfgNum(*ini, "background", init.background);
    }
    std::string metricName = "pool-concentration", metricVersion = "v1", threshold = "0.5";
    if (const Json* m = jFind(cfg, "metric"); m && m->isObj()) {
        metricName = cfgStr(*m, "name", metricName);
        metricVersion = cfgStr(*m, "version", metricVersion);
        threshold = cfgStr(*m, "threshold", threshold);
        ratFromDecimal(threshold); // validate
    }
    // Config supplies defaults for the optional records; explicit CLI flags
    // (--no-shadow / --no-refine) always win.
    bool wantShadow = true;
    bool wantRefine = true;
    if (const Json* rec = jFind(cfg, "records"); rec && rec->isObj()) {
        if (rec->find("rounding_shadow")) wantShadow = cfgBool(*rec, "rounding_shadow", true);
        std::string ref = cfgStr(*rec, "refinement", "coarse-half");
        if (ref == "none" || ref == "false" || !cfgBool(*rec, "enabled", true)) wantRefine = false;
    }
    if (a.shadowCli) wantShadow = a.shadow;
    if (a.refineCli) wantRefine = a.refine;

    struct ProbeSpec { std::string id, kind; int index; };
    std::vector<ProbeSpec> probes;
    const Json* pj = cfg.find("probes");
    if (!pj || !pj->isArr() || pj->arr.empty())
        throw std::runtime_error("config must list at least one probe");
    for (const Json& pr : pj->arr) {
        if (!pr.isObj()) continue;
        ProbeSpec ps;
        ps.id = cfgStr(pr, "id", "probe-" + std::to_string(probes.size() + 1));
        ps.kind = cfgStr(pr, "kind", "horizontal");
        if (ps.kind == "horizontal") ps.index = (int)cfgInt(pr, "row", cfgInt(pr, "at", 0));
        else if (ps.kind == "vertical") ps.index = (int)cfgInt(pr, "col", cfgInt(pr, "at", 0));
        else throw std::runtime_error("unsupported probe kind: " + ps.kind);
        if (ps.index < 0 || ps.index >= (ps.kind == "horizontal" ? p.ny : p.nx))
            throw std::runtime_error("probe index out of range for " + ps.id);
        probes.push_back(ps);
    }

    const std::string runId = cfgStr(cfg, "run_id", "fkpp-run");
    fs::path outDir(a.out);
    fs::path certDir = outDir / "certs";
    fs::path recDir = outDir / "records";
    fs::create_directories(certDir);
    fs::create_directories(recDir);

    unsigned jobs = detectJobs(a.jobs);
    std::cout << "[run] " << runId << " grid=" << p.nx << "x" << p.ny
              << " points=" << (size_t)p.nx * p.ny
              << " D=" << p.D << " r=" << p.r << " h=" << p.hx << "/" << p.hy
              << " dt=" << std::setprecision(6) << p.dt() << " steps=" << p.steps
              << " T=" << p.finalTime() << " jobs=" << jobs << "\n";

    ThreadPool pool(jobs);
    uint64_t phaseFineNs = 0, phaseShadowNs = 0, phaseCoarseNs = 0, issueNs = 0;

    // ---- Production double run -------------------------------------------
    FkppField<double> fine(p);
    fine.initializePool(init);
    std::cout << "[run] production double integration ...\n";
    phaseFineNs = fine.run(jobs, pool, true, 256);
    std::cout << "[run] double run done in " << std::fixed << std::setprecision(3)
              << phaseFineNs / 1e9 << " s; peak RSS "
              << std::setprecision(1) << peakRssBytes() / 1048576.0 << " MiB\n";

    // ---- Extract probes and issue certificates ---------------------------
    uint64_t issue0 = nowNanos();
    std::vector<Cert> certs;
    struct ProbeResult {
        ProbeSpec spec;
        CrossingResult cr;
        std::string certFile;
    };
    std::vector<ProbeResult> results;
    results.reserve(probes.size());

    for (size_t pi = 0; pi < probes.size(); ++pi) {
        const ProbeSpec& ps = probes[pi];
        std::vector<std::string> xs, vs;
        xs.reserve(ps.kind == "horizontal" ? p.nx : p.ny);
        vs.reserve(xs.size());
        if (ps.kind == "horizontal") {
            int j = ps.index;
            for (int i = 0; i < p.nx; ++i) xs.push_back(std::to_string((int)std::lround(i * p.hx)));
            vs = fine.rowValueTokens(j, [](double v) { return formatDoubleToken(v); });
        } else {
            int i = ps.index;
            for (int j = 0; j < p.ny; ++j) xs.push_back(std::to_string((int)std::lround(j * p.hy)));
            vs = fine.colValueTokens(i, [](double v) { return formatDoubleToken(v); });
        }
        IssueRequest req;
        req.certId = runId + "-" + ps.id;
        req.probeId = ps.id;
        req.coords = std::move(xs);
        req.values = std::move(vs);
        req.threshold = threshold;
        req.metricName = metricName;
        req.metricVersion = metricVersion;
        req.coordUnit = "grid-cell";
        CrossingResult cr;
        Cert c = issueProbeCert(req, &cr);
        certs.push_back(std::move(c));
        results.push_back({ps, cr, ""});
        std::cout << "[issue] " << ps.id << " (" << ps.kind << " idx=" << ps.index
                  << ") components=" << cr.components.size() << "\n";
        for (const auto& cc : cr.components)
            std::cout << "          - " << kindName(cc.kind) << " ["
                      << cc.loDecimal << ", " << cc.hiDecimal << "]\n";
    }
    std::vector<std::string> docs = writeCertSet(certDir, certs);
    for (size_t i = 0; i < certs.size(); ++i)
        results[i].certFile = (certDir / (safeFileId(certs[i].probeId) + ".fkcert.json")).string();
    issueNs = nowNanos() - issue0;

    // ---- In-process end-to-end self-verification of emitted docs ---------
    uint64_t selfAccepted = 0, selfRejected = 0;
    Json selfCheck = Json::object();
    Json scArr = Json::array();
    for (size_t i = 0; i < docs.size(); ++i) {
        Cert parsed; std::string err;
        bool okParse = parseCertDocument(docs[i], results[i].certFile, parsed, err);
        Verdict v;
        if (okParse) v = adjudicate(parsed, nullptr, "rational", false);
        else { v.status = CertStatus::Corrupt; v.reasons.push_back(err); }
        if (v.status == CertStatus::Accepted) ++selfAccepted; else ++selfRejected;
        Json o = Json::object();
        o.set("probe_id", certs[i].probeId);
        o.set("status", std::string(statusName(v.status)));
        if (!v.reasons.empty()) o.set("reason", v.reasons[0]);
        scArr.push_back(std::move(o));
    }
    selfCheck.set("engine", "rational");
    selfCheck.set("accepted", (int64_t)selfAccepted);
    selfCheck.set("rejected", (int64_t)selfRejected);
    selfCheck.set("verdicts", std::move(scArr));
    writeFile(recDir / "issuance_selfcheck.json", jsonDump(selfCheck, 0) + "\n");
    if (selfRejected != 0) {
        std::cerr << "[run] internal self-verification failed for " << selfRejected
                  << " certificate(s)\n";
        return 1;
    }

    // ---- Rounding error record: paired long-double shadow ----------------
    Json roundRec = Json::object();
    roundRec.set("record", "rounding-error");
    roundRec.set("generated_utc", isoNowUtc());
    roundRec.set("scope", "numerical-rounding-diagnostic-for-this-solver-run-only");
    roundRec.set("continuous_pde_guarantee", false);
    Json rmethod = Json::object();
    rmethod.set("method", "paired integration of the identical explicit scheme in IEEE-754 double "
                          "(53-bit mantissa) and long double (80-bit extended, 64-bit mantissa); "
                          "same grid, coefficients, dt, step count and initial condition; "
                          "plus directed-rounding interval recomputation of the emitted PL enclosures.");
    rmethod.set("encoding", "probe samples are encoded as %.17g decimal tokens (round-trip double spelling)");
    roundRec.set("method", std::move(rmethod));

    if (wantShadow) {
        std::cout << "[run] long-double rounding shadow ...\n";
        FkppField<long double> shadow(p);
        shadow.initializePool(init);
        phaseShadowNs = shadow.run(jobs, pool, false);

        double globalMax = 0.0;
        long double sumSq = 0;
        size_t nPts = (size_t)p.nx * p.ny;
        for (size_t k = 0; k < nPts; ++k) {
            long double d = std::fabs((long double)fine.u[k] - shadow.u[k]);
            double dd = (double)d;
            if (dd > globalMax) globalMax = dd;
            sumSq += d * d;
        }
        double globalRms = (double)std::sqrt(sumSq / (long double)nPts);

        Json perProbe = Json::array();
        double worstDirectedMargin = 0.0;
        size_t directedMismatches = 0, directedChecked = 0;
        for (size_t pi = 0; pi < probes.size(); ++pi) {
            const ProbeSpec& ps = probes[pi];
            double pmax = 0, psum = 0; size_t cnt = 0;
            if (ps.kind == "horizontal") {
                int j = ps.index;
                for (int i = 0; i < p.nx; ++i) {
                    long double d = std::fabs((long double)fine.u[fine.idx(i, j)] -
                                               shadow.u[shadow.idx(i, j)]);
                    double dd = (double)d; pmax = std::max(pmax, dd); psum += dd; ++cnt;
                }
            } else {
                int i = ps.index;
                for (int j = 0; j < p.ny; ++j) {
                    long double d = std::fabs((long double)fine.u[fine.idx(i, j)] -
                                               shadow.u[shadow.idx(i, j)]);
                    double dd = (double)d; pmax = std::max(pmax, dd); psum += dd; ++cnt;
                }
            }
            Json po = Json::object();
            po.set("probe_id", ps.id);
            po.set("double_vs_longdouble_max_abs", Json(pmax));
            po.set("double_vs_longdouble_mean_abs", Json(psum / (double)cnt));

            // Independent directed-rounding recomputation of the emitted
            // discrete enclosures for this probe. The consistency test uses
            // the raw long-double boxes against a p=40 exact-Rat outward
            // refinement parsed with directed rounding and one-ulp widening
            // (sound outward containment). The p=40 grid is far sub-long-double
            // ulp at all probe magnitudes, so an 18-digit claim grid cannot
            // dominate the comparison; lossy %.17Lg string rendering is never
            // used for the decision.
            try {
                CrossingResult dr = DirectedEngine::recompute(certs[pi].coords,
                                                               certs[pi].values,
                                                               certs[pi].threshold);
                Json dc = Json::array();
                bool consistent = (dr.components.size() == results[pi].cr.components.size());
                if (!consistent) ++directedMismatches;
                for (size_t k = 0; k < results[pi].cr.components.size() &&
                                    k < dr.components.size(); ++k) {
                    const auto& ec = results[pi].cr.components[k];
                    const auto& drc = dr.components[k];
                    directed_detail::RatRefBounds rb =
                        directed_detail::directedRatRefBounds(ec.left, ec.right);
                    bool contains = drc.hasDirBox && drc.dirLo <= rb.lo && drc.dirHi >= rb.hi;
                    // Outward slack of the raw directed box beyond the tight
                    // directed float bracket of the p=40 rational endpoints;
                    // both are >= 0 for a sound directed enclosure.
                    double slackLo = drc.hasDirBox ? (double)(rb.lo - drc.dirLo) : 0.0;
                    double slackHi = drc.hasDirBox ? (double)(drc.dirHi - rb.hi) : 0.0;
                    worstDirectedMargin = std::max(worstDirectedMargin,
                                                   std::max(slackLo, slackHi));
                    if (!contains) {
                        consistent = false;
                        ++directedMismatches;
                    }
                    ++directedChecked;
                    Json co = Json::object();
                    co.set("kind", kindName(ec.kind));
                    co.set("rational_lo", ec.loDecimal);
                    co.set("rational_hi", ec.hiDecimal);
                    co.set("directed_lo", drc.loDecimal);
                    co.set("directed_hi", drc.hiDecimal);
                    co.set("cross_reference_precision", (int64_t)directed_detail::kCrossRefPrecision);
                    co.set("cross_reference_lo", rb.loToken);
                    co.set("cross_reference_hi", rb.hiToken);
                    co.set("directed_contains_exact", contains);
                    co.set("lower_outward_slack", Json(slackLo));
                    co.set("upper_outward_slack", Json(slackHi));
                    dc.push_back(std::move(co));
                }
                po.set("directed_crosscheck", std::move(dc));
                po.set("directed_consistent", consistent);
            } catch (const std::exception& e) {
                po.set("directed_error", e.what());
                po.set("directed_consistent", false);
                ++directedMismatches;
            }
            perProbe.push_back(std::move(po));
        }
        roundRec.set("shadow_wall_seconds", phaseShadowNs / 1e9);
        roundRec.set("global_double_vs_longdouble_max_abs", Json(globalMax));
        roundRec.set("global_double_vs_longdouble_rms", Json(globalRms));
        roundRec.set("directed_components_checked", (int64_t)directedChecked);
        roundRec.set("directed_mismatches", (int64_t)directedMismatches);
        roundRec.set("worst_directed_outward_slack_abs", Json(worstDirectedMargin));
        roundRec.set("directed_comparison", "raw long-double directed box vs directed-parsed "
                                           "one-ulp-widened p=40 exact-Rat outward refinement; "
                                           "containment is sound");
        roundRec.set("per_probe", std::move(perProbe));
        roundRec.set("interpretation", "Small differences here quantify floating-point rounding "
                                       "between two precisions for the SAME discrete scheme; they are "
                                       "not a bound on the PDE discretization or on the continuous solution.");
        writeFile(recDir / "rounding_error.json", jsonDump(roundRec, 0) + "\n");
        std::cout << "[run] rounding record: global max|double-ld|="
                  << std::scientific << std::setprecision(3) << globalMax
                  << " rms=" << std::setprecision(3) << globalRms
                  << " directed mismatches=" << directedMismatches
                  << " (checked " << directedChecked << " components)\n";
        std::cout << std::defaultfloat << std::setprecision(6);
    } else {
        roundRec.set("skipped", true);
        roundRec.set("reason", "--no-shadow / config disabled");
        writeFile(recDir / "rounding_error.json", jsonDump(roundRec, 0) + "\n");
    }

    // ---- Discretization error record: nested coarse grid -----------------
    Json discRec = Json::object();
    discRec.set("record", "grid-discretization-error");
    discRec.set("generated_utc", isoNowUtc());
    discRec.set("scope", "grid-convergence diagnostic for this solver round only");
    discRec.set("continuous_pde_guarantee", false);
    Json dmethod = Json::object();
    dmethod.set("method", "nested-grid refinement comparison: flagship N=nx*ny with spacing h vs "
                          "coarse (nx/2)*(ny/2) with spacing 2h, same D/r and the same CFL safety "
                          "factor (dt scales as h^2); fields compared at shared nested nodes; "
                          "crossing positions recomputed independently on both grids with the exact "
                          "rational PL engine. Richardson-style fine-error estimate assumes the "
                          "second-order spatial truncation of the 5-point Laplacian (factor 1/(2^2-1)).");
    dmethod.set("note", "The estimate is a diagnostic, not a rigorous error bound; forward Euler "
                        "is first order in time and steep fronts reduce asymptotic convergence. "
                        "Certificates themselves guarantee only the encoded piecewise-linear "
                        "interpolation, never the continuous Fisher-KPP solution.");
    discRec.set("method", std::move(dmethod));

    if (wantRefine && p.nx % 2 == 0 && p.ny % 2 == 0) {
        FkppParams cp = p;
        cp.nx = p.nx / 2;
        cp.ny = p.ny / 2;
        cp.hx = p.hx * 2.0;
        cp.hy = p.hy * 2.0;
        cp.steps = std::max(1, (int)std::llround(p.finalTime() / cp.dt()));
        std::cout << "[run] coarse refinement grid " << cp.nx << "x" << cp.ny
                  << " h=" << cp.hx << " dt=" << cp.dt() << " steps=" << cp.steps << "\n";
        FkppField<double> coarse(cp);
        coarse.initializePool(init);
        phaseCoarseNs = coarse.run(jobs, pool, false);

        discRec.set("fine_grid", Json((int64_t)p.nx * (int64_t)p.ny));
        discRec.set("coarse_grid", Json((int64_t)cp.nx * (int64_t)cp.ny));
        discRec.set("fine_h", Json(p.hx));
        discRec.set("coarse_h", Json(cp.hx));
        discRec.set("fine_dt", Json(p.dt()));
        discRec.set("coarse_dt", Json(cp.dt()));
        discRec.set("fine_steps", (int64_t)p.steps);
        discRec.set("coarse_steps", (int64_t)cp.steps);
        discRec.set("fine_final_time", Json(p.finalTime()));
        discRec.set("coarse_final_time", Json(cp.finalTime()));
        discRec.set("coarse_wall_seconds", phaseCoarseNs / 1e9);

        Json perProbe = Json::array();
        double aggMax = 0, aggRms = 0; size_t aggCnt = 0;
        for (size_t pi = 0; pi < probes.size(); ++pi) {
            const ProbeSpec& ps = probes[pi];
            Json po = Json::object();
            po.set("probe_id", ps.id);
            bool nested = false;
            double pmax = 0, psq = 0; size_t cnt = 0;
            if (ps.kind == "horizontal" && ps.index % 2 == 0 && ps.index / 2 < cp.ny) {
                int jf = ps.index, jc = jf / 2;
                nested = true;
                for (int ic = 0; ic < cp.nx; ++ic) {
                    int i_f = ic * 2;
                    if (i_f >= p.nx) break;
                    double df = fine.u[fine.idx(i_f, jf)];
                    double dc = coarse.u[coarse.idx(ic, jc)];
                    double d = std::fabs(df - dc);
                    pmax = std::max(pmax, d); psq += d * d; ++cnt;
                }
            } else if (ps.kind == "vertical" && ps.index % 2 == 0 && ps.index / 2 < cp.nx) {
                int i_f = ps.index, i_c = i_f / 2;
                nested = true;
                for (int jc = 0; jc < cp.ny; ++jc) {
                    int j_f = jc * 2;
                    if (j_f >= p.ny) break;
                    double df = fine.u[fine.idx(i_f, j_f)];
                    double dc = coarse.u[coarse.idx(i_c, jc)];
                    double d = std::fabs(df - dc);
                    pmax = std::max(pmax, d); psq += d * d; ++cnt;
                }
            }
            po.set("nested_shared_nodes", nested);
            if (nested && cnt > 0) {
                double prms = std::sqrt(psq / (double)cnt);
                po.set("shared_nodes", (int64_t)cnt);
                po.set("max_abs_diff_fine_vs_coarse", Json(pmax));
                po.set("rms_diff_fine_vs_coarse", Json(prms));
                po.set("richardson_fine_max_error_estimate_p2", Json(pmax / 3.0));
                po.set("richardson_fine_rms_error_estimate_p2", Json(prms / 3.0));
                aggMax = std::max(aggMax, pmax);
                aggRms += psq; aggCnt += cnt;

                // Crossing-position shift between grids (exact rational PL).
                try {
                    std::vector<std::string> cx, cv;
                    if (ps.kind == "horizontal") {
                        int jc = ps.index / 2;
                        for (int ic = 0; ic < cp.nx; ++ic) {
                            cx.push_back(std::to_string((int)std::lround(ic * cp.hx)));
                            cv.push_back(formatDoubleToken(coarse.u[coarse.idx(ic, jc)]));
                        }
                    } else {
                        int ic = ps.index / 2;
                        for (int jc = 0; jc < cp.ny; ++jc) {
                            cx.push_back(std::to_string((int)std::lround(jc * cp.hy)));
                            cv.push_back(formatDoubleToken(coarse.u[coarse.idx(ic, jc)]));
                        }
                    }
                    CrossingResult cc = RationalEngine::recompute(cx, cv, threshold);
                    Json shifts = Json::array();
                    size_t npair = std::min(cc.components.size(), results[pi].cr.components.size());
                    for (size_t k = 0; k < npair; ++k) {
                        const auto& fc = results[pi].cr.components[k];
                        const auto& kc = cc.components[k];
                        Json so = Json::object();
                        so.set("fine_kind", kindName(fc.kind));
                        so.set("coarse_kind", kindName(kc.kind));
                        so.set("fine_center", Json(
                            ratToOutwardDecimal((fc.left + fc.right) / Rat(2), 18, false)));
                        so.set("coarse_center", Json(
                            ratToOutwardDecimal((kc.left + kc.right) / Rat(2), 18, false)));
                        // Numeric center shift from the outward decimal strings.
                        long double fcl = std::strtold(fc.loDecimal.c_str(), nullptr);
                        long double fch = std::strtold(fc.hiDecimal.c_str(), nullptr);
                        long double kcl = std::strtold(kc.loDecimal.c_str(), nullptr);
                        long double kch = std::strtold(kc.hiDecimal.c_str(), nullptr);
                        double fcMid = (double)((fcl + fch) / 2);
                        double kcMid = (double)((kcl + kch) / 2);
                        so.set("center_shift_coordinate_units", Json(std::fabs(fcMid - kcMid)));
                        shifts.push_back(std::move(so));
                    }
                    po.set("crossing_shifts", std::move(shifts));
                    po.set("coarse_component_count", (int64_t)cc.components.size());
                } catch (const std::exception& e) {
                    po.set("crossing_shift_error", e.what());
                }
            }
            perProbe.push_back(std::move(po));
        }
        discRec.set("aggregate_max_abs_diff", Json(aggMax));
        discRec.set("aggregate_rms_diff", Json(aggCnt ? std::sqrt(aggRms / (double)aggCnt) : 0.0));
        discRec.set("aggregate_richardson_max_estimate", Json(aggMax / 3.0));
        discRec.set("per_probe", std::move(perProbe));
        writeFile(recDir / "discretization_error.json", jsonDump(discRec, 0) + "\n");
        std::cout << "[run] discretization record: aggregate max|fine-coarse|=" << aggMax
                  << " Richardson p=2 fine estimate ~" << aggMax / 3.0 << "\n";
    } else {
        discRec.set("skipped", true);
        discRec.set("reason", wantRefine ? "grid dimensions odd" : "--no-refine / config disabled");
        writeFile(recDir / "discretization_error.json", jsonDump(discRec, 0) + "\n");
    }

    // ---- report.json ------------------------------------------------------
    uint64_t peakRss = peakRssBytes();
    Json report = Json::object();
    report.set("tool", "fkpp_solve");
    report.set("command", "run");
    report.set("run_id", runId);
    report.set("generated_utc", isoNowUtc());
    report.set("config_path", a.config);
    Json gridJ = Json::object();
    gridJ.set("nx", (int64_t)p.nx); gridJ.set("ny", (int64_t)p.ny);
    gridJ.set("grid_points", (int64_t)p.nx * (int64_t)p.ny);
    gridJ.set("hx", Json(p.hx)); gridJ.set("hy", Json(p.hy));
    report.set("grid", std::move(gridJ));
    Json pdeJ = Json::object();
    pdeJ.set("equation", "u_t = D*(u_xx+u_yy) + r*u*(1-u)");
    pdeJ.set("scheme", "explicit five-point finite difference + forward Euler");
    pdeJ.set("boundary", "zero-flux Neumann");
    pdeJ.set("D", Json(p.D)); pdeJ.set("r", Json(p.r));
    pdeJ.set("cfl_safety", Json(p.cflSafety));
    pdeJ.set("stability_dt_limit", Json(p.stabilityDt()));
    pdeJ.set("dt", Json(p.dt()));
    pdeJ.set("steps", (int64_t)p.steps);
    pdeJ.set("final_time", Json(p.finalTime()));
    report.set("pde", std::move(pdeJ));
    Json initJ = Json::object();
    initJ.set("kind", "smooth-radial-pool");
    initJ.set("cx", Json(init.cx)); initJ.set("cy", Json(init.cy));
    initJ.set("radius", Json(init.radius)); initJ.set("width", Json(init.width));
    initJ.set("amplitude", Json(init.amplitude)); initJ.set("background", Json(init.background));
    report.set("initial_condition", std::move(initJ));
    Json metricJ = Json::object();
    metricJ.set("name", metricName); metricJ.set("version", metricVersion);
    metricJ.set("threshold", threshold);
    metricJ.set("adjudication", "certificate-embedded-threshold-pinned");
    report.set("metric", std::move(metricJ));
    report.set("jobs", (int64_t)jobs);
    Json wallJ = Json::object();
    wallJ.set("double_integration_seconds", phaseFineNs / 1e9);
    wallJ.set("rounding_shadow_seconds", phaseShadowNs / 1e9);
    wallJ.set("coarse_refinement_seconds", phaseCoarseNs / 1e9);
    wallJ.set("issuance_seconds", issueNs / 1e9);
    report.set("wall_seconds", std::move(wallJ));
    Json rssJ = Json::object();
    rssJ.set("peak_rss_bytes", (int64_t)peakRss);
    rssJ.set("peak_rss_mib", Json(peakRss / 1048576.0));
    rssJ.set("current_rss_bytes", (int64_t)currentRssBytes());
    rssJ.set("limit_mib", 520);
    rssJ.set("within_520_mib", peakRss < 520ULL * 1024 * 1024);
    report.set("resources", std::move(rssJ));
    report.set("self_verification", selfCheck);

    Json prArr = Json::array();
    for (size_t i = 0; i < results.size(); ++i) {
        const ProbeResult& rr = results[i];
        Json po = Json::object();
        po.set("probe_id", rr.spec.id);
        po.set("kind", rr.spec.kind);
        po.set("line_index", (int64_t)rr.spec.index);
        po.set("sample_count", (int64_t)(rr.spec.kind == "horizontal" ? p.nx : p.ny));
        po.set("certificate", rr.certFile);
        Json comps = Json::array();
        for (const auto& c : rr.cr.components) {
            Json co = Json::object();
            co.set("kind", kindName(c.kind));
            co.set("lo", c.loDecimal);
            co.set("hi", c.hiDecimal);
            co.set("first_sample_index", (int64_t)c.firstIndex);
            co.set("last_sample_index", (int64_t)c.lastIndex);
            comps.push_back(std::move(co));
        }
        po.set("crossings", std::move(comps));
        po.set("crossing_count", (int64_t)rr.cr.components.size());
        prArr.push_back(std::move(po));
    }
    report.set("probes", std::move(prArr));
    Json filesJ = Json::object();
    filesJ.set("cert_dir", certDir.string());
    filesJ.set("bundle", (certDir / "certs.fkcb").string());
    filesJ.set("jsonl", (certDir / "certificates.jsonl").string());
    filesJ.set("discretization_record", (recDir / "discretization_error.json").string());
    filesJ.set("rounding_record", (recDir / "rounding_error.json").string());
    filesJ.set("issuance_selfcheck", (recDir / "issuance_selfcheck.json").string());
    report.set("outputs", std::move(filesJ));
    report.set("claim_scope", "discrete-piecewise-linear-interpolation-only; "
                              "NOT a guarantee for the continuous Fisher-KPP PDE solution");
    writeFile(outDir / "report.json", jsonDump(report, 0) + "\n");

    std::cout << "[run] wrote report -> " << (outDir / "report.json").string() << "\n";
    std::cout << "[run] peak RSS=" << std::fixed << std::setprecision(1)
              << peakRss / 1048576.0 << " MiB (gate 520 MiB) -> "
              << (peakRss < 520ULL * 1024 * 1024 ? "PASS" : "FAIL") << "\n";

    if (a.asJson) {
        Json out = Json::object();
        out.set("tool", "fkpp_solve");
        out.set("command", "run");
        out.set("out_dir", a.out);
        out.set("run_id", runId);
        out.set("grid_points", (int64_t)p.nx * (int64_t)p.ny);
        out.set("probes", (int64_t)certs.size());
        out.set("components", (int64_t)std::accumulate(
            results.begin(), results.end(), 0LL,
            [](long long s, const ProbeResult& r) { return s + (long long)r.cr.components.size(); }));
        out.set("self_accepted", (int64_t)selfAccepted);
        out.set("self_rejected", (int64_t)selfRejected);
        out.set("wall_seconds", Json((phaseFineNs + phaseShadowNs + phaseCoarseNs + issueNs) / 1e9));
        out.set("peak_rss_bytes", (int64_t)peakRss);
        out.set("within_520_mib", peakRss < 520ULL * 1024 * 1024);
        std::cout << jsonDump(out, 0) << "\n";
    }
    return (peakRss < 520ULL * 1024 * 1024 && selfRejected == 0) ? 0 : 3;
}

// ---------------------------------------------------------------------------
// edgecases
// ---------------------------------------------------------------------------

int cmdEdgecases(const std::string& outDir, unsigned jobs, bool asJson) {
    (void)jobs; // edge fixtures are tiny; issuance is single-threaded
    fs::path dir(outDir);
    fs::path certDir = dir / "certs";
    fs::create_directories(certDir);

    struct Fixture {
        std::string id;
        std::string expectedKind;
        std::string expectedLo;
        std::string expectedHi;
    };
    std::vector<Cert> certs;
    std::vector<Fixture> fixtures;

    auto addFixture = [&](const std::string& certId, const std::string& probeId,
                          std::vector<std::string> xs, std::vector<std::string> vs,
                          const std::string& theta, const std::string& kind,
                          const std::string& elo, const std::string& ehi) {
        IssueRequest req;
        req.certId = certId; req.probeId = probeId;
        req.coords = std::move(xs); req.values = std::move(vs);
        req.threshold = theta; req.metricName = "edge-fixture";
        req.metricVersion = "v1"; req.coordUnit = "unit-interval";
        CrossingResult cr;
        Cert c = issueProbeCert(req, &cr);
        certs.push_back(std::move(c));
        fixtures.push_back({probeId, kind, elo, ehi});
        return cr;
    };

    // E1: one contiguous whole segment/sample run exactly at theta (plateau).
    {
        std::vector<std::string> x = {"0","0.1","0.2","0.3","0.4","0.5","0.6","0.7","0.8","0.9","1"};
        std::vector<std::string> v = {"0.1","0.2","0.4","0.5","0.5","0.5","0.5","0.4","0.3","0.2","0.1"};
        auto cr = addFixture("EDGE-E1-PLATEAU", "E1-plateau", std::move(x), std::move(v),
                             "0.5", "threshold-plateau", "0.300000000000000000",
                             "0.600000000000000000");
        if (cr.components.size() != 1 || cr.components[0].kind != ComponentKind::Plateau)
            throw std::runtime_error("E1 fixture topology wrong");
    }
    // E2a: one-step graze with a tiny overshoot at a single node -> two roots.
    {
        std::vector<std::string> x = {"0","0.125","0.25","0.375","0.5","0.625","0.75","0.875","1"};
        std::vector<std::string> v = {"0.1","0.2","0.4","0.499999999999","0.500000000001",
                                      "0.499999999999","0.4","0.2","0.1"};
        auto cr = addFixture("EDGE-E2A-GRAZE-OVERSHOOT", "E2a-graze-overshoot",
                             std::move(x), std::move(v), "0.5", "interior-crossing",
                             "0.437500000000000000", "0.562500000000000000");
        if (cr.components.size() != 2) throw std::runtime_error("E2a fixture topology wrong");
    }
    // E2b: exact single-node touch (one step graze, zero-width).
    {
        std::vector<std::string> x = {"0","0.25","0.5","0.75","1"};
        std::vector<std::string> v = {"0.1","0.4","0.5","0.4","0.1"};
        auto cr = addFixture("EDGE-E2B-NODE-TOUCH", "E2b-node-touch", std::move(x), std::move(v),
                             "0.5", "node-touch", "0.500000000000000000",
                             "0.500000000000000000");
        if (cr.components.size() != 1 || cr.components[0].kind != ComponentKind::NodeTouch)
            throw std::runtime_error("E2b fixture topology wrong");
    }
    // E3: two ADJACENT probe lines with byte-identical geometry and data
    // (coincident duplicate lines), issued as two distinct certificates.
    {
        std::vector<std::string> x = {"0","1","2","3","4","5","6","7","8"};
        std::vector<std::string> v = {"0.0","0.1","0.2","0.4","0.5","0.6","0.8","0.9","1.0"};
        auto crA = addFixture("EDGE-E3-COINCIDENT-ROW-511", "E3-coincident-row-511",
                             x, v, "0.5", "node-touch", "4.000000000000000000",
                             "4.000000000000000000");
        auto crB = addFixture("EDGE-E3-COINCIDENT-ROW-512", "E3-coincident-row-512",
                             x, v, "0.5", "node-touch", "4.000000000000000000",
                             "4.000000000000000000");
        if (crA.components.size() != 1 || crB.components.size() != 1)
            throw std::runtime_error("E3 fixture topology wrong");
    }
    // E4: boundary value carrying IEEE negative zero (-0.0) at x=0.
    {
        std::vector<std::string> x = {"0","0.25","0.5","0.75","1"};
        std::vector<std::string> v = {"-0.0","0.1","0.4","0.6","0.9"};
        auto cr = addFixture("EDGE-E4-NEGATIVE-ZERO", "E4-negative-zero-boundary",
                             std::move(x), std::move(v), "0.5", "interior-crossing",
                             "0.625000000000000000", "0.625000000000000000");
        if (cr.components.size() != 1 ||
            cr.components[0].loDecimal != "0.625000000000000000")
            throw std::runtime_error("E4 fixture topology wrong");
    }

    CertWriteOptions wo;
    wo.individualFiles = true; wo.jsonl = true; wo.bundle = true;
    std::vector<std::string> docs = writeCertSet(certDir, certs, wo);

    // Manifest with the independent expected oracle values.
    Json man = Json::object();
    man.set("manifest", "edge-case-fixtures");
    man.set("generated_utc", isoNowUtc());
    man.set("contract", "FK-CERT/1 piecewise-linear-v1; expected values independently "
                        "recomputable with exact fractions");
    Json arr = Json::array();
    for (size_t i = 0; i < fixtures.size(); ++i) {
        Json o = Json::object();
        o.set("probe_id", fixtures[i].id);
        o.set("cert_id", certs[i].certId);
        o.set("certificate_file", (certDir / (safeFileId(certs[i].probeId) + ".fkcert.json")).string());
        o.set("expected_kind", fixtures[i].expectedKind);
        o.set("expected_lo", fixtures[i].expectedLo);
        o.set("expected_hi", fixtures[i].expectedHi);
        arr.push_back(std::move(o));
    }
    man.set("fixtures", std::move(arr));
    writeFile(dir / "edge_manifest.json", jsonDump(man, 0) + "\n");

    // Self-verify every fixture document through the standalone adjudication.
    uint64_t ok = 0, bad = 0;
    for (const std::string& d : docs) {
        Cert c; std::string err;
        if (parseCertDocument(d, "edge", c, err)) {
            Verdict v = adjudicate(c, nullptr, "rational", true);
            if (v.status == CertStatus::Accepted && v.directedConsistent) ++ok;
            else { ++bad; std::cerr << "edge fixture verify failed: " << c.probeId << " ";
                   if (!v.reasons.empty()) std::cerr << v.reasons[0];
                   std::cerr << "\n"; }
        } else { ++bad; std::cerr << "edge fixture parse failed: " << err << "\n"; }
    }
    std::cout << "[edgecases] wrote " << certs.size() << " fixtures to " << certDir.string()
              << " (self-verify accepted=" << ok << " failed=" << bad << ")\n";
    if (asJson) {
        Json out = Json::object();
        out.set("tool", "fkpp_solve"); out.set("command", "edgecases");
        out.set("out_dir", outDir); out.set("fixtures", (int64_t)certs.size());
        out.set("self_accepted", (int64_t)ok); out.set("self_failed", (int64_t)bad);
        out.set("all_accepted", bad == 0);
        std::cout << jsonDump(out, 0) << "\n";
    }
    return bad == 0 ? 0 : 1;
}

// ---------------------------------------------------------------------------
// bench corpus generation
// ---------------------------------------------------------------------------

struct XorShift64 {
    uint64_t s;
    explicit XorShift64(uint64_t seed) : s(seed ? seed : 0x9e3779b97f4a7c15ULL) {}
    uint64_t next() {
        uint64_t x = s;
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        s = x;
        return x;
    }
    double unit() { return double(next() >> 11) / 9007199254740992.0; } // [0,1)
};

int cmdBench(uint64_t count, const std::string& outPath, const std::string& format,
             int samples, uint64_t seed, bool asJson) {
    if (count == 0) throw std::runtime_error("bench --count must be > 0");
    if (samples < 2) throw std::runtime_error("bench --samples must be >= 2");
    if (format != "bundle" && format != "jsonl" && format != "dir")
        throw std::runtime_error("bench --format must be bundle|jsonl|dir");

    fs::path out(outPath);
    std::ofstream outFile;
    if (format == "bundle" || format == "jsonl") {
        fs::create_directories(out.parent_path().empty() ? fs::path(".") : out.parent_path());
        outFile.open(out, std::ios::binary | std::ios::trunc);
        if (!outFile) throw std::runtime_error("cannot open bench output: " + outPath);
        if (format == "bundle") {
            std::string hdr;
            hdr.append(kBundleMagic, 4);
            putU16(hdr, 1);
            putU32(hdr, (uint32_t)count);
            outFile.write(hdr.data(), (std::streamsize)hdr.size());
        }
    } else {
        fs::create_directories(out);
    }

    XorShift64 rng(seed);
    uint64_t t0 = nowNanos();
    uint64_t bytesWritten = 0;
    const double pi = 3.14159265358979323846;

    for (uint64_t ci = 0; ci < count; ++ci) {
        std::vector<std::string> xs(samples), vs(samples);
        for (int i = 0; i < samples; ++i) xs[i] = std::to_string(i);
        double phase = (double)(ci % 131) / 131.0;
        double jitterAmp = 0.5 + rng.unit() * 1.5;
        for (int i = 0; i < samples; ++i) {
            double t = (double)i / (double)(samples - 1);
            double wave = 0.5 + 0.5 * std::sin(2.0 * pi * (1.15 * t + 0.35 * phase) - pi / 2.0);
            double v = 0.06 + 0.88 * wave;
            v += (rng.unit() - 0.5) * 1e-8 * jitterAmp;
            if (v < 0.001) v = 0.001;
            if (v > 0.999) v = 0.999;
            vs[i] = fixedDecimal(v, 12);
        }
        IssueRequest req;
        char idbuf[64];
        std::snprintf(idbuf, sizeof(idbuf), "BENCH-C-%06llu", (unsigned long long)ci);
        req.certId = idbuf;
        std::snprintf(idbuf, sizeof(idbuf), "BENCH-P-%06llu", (unsigned long long)ci);
        req.probeId = idbuf;
        req.coords = std::move(xs);
        req.values = std::move(vs);
        req.threshold = "0.5";
        req.metricName = "bench-metric";
        req.metricVersion = "v1";
        req.coordUnit = "grid-cell";
        Cert c = issueProbeCert(req);
        std::string doc = serializeCertCompact(c); // one compact JSON line/frame

        if (format == "bundle") {
            std::string fh;
            putU32(fh, (uint32_t)doc.size());
            outFile.write(fh.data(), (std::streamsize)fh.size());
            outFile.write(doc.data(), (std::streamsize)doc.size());
            uint32_t crc = crc32String(doc);
            char cb[4];
            cb[0] = char(crc & 0xff); cb[1] = char((crc >> 8) & 0xff);
            cb[2] = char((crc >> 16) & 0xff); cb[3] = char((crc >> 24) & 0xff);
            outFile.write(cb, 4);
            bytesWritten += fh.size() + doc.size() + 4;
        } else if (format == "jsonl") {
            outFile << doc;
            bytesWritten += doc.size();
        } else {
            char name[80];
            std::snprintf(name, sizeof(name), "cert-%07llu.fkcert.json",
                           (unsigned long long)ci);
            writeFile(out / name, doc);
            bytesWritten += doc.size();
        }
        if ((ci + 1) % 10000 == 0)
            std::fprintf(stderr, "[bench] generated %llu/%llu\n",
                         (unsigned long long)(ci + 1), (unsigned long long)count);
    }
    if (outFile) outFile.close();
    uint64_t genNs = nowNanos() - t0;
    uint64_t peakRss = peakRssBytes();
    if (asJson) {
        Json j = Json::object();
        j.set("tool", "fkpp_solve"); j.set("command", "bench");
        j.set("count", (int64_t)count); j.set("format", format);
        j.set("samples", (int64_t)samples); j.set("seed", (int64_t)seed);
        j.set("out", outPath); j.set("bytes", (int64_t)bytesWritten);
        j.set("generation_wall_seconds", genNs / 1e9);
        j.set("peak_rss_bytes", (int64_t)peakRss);
        std::cout << jsonDump(j, 0) << "\n";
    } else {
        std::cout << "[bench] wrote " << count << " certificates (" << format
                  << ", " << std::fixed << std::setprecision(1) << bytesWritten / 1048576.0
                  << " MiB) to " << outPath << " in " << genNs / 1e9 << " s\n";
    }
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) { printHelp(); return 1; }
    std::string cmd = argv[1];
    try {
        if (cmd == "selftest") {
            int rcCert = runSelfTest();
            int rcSolver = runSolverSelfTest();
            return (rcCert == 0 && rcSolver == 0) ? 0 : 1;
        }
        if (cmd == "help" || cmd == "-h" || cmd == "--help") { printHelp(); return 0; }
        if (cmd == "run") {
            RunArgs a;
            for (int i = 2; i < argc; ++i) {
                std::string s = argv[i];
                auto need = [&](const std::string& name) -> std::string {
                    if (i + 1 >= argc) throw std::runtime_error("option " + name + " needs a value");
                    return argv[++i];
                };
                if (s == "--config") a.config = need(s);
                else if (s == "--out") a.out = need(s);
                else if (s == "--steps") a.stepsOverride = std::stoi(need(s));
                else if (s == "--jobs") a.jobs = (unsigned)std::stoul(need(s));
                else if (s == "--no-shadow") { a.shadow = false; a.shadowCli = true; }
                else if (s == "--no-refine") { a.refine = false; a.refineCli = true; }
                else if (s == "--json") a.asJson = true;
                else throw std::runtime_error("unknown run option: " + s);
            }
            return cmdRun(a);
        }
        if (cmd == "edgecases") {
            std::string out = "out/edge"; unsigned jobs = 0; bool asJson = false;
            for (int i = 2; i < argc; ++i) {
                std::string s = argv[i];
                if (s == "--out") out = argv[++i];
                else if (s == "--jobs") jobs = (unsigned)std::stoul(argv[++i]);
                else if (s == "--json") asJson = true;
                else throw std::runtime_error("unknown edgecases option: " + s);
            }
            return cmdEdgecases(out, jobs, asJson);
        }
        if (cmd == "bench") {
            uint64_t count = 100000, seed = 2611;
            std::string out, format = "bundle"; int samples = 11; bool asJson = false;
            for (int i = 2; i < argc; ++i) {
                std::string s = argv[i];
                if (s == "--count") count = std::stoull(argv[++i]);
                else if (s == "--out") out = argv[++i];
                else if (s == "--format") format = argv[++i];
                else if (s == "--samples") samples = std::stoi(argv[++i]);
                else if (s == "--seed") seed = std::stoull(argv[++i]);
                else if (s == "--json") asJson = true;
                else throw std::runtime_error("unknown bench option: " + s);
            }
            if (out.empty()) throw std::runtime_error("bench requires --out");
            return cmdBench(count, out, format, samples, seed, asJson);
        }
        std::cerr << "unknown command: " << cmd << "\n\n";
        printHelp();
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "fkpp_solve " << cmd << " failed: " << e.what() << "\n";
        return 1;
    }
}
