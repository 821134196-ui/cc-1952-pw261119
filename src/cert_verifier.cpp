// cert_verifier — standalone FK-CERT/1 certificate verifier.
//
// Recomputes every threshold-crossing enclosure from the exact decimal
// samples and the declared piecewise-linear interpolation spec using exact
// rational arithmetic (default) or the directed-rounding cross-check kernel,
// then confirms that each accepted interval covers the complete component set
// and contains at least one real component.
//
// Batch mode is fault-isolated: a corrupted/unreadable certificate produces
// a per-cert "corrupt"/"rejected" verdict and never aborts the batch; the
// process exit code is non-zero only when at least one certificate fails.
//
// Usage:
//   cert_verifier selftest
//   cert_verifier verify <path>... [options]
//     --jobs N            worker threads (default: cgroup/CPU detection)
//     --engine E          rational (default) | directed | both
//     --metrics FILE      optional metric version registry (embedded threshold
//                         remains authoritative; old certs keep old thresholds)
//     --results FILE      write one JSON verdict per line (JSONL)
//     --json              print aggregate result as JSON on stdout
//     --list              print one JSON verdict per certificate on stdout
//     --recursive         recurse into input directories
//     --help
#include "fkpp/cert.hpp"
#include "fkpp/selftest.hpp"
#include <atomic>
#include <iostream>
#include <iomanip>
#include <mutex>
#include <memory>

using namespace fkpp;

namespace {

// Little-endian readers over a raw mapping (the binary container headers are
// written with the same putU16/putU32 encoding as the in-memory frames).
inline uint16_t rdU16(const char* p) {
    return uint16_t(uint8_t(p[0])) | (uint16_t(uint8_t(p[1])) << 8);
}
inline uint32_t rdU32(const char* p) {
    return uint32_t(uint8_t(p[0])) | (uint32_t(uint8_t(p[1])) << 8) |
           (uint32_t(uint8_t(p[2])) << 16) | (uint32_t(uint8_t(p[3])) << 24);
}

struct Options {
    std::vector<std::string> paths;
    unsigned jobs = 0;
    std::string engine = "rational";
    std::string metricsPath;
    std::string resultsPath;
    bool asJson = false;
    bool list = false;
    bool recursive = false;
};

// Set when help/usage was requested successfully; main maps parseArgs()==false
// for a help request to exit 0 (usage errors still exit 1).
bool helpRequested = false;

void usage() {
    std::cout <<
        "cert_verifier — FK-CERT/1 threshold-crossing certificate verifier\n\n"
        "USAGE\n"
        "  cert_verifier selftest\n"
        "  cert_verifier verify <cert-file|dir|.jsonl|.fkcb>... [options]\n\n"
        "OPTIONS\n"
        "  --jobs N          parallel workers (default: detect cgroup/CPUs)\n"
        "  --engine E        rational (default, exact) | directed | both\n"
        "  --metrics FILE    metric version registry JSON; cert-embedded\n"
        "                    thresholds stay authoritative (version pinning)\n"
        "  --results FILE    stream per-cert JSONL verdicts to FILE\n"
        "  --json            print aggregate JSON summary\n"
        "  --list            print per-cert JSON verdicts to stdout\n"
        "  --recursive       recurse into directories\n"
        "  -h, --help        this help\n\n"
        "EXIT CODES\n"
        "  0 all certificates accepted\n"
        "  2 one or more certificates rejected/corrupt\n"
        "  1 usage / fatal I/O error\n";
}

bool parseArgs(int argc, char** argv, Options& o) {
    if (argc < 2) { usage(); return false; }
    std::string cmd = argv[1];
    if (cmd == "-h" || cmd == "--help" || cmd == "help") { helpRequested = true; usage(); return false; }
    if (cmd == "selftest") return true; // handled by caller
    if (cmd != "verify") {
        std::cerr << "unknown command: " << cmd << "\n"; usage(); return false;
    }
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto need = [&](const std::string& name) -> std::string {
            if (i + 1 >= argc) throw std::runtime_error("option " + name + " needs a value");
            return argv[++i];
        };
        if (a == "--jobs") o.jobs = (unsigned)std::stoul(need(a));
        else if (a == "--engine") { o.engine = need(a); if (o.engine != "rational" && o.engine != "directed" && o.engine != "both") throw std::runtime_error("engine must be rational|directed|both"); }
        else if (a == "--metrics") o.metricsPath = need(a);
        else if (a == "--results") o.resultsPath = need(a);
        else if (a == "--json") o.asJson = true;
        else if (a == "--list") o.list = true;
        else if (a == "--recursive") o.recursive = true;
        else if (a == "-h" || a == "--help") { helpRequested = true; usage(); return false; }
        else if (!a.empty() && a[0] == '-') throw std::runtime_error("unknown option " + a);
        else o.paths.push_back(a);
    }
    if (o.paths.empty()) throw std::runtime_error("at least one input path required");
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 2 && std::string(argv[1]) == "selftest") {
        try { return runSelfTest(); }
        catch (const std::exception& e) { std::cerr << "selftest crashed: " << e.what() << "\n"; return 1; }
    }

    Options opt;
    try {
        if (!parseArgs(argc, argv, opt)) return helpRequested ? 0 : 1;
    } catch (const std::exception& e) {
        std::cerr << "argument error: " << e.what() << "\n\n";
        usage();
        return 1;
    }

    std::unique_ptr<MetricRegistry> registry;
    if (!opt.metricsPath.empty()) {
        try { registry = std::make_unique<MetricRegistry>(MetricRegistry::load(opt.metricsPath)); }
        catch (const std::exception& e) {
            std::cerr << "cannot load metrics registry: " << e.what() << "\n";
            return 1;
        }
    }

    unsigned jobs = detectJobs(opt.jobs);
    uint64_t wall0 = nowNanos();

    std::ofstream resultsOut;
    if (!opt.resultsPath.empty()) {
        resultsOut.open(opt.resultsPath, std::ios::binary | std::ios::trunc);
        if (!resultsOut) { std::cerr << "cannot open results file " << opt.resultsPath << "\n"; return 1; }
    }
    std::mutex outMu;

    // Per-component decimal bounds are only needed when verdicts are streamed
    // (--list/--results) or the directed cross-check must compare them. The
    // high-throughput gate uses the exact-Rat fast adjudication path.
    const bool details = opt.list || resultsOut.is_open();

    std::atomic<uint64_t> nTotal{0}, nAccepted{0}, nRejected{0}, nCorrupt{0};
    std::atomic<uint64_t> verifyNsSum{0};
    std::vector<Verdict> allVerdicts;
    std::mutex verdictsMu;

    auto emit = [&](const Verdict& v) {
        nTotal++;
        if (v.status == CertStatus::Accepted) nAccepted++;
        else if (v.status == CertStatus::Rejected) nRejected++;
        else nCorrupt++;
        verifyNsSum += v.elapsedNs;
        bool wantJson = resultsOut.is_open() || opt.list;
        if (wantJson) {
            // Compact one-line JSON verdict (true JSONL for --results/--list).
            std::string js = jsonCanonical(v.toJson());
            {
                std::lock_guard<std::mutex> lk(outMu);
                if (resultsOut) resultsOut << js << "\n";
                if (opt.list) std::cout << js << "\n";
            }
        }
        // Keep only failures for the human summary's first-20 list; the
        // full stream is available via --results/--list when requested.
        if (v.status != CertStatus::Accepted) {
            std::lock_guard<std::mutex> lk(verdictsMu);
            allVerdicts.push_back(v);
        }
    };

    auto processUnit = [&](const CertUnit& u) {
        Verdict v;
        if (!u.frameError.empty()) {
            v = Verdict{};
            v.source = u.source;
            v.status = CertStatus::Corrupt;
            v.reasons.push_back(u.frameError);
            v.elapsedNs = 0;
            emit(v);
            return;
        }
        Cert c; std::string err;
        if (!parseCertDocument(u.data(), u.source, c, err)) {
            v.source = u.source;
            v.status = CertStatus::Corrupt;
            v.reasons.push_back(err);
            emit(v);
            return;
        }
        try {
            bool cross = (opt.engine == "directed" || opt.engine == "both");
            std::string eng = (opt.engine == "both") ? "both" : opt.engine;
            v = adjudicate(c, registry.get(), eng, cross, details || cross);
        } catch (const std::exception& e) {
            v.source = u.source;
            v.certId = c.certId; v.probeId = c.probeId;
            v.status = CertStatus::Corrupt;
            v.reasons.push_back(std::string("verifier exception: ") + e.what());
        }
        emit(v);
    };

    ThreadPool pool(jobs);

    // Submit one fully-owned unit. Binary frame CRCs are verified inside the
    // worker so a 100k-frame corpus gets CRC-checked in parallel rather than
    // in a serial pre-pass.
    auto submitUnit = [&](CertUnit u) {
        pool.submit([&, u = std::move(u)]() mutable {
            try {
                if (u.hasFrameCrc && crc32String(u.data()) != u.frameCrc) {
                    Verdict v;
                    v.source = u.source;
                    v.status = CertStatus::Corrupt;
                    v.reasons.push_back("crc32 mismatch (frame corrupted)");
                    v.elapsedNs = 0;
                    emit(v);
                    return;
                }
                processUnit(u);
            } catch (...) {
                Verdict v;
                v.source = u.source;
                v.status = CertStatus::Corrupt;
                v.reasons.push_back("unexpected worker exception");
                emit(v);
            }
        });
    };
    auto submitFrameError = [&](const std::string& src, const std::string& why) {
        CertUnit u;
        u.source = src;
        u.frameError = why;
        submitUnit(std::move(u));
    };

    size_t filesSeen = 0;
    try {
        std::vector<fs::path> files = enumerateInputs(opt.paths, opt.recursive);
        filesSeen = files.size();
        const std::string bundleMagic(kBundleMagic, 4);
        const std::string certMagic(kCertMagic, 4);
        for (const fs::path& p : files) {
            std::string ext = p.extension().string();
            std::string head;
            {
                std::ifstream in(p, std::ios::binary);
                char magic[4]{};
                in.read(magic, 4);
                head.assign(magic, 4);
            }
            std::string ps = p.string();
            bool isBundle = (head == bundleMagic);
            bool isCertFrame = (head == certMagic);
            bool isJsonl = (ext == ".jsonl");
            if (isBundle || isCertFrame) {
                // Zero-copy binary container: mmap the whole file once and hand
                // each frame a string_view into the mapping. A shared
                // MappedFile is kept alive by every queued unit, so the mapping
                // outlives the submission loop and is released after the last
                // frame task finishes. CRC + parse run on the views in workers.
                auto map = std::make_shared<MappedFile>(ps);
                const char* base = map->data();
                const size_t fsize = map->size;
                if (isBundle) {
                    if (fsize < 10) { submitFrameError(ps, "truncated bundle header"); continue; }
                    uint16_t ver = rdU16(base + 4);
                    uint32_t count = rdU32(base + 6);
                    if (ver != 1) {
                        submitFrameError(ps, "unsupported bundle version " + std::to_string(ver));
                        continue;
                    }
                    size_t q = 10;
                    for (uint32_t i = 0; i < count; ++i) {
                        std::string src = ps + "#frame-" + std::to_string(i);
                        if (q + 4 > fsize) { submitFrameError(src, "truncated frame length"); break; }
                        uint32_t len = rdU32(base + q);
                        q += 4;
                        if (q + (size_t)len + 4 > fsize) {
                            submitFrameError(src, "truncated frame payload");
                            break;
                        }
                        CertUnit u;
                        u.source = src;
                        u.hasView = true;
                        u.bytesView = std::string_view(base + q, len);
                        u.keepAlive = map;
                        q += len;
                        u.frameCrc = rdU32(base + q);
                        q += 4;
                        u.hasFrameCrc = true;
                        submitUnit(std::move(u));
                    }
                } else { // FKC1 single framed certificate
                    if (fsize < 10) { submitFrameError(ps, "truncated cert frame header"); continue; }
                    uint16_t ver = rdU16(base + 4); (void)ver;
                    uint32_t len = rdU32(base + 6);
                    size_t q = 10;
                    if (q + (size_t)len + 4 > fsize) {
                        submitFrameError(ps, "truncated cert frame payload");
                        continue;
                    }
                    CertUnit u;
                    u.source = ps;
                    u.hasView = true;
                    u.bytesView = std::string_view(base + q, len);
                    u.keepAlive = map;
                    q += len;
                    u.frameCrc = rdU32(base + q);
                    u.hasFrameCrc = true;
                    submitUnit(std::move(u));
                }
            } else if (isJsonl) {
                // JSONL: one compact canonical certificate object per line;
                // each line is owned by its unit.
                std::string bytes = readFile(p);
                size_t lineNo = 0, start = 0;
                while (start <= bytes.size()) {
                    size_t nl = bytes.find('\n', start);
                    std::string line = bytes.substr(
                        start, nl == std::string::npos ? std::string::npos : nl - start);
                    if (!line.empty() && line.back() == '\r') line.pop_back();
                    ++lineNo;
                    if (!line.empty()) {
                        CertUnit u;
                        u.source = ps + "#line-" + std::to_string(lineNo);
                        u.bytes = std::move(line);
                        submitUnit(std::move(u));
                    }
                    if (nl == std::string::npos) break;
                    start = nl + 1;
                }
            } else {
                // One JSON certificate per file: read inside the worker so
                // directory corpora get parallel file I/O.
                pool.submit([&, ps] {
                    CertUnit u;
                    u.source = ps;
                    try { u.bytes = readFile(ps); }
                    catch (const std::exception& e) {
                        Verdict v; v.source = ps; v.status = CertStatus::Corrupt;
                        v.reasons.push_back(std::string("unreadable: ") + e.what());
                        emit(v); return;
                    }
                    try { processUnit(u); }
                    catch (...) {
                        Verdict v; v.source = ps; v.status = CertStatus::Corrupt;
                        v.reasons.push_back("unexpected worker exception");
                        emit(v);
                    }
                });
            }
        }
    } catch (const std::exception& e) {
        std::cerr << "fatal: " << e.what() << "\n";
        return 1;
    }
    pool.waitIdle();

    uint64_t wallNs = nowNanos() - wall0;
    double wallS = wallNs / 1e9;
    uint64_t total = nTotal.load();

    if (resultsOut) resultsOut.close();

    Json summary = Json::object();
    summary.set("tool", "cert_verifier");
    summary.set("engine", opt.engine);
    summary.set("jobs", (int64_t)jobs);
    summary.set("files", (int64_t)filesSeen);
    summary.set("certificates", (int64_t)total);
    summary.set("accepted", (int64_t)nAccepted.load());
    summary.set("rejected", (int64_t)nRejected.load());
    summary.set("corrupt", (int64_t)nCorrupt.load());
    summary.set("wall_seconds", wallS);
    summary.set("throughput_per_second", wallS > 0 ? (double)total / wallS : 0.0);
    summary.set("peak_rss_bytes", (int64_t)peakRssBytes());
    bool allOk = (nRejected.load() == 0 && nCorrupt.load() == 0 && total > 0);
    summary.set("all_accepted", allOk);

    if (opt.asJson) {
        std::cout << jsonDump(summary, 0) << "\n";
    } else if (!opt.list) {
        std::cout << "cert_verifier: " << nAccepted.load() << " accepted, "
                  << nRejected.load() << " rejected, " << nCorrupt.load() << " corrupt"
                  << " / " << total << " certificates\n";
        std::cout << "  engine=" << opt.engine << " jobs=" << jobs
                  << " wall=" << std::fixed << std::setprecision(3) << wallS << " s"
                  << " (" << (wallS > 0 ? (int)(total / wallS) : 0) << " cert/s)\n";
        std::cout << "  peak RSS=" << std::setprecision(1) << (peakRssBytes() / 1048576.0) << " MiB\n";
        if (!opt.resultsPath.empty())
            std::cout << "  per-cert verdicts -> " << opt.resultsPath << "\n";
        if (!allOk) {
            std::cout << "  failing certificates (first 20):\n";
            std::lock_guard<std::mutex> lk(verdictsMu);
            int shown = 0;
            for (const auto& v : allVerdicts) {
                if (v.status != CertStatus::Accepted && shown++ < 20) {
                    std::cout << "    [" << statusName(v.status) << "] " << v.source;
                    if (!v.reasons.empty()) std::cout << " — " << v.reasons[0];
                    std::cout << "\n";
                }
            }
        }
    }
    return allOk ? 0 : 2;
}
