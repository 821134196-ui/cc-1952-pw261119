// Shared certificate issuance helpers used by `fkpp_solve run` and
// `fkpp_solve edgecases`. Issuance runs the SAME exact rational engine the
// standalone verifier uses, so every emitted claim is the tight outward
// decimal enclosure of the recomputed discrete PL level set.
#pragma once

#include "cert.hpp"
#include <cmath>
#include <cstdio>

namespace fkpp {

// Encode a floating-point sample as a decimal token. %.17g guarantees a
// round-trippable shortest-ish decimal spelling; the token is an exact
// decimal rational once parsed by the verifier. Negative zero is normalized
// to the plain token "0" for solver-extracted samples (the mandated -0.0
// fixture is emitted verbatim by the edgecases command).
inline std::string formatDoubleToken(double x) {
    if (std::isnan(x) || std::isinf(x))
        throw std::runtime_error("cannot encode non-finite probe sample");
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%.17g", x);
    std::string s(buf);
    if (s == "-0" || s == "-0.0" || s.rfind("-0.", 0) == 0) s = "0";
    return s;
}

struct IssueRequest {
    std::string certId;
    std::string probeId;
    std::vector<std::string> coords;
    std::vector<std::string> values;
    std::string threshold;
    std::string metricName = "pool-concentration";
    std::string metricVersion = "v1";
    std::string coordUnit = "grid-cell";
    int outPrecision = kOutPrecision;
};

// Build a fully populated, checksum-ready Cert with one claim per recomputed
// component. The claim endpoints are the rational outward decimal bounds
// (lo rounded down, hi rounded up at `outPrecision` fractional digits), so
// the verifier's exact containment test accepts every issued certificate.
inline Cert issueProbeCert(const IssueRequest& req, CrossingResult* outResult = nullptr) {
    if (req.coords.size() != req.values.size())
        throw std::runtime_error("issueProbeCert: coordinate/value length mismatch");
    Cert c;
    c.certId = req.certId;
    c.probeId = req.probeId;
    c.coordUnit = req.coordUnit;
    c.metricName = req.metricName;
    c.metricVersion = req.metricVersion;
    c.threshold = req.threshold;
    c.coords = req.coords;
    c.values = req.values;
    c.scopeDiscrete = true;
    c.pdeGuaranteeClaimed = false; // certToJson emits the fixed discrete-only claim block
    c.claimStatementPresent = true;

    CrossingResult cr = RationalEngine::recompute(c.coords, c.values, c.threshold,
                                                     req.outPrecision);
    if (outResult) *outResult = cr;
    for (size_t k = 0; k < cr.components.size(); ++k) {
        Claim cl;
        cl.id = "C" + std::to_string(k + 1);
        cl.lo = cr.components[k].loDecimal;
        cl.hi = cr.components[k].hiDecimal;
        c.claims.push_back(std::move(cl));
    }
    return c;
}

// Filesystem-safe probe/cert identifier.
inline std::string safeFileId(std::string s) {
    for (char& ch : s) {
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.'))
            ch = '_';
    }
    return s;
}

struct CertWriteOptions {
    bool individualFiles = true;  // <dir>/<probe-id>.fkcert.json
    bool jsonl = true;             // <dir>/certificates.jsonl
    bool bundle = true;            // <dir>/certs.fkcb
};

// Serialize and persist a set of certificates in the requested layouts.
// Individual files and the binary bundle carry the pretty document; the
// .jsonl output carries one compact canonical certificate per line.
// Returns the pretty JSON documents in the same order as `certs`.
inline std::vector<std::string> writeCertSet(const fs::path& dir,
                                             const std::vector<Cert>& certs,
                                             const CertWriteOptions& opt = {}) {
    fs::create_directories(dir);
    std::vector<std::string> docs;
    docs.reserve(certs.size());
    std::string jsonl;
    jsonl.reserve(certs.size() * 1200);
    for (const Cert& c : certs) {
        std::string doc = serializeCert(c);
        docs.push_back(doc);
        jsonl += serializeCertCompact(c); // one compact line per certificate
        if (opt.individualFiles) {
            std::string name = safeFileId(c.probeId.empty() ? c.certId : c.probeId);
            writeFile(dir / (name + ".fkcert.json"), doc);
        }
    }
    if (opt.jsonl) writeFile(dir / "certificates.jsonl", jsonl);
    if (opt.bundle) writeFile(dir / "certs.fkcb", buildBundle(docs));
    return docs;
}

} // namespace fkpp
