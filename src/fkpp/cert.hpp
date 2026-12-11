// FK-CERT/1 certificate document model, canonical checksum, binary framing
// (FKC1 single / FKCB bundle) and the acceptance adjudication that checks
// claimed intervals against an independent recomputation of the declared
// piecewise-linear discrete interpolation.
#pragma once

#include "json.hpp"
#include "sha256.hpp"
#include "crossing.hpp"
#include "util.hpp"
#include <map>
#include <set>

namespace fkpp {

inline constexpr const char* kCertFormat = "fkpp-crossing-cert";
inline constexpr const char* kSchemaVersion = "1.0";
inline constexpr const char* kInterpSpec = "piecewise-linear-v1";
inline constexpr const char* kScopeDiscrete = "discrete-interpolation-only";

enum class CertStatus { Accepted, Rejected, Corrupt };

inline const char* statusName(CertStatus s) {
    switch (s) {
        case CertStatus::Accepted: return "accepted";
        case CertStatus::Rejected: return "rejected";
        case CertStatus::Corrupt: return "corrupt";
    }
    return "unknown";
}

struct Claim {
    std::string id;
    std::string lo; // exact decimal token
    std::string hi;
};

struct Cert {
    std::string source;       // file / frame label
    std::string certId;
    std::string probeId;
    std::string schemaVersion;
    std::vector<std::string> coords;
    std::vector<std::string> values;
    std::string coordUnit = "probe-parameter";
    std::string interpSpec = kInterpSpec;
    std::string metricName;
    std::string metricVersion;
    std::string threshold;
    std::vector<Claim> claims;
    std::string checksum;
    // Parsed exact-decimal cache filled by parseCertDocument, so the
    // recomputation kernel does not re-parse every token on the batch path.
    std::vector<Rat> coordRats;
    std::vector<Rat> valueRats;
    Rat thresholdRat;
    std::vector<Rat> claimLoRats;
    std::vector<Rat> claimHiRats;
    bool ratCache = false;
    // Parsed from the optional "claim" block. Every certificate ISSUED by
    // this toolkit carries scope="discrete-interpolation-only" and
    // continuous_pde_guarantee=false (the explicit disclaimer).
    bool scopeDiscrete = false;
    bool pdeGuaranteeClaimed = false; // value of claim.continuous_pde_guarantee
    bool claimStatementPresent = false;
};

struct RecomputedOut {
    std::string kind;
    std::string lo;
    std::string hi;
    std::string exactLo;
    std::string exactHi;
    int firstIndex = -1;
    int lastIndex = -1;
};

struct Verdict {
    std::string source;
    std::string certId;
    std::string probeId;
    CertStatus status = CertStatus::Corrupt;
    std::vector<std::string> reasons;
    std::vector<std::string> warnings;
    std::vector<RecomputedOut> recomputed;
    std::string engine = "rational";
    bool directedConsistent = true;
    uint64_t elapsedNs = 0;

    bool ok() const { return status == CertStatus::Accepted; }

    Json toJson() const {
        Json j = Json::object();
        j.set("source", source);
        j.set("cert_id", certId);
        j.set("probe_id", probeId);
        j.set("status", std::string(statusName(status)));
        j.set("engine", engine);
        j.set("directed_consistent", directedConsistent);
        Json rs = Json::array();
        for (const auto& r : reasons) rs.push(Json(r));
        j.set("reasons", std::move(rs));
        Json ws = Json::array();
        for (const auto& w : warnings) ws.push(Json(w));
        j.set("warnings", std::move(ws));
        Json cs = Json::array();
        for (const auto& c : recomputed) {
            Json o = Json::object();
            o.set("kind", c.kind);
            o.set("lo", c.lo);
            o.set("hi", c.hi);
            if (!c.exactLo.empty()) o.set("exact_lo", c.exactLo);
            if (!c.exactHi.empty()) o.set("exact_hi", c.exactHi);
            o.set("first_index", (int64_t)c.firstIndex);
            o.set("last_index", (int64_t)c.lastIndex);
            cs.push(std::move(o));
        }
        j.set("recomputed", std::move(cs));
        j.set("elapsed_ns", (int64_t)elapsedNs);
        return j;
    }
};

// Metric version registry (optional --metrics). A certificate's EMBEDDED
// threshold is always authoritative for adjudication (old certificates keep
// being judged by their old threshold after an online metric version bump).
// The registry only cross-checks versions it knows about.
struct MetricRegistry {
    bool loaded = false;
    std::map<std::string, std::string> versionThreshold; // version -> exact threshold token
    std::string current;

    static MetricRegistry load(const fs::path& p) {
        MetricRegistry m;
        std::string bytes = readFile(p);
        Json root = jsonParse(bytes);
        const Json* vers = root.find("versions");
        if (vers && vers->isObj()) {
            for (const auto& kv : vers->obj) {
                const Json& v = kv.second;
                std::string th;
                if (v.isObj()) th = v.strAt("threshold", "");
                else if (v.isStr()) th = v.str;
                if (!th.empty()) m.versionThreshold[kv.first] = th;
            }
        }
        m.current = root.strAt("current", "");
        m.loaded = true;
        return m;
    }

    // Returns empty string if consistent/unknown; otherwise a mismatch reason.
    std::string check(const Cert& c) const {
        if (!loaded || c.metricVersion.empty()) return "";
        auto it = versionThreshold.find(c.metricVersion);
        if (it == versionThreshold.end()) return ""; // pinned by embedded cert
        Rat a = ratFromDecimal(it->second);
        Rat b = ratFromDecimal(c.threshold);
        if (cmpRat(a, b) != 0)
            return "metric-registry-mismatch: cert threshold " + c.threshold +
                   " != registry " + c.metricVersion + " threshold " + it->second;
        return "";
    }
private:
    static int cmpRat(const Rat& a, const Rat& b) { return Rat::cmp(a, b); }
};

// Build the canonical payload Json for a certificate from its typed model.
// The checksum field is added afterward by the caller.
inline Json certToJson(const Cert& c) {
    Json j = Json::object();
    j.set("format", kCertFormat);
    j.set("schema_version", c.schemaVersion.empty() ? kSchemaVersion : c.schemaVersion);
    j.set("cert_id", c.certId);
    j.set("probe_id", c.probeId);

    Json pl = Json::object();
    pl.set("id", c.probeId);
    pl.set("parameterization", "arc_length");
    pl.set("coordinate_unit", c.coordUnit);
    // Decimal tokens are encoded as JSON STRINGS to preserve -0.0 and to make
    // the exact-decimal contract explicit.
    Json xs = Json::array(), vs = Json::array();
    for (const auto& x : c.coords) xs.push(Json(x));
    for (const auto& v : c.values) vs.push(Json(v));
    pl.set("coordinates", std::move(xs));
    pl.set("values", std::move(vs));
    j.set("probe_line", std::move(pl));

    Json interp = Json::object();
    interp.set("spec", c.interpSpec);
    interp.set("piecewise", true);
    interp.set("rule", "On each closed interval [x_i,x_{i+1}], f(x)=v_i+(v_{i+1}-v_i)*(x-x_i)/(x_{i+1}-x_i); "
                       "level set {x:f(x)=theta}; consecutive samples equal to theta form closed plateau components.");
    interp.set("arithmetic", "exact decimal/rational recomputation in the verifier");
    j.set("interpolation", std::move(interp));

    Json metric = Json::object();
    metric.set("name", c.metricName);
    metric.set("version", c.metricVersion);
    metric.set("threshold", c.threshold);
    metric.set("threshold_encoding", "decimal-exact-string");
    metric.set("adjudication", "certificate-embedded-threshold-pinned");
    j.set("metric", std::move(metric));

    Json cls = Json::array();
    for (const auto& cl : c.claims) {
        Json o = Json::object();
        if (!cl.id.empty()) o.set("id", cl.id);
        o.set("lo", cl.lo);
        o.set("hi", cl.hi);
        cls.push(std::move(o));
    }
    j.set("enclosures", std::move(cls));

    Json claim = Json::object();
    claim.set("scope", kScopeDiscrete);
    claim.set("continuous_pde_guarantee", false);
    claim.set("statement", "This certificate encloses threshold intersections of the declared "
                           "piecewise-linear interpolation of the encoded discrete samples only. "
                           "It is NOT an error bound or accuracy guarantee for the solution of the "
                           "continuous Fisher-KPP partial differential equation.");
    j.set("claim", std::move(claim));
    return j;
}

// Compute the checksum for a certificate Json that does NOT yet contain
// "checksum". Returns lowercase hex SHA-256 of the canonical encoding.
inline std::string computeCertChecksum(const Json& payloadWithoutChecksum) {
    return Sha256::hex(jsonCanonical(payloadWithoutChecksum));
}

// Serialize a Cert to the pretty FK-CERT/1 JSON document including checksum.
inline std::string serializeCert(const Cert& c) {
    Json payload = certToJson(c);
    std::string sum = computeCertChecksum(payload);
    payload.set("checksum", sum);
    return jsonDump(payload, 0) + "\n";
}

// Serialize a Cert as ONE compact canonical JSON line including checksum.
// Used for .jsonl corpora (one certificate object per line); the bytes are
// exactly jsonCanonical of the checksum-bearing payload.
inline std::string serializeCertCompact(const Cert& c) {
    Json payload = certToJson(c);
    std::string sum = computeCertChecksum(payload);
    payload.set("checksum", sum);
    return jsonCanonical(payload) + "\n";
}

namespace cert_detail {
inline std::string tokenString(const Json& j) {
    if (j.type == Json::Str) return j.str;
    if (j.type == Json::Num) return j.numRaw;
    throw std::runtime_error("expected decimal token (string or number)");
}
} // namespace cert_detail

// Parse + integrity-check one JSON certificate document. Accepts a string
// view so binary-frame streaming can parse directly into the frame buffer.
inline bool parseCertDocument(std::string_view bytes, const std::string& source,
                             Cert& out, std::string& err) {
    try {
        Json root = jsonParse(bytes);
        if (!root.isObj()) { err = "certificate root is not an object"; return false; }
        std::string fmt = root.strAt("format", "");
        if (fmt != kCertFormat) { err = "unsupported format: " + fmt; return false; }

        out.source = source;
        out.schemaVersion = root.strAt("schema_version", "");
        out.certId = root.strAt("cert_id", "");
        out.checksum = root.strAt("checksum", "");
        if (out.checksum.empty()) { err = "missing checksum"; return false; }

        // Verify checksum over the canonical encoding of the payload with the
        // top-level checksum key omitted (no Json tree copy; append-style
        // serializer builds the canonical bytes in a single buffer).
        static const std::string kChecksumKey = "checksum";
        std::string canonical;
        canonical.reserve(bytes.size());
        jsonCanonicalAppend(root, canonical, &kChecksumKey);
        std::string expect = Sha256::hex(canonical);
        std::string got = out.checksum;
        for (char& ch : got) if (ch >= 'A' && ch <= 'F') ch = char(ch - 'A' + 'a');
        if (got != expect) {
            err = "checksum mismatch (certificate corrupted or canonically re-encoded)";
            return false;
        }

        const Json* probe = root.find("probe_line");
        if (!probe || !probe->isObj()) { err = "missing probe_line"; return false; }
        out.probeId = probe->strAt("id", out.certId);
        out.coordUnit = probe->strAt("coordinate_unit", "probe-parameter");
        const Json* coords = probe->find("coordinates");
        const Json* values = probe->find("values");
        if (!coords || !coords->isArr() || !values || !values->isArr()) {
            err = "probe_line.coordinates/values arrays required"; return false;
        }
        if (coords->arr.size() != values->arr.size()) {
            err = "coordinates/values length mismatch"; return false;
        }
        if (coords->arr.size() < 2) { err = "at least two samples required"; return false; }
        out.coords.reserve(coords->arr.size());
        out.values.reserve(values->arr.size());
        for (const Json& j : coords->arr) out.coords.push_back(cert_detail::tokenString(j));
        for (const Json& j : values->arr) out.values.push_back(cert_detail::tokenString(j));

        const Json* interp = root.find("interpolation");
        if (!interp || !interp->isObj()) { err = "missing interpolation spec"; return false; }
        out.interpSpec = interp->strAt("spec", "");
        if (out.interpSpec != kInterpSpec) {
            err = "unsupported interpolation spec: " + out.interpSpec +
                  " (this verifier supports " + kInterpSpec + ")";
            return false;
        }

        const Json* metric = root.find("metric");
        if (!metric || !metric->isObj()) { err = "missing metric block"; return false; }
        out.metricName = metric->strAt("name", "");
        out.metricVersion = metric->strAt("version", "");
        out.threshold = metric->strAt("threshold", "");
        if (out.threshold.empty()) { err = "missing metric.threshold"; return false; }
        // Validate every exact decimal token early and cache the parsed Rats
        // for the recomputation kernel.
        out.thresholdRat = ratFromDecimal(out.threshold);
        out.coordRats.resize(out.coords.size());
        out.valueRats.resize(out.values.size());
        for (size_t i = 0; i < out.coords.size(); ++i)
            out.coordRats[i] = ratFromDecimal(out.coords[i]);
        for (size_t i = 0; i < out.values.size(); ++i)
            out.valueRats[i] = ratFromDecimal(out.values[i]);
        out.ratCache = true;

        const Json* encl = root.find("enclosures");
        if (!encl || !encl->isArr()) { err = "missing enclosures array"; return false; }
        out.claimLoRats.reserve(encl->arr.size());
        out.claimHiRats.reserve(encl->arr.size());
        for (const Json& cj : encl->arr) {
            if (!cj.isObj()) { err = "enclosure entry is not an object"; return false; }
            Claim cl;
            cl.id = cj.strAt("id", "");
            cl.lo = cj.strAt("lo", "");
            cl.hi = cj.strAt("hi", "");
            if (cl.lo.empty() || cl.hi.empty()) { err = "enclosure missing lo/hi"; return false; }
            Rat a = ratFromDecimal(cl.lo), b = ratFromDecimal(cl.hi);
            if (a > b) { err = "enclosure lo > hi: " + cl.lo + " > " + cl.hi; return false; }
            out.claimLoRats.push_back(a);
            out.claimHiRats.push_back(b);
            out.claims.push_back(std::move(cl));
        }

        const Json* claim = root.find("claim");
        if (claim && claim->isObj()) {
            out.scopeDiscrete = claim->strAt("scope", "") == kScopeDiscrete;
            // The JSON flag is TRUE only when a continuous-PDE guarantee is
            // being claimed. Our certificates emit false together with the
            // explicit disclaimer statement.
            out.pdeGuaranteeClaimed = claim->boolAt("continuous_pde_guarantee", false);
            out.claimStatementPresent = !claim->strAt("statement", "").empty();
        }
        return true;
    } catch (const std::exception& e) {
        err = std::string("parse error: ") + e.what();
        return false;
    }
}

// Adjudicate a parsed certificate against an independent rational recomputation.
// formatBounds=false skips outward decimal formatting of recomputed components
// (used by the high-throughput batch gate where only status/counters matter).
inline Verdict adjudicate(const Cert& c, const MetricRegistry* registry,
                          const std::string& engine = "rational",
                          bool crosscheckDirected = false,
                          bool formatBounds = true) {
    uint64_t t0 = nowNanos();
    Verdict v;
    v.source = c.source;
    v.certId = c.certId;
    v.probeId = c.probeId;
    v.engine = engine;

    auto fail = [&](CertStatus st, const std::string& why) {
        v.status = st;
        v.reasons.push_back(why);
        v.elapsedNs = nowNanos() - t0;
        return v;
    };

    if (registry) {
        std::string m = registry->check(c);
        if (!m.empty()) return fail(CertStatus::Rejected, m);
    }
    if (!c.scopeDiscrete)
        v.warnings.push_back("certificate claim.scope is not " + std::string(kScopeDiscrete) +
                             " (adjudication still covers the declared PL interpolation only)");
    if (c.pdeGuaranteeClaimed)
        v.warnings.push_back("certificate sets continuous_pde_guarantee=true: FK-CERT/1 enclosures "
                             "are discrete-interpolation results and must NOT be read as a guarantee "
                             "for the continuous Fisher-KPP PDE solution");
    if (!c.claimStatementPresent)
        v.warnings.push_back("certificate lacks the explicit discrete-only / no-PDE-guarantee statement");

    CrossingResult cr;
    try {
        if (c.ratCache && c.coordRats.size() == c.coords.size() &&
            c.valueRats.size() == c.values.size()) {
            cr = RationalEngine::recomputeRats(c.coordRats, c.valueRats, c.thresholdRat,
                                                &c.coords, kOutPrecision, formatBounds);
        } else {
            cr = RationalEngine::recompute(c.coords, c.values, c.threshold,
                                            kOutPrecision, formatBounds);
        }
    } catch (const std::exception& e) {
        return fail(CertStatus::Corrupt, std::string("rational recomputation failed: ") + e.what());
    }

    // Recomputed component records are only materialized for streamed
    // verdicts (--results/--list) or directed cross-checks; the high-throughput
    // aggregate gate passes formatBounds=false and only needs the status.
    if (formatBounds) {
        for (const auto& comp : cr.components) {
            RecomputedOut ro;
            ro.kind = kindName(comp.kind);
            ro.lo = comp.loDecimal;
            ro.hi = comp.hiDecimal;
            ro.exactLo = comp.leftToken;
            ro.exactHi = comp.rightToken;
            ro.firstIndex = comp.firstIndex;
            ro.lastIndex = comp.lastIndex;
            v.recomputed.push_back(std::move(ro));
        }
    }

    // Exact claim endpoints (use the parse cache when available).
    std::vector<Rat> clLo(c.claims.size()), clHi(c.claims.size());
    if (c.ratCache && c.claimLoRats.size() == c.claims.size()) {
        for (size_t i = 0; i < c.claims.size(); ++i) {
            clLo[i] = c.claimLoRats[i];
            clHi[i] = c.claimHiRats[i];
        }
    } else {
        for (size_t i = 0; i < c.claims.size(); ++i) {
            clLo[i] = ratFromDecimal(c.claims[i].lo);
            clHi[i] = ratFromDecimal(c.claims[i].hi);
        }
    }

    // Completeness: every recomputed component must be fully inside >=1 claim.
    for (size_t k = 0; k < cr.components.size(); ++k) {
        const auto& comp = cr.components[k];
        bool covered = false;
        for (size_t i = 0; i < c.claims.size(); ++i) {
            if (clLo[i] <= comp.left && comp.right <= clHi[i]) { covered = true; break; }
        }
        if (!covered) {
            std::string loS = comp.loDecimal.empty()
                ? ratToOutwardDecimal(comp.left, kOutPrecision, true) : comp.loDecimal;
            std::string hiS = comp.hiDecimal.empty()
                ? ratToOutwardDecimal(comp.right, kOutPrecision, false) : comp.hiDecimal;
            return fail(CertStatus::Rejected,
                        "missing-enclosure: recomputed " + std::string(kindName(comp.kind)) +
                        " component [" + loS + ", " + hiS +
                        "] is not covered by any accepted interval");
        }
    }

    // Soundness: every claimed interval must fully contain >=1 real component.
    for (size_t i = 0; i < c.claims.size(); ++i) {
        bool contains = false;
        for (const auto& comp : cr.components) {
            if (clLo[i] <= comp.left && comp.right <= clHi[i]) { contains = true; break; }
        }
        if (!contains) {
            return fail(CertStatus::Rejected,
                        "spurious-interval: claimed [" + c.claims[i].lo + ", " + c.claims[i].hi +
                        "] contains no threshold component under " + kInterpSpec);
        }
    }

    // Directed-rounding independent cross-check: its raw outward boxes must
    // contain the exact rational components (validates the float kernel and
    // gives a second recomputation record). The comparison uses the raw
    // long-double boxes against directed parses of the rational p=18 outward
    // tokens -- never a strtold of the lossy %.17Lg rendering.
    if (crosscheckDirected || engine == "directed") {
        try {
            CrossingResult dr = DirectedEngine::recompute(c.coords, c.values, c.threshold);
            v.engine = "rational+directed";
            if (dr.components.size() != cr.components.size()) {
                v.directedConsistent = false;
                v.reasons.push_back("directed cross-check component count mismatch: " +
                                    std::to_string(dr.components.size()) + " vs exact " +
                                    std::to_string(cr.components.size()));
            } else {
                for (size_t k = 0; k < cr.components.size(); ++k) {
                    const auto& ec = cr.components[k];
                    const auto& dc = dr.components[k];
                    directed_detail::RatRefBounds rb =
                        directed_detail::directedRatRefBounds(ec.left, ec.right);
                    bool enclosed = dc.hasDirBox &&
                        dc.dirLo <= rb.lo && dc.dirHi >= rb.hi;
                    if (!enclosed) {
                        v.directedConsistent = false;
                        v.reasons.push_back("directed enclosure not consistent with exact component " +
                                            std::to_string(k) + " (directed [" + dc.loDecimal +
                                            ", " + dc.hiDecimal + "] vs p=" +
                                            std::to_string(directed_detail::kCrossRefPrecision) +
                                            " rational outward reference [" + rb.loToken +
                                            ", " + rb.hiToken + "])");
                    }
                }
            }
        } catch (const std::exception& e) {
            v.directedConsistent = false;
            v.reasons.push_back(std::string("directed recomputation failed: ") + e.what());
        }
    }

    if (!v.directedConsistent) {
        v.status = CertStatus::Rejected;
    } else {
        v.status = CertStatus::Accepted;
    }
    v.elapsedNs = nowNanos() - t0;
    return v;
}

// One independently verifiable certificate unit (a JSON document plus source).
struct CertUnit {
    std::string source;
    std::string bytes;            // owned document bytes (plain files / JSONL)
    std::string frameError; // non-empty if a binary frame/CRC is corrupt
    uint32_t frameCrc = 0;  // stored CRC32 of a binary frame payload
    bool hasFrameCrc = false;
    // Zero-copy alternative: bytes live in a read-only mmap region kept alive
    // by `keepAlive` (shared MappedFile) for the lifetime of this unit/task.
    std::string_view bytesView{};
    std::shared_ptr<void> keepAlive{};
    bool hasView = false;

    // Document bytes to parse/checksum (view when zero-copy, else owned).
    std::string_view data() const { return hasView ? bytesView : std::string_view(bytes); }
};

inline constexpr char kBundleMagic[4] = {'F','K','C','B'};
inline constexpr char kCertMagic[4] = {'F','K','C','1'};

inline void putU16(std::string& b, uint16_t x) { b.push_back(char(x & 0xff)); b.push_back(char((x >> 8) & 0xff)); }
inline void putU32(std::string& b, uint32_t x) {
    b.push_back(char(x & 0xff)); b.push_back(char((x >> 8) & 0xff));
    b.push_back(char((x >> 16) & 0xff)); b.push_back(char((x >> 24) & 0xff));
}
inline uint16_t getU16(const std::string& b, size_t& p) {
    uint16_t x = (uint8_t)b[p] | ((uint16_t)(uint8_t)b[p+1] << 8); p += 2; return x;
}
inline uint32_t getU32(const std::string& b, size_t& p) {
    uint32_t x = (uint32_t)(uint8_t)b[p] | ((uint32_t)(uint8_t)b[p+1] << 8) |
                 ((uint32_t)(uint8_t)b[p+2] << 16) | ((uint32_t)(uint8_t)b[p+3] << 24);
    p += 4; return x;
}

// Frame a JSON certificate as FKC1 with CRC32.
inline std::string frameCert(const std::string& jsonBytes) {
    std::string out;
    out.append(kCertMagic, 4);
    putU16(out, 1);
    putU32(out, (uint32_t)jsonBytes.size());
    out += jsonBytes;
    putU32(out, crc32String(jsonBytes));
    return out;
}

// Build an FKCB bundle from JSON certificate documents.
inline std::string buildBundle(const std::vector<std::string>& jsonDocs) {
    std::string out;
    out.append(kBundleMagic, 4);
    putU16(out, 1);
    putU32(out, (uint32_t)jsonDocs.size());
    for (const auto& j : jsonDocs) {
        putU32(out, (uint32_t)j.size());
        out += j;
        putU32(out, crc32String(j));
    }
    return out;
}

// Expand a single input file into certificate units. A corrupt binary frame is
// returned as a unit with frameError so the batch runner can isolate it.
inline std::vector<CertUnit> loadUnitsFromFile(const fs::path& path) {
    std::string bytes = readFile(path);
    std::vector<CertUnit> units;
    auto isMagic = [&](const char* m) {
        return bytes.size() >= 4 && std::memcmp(bytes.data(), m, 4) == 0;
    };

    if (isMagic(kBundleMagic)) {
        size_t p = 4;
        if (bytes.size() < 10) throw std::runtime_error("truncated bundle header: " + path.string());
        uint16_t ver = getU16(bytes, p);
        uint32_t count = getU32(bytes, p);
        if (ver != 1) throw std::runtime_error("unsupported bundle version " + std::to_string(ver));
        for (uint32_t i = 0; i < count; ++i) {
            std::string src = path.string() + "#frame-" + std::to_string(i);
            if (p + 4 > bytes.size()) { units.push_back({src, "", "truncated frame length"}); break; }
            uint32_t len = getU32(bytes, p);
            if (p + len + 4 > bytes.size()) { units.push_back({src, "", "truncated frame payload"}); break; }
            std::string doc = bytes.substr(p, len); p += len;
            uint32_t crcStored = getU32(bytes, p);
            uint32_t crcCalc = crc32String(doc);
            if (crcStored != crcCalc) units.push_back({src, doc, "crc32 mismatch (frame corrupted)"});
            else units.push_back({src, std::move(doc), ""});
        }
        return units;
    }
    if (isMagic(kCertMagic)) {
        size_t p = 4;
        if (bytes.size() < 10) throw std::runtime_error("truncated cert frame: " + path.string());
        uint16_t ver = getU16(bytes, p); (void)ver;
        uint32_t len = getU32(bytes, p);
        std::string src = path.string();
        if (p + len + 4 > bytes.size()) { units.push_back({src, "", "truncated cert frame"}); return units; }
        std::string doc = bytes.substr(p, len); p += len;
        uint32_t crcStored = getU32(bytes, p);
        if (crcStored != crc32String(doc)) units.push_back({src, doc, "crc32 mismatch (cert frame corrupted)"});
        else units.push_back({src, std::move(doc), ""});
        return units;
    }

    // JSONL: one certificate object per non-empty line.
    std::string name = path.filename().string();
    bool jsonl = path.extension() == ".jsonl";
    if (jsonl) {
        size_t lineNo = 0, start = 0;
        while (start <= bytes.size()) {
            size_t nl = bytes.find('\n', start);
            std::string line = bytes.substr(start, nl == std::string::npos ? std::string::npos : nl - start);
            if (!line.empty() && line[line.size()-1] == '\r') line.pop_back();
            ++lineNo;
            if (!line.empty()) units.push_back({path.string() + "#line-" + std::to_string(lineNo), line, ""});
            if (nl == std::string::npos) break;
            start = nl + 1;
        }
        return units;
    }

    // Plain JSON certificate document (pretty or compact).
    units.push_back({path.string(), std::move(bytes), ""});
    return units;
}

} // namespace fkpp
