// Threshold-crossing enclosure engine for the DECLARED DISCRETE interpolation
// specification: piecewise-linear interpolation of the encoded probe samples
// with exact decimal coordinates/values and an exact decimal threshold.
//
// Two independent recomputation kernels are provided:
//   * recomputeRational  - exact rational arithmetic (bigint.hpp); this is the
//                          verifier's default acceptance oracle.
//   * recomputeDirected  - IEEE-754 directed-rounding long-double interval
//                          arithmetic producing sound outward float enclosures
//                          (independent cross-check kernel).
//
// Both reason ONLY about the discrete interpolation of the certificate data.
// Neither is, or may be reported as, an error guarantee for the continuous
// Fisher-KPP PDE solution.
#pragma once

#include "bigint.hpp"
#include <cmath>
#include <cfenv>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>
#include <stdexcept>

namespace fkpp {

constexpr int kOutPrecision = 18; // decimal digits after the point for tight
                                  // rational outward enclosures

enum class ComponentKind { InteriorRoot, NodeTouch, Plateau };

inline const char* kindName(ComponentKind k) {
    switch (k) {
        case ComponentKind::InteriorRoot: return "interior-crossing";
        case ComponentKind::NodeTouch: return "node-touch";
        case ComponentKind::Plateau: return "threshold-plateau";
    }
    return "unknown";
}

struct CrossingComponent {
    ComponentKind kind = ComponentKind::InteriorRoot;
    Rat left;                 // exact left endpoint of the level-set component
    Rat right;                // exact right endpoint (== left for point roots)
    std::string loDecimal;    // sound outward decimal enclosure (lower)
    std::string hiDecimal;    // sound outward decimal enclosure (upper)
    std::string leftToken;    // original token when endpoint is a sample coord
    std::string rightToken;
    int firstIndex = -1;      // first sample index involved
    int lastIndex = -1;       // last sample index involved
    // Raw outward long-double box produced by the DirectedEngine. The decimal
    // strings above are only a human-readable, lossy (%.17Lg) rendering; all
    // sound cross-kernel comparisons use these raw values so a 17-significant
    // digit serialization cannot manufacture a false mismatch.
    long double dirLo = 0.0L;
    long double dirHi = 0.0L;
    bool hasDirBox = false;
};

struct CrossingResult {
    std::vector<CrossingComponent> components;
    std::vector<std::string> diagnostics;
};

struct RationalEngine {
    // Exact recomputation of all connected components of {x : PL(x) == theta}
    // from decimal token strings. `formatBounds=false` skips the (somewhat
    // costly) outward decimal string conversion; the exact Rat endpoints are
    // always populated and suffice for adjudication containment checks.
    static CrossingResult recompute(const std::vector<std::string>& xs,
                                    const std::vector<std::string>& vs,
                                    const std::string& thetaTok,
                                    int outPrec = kOutPrecision,
                                    bool formatBounds = true) {
        CrossingResult res;
        const size_t n = xs.size();
        if (n < 2) throw std::runtime_error("probe needs at least 2 samples");
        std::vector<Rat> X(n), V(n);
        for (size_t i = 0; i < n; ++i) {
            X[i] = ratFromDecimal(xs[i]);
            V[i] = ratFromDecimal(vs[i]);
        }
        Rat T = ratFromDecimal(thetaTok);
        return recomputeRats(X, V, T, &xs, outPrec, formatBounds);
    }

    // Core topology + merge over already-parsed exact rationals. `xTokens`,
    // when provided, supplies the original coordinate spellings for the
    // degenerate-component token fields.
    static CrossingResult recomputeRats(const std::vector<Rat>& X,
                                        const std::vector<Rat>& V,
                                        const Rat& T,
                                        const std::vector<std::string>* xTokens,
                                        int outPrec, bool formatBounds) {
        CrossingResult res;
        const size_t n = X.size();
        if (n < 2) throw std::runtime_error("probe needs at least 2 samples");

        // Coordinates must be strictly increasing for the PL parameterization.
        for (size_t i = 1; i < n; ++i)
            if (!(X[i - 1] < X[i]))
                throw std::runtime_error("probe coordinates must be strictly increasing");

        struct Event { Rat l, r; ComponentKind kind; int i0, i1; };
        std::vector<Event> events;

        auto addPoint = [&](const Rat& x, ComponentKind k, int idx) {
            events.push_back({x, x, k, idx, idx});
        };

        for (size_t i = 0; i < n; ++i) {
            if (V[i] == T) addPoint(X[i], ComponentKind::NodeTouch, (int)i);
        }
        for (size_t i = 0; i + 1 < n; ++i) {
            bool eq0 = (V[i] == T), eq1 = (V[i + 1] == T);
            if (eq0 && eq1) {
                events.push_back({X[i], X[i + 1], ComponentKind::Plateau, (int)i, (int)(i + 1)});
            } else if (!eq0 && !eq1) {
                int s0 = (V[i] < T) ? -1 : 1;
                int s1 = (V[i + 1] < T) ? -1 : 1;
                if (s0 != s1) {
                    // r = x_i + (T - v_i)(x_{i+1} - x_i) / (v_{i+1} - v_i)
                    Rat num = (T - V[i]) * (X[i + 1] - X[i]);
                    Rat den = V[i + 1] - V[i];
                    Rat root = X[i] + num / den;
                    events.push_back({root, root, ComponentKind::InteriorRoot,
                                      (int)i, (int)(i + 1)});
                }
            }
            // Cases with exactly one endpoint equal to theta are already
            // represented by the node event at that endpoint.
        }

        // Merge closed events that touch or overlap into connected components.
        std::sort(events.begin(), events.end(), [](const Event& a, const Event& b) {
            if (a.l < b.l) return true;
            if (b.l < a.l) return false;
            return a.r < b.r;
        });

        struct Merged { Rat l, r; ComponentKind kind; int i0, i1; };
        std::vector<Merged> merged;
        for (const auto& e : events) {
            if (merged.empty() || merged.back().r < e.l) {
                merged.push_back({e.l, e.r, e.kind, e.i0, e.i1});
            } else {
                if (merged.back().r < e.r) merged.back().r = e.r;
                merged.back().i0 = std::min(merged.back().i0, e.i0);
                merged.back().i1 = std::max(merged.back().i1, e.i1);
                if (e.kind == ComponentKind::Plateau) merged.back().kind = ComponentKind::Plateau;
                else if (merged.back().kind == ComponentKind::InteriorRoot &&
                         e.kind == ComponentKind::NodeTouch)
                    merged.back().kind = ComponentKind::NodeTouch;
                else if (merged.back().kind == ComponentKind::NodeTouch &&
                         e.kind == ComponentKind::Plateau)
                    merged.back().kind = ComponentKind::Plateau;
            }
        }

        for (const auto& m : merged) {
            CrossingComponent c;
            c.kind = m.kind;
            c.left = m.l; c.right = m.r;
            c.firstIndex = m.i0; c.lastIndex = m.i1;
            if (formatBounds) {
                c.loDecimal = ratToOutwardDecimal(m.l, outPrec, true);
                c.hiDecimal = ratToOutwardDecimal(m.r, outPrec, false);
            }
            // Preserve exact sample-coordinate tokens for degenerate components.
            if (m.kind != ComponentKind::InteriorRoot && xTokens) {
                c.leftToken = (*xTokens)[std::max(0, m.i0)];
                c.rightToken = (*xTokens)[std::min<int>(n - 1, m.i1)];
            }
            res.components.push_back(std::move(c));
        }
        return res;
    }
};

// ---------------------------------------------------------------------------
// Directed-rounding kernel (independent floating recomputation).
// ---------------------------------------------------------------------------

struct DInterval { long double lo = 0, hi = 0; };

namespace directed_detail {

inline long double parseDown(const std::string& tok) {
    int old = std::fegetround();
    std::fesetround(FE_DOWNWARD);
    char* end = nullptr;
    long double v = std::strtold(tok.c_str(), &end);
    std::fesetround(old);
    if (end && *end != '\0') throw std::runtime_error("directed parse failed: " + tok);
    // One-ulp safety widening against conversion/implementation edge cases.
    return std::nextafter(v, -std::numeric_limits<long double>::infinity());
}
inline long double parseUp(const std::string& tok) {
    int old = std::fegetround();
    std::fesetround(FE_UPWARD);
    char* end = nullptr;
    long double v = std::strtold(tok.c_str(), &end);
    std::fesetround(old);
    if (end && *end != '\0') throw std::runtime_error("directed parse failed: " + tok);
    return std::nextafter(v, +std::numeric_limits<long double>::infinity());
}

inline DInterval fromToken(const std::string& t) { return {parseDown(t), parseUp(t)}; }

inline DInterval add(const DInterval& a, const DInterval& b) {
    DInterval r;
    std::fesetround(FE_DOWNWARD); r.lo = a.lo + b.lo;
    std::fesetround(FE_UPWARD);   r.hi = a.hi + b.hi;
    std::fesetround(FE_TONEAREST);
    return r;
}
inline DInterval sub(const DInterval& a, const DInterval& b) {
    DInterval r;
    std::fesetround(FE_DOWNWARD); r.lo = a.lo - b.hi;
    std::fesetround(FE_UPWARD);   r.hi = a.hi - b.lo;
    std::fesetround(FE_TONEAREST);
    return r;
}
inline DInterval mul(const DInterval& a, const DInterval& b) {
    DInterval r;
    std::fesetround(FE_DOWNWARD);
    long double p1 = a.lo * b.lo, p2 = a.lo * b.hi, p3 = a.hi * b.lo, p4 = a.hi * b.hi;
    r.lo = std::min(std::min(p1, p2), std::min(p3, p4));
    std::fesetround(FE_UPWARD);
    p1 = a.lo * b.lo; p2 = a.lo * b.hi; p3 = a.hi * b.lo; p4 = a.hi * b.hi;
    r.hi = std::max(std::max(p1, p2), std::max(p3, p4));
    std::fesetround(FE_TONEAREST);
    return r;
}
inline DInterval div(const DInterval& a, const DInterval& b) {
    // Caller guarantees the denominator interval excludes zero (exact sign
    // classification already established the segment is a strict crossing).
    DInterval r;
    std::fesetround(FE_DOWNWARD);
    long double q1 = a.lo / b.lo, q2 = a.lo / b.hi, q3 = a.hi / b.lo, q4 = a.hi / b.hi;
    r.lo = std::min(std::min(q1, q2), std::min(q3, q4));
    std::fesetround(FE_UPWARD);
    q1 = a.lo / b.lo; q2 = a.lo / b.hi; q3 = a.hi / b.lo; q4 = a.hi / b.hi;
    r.hi = std::max(std::max(q1, q2), std::max(q3, q4));
    std::fesetround(FE_TONEAREST);
    return r;
}

inline std::string ldToDecimal(long double x) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.17Lg", x);
    return std::string(buf);
}

// Precision of the high-precision rational refinement used as the reference
// bracket for the cross-kernel enclosure test. The issued/claim bounds stay at
// p=kOutPrecision (18); the cross-check needs a finer grid because at small
// coordinate magnitudes the p=18 decimal grid (1e-18) is much coarser than an
// 80-bit long-double ulp (~7e-21 near 0.09), so the p=18 floor/ceil tokens can
// lie tens of ulps outside the exact endpoint and make a sound directed box
// look too tight. p=40 makes the decimal grid far sub-ulp at every magnitude
// the probe coordinates use, while remaining exact integer scaling.
constexpr int kCrossRefPrecision = 40;

struct RatRefBounds {
    long double lo;       // directed-parsed, one-ulp-widened lower reference
    long double hi;       // directed-parsed, one-ulp-widened upper reference
    std::string loToken;  // signed floor at kCrossRefPrecision
    std::string hiToken;  // signed ceil at kCrossRefPrecision
};

// Build the sound high-precision rational reference bracket for an exact
// component endpoint interval: floor_p(l) <= l and ceil_p(r) >= r as Rats,
// then directed parsing plus the one-ulp widening in parseDown/parseUp gives
// refLo <= l and refHi >= r as long doubles.
inline RatRefBounds directedRatRefBounds(const Rat& exactLo, const Rat& exactHi,
                                         int refPrec = kCrossRefPrecision) {
    RatRefBounds rb;
    rb.loToken = ratToOutwardDecimal(exactLo, refPrec, true);
    rb.hiToken = ratToOutwardDecimal(exactHi, refPrec, false);
    rb.lo = parseDown(rb.loToken);
    rb.hi = parseUp(rb.hiToken);
    return rb;
}

// Sound consistency test between a raw directed-rounding box and an exact
// rational component endpoint interval.
//
// The reference is a p=kCrossRefPrecision signed floor/ceil refinement of the
// exact Rats parsed under directed rounding and widened by one ulp on each
// side (see directedRatRefBounds). The DirectedEngine box is itself built with
// outward directed interval arithmetic plus extra ulp padding, so it is
// expected to be at least as outward as this tight reference bracket. The test
// is therefore a genuine dual-kernel enclosure check: a failure means the
// independent float kernel does not enclose the exact discrete component (a
// real defect), never a string-round-trip artifact.
inline bool directedBoxEnclosesRat(long double dlo, long double dhi,
                                   const Rat& exactLo, const Rat& exactHi,
                                   int refPrec = kCrossRefPrecision) {
    if (!std::isfinite(dlo) || !std::isfinite(dhi) || dlo > dhi) return false;
    RatRefBounds rb = directedRatRefBounds(exactLo, exactHi, refPrec);
    return dlo <= rb.lo && dhi >= rb.hi;
}

// Same test against the rational engine's already-formatted p=18 bounds
// (used only where the issued p=18 tokens themselves are the contract).
inline bool directedBoxEnclosesDecimalBounds(long double dlo, long double dhi,
                                            const std::string& loTok,
                                            const std::string& hiTok) {
    if (!std::isfinite(dlo) || !std::isfinite(dhi) || dlo > dhi) return false;
    long double refLo = parseDown(loTok);
    long double refHi = parseUp(hiTok);
    return dlo <= refLo && dhi >= refHi;
}

} // namespace directed_detail

struct DirectedEngine {
    // Independent directed-rounding recomputation. Topology (which segments
    // contain level-set pieces) is decided by exact rational comparison of
    // the encoded decimal tokens against the threshold; every numeric bound
    // is then evaluated with outward-directed long-double interval
    // arithmetic. This is an independent arithmetic kernel, not a PDE claim.
    static CrossingResult recompute(const std::vector<std::string>& xs,
                                    const std::vector<std::string>& vs,
                                    const std::string& thetaTok) {
        CrossingResult res;
        const size_t n = xs.size();
        std::vector<DInterval> X(n), V(n);
        for (size_t i = 0; i < n; ++i) { X[i] = directed_detail::fromToken(xs[i]); V[i] = directed_detail::fromToken(vs[i]); }
        DInterval T = directed_detail::fromToken(thetaTok);

        // Topology is decided by EXACT rational comparison of each encoded
        // sample against the exact decimal threshold (the float intervals are
        // used only for the numeric bounds). Returns -1/0/+1 like Rat::cmp.
        Rat TRat = ratFromDecimal(thetaTok);
        auto cmpTheta = [&](const std::string& tok) -> int {
            Rat r = ratFromDecimal(tok);
            if (r < TRat) return -1;
            if (TRat < r) return 1;
            return 0;
        };

        struct DRaw { DInterval box; ComponentKind kind; int i0, i1; };
        std::vector<DRaw> raws;

        // Node / plateau pieces get their coordinate intervals directly.
        for (size_t i = 0; i < n; ++i) {
            if (cmpTheta(vs[i]) == 0)
                raws.push_back({X[i], ComponentKind::NodeTouch, (int)i, (int)i});
        }
        for (size_t i = 0; i + 1 < n; ++i) {
            int c0 = cmpTheta(vs[i]);
            int c1 = cmpTheta(vs[i + 1]);
            if (c0 == 0 && c1 == 0) {
                DInterval box;
                box.lo = X[i].lo; box.hi = X[i + 1].hi; // outward span
                raws.push_back({box, ComponentKind::Plateau, (int)i, (int)(i + 1)});
            } else if (c0 != 0 && c1 != 0 && c0 * c1 < 0) {
                    DInterval dTmV = directed_detail::sub(T, V[i]);
                    DInterval dDX = directed_detail::sub(X[i + 1], X[i]);
                    DInterval dDV = directed_detail::sub(V[i + 1], V[i]);
                    DInterval ratio = directed_detail::div(directed_detail::mul(dTmV, dDX), dDV);
                    DInterval root = directed_detail::add(X[i], ratio);
                    // Extra conservative ulp padding (4 ulps each side).
                    root.lo = std::nextafter(root.lo, -std::numeric_limits<long double>::infinity());
                    root.lo = std::nextafter(root.lo, -std::numeric_limits<long double>::infinity());
                    root.lo = std::nextafter(root.lo, -std::numeric_limits<long double>::infinity());
                    root.lo = std::nextafter(root.lo, -std::numeric_limits<long double>::infinity());
                    root.hi = std::nextafter(root.hi, +std::numeric_limits<long double>::infinity());
                    root.hi = std::nextafter(root.hi, +std::numeric_limits<long double>::infinity());
                    root.hi = std::nextafter(root.hi, +std::numeric_limits<long double>::infinity());
                    root.hi = std::nextafter(root.hi, +std::numeric_limits<long double>::infinity());
                    raws.push_back({root, ComponentKind::InteriorRoot, (int)i, (int)(i + 1)});
            }
        }

        // Merge by interval overlap on the RAW float boxes (conservative
        // union). Raw endpoints are carried on the emitted component so the
        // cross-kernel containment test never round-trips through %.17Lg.
        std::sort(raws.begin(), raws.end(), [](const DRaw& a, const DRaw& b) {
            if (a.box.lo != b.box.lo) return a.box.lo < b.box.lo;
            return a.box.hi < b.box.hi;
        });
        auto emitComponent = [](CrossingComponent& c, const DInterval& box,
                                ComponentKind kind, int i0, int i1) {
            c.kind = kind;
            c.dirLo = box.lo;
            c.dirHi = box.hi;
            c.hasDirBox = true;
            c.loDecimal = directed_detail::ldToDecimal(box.lo);
            c.hiDecimal = directed_detail::ldToDecimal(box.hi);
            c.firstIndex = i0;
            c.lastIndex = i1;
        };
        for (const auto& r : raws) {
            if (res.components.empty()) {
                CrossingComponent c;
                emitComponent(c, r.box, r.kind, r.i0, r.i1);
                res.components.push_back(std::move(c));
            } else {
                CrossingComponent& last = res.components.back();
                if (r.box.lo <= last.dirHi) {
                    // Overlapping/touching boxes: union the raw outward boxes.
                    last.dirLo = std::min(last.dirLo, r.box.lo);
                    last.dirHi = std::max(last.dirHi, r.box.hi);
                    last.loDecimal = directed_detail::ldToDecimal(last.dirLo);
                    last.hiDecimal = directed_detail::ldToDecimal(last.dirHi);
                    last.firstIndex = std::min(last.firstIndex, r.i0);
                    last.lastIndex = std::max(last.lastIndex, r.i1);
                    // Same kind precedence as the exact merge: plateau wins.
                    if (r.kind == ComponentKind::Plateau ||
                        last.kind == ComponentKind::Plateau)
                        last.kind = ComponentKind::Plateau;
                    else if (r.kind == ComponentKind::NodeTouch ||
                             last.kind == ComponentKind::NodeTouch)
                        last.kind = ComponentKind::NodeTouch;
                } else {
                    CrossingComponent c;
                    emitComponent(c, r.box, r.kind, r.i0, r.i1);
                    res.components.push_back(std::move(c));
                }
            }
        }
        return res;
    }
};

} // namespace fkpp
