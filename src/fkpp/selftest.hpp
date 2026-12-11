// Built-in deterministic self-tests for the arithmetic, checksum and crossing
// machinery. Run via `cert_verifier selftest` or `fkpp_solve selftest`.
#pragma once
#include "cert.hpp"
#include <cstdio>
#include <iostream>

namespace fkpp {

inline int runSelfTest() {
    int failures = 0;
    auto check = [&](bool cond, const std::string& name, const std::string& detail = "") {
        if (cond) { std::cout << "  ok   " << name << "\n"; }
        else { ++failures; std::cout << "  FAIL " << name << " " << detail << "\n"; }
    };

    std::cout << "[selftest] bigint / rational\n";
    {
        UBig a = UBig::fromDigits("123456789");
        UBig b = UBig::fromDigits("987654321");
        UBig p = a * b;
        check(p.toDecimal() == "121932631112635269", "bigint multiplication", p.toDecimal());

        UBig big = UBig::fromDigits("1000000000000000000000000000000"); // 1e30
        UBig three(3);
        UBig rem;
        UBig q = big.divmod(three, rem);
        check(q.toDecimal() == "333333333333333333333333333333" && rem == UBig(1),
              "bigint single-limb division (1e30/3)", q.toDecimal() + " rem=" + rem.toDecimal());

        // Multi-limb divisor regression (the old Knuth body produced a wrong
        // quotient and a correction-overflow crash).
        {
            UBig a = UBig::fromDigits("1234567890123456789012345678901234567890");
            UBig b = UBig::fromDigits("98765432109876543210987654321");
            UBig r; UBig qq = a.divmod(b, r);
            check(qq.toDecimal() == "12499999886" &&
                  r.toDecimal() == "9259259400925925941327160484" &&
                  (qq * b + r) == a,
                  "bigint multi-limb division round-trip",
                  "q=" + qq.toDecimal() + " r=" + r.toDecimal());
            // Divisor larger than dividend -> quotient 0, remainder a.
            UBig small = UBig::fromDigits("12345");
            UBig bigb = UBig::fromDigits("6789012345678901234567890");
            UBig r2; UBig q2 = small.divmod(bigb, r2);
            check(q2.isZero() && r2 == small, "bigint division a<b");
            // Exact division.
            UBig x = UBig::fromDigits("1000000000000000000000000000000");
            UBig y = UBig::fromDigits("1000000000000000000"); // 1e18
            UBig r3; UBig q3 = x.divmod(y, r3);
            check(q3.toDecimal() == "1000000000000" && r3.isZero() && q3 * y == x,
                  "bigint exact multi-limb division", q3.toDecimal());
        }

        BigInt neg = BigInt::fromUBig(UBig::fromDigits("123"), true);
        check(neg.toDecimal() == "-123", "signed formatting", neg.toDecimal());

        Rat third = ratFromDecimal("0.3333333333333333333333");
        std::string lo = ratToOutwardDecimal(third, 18, true);
        std::string hi = ratToOutwardDecimal(third, 18, false);
        // Exact outward rounding of the 22-digit token at 18 fractional digits.
        check(lo == "0.333333333333333333" && hi == "0.333333333333333334",
              "rational outward decimal exact strings", lo + " .. " + hi);
        // Bracket containment must also hold.
        Rat rlo = ratFromDecimal(lo), rhi = ratFromDecimal(hi);
        check(rlo <= third && third <= rhi && lo.size() > 5, "rational outward brackets token",
              lo + " .. " + hi);

        Rat half = ratFromDecimal("0.5");
        check(ratToOutwardDecimal(half, 18, true) == "0.500000000000000000" &&
              ratToOutwardDecimal(half, 18, false) == "0.500000000000000000",
              "exact half outward decimal");

        Rat nz = ratFromDecimal("-0.0");
        check(nz.isZero() && decimalSign("-0.0") == 0, "negative zero normalizes to exact zero");
        Rat nz2 = ratFromDecimal("-0.0000");
        check(nz2.isZero(), "negative zero with fractional digits is zero");
    }

    std::cout << "[selftest] sha256 / crc\n";
    check(Sha256::hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sha256(empty)");
    check(Sha256::hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "sha256(abc)");
    check(crc32String("123456789") == 0xCBF43926u, "crc32(123456789)");

    std::cout << "[selftest] crossing semantics (the four required edge classes)\n";
    {
        // E1: a whole contiguous segment exactly equal to theta (plateau).
        std::vector<std::string> x = {"0","0.1","0.2","0.3","0.4","0.5","0.6","0.7","0.8","0.9","1"};
        std::vector<std::string> v = {"0.1","0.2","0.4","0.5","0.5","0.5","0.5","0.4","0.3","0.2","0.1"};
        auto cr = RationalEngine::recompute(x, v, "0.5");
        check(cr.components.size() == 1, "E1 plateau -> one component",
              "count=" + std::to_string(cr.components.size()));
        if (cr.components.size() == 1) {
            const auto& c = cr.components[0];
            check(c.kind == ComponentKind::Plateau, "E1 kind=plateau", kindName(c.kind));
            check(c.leftToken == "0.3" && c.rightToken == "0.6", "E1 spans samples 3..6",
                  c.leftToken + ".." + c.rightToken);
            check(c.loDecimal == "0.300000000000000000" && c.hiDecimal == "0.600000000000000000",
                  "E1 exact enclosure", c.loDecimal + ".." + c.hiDecimal);
        }
        auto dr = DirectedEngine::recompute(x, v, "0.5");
        check(dr.components.size() == 1, "E1 directed kernel one component");
    }
    {
        // E2a: one-step graze with a tiny overshoot at a single middle sample:
        // two strict interior roots bracket one grid step.
        std::vector<std::string> x = {"0","0.125","0.25","0.375","0.5","0.625","0.75","0.875","1"};
        std::vector<std::string> v = {"0.1","0.2","0.4","0.499999999999","0.500000000001",
                                      "0.499999999999","0.4","0.2","0.1"};
        auto cr = RationalEngine::recompute(x, v, "0.5");
        check(cr.components.size() == 2, "E2a overshoot graze -> two roots",
              "count=" + std::to_string(cr.components.size()));
        if (cr.components.size() == 2) {
            check(cr.components[0].kind == ComponentKind::InteriorRoot &&
                  cr.components[1].kind == ComponentKind::InteriorRoot, "E2a both interior");
            Rat r0lo = ratFromDecimal(cr.components[0].loDecimal);
            Rat r1hi = ratFromDecimal(cr.components[1].hiDecimal);
            Rat x4 = ratFromDecimal("0.5");
            check(r0lo < x4 && x4 < r1hi, "E2a roots straddle the graze node",
                  cr.components[0].loDecimal + " .. " + cr.components[1].hiDecimal);
        }
    }
    {
        // E2b: exact one-node touch (sample exactly theta, neighbors below).
        std::vector<std::string> x = {"0","0.25","0.5","0.75","1"};
        std::vector<std::string> v = {"0.1","0.4","0.5","0.4","0.1"};
        auto cr = RationalEngine::recompute(x, v, "0.5");
        check(cr.components.size() == 1, "E2b node touch -> one component",
              "count=" + std::to_string(cr.components.size()));
        if (cr.components.size() == 1) {
            check(cr.components[0].kind == ComponentKind::NodeTouch, "E2b kind=node-touch");
            check(cr.components[0].loDecimal == cr.components[0].hiDecimal ||
                  cr.components[0].left == cr.components[0].right, "E2b zero-width point");
        }
    }
    {
        // E4: negative-zero boundary value must be treated as zero.
        std::vector<std::string> x = {"0","0.25","0.5","0.75","1"};
        std::vector<std::string> v = {"-0.0","0.1","0.4","0.6","0.9"};
        auto cr = RationalEngine::recompute(x, v, "0.5");
        check(cr.components.size() == 1, "E4 -0 boundary -> exactly one crossing",
              "count=" + std::to_string(cr.components.size()));
        if (cr.components.size() == 1) {
            // crossing lies in segment [0.5,0.75]: r = 0.5 + (0.5-0.4)*(0.25)/(0.6-0.4)=0.625
            check(cr.components[0].loDecimal == "0.625000000000000000", "E4 root at 0.625",
                  cr.components[0].loDecimal);
        }
    }
    {
        // Hand-computed linear crossing.
        std::vector<std::string> x = {"0","1"};
        std::vector<std::string> v = {"0","1"};
        auto cr = RationalEngine::recompute(x, v, "0.5");
        check(cr.components.size() == 1 &&
              cr.components[0].loDecimal == "0.500000000000000000",
              "linear midpoint root exact", cr.components.size() ? cr.components[0].loDecimal : "none");
    }
    {
        // Directed boxes must be sound against exact components on mixed cases.
        std::vector<std::string> x = {"0","0.1","0.2","0.3","0.4","0.5","0.6","0.7","0.8","0.9","1"};
        std::vector<std::string> v = {"-0.0","0.05","0.2","0.4","0.499999999999","0.5",
                                      "0.500000000001","0.6","0.8","0.95","1"};
        auto exact = RationalEngine::recompute(x, v, "0.5");
        auto dir = DirectedEngine::recompute(x, v, "0.5");
        bool sound = dir.components.size() >= exact.components.size();
        for (size_t i = 0; i < exact.components.size() && sound; ++i) {
            long double elo = std::strtold(exact.components[i].loDecimal.c_str(), nullptr);
            long double ehi = std::strtold(exact.components[i].hiDecimal.c_str(), nullptr);
            long double dlo = std::strtold(dir.components[i].loDecimal.c_str(), nullptr);
            long double dhi = std::strtold(dir.components[i].hiDecimal.c_str(), nullptr);
            if (dlo > elo + 1e-15L || dhi < ehi - 1e-15L) sound = false;
        }
        check(sound, "directed enclosures contain rational components");
    }

    std::cout << "[selftest] certificate issue / verify / tamper\n";
    {
        Cert c;
        c.certId = "selftest-1"; c.probeId = "P-SELF";
        c.coords = {"0","0.5","1"};
        c.values = {"0.1","0.5","0.9"}; // node touch at 0.5 (middle == theta)
        c.threshold = "0.5"; c.metricVersion = "v1"; c.metricName = "selftest";
        c.claims.push_back({"C1", "0.500000000000000000", "0.500000000000000000"});
        std::string doc = serializeCert(c);
        Cert parsed; std::string err;
        bool okParse = parseCertDocument(doc, "selftest", parsed, err);
        check(okParse, "serialized cert parses and checksum verifies", err);
        if (okParse) {
            Verdict v = adjudicate(parsed, nullptr, "rational", false);
            check(v.status == CertStatus::Accepted, "valid cert accepted",
                  v.reasons.empty() ? "" : v.reasons[0]);
        }
        // Tamper a value byte without updating checksum -> corrupt.
        std::string bad = doc;
        size_t pos = bad.find("0.9");
        if (pos != std::string::npos) bad[pos] = '8';
        Cert badParsed; std::string badErr;
        bool badOk = parseCertDocument(bad, "bad", badParsed, badErr);
        check(!badOk && badErr.find("checksum") != std::string::npos,
              "byte tamper detected by checksum", badErr);
        // Semantic tamper with recomputed checksum: narrow the claim to empty.
        Cert tampered = c;
        tampered.claims[0].lo = "0.49"; tampered.claims[0].hi = "0.49";
        // Rebuild checksum via parse path: serializeCert computes fresh checksum.
        std::string tamDoc = serializeCert(tampered);
        Cert tp; std::string terr;
        check(parseCertDocument(tamDoc, "tam", tp, terr), "tampered cert has valid checksum", terr);
        if (!terr.empty()) {
            Verdict tv = adjudicate(tp, nullptr);
            check(tv.status == CertStatus::Rejected && !tv.reasons.empty() &&
                  tv.reasons[0].find("missing-enclosure") != std::string::npos,
                  "narrowed claim rejected semantically", tv.reasons.empty() ? "" : tv.reasons[0]);
        }
        // Spurious interval alongside the valid covering claim: completeness
        // passes, so soundness must flag the extra interval.
        Cert sp = c;
        sp.claims.push_back({"C2", "0.01", "0.02"});
        std::string spDoc = serializeCert(sp);
        Cert spp; std::string sperr;
        if (parseCertDocument(spDoc, "sp", spp, sperr)) {
            Verdict sv = adjudicate(spp, nullptr);
            check(sv.status == CertStatus::Rejected &&
                  !sv.reasons.empty() &&
                  sv.reasons[0].find("spurious-interval") != std::string::npos,
                  "spurious claim rejected", sv.reasons.empty() ? "" : sv.reasons[0]);
        } else {
            check(false, "spurious claim cert parses", sperr);
        }
        // A claim that merely OVER-covers the unique component is still sound
        // (its box contains the component); tightness is the issuer's job,
        // and outward-rounded bounds are the contract's canonical claims.
        Cert over = c;
        over.claims[0].lo = "0.49"; over.claims[0].hi = "0.51";
        std::string overDoc = serializeCert(over);
        Cert overp; std::string overerr;
        if (parseCertDocument(overDoc, "over", overp, overerr)) {
            Verdict ov = adjudicate(overp, nullptr);
            check(ov.status == CertStatus::Accepted, "over-covering claim accepted",
                  ov.reasons.empty() ? "" : ov.reasons[0]);
        } else {
            check(false, "over-cover cert parses", overerr);
        }
    }

    std::cout << (failures == 0 ? "[selftest] ALL TESTS PASSED\n"
                                : "[selftest] " + std::to_string(failures) + " FAILURES\n");
    return failures == 0 ? 0 : 1;
}

} // namespace fkpp
