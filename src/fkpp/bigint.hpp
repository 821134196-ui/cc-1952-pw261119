// Minimal arbitrary-precision signed integer and rational arithmetic.
// Zero external dependencies. Base 2^32 unsigned limbs; Knuth Algorithm D
// division. Used by the certificate verifier's exact "rational refinement"
// recomputation and by the issuer's tight enclosure construction.
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>
#include <algorithm>
#include <stdexcept>

namespace fkpp {

static constexpr uint64_t kBase = 1ULL << 32;

struct UBig {
    std::vector<uint32_t> d; // little-endian; normalized (d empty == zero)

    UBig() = default;
    explicit UBig(uint64_t x) {
        if (x == 0) return;
        while (x) { d.push_back((uint32_t)x); x >>= 32; }
    }
    static UBig zero() { return UBig(); }
    bool isZero() const { return d.empty(); }
    void norm() { while (!d.empty() && d.back() == 0) d.pop_back(); }

    static int cmp(const UBig& a, const UBig& b) {
        if (a.d.size() != b.d.size()) return a.d.size() < b.d.size() ? -1 : 1;
        for (size_t i = a.d.size(); i-- > 0;)
            if (a.d[i] != b.d[i]) return a.d[i] < b.d[i] ? -1 : 1;
        return 0;
    }
    int cmp(const UBig& b) const { return cmp(*this, b); }
    bool operator<(const UBig& b) const { return cmp(*this, b) < 0; }
    bool operator>(const UBig& b) const { return cmp(*this, b) > 0; }
    bool operator<=(const UBig& b) const { return cmp(*this, b) <= 0; }
    bool operator>=(const UBig& b) const { return cmp(*this, b) >= 0; }
    bool operator==(const UBig& b) const { return cmp(*this, b) == 0; }
    bool operator!=(const UBig& b) const { return cmp(*this, b) != 0; }

    UBig operator+(const UBig& b) const {
        UBig r;
        r.d.resize(std::max(d.size(), b.d.size()), 0);
        uint64_t carry = 0;
        for (size_t i = 0; i < r.d.size(); ++i) {
            uint64_t t = carry + (i < d.size() ? d[i] : 0) + (i < b.d.size() ? b.d[i] : 0);
            r.d[i] = (uint32_t)t;
            carry = t >> 32;
        }
        if (carry) r.d.push_back((uint32_t)carry);
        r.norm();
        return r;
    }

    // Requires *this >= b.
    UBig operator-(const UBig& b) const {
        UBig r;
        r.d.resize(d.size(), 0);
        int64_t borrow = 0;
        for (size_t i = 0; i < d.size(); ++i) {
            int64_t t = (int64_t)d[i] - borrow - (i < b.d.size() ? (int64_t)b.d[i] : 0);
            if (t < 0) { t += (int64_t)kBase; borrow = 1; } else borrow = 0;
            r.d[i] = (uint32_t)t;
        }
        r.norm();
        return r;
    }

    UBig operator*(uint64_t x) const {
        if (x == 0 || isZero()) return UBig();
        UBig r;
        r.d.resize(d.size(), 0);
        uint64_t carry = 0;
        for (size_t i = 0; i < d.size(); ++i) {
            uint64_t t = (uint64_t)d[i] * x + carry; // x < 2^32 for callers; keep safe
            r.d[i] = (uint32_t)t;
            carry = t >> 32;
        }
        while (carry) { r.d.push_back((uint32_t)carry); carry >>= 32; }
        r.norm();
        return r;
    }

    // In-place r = r * mul + add. `mul` is a small constant (< 1e10 in this
    // project) and `add` is a small digit/chunk value; limb vectors grow only
    // when a carry appears, avoiding a fresh allocation per decimal digit.
    void mulSmallAdd(uint64_t mul, uint64_t add) {
        uint64_t carry = add;
        for (size_t i = 0; i < d.size(); ++i) {
            uint64_t t = (uint64_t)d[i] * mul + carry;
            d[i] = (uint32_t)t;
            carry = t >> 32;
        }
        while (carry) { d.push_back((uint32_t)carry); carry >>= 32; }
        norm();
    }
    void mulSmall(uint64_t x) { mulSmallAdd(x, 0); }

    UBig operator*(const UBig& b) const {
        if (isZero() || b.isZero()) return UBig();
        UBig r;
        r.d.assign(d.size() + b.d.size(), 0);
        for (size_t i = 0; i < d.size(); ++i) {
            uint64_t carry = 0;
            for (size_t j = 0; j < b.d.size(); ++j) {
                uint64_t t = (uint64_t)r.d[i + j] + (uint64_t)d[i] * b.d[j] + carry;
                r.d[i + j] = (uint32_t)t;
                carry = t >> 32;
            }
            size_t k = i + b.d.size();
            while (carry) {
                uint64_t t = (uint64_t)r.d[k] + carry;
                r.d[k] = (uint32_t)t;
                carry = t >> 32;
                ++k;
                if (k >= r.d.size()) r.d.push_back(0);
            }
        }
        r.norm();
        return r;
    }

    // Divide by a single 32-bit limb; returns quotient and remainder.
    UBig divSmall(uint32_t divisor, uint32_t& rem) const {
        if (divisor == 0) throw std::runtime_error("division by zero");
        UBig q;
        q.d.resize(d.size(), 0);
        uint64_t R = 0;
        for (size_t i = d.size(); i-- > 0;) {
            uint64_t cur = (R << 32) | d[i];
            q.d[i] = (uint32_t)(cur / divisor);
            R = cur % divisor;
        }
        rem = (uint32_t)R;
        q.norm();
        return q;
    }

    // Bitwise restoring long division (base 2^32 limbs). Correct for every
    // positive divisor, including unnormalized multi-limb ones. The dividend
    // bits are consumed MSB-first; the invariant rem < b holds after each
    // emitted quotient bit. Sizes here are small (decimal tokens <= ~60 digits
    // in this project), so the O(bitlen(a)*limblen(b)) cost is negligible.
    UBig divmod(const UBig& b, UBig& r) const {
        if (b.isZero()) throw std::runtime_error("division by zero");
        int c = cmp(*this, b);
        if (c < 0) { r = *this; return UBig(); }
        if (c == 0) { r = UBig(); return UBig(1); }
        if (b.d.size() == 1) {
            uint32_t rem;
            UBig q = divSmall(b.d[0], rem);
            r = UBig(rem);
            return q;
        }

        // Bit length of the dividend (>= 1 because *this > b > 0).
        int abit = (int)d.size() * 32;
        uint32_t t = d.back();
        while ((t & 0x80000000u) == 0) { t <<= 1; --abit; }

        const size_t nb = b.d.size();
        std::vector<uint32_t> rem(nb, 0); // remainder limbs, always < b
        const size_t qWords = (size_t(abit) + 31) / 32;
        std::vector<uint32_t> qd(qWords, 0);

        for (int step = 0; step < abit; ++step) {
            int bitPos = abit - 1 - step; // dividend bit position, LSB = 0
            uint32_t aBit = (d[bitPos / 32] >> (bitPos % 32)) & 1u;

            // rem = (rem << 1) | aBit, propagated low limb -> high limb.
            uint64_t carry = aBit;
            for (size_t i = 0; i < nb; ++i) {
                uint64_t cur = (uint64_t(rem[i]) << 1) | carry;
                rem[i] = (uint32_t)cur;
                carry = cur >> 32;
            }
            uint32_t overflow = (uint32_t)carry; // bit past top remainder limb

            // Decide whether rem >= b (equality must subtract too: it yields
            // remainder zero and quotient bit 1, i.e. exact division).
            bool ge;
            if (overflow) {
                ge = true;
            } else {
                int cmp = 0; // -1: rem < b, +1: rem > b, 0: equal
                for (size_t i = nb; i-- > 0;) {
                    if (rem[i] != b.d[i]) {
                        cmp = rem[i] < b.d[i] ? -1 : 1;
                        break;
                    }
                }
                ge = cmp >= 0;
            }

            uint32_t qbit = 0;
            if (ge) {
                qbit = 1;
                // rem -= b across nb limbs (borrow propagates upward).
                int64_t borrow = 0;
                for (size_t i = 0; i < nb; ++i) {
                    int64_t cur = (int64_t)rem[i] - borrow - (int64_t)b.d[i];
                    if (cur < 0) { cur += (int64_t)kBase; borrow = 1; }
                    else borrow = 0;
                    rem[i] = (uint32_t)cur;
                }
                // The final borrow (together with `overflow`) must balance;
                // the comparison above guarantees the subtraction is valid.
                (void)borrow;
            }

            // The emitted quotient bit is Q's bit at position abit-1-step.
            if (qbit) {
                int qPos = abit - 1 - step;
                qd[qPos / 32] |= uint32_t(1) << (qPos % 32);
            }
        }

        UBig q;
        q.d = std::move(qd);
        q.norm();
        r.d = std::move(rem);
        r.norm();
        return q;
    }

    UBig operator/(const UBig& b) const { UBig r; return divmod(b, r); }
    UBig operator%(const UBig& b) const { UBig r; divmod(b, r); return r; }

    std::string toDecimal() const {
        if (isZero()) return "0";
        UBig cur = *this;
        std::string out;
        while (!cur.isZero()) {
            uint32_t rem;
            cur = cur.divSmall(10, rem);
            out.push_back(char('0' + rem));
        }
        std::reverse(out.begin(), out.end());
        return out;
    }

    // Parse unsigned decimal digits (no sign, no exponent). Digits are
    // accumulated in 9-digit chunks (10^9 < 2^32) with in-place limb math,
    // which is exact and far cheaper than one multiply-add per character.
    static UBig fromDigits(std::string_view s) {
        static constexpr uint64_t kPow10[10] = {
            1ULL, 10ULL, 100ULL, 1000ULL, 10000ULL, 100000ULL,
            1000000ULL, 10000000ULL, 100000000ULL, 1000000000ULL};
        UBig r;
        r.d.reserve(8);
        size_t i = 0;
        while (i < s.size()) {
            uint64_t chunk = 0;
            unsigned nd = 0;
            while (i < s.size() && nd < 9) {
                char c = s[i];
                if (c < '0' || c > '9') throw std::runtime_error("bad decimal digit");
                chunk = chunk * 10 + (uint64_t)(c - '0');
                ++nd;
                ++i;
            }
            r.mulSmallAdd(kPow10[nd], chunk);
        }
        return r;
    }
};

struct BigInt {
    bool neg = false;
    UBig mag;

    BigInt() = default;
    BigInt(int64_t x) {
        if (x < 0) { neg = true; mag = UBig((uint64_t)(-x)); }
        else mag = UBig((uint64_t)x);
    }
    static BigInt fromUBig(const UBig& m, bool negative) {
        BigInt r; r.mag = m; r.neg = negative && !m.isZero(); return r;
    }
    bool isZero() const { return mag.isZero(); }
    void normalizeSign() { if (mag.isZero()) neg = false; }

    static int cmpAbs(const BigInt& a, const BigInt& b) { return UBig::cmp(a.mag, b.mag); }

    friend bool operator==(const BigInt& a, const BigInt& b) {
        if (a.neg != b.neg) return a.isZero() && b.isZero();
        return a.mag == b.mag;
    }
    friend bool operator!=(const BigInt& a, const BigInt& b) { return !(a == b); }
    friend bool operator<(const BigInt& a, const BigInt& b) {
        if (a.neg != b.neg) return a.neg && !b.neg; // negatives < non-negatives
        int c = UBig::cmp(a.mag, b.mag);
        return a.neg ? c > 0 : c < 0;
    }
    friend bool operator>(const BigInt& a, const BigInt& b) { return b < a; }
    friend bool operator<=(const BigInt& a, const BigInt& b) { return !(b < a); }
    friend bool operator>=(const BigInt& a, const BigInt& b) { return !(a < b); }

    BigInt operator-() const { BigInt r = *this; if (!isZero()) r.neg = !r.neg; return r; }

    BigInt operator+(const BigInt& b) const {
        BigInt r;
        if (neg == b.neg) { r.mag = mag + b.mag; r.neg = neg && !r.mag.isZero(); }
        else {
            int c = UBig::cmp(mag, b.mag);
            if (c == 0) return BigInt();
            if (c > 0) { r.mag = mag - b.mag; r.neg = neg; }
            else { r.mag = b.mag - mag; r.neg = b.neg; }
            r.normalizeSign();
        }
        return r;
    }
    BigInt operator-(const BigInt& b) const { return *this + (-b); }
    BigInt operator*(const BigInt& b) const {
        BigInt r; r.mag = mag * b.mag; r.neg = (neg != b.neg) && !r.mag.isZero(); return r;
    }
    BigInt operator/(const BigInt& b) const {
        UBig rem; UBig q = mag.divmod(b.mag, rem);
        return BigInt::fromUBig(q, neg != b.neg);
    }
    BigInt operator%(const BigInt& b) const {
        UBig rem; mag.divmod(b.mag, rem);
        return BigInt::fromUBig(rem, neg); // remainder keeps dividend sign (truncating)
    }

    std::string toDecimal() const {
        std::string s = mag.toDecimal();
        if (neg) s.insert(s.begin(), '-');
        return s;
    }
};

// Exact rational with positive denominator.
struct Rat {
    BigInt n;
    UBig d = UBig(1);

    Rat() = default;
    Rat(BigInt num, UBig den) : n(std::move(num)), d(std::move(den)) {
        if (d.isZero()) throw std::runtime_error("Rat denominator zero");
        if (n.neg) { /* keep; denominator positive */ }
        n.normalizeSign();
    }
    Rat(int64_t v) : n(v), d(1) {}

    bool isZero() const { return n.isZero(); }

    static int cmp(const Rat& a, const Rat& b) {
        // a.n/a.d vs b.n/b.d ; denominators are positive.
        BigInt left = a.n * BigInt::fromUBig(b.d, false);
        BigInt right = b.n * BigInt::fromUBig(a.d, false);
        if (left < right) return -1;
        if (right < left) return 1;
        return 0;
    }
    friend bool operator<(const Rat& a, const Rat& b) { return cmp(a, b) < 0; }
    friend bool operator>(const Rat& a, const Rat& b) { return cmp(a, b) > 0; }
    friend bool operator<=(const Rat& a, const Rat& b) { return cmp(a, b) <= 0; }
    friend bool operator>=(const Rat& a, const Rat& b) { return cmp(a, b) >= 0; }
    friend bool operator==(const Rat& a, const Rat& b) { return cmp(a, b) == 0; }
    friend bool operator!=(const Rat& a, const Rat& b) { return cmp(a, b) != 0; }

    Rat operator+(const Rat& b) const {
        UBig nd = d * b.d;
        BigInt nn = n * BigInt::fromUBig(b.d, false) + b.n * BigInt::fromUBig(d, false);
        return Rat(std::move(nn), std::move(nd));
    }
    Rat operator-(const Rat& b) const {
        UBig nd = d * b.d;
        BigInt nn = n * BigInt::fromUBig(b.d, false) - b.n * BigInt::fromUBig(d, false);
        return Rat(std::move(nn), std::move(nd));
    }
    Rat operator*(const Rat& b) const {
        return Rat(n * b.n, d * b.d);
    }
    Rat operator/(const Rat& b) const {
        if (b.n.isZero()) throw std::runtime_error("rational division by zero");
        // (n/d) / (bn/bd) = n*bd / (d*bn); normalize denominator sign.
        BigInt num = n * BigInt::fromUBig(b.d, false);
        BigInt denSigned = BigInt::fromUBig(d * b.n.mag, b.n.neg);
        if (denSigned.neg) { num = -num; denSigned.neg = false; }
        return Rat(std::move(num), std::move(denSigned.mag));
    }
};

// Exact 10^k as a UBig (defined after ratFromDecimal but needed there).
inline UBig pow10UBig(long long k);

// Parse a JSON-style decimal token exactly into a rational. Supports an
// optional sign, decimal point and an optional exponent. "-0" -> exact zero
// (the negative zero sign is discarded semantically).
inline Rat ratFromDecimal(std::string_view tok) {
    size_t i = 0;
    bool neg = false;
    if (i < tok.size() && (tok[i] == '-' || tok[i] == '+')) { neg = tok[i] == '-'; ++i; }
    std::string mantDigits;
    int fracDigits = 0;
    bool seenDot = false;
    while (i < tok.size()) {
        char c = tok[i];
        if (c >= '0' && c <= '9') { mantDigits.push_back(c); if (seenDot) ++fracDigits; ++i; }
        else if (c == '.') { if (seenDot) throw std::runtime_error("bad decimal: two dots"); seenDot = true; ++i; }
        else break;
    }
    long long exp = 0;
    if (i < tok.size() && (tok[i] == 'e' || tok[i] == 'E')) {
        ++i;
        bool eneg = false;
        if (i < tok.size() && (tok[i] == '-' || tok[i] == '+')) { eneg = tok[i] == '-'; ++i; }
        long long e = 0;
        while (i < tok.size() && tok[i] >= '0' && tok[i] <= '9') { e = e * 10 + (tok[i] - '0'); ++i; }
        exp = eneg ? -e : e;
    }
    if (i != tok.size()) throw std::runtime_error("bad decimal token: " + std::string(tok));
    if (mantDigits.empty()) throw std::runtime_error("empty decimal mantissa");
    // Strip leading zeros to keep numbers small; remember all-zero.
    size_t firstNonZero = 0;
    while (firstNonZero + 1 < mantDigits.size() && mantDigits[firstNonZero] == '0') ++firstNonZero;
    std::string digits = mantDigits.substr(firstNonZero);
    bool allZero = digits.find_first_not_of('0') == std::string::npos;
    UBig mant = UBig::fromDigits(digits);
    long long q = exp - fracDigits; // value = mant * 10^q (mant has no decimal)
    if (allZero) return Rat(0);
    if (q >= 0) {
        UBig p10 = pow10UBig(q);
        UBig num = mant * p10;
        BigInt bn = BigInt::fromUBig(num, neg);
        return Rat(std::move(bn), UBig(1));
    } else {
        UBig p10 = pow10UBig(-q);
        BigInt bn = BigInt::fromUBig(mant, neg);
        return Rat(std::move(bn), std::move(p10));
    }
}

// Exact 10^k as a UBig, built with in-place chunk multiplies (no per-digit
// allocation churn). k >= 0.
inline UBig pow10UBig(long long k) {
    UBig p(1);
    while (k >= 9) { p.mulSmall(1000000000ULL); k -= 9; }
    while (k > 0) { p.mulSmall(10ULL); --k; }
    return p;
}

// Exact sign of a decimal token without full rational construction.
inline int decimalSign(std::string_view tok) {
    Rat r = ratFromDecimal(tok);
    if (r.n.isZero()) return 0;
    return r.n.neg ? -1 : 1;
}

// Round rational r outward to a decimal string with `p` digits after the
// decimal point: lower() -> floor(r*10^p)/10^p, upper -> ceil(...).
// The returned string is an exact decimal token and is guaranteed to bound r.
inline std::string ratToOutwardDecimal(const Rat& r, int p, bool lower) {
    if (p < 0 || p > 60) throw std::runtime_error("precision out of range");
    UBig scale(1);
    for (int k = 0; k < p; ++k) scale = scale * 10ULL;
    BigInt scaled = r.n * BigInt::fromUBig(scale, false); // r * 10^p
    UBig qU, remU;
    qU = scaled.mag.divmod(r.d, remU);
    bool exact = remU.isZero();

    // Floor quotient of the signed scaled numerator by the positive denominator.
    BigInt floorQ;
    if (!scaled.neg) {
        floorQ = BigInt::fromUBig(qU, false);
    } else if (exact) {
        floorQ = BigInt::fromUBig(qU, true);
    } else {
        floorQ = BigInt::fromUBig(qU + UBig(1), true); // -(qU+1)
    }
    BigInt target = floorQ;
    if (!lower && !exact) target = floorQ + BigInt(1); // ceil

    std::string s = target.toDecimal();
    if (p == 0) return s;
    bool neg = s[0] == '-';
    std::string mag = neg ? s.substr(1) : s;
    if ((int)mag.size() <= p) mag = std::string(p + 1 - mag.size(), '0') + mag;
    mag.insert(mag.size() - (size_t)p, ".");
    return (neg ? "-" : "") + mag;
}

} // namespace fkpp
