// Compact, dependency-free SHA-256 (FIPS 180-4) for certificate checksums
// and binary-frame integrity. Verified against known vectors in selftest.
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <array>

namespace fkpp {

struct Sha256 {
    std::array<uint32_t, 8> h{0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                              0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    uint64_t total = 0;
    uint8_t buf[64]{};
    size_t bufLen = 0;

    static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

    void compress(const uint8_t* p) {
        static const uint32_t K[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (uint32_t(p[i*4]) << 24) | (uint32_t(p[i*4+1]) << 16) |
                   (uint32_t(p[i*4+2]) << 8) | uint32_t(p[i*4+3]);
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }

    void update(const void* data, size_t len) {
        const uint8_t* p = static_cast<const uint8_t*>(data);
        total += len;
        if (bufLen) {
            size_t take = std::min(len, size_t(64) - bufLen);
            std::memcpy(buf + bufLen, p, take);
            bufLen += take; p += take; len -= take;
            if (bufLen == 64) { compress(buf); bufLen = 0; }
        }
        while (len >= 64) { compress(p); p += 64; len -= 64; }
        if (len) { std::memcpy(buf, p, len); bufLen = len; }
    }
    void update(std::string_view s) { update(s.data(), s.size()); }

    std::array<uint8_t, 32> digest() {
        uint64_t bitLen = total * 8;
        uint8_t pad = 0x80;
        update(&pad, 1);
        // Largest zero run requested below is 63 bytes; keep a generously
        // sized buffer so update() never reads past the padding array.
        uint8_t zero[128]{};
        size_t need = (bufLen <= 56) ? (56 - bufLen) : (120 - bufLen);
        update(zero, need);
        uint8_t lenBe[8];
        for (int i = 0; i < 8; ++i) lenBe[i] = uint8_t((bitLen >> (56 - 8*i)) & 0xff);
        update(lenBe, 8);
        std::array<uint8_t, 32> out;
        for (int i = 0; i < 8; ++i) {
            out[i*4]   = uint8_t(h[i] >> 24);
            out[i*4+1] = uint8_t(h[i] >> 16);
            out[i*4+2] = uint8_t(h[i] >> 8);
            out[i*4+3] = uint8_t(h[i]);
        }
        return out;
    }
    static std::string hex(std::string_view s) {
        Sha256 x; x.update(s); auto d = x.digest();
        static const char* hx = "0123456789abcdef";
        std::string r(64, '0');
        for (int i = 0; i < 32; ++i) { r[2*i] = hx[d[i] >> 4]; r[2*i+1] = hx[d[i] & 15]; }
        return r;
    }
};

// CRC32 (IEEE 802.3, same as zlib) for binary certificate frames.
// Slice-by-8 table-driven implementation (~8 bytes per lookup group); the
// public convention is unchanged: `crc` is the incoming internal state
// (default 0xFFFFFFFF) and the final result is XORed with 0xFFFFFFFF.
inline uint32_t crc32Bytes(const uint8_t* data, size_t len, uint32_t crc = 0xFFFFFFFFu) {
    struct CrcTables {
        uint32_t t[8][256];
        CrcTables() {
            for (unsigned n = 0; n < 256; ++n) {
                uint32_t c = n;
                for (int k = 0; k < 8; ++k)
                    c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
                t[0][n] = c;
            }
            for (unsigned k = 1; k < 8; ++k)
                for (unsigned n = 0; n < 256; ++n) {
                    uint32_t c = t[k - 1][n];
                    t[k][n] = t[0][c & 0xFFu] ^ (c >> 8);
                }
        }
    };
    static const CrcTables T; // thread-safe one-time construction

    const uint8_t* p = data;
    while (len >= 8) {
        crc = T.t[7][(p[0] ^ crc) & 0xFFu] ^
              T.t[6][(p[1] ^ (crc >> 8)) & 0xFFu] ^
              T.t[5][(p[2] ^ (crc >> 16)) & 0xFFu] ^
              T.t[4][(p[3] ^ (crc >> 24)) & 0xFFu] ^
              T.t[3][p[4]] ^ T.t[2][p[5]] ^ T.t[1][p[6]] ^ T.t[0][p[7]];
        p += 8;
        len -= 8;
    }
    for (size_t i = 0; i < len; ++i)
        crc = T.t[0][(crc ^ p[i]) & 0xFFu] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}
inline uint32_t crc32String(std::string_view s) {
    return crc32Bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

} // namespace fkpp
