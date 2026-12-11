// Minimal, dependency-free JSON parser and serializer.
// Number tokens are preserved verbatim (Json::Num.raw) so decimal values
// such as "0.50" or "-0.0" keep their exact lexical form for the rational
// engine and for canonical checksum verification.
#pragma once

#include <cstdint>
#include <cmath>
#include <algorithm>
#include <string>
#include <string_view>
#include <vector>
#include <map>
#include <memory>
#include <stdexcept>
#include <sstream>

namespace fkpp {

struct Json {
    enum Type { Null, Bool, Num, Str, Arr, Obj } type = Null;
    bool b = false;
    std::string numRaw;          // original number spelling
    double num = 0.0;            // best-effort double
    std::string str;
    std::vector<Json> arr;
    std::vector<std::pair<std::string, Json>> obj; // insertion order

    Json() = default;
    Json(std::nullptr_t) : type(Null) {}
    Json(bool v) : type(Bool), b(v) {}
    Json(int v) : type(Num), numRaw(std::to_string(v)), num((double)v) {}
    Json(int64_t v) : type(Num), numRaw(std::to_string(v)), num((double)v) {}
    Json(double v) : type(Num), num((double)v) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%.17g", v);
        numRaw = buf;
    }
    Json(const char* s) : type(Str), str(s) {}
    Json(const std::string& s) : type(Str), str(s) {}
    Json(std::string&& s) : type(Str), str(std::move(s)) {}

    static Json numberRaw(std::string raw, double d = 0.0) {
        Json j; j.type = Num; j.numRaw = std::move(raw); j.num = d; return j;
    }
    static Json array() { Json j; j.type = Arr; return j; }
    static Json object() { Json j; j.type = Obj; return j; }

    bool isNull() const { return type == Null; }
    bool isBool() const { return type == Bool; }
    bool isNum() const { return type == Num; }
    bool isStr() const { return type == Str; }
    bool isArr() const { return type == Arr; }
    bool isObj() const { return type == Obj; }

    bool asBool(bool def = false) const { return type == Bool ? b : def; }
    double asNum(double def = 0.0) const { return type == Num ? num : def; }
    const std::string& asStr() const {
        if (type != Str) throw std::runtime_error("json: expected string");
        return str;
    }
    std::string asStrOr(const std::string& def) const { return type == Str ? str : def; }

    const Json* find(const std::string& key) const {
        if (type != Obj) return nullptr;
        for (const auto& kv : obj) if (kv.first == key) return &kv.second;
        return nullptr;
    }
    Json* find(const std::string& key) {
        if (type != Obj) return nullptr;
        for (auto& kv : obj) if (kv.first == key) return &kv.second;
        return nullptr;
    }
    const Json& at(const std::string& key) const {
        const Json* p = find(key);
        if (!p) throw std::runtime_error("json: missing key " + key);
        return *p;
    }
    std::string strAt(const std::string& key, const std::string& def = "") const {
        const Json* p = find(key);
        if (!p) return def;
        if (p->type == Str) return p->str;
        if (p->type == Num) return p->numRaw;
        return def;
    }
    double numAt(const std::string& key, double def = 0.0) const {
        const Json* p = find(key);
        return p && p->type == Num ? p->num : def;
    }
    bool boolAt(const std::string& key, bool def = false) const {
        const Json* p = find(key);
        return p && p->type == Bool ? p->b : def;
    }
    void set(const std::string& key, Json v) {
        for (auto& kv : obj) if (kv.first == key) { kv.second = std::move(v); return; }
        obj.emplace_back(key, std::move(v));
    }
    void push(Json v) { arr.push_back(std::move(v)); }
    // Convenience alias matching std::vector<Json> usage.
    void push_back(Json v) { arr.push_back(std::move(v)); }
};

class JsonParser {
public:
    explicit JsonParser(std::string_view s) : s_(s) {}

    Json parse() {
        skipWs();
        Json v = parseValue();
        skipWs();
        if (pos_ != s_.size()) throw error("trailing characters");
        return v;
    }

private:
    std::string_view s_;
    size_t pos_ = 0;

    std::runtime_error error(const std::string& msg) {
        return std::runtime_error("json parse error at offset " + std::to_string(pos_) + ": " + msg);
    }
    char peek() const { return pos_ < s_.size() ? s_[pos_] : '\0'; }
    char get() { if (pos_ >= s_.size()) throw error("unexpected end"); return s_[pos_++]; }
    void skipWs() {
        while (pos_ < s_.size()) {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') ++pos_;
            else break;
        }
    }
    void expect(char c) { if (get() != c) throw error(std::string("expected '") + c + "'"); }

    Json parseValue() {
        skipWs();
        char c = peek();
        if (c == '{') return parseObject();
        if (c == '[') return parseArray();
        if (c == '"') return Json(parseString());
        if (c == 't' || c == 'f') return parseBool();
        if (c == 'n') return parseNull();
        if (c == '-' || (c >= '0' && c <= '9')) return parseNumber();
        throw error("unexpected character");
    }

    Json parseObject() {
        expect('{');
        Json j = Json::object();
        skipWs();
        if (peek() == '}') { get(); return j; }
        while (true) {
            skipWs();
            std::string key = parseString();
            skipWs();
            expect(':');
            Json val = parseValue();
            j.obj.emplace_back(std::move(key), std::move(val));
            skipWs();
            char c = get();
            if (c == '}') break;
            if (c != ',') throw error("expected ',' or '}'");
        }
        return j;
    }

    Json parseArray() {
        expect('[');
        Json j = Json::array();
        skipWs();
        if (peek() == ']') { get(); return j; }
        while (true) {
            j.arr.push_back(parseValue());
            skipWs();
            char c = get();
            if (c == ']') break;
            if (c != ',') throw error("expected ',' or ']'");
        }
        return j;
    }

    static void appendUtf8(std::string& out, unsigned cp) {
        if (cp < 0x80) out.push_back((char)cp);
        else if (cp < 0x800) {
            out.push_back((char)(0xC0 | (cp >> 6)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back((char)(0xE0 | (cp >> 12)));
            out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        } else {
            out.push_back((char)(0xF0 | (cp >> 18)));
            out.push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        }
    }

    std::string parseString() {
        expect('"');
        std::string out;
        while (true) {
            char c = get();
            if (c == '"') break;
            if (c == '\\') {
                char e = get();
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        unsigned cp = 0;
                        for (int k = 0; k < 4; ++k) {
                            char h = get();
                            cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
                            else throw error("bad unicode escape");
                        }
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (get() != '\\' || get() != 'u') throw error("bad surrogate pair");
                            unsigned lo = 0;
                            for (int k = 0; k < 4; ++k) {
                                char h = get();
                                lo <<= 4;
                                if (h >= '0' && h <= '9') lo |= (unsigned)(h - '0');
                                else if (h >= 'a' && h <= 'f') lo |= (unsigned)(h - 'a' + 10);
                                else if (h >= 'A' && h <= 'F') lo |= (unsigned)(h - 'A' + 10);
                                else throw error("bad surrogate escape");
                            }
                            if (lo < 0xDC00 || lo > 0xDFFF) throw error("bad low surrogate");
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        }
                        appendUtf8(out, cp);
                        break;
                    }
                    default: throw error("bad escape");
                }
            } else {
                out.push_back(c);
            }
        }
        return out;
    }

    Json parseBool() {
        if (s_.substr(pos_, 4) == "true") { pos_ += 4; return Json(true); }
        if (s_.substr(pos_, 5) == "false") { pos_ += 5; return Json(false); }
        throw error("bad literal");
    }
    Json parseNull() {
        if (s_.substr(pos_, 4) == "null") { pos_ += 4; return Json(); }
        throw error("bad literal");
    }

    Json parseNumber() {
        size_t start = pos_;
        if (peek() == '-') ++pos_;
        while (pos_ < s_.size()) {
            char c = s_[pos_];
            if ((c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') ++pos_;
            else break;
        }
        std::string raw(s_.substr(start, pos_ - start));
        // Validate roughly and compute double.
        double d = 0.0;
        try { d = std::stod(raw); } catch (...) { d = 0.0; }
        return Json::numberRaw(raw, d);
    }
};

inline Json jsonParse(std::string_view s) { return JsonParser(s).parse(); }

inline void jsonEscapeAppend(std::string& out, const std::string& s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else out.push_back((char)c);
        }
    }
    out.push_back('"');
}

// Deterministic canonical serialization: object keys sorted lexicographically
// by byte, compact separators, number raw tokens preserved. This is the bytes
// covered by certificate checksums and must match the Python oracle.
//
// `jsonCanonicalAppend` writes directly into a caller-owned buffer so the hot
// checksum path performs one allocation instead of one std::string return
// (and one reserve) per JSON node. If `skipTopKey` is non-null, that single
// key is omitted at the TOP object level only (canonicalize a certificate
// payload without its checksum field without copying the Json tree).
inline void jsonCanonicalAppend(const Json& j, std::string& out,
                                const std::string* skipTopKey = nullptr) {
    switch (j.type) {
        case Json::Null: out += "null"; break;
        case Json::Bool: out += j.b ? "true" : "false"; break;
        case Json::Num: out += j.numRaw.empty() ? "0" : j.numRaw; break;
        case Json::Str: jsonEscapeAppend(out, j.str); break;
        case Json::Arr: {
            out.push_back('[');
            for (size_t i = 0; i < j.arr.size(); ++i) {
                if (i) out.push_back(',');
                jsonCanonicalAppend(j.arr[i], out);
            }
            out.push_back(']');
            break;
        }
        case Json::Obj: {
            std::vector<const std::pair<std::string, Json>*> keys;
            keys.reserve(j.obj.size());
            for (const auto& kv : j.obj) {
                if (skipTopKey && kv.first == *skipTopKey) continue;
                keys.push_back(&kv);
            }
            std::sort(keys.begin(), keys.end(),
                      [](const auto* a, const auto* b) { return a->first < b->first; });
            out.push_back('{');
            for (size_t i = 0; i < keys.size(); ++i) {
                if (i) out.push_back(',');
                jsonEscapeAppend(out, keys[i]->first);
                out.push_back(':');
                jsonCanonicalAppend(keys[i]->second, out);
            }
            out.push_back('}');
            break;
        }
    }
}

inline std::string jsonCanonical(const Json& j, const std::string* skipTopKey = nullptr) {
    std::string out;
    // Typical certificate canonical forms are 0.5-4 KiB; reserve a little
    // headroom to avoid reallocation while keeping small verdicts cheap.
    out.reserve(512);
    jsonCanonicalAppend(j, out, skipTopKey);
    return out;
}

// Pretty (human-readable) serialization with two-space indent, preserving
// insertion order (used for emitted certificates/reports).
inline std::string jsonDump(const Json& j, int indent = 0) {
    std::string out;
    std::string pad(indent * 2, ' ');
    switch (j.type) {
        case Json::Null: out += "null"; break;
        case Json::Bool: out += j.b ? "true" : "false"; break;
        case Json::Num: out += j.numRaw.empty() ? "0" : j.numRaw; break;
        case Json::Str: jsonEscapeAppend(out, j.str); break;
        case Json::Arr: {
            if (j.arr.empty()) { out += "[]"; break; }
            out.push_back('[');
            for (size_t i = 0; i < j.arr.size(); ++i) {
                out += "\n" + std::string((indent + 1) * 2, ' ');
                out += jsonDump(j.arr[i], indent + 1);
                if (i + 1 < j.arr.size()) out.push_back(',');
            }
            out += "\n" + pad + "]";
            break;
        }
        case Json::Obj: {
            if (j.obj.empty()) { out += "{}"; break; }
            out.push_back('{');
            for (size_t i = 0; i < j.obj.size(); ++i) {
                out += "\n" + std::string((indent + 1) * 2, ' ');
                jsonEscapeAppend(out, j.obj[i].first);
                out += ": ";
                out += jsonDump(j.obj[i].second, indent + 1);
                if (i + 1 < j.obj.size()) out.push_back(',');
            }
            out += "\n" + pad + "}";
            break;
        }
    }
    return out;
}

} // namespace fkpp
