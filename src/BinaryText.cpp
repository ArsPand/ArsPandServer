#include "BinaryText.h"

#include <cstdint>

namespace BinaryText {

static const char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string ToBase64(const std::string &bytes)
{
    std::string out;
    out.reserve((bytes.size() + 2) / 3 * 4);
    size_t i = 0;
    while (i + 2 < bytes.size()) {
        const uint32_t n = (static_cast<uint8_t>(bytes[i]) << 16) | (static_cast<uint8_t>(bytes[i + 1]) << 8) | static_cast<uint8_t>(bytes[i + 2]);
        out += kAlphabet[(n >> 18) & 63];
        out += kAlphabet[(n >> 12) & 63];
        out += kAlphabet[(n >> 6) & 63];
        out += kAlphabet[n & 63];
        i += 3;
    }
    if (i + 1 == bytes.size()) {
        const uint32_t n = static_cast<uint8_t>(bytes[i]) << 16;
        out += kAlphabet[(n >> 18) & 63];
        out += kAlphabet[(n >> 12) & 63];
        out += "==";
    } else if (i + 2 == bytes.size()) {
        const uint32_t n = (static_cast<uint8_t>(bytes[i]) << 16) | (static_cast<uint8_t>(bytes[i + 1]) << 8);
        out += kAlphabet[(n >> 18) & 63];
        out += kAlphabet[(n >> 12) & 63];
        out += kAlphabet[(n >> 6) & 63];
        out += '=';
    }
    return out;
}

static int Base64Value(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool FromBase64(const std::string &text, std::string &bytes)
{
    bytes.clear();
    if (text.size() % 4 != 0)
        return false;
    for (size_t i = 0; i < text.size(); i += 4) {
        int v[4];
        int pad = 0;
        for (int k = 0; k < 4; ++k) {
            const char c = text[i + k];
            if (c == '=') {
                // padding only at the very end
                if (i + 4 != text.size() || k < 2)
                    return false;
                v[k] = 0;
                ++pad;
            } else {
                if (pad > 0)
                    return false;
                v[k] = Base64Value(c);
                if (v[k] < 0)
                    return false;
            }
        }
        const uint32_t n = (static_cast<uint32_t>(v[0]) << 18) | (v[1] << 12) | (v[2] << 6) | v[3];
        bytes += static_cast<char>((n >> 16) & 0xff);
        if (pad < 2)
            bytes += static_cast<char>((n >> 8) & 0xff);
        if (pad < 1)
            bytes += static_cast<char>(n & 0xff);
    }
    return true;
}

std::string ToHex(const std::string &bytes)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (i)
            out += ' ';
        out += digits[static_cast<uint8_t>(bytes[i]) >> 4];
        out += digits[static_cast<uint8_t>(bytes[i]) & 15];
    }
    return out;
}

static int HexValue(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool FromHex(const std::string &text, std::string &bytes)
{
    bytes.clear();
    int high = -1;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ':' || c == '-' || c == ',')
            continue;
        if (c == '0' && i + 1 < text.size() && (text[i + 1] == 'x' || text[i + 1] == 'X') && high < 0) {
            ++i;
            continue;
        }
        const int v = HexValue(c);
        if (v < 0)
            return false;
        if (high < 0) {
            high = v;
        } else {
            bytes += static_cast<char>((high << 4) | v);
            high = -1;
        }
    }
    return high < 0;
}

// Length of the valid UTF-8 sequence that starts at text[i] (0 = not valid).
static size_t Utf8Length(const std::string &text, size_t i)
{
    const uint8_t c = static_cast<uint8_t>(text[i]);
    size_t length = 0;
    uint32_t minimum = 0;
    if (c >= 0xC2 && c <= 0xDF) { length = 2; minimum = 0x80; }
    else if (c >= 0xE0 && c <= 0xEF) { length = 3; minimum = 0x800; }
    else if (c >= 0xF0 && c <= 0xF4) { length = 4; minimum = 0x10000; }
    else return 0;
    if (i + length > text.size())
        return 0;
    uint32_t cp = c & (0xFF >> (length + 1));
    for (size_t k = 1; k < length; ++k) {
        const uint8_t next = static_cast<uint8_t>(text[i + k]);
        if ((next & 0xC0) != 0x80)
            return 0;
        cp = (cp << 6) | (next & 0x3F);
    }
    if (cp < minimum || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
        return 0;
    return length;
}

std::string Escape(const std::string &bytes)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < bytes.size();) {
        const uint8_t c = static_cast<uint8_t>(bytes[i]);
        if (c == '\r') { out += "\\r"; ++i; }
        else if (c == '\n') { out += "\\n"; ++i; }
        else if (c == '\t') { out += "\\t"; ++i; }
        else if (c == '\\') { out += "\\\\"; ++i; }
        else if (c >= 0x20 && c < 0x7f) { out += static_cast<char>(c); ++i; }
        else if (c >= 0x80 && Utf8Length(bytes, i) > 0) {
            const size_t length = Utf8Length(bytes, i);
            out.append(bytes, i, length);
            i += length;
        } else {
            out += "\\x";
            out += digits[c >> 4];
            out += digits[c & 15];
            ++i;
        }
    }
    return out;
}

bool Unescape(const std::string &text, std::string &bytes, std::string &error)
{
    bytes.clear();
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '\\') {
            bytes += text[i];
            continue;
        }
        if (++i >= text.size()) {
            error = "the text ends with a lone backslash";
            return false;
        }
        switch (text[i]) {
        case 'r': bytes += '\r'; break;
        case 'n': bytes += '\n'; break;
        case 't': bytes += '\t'; break;
        case '0': bytes += '\0'; break;
        case '\\': bytes += '\\'; break;
        case 'x': {
            const int hi = i + 1 < text.size() ? HexValue(text[i + 1]) : -1;
            const int lo = i + 2 < text.size() ? HexValue(text[i + 2]) : -1;
            if (hi < 0 || lo < 0) {
                error = "\\x needs two hexadecimal digits";
                return false;
            }
            bytes += static_cast<char>((hi << 4) | lo);
            i += 2;
            break;
        }
        default:
            error = std::string("unknown escape \\") + text[i] + " (use \\r \\n \\t \\0 \\\\ or \\xHH)";
            return false;
        }
    }
    return true;
}

} // namespace BinaryText
