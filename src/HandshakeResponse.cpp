#include "HandshakeResponse.h"

#include "BinaryText.h"

#include <openssl/sha.h>

#include <cstdint>
#include <random>

namespace {

constexpr size_t MaxRandomLength = 2048;

char lowerCase(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

// the value of "Sec-WebSocket-Key: <value>" (a line that starts with the name, CR / LF end the value)
bool findKey(std::string_view bytes, std::string_view& value)
{
    static const std::string_view name = "sec-websocket-key:";
    for (size_t i = 0; i + name.size() <= bytes.size(); i++) {
        if (i > 0 && bytes[i - 1] != '\n')
            continue;
        size_t k = 0;
        while (k < name.size() && lowerCase(bytes[i + k]) == name[k])
            k++;
        if (k != name.size())
            continue;
        size_t begin = i + name.size();
        while (begin < bytes.size() && (bytes[begin] == ' ' || bytes[begin] == '\t'))
            begin++;
        size_t end = begin;
        while (end < bytes.size() && bytes[end] != '\r' && bytes[end] != '\n' && end - begin < 128)
            end++;
        value = bytes.substr(begin, end - begin);
        return !value.empty();
    }
    return false;
}

// "10,160" or "10" between |from| and |to|. false: not a marker.
bool readRange(const std::string& text, size_t from, size_t to, size_t& low, size_t& high)
{
    size_t values[2] = { 0, 0 };
    size_t count = 0;
    bool digits = false;
    for (size_t i = from; i < to; i++) {
        const char c = text[i];
        if (c >= '0' && c <= '9') {
            values[count] = values[count] * 10 + static_cast<size_t>(c - '0');
            digits = true;
            if (values[count] > MaxRandomLength)
                return false;
        } else if (c == ',' && digits && count == 0) {
            count = 1;
            digits = false;
        } else {
            return false;
        }
    }
    if (!digits)
        return false;
    low = values[0];
    high = count == 1 ? values[1] : values[0];
    if (high < low)
        std::swap(low, high);
    return true;
}

std::string randomText(size_t low, size_t high)
{
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    thread_local std::mt19937 generator { std::random_device {}() };
    std::string text(std::uniform_int_distribution<size_t>(low, high)(generator), ' ');
    for (char& c : text)
        c = alphabet[std::uniform_int_distribution<size_t>(0, sizeof(alphabet) - 2)(generator)];
    return text;
}

// Removes every line that holds |marker| (up to and including its line end).
void dropLines(std::string& text, const std::string& marker)
{
    for (size_t at = text.find(marker); at != std::string::npos; at = text.find(marker)) {
        const size_t before = text.rfind('\n', at);
        const size_t begin = before == std::string::npos ? 0 : before + 1;
        const size_t after = text.find('\n', at);
        text.erase(begin, after == std::string::npos ? std::string::npos : after + 1 - begin);
    }
}

} // namespace

namespace HandshakeResponse {

std::string acceptValue(std::string_view key)
{
    std::string input(key);
    input += "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    unsigned char digest[SHA_DIGEST_LENGTH];
    SHA1(reinterpret_cast<const unsigned char*>(input.data()), input.size(), digest);
    return BinaryText::ToBase64(std::string(reinterpret_cast<const char*>(digest), sizeof digest));
}

std::string render(const std::string& pattern, std::string_view received)
{
    std::string text = pattern;
    static const std::string acceptMarker = "[ws-accept]";
    if (text.find(acceptMarker) != std::string::npos) {
        std::string_view key;
        if (findKey(received, key)) {
            const std::string value = acceptValue(key);
            for (size_t at = text.find(acceptMarker); at != std::string::npos; at = text.find(acceptMarker, at + value.size()))
                text.replace(at, acceptMarker.size(), value);
        } else {
            dropLines(text, acceptMarker);
        }
    }

    static const std::string randomMarker = "[random=";
    for (size_t at = text.find(randomMarker); at != std::string::npos; at = text.find(randomMarker, at)) {
        const size_t close = text.find(']', at);
        size_t low = 0, high = 0;
        if (close == std::string::npos || !readRange(text, at + randomMarker.size(), close, low, high)) {
            at++;                       // not a marker: sent as it is
            continue;
        }
        const std::string value = randomText(low, high);
        text.replace(at, close + 1 - at, value);
        at += value.size();
    }
    return text;
}

bool fromText(const std::string& text, std::string& bytes, std::string& error)
{
    std::string escaped = text;
    static const std::string crlf = "[crlf]";
    for (size_t at = escaped.find(crlf); at != std::string::npos; at = escaped.find(crlf, at + 4))
        escaped.replace(at, crlf.size(), "\\r\\n");
    return BinaryText::Unescape(escaped, bytes, error);
}

std::string toText(const std::string& bytes)
{
    std::string text = BinaryText::Escape(bytes);
    static const std::string crlf = "\\r\\n";
    for (size_t at = text.find(crlf); at != std::string::npos; at = text.find(crlf, at + 6))
        text.replace(at, crlf.size(), "[crlf]");
    return text;
}

} // namespace HandshakeResponse
