#include "WebSocketServerHandshake.h"

#include <openssl/sha.h>

namespace {

std::string base64(const unsigned char* data, size_t length)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < length; i += 3) {
        const unsigned value = (static_cast<unsigned>(data[i]) << 16)
                             | (i + 1 < length ? static_cast<unsigned>(data[i + 1]) << 8 : 0u)
                             | (i + 2 < length ? static_cast<unsigned>(data[i + 2]) : 0u);
        out += alphabet[(value >> 18) & 63];
        out += alphabet[(value >> 12) & 63];
        out += i + 1 < length ? alphabet[(value >> 6) & 63] : '=';
        out += i + 2 < length ? alphabet[value & 63] : '=';
    }
    return out;
}

char lowerCase(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

// the value of "Sec-WebSocket-Key: <value>" anywhere in the bytes (a line that starts with the name, CR / LF end the value)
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

} // namespace

WebSocketServerHandshake::WebSocketServerHandshake(const ServerConfig& config)
    : m_expectedKey(config.webSocketKey)
    , m_fixedAccept(config.webSocketAccept)
    , m_responseHeaders(config.responseHeaders)
{
    m_rejectResponse = "HTTP/1.1 404 Not Found\r\n"
                       "Content-Length: 0\r\n"
                       "Connection: close\r\n"
                       "\r\n";
}

std::string WebSocketServerHandshake::acceptValue(std::string_view key)
{
    std::string input(key);
    input += "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    unsigned char digest[SHA_DIGEST_LENGTH];
    SHA1(reinterpret_cast<const unsigned char*>(input.data()), input.size(), digest);
    return base64(digest, sizeof digest);
}

std::string WebSocketServerHandshake::makeResponse(std::string_view received) const
{
    std::string response = "HTTP/1.1 101 Switching Protocols\r\n"
                           "upgrade: websocket\r\n";
    std::string_view key;
    if (!m_fixedAccept.empty())
        response += "Sec-WebSocket-Accept: " + m_fixedAccept + "\r\n";
    else if (findKey(received, key))
        response += "Sec-WebSocket-Accept: " + acceptValue(key) + "\r\n";
    for (const std::string& header : m_responseHeaders)
        response += header + "\r\n";
    response += "\r\n";
    return response;
}

HandshakeResult WebSocketServerHandshake::evaluate(std::string_view received) const
{
    if (!m_expectedKey.empty()) {
        std::string_view value;
        if (!findKey(received, value) || value != m_expectedKey)
            return HandshakeResult::Rejected;
    }
    return HandshakeResult::Accepted;
}
