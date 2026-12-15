#include "WebSocketServerHandshake.h"

#include "findHeaderValue.h"

#include <openssl/sha.h>

namespace {

constexpr size_t MaxRequestSize = 8192;
constexpr unsigned char AuthVersion = 0x01;         // first byte of the authentication request (see Authentication.h)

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

// the position after the first blank line (CRLF CRLF, LF LF, or a mix), or npos
size_t endOfHeader(std::string_view text)
{
    for (size_t i = 0; i < text.size(); i++) {
        if (text[i] != '\n')
            continue;
        size_t next = i + 1;
        if (next < text.size() && text[next] == '\r')
            next++;
        if (next < text.size() && text[next] == '\n')
            return next + 1;
        if (next >= text.size())
            return std::string_view::npos;      // the blank line may still arrive
    }
    return std::string_view::npos;
}

// text a request may consist of: printable ASCII, tab, CR, LF and UTF-8 (high bytes); no control bytes
bool looksLikeText(std::string_view text)
{
    for (unsigned char c : text)
        if (c < 0x20 && c != '\t' && c != '\r' && c != '\n')
            return false;
    return true;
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

std::string WebSocketServerHandshake::makeResponse(std::string_view request) const
{
    std::string response = "HTTP/1.1 101 Switching Protocols\r\n"
                           "upgrade: websocket\r\n";
    std::string_view key;
    if (!m_fixedAccept.empty())
        response += "Sec-WebSocket-Accept: " + m_fixedAccept + "\r\n";
    else if (findHeaderValue(request, "Sec-WebSocket-Key", key) && !key.empty())
        response += "Sec-WebSocket-Accept: " + acceptValue(key) + "\r\n";
    for (const std::string& header : m_responseHeaders)
        response += header + "\r\n";
    response += "\r\n";
    return response;
}

HandshakeResult WebSocketServerHandshake::evaluate(std::string_view received, size_t& consumed, std::string& response) const
{
    if (received.empty())
        return HandshakeResult::Incomplete;

    if (static_cast<unsigned char>(received[0]) == AuthVersion)
        return HandshakeResult::NoHandshake;

    const size_t end = endOfHeader(received);
    if (end == std::string_view::npos) {
        if (received.size() > MaxRequestSize || !looksLikeText(received))
            return HandshakeResult::Rejected;
        return HandshakeResult::Incomplete;
    }

    consumed = end;
    const std::string_view request = received.substr(0, consumed);
    if (!looksLikeText(request))
        return HandshakeResult::Rejected;

    if (!m_expectedKey.empty()) {
        std::string_view value;
        if (!findHeaderValue(request, "Sec-WebSocket-Key", value) || value != m_expectedKey)
            return HandshakeResult::Rejected;
    }

    response = makeResponse(request);
    return HandshakeResult::Accepted;
}
