#ifndef WEBSOCKETSERVERHANDSHAKE_H
#define WEBSOCKETSERVERHANDSHAKE_H

#include "HandshakeResult.h"
#include "ServerConfig.h"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

// Server side of the handshake that precedes the authentication and the mux protocol.
//
// ArsPandCore sends the header the VPN server gave it (the "header" of a config), so the request can be ANY text that ends
// with a blank line: "SSH /x7Kd/ HTTP/1.1", "GET / HTTP/1.1 ... Upgrade: websocket", line ends CRLF or LF only. The server accepts all
// of them and answers
//
//   HTTP/1.1 101 Switching Protocols
//   upgrade: websocket
//   Sec-WebSocket-Accept: <base64(sha1(key + GUID))>      only when the request has a Sec-WebSocket-Key (RFC 6455)
//
// A client whose header is empty sends no handshake: its first byte is the version byte of the authentication request
// (0x01), which is never part of a text request. Only the --ws-key option makes the server picky.
// Instances are immutable and shared by all tunnels.
class WebSocketServerHandshake {
public:
    explicit WebSocketServerHandshake(const ServerConfig& config);

    // Inspects the bytes received so far. On Accepted `consumed` is the size of the request (including the blank line; bytes
    // after it already belong to the authentication request) and `response` the bytes to send back.
    HandshakeResult evaluate(std::string_view received, size_t& consumed, std::string& response) const;

    const std::string& rejectResponse() const { return m_rejectResponse; }

    // Sec-WebSocket-Accept of RFC 6455 for |key|.
    static std::string acceptValue(std::string_view key);

private:
    std::string makeResponse(std::string_view request) const;

    std::string m_expectedKey;
    std::string m_fixedAccept;                  // --ws-accept: sent instead of the computed value
    std::vector<std::string> m_responseHeaders;
    std::string m_rejectResponse;
};

#endif // WEBSOCKETSERVERHANDSHAKE_H
