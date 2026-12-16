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
// ArsPandCore sends the header the VPN server gave it (the "header" of a config), as it is: any bytes. It may be an HTTP-like text
// ("SSH /x7Kd/ HTTP/1.1 ..."), with CRLF or LF or no line ends at all, binary, even contain blank lines in the middle. The server
// therefore does not parse it and does not look for its end: the client sends it first and WAITS for the answer, so everything that
// arrives before the answer is the handshake. The server answers as soon as the first bytes have arrived
//
//   HTTP/1.1 101 Switching Protocols
//   upgrade: websocket
//   Sec-WebSocket-Accept: <base64(sha1(key + GUID))>      only when the bytes contain "Sec-WebSocket-Key: ..." (RFC 6455)
//
// and the rest of a handshake that arrives later (a long header in several segments) is skipped when the login packet is
// searched (ServerTunnel). A client that sends no handshake (empty header) starts with its login packet; ServerTunnel recognises
// that before the answer is made. Only --ws-key makes the server refuse handshakes. Instances are immutable and shared by all tunnels.
class WebSocketServerHandshake {
public:
    explicit WebSocketServerHandshake(const ServerConfig& config);

    // The handshake bytes that arrived first. Rejected only when --ws-key is set and the bytes do not carry that key.
    HandshakeResult evaluate(std::string_view received) const;

    // The 101 answer for these bytes.
    std::string makeResponse(std::string_view received) const;

    const std::string& rejectResponse() const { return m_rejectResponse; }

    // Sec-WebSocket-Accept of RFC 6455 for |key|.
    static std::string acceptValue(std::string_view key);

private:
    std::string m_expectedKey;
    std::string m_fixedAccept;                  // --ws-accept: sent instead of the computed value
    std::vector<std::string> m_responseHeaders;
    std::string m_rejectResponse;
};

#endif // WEBSOCKETSERVERHANDSHAKE_H
