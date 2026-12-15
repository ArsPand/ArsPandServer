#ifndef AUTHENTICATION_H
#define AUTHENTICATION_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

// The authentication step of a tunnel connection: after the handshake (when there is one) and before the first mux frame,
// ArsPandCore sends the user name and password of the VPN account; the tunnel carries traffic only when ArsPandServer accepts them.
// The messages are those of the SOCKS5 user name / password authentication (RFC 1929), carried straight on the tunnel connection
// (after TLS, when it is used):
//
//   client -> server   0x01 | ULEN | UNAME (1..255 bytes) | PLEN | PASSWD (0..255 bytes)
//   server -> client   0x01 | STATUS            0x00 = accepted: mux frames follow; anything else = refused: the connection is closed
//
// Strings are raw bytes (UTF-8 in practice), compared exactly.
namespace Authentication {

constexpr uint8_t Version = 0x01;
constexpr uint8_t StatusAccepted = 0x00;
constexpr uint8_t StatusRefused = 0x01;

enum class ParseResult {
    Incomplete,     // more bytes are needed
    Complete,       // |consumed| bytes make one request
    Invalid         // wrong version byte or an empty user name
};

ParseResult parseRequest(std::string_view received, size_t& consumed, std::string& username, std::string& password);

std::string makeResponse(uint8_t status);

} // namespace Authentication

#endif // AUTHENTICATION_H
