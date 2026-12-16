#ifndef AUTHENTICATION_H
#define AUTHENTICATION_H

#include <cstdint>
#include <string>

// The authentication step of a tunnel connection: after the handshake (when there is one) and before the first mux frame,
// ArsPandCore sends the user name and password of the VPN account; the tunnel carries traffic only when ArsPandServer accepts them.
//
// Both messages are LetterPacket strings (LetterPacket.h): capital letters A..Z only, different every time and of different
// length. Their content (the bytes inside the packet) is
//
//   client -> server   ULEN | UNAME (1..255 bytes) | PLEN | PASSWD (0..255 bytes)
//   server -> client   STATUS (1 byte)           0 = accepted: mux frames follow; anything else = refused: the connection is closed
namespace Authentication {

constexpr uint8_t StatusAccepted = 0;
constexpr uint8_t StatusRefused = 1;

// false when |content| is not a login (empty user name, lengths that do not add up)
bool decodeRequest(const std::string& content, std::string& username, std::string& password);

// the answer, as a packet of random length
std::string makeResponse(uint8_t status);

} // namespace Authentication

#endif // AUTHENTICATION_H
