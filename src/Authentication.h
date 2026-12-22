#ifndef AUTHENTICATION_H
#define AUTHENTICATION_H

#include <cstddef>
#include <cstdint>
#include <string>

// The authentication step of a tunnel connection: after the handshake (when there is one) and before the first mux frame,
// ArsPandCore sends the user name and password of the VPN account; the tunnel carries traffic only when ArsPandServer accepts them.
//
// Both messages are auth packets (AuthPacket.h): bytes in 0..254 (never 255), different every time and of different
// length. Their content (the bytes inside the packet) is
//
//   client -> server   ULEN | UNAME (1..255 bytes) | PLEN | PASSWD (0..255 bytes) | DEVICE_ID (8 bytes)
//                      DEVICE_ID: 8 random bytes that ArsPandCore makes once per running core and sends in the login of ALL its tunnels,
//                      so that the tunnels of one device can be told from those of another device of the same user. A login without it
//                      (the first versions of ArsPandCore) is accepted too: its tunnels share one session of the user ("legacy").
//   server -> client   STATUS (1 byte)           0 = accepted: mux frames follow; anything else = refused: the connection is closed
namespace Authentication {

constexpr size_t DeviceIdLength = 8;
constexpr uint8_t StatusAccepted = 0;
constexpr uint8_t StatusRefused = 1;

// false when |content| is not a login (empty user name, lengths that do not add up). |deviceId| is the 8 bytes or empty (legacy login).
bool decodeRequest(const std::string& content, std::string& username, std::string& password, std::string& deviceId);

// the Device-ID as 16 lower-case hex digits ("legacy" when empty): what the logs and the panel show; ArsPandCore logs the same text
std::string deviceIdText(const std::string& deviceId);

// the answer, as a packet of random length
std::string makeResponse(uint8_t status);

} // namespace Authentication

#endif // AUTHENTICATION_H
