#ifndef HANDSHAKERESPONSE_H
#define HANDSHAKERESPONSE_H

#include <string>
#include <string_view>

// What a tunnel sends back when the first bytes of a connection (the handshake of ArsPandCore) arrive. It is a template of ANY
// bytes (text or binary) set per tunnel; the client does not check it. Two markers are replaced for every connection:
//
//   [ws-accept]     the Sec-WebSocket-Accept (RFC 6455) of the "Sec-WebSocket-Key: ..." line in the client's bytes; when there is
//                   no such line, the whole line that holds the marker is left out
//   [random=A,B]    A to B random letters and digits ([random=N]: exactly N), up to 2048
namespace HandshakeResponse {

std::string render(const std::string& pattern, std::string_view received);

// Sec-WebSocket-Accept of RFC 6455 for |key|.
std::string acceptValue(std::string_view key);

// The text form of the panel and of --response: [crlf] is CR LF, and \r \n \t \0 \\ \xHH are escapes (any byte can be written).
// false = a broken escape, |error| says where.
bool fromText(const std::string& text, std::string& bytes, std::string& error);
std::string toText(const std::string& bytes);

} // namespace HandshakeResponse

#endif // HANDSHAKERESPONSE_H
