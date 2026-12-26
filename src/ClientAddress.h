#ifndef CLIENTADDRESS_H
#define CLIENTADDRESS_H

#include <string>
#include <string_view>

// The address of the user behind a CDN: what Cloudflare adds to the request it forwards (the handshake of the client).
// https://developers.cloudflare.com/fundamentals/reference/http-headers/
namespace ClientAddress {

// The address of CF-Connecting-IPv6 (Cloudflare "Pseudo IPv4" keeps the real one there) or else CF-Connecting-IP.
// "" when the handshake has neither, or the value is not an IP address: then the address of the connection is the user's.
std::string fromHandshake(std::string_view handshake);

}

#endif // CLIENTADDRESS_H
