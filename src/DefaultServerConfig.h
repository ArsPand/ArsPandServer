#ifndef DEFAULTSERVERCONFIG_H
#define DEFAULTSERVERCONFIG_H

#include <cstddef>
#include <cstdint>

// Static defaults of ArsPandServer. Edit them here and rebuild, or override any of them
// at run time with a command line option (see ServerCommandLine).
namespace DefaultServerConfig {

// Address the tunnel listener binds to (the CDN / client connects here).
constexpr const char* ListenAddress = "0.0.0.0";
constexpr uint16_t ListenPort = 8080;

// What a tunnel answers to the handshake of a client until it is changed: a websocket "101". [ws-accept] becomes the
// Sec-WebSocket-Accept of the client's Sec-WebSocket-Key (the line is left out when the client sent none).
constexpr const char* HandshakeResponse = "HTTP/1.1 101 Switching Protocols\r\n"
                                          "Upgrade: websocket\r\n"
                                          "Connection: Upgrade\r\n"
                                          "Sec-WebSocket-Accept: [ws-accept]\r\n"
                                          "\r\n";
constexpr size_t MaxHandshakeResponseBytes = 8192;     // the client searches at most 16 KiB for the answer to its login

// TLS (HTTPS) on the tunnel listener. The handshake request is read inside the TLS session.
constexpr bool UseTls = false;
// Name of the generated self-signed certificate.
constexpr const char* TlsCommonName = "mojz.ir";

// Mux ping interval in seconds (0 = off). Also keeps idle CDN connections alive.
constexpr uint32_t KeepAliveSeconds = 30;
// Time a new connection has to complete the handshake and the authentication before it is dropped.
constexpr uint32_t HandshakeTimeoutSeconds = 10;
constexpr uint32_t SessionLingerSeconds = 0;            // a session ends with its last tunnel; > 0 keeps it, so that a reconnect continues it
constexpr uint32_t RejectCacheSeconds = 30;             // a refused (user, password) is not asked again for this long
constexpr uint32_t MaxAuthPerUserPerMinute = 30;        // questions to the authenticator per user name
// Maximum number of concurrent streams (SOCKS5 connections) per tunnel.
constexpr size_t MaxStreamsPerTunnel = 32768;
// Destination policy for TCP and UDP: refuse loopback / private / link-local / multicast addresses
// (127.0.0.1:53 and [::1]:53, the server's own DNS, stay allowed). true switches the filter off.
constexpr bool AllowPrivate = false;

// UDP-over-TCP (SOCKS5 FWD UDP of hev-socks5-tunnel, used by the apps for games / calls).
// Each UDP stream of a client gets its own UDP socket on this server.
constexpr bool UdpEnabled = true;
// A UDP stream without any datagram in either direction for this long is closed (0 = never).
constexpr uint32_t UdpIdleSeconds = 120;
// Concurrent UDP streams per tunnel.
constexpr size_t UdpMaxStreamsPerTunnel = 256;
// Largest datagram that is relayed (bigger ones are dropped). The frame length is 16 bit.
constexpr size_t UdpMaxDatagram = 8192;
// Reactor threads. 0 = one per CPU core.
constexpr int Threads = 0;

// Web panel. On unless --no-panel. The first start makes the account admin / admin: change it in the panel.
constexpr const char* PanelAddress = "0.0.0.0";
constexpr uint16_t PanelPort = 6161;
constexpr const char* PanelUser = "admin";
constexpr const char* PanelPassword = "admin";
constexpr uint32_t PanelSessionSeconds = 8 * 3600;

} // namespace DefaultServerConfig

#endif // DEFAULTSERVERCONFIG_H
