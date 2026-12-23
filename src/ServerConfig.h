#ifndef SERVERCONFIG_H
#define SERVERCONFIG_H

#include "DefaultServerConfig.h"
#include "RadiusOptions.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// One tunnel listener of the server: where ArsPandCore connects, and what the server answers to its handshake.
struct TunnelConfig {
    int64_t id = 0;                                     // of the database; 0 = not stored yet
    std::string name = "Main";
    bool enabled = true;
    std::string address = DefaultServerConfig::ListenAddress;
    uint16_t port = DefaultServerConfig::ListenPort;
    bool tls = DefaultServerConfig::UseTls;
    std::string certFile;                               // PEM; both empty with tls = a self-signed certificate in memory
    std::string keyFile;
    std::string response = DefaultServerConfig::HandshakeResponse;     // any bytes, with the markers of HandshakeResponse.h
};

// A local account of a user (used when RADIUS is off).
struct UserAccount {
    std::string name;
    std::string password;
    bool enabled = true;
};

// Run-time configuration of ArsPandServer. Every field starts with its static default. With the web panel it comes from the
// database, with --no-panel from the command line.
struct ServerConfig {
    std::vector<TunnelConfig> tunnels;
    std::vector<UserAccount> users;

    RadiusOptions radius;

    std::string tlsCommonName = DefaultServerConfig::TlsCommonName;

    uint32_t keepAliveSeconds = DefaultServerConfig::KeepAliveSeconds;
    uint32_t handshakeTimeoutSeconds = DefaultServerConfig::HandshakeTimeoutSeconds;
    uint32_t sessionLingerSeconds = DefaultServerConfig::SessionLingerSeconds;
    uint32_t rejectCacheSeconds = DefaultServerConfig::RejectCacheSeconds;
    uint32_t maxAuthPerUserPerMinute = DefaultServerConfig::MaxAuthPerUserPerMinute;
    size_t maxStreamsPerTunnel = DefaultServerConfig::MaxStreamsPerTunnel;
    bool udpEnabled = DefaultServerConfig::UdpEnabled;
    uint32_t udpIdleSeconds = DefaultServerConfig::UdpIdleSeconds;
    size_t udpMaxStreamsPerTunnel = DefaultServerConfig::UdpMaxStreamsPerTunnel;
    size_t udpMaxDatagram = DefaultServerConfig::UdpMaxDatagram;
    bool allowPrivate = DefaultServerConfig::AllowPrivate;
    int threads = DefaultServerConfig::Threads;
    bool verbose = false;

    // the web panel (not used with --no-panel)
    std::string panelAddress = DefaultServerConfig::PanelAddress;
    uint16_t panelPort = DefaultServerConfig::PanelPort;
    std::string panelPath = "/";                        // the panel answers only below this path
    bool panelTls = false;
    std::string panelTlsCert;
    std::string panelTlsKey;
};

#endif // SERVERCONFIG_H
