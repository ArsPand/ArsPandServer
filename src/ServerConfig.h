#ifndef SERVERCONFIG_H
#define SERVERCONFIG_H

#include "DefaultServerConfig.h"
#include "RadiusOptions.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <set>
#include <utility>
#include <vector>

// Run-time configuration of ArsPandServer. Every field starts with its static default.
struct ServerConfig {
    std::string listenAddress = DefaultServerConfig::ListenAddress;
    uint16_t listenPort = DefaultServerConfig::ListenPort;

    std::string webSocketKey = DefaultServerConfig::WebSocketKey;
    std::string webSocketAccept = DefaultServerConfig::WebSocketAccept;
    std::vector<std::string> responseHeaders;   // extra "Name: value" lines of the 101 response

    // --user NAME:PASS (repeatable): the accounts that may open a tunnel. None = every user name and password is accepted.
    std::vector<std::pair<std::string, std::string>> users;

    RadiusOptions radius;                       // radius.host empty = no RADIUS

    bool useTls = DefaultServerConfig::UseTls;
    std::string tlsCertFile = DefaultServerConfig::TlsCertFile;
    std::string tlsKeyFile = DefaultServerConfig::TlsKeyFile;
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

    // the web panel; panelPort 0 = no panel
    std::string panelAddress = DefaultServerConfig::PanelAddress;
    uint16_t panelPort = 0;
    std::string panelTlsCert;                   // HTTPS with both given
    std::string panelTlsKey;
    std::string panelRoot;                      // the UI files, empty = <directory of the executable>/panel
    std::string panelAdmin = DefaultServerConfig::PanelAdmin;
    std::string panelPasswordHash;              // "pbkdf2$iterations$salt$hash" (PasswordHash.h)
    std::string panelPassword;                  // command line / environment only, never written to the file

    // the settings file (--config) and the keys that the command line overrides: the panel cannot change those
    std::string configFile;
    std::set<std::string> lockedKeys;
};

#endif // SERVERCONFIG_H
