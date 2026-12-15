#ifndef SERVERTUNNEL_H
#define SERVERTUNNEL_H

#include "Authenticator.h"
#include "ServerConfig.h"
#include "ServerStats.h"
#include "WebSocketServerHandshake.h"

#include "clsMultiplexedTunnel.h"

#include <memory>
#include <string>

// One accepted tunnel connection from ArsPandCore (possibly through a CDN).
//
//   1. handshake       any text request ending with a blank line is answered with a 101 (or nothing is sent when the client
//                      sends none)
//   2. authentication  the user name and password of the client (Authentication.h); refused = the connection is closed
//   3. mux             only now frames are interpreted; every new stream becomes a TargetConnection
class ServerTunnel : public netrector::MultiplexedTunnel {
public:
    ServerTunnel(const ServerConfig& config, const WebSocketServerHandshake& handshake, Authenticator& authenticator, ServerStats& stats);

    // Called after the handshake succeeded (and after TLS, if it is enabled).
    void onAccepted() override;
    void onClose() override;

protected:
    void handleOnAccepted() override;
    void handleOnData(const uint8_t* data, size_t length) override;

private:
    enum class State {
        AwaitingRequest,    // TCP accepted, handshake request not complete yet
        AwaitingAuth,       // handshake answered, the authentication request is not complete / not decided yet
        Established,        // authenticated, mux frames are processed
        Rejected            // handshake or authentication refused, waiting for the connection to close
    };

    static void handleNewStream(void* argument, uint32_t streamId, Stream* stream);

    void processHandshake(const uint8_t* data, size_t length);
    void beginAuthentication(std::string pending);
    void processAuthentication();
    void establish(const std::string& username, std::string pending);
    void rejectHandshake();
    void refuseAuthentication(const char* reason);

    const ServerConfig& m_config;
    const WebSocketServerHandshake& m_handshake;
    Authenticator& m_authenticator;
    ServerStats& m_stats;
    std::shared_ptr<TunnelStats> m_tunnelStats;     // set while the tunnel is established
    State m_state = State::AwaitingRequest;
    std::string m_handshakeBuffer;
    std::string m_authBuffer;
};

#endif // SERVERTUNNEL_H
