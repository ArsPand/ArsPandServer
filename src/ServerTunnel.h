#ifndef SERVERTUNNEL_H
#define SERVERTUNNEL_H

#include "Authenticator.h"
#include "SessionManager.h"
#include "ServerConfig.h"
#include "ServerStats.h"
#include "TunnelManager.h"

#include "clsMultiplexedTunnel.h"

#include <memory>
#include <string>

// One accepted tunnel connection from ArsPandCore (possibly through a CDN).
//
//   1. handshake       whatever the client sends first is answered with what the tunnel is configured to answer (nothing is sent
//                      when the client has no handshake and starts with its login)
//   2. authentication  the login packet (bytes 0..254, Authentication.h / AuthPacket.h) with the user name and password; refused = closed
//   3. mux             only now frames are interpreted; every new stream becomes a TargetConnection
class ServerTunnel : public netrector::MultiplexedTunnel {
public:
    ServerTunnel(const ServerConfig& config, std::shared_ptr<const TunnelRuntime> runtime, SessionManager& sessions, ServerStats& stats);

    // Called after the handshake succeeded (and after TLS, if it is enabled).
    void onAccepted() override;
    void onClose() override;

protected:
    void handleOnAccepted() override;
    void handleOnData(const uint8_t* data, size_t length) override;

private:
    void closeByServer(bool disconnected);      // by the session manager or the listener, on the reactor thread
    enum class State {
        AwaitingRequest,    // TCP accepted, handshake request not complete yet
        AwaitingAuth,       // handshake answered, the login packet is not complete yet
        Deciding,           // the login is with the session manager / the authenticator; bytes that arrive are kept
        Established,        // authenticated, mux frames are processed
        Rejected            // authentication refused, waiting for the connection to close
    };

    static void handleNewStream(void* argument, uint32_t streamId, Stream* stream);

    void processHandshake(const uint8_t* data, size_t length);
    void processAuthentication();
    void establish(const std::shared_ptr<DeviceSession>& session, std::string pending);
    void loginDecided(const LoginResult& result);
    void refuseAuthentication(const char* reason);

    const ServerConfig& m_config;
    const std::shared_ptr<const TunnelRuntime> m_runtime;
    bool m_counted = false;                         // in m_runtime->connections->established
    SessionManager& m_sessions;
    std::shared_ptr<TunnelControl> m_control;       // lets other threads reach this tunnel (late answers, disconnect)
    ServerStats& m_stats;
    std::shared_ptr<TunnelStats> m_tunnelStats;     // set while the tunnel is established
    State m_state = State::AwaitingRequest;
    std::string m_handshakeBuffer;
    std::string m_authBuffer;
    std::string m_decidingBuffer;                   // mux bytes that arrive while the login is being decided
};

#endif // SERVERTUNNEL_H
