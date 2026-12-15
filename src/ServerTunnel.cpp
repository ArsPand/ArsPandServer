#include "ServerTunnel.h"

#include "Authentication.h"
#include "TargetConnection.h"

#include "clsLog.h"

using namespace netrector;

ServerTunnel::ServerTunnel(const ServerConfig& config, const WebSocketServerHandshake& handshake, Authenticator& authenticator, ServerStats& stats)
    : MultiplexedTunnel(false)
    , m_config(config)
    , m_handshake(handshake)
    , m_authenticator(authenticator)
    , m_stats(stats)
{
    setOnNewStream(&ServerTunnel::handleNewStream, this);
    setMaxStreams(config.maxStreamsPerTunnel);
    setKeepAlive(config.keepAliveSeconds);      // the timer starts once the handshake is complete
}

void ServerTunnel::handleOnAccepted()
{
    // Do not start the mux layer (keep-alive pings) before the handshake and the authentication.
    // MultiplexedTunnel::handleOnAccepted() is called from establish().
    m_state = State::AwaitingRequest;
    setIdleTimeout(m_config.handshakeTimeoutSeconds);
}

void ServerTunnel::handleOnData(const uint8_t* data, size_t length)
{
    switch (m_state) {
    case State::Established:
        MultiplexedTunnel::handleOnData(data, length);
        break;

    case State::AwaitingRequest:
        processHandshake(data, length);
        break;

    case State::AwaitingAuth:
        m_authBuffer.append(reinterpret_cast<const char*>(data), length);
        processAuthentication();
        break;

    case State::Rejected:
        break;
    }
}

void ServerTunnel::processHandshake(const uint8_t* data, size_t length)
{
    m_handshakeBuffer.append(reinterpret_cast<const char*>(data), length);

    size_t consumed = 0;
    std::string response;
    switch (m_handshake.evaluate(m_handshakeBuffer, consumed, response)) {
    case HandshakeResult::Incomplete:
        break;

    case HandshakeResult::Accepted: {
        if (!send(response.data(), response.size())) {
            close(true);
            return;
        }
        std::string pending = m_handshakeBuffer.substr(consumed);
        std::string().swap(m_handshakeBuffer);
        beginAuthentication(std::move(pending));
        break;
    }

    case HandshakeResult::NoHandshake: {
        std::string pending;
        pending.swap(m_handshakeBuffer);
        beginAuthentication(std::move(pending));
        break;
    }

    case HandshakeResult::Rejected:
        rejectHandshake();
        break;
    }
}

void ServerTunnel::beginAuthentication(std::string pending)
{
    m_state = State::AwaitingAuth;
    setIdleTimeout(m_config.handshakeTimeoutSeconds);       // one budget for the handshake and the authentication together
    m_authBuffer = std::move(pending);
    processAuthentication();
}

// The authentication request is complete: ask the authenticator. A refusal answers {0x01, 0x01} and closes the connection; an
// acceptance answers {0x01, 0x00} and the mux protocol starts right after it.
void ServerTunnel::processAuthentication()
{
    size_t consumed = 0;
    std::string username;
    std::string password;
    switch (Authentication::parseRequest(m_authBuffer, consumed, username, password)) {
    case Authentication::ParseResult::Incomplete:
        return;

    case Authentication::ParseResult::Invalid:
        refuseAuthentication("not an authentication request");
        return;

    case Authentication::ParseResult::Complete:
        break;
    }

    std::string peerAddress;
    uint16_t peerPort = 0;
    getPeerAddress(peerAddress, peerPort);

    Authenticator::Request request;
    request.username = username;
    request.password = std::move(password);
    request.peer = peerAddress + ":" + std::to_string(peerPort);
    if (!m_authenticator.authenticate(request)) {
        NR_LOG(LOG_INFO, "[server] login of '%s' refused (from %s)", username.c_str(), request.peer.c_str());
        refuseAuthentication(nullptr);
        return;
    }

    const std::string answer = Authentication::makeResponse(Authentication::StatusAccepted);
    if (!send(answer.data(), answer.size())) {
        close(true);
        return;
    }

    std::string pending = m_authBuffer.substr(consumed);
    std::string().swap(m_authBuffer);
    establish(username, std::move(pending));
}

void ServerTunnel::establish(const std::string& username, std::string pending)
{
    m_state = State::Established;
    setIdleTimeout(0);

    std::string peerAddress;
    uint16_t peerPort = 0;
    getPeerAddress(peerAddress, peerPort);
    m_tunnelStats = m_stats.addTunnel(peerAddress + ":" + std::to_string(peerPort), username);

    MultiplexedTunnel::handleOnAccepted();      // starts keep-alive, calls onAccepted()

    // mux bytes that arrived in the same read as the authentication request
    if (!pending.empty() && getStatus() == Connected)
        MultiplexedTunnel::handleOnData(reinterpret_cast<const uint8_t*>(pending.data()), pending.size());
}

void ServerTunnel::refuseAuthentication(const char* reason)
{
    if (reason)
        NR_LOG(LOG_INFO, "[server] authentication refused: %s", reason);

    m_stats.authRefused();
    m_state = State::Rejected;
    std::string().swap(m_authBuffer);

    const std::string answer = Authentication::makeResponse(Authentication::StatusRefused);
    send(answer.data(), answer.size());
    close();
}

void ServerTunnel::rejectHandshake()
{
    std::string peerAddress;
    uint16_t peerPort = 0;
    getPeerAddress(peerAddress, peerPort);
    NR_LOG(LOG_INFO, "[server] handshake rejected from %s:%u", peerAddress.c_str(), peerPort);

    m_stats.handshakeRejected();
    m_state = State::Rejected;
    std::string().swap(m_handshakeBuffer);

    const std::string& response = m_handshake.rejectResponse();
    send(response.data(), response.size());
    close();
}

void ServerTunnel::onAccepted()
{
    std::string peerAddress;
    uint16_t peerPort = 0;
    getPeerAddress(peerAddress, peerPort);
    NR_LOG(LOG_INFO, "[server] tunnel established from %s:%u%s%s", peerAddress.c_str(), peerPort,
           isTLS() ? " over " : "", isTLS() ? tlsVersion() : "");
}

void ServerTunnel::onClose()
{
    NR_LOG(LOG_DEBUG, "[server] tunnel closed (fd closed, state=%d)", static_cast<int>(m_state));
    if (m_tunnelStats) {
        m_stats.removeTunnel(m_tunnelStats);
        m_tunnelStats.reset();
    }
}

void ServerTunnel::handleNewStream(void* argument, uint32_t streamId, Stream* stream)
{
    ServerTunnel* tunnel = static_cast<ServerTunnel*>(argument);
    NR_LOG(LOG_DEBUG, "[server] new stream %u", streamId);

    // The object registers itself as the stream's callback target and is owned by the reactor
    // once it is connected or closed.
    new TargetConnection(tunnel, streamId, stream, tunnel->m_config, tunnel->m_stats, tunnel->m_tunnelStats);
}
