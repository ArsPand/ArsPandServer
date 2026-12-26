#include "ServerTunnel.h"

#include "Authentication.h"
#include "AuthPacket.h"
#include "ClientAddress.h"
#include "HandshakeResponse.h"
#include "TargetConnection.h"

#include "clsLog.h"

using namespace netrector;

ServerTunnel::ServerTunnel(const ServerConfig& config, std::shared_ptr<const TunnelRuntime> runtime, SessionManager& sessions, ServerStats& stats)
    : MultiplexedTunnel(false)
    , m_config(config)
    , m_runtime(std::move(runtime))
    , m_sessions(sessions)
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

    // the reactor of this connection is known now
    m_control = std::make_shared<TunnelControl>(getReactor(), [this](bool disconnected) { closeByServer(disconnected); });
    if (!m_runtime->connections->add(m_control))
        close(true);        // the listener was switched off a moment ago
}

// A disconnect (panel or RADIUS) is announced with a Yamux GoAway (Normal): the client waits before it connects again. It is used
// for nothing else, so any other end of a tunnel makes the client reconnect at once.
void ServerTunnel::closeByServer(bool disconnected)
{
    if (!disconnected || m_state != State::Established) {
        close(true);
        return;
    }

    // shutdown() sends the GoAway and closes gracefully, which can take a while: the session loses this tunnel right away
    // (onClose() releases nothing then). No member is touched after shutdown().
    const std::shared_ptr<TunnelControl> control = m_control;
    SessionManager& sessions = m_sessions;
    shutdown(GoAwayCode::Normal);
    if (const std::shared_ptr<DeviceSession> session = control->detach())
        sessions.release(session, control);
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

    case State::Deciding:
        m_decidingBuffer.append(reinterpret_cast<const char*>(data), length);
        if (m_decidingBuffer.size() > 65536)
            close(true);        // the client sent a lot before the answer: it does not follow the protocol
        break;

    case State::Rejected:
        break;
    }
}

// The first bytes of a connection are either the handshake of the client or, when its header is empty, its login packet. A login
// packet is recognised by what it is (no byte of 255, a length and a check that fit); everything else is a handshake, whatever it
// contains, and is answered at once: the client waits for the answer before it sends the login.
void ServerTunnel::processHandshake(const uint8_t* data, size_t length)
{
    m_handshakeBuffer.append(reinterpret_cast<const char*>(data), length);

    size_t consumed = 0;
    std::string content;
    switch (AuthPacket::parseAt(m_handshakeBuffer, 0, consumed, content)) {
    case AuthPacket::Parse::Incomplete:
        return;                                 // nothing contradicts a packet yet (fewer than 9 bytes, or the end is still to come): the login of a client without handshake may be arriving

    case AuthPacket::Parse::Complete:
        break;                                  // no handshake: the login is already here

    case AuthPacket::Parse::Invalid:
        const std::string response = HandshakeResponse::render(m_runtime->response, m_handshakeBuffer);
        if (!send(response.data(), response.size())) {
            close(true);
            return;
        }
        break;
    }

    // what came in with the first bytes may include (the rest of) the handshake and the login: the login is searched in it
    m_state = State::AwaitingAuth;
    setIdleTimeout(m_config.handshakeTimeoutSeconds);       // one budget for the handshake and the authentication together
    m_authBuffer = std::move(m_handshakeBuffer);
    std::string().swap(m_handshakeBuffer);
    processAuthentication();
}

// Searches the login packet in what has arrived (bytes before it are the handshake and are skipped), asks the authenticator, and
// answers with a packet: accepted, and the mux protocol starts right after the login; or refused, and the connection is closed.
void ServerTunnel::processAuthentication()
{
    constexpr size_t MaxBufferedBeforeLogin = 16384;

    size_t start = 0;
    size_t consumed = 0;
    std::string content;
    if (AuthPacket::scan(m_authBuffer, start, consumed, content) != AuthPacket::Scan::Found) {
        if (m_authBuffer.size() > MaxBufferedBeforeLogin)
            refuseAuthentication("no login packet");
        return;
    }

    std::string username;
    std::string password;
    std::string deviceId;
    if (!Authentication::decodeRequest(content, username, password, deviceId)) {
        refuseAuthentication("not a login");
        return;
    }
    if (deviceId.empty()) {
        refuseAuthentication("a login without Device-ID (the client is too old)");
        return;
    }

    std::string peerAddress;
    uint16_t peerPort = 0;
    getPeerAddress(peerAddress, peerPort);

    Authenticator::Request request;
    request.username = username;
    request.password = std::move(password);
    // behind Cloudflare the connection comes from the CDN, and the handshake (the bytes before the login) names the user
    const std::string forwarded = ClientAddress::fromHandshake(std::string_view(m_authBuffer).substr(0, start));
    request.userIp = forwarded.empty() ? peerAddress : forwarded;
    request.peer = forwarded.empty() ? peerAddress + ":" + std::to_string(peerPort) : forwarded;
    request.deviceId = deviceId;
    request.deviceText = Authentication::deviceIdText(deviceId);

    std::string pending = m_authBuffer.substr(start + consumed);
    std::string().swap(m_authBuffer);

    // The session manager decides (it may ask the authenticator, which may take a while); bytes that arrive meanwhile are kept.
    // The answer is always delivered on this tunnel's reactor, and only if the tunnel still exists.
    m_state = State::Deciding;
    m_decidingBuffer = std::move(pending);
    const std::shared_ptr<TunnelControl> control = m_control;
    m_sessions.login(request, control, [this, control](const LoginResult& result) {
        control->post([this, result]() { loginDecided(result); });
    });
}

void ServerTunnel::loginDecided(const LoginResult& result)
{
    if (m_state != State::Deciding)
        return;

    if (!result.accepted) {
        NR_LOG(LOG_INFO, "[server] login refused (%s)", result.reason.c_str());
        refuseAuthentication(nullptr);
        return;
    }

    const std::string answer = Authentication::makeResponse(Authentication::StatusAccepted);
    if (!send(answer.data(), answer.size())) {
        close(true);        // onClose() releases the session
        return;
    }

    std::string pending = std::move(m_decidingBuffer);
    std::string().swap(m_decidingBuffer);
    establish(result.session, std::move(pending));
}

void ServerTunnel::establish(const std::shared_ptr<DeviceSession>& session, std::string pending)
{
    m_state = State::Established;
    setIdleTimeout(0);

    std::string peerAddress;
    uint16_t peerPort = 0;
    getPeerAddress(peerAddress, peerPort);
    m_tunnelStats = m_stats.addTunnel(peerAddress + ":" + std::to_string(peerPort), session->username);
    m_tunnelStats->session = session;
    m_counted = true;
    m_runtime->connections->established.fetch_add(1);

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
    std::string().swap(m_decidingBuffer);

    const std::string answer = Authentication::makeResponse(Authentication::StatusRefused);
    send(answer.data(), answer.size());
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

    if (m_counted) {
        m_counted = false;
        m_runtime->connections->established.fetch_sub(1);
    }

    // After this nothing posted to the tunnel runs. The session loses a tunnel (it ends after the linger time with the last one).
    if (m_control) {
        const std::shared_ptr<DeviceSession> session = m_control->detach();
        if (session)
            m_sessions.release(session, m_control);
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
