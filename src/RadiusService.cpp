#include "RadiusService.h"

#include "EZCoA.h"
#include "EZRadiusClient.h"
#include "EZRadiusPool.h"
#include "EZResponse.h"
#include "RadiusAttribute.h"
#include "RadiusPacket.h"

#include "clsEpollReactor.h"
#include "clsLog.h"

#include <arpa/inet.h>
#include <algorithm>
#include <cctype>
#include <future>
#include <random>
#include <thread>

namespace {

using Clock = std::chrono::steady_clock;

// RFC 2866 Acct-Terminate-Cause
constexpr uint32_t TerminateUserRequest = 1;
constexpr uint32_t TerminateSessionTimeout = 5;
constexpr uint32_t TerminateAdminReset = 6;
constexpr uint32_t TerminateNasReboot = 11;

// RFC 5176 Error-Cause
constexpr uint32_t ErrorUnsupportedAttribute = 401;
constexpr uint32_t ErrorSessionContextNotFound = 503;

constexpr int TickMs = 1000;
constexpr size_t MaxInterimPerTick = 500;
constexpr size_t MaxRetriesPerTick = 100;
constexpr uint32_t RetryEverySeconds = 30;
constexpr uint32_t MaxAccountingAttempts = 20;

uint32_t terminateCause(EndCause cause)
{
    switch (cause) {
    case EndCause::NoTunnels: return TerminateUserRequest;
    case EndCause::SessionTimeout: return TerminateSessionTimeout;
    case EndCause::Disconnected: return TerminateAdminReset;
    case EndCause::Shutdown: return TerminateNasReboot;
    }
    return TerminateUserRequest;
}

// the text of a Reply-Message goes to the log: printable ASCII only, short
std::string printable(const std::string& text)
{
    std::string out;
    for (const unsigned char c : text) {
        if (out.size() >= 80)
            break;
        out += (c >= 0x20 && c < 0x7f) ? static_cast<char>(c) : '?';
    }
    return out;
}

uint32_t jittered(uint32_t seconds)
{
    thread_local std::mt19937 generator { std::random_device {}() };
    const uint32_t spread = std::max<uint32_t>(1, seconds / 10);
    std::uniform_int_distribution<uint32_t> distribution(seconds > spread ? seconds - spread : 1, seconds + spread);
    return distribution(generator);
}

} // namespace

namespace {

// Framed-IP-Address for IPv4, Framed-IPv6-Address (RFC 6911) for IPv6. true when there is nothing to add.
bool addUserIp(EZRadiusClient& client, const std::string& ip)
{
    constexpr int FramedIpv6Address = 168;
    if (ip.empty())
        return true;
    if (ip.find(':') == std::string::npos)
        return client.AddAttribute(FRAMED_IP_ADDRESS, ip.c_str());
    unsigned char binary[16];
    return inet_pton(AF_INET6, ip.c_str(), binary) != 1
        || client.AddRawAttribute(static_cast<RADIUSAttribute>(FramedIpv6Address), binary, sizeof(binary));
}

}

RadiusService::RadiusService(const RadiusOptions& options)
    : m_options(options)
{
}

RadiusService::~RadiusService()
{
    stop(0);
}

std::string RadiusService::description() const
{
    return "RADIUS server " + m_options.host + ":" + std::to_string(m_options.authPort) + " (accounting " + std::to_string(m_options.acctPort)
        + (m_options.coaPort ? ", Disconnect/CoA on UDP " + std::to_string(m_options.coaPort) : std::string(", no Disconnect/CoA"))
        + (m_options.failOpen ? ", FAIL-OPEN: logins are accepted when the server does not answer" : ", logins are refused when the server does not answer") + ")";
}

bool RadiusService::runOnReactor(std::function<void()> work, uint32_t waitMs)
{
    auto done = std::make_shared<std::promise<void>>();
    std::future<void> future = done->get_future();
    m_reactor->post([work = std::move(work), done]() {
        work();
        done->set_value();
    });
    return future.wait_for(std::chrono::milliseconds(waitMs)) == std::future_status::ready;
}

bool RadiusService::start(netrector::EpollReactor* reactor, std::string& error)
{
    if (m_options.host.empty() || m_options.secret.empty()) {
        error = "RADIUS needs a server and a secret";
        return false;
    }
    if (!reactor) {
        error = "no reactor";
        return false;
    }
    m_reactor = reactor;

    // the library's objects are created on the thread that will run them
    auto ok = std::make_shared<bool>(false);
    auto reason = std::make_shared<std::string>();
    if (!runOnReactor([this, ok, reason]() { *ok = open(*reason); }, 15000)) {
        error = "the reactor did not answer";
        return false;
    }
    if (!*ok) {
        error = *reason;
        return false;
    }
    m_running = true;
    return true;
}

bool RadiusService::open(std::string& error)
{
    EZClientSettings settings;
    settings.Host = m_options.host;
    settings.Secret = m_options.secret;
    settings.AuthenticationPort = m_options.authPort;
    settings.AccountingPort = m_options.acctPort;
    settings.CoAPort = m_options.coaPort;
    settings.TimeOut = static_cast<int>(m_options.timeoutMs);
    settings.RetryCount = static_cast<int>(std::max<uint32_t>(1, m_options.retries));
    settings.NAS_IP = m_options.nasIp;

    m_pool = EZRadiusPool::create(m_reactor, settings);
    if (!m_pool) {
        error = "cannot create the RADIUS connection pool";
        return false;
    }
    m_pool->setConnections(static_cast<int>(std::max<uint32_t>(1, m_options.connections)));

    if (m_options.coaPort != 0 && m_sessions) {
        m_coa = std::make_unique<EZCoA>(m_reactor, settings);
        m_coa->SetGetRequests([](RADIUSPacketTypeCodes type, RadiusPacket& request, EZResponse& response, void* self) {
            return static_cast<RADIUSPacketTypeCodes>(static_cast<RadiusService*>(self)->coaRequest(static_cast<int>(type), request, response));
        }, this);
        if (!m_coa->Start()) {
            error = "cannot listen for Disconnect/CoA on UDP " + std::to_string(m_options.coaPort);
            m_coa.reset();
            return false;
        }
    }

    m_nextRetry = Clock::now() + std::chrono::seconds(RetryEverySeconds);
    m_timer = m_reactor->addTimer(TickMs, [this]() { tick(); });
    m_active = true;
    return true;
}

void RadiusService::stop(uint32_t waitMs)
{
    if (!m_running.exchange(false))
        return;

    // The Stop of every session (queued by SessionManager::shutdown()) is on its way: give it time to be acknowledged. The first
    // empty task makes sure that everything posted before this call has been handled, so the in-flight count is complete.
    const auto deadline = Clock::now() + std::chrono::milliseconds(waitMs);
    runOnReactor([]() {}, waitMs);
    while (m_accountingInFlight.load() > 0 && Clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    if (m_accountingInFlight.load() > 0)
        NR_LOG(netrector::LOG_WARN, "[radius] %d accounting request(s) were not acknowledged before the server stopped", m_accountingInFlight.load());

    if (!runOnReactor([this]() { close(); }, 5000))
        NR_LOG(netrector::LOG_WARN, "[radius] the reactor did not answer: the RADIUS sockets are not closed");
}

void RadiusService::close()
{
    m_active = false;
    m_reactor->removeTimer(m_timer);
    // in the order the library asks for: clients, CoA, pool
    m_calls.clear();
    m_coa.reset();
    if (m_pool)
        m_pool->close();
    m_pool.reset();
}

RadiusService::Stats RadiusService::stats() const
{
    Stats s;
    s.accessRequests = m_accessRequests; s.accepted = m_accepted; s.rejected = m_rejected; s.failed = m_failed;
    s.accountingSent = m_accountingSent; s.accountingFailed = m_accountingFailed; s.accountingDropped = m_accountingDropped;
    s.accountingQueued = m_accountingQueued; s.disconnects = m_disconnects; s.coaRequests = m_coaRequests;
    return s;
}

// ---------------------------------------------------------------------------------------------------------------------------
// authentication

void RadiusService::authenticate(const Request& request, std::function<void(const Decision&)> done)
{
    if (!m_running.load()) {
        Decision decision;
        decision.reason = "the RADIUS service is stopped";
        done(decision);
        return;
    }
    m_reactor->post([this, request, done = std::move(done)]() mutable { startAuthentication(request, std::move(done)); });
}

void RadiusService::startAuthentication(const Request& request, std::function<void(const Decision&)> done)
{
    if (!m_active) {
        Decision decision;
        decision.reason = "the RADIUS service is stopped";
        done(decision);
        return;
    }
    m_accessRequests++;

    EZClientSettings settings;
    settings.Host = m_options.host;
    settings.Secret = m_options.secret;
    settings.AuthenticationPort = m_options.authPort;
    settings.AccountingPort = m_options.acctPort;
    settings.TimeOut = static_cast<int>(m_options.timeoutMs);
    settings.RetryCount = static_cast<int>(std::max<uint32_t>(1, m_options.retries));
    settings.Pool = m_pool;

    auto client = std::make_unique<EZRadiusClient>(m_reactor, settings);
    bool built = client->AddAttribute(USER_NAME, request.username.c_str())
        && client->AddAttribute(USER_PASSWORD, request.password.c_str())
        && client->AddAttribute(NAS_IDENTIFIER, m_options.nasIdentifier.c_str())
        && client->AddAttribute(NAS_PORT_TYPE, static_cast<uint32_t>(5))        // Virtual
        && client->AddAttribute(SERVICE_TYPE, static_cast<uint32_t>(2))         // Framed
        && client->AddAttribute(CALLED_STATION_ID, m_options.nasIdentifier.c_str());
    if (built && !m_options.nasIp.empty())
        built = client->AddAttribute(NAS_IP_ADDRESS, m_options.nasIp.c_str());
    if (built && !request.deviceId.empty())
        built = client->AddAttribute(CALLING_STATION_ID, request.deviceText.c_str());
    if (built)
        built = addUserIp(*client, request.userIp);

    if (!built) {        // a value the RADIUS format cannot carry (a password longer than 128 bytes, ...)
        m_rejected++;
        Decision decision;
        decision.reason = "the user name or password cannot be sent to the RADIUS server";
        done(decision);
        return;
    }

    const uint64_t id = m_nextCall++;
    EZRadiusClient* raw = client.get();
    m_calls[id].client = std::move(client);

    const bool sent = raw->Send(C_ACCESS_REQUEST, [this, id, done](EZRadiusClient& c, EZResult result) {
        Decision decision;
        if (result == EZResult::OK && c.GetResponseType() == ACCESS_ACCEPT) {
            m_accepted++;
            decision.accepted = true;
            const AttrValue timeout = c.GetAttribute(SESSION_TIMEOUT);
            if (timeout.valid)
                decision.sessionTimeoutSeconds = timeout.intValue;
            const AttrValue interim = c.GetAttribute(ACCT_INTERIM_INTERVAL);
            if (interim.valid)
                decision.interimSeconds = interim.intValue;
        } else if (result == EZResult::OK) {
            m_rejected++;
            decision.reason = "rejected by the RADIUS server";
            const AttrValue message = c.GetAttribute(REPLY_MESSAGE);
            if (message.valid && !message.strValue.empty())
                decision.reason += ": " + printable(message.strValue);
        } else {
            m_failed++;
            if (m_options.failOpen) {
                NR_LOG(netrector::LOG_WARN, "[radius] the server did not answer: login accepted (fail-open)");
                decision.accepted = true;
            } else {
                decision.reason = "the RADIUS server did not answer";
            }
        }
        done(decision);
        m_reactor->post([this, id]() { finishCall(id); });      // the client is destroyed outside its own callback
    });

    if (!sent) {
        m_failed++;
        Decision decision;
        decision.accepted = m_options.failOpen;
        decision.reason = "cannot send the request to the RADIUS server";
        finishCall(id);
        done(decision);
    }
}

void RadiusService::finishCall(uint64_t id)
{
    m_calls.erase(id);
}

// ---------------------------------------------------------------------------------------------------------------------------
// accounting

void RadiusService::onSessionStarted(const std::shared_ptr<DeviceSession>& session)
{
    if (!m_running.load())
        return;
    m_reactor->post([this, session]() { sessionStarted(session); });
}

void RadiusService::onSessionEnded(const std::shared_ptr<DeviceSession>& session, EndCause cause)
{
    if (!m_running.load())
        return;
    // the totals are read here, at the moment of the end, not later on the RADIUS thread
    m_reactor->post([this, session, cause]() { sessionEnded(session, cause); });
}

RadiusService::AcctRecord RadiusService::recordOf(const DeviceSession& session, uint32_t status, uint32_t cause) const
{
    AcctRecord record;
    record.status = status;
    record.username = session.username;
    record.sessionId = session.accountingId;
    record.device = session.deviceId.empty() ? std::string() : session.deviceText;
    record.userIp = session.userIp;
    record.uploaded = session.uploadedBytes();
    record.downloaded = session.downloadedBytes();
    record.seconds = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - session.startedAt).count());
    record.cause = cause;
    return record;
}

void RadiusService::scheduleInterim(uint64_t id, AcctState& state, bool first)
{
    (void)first;
    uint32_t interval = state.session->interimSeconds();
    if (interval == 0)
        interval = m_options.defaultInterimSeconds;
    if (interval == 0) {
        state.due = m_due.end();        // no interim accounting
        return;
    }
    state.due = m_due.emplace(Clock::now() + std::chrono::seconds(jittered(interval)), id);
}

void RadiusService::sessionStarted(const std::shared_ptr<DeviceSession>& session)
{
    // already over (its last tunnel closed on another thread while this was on the way): the Stop is enough
    if (!m_active || session->ended())
        return;
    AcctState& state = m_states[session->id];
    state.session = session;
    scheduleInterim(session->id, state, true);
    sendAccounting(recordOf(*session, 1, 0));
}

void RadiusService::sessionEnded(const std::shared_ptr<DeviceSession>& session, EndCause cause)
{
    if (!m_active)
        return;
    const auto found = m_states.find(session->id);
    if (found != m_states.end()) {
        if (found->second.due != m_due.end())
            m_due.erase(found->second.due);
        m_states.erase(found);
    }
    sendAccounting(recordOf(*session, 2, terminateCause(cause)));
}

void RadiusService::sendAccounting(AcctRecord record)
{
    EZClientSettings settings;
    settings.Host = m_options.host;
    settings.Secret = m_options.secret;
    settings.AuthenticationPort = m_options.authPort;
    settings.AccountingPort = m_options.acctPort;
    settings.TimeOut = static_cast<int>(m_options.timeoutMs);
    settings.RetryCount = static_cast<int>(std::max<uint32_t>(1, m_options.retries));
    settings.Pool = m_pool;

    auto client = std::make_unique<EZRadiusClient>(m_reactor, settings);
    bool built = client->AddAttribute(ACCT_STATUS_TYPE, record.status)
        && client->AddAttribute(USER_NAME, record.username.c_str())
        && client->AddAttribute(ACCT_SESSION_ID, record.sessionId.c_str())
        && client->AddAttribute(NAS_IDENTIFIER, m_options.nasIdentifier.c_str())
        && client->AddAttribute(NAS_PORT_TYPE, static_cast<uint32_t>(5))
        && client->AddAttribute(SERVICE_TYPE, static_cast<uint32_t>(2));
    if (built && !m_options.nasIp.empty())
        built = client->AddAttribute(NAS_IP_ADDRESS, m_options.nasIp.c_str());
    if (built && !record.device.empty())
        built = client->AddAttribute(CALLING_STATION_ID, record.device.c_str());
    if (built)
        built = addUserIp(*client, record.userIp);
    if (built && record.status != 1) {
        built = client->AddAttribute(ACCT_SESSION_TIME, static_cast<uint32_t>(std::min<uint64_t>(record.seconds, 0xFFFFFFFFu)))
            && client->AddAttribute(ACCT_INPUT_OCTETS, static_cast<uint32_t>(record.uploaded & 0xFFFFFFFFu))
            && client->AddAttribute(ACCT_INPUT_GIGAWORDS, static_cast<uint32_t>(record.uploaded >> 32))
            && client->AddAttribute(ACCT_OUTPUT_OCTETS, static_cast<uint32_t>(record.downloaded & 0xFFFFFFFFu))
            && client->AddAttribute(ACCT_OUTPUT_GIGAWORDS, static_cast<uint32_t>(record.downloaded >> 32));
    }
    if (built && record.status == 2)
        built = client->AddAttribute(ACCT_TERMINATE_CAUSE, record.cause);
    if (!built) {
        m_accountingDropped++;
        NR_LOG(netrector::LOG_WARN, "[radius] accounting of session %s cannot be built", record.sessionId.c_str());
        return;
    }

    const uint64_t id = m_nextCall++;
    EZRadiusClient* raw = client.get();
    m_calls[id].client = std::move(client);
    m_accountingInFlight++;

    const bool sent = raw->Send(C_ACCOUNTING_REQUEST, [this, id, record](EZRadiusClient& c, EZResult result) mutable {
        m_accountingInFlight--;
        if (result == EZResult::OK && c.GetResponseType() == ACCOUNTING_RESPONSE) {
            m_accountingSent++;
        } else {
            m_accountingFailed++;
            // a lost Start or Stop is sent again later; a lost Interim-Update is not (the next one carries the totals)
            if (record.status != 3 && ++record.attempts < MaxAccountingAttempts) {
                if (m_retry.size() >= m_options.maxQueuedAccounting) {
                    m_retry.pop_front();
                    m_accountingDropped++;
                }
                m_retry.push_back(std::move(record));
                m_accountingQueued = m_retry.size();
            } else if (record.status != 3) {
                m_accountingDropped++;
                NR_LOG(netrector::LOG_WARN, "[radius] accounting (status %u) of session %s dropped after %u attempts", record.status,
                       record.sessionId.c_str(), MaxAccountingAttempts);
            }
        }
        m_reactor->post([this, id]() { finishCall(id); });
    });
    if (!sent) {
        m_accountingInFlight--;
        m_accountingFailed++;
        finishCall(id);
    }
}

void RadiusService::retryAccounting()
{
    size_t count = 0;
    while (!m_retry.empty() && count++ < MaxRetriesPerTick) {
        AcctRecord record = std::move(m_retry.front());
        m_retry.pop_front();
        sendAccounting(std::move(record));
    }
    m_accountingQueued = m_retry.size();
}

void RadiusService::tick()
{
    const auto now = Clock::now();

    size_t count = 0;
    while (!m_due.empty() && m_due.begin()->first <= now && count++ < MaxInterimPerTick) {
        const uint64_t id = m_due.begin()->second;
        const auto found = m_states.find(id);
        if (found == m_states.end()) {
            m_due.erase(m_due.begin());
            continue;
        }
        m_due.erase(m_due.begin());
        found->second.due = m_due.end();
        sendAccounting(recordOf(*found->second.session, 3, 0));
        scheduleInterim(id, found->second, false);
    }

    if (now >= m_nextRetry) {
        m_nextRetry = now + std::chrono::seconds(RetryEverySeconds);
        retryAccounting();
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// Disconnect-Request / CoA-Request from the RADIUS server

uint32_t RadiusService::coaRequest(int type, RadiusPacket& request, EZResponse& response)
{
    m_coaRequests++;
    const std::string sessionId = request.getAttribute(ACCT_SESSION_ID).strValue;
    const AttrValue user = request.getAttribute(USER_NAME);

    if (type == DISCONNECT_REQUEST) {
        size_t count = 0;
        if (!sessionId.empty())
            count = m_sessions->disconnectByAccountingId(sessionId, EndCause::Disconnected);
        else if (user.valid && !user.strValue.empty())
            count = m_sessions->disconnectUser(user.strValue, EndCause::Disconnected);
        if (count == 0) {
            response.AddAttribute(static_cast<RADIUSAttribute>(101), ErrorSessionContextNotFound);
            return DISCONNECT_NAK;
        }
        m_disconnects += count;
        NR_LOG(netrector::LOG_INFO, "[radius] Disconnect-Request: %zu session(s) of '%s' closed", count,
               sessionId.empty() ? user.strValue.c_str() : sessionId.c_str());
        return DISCONNECT_ACK;
    }

    if (type == COA_REQUEST) {
        const AttrValue timeout = request.getAttribute(SESSION_TIMEOUT);
        const AttrValue interim = request.getAttribute(ACCT_INTERIM_INTERVAL);
        if (!timeout.valid && !interim.valid) {
            response.AddAttribute(static_cast<RADIUSAttribute>(101), ErrorUnsupportedAttribute);
            return COA_NAK;
        }
        const std::shared_ptr<DeviceSession> session = sessionId.empty() ? nullptr : m_sessions->findByAccountingId(sessionId);
        if (!session) {
            response.AddAttribute(static_cast<RADIUSAttribute>(101), ErrorSessionContextNotFound);
            return COA_NAK;
        }
        if (timeout.valid)
            session->setSessionTimeoutSeconds(timeout.intValue);
        if (interim.valid)
            session->setInterimSeconds(interim.intValue);
        return COA_ACK;
    }

    return COA_NAK;
}
