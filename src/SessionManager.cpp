#include "SessionManager.h"

#include "clsEpollReactor.h"
#include "clsLog.h"

#include <openssl/hmac.h>
#include <openssl/mem.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <random>

namespace {

using Clock = std::chrono::steady_clock;
// a new device that logged in this shortly before a RADIUS disconnect is taken to be its reason
constexpr std::chrono::seconds ReplacementWindow(30);

std::string sessionKey(const std::string& username, const std::string& deviceId)
{
    std::string key = username;
    key += '\0';
    key += deviceId;
    return key;
}

bool sameBytes(const std::string& a, const std::string& b)
{
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

} // namespace

const char* endCauseText(EndCause cause)
{
    switch (cause) {
    case EndCause::NoTunnels: return "no tunnel left";
    case EndCause::Disconnected: return "disconnected";
    case EndCause::SessionTimeout: return "session timeout";
    case EndCause::Shutdown: return "server stopped";
    }
    return "?";
}

// ---------------------------------------------------------------------------------------------------------------------------
// TunnelControl

TunnelControl::TunnelControl(netrector::EpollReactor* reactor, std::function<void()> closer)
    : m_reactor(reactor)
    , m_token(reactor ? reactor->liveToken() : nullptr)
    , m_closer(std::move(closer))
{
}

bool TunnelControl::alive() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_alive;
}

bool TunnelControl::post(std::function<void()> task)
{
    if (!alive() || !m_token)
        return false;

    // the reactor may be gone (the server is stopping): the token says so, under its mutex
    std::lock_guard<std::mutex> tokenLock(m_token->mutex);
    if (!m_token->reactor)
        return false;
    std::shared_ptr<TunnelControl> self = shared_from_this();
    m_token->reactor->post([self, task = std::move(task)] {
        if (self->alive())      // checked on the reactor thread, the thread that detaches
            task();
    });
    return true;
}

void TunnelControl::requestClose()
{
    std::shared_ptr<TunnelControl> self = shared_from_this();
    post([self] { self->m_closer(); });
}

bool TunnelControl::bindSession(std::shared_ptr<DeviceSession> session)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_alive)
        return false;
    m_session = std::move(session);
    return true;
}

std::shared_ptr<DeviceSession> TunnelControl::session() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_session;
}

std::shared_ptr<DeviceSession> TunnelControl::detach()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_alive = false;
    m_closer = nullptr;
    std::shared_ptr<DeviceSession> session;
    session.swap(m_session);
    return session;
}

// ---------------------------------------------------------------------------------------------------------------------------
// DeviceSession

DeviceSession::DeviceSession(uint64_t id_, std::string username_, std::string deviceId_, std::string deviceText_, std::string peer_,
                             std::string accountingId_)
    : id(id_)
    , username(std::move(username_))
    , deviceId(std::move(deviceId_))
    , deviceText(std::move(deviceText_))
    , peer(std::move(peer_))
    , accountingId(std::move(accountingId_))
    , startedAt(Clock::now())
    , startedUnix(static_cast<int64_t>(std::time(nullptr)))
    , m_lingerSince(Clock::now())
{
}

// ---------------------------------------------------------------------------------------------------------------------------
// SessionManager

SessionManager::SessionManager(Authenticator& authenticator, const Options& options)
    : m_authenticator(authenticator)
    , m_options(options)
{
    std::random_device device;
    for (int i = 0; i < 8; i++) {
        const uint32_t word = device();
        for (int b = 0; b < 4; b++)
            m_hmacKey += static_cast<char>((word >> (8 * b)) & 0xFF);
    }
    char prefix[16];
    std::snprintf(prefix, sizeof(prefix), "%08llX", static_cast<unsigned long long>(std::time(nullptr)));
    m_idPrefix = prefix;
}

SessionManager::~SessionManager() = default;

void SessionManager::addListener(SessionListener* listener)
{
    m_listeners.push_back(listener);
}

SessionManager::Shard& SessionManager::shardFor(const std::string& username)
{
    return m_shards[std::hash<std::string>()(username) % ShardCount];
}

std::string SessionManager::verifierOf(const std::string& username, const std::string& password) const
{
    std::string data = username;
    data += '\0';
    data += password;
    unsigned char digest[32];
    unsigned int length = sizeof(digest);
    HMAC(EVP_sha256(), m_hmacKey.data(), m_hmacKey.size(), reinterpret_cast<const unsigned char*>(data.data()), data.size(), digest, &length);
    return std::string(reinterpret_cast<char*>(digest), length);
}

// Shard mutex held. false when the tunnel is already gone.
bool SessionManager::attachLocked(const std::shared_ptr<DeviceSession>& session, const std::shared_ptr<TunnelControl>& control)
{
    if (!control->bindSession(session))
        return false;
    std::lock_guard<std::mutex> lock(session->m_mutex);
    session->m_controls.push_back(control);
    session->m_tunnelCount = static_cast<uint32_t>(session->m_controls.size());
    return true;
}

void SessionManager::login(const Authenticator::Request& request, const std::shared_ptr<TunnelControl>& control,
                           std::function<void(const LoginResult&)> done)
{
    const std::string verifier = verifierOf(request.username, request.password);
    const std::string key = sessionKey(request.username, request.deviceId);
    Shard& shard = shardFor(request.username);
    const auto now = Clock::now();

    LoginResult immediate;
    bool answerNow = false;
    std::shared_ptr<Pending> mine;
    {
        std::lock_guard<std::mutex> lock(shard.mutex);

        // 0. this device was disconnected: it is told so, whatever it sends
        const auto gone = shard.disconnected.find(key);
        if (gone != shard.disconnected.end() && gone->second.until > now) {
            answerNow = true;
            immediate.reason = "this device was disconnected";
            immediate.status = gone->second.status;
        }

        // 1. the session of this device exists and this is its password: no question at all
        auto found = shard.sessions.find(key);
        if (!answerNow && found == shard.sessions.end())
            shard.arrivals[request.username] = { key, verifier, now };
        if (!answerNow && found != shard.sessions.end() && !found->second->ended()) {
            std::string current;
            bool disconnecting;
            {
                std::lock_guard<std::mutex> sessionLock(found->second->m_mutex);
                current = found->second->m_verifier;
                disconnecting = found->second->m_disconnecting;
            }
            if (!disconnecting && sameBytes(current, verifier)) {
                answerNow = true;
                if (attachLocked(found->second, control))
                    immediate.accepted = true, immediate.session = found->second;
                else
                    immediate.reason = "the tunnel is already closed";
            }
        }

        // 2. the same wrong password was refused a moment ago
        if (!answerNow) {
            const auto refused = shard.refused.find(request.username + std::string(1, '\0') + verifier);
            if (refused != shard.refused.end() && refused->second > now) {
                answerNow = true;
                immediate.reason = "refused a moment ago";
            }
        }

        // 3. the same question is already being asked: wait for its answer
        std::shared_ptr<Pending> existing;
        if (!answerNow) {
            const auto p = shard.pending.find(key);
            if (p != shard.pending.end()) {
                existing = p->second;
                if (sameBytes(existing->verifier, verifier)) {
                    existing->waiters.push_back({ control, std::move(done) });
                    return;
                }
            }
        }

        // 4. a new question; one user can cause only so many per minute
        if (!answerNow && m_options.maxAuthPerUserPerMinute > 0) {
            Throttle& throttle = shard.throttles[request.username];
            if (now - throttle.windowStart >= std::chrono::minutes(1)) {
                throttle.windowStart = now;
                throttle.count = 0;
            }
            if (throttle.count >= m_options.maxAuthPerUserPerMinute) {
                answerNow = true;
                immediate.reason = "too many login attempts for this user";
            } else {
                throttle.count++;
            }
        }

        if (!answerNow) {
            mine = std::make_shared<Pending>();
            mine->verifier = verifier;
            mine->waiters.push_back({ control, std::move(done) });
            if (!existing)
                shard.pending[key] = mine;      // (with a different password pending, this question stands alone)
        }
    }

    if (answerNow) {
        if (immediate.accepted)
            for (SessionListener* listener : m_listeners)
                listener->onSessionTunnelsChanged(immediate.session);
        done(immediate);
        return;
    }

    Authenticator::Request meta = request;
    meta.password.clear();
    m_authenticator.authenticate(request, [this, key, meta, mine](const Authenticator::Decision& decision) {
        complete(key, meta.username, mine, meta, decision);
    });
}

void SessionManager::complete(const std::string& key, const std::string& username, const std::shared_ptr<Pending>& pending,
                              const Authenticator::Request& meta, const Authenticator::Decision& decision)
{
    Shard& shard = shardFor(username);
    std::vector<Waiter> waiters;
    std::vector<bool> attached;
    std::shared_ptr<DeviceSession> session;
    bool created = false;
    uint8_t refusedStatus = 0;
    {
        std::lock_guard<std::mutex> lock(shard.mutex);
        const auto p = shard.pending.find(key);
        if (p != shard.pending.end() && p->second == pending)
            shard.pending.erase(p);
        waiters.swap(pending->waiters);

        const auto gone = shard.disconnected.find(key);
        if (gone != shard.disconnected.end() && gone->second.until > Clock::now()) {
            refusedStatus = gone->second.status;
        } else if (decision.accepted) {
            const auto found = shard.sessions.find(key);
            bool usable = found != shard.sessions.end() && !found->second->ended();
            if (usable) {
                std::lock_guard<std::mutex> sessionLock(found->second->m_mutex);
                usable = !found->second->m_disconnecting;
            }
            if (usable) {
                session = found->second;
            } else {
                const uint64_t id = m_nextId++;
                char suffix[24];
                std::snprintf(suffix, sizeof(suffix), "%08llX", static_cast<unsigned long long>(id));
                session = std::make_shared<DeviceSession>(id, username, meta.deviceId, meta.deviceText, meta.peer, m_idPrefix + suffix);
                shard.sessions[key] = session;      // (replaces a session that is being disconnected)
                created = true;
            }
            {
                std::lock_guard<std::mutex> sessionLock(session->m_mutex);
                session->m_verifier = pending->verifier;    // the password may have changed: the accepted one is the current one
            }
            session->setSessionTimeoutSeconds(decision.sessionTimeoutSeconds);
            session->setInterimSeconds(decision.interimSeconds);
            for (const Waiter& waiter : waiters)
                attached.push_back(attachLocked(session, waiter.control));
        } else {
            if (shard.refused.size() > 100000)
                shard.refused.clear();
            shard.refused[username + std::string(1, '\0') + pending->verifier] = Clock::now() + std::chrono::seconds(m_options.rejectCacheSeconds);
        }
    }

    if (refusedStatus != 0) {
        LoginResult result;
        result.reason = "this device was disconnected";
        result.status = refusedStatus;
        for (Waiter& waiter : waiters)
            waiter.done(result);
        return;
    }

    if (!decision.accepted) {
        NR_LOG(netrector::LOG_INFO, "[server] login of '%s' (device %s) refused: %s", username.c_str(), meta.deviceText.c_str(),
               decision.reason.empty() ? "refused" : decision.reason.c_str());
        LoginResult result;
        result.reason = decision.reason.empty() ? "refused" : decision.reason;
        for (Waiter& waiter : waiters)
            waiter.done(result);
        return;
    }

    if (created) {
        NR_LOG(netrector::LOG_INFO, "[server] session %llu started: '%s' device %s from %s", static_cast<unsigned long long>(session->id),
               username.c_str(), session->deviceText.c_str(), session->peer.c_str());
        for (SessionListener* listener : m_listeners)
            listener->onSessionStarted(session);
    }
    for (size_t i = 0; i < waiters.size(); i++) {
        LoginResult result;
        if (attached[i]) {
            result.accepted = true;
            result.session = session;
        } else {
            result.reason = "the tunnel is already closed";
        }
        waiters[i].done(result);
    }
    for (SessionListener* listener : m_listeners)
        listener->onSessionTunnelsChanged(session);
}

void SessionManager::release(const std::shared_ptr<DeviceSession>& session, const std::shared_ptr<TunnelControl>& control)
{
    bool empty = false;
    bool disconnecting = false;
    EndCause cause = EndCause::Disconnected;
    {
        std::lock_guard<std::mutex> lock(session->m_mutex);
        session->m_controls.erase(std::remove(session->m_controls.begin(), session->m_controls.end(), control), session->m_controls.end());
        session->m_tunnelCount = static_cast<uint32_t>(session->m_controls.size());
        empty = session->m_controls.empty();
        disconnecting = session->m_disconnecting;
        cause = session->m_disconnectCause;
        if (empty)
            session->m_lingerSince = Clock::now();
    }
    for (SessionListener* listener : m_listeners)
        listener->onSessionTunnelsChanged(session);
    if (empty && disconnecting)
        finish(session, cause);
    else if (empty && m_options.lingerSeconds == 0)
        finishIfIdle(session);
}

// Ends a session that has no tunnel, unless one arrived meanwhile (both checked under the lock the logins use).
void SessionManager::finishIfIdle(const std::shared_ptr<DeviceSession>& session)
{
    {
        Shard& shard = shardFor(session->username);
        std::lock_guard<std::mutex> lock(shard.mutex);
        std::lock_guard<std::mutex> sessionLock(session->m_mutex);
        if (!session->m_controls.empty() || session->m_ended.exchange(true))
            return;
        const auto found = shard.sessions.find(sessionKey(session->username, session->deviceId));
        if (found != shard.sessions.end() && found->second == session)
            shard.sessions.erase(found);
    }
    ended(session, EndCause::NoTunnels);
}

void SessionManager::finish(const std::shared_ptr<DeviceSession>& session, EndCause cause)
{
    if (session->m_ended.exchange(true))
        return;
    {
        Shard& shard = shardFor(session->username);
        std::lock_guard<std::mutex> lock(shard.mutex);
        const auto found = shard.sessions.find(sessionKey(session->username, session->deviceId));
        if (found != shard.sessions.end() && found->second == session)
            shard.sessions.erase(found);
    }
    ended(session, cause);
}

void SessionManager::ended(const std::shared_ptr<DeviceSession>& session, EndCause cause)
{
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - session->startedAt).count();
    NR_LOG(netrector::LOG_INFO, "[server] session %llu ended (%s): '%s' device %s, %lld s, uploaded %llu B, downloaded %llu B",
           static_cast<unsigned long long>(session->id), endCauseText(cause), session->username.c_str(), session->deviceText.c_str(),
           static_cast<long long>(seconds), static_cast<unsigned long long>(session->uploadedBytes()),
           static_cast<unsigned long long>(session->downloadedBytes()));
    for (SessionListener* listener : m_listeners)
        listener->onSessionEnded(session, cause);
}

void SessionManager::sweep()
{
    const auto now = Clock::now();
    const auto linger = std::chrono::seconds(m_options.lingerSeconds);
    std::vector<std::shared_ptr<DeviceSession>> expired;
    std::vector<std::shared_ptr<DeviceSession>> timedOut;

    for (Shard& shard : m_shards) {
        std::lock_guard<std::mutex> lock(shard.mutex);
        for (const auto& entry : shard.sessions) {
            std::lock_guard<std::mutex> sessionLock(entry.second->m_mutex);
            if (entry.second->m_controls.empty() && now - entry.second->m_lingerSince >= linger)
                expired.push_back(entry.second);
            else if (const uint32_t limit = entry.second->sessionTimeoutSeconds();
                     limit > 0 && !entry.second->m_disconnecting && now - entry.second->startedAt >= std::chrono::seconds(limit))
                timedOut.push_back(entry.second);
        }
        for (auto it = shard.refused.begin(); it != shard.refused.end();)
            it = it->second <= now ? shard.refused.erase(it) : std::next(it);
        for (auto it = shard.throttles.begin(); it != shard.throttles.end();)
            it = now - it->second.windowStart >= std::chrono::minutes(2) ? shard.throttles.erase(it) : std::next(it);
        for (auto it = shard.disconnected.begin(); it != shard.disconnected.end();)
            it = it->second.until <= now ? shard.disconnected.erase(it) : std::next(it);
        for (auto it = shard.arrivals.begin(); it != shard.arrivals.end();)
            it = now - it->second.at >= ReplacementWindow ? shard.arrivals.erase(it) : std::next(it);
    }
    for (const auto& session : expired)
        finishIfIdle(session);
    for (const auto& session : timedOut)
        disconnectLocked(session, EndCause::SessionTimeout);
}

std::vector<OnlineEntry> SessionManager::online() const
{
    std::vector<OnlineEntry> entries;
    const auto now = Clock::now();
    for (const Shard& shard : m_shards) {
        std::lock_guard<std::mutex> lock(shard.mutex);
        for (const auto& entry : shard.sessions) {
            const DeviceSession& s = *entry.second;
            OnlineEntry item;
            item.sessionId = s.id;
            item.username = s.username;
            item.deviceText = s.deviceText;
            item.peer = s.peer;
            item.accountingId = s.accountingId;
            item.startedUnix = s.startedUnix;
            item.durationSeconds = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(now - s.startedAt).count());
            item.tunnels = s.tunnelCount();
            item.uploadedBytes = s.uploadedBytes();
            item.downloadedBytes = s.downloadedBytes();
            item.lingering = item.tunnels == 0;
            entries.push_back(std::move(item));
        }
    }
    std::sort(entries.begin(), entries.end(), [](const OnlineEntry& a, const OnlineEntry& b) { return a.sessionId < b.sessionId; });
    return entries;
}

size_t SessionManager::sessionCount() const
{
    size_t count = 0;
    for (const Shard& shard : m_shards) {
        std::lock_guard<std::mutex> lock(shard.mutex);
        count += shard.sessions.size();
    }
    return count;
}

void SessionManager::disconnectLocked(const std::shared_ptr<DeviceSession>& session, EndCause cause, bool replacementPossible)
{
    std::vector<std::shared_ptr<TunnelControl>> controls;
    // remembered before the tunnels close: the client reconnects at once
    if (cause == EndCause::Disconnected) {
        const std::string key = sessionKey(session->username, session->deviceId);
        Shard& shard = shardFor(session->username);
        const auto now = Clock::now();
        std::lock_guard<std::mutex> lock(shard.mutex);
        uint8_t status = Authentication::StatusDisconnected;
        const auto arrival = shard.arrivals.find(session->username);
        if (replacementPossible && arrival != shard.arrivals.end() && arrival->second.key != key && now - arrival->second.at < ReplacementWindow) {
            std::lock_guard<std::mutex> sessionLock(session->m_mutex);
            if (sameBytes(arrival->second.verifier, session->m_verifier))
                status = Authentication::StatusUsedElsewhere;
        }
        if (shard.disconnected.size() > 100000)
            shard.disconnected.clear();
        shard.disconnected[key] = { now + std::chrono::seconds(m_options.disconnectedSeconds), status };
    }
    {
        std::lock_guard<std::mutex> lock(session->m_mutex);
        session->m_disconnecting = true;
        session->m_disconnectCause = cause;
        controls = session->m_controls;
    }
    for (const auto& control : controls)
        control->requestClose();
    if (controls.empty())
        finish(session, cause);
}

std::shared_ptr<DeviceSession> SessionManager::findByAccountingId(const std::string& accountingId) const
{
    for (const Shard& shard : m_shards) {
        std::lock_guard<std::mutex> lock(shard.mutex);
        for (const auto& entry : shard.sessions)
            if (entry.second->accountingId == accountingId)
                return entry.second;
    }
    return nullptr;
}

size_t SessionManager::disconnectSession(uint64_t sessionId, EndCause cause)
{
    std::shared_ptr<DeviceSession> found;
    for (Shard& shard : m_shards) {
        std::lock_guard<std::mutex> lock(shard.mutex);
        for (const auto& entry : shard.sessions)
            if (entry.second->id == sessionId)
                found = entry.second;
    }
    if (!found)
        return 0;
    disconnectLocked(found, cause);
    return 1;
}

size_t SessionManager::disconnectByAccountingId(const std::string& accountingId, EndCause cause, bool replacementPossible)
{
    const std::shared_ptr<DeviceSession> found = findByAccountingId(accountingId);
    if (!found)
        return 0;
    disconnectLocked(found, cause, replacementPossible);
    return 1;
}

size_t SessionManager::disconnectUser(const std::string& username, EndCause cause, bool replacementPossible)
{
    std::vector<std::shared_ptr<DeviceSession>> found;
    {
        Shard& shard = shardFor(username);
        std::lock_guard<std::mutex> lock(shard.mutex);
        for (const auto& entry : shard.sessions)
            if (entry.second->username == username)
                found.push_back(entry.second);
    }
    for (const auto& session : found)
        disconnectLocked(session, cause, replacementPossible);
    return found.size();
}

void SessionManager::forgetRefusals()
{
    for (Shard& shard : m_shards) {
        std::lock_guard<std::mutex> lock(shard.mutex);
        shard.refused.clear();
    }
}

void SessionManager::shutdown()
{
    std::vector<std::shared_ptr<DeviceSession>> sessions;
    std::vector<std::shared_ptr<Pending>> pendings;
    for (Shard& shard : m_shards) {
        std::lock_guard<std::mutex> lock(shard.mutex);
        for (const auto& entry : shard.sessions)
            sessions.push_back(entry.second);
        for (const auto& entry : shard.pending)
            pendings.push_back(entry.second);
        shard.pending.clear();
    }
    for (const auto& session : sessions)
        finish(session, EndCause::Shutdown);
    // logins that wait for an answer: refused (their tunnels close with the server)
    for (const auto& pending : pendings) {
        std::vector<Waiter> waiters;
        {
            // the waiters belong to the shard of their user; the pending object is only touched by complete() and here
            waiters.swap(pending->waiters);
        }
        LoginResult result;
        result.reason = "the server is stopping";
        for (Waiter& waiter : waiters)
            waiter.done(result);
    }
}
