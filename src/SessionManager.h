#ifndef SESSIONMANAGER_H
#define SESSIONMANAGER_H

#include "Authentication.h"
#include "Authenticator.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace netrector { class EpollReactor; struct ReactorLiveToken; }

class DeviceSession;

// What ArsPandServer knows about one accepted tunnel connection, in a form other threads may use. The tunnel itself lives on one reactor
// thread; everything that must reach it from elsewhere (a late answer of the RADIUS server, "disconnect this user") goes through
// post(), which runs the task on that reactor thread, and only while the tunnel still exists.
class TunnelControl : public std::enable_shared_from_this<TunnelControl> {
public:
    // |closer| is called on the reactor thread by requestClose().
    TunnelControl(netrector::EpollReactor* reactor, std::function<void()> closer);

    // Any thread. false when the tunnel is already gone (the task is not run).
    bool post(std::function<void()> task);
    void requestClose();

    // The session this tunnel belongs to once its login was accepted. bindSession() fails when the tunnel is already gone, so a
    // session never keeps a tunnel that will not call release().
    bool bindSession(std::shared_ptr<DeviceSession> session);
    std::shared_ptr<DeviceSession> session() const;

    // Reactor thread, from the tunnel's onClose(): from now on post() does nothing. Returns the session to release.
    std::shared_ptr<DeviceSession> detach();
    bool alive() const;

private:
    mutable std::mutex m_mutex;
    netrector::EpollReactor* m_reactor;
    std::shared_ptr<netrector::ReactorLiveToken> m_token;
    std::function<void()> m_closer;
    std::shared_ptr<DeviceSession> m_session;
    bool m_alive = true;
};

// Why a session ended (for the log, the panel and, later, Acct-Terminate-Cause).
enum class EndCause {
    NoTunnels,          // the last tunnel closed (and the linger time, if there is one, passed)
    Disconnected,       // an administrator or the RADIUS server (Disconnect-Request) disconnected it
    SessionTimeout,     // the Session-Timeout of the authenticator is over
    Shutdown            // the server stopped
};
const char* endCauseText(EndCause cause);

// One VPN connection of one device of a user: all tunnels that log in with the same user name and Device-ID belong to it. The
// counters are written by the reactor threads of its tunnels (the data path takes no lock).
class DeviceSession {
public:
    DeviceSession(uint64_t id, std::string username, std::string deviceId, std::string deviceText, std::string peer, std::string accountingId);

    const uint64_t id;
    const std::string username;
    const std::string deviceId;             // 8 bytes
    const std::string deviceText;           // 16 hex digits
    const std::string peer;                 // the client address of its first tunnel
    const std::string accountingId;         // unique Acct-Session-Id
    const std::chrono::steady_clock::time_point startedAt;
    const int64_t startedUnix;

    // uploaded = from the user to the Internet, downloaded = from the Internet to the user (all tunnels together, UDP included)
    void addUploaded(uint64_t bytes) { m_uploaded.fetch_add(bytes, std::memory_order_relaxed); }
    void addDownloaded(uint64_t bytes) { m_downloaded.fetch_add(bytes, std::memory_order_relaxed); }
    uint64_t uploadedBytes() const { return m_uploaded.load(std::memory_order_relaxed); }
    uint64_t downloadedBytes() const { return m_downloaded.load(std::memory_order_relaxed); }

    // from the authenticator, 0 = none (set when the session is created or renewed by a new login)
    uint32_t sessionTimeoutSeconds() const { return m_sessionTimeout.load(std::memory_order_relaxed); }
    uint32_t interimSeconds() const { return m_interim.load(std::memory_order_relaxed); }
    void setSessionTimeoutSeconds(uint32_t seconds) { m_sessionTimeout.store(seconds, std::memory_order_relaxed); }
    void setInterimSeconds(uint32_t seconds) { m_interim.store(seconds, std::memory_order_relaxed); }

    uint32_t tunnelCount() const { return m_tunnelCount.load(std::memory_order_relaxed); }
    bool ended() const { return m_ended.load(); }

private:
    friend class SessionManager;
    std::atomic<uint64_t> m_uploaded { 0 };
    std::atomic<uint64_t> m_downloaded { 0 };
    std::atomic<uint32_t> m_tunnelCount { 0 };
    std::atomic<bool> m_ended { false };
    std::atomic<uint32_t> m_sessionTimeout { 0 };
    std::atomic<uint32_t> m_interim { 0 };
    EndCause m_disconnectCause = EndCause::Disconnected;            // under m_mutex: why it is being disconnected

    mutable std::mutex m_mutex;                                     // the members below
    std::vector<std::shared_ptr<TunnelControl>> m_controls;
    std::string m_verifier;                                         // HMAC of the password that was accepted (never the password)
    std::chrono::steady_clock::time_point m_lingerSince;            // when the last tunnel closed
    bool m_disconnecting = false;
};

// Listeners are called OUTSIDE the manager's locks, on the thread that caused the event; they must be quick and thread-safe (post the
// work to another thread).
class SessionListener {
public:
    virtual ~SessionListener() = default;
    virtual void onSessionStarted(const std::shared_ptr<DeviceSession>&) {}
    virtual void onSessionTunnelsChanged(const std::shared_ptr<DeviceSession>&) {}
    virtual void onSessionEnded(const std::shared_ptr<DeviceSession>&, EndCause) {}
};

struct OnlineEntry {
    uint64_t sessionId = 0;
    std::string username;
    std::string deviceText;
    std::string peer;
    std::string accountingId;
    int64_t startedUnix = 0;
    uint64_t durationSeconds = 0;
    uint32_t tunnels = 0;
    uint64_t uploadedBytes = 0;
    uint64_t downloadedBytes = 0;
    bool lingering = false;         // no tunnel right now, kept for a short time so that a reconnect continues the same session
};

struct LoginResult {
    bool accepted = false;
    std::shared_ptr<DeviceSession> session;     // set when accepted
    std::string reason;
    uint8_t status = Authentication::StatusRefused;     // what the client is told when refused
};

// The sessions of ArsPandServer and the gate in front of the authenticator.
//
//  * One session per (user name, Device-ID). The authenticator is asked once when a session starts, never once per tunnel: tunnels of the
//    same device that log in while the answer is awaited wait for it (a core opens several tunnels at once), and tunnels that log in
//    later with the same password are accepted from the session without asking again.
//  * A password that is different from the accepted one is asked again, but a refused (user, password) is remembered for a while and
//    one user can cause only a limited number of questions per minute: wrong passwords cannot flood the authenticator (RADIUS).
//  * A session ends the moment its last tunnel closes. With a linger time (0 by default) it stays that long, so that a reconnect
//    continues it instead of starting a new accounting session.
//  * A device that was disconnected (administrator, RADIUS Disconnect-Request) is remembered for a while and refused without asking the
//    authenticator, with a status that tells the client to stop: otherwise it would reconnect at once, and two devices of one account
//    with a limit of one session would disconnect each other for ever. A new connection of the app has a new Device-ID and is asked as usual.
//
// Thread-safe: sessions are split into shards by user name, each with its own mutex.
class SessionManager {
public:
    struct Options {
        uint32_t lingerSeconds = 0;
        uint32_t disconnectedSeconds = 3600;        // how long a disconnected device stays refused
        uint32_t rejectCacheSeconds = 30;
        uint32_t maxAuthPerUserPerMinute = 30;      // questions to the authenticator per user name (0 = no limit)
    };

    SessionManager(Authenticator& authenticator, const Options& options);
    ~SessionManager();

    // before the first login
    void addListener(SessionListener* listener);

    // |done| is called exactly once, inline or from another thread (the thread of the authenticator).
    void login(const Authenticator::Request& request, const std::shared_ptr<TunnelControl>& control, std::function<void(const LoginResult&)> done);

    // a tunnel of |session| closed
    void release(const std::shared_ptr<DeviceSession>& session, const std::shared_ptr<TunnelControl>& control);

    // once a second: ends the sessions whose linger time is over, forgets old refusals
    void sweep();

    std::vector<OnlineEntry> online() const;
    size_t sessionCount() const;

    // the accounts changed: what was refused before may be right now
    void forgetRefusals();

    // close all tunnels of a session / of every session of a user; the session ends when the last one is closed. Returns how many sessions.
    size_t disconnectSession(uint64_t sessionId, EndCause cause = EndCause::Disconnected);
    // |replacementPossible|: the request came from the RADIUS server, which may disconnect a session to make room for another device
    size_t disconnectByAccountingId(const std::string& accountingId, EndCause cause = EndCause::Disconnected, bool replacementPossible = false);
    size_t disconnectUser(const std::string& username, EndCause cause = EndCause::Disconnected, bool replacementPossible = false);
    // the session with this Acct-Session-Id (nullptr if none)
    std::shared_ptr<DeviceSession> findByAccountingId(const std::string& accountingId) const;

    // the server stops: ends every session
    void shutdown();

    const Options& options() const { return m_options; }

private:
    struct Waiter {
        std::shared_ptr<TunnelControl> control;
        std::function<void(const LoginResult&)> done;
    };
    struct Pending {
        std::string verifier;
        std::vector<Waiter> waiters;
    };
    struct Throttle {
        std::chrono::steady_clock::time_point windowStart;
        uint32_t count = 0;
    };
    struct Disconnected {
        std::chrono::steady_clock::time_point until;
        uint8_t status = 0;
    };
    // the last login of a user that needed a new session: which device, with which password, when
    struct Arrival {
        std::string key;
        std::string verifier;
        std::chrono::steady_clock::time_point at;
    };
    struct Shard {
        mutable std::mutex mutex;
        std::unordered_map<std::string, std::shared_ptr<DeviceSession>> sessions;      // key: user \0 deviceId
        std::unordered_map<std::string, std::shared_ptr<Pending>> pending;             // same key
        std::unordered_map<std::string, std::chrono::steady_clock::time_point> refused; // user \0 verifier -> until
        std::unordered_map<std::string, Throttle> throttles;                           // user name
        std::unordered_map<std::string, Disconnected> disconnected;                    // key: user \0 deviceId
        std::unordered_map<std::string, Arrival> arrivals;                             // user name
    };
    static constexpr size_t ShardCount = 16;

    Shard& shardFor(const std::string& username);
    std::string verifierOf(const std::string& username, const std::string& password) const;
    bool attachLocked(const std::shared_ptr<DeviceSession>& session, const std::shared_ptr<TunnelControl>& control);
    void complete(const std::string& key, const std::string& username, const std::shared_ptr<Pending>& pending,
                  const Authenticator::Request& request, const Authenticator::Decision& decision);
    void finish(const std::shared_ptr<DeviceSession>& session, EndCause cause);
    void disconnectLocked(const std::shared_ptr<DeviceSession>& session, EndCause cause, bool replacementPossible = false);
    void finishIfIdle(const std::shared_ptr<DeviceSession>& session);
    void ended(const std::shared_ptr<DeviceSession>& session, EndCause cause);

    Authenticator& m_authenticator;
    Options m_options;
    std::string m_hmacKey;
    Shard m_shards[ShardCount];
    std::vector<SessionListener*> m_listeners;
    std::atomic<uint64_t> m_nextId { 1 };
    std::string m_idPrefix;                 // makes the accounting ids unique across restarts
};

#endif // SESSIONMANAGER_H
