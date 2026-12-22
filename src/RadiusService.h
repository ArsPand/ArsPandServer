#ifndef RADIUSSERVICE_H
#define RADIUSSERVICE_H

#include "Authenticator.h"
#include "RadiusOptions.h"
#include "SessionManager.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <unordered_map>

namespace netrector { class EpollReactor; }
class EZCoA;
class EZRadiusClient;
class EZRadiusPool;

// Authentication, accounting and Disconnect / CoA through a RADIUS server (libEZRadius).
//
//  * Runs on ONE thread of its own with its own reactor, because libEZRadius is single-threaded. The tunnels' reactor threads only
//    post work to it and get the answer posted back (SessionManager does that), so a slow RADIUS server never blocks a tunnel.
//  * Authentication: the SessionManager asks once per device session, never once per tunnel, so a user with several tunnels sends
//    ONE Access-Request. Attributes: User-Name, User-Password (PAP), NAS-Identifier, NAS-IP-Address (if set), NAS-Port-Type (Virtual),
//    Service-Type (Framed), Calling-Station-Id = the Device-ID (16 hex digits, not sent for legacy logins), Called-Station-Id = NAS-Identifier.
//    The Access-Accept may carry Session-Timeout and Acct-Interim-Interval, which are applied to the session.
//  * Accounting: one session = one Acct-Session-Id. Start when the session starts, Interim-Update every Acct-Interim-Interval (default
//    300 s, +-10 % random so that thousands of sessions do not report in the same second), Stop when it ends (Acct-Terminate-Cause).
//    Octets are the totals of all tunnels (input = from the user, output = to the user) with the Gigawords attributes. A Start or Stop
//    that could not be delivered is kept in a bounded queue and sent again every 30 s; a lost Interim is not repeated (the next one
//    carries the totals).
//  * Disconnect-Request (by Acct-Session-Id, or User-Name) closes the tunnels of the session(s); the Stop follows with Admin-Reset.
//    A CoA-Request with Session-Timeout / Acct-Interim-Interval changes them for the session; anything else is NAKed.
class RadiusService : public Authenticator, public SessionListener {
public:
    explicit RadiusService(const RadiusOptions& options);
    ~RadiusService() override;

    // the sessions that Disconnect-Requests act on; before start()
    void setSessions(SessionManager* sessions) { m_sessions = sessions; }

    bool start(std::string& error);
    // Waits (at most |waitMs|) for the accounting requests that are on their way (call after SessionManager::shutdown() so that the
    // Stop of every session is among them), then stops the thread.
    void stop(uint32_t waitMs = 3000);

    // Authenticator
    void authenticate(const Request& request, std::function<void(const Decision&)> done) override;
    std::string description() const override;

    // SessionListener (any thread; the work is posted to the RADIUS thread)
    void onSessionStarted(const std::shared_ptr<DeviceSession>& session) override;
    void onSessionEnded(const std::shared_ptr<DeviceSession>& session, EndCause cause) override;

    struct Stats {
        uint64_t accessRequests = 0, accepted = 0, rejected = 0, failed = 0;
        uint64_t accountingSent = 0, accountingFailed = 0, accountingDropped = 0, accountingQueued = 0;
        uint64_t disconnects = 0, coaRequests = 0;
    };
    Stats stats() const;

private:
    struct AcctRecord {
        uint32_t status = 0;                // 1 Start, 2 Stop, 3 Interim-Update
        std::string username, sessionId, device;
        uint64_t uploaded = 0, downloaded = 0, seconds = 0;
        uint32_t cause = 0;
        uint32_t attempts = 0;
    };
    struct AcctState {
        std::shared_ptr<DeviceSession> session;
        std::multimap<std::chrono::steady_clock::time_point, uint64_t>::iterator due;
    };
    struct Call {
        std::unique_ptr<EZRadiusClient> client;
    };

    void run();
    void startAuthentication(const Request& request, std::function<void(const Decision&)> done);
    void sessionStarted(const std::shared_ptr<DeviceSession>& session);
    void sessionEnded(const std::shared_ptr<DeviceSession>& session, EndCause cause);
    void tick();
    void scheduleInterim(uint64_t id, AcctState& state, bool first);
    AcctRecord recordOf(const DeviceSession& session, uint32_t status, uint32_t cause) const;
    void sendAccounting(AcctRecord record);
    void retryAccounting();
    uint32_t coaRequest(int type, class RadiusPacket& request, class EZResponse& response);
    void finishCall(uint64_t id);

    RadiusOptions m_options;
    SessionManager* m_sessions = nullptr;
    std::unique_ptr<netrector::EpollReactor> m_reactor;
    std::shared_ptr<EZRadiusPool> m_pool;
    std::unique_ptr<EZCoA> m_coa;
    std::thread m_thread;
    std::atomic<bool> m_stop { false };
    std::atomic<bool> m_running { false };

    // only touched on the RADIUS thread
    uint64_t m_nextCall = 1;
    std::unordered_map<uint64_t, Call> m_calls;
    std::unordered_map<uint64_t, AcctState> m_states;
    std::multimap<std::chrono::steady_clock::time_point, uint64_t> m_due;
    std::deque<AcctRecord> m_retry;
    std::chrono::steady_clock::time_point m_nextRetry;
    std::atomic<int> m_accountingInFlight { 0 };

    std::atomic<uint64_t> m_accessRequests { 0 }, m_accepted { 0 }, m_rejected { 0 }, m_failed { 0 };
    std::atomic<uint64_t> m_accountingSent { 0 }, m_accountingFailed { 0 }, m_accountingDropped { 0 }, m_accountingQueued { 0 };
    std::atomic<uint64_t> m_disconnects { 0 }, m_coaRequests { 0 };
};

#endif // RADIUSSERVICE_H
