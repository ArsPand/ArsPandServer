// Unit test of SessionManager: coalescing of the questions to the authenticator, session sharing, refusals, throttle, linger, disconnect.
// The authenticator is a fake that answers slowly from another thread (like the RADIUS client will).
#include "SessionManager.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

static int failures = 0;
#define CHECK(condition, text) do { if (!(condition)) { std::printf("FAIL: %s (line %d)\n", text, __LINE__); failures++; } } while (0)

class SlowAuthenticator : public Authenticator {
public:
    std::atomic<int> calls { 0 };
    std::atomic<int> delayMs { 100 };
    std::string goodPassword = "good";

    void authenticate(const Request& request, std::function<void(const Decision&)> done) override
    {
        calls++;
        const bool ok = request.password == goodPassword;
        const int wait = delayMs;
        std::thread([done = std::move(done), ok, wait]() {
            std::this_thread::sleep_for(std::chrono::milliseconds(wait));
            Decision decision;
            decision.accepted = ok;
            decision.reason = ok ? "" : "wrong password";
            done(decision);
        }).detach();
    }
    std::string description() const override { return "fake"; }
};

struct Tunnel {
    std::shared_ptr<TunnelControl> control;
    std::atomic<int> closes { 0 };
    LoginResult result;
    std::mutex mutex;
    std::condition_variable cv;
    bool answered = false;
};

static std::shared_ptr<Tunnel> makeTunnel()
{
    auto tunnel = std::make_shared<Tunnel>();
    Tunnel* raw = tunnel.get();
    // no reactor: post() does nothing, the closer is called through requestClose() only by the manager's disconnect on a live reactor,
    // so the test counts disconnects with a closer that is run by hand (below)
    tunnel->control = std::make_shared<TunnelControl>(nullptr, [raw]() { raw->closes++; });
    return tunnel;
}

static void login(SessionManager& manager, const std::shared_ptr<Tunnel>& tunnel, const std::string& user, const std::string& password,
                  const std::string& device)
{
    Authenticator::Request request;
    request.username = user;
    request.password = password;
    request.deviceId = device;
    request.deviceText = device.empty() ? "legacy" : "device";
    request.peer = "127.0.0.1:1";
    manager.login(request, tunnel->control, [tunnel](const LoginResult& result) {
        std::lock_guard<std::mutex> lock(tunnel->mutex);
        tunnel->result = result;
        tunnel->answered = true;
        tunnel->cv.notify_all();
    });
}

static bool waitFor(const std::shared_ptr<Tunnel>& tunnel)
{
    std::unique_lock<std::mutex> lock(tunnel->mutex);
    return tunnel->cv.wait_for(lock, std::chrono::seconds(5), [&] { return tunnel->answered; });
}

int main()
{
    const std::string deviceA(8, 'A');
    const std::string deviceB(8, 'B');

    SlowAuthenticator authenticator;
    SessionManager::Options options;
    options.lingerSeconds = 1;
    options.rejectCacheSeconds = 30;
    options.maxAuthPerUserPerMinute = 5;
    SessionManager manager(authenticator, options);

    // 1. eight tunnels of one device log in at once: ONE question, one session, all accepted
    std::vector<std::shared_ptr<Tunnel>> tunnels;
    for (int i = 0; i < 8; i++)
        tunnels.push_back(makeTunnel());
    for (auto& t : tunnels)
        login(manager, t, "alice", "good", deviceA);
    for (auto& t : tunnels)
        CHECK(waitFor(t) && t->result.accepted, "a tunnel of the burst accepted");
    CHECK(authenticator.calls == 1, "eight simultaneous tunnels of one device cause one question");
    for (auto& t : tunnels)
        CHECK(t->result.session == tunnels[0]->result.session, "all tunnels share one session");
    CHECK(tunnels[0]->result.session && tunnels[0]->result.session->tunnelCount() == 8, "the session counts 8 tunnels");
    CHECK(manager.sessionCount() == 1, "one session");

    // 2. a later tunnel of the same device with the same password: no question
    auto later = makeTunnel();
    login(manager, later, "alice", "good", deviceA);
    CHECK(waitFor(later) && later->result.accepted && authenticator.calls == 1, "a later tunnel is accepted without a question");

    // 3. another device of the same user is a separate session with its own question
    auto other = makeTunnel();
    login(manager, other, "alice", "good", deviceB);
    CHECK(waitFor(other) && other->result.accepted && authenticator.calls == 2, "another device asks once");
    CHECK(other->result.session != tunnels[0]->result.session, "another device = another session");
    CHECK(manager.sessionCount() == 2, "two sessions");

    // 4. a wrong password is asked, then remembered: the same wrong password is not asked again
    auto wrong1 = makeTunnel();
    login(manager, wrong1, "alice", "bad", deviceA);
    CHECK(waitFor(wrong1) && !wrong1->result.accepted, "a wrong password is refused although the device has a session");
    const int callsAfterWrong = authenticator.calls;
    CHECK(callsAfterWrong == 3, "the wrong password was asked once");
    auto wrong2 = makeTunnel();
    login(manager, wrong2, "alice", "bad", deviceA);
    CHECK(waitFor(wrong2) && !wrong2->result.accepted && authenticator.calls == callsAfterWrong, "the same wrong password is not asked again");
    CHECK(manager.sessionCount() == 2, "a refusal does not end the real session");

    // 5. different wrong passwords of one user are limited per minute (5: 3 questions were used by alice)
    int refusedWithoutQuestion = 0;
    for (int i = 0; i < 6; i++) {
        auto t = makeTunnel();
        const int before = authenticator.calls;
        login(manager, t, "alice", "guess" + std::to_string(i), deviceA);
        CHECK(waitFor(t) && !t->result.accepted, "guess refused");
        if (authenticator.calls == before)
            refusedWithoutQuestion++;
    }
    CHECK(refusedWithoutQuestion >= 4, "guessing is throttled per user");
    CHECK(authenticator.calls <= 5, "no more than the limit of questions reached the authenticator");

    // 6. an authenticator refusal refuses all waiting tunnels
    SlowAuthenticator strict;
    SessionManager second(strict, SessionManager::Options());
    std::vector<std::shared_ptr<Tunnel>> burst;
    for (int i = 0; i < 4; i++)
        burst.push_back(makeTunnel());
    for (auto& t : burst)
        login(second, t, "carol", "nope", deviceA);
    for (auto& t : burst)
        CHECK(waitFor(t) && !t->result.accepted, "all waiting tunnels refused");
    CHECK(strict.calls == 1 && second.sessionCount() == 0, "one question, no session");

    // 7. traffic counters and the online list
    auto session = tunnels[0]->result.session;
    session->addUploaded(1000);
    session->addDownloaded(5000);
    bool found = false;
    for (const OnlineEntry& entry : manager.online())
        if (entry.sessionId == session->id) {
            found = entry.uploadedBytes == 1000 && entry.downloadedBytes == 5000 && entry.tunnels == 9 && !entry.lingering;
        }
    CHECK(found, "the online list shows the counters and 9 tunnels");

    // 8. disconnect: every tunnel of the session is asked to close (a control without a reactor cannot post, so only the count is checked)
    CHECK(manager.disconnectSession(session->id) == 1, "disconnectSession finds the session");
    CHECK(manager.disconnectUser("nobody") == 0, "disconnectUser of an unknown user");

    // 9. the session of device B ends one linger time after its last tunnel closed; a reconnect before that continues it
    auto sessionB = other->result.session;
    const uint64_t idB = sessionB->id;
    CHECK(other->control->detach() == sessionB, "detach returns the session");
    manager.release(sessionB, other->control);
    bool lingering = false;
    for (const OnlineEntry& entry : manager.online())
        if (entry.sessionId == idB)
            lingering = entry.lingering;
    CHECK(lingering, "a session without tunnels lingers");
    auto again = makeTunnel();
    login(manager, again, "alice", "good", deviceB);
    CHECK(waitFor(again) && again->result.accepted && again->result.session->id == idB, "a reconnect within the linger time continues the session");
    CHECK(again->control->detach() == sessionB, "detach");
    manager.release(sessionB, again->control);
    std::this_thread::sleep_for(std::chrono::milliseconds(1300));
    manager.sweep();
    CHECK(sessionB->ended(), "the session ended after the linger time");
    bool still = false;
    for (const OnlineEntry& entry : manager.online())
        if (entry.sessionId == idB)
            still = true;
    CHECK(!still, "an ended session is not listed");

    manager.shutdown();
    CHECK(manager.sessionCount() == 0, "shutdown ends every session");

    // 10. without a linger time (the default) a session ends with its last tunnel
    SessionManager direct(authenticator, SessionManager::Options());
    auto only = makeTunnel();
    login(direct, only, "carol", "good", deviceA);
    CHECK(waitFor(only) && only->result.accepted, "carol accepted");
    auto first = only->result.session;
    only->control->detach();
    direct.release(first, only->control);
    CHECK(first->ended() && direct.sessionCount() == 0, "the session ends at once with its last tunnel");

    // 11. a disconnected device is told so without a question; another device of the account is not affected
    auto kicked = makeTunnel();
    login(direct, kicked, "carol", "good", deviceA);
    CHECK(waitFor(kicked) && kicked->result.accepted, "carol accepted again");
    CHECK(direct.disconnectByAccountingId(kicked->result.session->accountingId, EndCause::Disconnected, true) == 1, "disconnect");
    auto gone = kicked->control->detach();
    direct.release(gone, kicked->control);
    CHECK(direct.sessionCount() == 0, "a disconnected session is gone");
    int asked = authenticator.calls;
    auto retry = makeTunnel();
    login(direct, retry, "carol", "good", deviceA);
    CHECK(waitFor(retry) && !retry->result.accepted && retry->result.status == Authentication::StatusDisconnected, "the device is told to stop");
    CHECK(authenticator.calls == asked, "without a question to the authenticator");

    // 12. disconnected by the RADIUS server right after another device of the account logged in: "used elsewhere"
    auto older = makeTunnel();
    login(direct, older, "dave", "good", deviceA);
    CHECK(waitFor(older) && older->result.accepted, "dave's first device");
    auto newer = makeTunnel();
    login(direct, newer, "dave", "good", deviceB);
    CHECK(waitFor(newer) && newer->result.accepted, "dave's second device");
    CHECK(direct.disconnectByAccountingId(older->result.session->accountingId, EndCause::Disconnected, true) == 1, "disconnect the older");
    gone = older->control->detach();
    direct.release(gone, older->control);
    auto back = makeTunnel();
    login(direct, back, "dave", "good", deviceA);
    CHECK(waitFor(back) && !back->result.accepted && back->result.status == Authentication::StatusUsedElsewhere, "told: used elsewhere");
    CHECK(direct.sessionCount() == 1, "the second device stays online");
    direct.shutdown();

    if (failures) {
        std::printf("%d check(s) failed\n", failures);
        return 1;
    }
    std::printf("SessionManager: all checks passed\n");
    return 0;
}
