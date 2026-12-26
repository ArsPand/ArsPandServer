// Test of RadiusService with a fake RADIUS server (libEZRadius' own EZRadiusServer on a thread of its own):
//   one Access-Request per device session (not per tunnel), Start / Interim-Update / Stop with the right totals (Gigawords included),
//   Reject, Session-Timeout, Disconnect-Request, no answer (fail-closed / fail-open) and the Stop of the sessions that are open at shutdown.
#include "RadiusService.h"
#include "SessionManager.h"

#include "EZRadiusClient.h"
#include "EZRadiusServer.h"
#include "EZResponse.h"
#include "RadiusAttribute.h"
#include "RadiusPacket.h"
#include "clsEpollReactor.h"

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

static int failures = 0;
#define CHECK(condition, text) do { if (!(condition)) { std::printf("FAIL: %s (line %d)\n", text, __LINE__); failures++; } } while (0)

static uint16_t freeUdpPort()
{
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address));
    socklen_t length = sizeof(address);
    getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length);
    const uint16_t port = ntohs(address.sin_port);
    close(fd);
    return port;
}

struct Record {
    int code = 0;                       // ACCESS_REQUEST or ACCOUNTING_REQUEST
    std::string user, sessionId, calling, framedIp;
    uint32_t status = 0, in = 0, out = 0, inGiga = 0, outGiga = 0, time = 0, cause = 0;
    bool hasCause = false;
};

class FakeRadius {
public:
    uint16_t authPort = freeUdpPort(), acctPort = freeUdpPort();
    std::string goodPassword = "good";
    std::atomic<uint32_t> interim { 0 };
    std::atomic<uint32_t> sessionTimeout { 0 };
    std::atomic<bool> mute { false };

    bool start()
    {
        m_reactor = std::make_unique<netrector::EpollReactor>(0, 64);
        m_server = std::make_unique<EZRadiusServer>(m_reactor.get());
        m_server->setBindAddress("127.0.0.1");
        m_server->setAuthenticationPort(authPort);
        m_server->setAccountingPort(acctPort);
        m_server->SeRequestCallback([this](RADIUSPacketTypeCodes type, RadiusPacket& request, EZRadiusClientIdentify& from, EZRadiusServer*, void*) {
            onRequest(type, request, from);
        }, nullptr);
        m_server->RASList()->AddRAS("testing123", "127.0.0.1");
        if (!m_server->Start())
            return false;
        m_thread = std::thread([this]() { m_reactor->run(m_stop); });
        return true;
    }
    ~FakeRadius()
    {
        m_stop = true;
        if (m_reactor) m_reactor->wake();
        if (m_thread.joinable()) m_thread.join();
    }

    netrector::EpollReactor* reactor() { return m_reactor.get(); }

    std::vector<Record> records()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_records;
    }
    int count(const std::function<bool(const Record&)>& match)
    {
        int n = 0;
        for (const Record& r : records())
            if (match(r)) n++;
        return n;
    }

private:
    void onRequest(RADIUSPacketTypeCodes type, RadiusPacket& request, EZRadiusClientIdentify& from)
    {
        Record r;
        r.code = type;
        r.user = request.getAttribute(USER_NAME).strValue;
        r.sessionId = request.getAttribute(ACCT_SESSION_ID).strValue;
        r.calling = request.getAttribute(CALLING_STATION_ID).strValue;
        r.framedIp = request.getAttribute(FRAMED_IP_ADDRESS).strValue;
        r.status = request.getAttribute(ACCT_STATUS_TYPE).intValue;
        r.in = request.getAttribute(ACCT_INPUT_OCTETS).intValue;
        r.out = request.getAttribute(ACCT_OUTPUT_OCTETS).intValue;
        r.inGiga = request.getAttribute(ACCT_INPUT_GIGAWORDS).intValue;
        r.outGiga = request.getAttribute(ACCT_OUTPUT_GIGAWORDS).intValue;
        r.time = request.getAttribute(ACCT_SESSION_TIME).intValue;
        const AttrValue cause = request.getAttribute(ACCT_TERMINATE_CAUSE);
        r.hasCause = cause.valid;
        r.cause = cause.intValue;
        const std::string password = request.getAttribute(USER_PASSWORD).strValue;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_records.push_back(r);
        }
        if (mute)
            return;
        EZResponse response;
        if (type == ACCESS_REQUEST) {
            if (password == goodPassword) {
                if (interim) response.AddAttribute(ACCT_INTERIM_INTERVAL, static_cast<uint32_t>(interim));
                if (sessionTimeout) response.AddAttribute(SESSION_TIMEOUT, static_cast<uint32_t>(sessionTimeout));
                response.Send(ACCESS_ACCEPT, &from);
            } else {
                response.AddAttribute(REPLY_MESSAGE, "no");
                response.Send(ACCESS_REJECT, &from);
            }
        } else if (type == ACCOUNTING_REQUEST) {
            response.Send(ACCOUNTING_RESPONSE, &from);
        }
    }

    std::unique_ptr<netrector::EpollReactor> m_reactor;
    std::unique_ptr<EZRadiusServer> m_server;
    std::thread m_thread;
    std::atomic<bool> m_stop { false };
    std::mutex m_mutex;
    std::vector<Record> m_records;
};

struct Tunnel {
    std::shared_ptr<TunnelControl> control = std::make_shared<TunnelControl>(nullptr, [](bool) {});
    LoginResult result;
    std::mutex mutex;
    std::condition_variable cv;
    bool answered = false;
};

static void login(SessionManager& manager, const std::shared_ptr<Tunnel>& tunnel, const std::string& user, const std::string& password, const std::string& device)
{
    Authenticator::Request request;
    request.username = user;
    request.password = password;
    request.deviceId = device;
    request.deviceText = "0102030405060708";
    request.peer = "127.0.0.1:1";
    request.userIp = "203.0.113.7";
    manager.login(request, tunnel->control, [tunnel](const LoginResult& result) {
        std::lock_guard<std::mutex> lock(tunnel->mutex);
        tunnel->result = result;
        tunnel->answered = true;
        tunnel->cv.notify_all();
    });
}

// the reactor the services under test run on (the server gives them one of its own reactors)
struct ReactorThread {
    netrector::EpollReactor reactor { 0, 64 };
    std::atomic<bool> stop { false };
    std::thread thread { [this]() { reactor.run(stop); } };
    ~ReactorThread()
    {
        stop = true;
        reactor.wake();
        thread.join();
    }
};

static bool waitFor(const std::shared_ptr<Tunnel>& tunnel)
{
    std::unique_lock<std::mutex> lock(tunnel->mutex);
    return tunnel->cv.wait_for(lock, std::chrono::seconds(8), [&] { return tunnel->answered; });
}

// polls |condition| (and runs the sweep of the session manager like the server does once a second)
static bool until(SessionManager* manager, const std::function<bool()>& condition, int milliseconds = 8000)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
    while (std::chrono::steady_clock::now() < deadline) {
        if (manager) manager->sweep();
        if (condition()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return condition();
}

static void release(SessionManager& manager, const std::shared_ptr<Tunnel>& tunnel)
{
    const auto session = tunnel->control->detach();
    if (session)
        manager.release(session, tunnel->control);
}

int main()
{
    const std::string deviceA(8, 'A'), deviceB(8, 'B'), deviceC(8, 'C');
    const uint64_t fiveGiB = 5ull * 1024 * 1024 * 1024 + 7;

    FakeRadius radius;
    CHECK(radius.start(), "the fake RADIUS server starts");
    radius.interim = 1;

    RadiusOptions options;
    options.host = "127.0.0.1";
    options.authPort = radius.authPort;
    options.acctPort = radius.acctPort;
    options.coaPort = freeUdpPort();
    options.secret = "testing123";
    options.timeoutMs = 500;
    options.retries = 2;
    ReactorThread io;
    RadiusService service(options);

    SessionManager::Options managerOptions;
    managerOptions.lingerSeconds = 1;
    SessionManager manager(service, managerOptions);
    service.setSessions(&manager);
    manager.addListener(&service);
    std::string error;
    CHECK(service.start(&io.reactor, error), "the RADIUS service starts");

    // 1. four tunnels of one device log in at once: ONE Access-Request, one session, Start is sent
    std::vector<std::shared_ptr<Tunnel>> tunnels;
    for (int i = 0; i < 4; i++) tunnels.push_back(std::make_shared<Tunnel>());
    for (auto& t : tunnels) login(manager, t, "alice", "good", deviceA);
    for (auto& t : tunnels) CHECK(waitFor(t) && t->result.accepted, "tunnel accepted");
    CHECK(radius.count([](const Record& r) { return r.code == ACCESS_REQUEST; }) == 1, "four tunnels cause ONE Access-Request");
    const auto session = tunnels[0]->result.session;
    CHECK(session != nullptr, "session exists");
    CHECK(until(nullptr, [&] { return radius.count([](const Record& r) { return r.code == ACCOUNTING_REQUEST && r.status == 1; }) == 1; }), "Acct Start arrives");
    for (const Record& r : radius.records())
        if (r.code == ACCESS_REQUEST) {
            CHECK(r.user == "alice", "User-Name");
            CHECK(r.calling == "0102030405060708", "Calling-Station-Id carries the Device-ID");
            CHECK(r.framedIp == "203.0.113.7", "Framed-IP-Address carries the address of the user");
        }
    for (const Record& r : radius.records())
        if (r.code == ACCOUNTING_REQUEST && r.status == 1)
            CHECK(r.sessionId == session->accountingId && r.user == "alice", "Start: Acct-Session-Id and User-Name");

    // 2. interim updates carry the totals of all tunnels, with Gigawords (the Access-Accept asked for 1 s)
    session->addUploaded(fiveGiB);
    session->addDownloaded(123);
    const uint32_t expectedIn = static_cast<uint32_t>(fiveGiB & 0xFFFFFFFFu);
    CHECK(until(nullptr, [&] {
        return radius.count([&](const Record& r) { return r.status == 3 && r.inGiga == 1 && r.in == expectedIn && r.out == 123 && r.outGiga == 0; }) >= 1;
    }), "Interim-Update with Gigawords and the right totals");

    // 3. a wrong password: one question, refused; the same wrong password is not asked again
    auto wrong = std::make_shared<Tunnel>();
    login(manager, wrong, "bob", "bad", deviceB);
    CHECK(waitFor(wrong) && !wrong->result.accepted, "wrong password refused");
    auto wrong2 = std::make_shared<Tunnel>();
    login(manager, wrong2, "bob", "bad", deviceB);
    CHECK(waitFor(wrong2) && !wrong2->result.accepted, "refused again");
    CHECK(radius.count([](const Record& r) { return r.code == ACCESS_REQUEST && r.user == "bob"; }) == 1, "the refusal is remembered (one Access-Request)");

    // 4. all tunnels of the session close: after the linger time the Stop comes with the final totals and cause User-Request
    for (auto& t : tunnels) release(manager, t);
    CHECK(until(&manager, [&] { return radius.count([](const Record& r) { return r.status == 2; }) == 1; }), "Acct Stop arrives");
    for (const Record& r : radius.records())
        if (r.status == 2) {
            CHECK(r.sessionId == session->accountingId, "Stop: same Acct-Session-Id");
            CHECK(r.inGiga == 1 && r.in == expectedIn && r.out == 123, "Stop: final totals");
            CHECK(r.hasCause && r.cause == 1, "Stop: Acct-Terminate-Cause User-Request");
        }

    // 5. Disconnect-Request from the RADIUS server: ACK, the session ends with Admin-Reset; an unknown session gets a NAK
    radius.interim = 0;
    auto other = std::make_shared<Tunnel>();
    login(manager, other, "carol", "good", deviceC);
    CHECK(waitFor(other) && other->result.accepted, "carol accepted");
    const std::string otherId = other->result.session->accountingId;

    std::atomic<int> disconnectAnswer { 0 };
    std::atomic<int> unknownAnswer { 0 };
    auto sendDisconnect = [&](const std::string& id, std::atomic<int>& answer) {
        radius.reactor()->post([&, id]() {
            EZClientSettings settings;
            settings.Host = "127.0.0.1";
            settings.Secret = "testing123";
            settings.CoAPort = options.coaPort;
            settings.TimeOut = 1000;
            settings.RetryCount = 1;
            auto* client = new EZRadiusClient(radius.reactor(), settings);
            client->AddAttribute(ACCT_SESSION_ID, id.c_str());
            client->Send(C_DISCONNECT_REQUEST, [&answer](EZRadiusClient& c, EZResult result) {
                answer = result == EZResult::OK ? static_cast<int>(c.GetResponseType()) : -1;
            });
        });
    };
    sendDisconnect("no-such-session", unknownAnswer);
    CHECK(until(nullptr, [&] { return unknownAnswer != 0; }) && unknownAnswer == DISCONNECT_NAK, "unknown session: Disconnect-NAK");
    sendDisconnect(otherId, disconnectAnswer);
    CHECK(until(nullptr, [&] { return disconnectAnswer != 0; }) && disconnectAnswer == DISCONNECT_ACK, "known session: Disconnect-ACK");
    release(manager, other);        // the tunnel closes because of the disconnect
    CHECK(until(&manager, [&] { return radius.count([&](const Record& r) { return r.status == 2 && r.sessionId == otherId; }) == 1; }), "Stop after the disconnect");
    for (const Record& r : radius.records())
        if (r.status == 2 && r.sessionId == otherId)
            CHECK(r.hasCause && r.cause == 6, "Stop: Acct-Terminate-Cause Admin-Reset");

    // 6. Session-Timeout of the Access-Accept: the session is disconnected when it is over, the Stop says Session-Timeout
    radius.sessionTimeout = 1;
    auto limited = std::make_shared<Tunnel>();
    login(manager, limited, "dave", "good", deviceA);
    CHECK(waitFor(limited) && limited->result.accepted, "dave accepted");
    const std::string limitedId = limited->result.session->accountingId;
    CHECK(until(&manager, [&] { return limited->result.session->sessionTimeoutSeconds() == 1 && limited->result.session->tunnelCount() == 1; }), "timeout applied");
    std::this_thread::sleep_for(std::chrono::milliseconds(1200));
    manager.sweep();                // starts the disconnect
    release(manager, limited);      // its tunnel closed
    CHECK(until(&manager, [&] { return radius.count([&](const Record& r) { return r.status == 2 && r.sessionId == limitedId; }) == 1; }), "Stop after the session timeout");
    for (const Record& r : radius.records())
        if (r.status == 2 && r.sessionId == limitedId)
            CHECK(r.hasCause && r.cause == 5, "Stop: Acct-Terminate-Cause Session-Timeout");
    radius.sessionTimeout = 0;

    // 7. at shutdown every open session gets its Stop (NAS-Reboot) before the service stops
    auto open = std::make_shared<Tunnel>();
    login(manager, open, "erin", "good", deviceB);
    CHECK(waitFor(open) && open->result.accepted, "erin accepted");
    const std::string openId = open->result.session->accountingId;
    manager.shutdown();
    service.stop(3000);
    CHECK(radius.count([&](const Record& r) { return r.status == 2 && r.sessionId == openId && r.cause == 11; }) == 1, "shutdown: Stop with NAS-Reboot");

    // 8. the RADIUS server does not answer: fail-closed refuses, fail-open accepts
    for (const bool failOpen : { false, true }) {
        RadiusOptions deadOptions = options;
        deadOptions.authPort = freeUdpPort();       // nobody listens
        deadOptions.acctPort = freeUdpPort();
        deadOptions.coaPort = 0;
        deadOptions.timeoutMs = 200;
        deadOptions.retries = 1;
        deadOptions.failOpen = failOpen;
        RadiusService dead(deadOptions);
        SessionManager deadManager(dead, managerOptions);
        dead.setSessions(&deadManager);
        CHECK(dead.start(&io.reactor, error), "the service for the dead server starts");
        auto t = std::make_shared<Tunnel>();
        login(deadManager, t, "frank", "good", deviceA);
        CHECK(waitFor(t), "an answer comes although the server is silent");
        CHECK(t->result.accepted == failOpen, failOpen ? "fail-open accepts" : "fail-closed refuses");
        deadManager.shutdown();
        dead.stop(0);
    }

    if (failures) {
        std::printf("%d check(s) failed\n", failures);
        return 1;
    }
    std::printf("RadiusService: all checks passed\n");
    return 0;
}
