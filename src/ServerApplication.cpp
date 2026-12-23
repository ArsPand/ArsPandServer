#include "ServerApplication.h"

#include "PanelService.h"
#include "blockControlSignals.h"
#include "raiseFileDescriptorLimit.h"

#include "clsLog.h"
#include "clsServer.h"

#include <algorithm>
#include <cstdio>
#include <csignal>
#include <memory>
#include <poll.h>
#include <string>
#include <sys/signalfd.h>
#include <thread>
#include <vector>
#include <unistd.h>

using namespace netrector;

ServerApplication::ServerApplication(const ServerConfig& config, Database* database)
    : m_config(config)
    , m_database(database)
{
    if (m_config.radius.enabled) {
        auto radius = std::make_unique<RadiusService>(m_config.radius);
        m_radius = radius.get();
        m_authenticator = std::move(radius);
    } else {
        auto local = std::make_unique<LocalAuthenticator>(m_config.users);
        m_local = local.get();
        m_authenticator = std::move(local);
    }

    SessionManager::Options options;
    options.lingerSeconds = m_config.sessionLingerSeconds;
    options.rejectCacheSeconds = m_config.rejectCacheSeconds;
    options.maxAuthPerUserPerMinute = m_config.maxAuthPerUserPerMinute;
    m_sessions = std::make_unique<SessionManager>(*m_authenticator, options);
    if (m_radius) {
        m_radius->setSessions(m_sessions.get());
        m_sessions->addListener(m_radius);      // accounting: Start / Interim / Stop of every session
    }
}

int ServerApplication::run(void (*started)(Database*))
{
    // Must happen before the reactor threads exist so that they inherit the signal mask.
    sigset_t signals = blockControlSignals();

    setLogLevel(m_config.verbose ? LOG_DEBUG : LOG_INFO);

    const int maxConnections = raiseFileDescriptorLimit();
    const int threads = m_config.threads > 0
        ? m_config.threads
        : static_cast<int>(std::max(1u, std::thread::hardware_concurrency()));

    // Both are declared before the server so that they outlive every socket.
    TunnelManager tunnels(m_config, *m_sessions, m_stats);
    std::unique_ptr<PanelService> panel;

    Server server(maxConnections, threads);
    server.setUseGarbageCollector(false);
    tunnels.attach(&server);
    tunnels.apply(m_config.tunnels);

    if (!m_database) {
        // without a panel nobody can repair a tunnel that does not start: stop
        for (const auto& status : tunnels.status()) {
            if (!status.second.error.empty())
                return 1;
        }
    } else {
        panel = std::make_unique<PanelService>(m_config, *m_database, *m_sessions, m_stats, m_radius, m_local, tunnels);
        std::string error;
        if (!panel->start(server, error)) {
            NR_LOG(LOG_ERROR, "[panel] %s", error.c_str());
            return 1;
        }
        m_panel = panel.get();
    }

    if (!server.start()) {
        NR_LOG(LOG_ERROR, "[server] cannot start the reactor threads");
        return 1;
    }
    tunnels.setRunning(true);       // from now on the listeners are changed on the reactor threads

    const auto shutDown = [&]() {
        if (panel)
            panel->stop();          // no more changes to the tunnels
        tunnels.stop();
        server.stop();
        tunnels.setRunning(false);
        m_panel = nullptr;
    };

    // RADIUS runs on the reactor of the first shard (no thread of its own)
    if (m_radius) {
        std::string error;
        if (!m_radius->start(server.getShard(0), error)) {
            NR_LOG(LOG_ERROR, "[server] RADIUS: %s", error.c_str());
            shutDown();
            return 1;
        }
    }

    NR_LOG(LOG_INFO, "[server] ArsPandServer %s, authentication: %s", ARSPANDSERVER_VERSION, m_authenticator->description().c_str());
    if (m_radius && m_config.radius.failOpen)
        NR_LOG(LOG_WARN, "[server] radius-fail-open: EVERY login is accepted while the RADIUS server does not answer");
    NR_LOG(LOG_INFO, "[server] running (%d threads, max %d fds)", threads, maxConnections);

    started(m_database);
    waitForShutdown(signals);

    // the tunnels close with the server; the sessions end (and report their last accounting) before the reactors are gone
    m_sessions->shutdown();
    if (m_radius)
        m_radius->stop(3000);       // gives the Stop of every session time to be acknowledged
    shutDown();
    return 0;
}

// Runs on the main thread (no extra thread): waits on a signalfd and on stdin.
//   - the command "stats" (typed in the terminal) or SIGUSR1 prints the statistics
//   - SIGINT / SIGTERM return, which shuts the server down
void ServerApplication::waitForShutdown(const sigset_t& signals)
{
    const int signalFd = signalfd(-1, &signals, SFD_CLOEXEC);
    if (signalFd < 0) {
        NR_LOG(LOG_ERROR, "[server] signalfd failed, waiting with sigwait()");
        int signalNumber = 0;
        sigwait(&signals, &signalNumber);
        return;
    }

    std::printf("commands: stats, sessions, help   (SIGUSR1 also prints the statistics)\n");
    std::fflush(stdout);

    std::string input;
    bool stdinOpen = true;

    for (;;) {
        pollfd descriptors[2] = { { signalFd, POLLIN, 0 }, { STDIN_FILENO, POLLIN, 0 } };
        const int ready = poll(descriptors, stdinOpen ? 2 : 1, 1000);
        m_sessions->sweep();        // once a second: sessions whose linger time is over end here
        if (m_panel) {
            m_panel->tick();        // the live list of the panel
            if (m_panel->restartRequested()) {
                m_restartRequested = true;
                break;
            }
        }
        if (ready <= 0)
            continue;

        if (descriptors[0].revents & POLLIN) {
            signalfd_siginfo info;
            if (read(signalFd, &info, sizeof(info)) != static_cast<ssize_t>(sizeof(info)))
                continue;

            if (info.ssi_signo == SIGUSR1) {
                printStats();
                continue;
            }

            NR_LOG(LOG_INFO, "[server] signal %u received, shutting down", info.ssi_signo);
            break;
        }

        if (stdinOpen && (descriptors[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            char buffer[256];
            const ssize_t count = read(STDIN_FILENO, buffer, sizeof(buffer));
            if (count <= 0) {
                stdinOpen = false;      // no terminal (daemon, closed stdin): signals only
                continue;
            }

            input.append(buffer, static_cast<size_t>(count));
            size_t newline;
            while ((newline = input.find('\n')) != std::string::npos) {
                handleCommand(input.substr(0, newline));
                input.erase(0, newline + 1);
            }
        }
    }

    close(signalFd);
}

void ServerApplication::handleCommand(const std::string& command)
{
    if (command == "stats")
        printStats();
    else if (command == "sessions")
        printSessions();
    else if (command == "help")
        std::printf("commands: stats, sessions, help\n");
    else if (!command.empty())
        std::printf("unknown command '%s' (try: stats)\n", command.c_str());
    std::fflush(stdout);
}

void ServerApplication::printStats()
{
    std::printf("%s", m_stats.report().c_str());
    if (m_radius) {
        const RadiusService::Stats s = m_radius->stats();
        std::printf("radius: access-requests %llu (accepted %llu, rejected %llu, no answer %llu); accounting sent %llu, failed %llu, queued %llu, dropped %llu; "
                    "disconnect-requests %llu (coa %llu)\n",
                    (unsigned long long)s.accessRequests, (unsigned long long)s.accepted, (unsigned long long)s.rejected, (unsigned long long)s.failed,
                    (unsigned long long)s.accountingSent, (unsigned long long)s.accountingFailed, (unsigned long long)s.accountingQueued,
                    (unsigned long long)s.accountingDropped, (unsigned long long)s.disconnects, (unsigned long long)s.coaRequests);
    }
    std::fflush(stdout);
}

void ServerApplication::printSessions()
{
    const std::vector<OnlineEntry> entries = m_sessions->online();
    std::printf("online sessions: %zu\n", entries.size());
    for (const OnlineEntry& entry : entries) {
        std::printf("  #%llu %s device=%s tunnels=%u up=%llu down=%llu %llus%s\n", static_cast<unsigned long long>(entry.sessionId),
                    entry.username.c_str(), entry.deviceText.c_str(), entry.tunnels, static_cast<unsigned long long>(entry.uploadedBytes),
                    static_cast<unsigned long long>(entry.downloadedBytes), static_cast<unsigned long long>(entry.durationSeconds),
                    entry.lingering ? " (lingering)" : "");
    }
    std::fflush(stdout);
}
