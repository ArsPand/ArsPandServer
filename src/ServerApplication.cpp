#include "ServerApplication.h"

#include "PanelService.h"
#include "ServerTunnel.h"
#include "blockControlSignals.h"
#include "raiseFileDescriptorLimit.h"

#include "clsLog.h"
#include "clsServer.h"
#include "clsTLSContext.h"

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

ServerApplication::ServerApplication(const ServerConfig& config)
    : m_config(config)
    , m_handshake(m_config)
{
    if (!m_config.radius.host.empty()) {
        auto radius = std::make_unique<RadiusService>(m_config.radius);
        m_radius = radius.get();
        m_authenticator = std::move(radius);
    } else {
        m_authenticator = std::make_unique<LocalAuthenticator>(m_config.users);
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

TCPSocket* ServerApplication::createTunnel(void* context)
{
    ServerApplication* application = static_cast<ServerApplication*>(context);
    ServerTunnel* tunnel = new ServerTunnel(application->m_config, application->m_handshake, *application->m_sessions, application->m_stats);
    if (application->m_tlsContext)
        tunnel->enableTLS(application->m_tlsContext);   // onAccepted() is called after the TLS handshake
    return tunnel;
}

TLSContext* ServerApplication::createTlsContext()
{
    const bool hasCert = !m_config.tlsCertFile.empty();
    const bool hasKey = !m_config.tlsKeyFile.empty();
    if (hasCert != hasKey) {
        NR_LOG(LOG_ERROR, "[server] --tls-cert and --tls-key must be given together");
        return nullptr;
    }

    std::string error;
    TLSContext* context = nullptr;
    if (hasCert) {
        context = TLSContext::createServer(m_config.tlsCertFile.c_str(), m_config.tlsKeyFile.c_str(), &error);
    } else {
        context = TLSContext::createServerSelfSigned(m_config.tlsCommonName.c_str(), &error);
        if (context)
            NR_LOG(LOG_WARN, "[server] no certificate given: generated a self-signed one (CN=%s)", m_config.tlsCommonName.c_str());
    }

    if (!context)
        NR_LOG(LOG_ERROR, "[server] TLS is not available: %s", error.c_str());
    return context;
}

int ServerApplication::run(void (*started)())
{
    // Must happen before the reactor threads exist so that they inherit the signal mask.
    sigset_t signals = blockControlSignals();

    setLogLevel(m_config.verbose ? LOG_DEBUG : LOG_INFO);

    const int maxConnections = raiseFileDescriptorLimit();
    const int threads = m_config.threads > 0
        ? m_config.threads
        : static_cast<int>(std::max(1u, std::thread::hardware_concurrency()));

    // Declared before the server so that it outlives every socket.
    std::unique_ptr<TLSContext> tlsContext;
    if (m_config.useTls) {
        tlsContext.reset(createTlsContext());
        if (!tlsContext)
            return 1;
        m_tlsContext = tlsContext.get();
    }

    // Declared before the server too: the connections of the panel refer to it.
    std::unique_ptr<PanelService> panel;

    Server server(maxConnections, threads);
    server.setUseGarbageCollector(false);

    if (!server.AddNewListener(m_config.listenPort, m_config.listenAddress.c_str(), &ServerApplication::createTunnel, this)) {
        NR_LOG(LOG_ERROR, "[server] cannot listen on %s:%u", m_config.listenAddress.c_str(), m_config.listenPort);
        return 1;
    }

    if (m_config.panelPort != 0) {
        panel = std::make_unique<PanelService>(m_config, *m_sessions, m_stats, m_radius, m_authenticator->description());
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

    // RADIUS runs on the reactor of the first shard (no thread of its own)
    if (m_radius) {
        std::string error;
        if (!m_radius->start(server.getShard(0), error)) {
            NR_LOG(LOG_ERROR, "[server] RADIUS: %s", error.c_str());
            if (panel)
                panel->stop();
            server.stop();
            return 1;
        }
    }

    NR_LOG(LOG_INFO, "[server] authentication: %s", m_authenticator->description().c_str());
    if (!m_radius && m_config.users.empty())
        NR_LOG(LOG_WARN, "[server] no --user given: anybody who can reach this port may open a tunnel");
    NR_LOG(LOG_INFO, "[server] listening on %s:%u (%d threads, max %d fds)",
           m_config.listenAddress.c_str(), m_config.listenPort, threads, maxConnections);

    started();
    waitForShutdown(signals);

    // the tunnels close with the server; the sessions end (and, later, report their last accounting) before the reactors are gone
    m_sessions->shutdown();
    if (m_radius)
        m_radius->stop(3000);       // gives the Stop of every session time to be acknowledged
    if (panel)
        panel->stop();
    m_panel = nullptr;
    server.stop();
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
