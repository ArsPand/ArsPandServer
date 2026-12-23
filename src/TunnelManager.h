#ifndef TUNNELMANAGER_H
#define TUNNELMANAGER_H

#include "ServerConfig.h"
#include "SessionManager.h"

#include "clsListener.h"
#include "clsTCPSocket.h"
#include "clsTLSContext.h"

#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace netrector { class Server; }
class ServerStats;

// The connections of one tunnel listener, so that they can be closed when it is switched off, moved or removed.
class TunnelConnections {
public:
    // false: the listener is gone, the connection has to close
    bool add(const std::shared_ptr<TunnelControl>& control);
    void closeAll(bool forGood);
    void reopen();

    std::atomic<uint32_t> established { 0 };            // logged-in connections right now

private:
    std::mutex m_mutex;
    std::vector<std::weak_ptr<TunnelControl>> m_controls;
    bool m_closed = false;
};

// What a connection needs from its listener. Immutable: a change makes a new one, the open connections keep theirs.
struct TunnelRuntime {
    int64_t id = 0;
    std::string name;
    std::string response;                               // HandshakeResponse.h
    std::shared_ptr<netrector::TLSContext> tls;         // nullptr = plain TCP
    std::shared_ptr<TunnelConnections> connections;
};

// The tunnel listeners of the server: one netRector listener per tunnel and reactor, added and removed while the server runs.
//
// apply() may be called before Server::start() and then from any thread that is NOT a reactor of the server (the worker of the
// web panel): it hands the work to the reactors and waits for them.
class TunnelManager {
public:
    TunnelManager(const ServerConfig& config, SessionManager& sessions, ServerStats& stats);
    ~TunnelManager();

    void attach(netrector::Server* server) { m_server = server; }
    void setRunning(bool running) { m_running = running; }

    // Makes the listeners match |tunnels|. A listener whose address, port or certificate changed is opened again (its
    // connections close); a new name or handshake answer only counts for new connections.
    void apply(const std::vector<TunnelConfig>& tunnels);
    // closes the listeners (before Server::stop())
    void stop();

    struct Status {
        bool listening = false;
        std::string error;                              // why an enabled tunnel is not listening
        uint32_t connections = 0;
    };
    std::map<int64_t, Status> status() const;

private:
    struct Entry {
        TunnelManager* manager = nullptr;
        TunnelConfig config;
        std::string error;
        std::shared_ptr<TunnelConnections> connections = std::make_shared<TunnelConnections>();
        std::vector<std::unique_ptr<netrector::Listener>> listeners;    // one per reactor, empty = not listening
        std::mutex runtimeMutex;
        std::shared_ptr<const TunnelRuntime> runtime;
    };

    static netrector::TCPSocket* accept(void* context);     // context: Entry

    bool makeRuntime(Entry& entry, std::string& error);
    bool openListeners(Entry& entry, std::string& error);
    void closeListeners(Entry& entry);
    bool onReactor(int index, const std::function<bool()>& work);

    const ServerConfig& m_config;
    SessionManager& m_sessions;
    ServerStats& m_stats;
    netrector::Server* m_server = nullptr;
    bool m_running = false;                             // the reactor threads run
    mutable std::mutex m_mutex;                         // the map and the status of the entries
    std::mutex m_applyMutex;                            // one apply() at a time
    std::map<int64_t, std::unique_ptr<Entry>> m_entries;
};

#endif // TUNNELMANAGER_H
