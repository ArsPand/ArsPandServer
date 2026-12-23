#include "TunnelManager.h"

#include "ServerTunnel.h"

#include "clsEpollReactor.h"
#include "clsLog.h"
#include "clsServer.h"

#include <chrono>
#include <future>

using namespace netrector;

bool TunnelConnections::add(const std::shared_ptr<TunnelControl>& control)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_closed)
        return false;
    for (size_t i = 0; i < m_controls.size();) {        // forget the ones that are gone
        if (m_controls[i].expired()) {
            m_controls[i] = m_controls.back();
            m_controls.pop_back();
        } else {
            i++;
        }
    }
    m_controls.push_back(control);
    return true;
}

void TunnelConnections::closeAll(bool forGood)
{
    std::vector<std::weak_ptr<TunnelControl>> controls;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        controls.swap(m_controls);
        m_closed = forGood;
    }
    for (const auto& weak : controls) {
        if (const auto control = weak.lock())
            control->requestClose();
    }
}

void TunnelConnections::reopen()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_closed = false;
}

TunnelManager::TunnelManager(const ServerConfig& config, SessionManager& sessions, ServerStats& stats)
    : m_config(config)
    , m_sessions(sessions)
    , m_stats(stats)
{
}

TunnelManager::~TunnelManager() = default;

TCPSocket* TunnelManager::accept(void* context)
{
    Entry* entry = static_cast<Entry*>(context);
    std::shared_ptr<const TunnelRuntime> runtime;
    {
        std::lock_guard<std::mutex> lock(entry->runtimeMutex);
        runtime = entry->runtime;
    }
    ServerTunnel* tunnel = new ServerTunnel(entry->manager->m_config, runtime, entry->manager->m_sessions, entry->manager->m_stats);
    if (runtime->tls)
        tunnel->enableTLS(runtime->tls.get());      // onAccepted() is called after the TLS handshake
    return tunnel;
}

bool TunnelManager::makeRuntime(Entry& entry, std::string& error)
{
    const TunnelConfig& config = entry.config;
    auto runtime = std::make_shared<TunnelRuntime>();
    runtime->id = config.id;
    runtime->name = config.name;
    runtime->response = config.response;
    runtime->connections = entry.connections;
    if (config.tls) {
        std::string why;
        TLSContext* context = config.certFile.empty()
            ? TLSContext::createServerSelfSigned(m_config.tlsCommonName.c_str(), &why)
            : TLSContext::createServer(config.certFile.c_str(), config.keyFile.c_str(), &why);
        if (!context) {
            error = "TLS: " + why;
            return false;
        }
        runtime->tls.reset(context);
    }
    std::lock_guard<std::mutex> lock(entry.runtimeMutex);
    entry.runtime = std::move(runtime);
    return true;
}

// Runs |work| on reactor |index| and waits for it (directly while the reactors do not run yet).
bool TunnelManager::onReactor(int index, const std::function<bool()>& work)
{
    if (!m_running)
        return work();
    auto done = std::make_shared<std::promise<bool>>();
    std::future<bool> result = done->get_future();
    m_server->getShard(index)->post([work, done]() { done->set_value(work()); });
    if (result.wait_for(std::chrono::seconds(5)) != std::future_status::ready) {
        NR_LOG(LOG_ERROR, "[server] a reactor did not answer");
        return false;
    }
    return result.get();
}

bool TunnelManager::openListeners(Entry& entry, std::string& error)
{
    const TunnelConfig& config = entry.config;
    entry.connections->reopen();
    for (int i = 0; i < m_server->shardCount(); i++) {
        auto listener = std::make_unique<Listener>(m_server->getShard(i));
        Listener* raw = listener.get();
        Entry* context = &entry;
        const std::string address = config.address;
        const int port = config.port;
        const bool ok = onReactor(i, [raw, port, address, context]() { return raw->start(port, address.c_str(), &TunnelManager::accept, context); });
        entry.listeners.push_back(std::move(listener));
        if (!ok) {
            closeListeners(entry);
            error = "cannot listen on " + config.address + ":" + std::to_string(config.port);
            return false;
        }
    }
    NR_LOG(LOG_INFO, "[server] tunnel \"%s\": listening on %s:%u%s", config.name.c_str(), config.address.c_str(), config.port,
           config.tls ? " (TLS)" : "");
    return true;
}

void TunnelManager::closeListeners(Entry& entry)
{
    for (size_t i = 0; i < entry.listeners.size(); i++) {
        Listener* raw = entry.listeners[i].get();
        onReactor(static_cast<int>(i), [raw]() {
            raw->stop();
            return true;
        });
    }
    entry.listeners.clear();
}

void TunnelManager::apply(const std::vector<TunnelConfig>& tunnels)
{
    std::lock_guard<std::mutex> applyLock(m_applyMutex);

    std::map<int64_t, const TunnelConfig*> wanted;
    for (const TunnelConfig& tunnel : tunnels)
        wanted[tunnel.id] = &tunnel;

    // first close what goes away or moves, so that its port is free for another one
    std::vector<int64_t> ids;
    for (const auto& entry : m_entries)
        ids.push_back(entry.first);
    for (const int64_t id : ids) {
        Entry& entry = *m_entries[id];
        const auto found = wanted.find(id);
        const TunnelConfig* next = found == wanted.end() ? nullptr : found->second;
        const TunnelConfig& now = entry.config;
        const bool keeps = next && next->enabled && next->address == now.address && next->port == now.port && next->tls == now.tls
                           && next->certFile == now.certFile && next->keyFile == now.keyFile;
        if (!keeps) {
            closeListeners(entry);
            entry.connections->closeAll(true);
        }
        if (!next) {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_entries.erase(id);        // no listener refers to it any more
        }
    }

    for (const TunnelConfig& tunnel : tunnels) {
        Entry* entry = nullptr;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto& slot = m_entries[tunnel.id];
            if (!slot) {
                slot = std::make_unique<Entry>();
                slot->manager = this;
            }
            entry = slot.get();
        }
        std::string error;
        const bool changed = entry->config.response != tunnel.response || entry->config.name != tunnel.name || entry->listeners.empty();
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            entry->config = tunnel;
        }
        if (tunnel.enabled && changed && makeRuntime(*entry, error) && entry->listeners.empty())
            openListeners(*entry, error);
        if (!error.empty())
            NR_LOG(LOG_ERROR, "[server] tunnel \"%s\": %s", tunnel.name.c_str(), error.c_str());
        std::lock_guard<std::mutex> lock(m_mutex);
        entry->error = error;
    }
}

void TunnelManager::stop()
{
    std::lock_guard<std::mutex> applyLock(m_applyMutex);
    for (auto& entry : m_entries)
        closeListeners(*entry.second);
}

std::map<int64_t, TunnelManager::Status> TunnelManager::status() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::map<int64_t, Status> result;
    for (const auto& entry : m_entries) {
        Status status;
        status.listening = entry.second->config.enabled && entry.second->error.empty();
        status.error = entry.second->error;
        status.connections = entry.second->connections->established.load();
        result[entry.first] = status;
    }
    return result;
}
