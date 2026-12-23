#include "ServerStats.h"

#include <algorithm>
#include <chrono>
#include <cstdio>

std::shared_ptr<TunnelStats> ServerStats::addTunnel(const std::string& peer, const std::string& username)
{
    auto tunnel = std::make_shared<TunnelStats>();
    tunnel->peer = peer;
    tunnel->username = username;
    tunnel->establishedAt = std::chrono::steady_clock::now();

    std::lock_guard<std::mutex> lock(m_mutex);
    tunnel->id = m_nextTunnelId++;
    m_tunnels.push_back(tunnel);
    m_totalTunnels++;
    return tunnel;
}

void ServerStats::removeTunnel(const std::shared_ptr<TunnelStats>& tunnel)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_tunnels.erase(std::remove(m_tunnels.begin(), m_tunnels.end(), tunnel), m_tunnels.end());
}

void ServerStats::channelOpened(TunnelStats& tunnel)
{
    tunnel.activeStreams++;
    tunnel.totalStreams++;
    m_activeChannels++;
    m_totalChannels++;
}

void ServerStats::channelClosed(TunnelStats& tunnel)
{
    tunnel.activeStreams--;
    m_activeChannels--;
}

ServerStats::Snapshot ServerStats::snapshot() const
{
    Snapshot s;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        s.tunnels = m_tunnels.size();
    }
    s.totalTunnels = m_totalTunnels;
    s.rejectedHandshakes = m_rejectedHandshakes;
    s.refusedAuth = m_refusedAuth;
    s.channels = m_activeChannels;
    s.totalChannels = m_totalChannels;
    s.targets = m_activeTargets;
    s.totalTargets = m_totalTargets;
    s.udpStreams = m_activeUdpStreams;
    s.totalUdpStreams = m_totalUdpStreams;
    s.udpBytesUp = m_udpBytesUp;
    s.udpBytesDown = m_udpBytesDown;
    s.udpDropped = m_udpDropped;
    return s;
}

std::string ServerStats::report() const
{
    std::vector<std::shared_ptr<TunnelStats>> tunnels;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        tunnels = m_tunnels;
    }

    char line[256];
    std::string text;

    std::snprintf(line, sizeof(line),
        "tunnels:            %zu active   (%llu accepted, %llu handshakes rejected, %llu logins refused)\n"
        "channels (streams): %llu active   (%llu total)\n"
        "target connections: %llu active   (%llu total)\n",
        tunnels.size(),
        static_cast<unsigned long long>(m_totalTunnels.load()),
        static_cast<unsigned long long>(m_rejectedHandshakes.load()),
        static_cast<unsigned long long>(m_refusedAuth.load()),
        static_cast<unsigned long long>(m_activeChannels.load()),
        static_cast<unsigned long long>(m_totalChannels.load()),
        static_cast<unsigned long long>(m_activeTargets.load()),
        static_cast<unsigned long long>(m_totalTargets.load()));
    text += line;

    std::snprintf(line, sizeof(line),
        "udp streams:        %llu active   (%llu total)\n"
        "udp datagrams:      %llu up (%llu bytes), %llu down (%llu bytes), %llu dropped\n",
        static_cast<unsigned long long>(m_activeUdpStreams.load()),
        static_cast<unsigned long long>(m_totalUdpStreams.load()),
        static_cast<unsigned long long>(m_udpDatagramsUp.load()),
        static_cast<unsigned long long>(m_udpBytesUp.load()),
        static_cast<unsigned long long>(m_udpDatagramsDown.load()),
        static_cast<unsigned long long>(m_udpBytesDown.load()),
        static_cast<unsigned long long>(m_udpDropped.load()));
    text += line;

    const auto now = std::chrono::steady_clock::now();
    for (const auto& tunnel : tunnels) {
        const long long seconds = std::chrono::duration_cast<std::chrono::seconds>(now - tunnel->establishedAt).count();
        std::snprintf(line, sizeof(line), "  tunnel #%-4llu %-22s %-12s up %llds  channels %u active / %llu total, udp %u active\n",
            static_cast<unsigned long long>(tunnel->id), tunnel->peer.c_str(), tunnel->username.c_str(), seconds,
            tunnel->activeStreams.load(), static_cast<unsigned long long>(tunnel->totalStreams.load()),
            tunnel->activeUdpStreams.load());
        text += line;
    }

    return text;
}
