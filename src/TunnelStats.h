#ifndef TUNNELSTATS_H
#define TUNNELSTATS_H

#include "SessionManager.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>

// Counters of one established tunnel. Written by the tunnel's reactor thread and read by the
// thread that prints the statistics, hence the atomics.
struct TunnelStats {
    uint64_t id = 0;
    std::string peer;                                           // "ip:port" of the client / CDN
    std::string username;                                       // the account that opened it
    std::chrono::steady_clock::time_point establishedAt;
    std::atomic<uint32_t> activeStreams { 0 };
    std::atomic<uint64_t> totalStreams { 0 };
    std::atomic<uint32_t> activeUdpStreams { 0 };

    // The device session this tunnel belongs to (set once, before the first stream, on the tunnel's reactor thread, which is also the
    // thread of every stream of the tunnel). The bytes of a stream are counted on the session: all tunnels of a device together.
    std::shared_ptr<DeviceSession> session;
    void addUploaded(uint64_t bytes) { if (session) session->addUploaded(bytes); }
    void addDownloaded(uint64_t bytes) { if (session) session->addDownloaded(bytes); }
};

#endif // TUNNELSTATS_H
