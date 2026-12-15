#ifndef SERVERAPPLICATION_H
#define SERVERAPPLICATION_H

#include "Authenticator.h"
#include "ServerConfig.h"
#include "ServerStats.h"
#include "WebSocketServerHandshake.h"

#include "clsTCPSocket.h"
#include "clsTLSContext.h"

#include <csignal>
#include <memory>
#include <string>

// Owns the netRector server and the tunnel listener of ArsPandServer.
class ServerApplication {
public:
    explicit ServerApplication(const ServerConfig& config);

    // Runs until SIGINT / SIGTERM. Returns the process exit code.
    int run();

private:
    // accept factory of the tunnel listener
    static netrector::TCPSocket* createTunnel(void* context);

    void waitForShutdown(const sigset_t& signals);
    void handleCommand(const std::string& command);
    void printStats();

    netrector::TLSContext* createTlsContext();

    ServerConfig m_config;
    WebSocketServerHandshake m_handshake;
    std::unique_ptr<Authenticator> m_authenticator;      // outlives every tunnel (declared before them)
    ServerStats m_stats;
    netrector::TLSContext* m_tlsContext = nullptr;      // nullptr = plain TCP
};

#endif // SERVERAPPLICATION_H
