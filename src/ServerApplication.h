#ifndef SERVERAPPLICATION_H
#define SERVERAPPLICATION_H

#include "Authenticator.h"
#include "RadiusService.h"
#include "ServerConfig.h"
#include "ServerStats.h"
#include "SessionManager.h"
#include "WebSocketServerHandshake.h"

#include "clsTCPSocket.h"
#include "clsTLSContext.h"

#include <csignal>
#include <memory>
#include <string>

// Owns the netRector server and the tunnel listener of ArsPandServer.
class PanelService;

class ServerApplication {
public:
    explicit ServerApplication(const ServerConfig& config);

    // Runs until SIGINT / SIGTERM. Returns the process exit code.
    // |started| is called when everything listens.
    int run(void (*started)());

    // run() returned because the panel asked for a restart
    bool restartRequested() const { return m_restartRequested; }

private:
    // accept factory of the tunnel listener
    static netrector::TCPSocket* createTunnel(void* context);

    void waitForShutdown(const sigset_t& signals);
    void handleCommand(const std::string& command);
    void printStats();
    void printSessions();

    netrector::TLSContext* createTlsContext();

    ServerConfig m_config;
    WebSocketServerHandshake m_handshake;
    std::unique_ptr<Authenticator> m_authenticator;      // outlives every tunnel (declared before them)
    RadiusService* m_radius = nullptr;                   // set when m_authenticator is a RadiusService
    std::unique_ptr<SessionManager> m_sessions;          // the sessions of the devices and the gate in front of the authenticator
    ServerStats m_stats;
    netrector::TLSContext* m_tlsContext = nullptr;      // nullptr = plain TCP
    PanelService* m_panel = nullptr;                    // only while run() runs
    bool m_restartRequested = false;
};

#endif // SERVERAPPLICATION_H
