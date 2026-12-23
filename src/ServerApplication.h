#ifndef SERVERAPPLICATION_H
#define SERVERAPPLICATION_H

#include "Authenticator.h"
#include "Database.h"
#include "RadiusService.h"
#include "ServerConfig.h"
#include "ServerStats.h"
#include "SessionManager.h"
#include "TunnelManager.h"

#include <csignal>
#include <memory>
#include <string>

class PanelService;

// Owns the netRector server, the tunnel listeners and (unless --no-panel) the web panel.
class ServerApplication {
public:
    // |database| nullptr = no web panel (--no-panel)
    ServerApplication(const ServerConfig& config, Database* database);

    // Runs until SIGINT / SIGTERM. Returns the process exit code.
    // |started| is called when everything listens.
    int run(void (*started)(Database*));

    // run() returned because the panel asked for a restart
    bool restartRequested() const { return m_restartRequested; }

private:
    void waitForShutdown(const sigset_t& signals);
    void handleCommand(const std::string& command);
    void printStats();
    void printSessions();

    ServerConfig m_config;
    Database* m_database;
    std::unique_ptr<Authenticator> m_authenticator;      // outlives every tunnel (declared before them)
    LocalAuthenticator* m_local = nullptr;               // set when m_authenticator is the local one
    RadiusService* m_radius = nullptr;                   // set when m_authenticator is a RadiusService
    std::unique_ptr<SessionManager> m_sessions;          // the sessions of the devices and the gate in front of the authenticator
    ServerStats m_stats;
    PanelService* m_panel = nullptr;                     // only while run() runs
    bool m_restartRequested = false;
};

#endif // SERVERAPPLICATION_H
