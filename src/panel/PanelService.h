#ifndef PANELSERVICE_H
#define PANELSERVICE_H

#include "Authenticator.h"
#include "Database.h"
#include "RadiusService.h"
#include "ServerConfig.h"
#include "ServerStats.h"
#include "SessionManager.h"
#include "TunnelManager.h"

#include <atomic>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace netrector { class Server; }
namespace rizweb {
class HTTPClient;
class HTTPRequest;
class HTTPResponse;
class WEBMaster;
class WorkerReply;
}

// The web panel (RizWEB) on the reactors of the server: the UI files (inside the executable), a JSON API and a WebSocket with the
// live list of sessions. It has no thread of its own for that; changes that write the database or move listeners run on the one
// RizWEB worker.
//
// Everything is below the access path of the settings ("/" by default):
//   POST api/login            username, password           -> session cookie
//   POST api/logout
//   GET  api/me
//   GET  api/state            what api/live sends
//   WS   api/live             once a second: {"overview":{...},"sessions":[...],"tunnels":{...}}
//   POST api/disconnect       id
//   GET  api/tunnels          POST api/tunnel (save), api/tunnel/enable, api/tunnel/delete       applied at once
//   GET  api/users            POST api/user (save), api/user/delete                              applied at once
//   GET  api/settings         POST api/settings, api/restart                                     applied by the restart
//   GET  api/account          POST api/account
//   POST api/certificate      name                         -> makes a self-signed certificate, answers the file names
//
// Every POST needs the header "X-Requested-With: arspand" (another site cannot add it) and, but for login, the session cookie.
class PanelService {
public:
    PanelService(const ServerConfig& config, Database& database, SessionManager& sessions, ServerStats& stats,
                 const RadiusService* radius, LocalAuthenticator* local, TunnelManager& tunnels);
    ~PanelService();        // after the server is destroyed: its connections refer to the web server here

    // before Server::start()
    bool start(netrector::Server& server, std::string& error);
    // once a second, from the main thread
    void tick();
    // before Server::stop()
    void stop();

    bool restartRequested() const { return m_restart.load(); }

private:
    struct Login { std::chrono::steady_clock::time_point expires; };
    struct Failures { std::chrono::steady_clock::time_point since; unsigned count = 0; };
    using Form = std::map<std::string, std::string>;

    void addRoutes();
    bool serveFile(const std::string& path, rizweb::HTTPResponse& response);
    bool sessionValid(const rizweb::HTTPRequest& request, std::string* token = nullptr);
    void login(rizweb::HTTPClient& client, rizweb::HTTPRequest& request, rizweb::HTTPResponse& response);

    std::string stateJson();
    std::string tunnelsJson();
    std::string usersJson();
    std::string settingsJson();

    bool saveTunnel(const Form& form, std::string& error, std::string& warning);
    bool enableTunnel(const Form& form, std::string& error, std::string& warning);
    bool deleteTunnel(const Form& form, std::string& error);
    bool saveUser(const Form& form, std::string& error);
    bool deleteUser(const Form& form, std::string& error);
    bool saveSettings(const Form& form, std::string& error);
    bool saveAccount(const Form& form, const std::string& token, std::string& error);
    bool certificate(const Form& form, std::string& json, std::string& error);

    bool storeTunnel(TunnelConfig tunnel, std::string& error, std::string& warning);
    void usersChanged(const std::string& disconnect);

    const ServerConfig m_config;            // what the server runs with (tunnels and users: see the database)
    Database& m_database;
    SessionManager& m_sessions;
    ServerStats& m_stats;
    const RadiusService* m_radius;
    LocalAuthenticator* m_local;
    TunnelManager& m_tunnels;
    const std::chrono::steady_clock::time_point m_startedAt = std::chrono::steady_clock::now();

    std::unique_ptr<rizweb::WEBMaster> m_web;
    std::atomic<bool> m_restart { false };

    std::mutex m_mutex;                                     // the maps
    std::map<std::string, Login> m_logins;                  // session token -> expiry
    std::map<uint32_t, std::string> m_watchers;             // WebSocket client id -> session token
    std::map<std::string, Failures> m_failures;             // client address
};

#endif // PANELSERVICE_H
