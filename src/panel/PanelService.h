#ifndef PANELSERVICE_H
#define PANELSERVICE_H

#include "RadiusService.h"
#include "ServerConfig.h"
#include "ServerStats.h"
#include "SessionManager.h"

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

// The web panel (RizWEB) on the reactors of the server: the UI files, a small JSON API and a WebSocket with the live list of
// sessions. It has no thread of its own for that; only the password check (slow on purpose) runs on a RizWEB worker.
//
//   POST api/login            username, password           -> session cookie
//   POST api/logout
//   GET  api/me
//   GET  api/state            what api/live sends
//   WS   api/live             once a second: {"overview":{...},"sessions":[...]}
//   POST api/disconnect       id
//   GET  api/settings         every setting with its description; secrets are never sent
//   POST api/settings         changed settings -> written to the settings file (in use after a restart)
//   POST api/password         current, password
//   POST api/restart
//
// Every POST needs the header "X-Requested-With: arspand" (another site cannot add it) and, but for login, the session cookie.
class PanelService {
public:
    PanelService(const ServerConfig& config, SessionManager& sessions, ServerStats& stats, const RadiusService* radius,
                 const std::string& authentication);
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

    bool preparePassword(std::string& error);
    void addRoutes();
    bool sessionValid(const rizweb::HTTPRequest& request, std::string* token = nullptr);
    bool tooManyFailures(const std::string& address);
    void login(const rizweb::HTTPRequest& request, rizweb::WorkerReply& reply, const std::string& address);
    void changePassword(const rizweb::HTTPRequest& request, rizweb::WorkerReply& reply);
    bool storePasswordHash(const std::string& hash, std::string& error);
    std::string stateJson();
    std::string settingsJson();
    bool saveSettings(const std::string& body, std::string& error);

    const ServerConfig m_config;            // what the server runs with
    SessionManager& m_sessions;
    ServerStats& m_stats;
    const RadiusService* m_radius;
    const std::string m_authentication;
    const std::chrono::steady_clock::time_point m_startedAt = std::chrono::steady_clock::now();

    std::unique_ptr<rizweb::WEBMaster> m_web;
    std::atomic<bool> m_restart { false };

    std::mutex m_mutex;                                     // the maps and the password hash
    std::map<std::string, Login> m_logins;                  // session token -> expiry
    std::map<uint32_t, std::string> m_watchers;             // WebSocket client id -> session token
    std::map<std::string, Failures> m_failures;             // client address
    std::string m_passwordHash;
    std::mutex m_fileMutex;                                 // the settings file
};

#endif // PANELSERVICE_H
