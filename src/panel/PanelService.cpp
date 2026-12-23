#include "PanelService.h"

#include "ConfigOptions.h"
#include "PasswordHash.h"

#include "clsHTTPClient.h"
#include "clsLog.h"
#include "clsServer.h"
#include "clsTLSContext.h"
#include "clsWEBMaster.h"
#include "Utils/clsEscape.h"

#include <cstring>
#include <fcntl.h>
#include <set>
#include <unistd.h>

using namespace rizweb;
using Clock = std::chrono::steady_clock;
using netrector::LOG_INFO;
using netrector::LOG_WARN;

namespace {

const char* const Cookie = "arspandPanel";
constexpr unsigned MaxLoginFailures = 5;            // per address and minute
constexpr size_t MinPasswordLength = 8;

std::string quoted(const std::string& text)
{
    return "\"" + Escape::json(text) + "\"";
}

std::string field(const char* name, uint64_t value)
{
    return "\"" + std::string(name) + "\":" + std::to_string(value);
}

// application/x-www-form-urlencoded, in order (a name may appear several times)
ConfigOptions::Entries parseForm(const std::string& body)
{
    const auto decode = [](const std::string& text) {
        const auto hex = [](char c) {
            return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        };
        std::string out;
        for (size_t i = 0; i < text.size(); i++) {
            if (text[i] == '+') {
                out += ' ';
            } else if (text[i] == '%' && i + 2 < text.size() && hex(text[i + 1]) >= 0 && hex(text[i + 2]) >= 0) {
                out += static_cast<char>(hex(text[i + 1]) * 16 + hex(text[i + 2]));
                i += 2;
            } else {
                out += text[i];
            }
        }
        return out;
    };
    ConfigOptions::Entries fields;
    for (size_t start = 0; start < body.size();) {
        size_t end = body.find('&', start);
        if (end == std::string::npos)
            end = body.size();
        const std::string pair = body.substr(start, end - start);
        const size_t equals = pair.find('=');
        if (equals != std::string::npos)
            fields.emplace_back(decode(pair.substr(0, equals)), decode(pair.substr(equals + 1)));
        start = end + 1;
    }
    return fields;
}

std::string formValue(const ConfigOptions::Entries& fields, const char* name)
{
    for (const auto& entry : fields) {
        if (entry.first == name)
            return entry.second;
    }
    return std::string();
}

template <typename Response>
void sendJson(Response& response, int status, const std::string& json)
{
    response.setContentType("application/json; charset=utf-8");
    response.setHeaderField("Cache-Control", "no-store");
    response.write(json);
    response.flush(status);
}

template <typename Response>
void sendMessage(Response& response, int status, const std::string& message)
{
    sendJson(response, status, "{\"error\":" + quoted(message) + "}");
}

} // namespace

PanelService::PanelService(const ServerConfig& config, SessionManager& sessions, ServerStats& stats, const RadiusService* radius,
                           const std::string& authentication)
    : m_config(config)
    , m_sessions(sessions)
    , m_stats(stats)
    , m_radius(radius)
    , m_authentication(authentication)
{
}

PanelService::~PanelService() = default;

// --panel-password wins; else the hash of the settings file; else (first start) a random password, left in a file for the owner.
bool PanelService::preparePassword(std::string& error)
{
    if (!m_config.panelPassword.empty()) {
        m_passwordHash = PasswordHash::create(m_config.panelPassword);
        return true;
    }
    if (!m_config.panelPasswordHash.empty()) {
        m_passwordHash = m_config.panelPasswordHash;
        return true;
    }
    const std::string password = PasswordHash::randomHex(10);
    const std::string path = m_config.configFile + ".panel-password";
    unlink(path.c_str());
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    const std::string line = password + "\n";
    const bool written = fd >= 0 && write(fd, line.data(), line.size()) == static_cast<ssize_t>(line.size());
    if (fd >= 0)
        close(fd);
    if (!written) {
        error = "cannot write " + path + ": set a password with ARSPAND_PANEL_PASSWORD";
        return false;
    }
    if (!storePasswordHash(PasswordHash::create(password), error))
        return false;
    NR_LOG(LOG_WARN, "[panel] a password was generated for \"%s\": it is in %s (change it in the panel and delete the file)",
           m_config.panelAdmin.c_str(), path.c_str());
    return true;
}

bool PanelService::storePasswordHash(const std::string& hash, std::string& error)
{
    std::lock_guard<std::mutex> fileLock(m_fileMutex);
    ConfigOptions::Entries entries;
    ServerConfig stored;
    if (!ConfigOptions::readFile(m_config.configFile, entries, error) || !ConfigOptions::applyEntries(entries, stored, error))
        return false;
    stored.panelPasswordHash = hash;
    if (!ConfigOptions::writeFile(m_config.configFile, ConfigOptions::fileText(stored), error))
        return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    m_passwordHash = hash;
    return true;
}

bool PanelService::start(netrector::Server& server, std::string& error)
{
    std::string root = m_config.panelRoot;
    if (root.empty()) {
        char path[4096];
        const ssize_t length = readlink("/proc/self/exe", path, sizeof(path) - 1);
        const std::string executable(path, length > 0 ? static_cast<size_t>(length) : 0);
        root = executable.substr(0, executable.find_last_of('/') + 1) + "panel";
    }
    if (access((root + "/index.html").c_str(), R_OK) != 0) {
        error = "no index.html in " + root + " (--panel-root)";
        return false;
    }
    if (!m_config.panelTlsCert.empty()) {
        // RizWEB would only leave the HTTPS listener out: a certificate that does not work must stop the start
        std::string why;
        const std::unique_ptr<netrector::TLSContext> context(
            netrector::TLSContext::createServer(m_config.panelTlsCert.c_str(), m_config.panelTlsKey.c_str(), &why));
        if (!context) {
            error = "certificate of the panel: " + why;
            return false;
        }
    }
    if (!preparePassword(error))
        return false;

    m_web = std::make_unique<WEBMaster>(server);
    HTTPSettings& settings = m_web->settings();
    settings.listenIp = m_config.panelAddress;
    settings.locatedRoot = root;
    settings.authRoot = root + "/.none";            // RizWEB's own login pages and resources are not used
    settings.resourceRoot = root + "/.none";
    settings.directoryBrowsing = false;
    settings.maxBodyBytes = 256 * 1024;
    settings.workerThreads = 1;
    settings.workerQueueLimit = 16;
    settings.maxRequestsPerSecondPerIp = 200;
    // 'unsafe-eval': Vue compiles the templates in the browser (no build step)
    settings.contentSecurityPolicy = "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; "
                                     "img-src 'self' data:; font-src 'self' data:; frame-ancestors 'none'";
    if (m_config.panelTlsCert.empty()) {
        settings.httpPort = m_config.panelPort;
        settings.sslPort = 0;
    } else {
        settings.httpPort = 0;
        settings.sslPort = m_config.panelPort;
        settings.sslCertPath = m_config.panelTlsCert;
        settings.sslKeyPath = m_config.panelTlsKey;
    }
    addRoutes();
    if (!m_web->start()) {
        error = "cannot listen on " + m_config.panelAddress + ":" + std::to_string(m_config.panelPort);
        return false;
    }

    const bool local = m_config.panelAddress == "127.0.0.1" || m_config.panelAddress == "::1";
    if (!local && m_config.panelTlsCert.empty())
        NR_LOG(LOG_WARN, "[panel] reachable from the network WITHOUT HTTPS: passwords travel unencrypted (--panel-tls-cert / --panel-tls-key)");
    NR_LOG(LOG_INFO, "[panel] %s://%s:%u/", m_config.panelTlsCert.empty() ? "http" : "https", m_config.panelAddress.c_str(), m_config.panelPort);
    return true;
}

void PanelService::stop()
{
    if (m_web)
        m_web->stop();
}

bool PanelService::sessionValid(const HTTPRequest& request, std::string* token)
{
    const std::string value = HTTPCookie::value(request.headerField("cookie"), Cookie);
    if (value.empty())
        return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto found = m_logins.find(value);
    if (found == m_logins.end() || found->second.expires < Clock::now())
        return false;
    if (token)
        *token = value;
    return true;
}

bool PanelService::tooManyFailures(const std::string& address)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto found = m_failures.find(address);
    return found != m_failures.end() && found->second.count >= MaxLoginFailures && Clock::now() - found->second.since < std::chrono::minutes(1);
}

void PanelService::login(const HTTPRequest& request, WorkerReply& reply, const std::string& address)
{
    const ConfigOptions::Entries form = parseForm(request.body());
    std::string hash;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        hash = m_passwordHash;
    }
    const bool passwordOk = PasswordHash::matches(formValue(form, "password"), hash);      // always, whatever the name
    if (!passwordOk || formValue(form, "username") != m_config.panelAdmin) {
        std::lock_guard<std::mutex> lock(m_mutex);
        Failures& failures = m_failures[address];
        if (Clock::now() - failures.since >= std::chrono::minutes(1))
            failures = { Clock::now(), 0 };
        failures.count++;
        NR_LOG(LOG_WARN, "[panel] login refused for %s", address.c_str());
        sendMessage(reply, 403, "Wrong username or password.");
        return;
    }

    const std::string token = PasswordHash::randomHex(32);
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_failures.erase(address);
        m_logins[token] = { Clock::now() + std::chrono::seconds(DefaultServerConfig::PanelSessionSeconds) };
    }
    CookieOptions options;
    options.httpOnly = true;
    options.sameSite = "Strict";
    options.secure = !m_config.panelTlsCert.empty();
    reply.setHeaderField("Set-Cookie", HTTPCookie::buildSetCookie(Cookie, token, options));
    NR_LOG(LOG_INFO, "[panel] %s logged in from %s", m_config.panelAdmin.c_str(), address.c_str());
    sendJson(reply, 200, "{}");
}

void PanelService::changePassword(const HTTPRequest& request, WorkerReply& reply)
{
    if (!m_config.panelPassword.empty()) {
        sendMessage(reply, 409, "The password is set on the command line (or in ARSPAND_PANEL_PASSWORD).");
        return;
    }
    const ConfigOptions::Entries form = parseForm(request.body());
    std::string hash;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        hash = m_passwordHash;
    }
    const std::string password = formValue(form, "password");
    if (!PasswordHash::matches(formValue(form, "current"), hash)) {
        sendMessage(reply, 403, "The current password is wrong.");
        return;
    }
    if (password.size() < MinPasswordLength) {
        sendMessage(reply, 400, "The new password needs at least 8 characters.");
        return;
    }
    std::string error;
    if (!storePasswordHash(PasswordHash::create(password), error)) {
        sendMessage(reply, 500, error);
        return;
    }
    unlink((m_config.configFile + ".panel-password").c_str());
    // every other login ends
    std::string token;
    sessionValid(request, &token);
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto it = m_logins.begin(); it != m_logins.end();)
        it = it->first == token ? std::next(it) : m_logins.erase(it);
    sendJson(reply, 200, "{}");
}

std::string PanelService::stateJson()
{
    const ServerStats::Snapshot s = m_stats.snapshot();
    const std::vector<OnlineEntry> online = m_sessions.online();
    const auto uptime = std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - m_startedAt).count();

    std::set<std::string> users;
    for (const OnlineEntry& entry : online)
        users.insert(entry.username);

    std::string json = "{\"overview\":{" + field("uptime", static_cast<uint64_t>(uptime)) + ",\"authentication\":" + quoted(m_authentication)
        + "," + field("users", users.size()) + "," + field("tunnels", s.tunnels) + "," + field("totalTunnels", s.totalTunnels)
        + "," + field("rejectedHandshakes", s.rejectedHandshakes) + "," + field("refusedLogins", s.refusedAuth)
        + "," + field("streams", s.channels) + "," + field("totalStreams", s.totalChannels)
        + "," + field("targets", s.targets) + "," + field("udpStreams", s.udpStreams)
        + "," + field("udpBytesUp", s.udpBytesUp) + "," + field("udpBytesDown", s.udpBytesDown) + "," + field("udpDropped", s.udpDropped)
        + ",\"radius\":";
    if (m_radius) {
        const RadiusService::Stats r = m_radius->stats();
        json += "{" + field("accessRequests", r.accessRequests) + "," + field("accepted", r.accepted) + "," + field("rejected", r.rejected)
            + "," + field("noAnswer", r.failed) + "," + field("accountingSent", r.accountingSent)
            + "," + field("accountingFailed", r.accountingFailed) + "," + field("accountingQueued", r.accountingQueued)
            + "," + field("accountingDropped", r.accountingDropped) + "," + field("disconnects", r.disconnects)
            + "," + field("coaRequests", r.coaRequests) + "}";
    } else {
        json += "null";
    }
    json += "},\"sessions\":[";
    bool first = true;
    for (const OnlineEntry& entry : online) {
        json += first ? "{" : ",{";
        first = false;
        json += field("id", entry.sessionId) + ",\"username\":" + quoted(entry.username) + ",\"device\":" + quoted(entry.deviceText)
            + ",\"address\":" + quoted(entry.peer) + "," + field("tunnels", entry.tunnels) + "," + field("upload", entry.uploadedBytes)
            + "," + field("download", entry.downloadedBytes) + "," + field("duration", entry.durationSeconds)
            + ",\"lingering\":" + (entry.lingering ? "true" : "false") + "}";
    }
    return json + "]}";
}

void PanelService::tick()
{
    std::vector<std::pair<uint32_t, bool>> watchers;       // id, still logged in
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto now = Clock::now();
        for (auto it = m_logins.begin(); it != m_logins.end();)
            it = it->second.expires < now ? m_logins.erase(it) : std::next(it);
        for (const auto& watcher : m_watchers)
            watchers.emplace_back(watcher.first, m_logins.count(watcher.second) != 0);
    }
    if (watchers.empty())
        return;
    const auto json = std::make_shared<const std::string>(stateJson());
    for (const auto& watcher : watchers) {
        const bool valid = watcher.second;
        m_web->clients().post(watcher.first, [json, valid](HTTPClient& client) {
            if (!client.isWebSocket())
                return;
            if (valid)
                client.sendText(*json);
            else
                client.sendText("{\"loggedOut\":true}");
        });
    }
}

// The schema and the values of the settings page: the settings file with the command line on top, i.e. what a restart would use.
std::string PanelService::settingsJson()
{
    std::lock_guard<std::mutex> fileLock(m_fileMutex);
    ConfigOptions::Entries entries;
    ServerConfig stored;
    std::string error;
    if (!ConfigOptions::readFile(m_config.configFile, entries, error) || !ConfigOptions::applyEntries(entries, stored, error))
        return std::string();

    bool pending = false;
    std::string json = "{\"settings\":[";
    bool first = true;
    for (const ConfigOptions::Option& option : ConfigOptions::all()) {
        if (!option.group[0])
            continue;
        const bool locked = m_config.lockedKeys.count(option.key) != 0;
        const std::vector<std::string> values = option.get(locked ? m_config : stored);
        if (!locked && values != option.get(m_config)
            && !(option.type == ConfigOptions::Type::Secret && option.get(stored).front().empty()))      // secret from the environment
            pending = true;

        static const char* const types[] = { "flag", "number", "text", "secret", "list" };
        json += std::string(first ? "" : ",") + "{\"key\":" + quoted(option.key) + ",\"type\":\"" + types[static_cast<int>(option.type)]
            + "\",\"group\":" + quoted(option.group) + ",\"label\":" + quoted(option.label) + ",\"help\":" + quoted(option.help)
            + ",\"locked\":" + (locked ? "true" : "false") + ",";
        first = false;
        if (option.type == ConfigOptions::Type::Secret) {
            json += std::string("\"set\":") + (values.front().empty() ? "false" : "true") + ",\"value\":\"\"}";
        } else if (option.type == ConfigOptions::Type::List) {
            json += "\"value\":[";
            for (size_t i = 0; i < values.size(); i++) {
                // users: the name only, the password stays here
                const std::string value = std::strcmp(option.key, "user") == 0 ? values[i].substr(0, values[i].find(':')) : values[i];
                json += (i ? "," : "") + quoted(value);
            }
            json += "]}";
        } else {
            json += "\"value\":" + quoted(values.front()) + "}";
        }
    }
    return json + "],\"restartNeeded\":" + (pending ? "true" : "false") + "}";
}

// The form holds the settings that changed. A list comes whole, after an empty entry of its name; a user with an empty password
// ("name:") keeps the one it has; an empty secret keeps the secret.
bool PanelService::saveSettings(const std::string& body, std::string& error)
{
    std::lock_guard<std::mutex> fileLock(m_fileMutex);
    ConfigOptions::Entries entries;
    ServerConfig stored;
    if (!ConfigOptions::readFile(m_config.configFile, entries, error) || !ConfigOptions::applyEntries(entries, stored, error))
        return false;
    const auto oldUsers = stored.users;

    for (const auto& entry : parseForm(body)) {
        const ConfigOptions::Option* option = ConfigOptions::find(entry.first);
        std::string value = entry.second;
        if (!option || !option->group[0]) {
            error = "unknown setting: " + entry.first;
            return false;
        }
        if (m_config.lockedKeys.count(entry.first)) {
            error = entry.first + " is set on the command line";
            return false;
        }
        if (value.find('\n') != std::string::npos || value.find('\r') != std::string::npos) {
            error = entry.first + ": line breaks are not allowed";
            return false;
        }
        if (option->type == ConfigOptions::Type::Secret && value.empty())
            continue;
        if (option->type == ConfigOptions::Type::List && value.empty()) {
            ConfigOptions::clearList(entry.first, stored);
            continue;
        }
        if (entry.first == "user" && value.find(':') == value.size() - 1) {
            for (const auto& user : oldUsers) {
                if (user.first + ":" == entry.second) {
                    value += user.second;
                    break;
                }
            }
        }
        std::string why;
        if (!option->set(stored, value, why)) {
            error = entry.first + ": " + why;
            return false;
        }
    }

    // check what a restart would run with: the file and the command line on top of it
    ServerConfig merged = stored;
    for (const ConfigOptions::Option& option : ConfigOptions::all()) {
        if (!m_config.lockedKeys.count(option.key))
            continue;
        ConfigOptions::clearList(option.key, merged);
        std::string why;
        for (const std::string& value : option.get(m_config))
            option.set(merged, value, why);
    }
    if (merged.radius.secret.empty())
        merged.radius.secret = m_config.radius.secret;       // from the environment
    if (!ConfigOptions::validate(merged, error))
        return false;
    for (const std::string* path : { &merged.tlsCertFile, &merged.tlsKeyFile, &merged.panelTlsCert, &merged.panelTlsKey }) {
        if (!path->empty() && access(path->c_str(), R_OK) != 0) {
            error = *path + ": cannot be read";
            return false;
        }
    }
    return ConfigOptions::writeFile(m_config.configFile, ConfigOptions::fileText(stored), error);
}

void PanelService::addRoutes()
{
    m_web->use([this](HTTPClient&, HTTPRequest& request, HTTPResponse& response) {
        const std::string& path = request.urlPath();
        if (path.rfind("/api/", 0) != 0)
            return false;
        if (request.method() == HTTPMethod::Post) {
            const std::string* header = request.headerField("x-requested-with");
            if (!header || *header != "arspand") {
                sendMessage(response, 403, "Forbidden.");
                return true;
            }
        }
        if (path != "/api/login" && !sessionValid(request)) {
            sendMessage(response, 401, "Please log in.");
            return true;
        }
        return false;
    });

    m_web->post("/api/login", [this](HTTPClient& client, HTTPRequest& request, HTTPResponse& response) {
        const std::string address = client.clientIp();
        if (tooManyFailures(address)) {
            sendMessage(response, 429, "Too many wrong passwords. Wait a minute.");
            return;
        }
        m_web->offload([this, address](const HTTPRequest& copy, WorkerReply& reply) { login(copy, reply, address); })(client, request, response);
    });
    m_web->post("/api/logout", [this](HTTPClient&, HTTPRequest& request, HTTPResponse& response) {
        std::string token;
        if (sessionValid(request, &token)) {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_logins.erase(token);
        }
        response.setHeaderField("Set-Cookie", std::string(Cookie) + "=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict");
        sendJson(response, 200, "{}");
    });
    m_web->get("/api/me", [this](HTTPClient&, HTTPRequest&, HTTPResponse& response) {
        sendJson(response, 200, "{\"username\":" + quoted(m_config.panelAdmin) + "}");
    });
    m_web->get("/api/state", [this](HTTPClient&, HTTPRequest&, HTTPResponse& response) { sendJson(response, 200, stateJson()); });

    m_web->post("/api/disconnect", [this](HTTPClient&, HTTPRequest& request, HTTPResponse& response) {
        const uint64_t id = std::strtoull(formValue(parseForm(request.body()), "id").c_str(), nullptr, 10);
        if (!m_sessions.disconnectSession(id)) {
            sendMessage(response, 404, "This session is gone already.");
            return;
        }
        NR_LOG(LOG_INFO, "[panel] session #%llu disconnected by the administrator", static_cast<unsigned long long>(id));
        sendJson(response, 200, "{}");
    });

    m_web->get("/api/settings", [this](HTTPClient&, HTTPRequest&, HTTPResponse& response) {
        const std::string json = settingsJson();
        if (json.empty())
            sendMessage(response, 500, "The settings file cannot be read.");
        else
            sendJson(response, 200, json);
    });
    m_web->post("/api/settings", m_web->offload([this](const HTTPRequest& request, WorkerReply& reply) {
        std::string error;
        if (saveSettings(request.body(), error))
            sendJson(reply, 200, "{}");
        else
            sendMessage(reply, 400, error);
    }));
    m_web->post("/api/password", m_web->offload([this](const HTTPRequest& request, WorkerReply& reply) { changePassword(request, reply); }));
    m_web->post("/api/restart", [this](HTTPClient&, HTTPRequest&, HTTPResponse& response) {
        NR_LOG(LOG_INFO, "[panel] restart requested by the administrator");
        m_restart = true;
        sendJson(response, 200, "{}");
    });

    WebSocketEndpoint live;
    live.onOpen = [this](HTTPClient& client) {
        client.setIdleTimeoutEnabled(false);
        client.sendText(stateJson());
    };
    live.onClose = [this](HTTPClient& client) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_watchers.erase(client.id());
    };
    m_web->ws("/api/live", live);
    // onOpen has no request: remember here which login opens the WebSocket (the middleware above has checked it)
    m_web->use([this](HTTPClient& client, HTTPRequest& request, HTTPResponse&) {
        std::string token;
        if (request.urlPath() == "/api/live" && request.headerField("upgrade") && sessionValid(request, &token)) {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_watchers[client.id()] = token;
        }
        return false;
    });
}
