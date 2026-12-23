#include "PanelService.h"

#include "CertificateMaker.h"
#include "ConfigOptions.h"
#include "HandshakeResponse.h"
#include "PanelAssets.h"
#include "parseUnsigned.h"

#include "BinaryText.h"
#include "clsHTTPClient.h"
#include "clsLog.h"
#include "clsServer.h"
#include "clsTLSContext.h"
#include "clsWEBMaster.h"
#include "Utils/clsEscape.h"

#include <openssl/mem.h>
#include <openssl/rand.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <set>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace rizweb;
using Clock = std::chrono::steady_clock;
using netrector::LOG_INFO;
using netrector::LOG_WARN;

namespace {

const char* const Cookie = "arspandPanel";
constexpr unsigned MaxLoginFailures = 5;            // per address and minute

std::string quoted(const std::string& text)
{
    return "\"" + Escape::json(text) + "\"";
}

std::string field(const char* name, uint64_t value)
{
    return "\"" + std::string(name) + "\":" + std::to_string(value);
}

std::string field(const char* name, const std::string& value)
{
    return "\"" + std::string(name) + "\":" + quoted(value);
}

std::string flag(const char* name, bool value)
{
    return "\"" + std::string(name) + "\":" + (value ? "true" : "false");
}

std::string randomHex(size_t bytes)
{
    std::string raw(bytes, 0);
    RAND_bytes(reinterpret_cast<uint8_t*>(&raw[0]), raw.size());
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (unsigned char c : raw) {
        text += digits[c >> 4];
        text += digits[c & 15];
    }
    return text;
}

bool sameText(const std::string& a, const std::string& b)
{
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

// application/x-www-form-urlencoded
std::map<std::string, std::string> parseForm(const std::string& body)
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
    std::map<std::string, std::string> fields;
    for (size_t start = 0; start < body.size();) {
        size_t end = body.find('&', start);
        if (end == std::string::npos)
            end = body.size();
        const std::string pair = body.substr(start, end - start);
        const size_t equals = pair.find('=');
        if (equals != std::string::npos)
            fields[decode(pair.substr(0, equals))] = decode(pair.substr(equals + 1));
        start = end + 1;
    }
    return fields;
}

std::string value(const std::map<std::string, std::string>& form, const char* name)
{
    const auto found = form.find(name);
    return found == form.end() ? std::string() : found->second;
}

uint64_t number(const std::map<std::string, std::string>& form, const char* name)
{
    uint64_t result = 0;
    return parseUnsigned(value(form, name).c_str(), result) ? result : 0;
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

// Can this address be listened on? (asked before a setting is saved that would only fail after the restart)
bool canListen(const std::string& address, uint16_t port, std::string& error)
{
    sockaddr_storage storage {};
    socklen_t length = 0;
    auto* v4 = reinterpret_cast<sockaddr_in*>(&storage);
    auto* v6 = reinterpret_cast<sockaddr_in6*>(&storage);
    if (inet_pton(AF_INET, address.c_str(), &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        length = sizeof(*v4);
    } else if (inet_pton(AF_INET6, address.c_str(), &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
        length = sizeof(*v6);
    } else {
        error = "the listen address must be an IP address";
        return false;
    }
    const int fd = socket(storage.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    const int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    const bool ok = fd >= 0 && bind(fd, reinterpret_cast<const sockaddr*>(&storage), length) == 0;
    if (fd >= 0)
        close(fd);
    if (!ok)
        error = "cannot listen on " + address + ":" + std::to_string(port) + " (in use, or not an address of this server)";
    return ok;
}

bool checkCertificate(const std::string& certFile, const std::string& keyFile, std::string& error)
{
    std::string why;
    const std::unique_ptr<netrector::TLSContext> context(netrector::TLSContext::createServer(certFile.c_str(), keyFile.c_str(), &why));
    if (!context)
        error = "certificate: " + why;
    return context != nullptr;
}

const char* contentType(const std::string& path)
{
    const std::string extension = path.substr(path.find_last_of('.') + 1);
    if (extension == "html") return "text/html; charset=utf-8";
    if (extension == "js") return "text/javascript; charset=utf-8";
    if (extension == "css") return "text/css; charset=utf-8";
    if (extension == "svg") return "image/svg+xml";
    if (extension == "woff2") return "font/woff2";
    if (extension == "ttf") return "font/ttf";
    return "application/octet-stream";
}

} // namespace

PanelService::PanelService(const ServerConfig& config, Database& database, SessionManager& sessions, ServerStats& stats,
                           const RadiusService* radius, LocalAuthenticator* local, TunnelManager& tunnels)
    : m_config(config)
    , m_database(database)
    , m_sessions(sessions)
    , m_stats(stats)
    , m_radius(radius)
    , m_local(local)
    , m_tunnels(tunnels)
{
}

PanelService::~PanelService() = default;

bool PanelService::start(netrector::Server& server, std::string& error)
{
    if (m_config.panelTls && !checkCertificate(m_config.panelTlsCert, m_config.panelTlsKey, error))
        return false;       // RizWEB would only leave the HTTPS listener out: a certificate that does not work must stop the start

    m_web = std::make_unique<WEBMaster>(server);
    HTTPSettings& settings = m_web->settings();
    settings.listenIp = m_config.panelAddress;
    settings.locatedRoot = "/nonexistent";          // nothing is served from disk
    settings.authRoot = "/nonexistent";
    settings.resourceRoot = "/nonexistent";
    settings.directoryBrowsing = false;
    settings.maxBodyBytes = 256 * 1024;
    settings.workerThreads = 1;
    settings.workerQueueLimit = 32;
    settings.maxRequestsPerSecondPerIp = 200;
    // 'unsafe-eval': Vue compiles the templates in the browser (no build step)
    settings.contentSecurityPolicy = "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; "
                                     "img-src 'self' data:; font-src 'self' data:; frame-ancestors 'none'";
    if (!m_config.panelTls) {
        settings.httpPort = m_config.panelPort;
        settings.sslPort = 0;
    } else {
        settings.httpPort = 0;
        settings.sslPort = m_config.panelPort;
        settings.sslCertPath = m_config.panelTlsCert;
        settings.sslKeyPath = m_config.panelTlsKey;
    }
    if (!canListen(m_config.panelAddress, m_config.panelPort, error))
        return false;
    addRoutes();
    if (!m_web->start()) {
        error = "cannot listen on " + m_config.panelAddress + ":" + std::to_string(m_config.panelPort);
        return false;
    }

    std::string user;
    std::string password;
    const bool local = m_config.panelAddress == "127.0.0.1" || m_config.panelAddress == "::1";
    if (m_database.account(user, password) && password == DefaultServerConfig::PanelPassword)
        NR_LOG(LOG_WARN, "[panel] the password is still \"%s\": change it (Account page, or --panel-password)", DefaultServerConfig::PanelPassword);
    if (!local && !m_config.panelTls)
        NR_LOG(LOG_WARN, "[panel] reachable from the network WITHOUT HTTPS: passwords travel unencrypted (Panel page: HTTPS)");
    NR_LOG(LOG_INFO, "[panel] %s://%s:%u%s", m_config.panelTls ? "https" : "http", m_config.panelAddress.c_str(), m_config.panelPort,
           m_config.panelPath.c_str());
    return true;
}

void PanelService::stop()
{
    if (m_web)
        m_web->stop();
}

bool PanelService::serveFile(const std::string& path, HTTPResponse& response)
{
    const std::string name = path.empty() ? "index.html" : path;
    for (size_t i = 0; i < PanelAssetCount; i++) {
        const PanelAsset& asset = PanelAssets[i];
        if (name == asset.path) {
            response.setContentType(contentType(name));
            response.setHeaderField("Cache-Control", name.rfind("res/", 0) == 0 ? "public, max-age=3600" : "no-cache");
            response.write(asset.begin, static_cast<size_t>(asset.end - asset.begin));
            response.flush(200);
            return true;
        }
    }
    return false;
}

bool PanelService::sessionValid(const HTTPRequest& request, std::string* token)
{
    const std::string cookie = HTTPCookie::value(request.headerField("cookie"), Cookie);
    if (cookie.empty())
        return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto found = m_logins.find(cookie);
    if (found == m_logins.end() || found->second.expires < Clock::now())
        return false;
    if (token)
        *token = cookie;
    return true;
}

void PanelService::login(HTTPClient& client, HTTPRequest& request, HTTPResponse& response)
{
    const std::string address = client.clientIp();
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto found = m_failures.find(address);
        if (found != m_failures.end() && found->second.count >= MaxLoginFailures && Clock::now() - found->second.since < std::chrono::minutes(1)) {
            sendMessage(response, 429, "Too many wrong passwords. Wait a minute.");
            return;
        }
    }
    const Form form = parseForm(request.body());
    std::string user;
    std::string password;
    const bool known = m_database.account(user, password);
    const bool userOk = sameText(value(form, "username"), user);
    const bool passwordOk = sameText(value(form, "password"), password);
    if (!known || !userOk || !passwordOk) {
        std::lock_guard<std::mutex> lock(m_mutex);
        Failures& failures = m_failures[address];
        if (Clock::now() - failures.since >= std::chrono::minutes(1))
            failures = { Clock::now(), 0 };
        failures.count++;
        NR_LOG(LOG_WARN, "[panel] login refused for %s", address.c_str());
        sendMessage(response, 403, "Wrong username or password.");
        return;
    }

    const std::string token = randomHex(32);
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_failures.erase(address);
        m_logins[token] = { Clock::now() + std::chrono::seconds(DefaultServerConfig::PanelSessionSeconds) };
    }
    CookieOptions options;
    options.httpOnly = true;
    options.sameSite = "Strict";
    options.secure = m_config.panelTls;
    options.path = m_config.panelPath;
    response.setHeaderField("Set-Cookie", HTTPCookie::buildSetCookie(Cookie, token, options));
    NR_LOG(LOG_INFO, "[panel] login from %s", address.c_str());
    sendJson(response, 200, "{}");
}

std::string PanelService::stateJson()
{
    const ServerStats::Snapshot s = m_stats.snapshot();
    const std::vector<OnlineEntry> online = m_sessions.online();
    const auto uptime = std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - m_startedAt).count();

    std::set<std::string> users;
    uint64_t upload = 0;
    uint64_t download = 0;
    for (const OnlineEntry& entry : online) {
        users.insert(entry.username);
        upload += entry.uploadedBytes;
        download += entry.downloadedBytes;
    }

    std::string json = "{\"overview\":{" + field("uptime", static_cast<uint64_t>(uptime))
        + "," + field("users", users.size()) + "," + field("devices", online.size()) + "," + field("upload", upload) + "," + field("download", download)
        + "," + field("tunnels", s.tunnels) + "," + field("totalTunnels", s.totalTunnels) + "," + field("refusedLogins", s.refusedAuth)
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
    json += "},\"tunnels\":{";
    bool first = true;
    for (const auto& tunnel : m_tunnels.status()) {
        json += std::string(first ? "" : ",") + quoted(std::to_string(tunnel.first)) + ":{" + flag("listening", tunnel.second.listening)
            + "," + field("error", tunnel.second.error) + "," + field("connections", tunnel.second.connections) + "}";
        first = false;
    }
    json += "},\"sessions\":[";
    first = true;
    for (const OnlineEntry& entry : online) {
        json += first ? "{" : ",{";
        first = false;
        json += field("id", entry.sessionId) + "," + field("username", entry.username) + "," + field("device", entry.deviceText)
            + "," + field("address", entry.peer) + "," + field("tunnels", entry.tunnels) + "," + field("upload", entry.uploadedBytes)
            + "," + field("download", entry.downloadedBytes) + "," + field("duration", entry.durationSeconds)
            + "," + flag("lingering", entry.lingering) + "}";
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

// ---------------------------------------------------------------------------------------------------------------------------
// Tunnels

std::string PanelService::tunnelsJson()
{
    ServerConfig stored;
    std::string error;
    if (!m_database.load(stored, error))
        return std::string();
    const auto status = m_tunnels.status();
    std::string json = "{\"tunnels\":[";
    bool first = true;
    for (const TunnelConfig& t : stored.tunnels) {
        const auto found = status.find(t.id);
        const TunnelManager::Status now = found == status.end() ? TunnelManager::Status() : found->second;
        json += std::string(first ? "{" : ",{") + field("id", static_cast<uint64_t>(t.id)) + "," + field("name", t.name)
            + "," + flag("enabled", t.enabled) + "," + field("address", t.address) + "," + field("port", t.port) + "," + flag("tls", t.tls)
            + "," + field("certFile", t.certFile) + "," + field("keyFile", t.keyFile)
            + "," + field("responseText", HandshakeResponse::toText(t.response)) + "," + field("responseHex", BinaryText::ToHex(t.response))
            + "," + field("responseSize", t.response.size())
            + "," + flag("listening", now.listening) + "," + field("error", now.error) + "," + field("connections", now.connections) + "}";
        first = false;
    }
    return json + "],\"defaultResponse\":" + quoted(HandshakeResponse::toText(DefaultServerConfig::HandshakeResponse)) + "}";
}

// Saves a tunnel and makes the listeners follow. |warning|: it is saved, but it cannot listen.
bool PanelService::storeTunnel(TunnelConfig tunnel, std::string& error, std::string& warning)
{
    ServerConfig stored;
    if (!m_database.load(stored, error) || !ConfigOptions::validateTunnel(stored, tunnel, error))
        return false;
    if (tunnel.enabled && tunnel.port == m_config.panelPort) {
        error = "port " + std::to_string(tunnel.port) + " is used by this panel";
        return false;
    }
    if (tunnel.tls && !tunnel.certFile.empty() && !checkCertificate(tunnel.certFile, tunnel.keyFile, error))
        return false;
    if (!m_database.saveTunnel(tunnel, error) || !m_database.load(stored, error))
        return false;
    m_tunnels.apply(stored.tunnels);
    const auto status = m_tunnels.status();
    const auto found = status.find(tunnel.id);
    if (found != status.end())
        warning = found->second.error;
    return true;
}

bool PanelService::saveTunnel(const Form& form, std::string& error, std::string& warning)
{
    TunnelConfig tunnel;
    tunnel.id = static_cast<int64_t>(number(form, "id"));
    tunnel.name = value(form, "name");
    tunnel.enabled = value(form, "enabled") == "true";
    tunnel.address = value(form, "address");
    const uint64_t port = number(form, "port");
    tunnel.port = port <= 65535 ? static_cast<uint16_t>(port) : 0;
    tunnel.tls = value(form, "tls") == "true";
    tunnel.certFile = tunnel.tls ? value(form, "certFile") : std::string();
    tunnel.keyFile = tunnel.tls ? value(form, "keyFile") : std::string();

    in_addr v4 {};
    in6_addr v6 {};
    if (inet_pton(AF_INET, tunnel.address.c_str(), &v4) != 1 && inet_pton(AF_INET6, tunnel.address.c_str(), &v6) != 1) {
        error = "the listen address must be an IP address (0.0.0.0 = every address)";
        return false;
    }
    const std::string response = value(form, "response");
    if (value(form, "responseFormat") == "hex") {
        if (!BinaryText::FromHex(response, tunnel.response)) {
            error = "the handshake answer is not valid hexadecimal";
            return false;
        }
    } else {
        // a browser sends the line breaks of a text box as CR LF: they are taken as typed line breaks, i.e. CR LF
        std::string why;
        if (!HandshakeResponse::fromText(response, tunnel.response, why)) {
            error = "handshake answer: " + why;
            return false;
        }
    }
    return storeTunnel(tunnel, error, warning);
}

bool PanelService::enableTunnel(const Form& form, std::string& error, std::string& warning)
{
    ServerConfig stored;
    if (!m_database.load(stored, error))
        return false;
    for (TunnelConfig tunnel : stored.tunnels) {
        if (tunnel.id == static_cast<int64_t>(number(form, "id"))) {
            tunnel.enabled = value(form, "enabled") == "true";
            return storeTunnel(tunnel, error, warning);
        }
    }
    error = "this tunnel is gone already";
    return false;
}

bool PanelService::deleteTunnel(const Form& form, std::string& error)
{
    ServerConfig stored;
    if (!m_database.removeTunnel(static_cast<int64_t>(number(form, "id")), error) || !m_database.load(stored, error))
        return false;
    m_tunnels.apply(stored.tunnels);
    return true;
}

// ---------------------------------------------------------------------------------------------------------------------------
// Users

std::string PanelService::usersJson()
{
    ServerConfig stored;
    std::string error;
    if (!m_database.load(stored, error))
        return std::string();
    std::map<std::string, unsigned> devices;
    for (const OnlineEntry& entry : m_sessions.online())
        devices[entry.username]++;
    std::string json = "{" + flag("radius", m_radius != nullptr) + ",\"users\":[";
    bool first = true;
    for (const UserAccount& user : stored.users) {
        json += std::string(first ? "{" : ",{") + field("name", user.name) + "," + flag("enabled", user.enabled)
            + "," + field("devices", devices[user.name]) + "}";
        first = false;
    }
    return json + "]}";
}

// The accounts changed: the server uses them at once. |disconnect|: the user whose sessions have to end.
void PanelService::usersChanged(const std::string& disconnect)
{
    ServerConfig stored;
    std::string error;
    if (!m_local || !m_database.load(stored, error))
        return;                 // with RADIUS the local accounts are not used
    m_local->setUsers(stored.users);
    m_sessions.forgetRefusals();
    if (!disconnect.empty())
        m_sessions.disconnectUser(disconnect);
}

bool PanelService::saveUser(const Form& form, std::string& error)
{
    const std::string oldName = value(form, "oldName");
    UserAccount user;
    user.name = value(form, "name");
    user.password = value(form, "password");
    user.enabled = value(form, "enabled") == "true";
    if (!m_database.saveUser(oldName, user, error))
        return false;
    // renamed, disabled or a new password: the sessions of the account end
    const bool ends = !oldName.empty() && (oldName != user.name || !user.enabled || !user.password.empty());
    usersChanged(ends ? oldName : std::string());
    return true;
}

bool PanelService::deleteUser(const Form& form, std::string& error)
{
    const std::string name = value(form, "name");
    if (!m_database.removeUser(name, error))
        return false;
    usersChanged(name);
    return true;
}

// ---------------------------------------------------------------------------------------------------------------------------
// Settings (general, RADIUS, panel)

std::string PanelService::settingsJson()
{
    ServerConfig stored;
    std::string error;
    if (!m_database.load(stored, error))
        return std::string();

    bool pending = false;
    std::string json = "{\"settings\":[";
    bool first = true;
    static const char* const types[] = { "flag", "number", "text", "secret" };
    for (const ConfigOptions::Option& option : ConfigOptions::all()) {
        const std::string current = option.get(stored);
        if (current != option.get(m_config) && std::string(option.key) != "verbose")
            pending = true;
        json += std::string(first ? "{" : ",{") + field("key", option.key) + "," + field("type", types[static_cast<int>(option.type)])
            + "," + field("page", option.page) + "," + field("group", option.group) + "," + field("label", option.label)
            + "," + field("help", option.help) + ",";
        first = false;
        if (option.type == ConfigOptions::Type::Secret)
            json += flag("set", !current.empty()) + "," + field("value", std::string()) + "}";
        else
            json += field("value", current) + "}";
    }
    return json + "]," + flag("restartNeeded", pending) + "}";
}

// The form holds the settings that changed; an empty secret keeps the secret.
bool PanelService::saveSettings(const Form& form, std::string& error)
{
    ServerConfig stored;
    if (!m_database.load(stored, error))
        return false;
    for (const auto& entry : form) {
        const ConfigOptions::Option* option = ConfigOptions::find(entry.first);
        if (!option) {
            error = "unknown setting: " + entry.first;
            return false;
        }
        if (option->type == ConfigOptions::Type::Secret && entry.second.empty())
            continue;
        std::string why;
        if (!option->set(stored, entry.second, why)) {
            error = std::string(option->label) + ": " + why;
            return false;
        }
    }
    if (!ConfigOptions::validate(stored, error))
        return false;
    for (const TunnelConfig& tunnel : stored.tunnels) {
        if (tunnel.enabled && tunnel.port == stored.panelPort) {
            error = "port " + std::to_string(stored.panelPort) + " is used by the tunnel \"" + tunnel.name + "\"";
            return false;
        }
    }
    // what would only fail after the restart is checked now
    const bool moved = stored.panelAddress != m_config.panelAddress || stored.panelPort != m_config.panelPort;
    if (moved) {
        std::string why;
        // the same port on another address is taken by ourselves right now: that one cannot be checked
        if (stored.panelPort != m_config.panelPort && !canListen(stored.panelAddress, stored.panelPort, why)) {
            error = why;
            return false;
        }
    }
    if (stored.panelTls && !checkCertificate(stored.panelTlsCert, stored.panelTlsKey, error))
        return false;
    return m_database.saveSettings(ConfigOptions::entriesOf(stored), error);
}

// ---------------------------------------------------------------------------------------------------------------------------
// Account and certificates

bool PanelService::saveAccount(const Form& form, const std::string& token, std::string& error)
{
    std::string user;
    std::string password;
    if (!m_database.account(user, password) || !sameText(value(form, "current"), password)) {
        error = "the current password is wrong";
        return false;
    }
    const std::string newPassword = value(form, "password");
    if (!m_database.setAccount(value(form, "username"), newPassword.empty() ? password : newPassword, error))
        return false;
    // every other login ends
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto it = m_logins.begin(); it != m_logins.end();)
        it = it->first == token ? std::next(it) : m_logins.erase(it);
    return true;
}

bool PanelService::certificate(const Form& form, std::string& json, std::string& error)
{
    // next to the database, in certs/
    const std::string& database = m_database.path();
    const size_t slash = database.find_last_of('/');
    std::string directory = (slash == std::string::npos ? std::string(".") : database.substr(0, slash)) + "/certs";
    mkdir(directory.c_str(), 0700);
    char absolute[4096];
    if (!realpath(directory.c_str(), absolute)) {
        error = "cannot make the directory " + directory;
        return false;
    }
    directory = absolute;
    const std::string base = directory + "/" + randomHex(6);
    const std::string name = value(form, "name").empty() ? m_config.tlsCommonName : value(form, "name");
    if (!makeSelfSignedCertificate(name, base + ".crt", base + ".key", error))
        return false;
    json = "{" + field("certFile", base + ".crt") + "," + field("keyFile", base + ".key") + "," + field("name", name) + "}";
    return true;
}

// ---------------------------------------------------------------------------------------------------------------------------

void PanelService::addRoutes()
{
    const std::string path = m_config.panelPath;

    m_web->use([this, path](HTTPClient&, HTTPRequest& request, HTTPResponse& response) {
        const std::string& url = request.urlPath();
        if (url + "/" == path) {
            response.redirect(path, 301);
            return true;
        }
        if (url.rfind(path, 0) != 0) {      // outside the access path there is nothing
            response.notFound();
            return true;
        }
        const std::string below = url.substr(path.size());
        if (below.rfind("api/", 0) != 0) {
            const bool read = request.method() == HTTPMethod::Get || request.method() == HTTPMethod::Head;
            if (!read || !serveFile(below, response))
                response.notFound();
            return true;
        }
        if (request.method() == HTTPMethod::Post) {
            const std::string* header = request.headerField("x-requested-with");
            if (!header || *header != "arspand") {
                sendMessage(response, 403, "Forbidden.");
                return true;
            }
        }
        if (below != "api/login" && !sessionValid(request)) {
            sendMessage(response, 401, "Please log in.");
            return true;
        }
        return false;
    });

    m_web->post((path + "api/login").c_str(), [this](HTTPClient& client, HTTPRequest& request, HTTPResponse& response) {
        login(client, request, response);
    });
    m_web->post((path + "api/logout").c_str(), [this, path](HTTPClient&, HTTPRequest& request, HTTPResponse& response) {
        std::string token;
        if (sessionValid(request, &token)) {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_logins.erase(token);
        }
        response.setHeaderField("Set-Cookie", std::string(Cookie) + "=; Max-Age=0; Path=" + path + "; HttpOnly; SameSite=Strict");
        sendJson(response, 200, "{}");
    });
    m_web->get((path + "api/me").c_str(), [this](HTTPClient&, HTTPRequest&, HTTPResponse& response) {
        std::string user;
        std::string password;
        m_database.account(user, password);
        sendJson(response, 200, "{" + field("username", user) + "," + field("version", ARSPANDSERVER_VERSION) + ","
                                + flag("defaultPassword", password == DefaultServerConfig::PanelPassword) + "}");
    });
    const auto page = [this, path](const char* url, std::string (PanelService::*make)()) {
        m_web->get((path + url).c_str(), [this, make](HTTPClient&, HTTPRequest&, HTTPResponse& response) {
            const std::string json = (this->*make)();
            if (json.empty())
                sendMessage(response, 500, "The database cannot be read.");
            else
                sendJson(response, 200, json);
        });
    };
    page("api/state", &PanelService::stateJson);
    page("api/tunnels", &PanelService::tunnelsJson);
    page("api/users", &PanelService::usersJson);
    page("api/settings", &PanelService::settingsJson);

    m_web->post((path + "api/disconnect").c_str(), [this](HTTPClient&, HTTPRequest& request, HTTPResponse& response) {
        const uint64_t id = number(parseForm(request.body()), "id");
        if (!m_sessions.disconnectSession(id)) {
            sendMessage(response, 404, "This session is gone already.");
            return;
        }
        NR_LOG(LOG_INFO, "[panel] session #%llu disconnected by the administrator", static_cast<unsigned long long>(id));
        sendJson(response, 200, "{}");
    });

    // changes run on the worker: they write the database and wait for the reactors
    const auto change = [this, path](const char* url, std::function<bool(const HTTPRequest&, std::string& json, std::string& error)> work) {
        m_web->post((path + url).c_str(), m_web->offload([work](const HTTPRequest& request, WorkerReply& reply) {
            std::string json = "{}";
            std::string error;
            if (work(request, json, error))
                sendJson(reply, 200, json);
            else
                sendMessage(reply, 400, error);
        }));
    };
    const auto warn = [](const std::string& warning) { return warning.empty() ? std::string("{}") : "{" + field("warning", warning) + "}"; };

    change("api/tunnel", [this, warn](const HTTPRequest& request, std::string& json, std::string& error) {
        std::string warning;
        const bool ok = saveTunnel(parseForm(request.body()), error, warning);
        json = warn(warning);
        return ok;
    });
    change("api/tunnel/enable", [this, warn](const HTTPRequest& request, std::string& json, std::string& error) {
        std::string warning;
        const bool ok = enableTunnel(parseForm(request.body()), error, warning);
        json = warn(warning);
        return ok;
    });
    change("api/tunnel/delete", [this](const HTTPRequest& request, std::string&, std::string& error) {
        return deleteTunnel(parseForm(request.body()), error);
    });
    change("api/user", [this](const HTTPRequest& request, std::string&, std::string& error) { return saveUser(parseForm(request.body()), error); });
    change("api/user/delete", [this](const HTTPRequest& request, std::string&, std::string& error) {
        return deleteUser(parseForm(request.body()), error);
    });
    change("api/settings", [this](const HTTPRequest& request, std::string&, std::string& error) {
        return saveSettings(parseForm(request.body()), error);
    });
    change("api/account", [this](const HTTPRequest& request, std::string&, std::string& error) {
        std::string token;
        sessionValid(request, &token);
        return saveAccount(parseForm(request.body()), token, error);
    });
    change("api/certificate", [this](const HTTPRequest& request, std::string& json, std::string& error) {
        return certificate(parseForm(request.body()), json, error);
    });

    // the answer tells the page where the panel will be after the restart
    m_web->post((path + "api/restart").c_str(), [this](HTTPClient&, HTTPRequest&, HTTPResponse& response) {
        ServerConfig stored;
        std::string error;
        if (!m_database.load(stored, error)) {
            sendMessage(response, 500, error);
            return;
        }
        NR_LOG(LOG_INFO, "[panel] restart requested by the administrator");
        m_restart = true;
        sendJson(response, 200, "{" + field("port", stored.panelPort) + "," + field("path", stored.panelPath) + ","
                                + flag("tls", stored.panelTls) + "}");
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
    m_web->ws((path + "api/live").c_str(), live);
    // onOpen has no request: remember here which login opens the WebSocket (the middleware above has checked it)
    m_web->use([this, path](HTTPClient& client, HTTPRequest& request, HTTPResponse&) {
        std::string token;
        if (request.urlPath() == path + "api/live" && request.headerField("upgrade") && sessionValid(request, &token)) {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_watchers[client.id()] = token;
        }
        return false;
    });
}
