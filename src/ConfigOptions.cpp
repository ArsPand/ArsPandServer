#include "ConfigOptions.h"

#include "parseUnsigned.h"
#include "splitHostPort.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <unistd.h>

namespace {

using Values = std::vector<std::string>;

bool flagValue(const std::string& text, bool& out, std::string& error)
{
    if (text == "true" || text == "1" || text == "yes" || text == "on") {
        out = true;
    } else if (text == "false" || text == "0" || text == "no" || text == "off") {
        out = false;
    } else {
        error = "expected true or false";
        return false;
    }
    return true;
}

template <typename T>
bool numberValue(const std::string& text, T& out, uint64_t minimum, uint64_t maximum, std::string& error)
{
    uint64_t number = 0;
    if (!parseUnsigned(text.c_str(), number) || number < minimum || number > maximum) {
        error = "expected a number from " + std::to_string(minimum) + " to " + std::to_string(maximum);
        return false;
    }
    out = static_cast<T>(number);
    return true;
}

// "[IPv6]:port" or "IP:port"
std::string hostPort(const std::string& host, uint16_t port)
{
    const bool ipv6 = host.find(':') != std::string::npos;
    return (ipv6 ? "[" + host + "]" : host) + ":" + std::to_string(port);
}

#define FLAG(key, group, label, help, field) \
    { key, Type::Flag, group, label, help, \
      [](ServerConfig& c, const std::string& v, std::string& e) { return flagValue(v, c.field, e); }, \
      [](const ServerConfig& c) { return Values { c.field ? "true" : "false" }; } }
#define NUMBER(key, group, label, help, field, min, max) \
    { key, Type::Number, group, label, help, \
      [](ServerConfig& c, const std::string& v, std::string& e) { return numberValue(v, c.field, min, max, e); }, \
      [](const ServerConfig& c) { return Values { std::to_string(c.field) }; } }
#define TEXT_OF(type, key, group, label, help, field) \
    { key, type, group, label, help, \
      [](ServerConfig& c, const std::string& v, std::string&) { c.field = v; return true; }, \
      [](const ServerConfig& c) { return Values { c.field }; } }
#define TEXT(key, group, label, help, field) TEXT_OF(Type::Text, key, group, label, help, field)

const uint64_t Any = 0xffffffffull;

} // namespace

namespace ConfigOptions {

const std::vector<Option>& all()
{
    static const std::vector<Option> options = {
        { "listen", Type::Text, "Tunnel listener", "Listen address", "IP:PORT of the tunnel listener",
          [](ServerConfig& c, const std::string& v, std::string& e) {
              if (splitHostPort(v, c.listenAddress, c.listenPort))
                  return true;
              e = "expected IP:PORT";
              return false;
          },
          [](const ServerConfig& c) { return Values { hostPort(c.listenAddress, c.listenPort) }; } },
        // the certificate comes before "tls": giving one switches TLS on, "tls = false" after it wins
        { "tls-cert", Type::Text, "Tunnel listener", "Certificate file", "certificate chain (PEM); empty with an empty key = self-signed",
          [](ServerConfig& c, const std::string& v, std::string&) { c.tlsCertFile = v; c.useTls = c.useTls || !v.empty(); return true; },
          [](const ServerConfig& c) { return Values { c.tlsCertFile }; } },
        { "tls-key", Type::Text, "Tunnel listener", "Private key file", "private key (PEM)",
          [](ServerConfig& c, const std::string& v, std::string&) { c.tlsKeyFile = v; c.useTls = c.useTls || !v.empty(); return true; },
          [](const ServerConfig& c) { return Values { c.tlsKeyFile }; } },
        FLAG("tls", "Tunnel listener", "TLS", "accept TLS (HTTPS) on the listener", useTls),
        TEXT("tls-name", "Tunnel listener", "Certificate name", "common name of the generated certificate", tlsCommonName),

        TEXT("ws-key", "Handshake", "Required WebSocket key", "only accept this Sec-WebSocket-Key; empty = any handshake", webSocketKey),
        TEXT("ws-accept", "Handshake", "Fixed WebSocket accept", "empty = computed from the key of the request", webSocketAccept),
        { "response-header", Type::List, "Handshake", "Response headers", "extra \"Name: value\" lines of the 101 response",
          [](ServerConfig& c, const std::string& v, std::string& e) {
              if (v.find(':') == std::string::npos) {
                  e = "expected \"Name: value\"";
                  return false;
              }
              c.responseHeaders.push_back(v);
              return true;
          },
          [](const ServerConfig& c) { return c.responseHeaders; } },

        TEXT("radius-server", "RADIUS", "Server", "HOST or HOST:PORT; empty = the local users below are used", radius.host),
        TEXT_OF(Type::Secret, "radius-secret", "RADIUS", "Shared secret", "shared secret of the RADIUS server", radius.secret),
        NUMBER("radius-acct-port", "RADIUS", "Accounting port", "", radius.acctPort, 0, 65535),
        NUMBER("radius-coa-port", "RADIUS", "Disconnect / CoA port", "UDP port that this server listens on, 0 = off", radius.coaPort, 0, 65535),
        TEXT("nas-identifier", "RADIUS", "NAS-Identifier", "", radius.nasIdentifier),
        TEXT("nas-ip", "RADIUS", "NAS-IP-Address", "empty = not sent", radius.nasIp),
        NUMBER("radius-timeout", "RADIUS", "Timeout (ms)", "wait per attempt", radius.timeoutMs, 100, 60000),
        NUMBER("radius-retries", "RADIUS", "Attempts", "per request", radius.retries, 1, 20),
        NUMBER("radius-connections", "RADIUS", "UDP sockets", "", radius.connections, 1, 64),
        NUMBER("acct-interim", "RADIUS", "Interim update (seconds)", "when the Access-Accept has none, 0 = no updates", radius.defaultInterimSeconds, 0, Any),
        FLAG("radius-fail-open", "RADIUS", "Fail open", "accept logins while the RADIUS server does not answer", radius.failOpen),

        { "user", Type::List, "Local users", "Users", "without RADIUS: the accounts that may connect; none = anybody",
          [](ServerConfig& c, const std::string& v, std::string& e) {
              const size_t colon = v.find(':');
              if (colon == std::string::npos || colon == 0 || colon > 255 || v.size() - colon - 1 > 255 || v.size() == colon + 1) {
                  e = "expected NAME:PASSWORD (at most 255 bytes each)";
                  return false;
              }
              c.users.emplace_back(v.substr(0, colon), v.substr(colon + 1));
              return true;
          },
          [](const ServerConfig& c) {
              Values values;
              for (const auto& user : c.users)
                  values.push_back(user.first + ":" + user.second);
              return values;
          } },

        NUMBER("handshake-timeout", "Sessions", "Handshake timeout (seconds)", "handshake and login", handshakeTimeoutSeconds, 1, 3600),
        NUMBER("session-linger", "Sessions", "Session linger (seconds)", "a session without tunnels is kept this long", sessionLingerSeconds, 0, Any),
        NUMBER("reject-cache", "Sessions", "Refusal cache (seconds)", "a refused password is not asked again", rejectCacheSeconds, 0, Any),
        NUMBER("max-auth-per-minute", "Sessions", "Logins per user per minute", "questions to RADIUS, 0 = no limit", maxAuthPerUserPerMinute, 0, Any),

        NUMBER("keepalive", "Traffic", "Keepalive (seconds)", "mux ping interval, 0 = off", keepAliveSeconds, 0, Any),
        NUMBER("max-streams", "Traffic", "Streams per tunnel", "", maxStreamsPerTunnel, 1, Any),
        FLAG("allow-private", "Traffic", "Allow private destinations", "loopback, private and multicast addresses", allowPrivate),
        FLAG("udp", "Traffic", "UDP", "UDP-over-TCP streams", udpEnabled),
        NUMBER("udp-idle", "Traffic", "UDP idle (seconds)", "0 = never close", udpIdleSeconds, 0, Any),
        NUMBER("udp-max-streams", "Traffic", "UDP streams per tunnel", "", udpMaxStreamsPerTunnel, 1, Any),
        NUMBER("udp-max-datagram", "Traffic", "Largest datagram (bytes)", "", udpMaxDatagram, 512, 65000),

        NUMBER("threads", "Server", "Reactor threads", "0 = one per CPU core", threads, 0, 1024),
        FLAG("verbose", "Server", "Debug log", "", verbose),

        { "panel", Type::Text, "Web panel", "Listen address", "IP:PORT of this panel, empty = no panel",
          [](ServerConfig& c, const std::string& v, std::string& e) {
              if (v.empty()) {
                  c.panelPort = 0;
                  return true;
              }
              if (splitHostPort(v, c.panelAddress, c.panelPort) && c.panelPort != 0)
                  return true;
              e = "expected IP:PORT";
              return false;
          },
          [](const ServerConfig& c) { return Values { c.panelPort ? hostPort(c.panelAddress, c.panelPort) : "" }; } },
        TEXT("panel-tls-cert", "Web panel", "Certificate file", "HTTPS when certificate and key are given", panelTlsCert),
        TEXT("panel-tls-key", "Web panel", "Private key file", "", panelTlsKey),
        TEXT("panel-root", "Web panel", "UI directory", "empty = the panel directory next to the executable", panelRoot),
        TEXT("panel-admin", "Web panel", "Administrator name", "", panelAdmin),
        TEXT_OF(Type::Secret, "panel-password-hash", "", "", "", panelPasswordHash),     // no group: not on the settings page
    };
    return options;
}

const Option* find(const std::string& key)
{
    for (const Option& option : all()) {
        if (key == option.key)
            return &option;
    }
    return nullptr;
}

void clearList(const std::string& key, ServerConfig& config)
{
    if (key == "user")
        config.users.clear();
    else if (key == "response-header")
        config.responseHeaders.clear();
}

bool validate(const ServerConfig& config, std::string& error)
{
    if (config.tlsCertFile.empty() != config.tlsKeyFile.empty()) {
        error = "tls-cert and tls-key must be given together";
    } else if (config.panelTlsCert.empty() != config.panelTlsKey.empty()) {
        error = "panel-tls-cert and panel-tls-key must be given together";
    } else if (config.panelPort != 0 && config.panelAdmin.empty()) {
        error = "panel-admin must not be empty";
    } else if (config.panelPort != 0 && config.panelPort == config.listenPort) {
        error = "the panel and the tunnel listener need different ports";
    } else if (!config.radius.host.empty() && config.radius.secret.empty()) {
        error = "radius-server needs the shared secret (radius-secret, radius-secret-file or ARSPAND_RADIUS_SECRET)";
    } else if (!config.radius.host.empty() && !config.users.empty()) {
        error = "local users and radius-server cannot be used together: with RADIUS the RADIUS server decides";
    } else {
        return true;
    }
    return false;
}

bool readFile(const std::string& path, Entries& entries, std::string& error)
{
    std::ifstream file(path);
    if (!file) {
        if (access(path.c_str(), F_OK) != 0)
            return true;
        error = path + ": cannot be read";
        return false;
    }
    std::string line;
    for (int number = 1; std::getline(file, line); number++) {
        while (!line.empty() && line.back() == '\r')
            line.pop_back();
        const size_t start = line.find_first_not_of(" \t");
        if (start == std::string::npos || line[start] == '#')
            continue;
        const size_t equals = line.find('=', start);
        if (equals == std::string::npos) {
            error = path + ":" + std::to_string(number) + ": expected \"key = value\"";
            return false;
        }
        std::string key = line.substr(start, equals - start);
        key.erase(key.find_last_not_of(" \t") + 1);
        // exactly one blank after '=' belongs to the syntax: a password may start or end with blanks
        const size_t value = equals + 1 < line.size() && line[equals + 1] == ' ' ? equals + 2 : equals + 1;
        entries.emplace_back(key, line.substr(value));
    }
    return true;
}

bool applyEntries(const Entries& entries, ServerConfig& config, std::string& error)
{
    for (const auto& entry : entries) {
        const Option* option = find(entry.first);
        if (!option) {
            error = "unknown setting: " + entry.first;
            return false;
        }
        std::string why;
        if (!option->set(config, entry.second, why)) {
            error = entry.first + ": " + why;
            return false;
        }
    }
    return true;
}

std::string fileText(const ServerConfig& config)
{
    const ServerConfig defaults;
    std::string text = "# ArsPandServer settings (also edited by the web panel)\n";
    for (const Option& option : all()) {
        const Values values = option.get(config);
        // "tls" must be written when a certificate switches it on by itself
        const bool forced = std::strcmp(option.key, "tls") == 0 && !config.tlsCertFile.empty();
        if (values == option.get(defaults) && !forced)
            continue;
        for (const std::string& value : values)
            text += std::string(option.key) + " = " + value + "\n";
    }
    return text;
}

bool writeFile(const std::string& path, const std::string& text, std::string& error)
{
    const std::string temporary = path + ".tmp";
    unlink(temporary.c_str());
    const int fd = open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    bool ok = fd >= 0;
    if (ok) {
        ok = write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()) && fsync(fd) == 0;
        ok = close(fd) == 0 && ok;
    }
    if (ok && access(path.c_str(), F_OK) == 0) {
        const std::string backup = path + ".bak";
        unlink(backup.c_str());
        ok = link(path.c_str(), backup.c_str()) == 0;
    }
    ok = ok && rename(temporary.c_str(), path.c_str()) == 0;
    if (!ok) {
        error = path + ": " + std::strerror(errno);
        unlink(temporary.c_str());
    }
    return ok;
}

} // namespace ConfigOptions
