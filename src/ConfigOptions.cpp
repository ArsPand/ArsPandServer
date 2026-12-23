#include "ConfigOptions.h"

#include "parseUnsigned.h"

namespace {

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

#define FLAG(key, page, group, label, help, field) \
    { key, Type::Flag, page, group, label, help, \
      [](ServerConfig& c, const std::string& v, std::string& e) { return flagValue(v, c.field, e); }, \
      [](const ServerConfig& c) { return std::string(c.field ? "true" : "false"); } }
#define NUMBER(key, page, group, label, help, field, min, max) \
    { key, Type::Number, page, group, label, help, \
      [](ServerConfig& c, const std::string& v, std::string& e) { return numberValue(v, c.field, min, max, e); }, \
      [](const ServerConfig& c) { return std::to_string(c.field); } }
#define TEXT_OF(type, key, page, group, label, help, field) \
    { key, type, page, group, label, help, \
      [](ServerConfig& c, const std::string& v, std::string&) { c.field = v; return true; }, \
      [](const ServerConfig& c) { return std::string(c.field); } }
#define TEXT(key, page, group, label, help, field) TEXT_OF(Type::Text, key, page, group, label, help, field)

const uint64_t Any = 0xffffffffull;

bool samePlace(const std::string& a, uint16_t portA, const std::string& b, uint16_t portB)
{
    const auto everywhere = [](const std::string& address) { return address == "0.0.0.0" || address == "::" || address == "*" || address.empty(); };
    return portA == portB && (a == b || everywhere(a) || everywhere(b));
}

} // namespace

namespace ConfigOptions {

const std::vector<Option>& all()
{
    static const std::vector<Option> options = {
        NUMBER("handshake-timeout", "settings", "Sessions", "Handshake timeout (seconds)", "time for the handshake and the login", handshakeTimeoutSeconds, 1, 3600),
        NUMBER("session-linger", "settings", "Sessions", "Session linger (seconds)", "a device whose tunnels closed stays online this long", sessionLingerSeconds, 0, Any),
        NUMBER("reject-cache", "settings", "Sessions", "Refusal cache (seconds)", "a refused password is not asked again", rejectCacheSeconds, 0, Any),
        NUMBER("max-auth-per-minute", "settings", "Sessions", "Logins per user per minute", "0 = no limit", maxAuthPerUserPerMinute, 0, Any),

        NUMBER("keepalive", "settings", "Traffic", "Keepalive (seconds)", "mux ping interval, 0 = off", keepAliveSeconds, 0, Any),
        NUMBER("max-streams", "settings", "Traffic", "Connections per tunnel", "", maxStreamsPerTunnel, 1, Any),
        FLAG("allow-private", "settings", "Traffic", "Allow private destinations", "loopback, private and multicast addresses of the server's network", allowPrivate),
        FLAG("udp", "settings", "UDP", "UDP", "carry UDP (games, calls) over the tunnels", udpEnabled),
        NUMBER("udp-idle", "settings", "UDP", "Idle time (seconds)", "0 = never close", udpIdleSeconds, 0, Any),
        NUMBER("udp-max-streams", "settings", "UDP", "UDP streams per tunnel", "", udpMaxStreamsPerTunnel, 1, Any),
        NUMBER("udp-max-datagram", "settings", "UDP", "Largest datagram (bytes)", "", udpMaxDatagram, 512, 65000),

        NUMBER("threads", "settings", "Server", "Threads", "0 = one per CPU core", threads, 0, 1024),
        TEXT("tls-name", "settings", "Server", "Name of self-signed certificates", "for tunnels with TLS and no certificate files", tlsCommonName),
        FLAG("verbose", "settings", "Server", "Debug log", "", verbose),

        FLAG("radius-enabled", "radius", "Server", "Use RADIUS", "off: the accounts of the Users page", radius.enabled),
        TEXT("radius-server", "radius", "Server", "Server address", "name or IP of the RADIUS server", radius.host),
        TEXT_OF(Type::Secret, "radius-secret", "radius", "Server", "Shared secret", "", radius.secret),
        NUMBER("radius-auth-port", "radius", "Ports", "Authentication port", "of the RADIUS server", radius.authPort, 1, 65535),
        NUMBER("radius-acct-port", "radius", "Ports", "Accounting port", "of the RADIUS server", radius.acctPort, 1, 65535),
        NUMBER("radius-coa-port", "radius", "Ports", "Disconnect / CoA port", "UDP port that THIS server listens on, 0 = off", radius.coaPort, 0, 65535),
        TEXT("nas-identifier", "radius", "Identity", "NAS-Identifier", "", radius.nasIdentifier),
        TEXT("nas-ip", "radius", "Identity", "NAS-IP-Address", "empty = not sent", radius.nasIp),
        NUMBER("radius-timeout", "radius", "Behaviour", "Timeout (ms)", "wait per attempt", radius.timeoutMs, 100, 60000),
        NUMBER("radius-retries", "radius", "Behaviour", "Attempts", "per request", radius.retries, 1, 20),
        NUMBER("acct-interim", "radius", "Behaviour", "Interim update (seconds)", "when RADIUS sends no interval, 0 = no updates", radius.defaultInterimSeconds, 0, Any),
        FLAG("radius-fail-open", "radius", "Behaviour", "Fail open", "DANGEROUS: accept every login while RADIUS does not answer", radius.failOpen),

        TEXT("panel-address", "panel", "Address", "Listen address", "0.0.0.0 = from everywhere, 127.0.0.1 = only from the server", panelAddress),
        NUMBER("panel-port", "panel", "Address", "Port", "", panelPort, 1, 65535),
        { "panel-path", Type::Text, "panel", "Address", "Access path", "the panel answers only below this path, e.g. /secret/",
          [](ServerConfig& c, const std::string& v, std::string& e) { return normalizePath(v, c.panelPath, e); },
          [](const ServerConfig& c) { return c.panelPath; } },
        FLAG("panel-tls", "panel", "HTTPS", "HTTPS", "serve the panel encrypted", panelTls),
        TEXT("panel-tls-cert", "panel", "HTTPS", "Certificate file", "PEM", panelTlsCert),
        TEXT("panel-tls-key", "panel", "HTTPS", "Private key file", "PEM", panelTlsKey),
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

bool normalizePath(const std::string& text, std::string& path, std::string& error)
{
    std::string clean = "/";
    for (const char c : text) {
        const bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '/';
        if (!allowed) {
            error = "only letters, digits, - _ and / are allowed in the path";
            return false;
        }
        if (c != '/' || clean.back() != '/')
            clean += c;
    }
    if (clean.back() != '/')
        clean += '/';
    for (const char* taken : { "/auth/", "/resource/" }) {       // RizWEB keeps these for itself
        if (clean.rfind(taken, 0) == 0) {
            error = std::string("the path cannot start with ") + taken;
            return false;
        }
    }
    if (clean.size() > 200) {
        error = "the path is too long";
        return false;
    }
    path = clean;
    return true;
}

bool validateUser(const std::string& name, const std::string& password, std::string& error)
{
    if (name.empty() || name.size() > 255 || password.empty() || password.size() > 255) {
        error = "user name and password need 1 to 255 characters";
        return false;
    }
    return true;
}

bool validateTunnel(const ServerConfig& config, const TunnelConfig& tunnel, std::string& error)
{
    if (tunnel.name.empty() || tunnel.name.size() > 64) {
        error = "the name needs 1 to 64 characters";
    } else if (tunnel.address.empty()) {
        error = "the listen address is missing";
    } else if (tunnel.port == 0) {
        error = "the port must be 1 to 65535";
    } else if (tunnel.certFile.empty() != tunnel.keyFile.empty()) {
        error = "certificate and private key must be given together";
    } else if (tunnel.response.empty() || tunnel.response.size() > DefaultServerConfig::MaxHandshakeResponseBytes) {
        error = "the handshake answer needs 1 to " + std::to_string(DefaultServerConfig::MaxHandshakeResponseBytes) + " bytes";
    } else {
        if (!tunnel.enabled)
            return true;
        for (const TunnelConfig& other : config.tunnels) {
            if (other.enabled && other.id != tunnel.id && samePlace(other.address, other.port, tunnel.address, tunnel.port)) {
                error = "port " + std::to_string(tunnel.port) + " is used by the tunnel \"" + other.name + "\"";
                return false;
            }
        }
        return true;
    }
    return false;
}

bool validate(const ServerConfig& config, std::string& error)
{
    if (config.radius.enabled && (config.radius.host.empty() || config.radius.secret.empty())) {
        error = "RADIUS needs the server address and the shared secret";
    } else if (config.panelTlsCert.empty() != config.panelTlsKey.empty()) {
        error = "certificate and private key of the panel must be given together";
    } else if (config.panelTls && config.panelTlsCert.empty()) {
        error = "HTTPS needs a certificate and a private key (there is a button that makes them)";
    } else {
        return true;
    }
    return false;
}

bool applyEntries(const Entries& entries, ServerConfig& config, std::string& error)
{
    for (const auto& entry : entries) {
        const Option* option = find(entry.first);
        if (!option)
            continue;                   // a setting of another version
        std::string why;
        if (!option->set(config, entry.second, why)) {
            error = entry.first + ": " + why;
            return false;
        }
    }
    return true;
}

Entries entriesOf(const ServerConfig& config)
{
    const ServerConfig defaults;
    Entries entries;
    for (const Option& option : all()) {
        if (option.get(config) != option.get(defaults))
            entries.emplace_back(option.key, option.get(config));
    }
    return entries;
}

} // namespace ConfigOptions
