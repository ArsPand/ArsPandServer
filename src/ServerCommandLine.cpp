#include "ServerCommandLine.h"

#include "ConfigOptions.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <unistd.h>

namespace {

std::string executableDirectory()
{
    char path[4096];
    const ssize_t length = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (length <= 0)
        return ".";
    path[length] = 0;
    const std::string text = path;
    return text.substr(0, text.find_last_of('/'));
}

} // namespace

// The settings come from the defaults, then the settings file, then the command line (which wins).
CommandLineOutcome ServerCommandLine::parse(int argc, char** argv, ServerConfig& config)
{
    const auto fail = [](const std::string& message) {
        std::fprintf(stderr, "%s\n", message.c_str());
        return CommandLineOutcome::Invalid;
    };

    ConfigOptions::Entries commandLine;
    for (int i = 1; i < argc; i++) {
        const std::string option = argv[i];
        if (option == "-h" || option == "--help") {
            printUsage(argv[0]);
            return CommandLineOutcome::ShowedHelp;
        }
        // switches without a value
        if (option == "-v" || option == "--verbose") {
            commandLine.emplace_back("verbose", "true");
            continue;
        }
        if (option == "--tls" || option == "--udp" || option == "--allow-private" || option == "--radius-fail-open") {
            commandLine.emplace_back(option.substr(2), "true");
            continue;
        }
        if (option == "--udp-allow-private") {      // the old name
            commandLine.emplace_back("allow-private", "true");
            continue;
        }
        if (option == "--no-udp") {
            commandLine.emplace_back("udp", "false");
            continue;
        }
        if (option == "--panel" && (i + 1 >= argc || argv[i + 1][0] == '-')) {
            commandLine.emplace_back("panel", std::string(DefaultServerConfig::PanelAddress) + ":" + std::to_string(DefaultServerConfig::PanelPort));
            continue;
        }

        // all remaining options take one value
        if (i + 1 >= argc)
            return fail("missing value for " + option);
        const std::string value = argv[++i];

        if (option == "--config") {
            config.configFile = value;
        } else if (option == "--panel-password") {
            config.panelPassword = value;
        } else if (option == "--radius-secret-file") {
            std::ifstream file(value);
            std::string line;
            if (!file || !std::getline(file, line) || line.empty())
                return fail("cannot read the RADIUS secret from " + value);
            while (!line.empty() && line.back() == '\r')
                line.pop_back();
            commandLine.emplace_back("radius-secret", line);
        } else if (option.rfind("--", 0) == 0 && ConfigOptions::find(option.substr(2))) {
            commandLine.emplace_back(option.substr(2), value);
        } else {
            std::fprintf(stderr, "unknown option: %s\n", option.c_str());
            printUsage(argv[0]);
            return CommandLineOutcome::Invalid;
        }
    }

    if (config.configFile.empty())
        config.configFile = executableDirectory() + "/arspandserver.conf";

    std::string error;
    ConfigOptions::Entries file;
    if (!ConfigOptions::readFile(config.configFile, file, error) || !ConfigOptions::applyEntries(file, config, error))
        return fail(error);

    for (const auto& entry : commandLine) {
        // a list on the command line replaces the list of the file
        if (config.lockedKeys.insert(entry.first).second)
            ConfigOptions::clearList(entry.first, config);
    }
    if (!ConfigOptions::applyEntries(commandLine, config, error))
        return fail("--" + error);

    if (config.radius.secret.empty()) {
        if (const char* fromEnvironment = std::getenv("ARSPAND_RADIUS_SECRET"))
            config.radius.secret = fromEnvironment;
    }
    if (config.panelPassword.empty()) {
        if (const char* fromEnvironment = std::getenv("ARSPAND_PANEL_PASSWORD"))
            config.panelPassword = fromEnvironment;
    }
    if (!ConfigOptions::validate(config, error))
        return fail(error);

    return CommandLineOutcome::Run;
}

void ServerCommandLine::printUsage(const char* program)
{
    std::fprintf(stderr,
        "usage: %s [options]\n"
        "\n"
        "Accepts tunnels from ArsPandCore: handshake (any), authentication (user name + password), then mux streams\n"
        "that carry SOCKS5 requests, which it performs.\n"
        "\n"
        "options (defaults come from DefaultServerConfig.h):\n"
        "  --config FILE             settings file, \"key = value\" lines with the names of these options\n"
        "                            (default: arspandserver.conf next to the executable; the command line wins)\n"
        "  --panel [IP:PORT]         web panel (default 127.0.0.1:8090 when no address is given)\n"
        "  --panel-password P        password of the panel (prefer ARSPAND_PANEL_PASSWORD); --panel-admin NAME (admin)\n"
        "  --panel-tls-cert FILE     serve the panel with HTTPS; with --panel-tls-key FILE\n"
        "  --panel-root DIR          the UI files of the panel (default: panel/ next to the executable)\n"
        "  --listen IP:PORT          tunnel listener (default %s:%u)\n"
        "  --tls                     accept TLS (HTTPS) on the listener\n"
        "  --tls-cert FILE           certificate chain (PEM); with --tls-key. If both are omitted a\n"
        "  --tls-key FILE            self-signed certificate is generated at start-up\n"
        "  --tls-name NAME           common name of the generated certificate (default %s)\n"
        "  --radius-server HOST[:PORT]   authenticate and account through this RADIUS server (auth port %u). The\n"
        "                            server asks once per device session, not once per tunnel. Without it the\n"
        "                            local accounts (--user) are used\n"
        "  --radius-secret S         shared secret (visible in the process list: prefer --radius-secret-file FILE,\n"
        "                            or the environment variable ARSPAND_RADIUS_SECRET)\n"
        "  --radius-acct-port N      accounting port (default 1813)\n"
        "  --radius-coa-port N       UDP port for Disconnect / CoA requests from the RADIUS server, 0 = off (default 3799)\n"
        "  --nas-identifier NAME     NAS-Identifier (default ArsPandServer);  --nas-ip IP  NAS-IP-Address\n"
        "  --radius-timeout MS       wait per attempt (default 2000);  --radius-retries N  attempts per request (default 2)\n"
        "  --radius-connections N    UDP sockets to the RADIUS server (default 1)\n"
        "  --acct-interim SEC        Interim-Update period when the Access-Accept has no Acct-Interim-Interval (default 300, 0 = none)\n"
        "  --radius-fail-open        accept logins while the RADIUS server does not answer (default: refuse them)\n"
        "  --user NAME:PASS          an account that may open a tunnel (repeatable); without it ANY user name and\n"
        "                            password is accepted (until RADIUS authentication is added)\n"
        "  --ws-key KEY              only accept handshakes with this Sec-WebSocket-Key (default: any handshake)\n"
        "  --ws-accept VALUE         fixed Sec-WebSocket-Accept of the 101 response (default: computed from the request's key)\n"
        "  --response-header LINE    extra header of the 101 response, e.g. \"Connection: Upgrade\" (repeatable)\n"
        "  --keepalive SEC           mux ping interval, 0 = off (default %u)\n"
        "  --handshake-timeout SEC   time allowed for handshake + authentication (default %u)\n"
        "  --session-linger SEC      a device session without tunnels is kept SEC seconds (default %u)\n"
        "  --reject-cache SEC        a refused user/password is not asked again for SEC seconds (default %u)\n"
        "  --max-auth-per-minute N   questions to the authenticator per user name per minute, 0 = no limit (default %u)\n"
        "  --max-streams N           concurrent streams per tunnel (default %zu)\n"
        "  --allow-private           allow TCP and UDP to loopback/private/link-local/multicast addresses\n"
                                  "                            (default: refused, except the local DNS 127.0.0.1:53 / [::1]:53)\n"
        "  --no-udp                  refuse UDP-over-TCP streams (default: accepted)\n"
        "  --udp-idle SEC            close a UDP stream after SEC without datagrams, 0 = never (default %u)\n"
        "  --udp-max-streams N       concurrent UDP streams per tunnel (default %zu)\n"
        "  --udp-max-datagram BYTES  largest relayed datagram (default %zu)\n"
        
        "  --threads N               reactor threads, 0 = one per CPU core (default %d)\n"
        "  -v, --verbose             debug logging\n"
        "  -h, --help                this text\n",
        program,
        DefaultServerConfig::ListenAddress, DefaultServerConfig::ListenPort,
        DefaultServerConfig::TlsCommonName,
        1812u,
        DefaultServerConfig::KeepAliveSeconds, DefaultServerConfig::HandshakeTimeoutSeconds,
        DefaultServerConfig::SessionLingerSeconds, DefaultServerConfig::RejectCacheSeconds, DefaultServerConfig::MaxAuthPerUserPerMinute,
        DefaultServerConfig::MaxStreamsPerTunnel,
        DefaultServerConfig::UdpIdleSeconds, DefaultServerConfig::UdpMaxStreamsPerTunnel, DefaultServerConfig::UdpMaxDatagram,
        DefaultServerConfig::Threads);
}
