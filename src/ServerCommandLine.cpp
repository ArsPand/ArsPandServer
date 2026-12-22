#include "ServerCommandLine.h"

#include "parseUnsigned.h"
#include "splitHostPort.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

CommandLineOutcome ServerCommandLine::parse(int argc, char** argv, ServerConfig& config)
{
    for (int i = 1; i < argc; i++) {
        const std::string option = argv[i];

        if (option == "-h" || option == "--help") {
            printUsage(argv[0]);
            return CommandLineOutcome::ShowedHelp;
        }

        if (option == "-v" || option == "--verbose") {
            config.verbose = true;
            continue;
        }

        if (option == "--radius-fail-open") {
            config.radius.failOpen = true;
            continue;
        }
        if (option == "--no-udp") {
            config.udpEnabled = false;
            continue;
        }

        if (option == "--udp") {
            config.udpEnabled = true;
            continue;
        }

        if (option == "--allow-private" || option == "--udp-allow-private") {      // the second is the old name
            config.allowPrivate = true;
            continue;
        }

        if (option == "--tls") {
            config.useTls = true;
            continue;
        }

        // all remaining options take one value
        if (i + 1 >= argc) {
            std::fprintf(stderr, "missing value for %s\n", option.c_str());
            return CommandLineOutcome::Invalid;
        }
        const char* value = argv[++i];
        uint64_t number = 0;

        if (option == "--listen") {
            if (!splitHostPort(value, config.listenAddress, config.listenPort)) {
                std::fprintf(stderr, "invalid --listen value: %s\n", value);
                return CommandLineOutcome::Invalid;
            }
        } else if (option == "--tls-cert") {
            config.useTls = true;
            config.tlsCertFile = value;
        } else if (option == "--tls-key") {
            config.useTls = true;
            config.tlsKeyFile = value;
        } else if (option == "--tls-name") {
            config.tlsCommonName = value;
        } else if (option == "--user") {
            const std::string pair = value;
            const size_t colon = pair.find(':');
            if (colon == std::string::npos || colon == 0 || colon > 255 || pair.size() - colon - 1 > 255) {
                std::fprintf(stderr, "invalid --user value (NAME:PASSWORD, at most 255 bytes each): %s\n", value);
                return CommandLineOutcome::Invalid;
            }
            config.users.emplace_back(pair.substr(0, colon), pair.substr(colon + 1));
        } else if (option == "--radius-server") {
            std::string host;
            uint16_t port = config.radius.authPort;
            const std::string text = value;
            if (text.find(':') == std::string::npos) {
                host = text;                        // HOST: the default port
            } else if (!splitHostPort(text, host, port) || port == 0) {
                host.clear();
            }
            if (host.empty()) {
                std::fprintf(stderr, "invalid --radius-server value (HOST or HOST:PORT): %s\n", value);
                return CommandLineOutcome::Invalid;
            }
            config.radius.host = host;
            config.radius.authPort = port;
        } else if (option == "--radius-secret") {
            config.radius.secret = value;
        } else if (option == "--radius-secret-file") {
            std::ifstream file(value);
            std::string line;
            if (!file || !std::getline(file, line) || line.empty()) {
                std::fprintf(stderr, "cannot read the RADIUS secret from %s\n", value);
                return CommandLineOutcome::Invalid;
            }
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n'))
                line.pop_back();
            config.radius.secret = line;
        } else if (option == "--nas-identifier") {
            config.radius.nasIdentifier = value;
        } else if (option == "--nas-ip") {
            config.radius.nasIp = value;
        } else if (option == "--radius-acct-port" || option == "--radius-coa-port" || option == "--radius-timeout" || option == "--radius-retries"
                   || option == "--radius-connections" || option == "--acct-interim") {
            if (!parseUnsigned(value, number) || (option != "--radius-timeout" && option != "--acct-interim" && number > 65535)) {
                std::fprintf(stderr, "invalid value for %s: %s\n", option.c_str(), value);
                return CommandLineOutcome::Invalid;
            }
            if (option == "--radius-acct-port")
                config.radius.acctPort = static_cast<uint16_t>(number);
            else if (option == "--radius-coa-port")
                config.radius.coaPort = static_cast<uint16_t>(number);
            else if (option == "--radius-timeout")
                config.radius.timeoutMs = static_cast<uint32_t>(number);
            else if (option == "--radius-retries")
                config.radius.retries = static_cast<uint32_t>(number);
            else if (option == "--radius-connections")
                config.radius.connections = static_cast<uint32_t>(number);
            else
                config.radius.defaultInterimSeconds = static_cast<uint32_t>(number);
        } else if (option == "--ws-key") {
            config.webSocketKey = value;
        } else if (option == "--ws-accept") {
            config.webSocketAccept = value;
        } else if (option == "--response-header") {
            config.responseHeaders.emplace_back(value);
        } else if (option == "--keepalive" || option == "--handshake-timeout" || option == "--max-streams" || option == "--threads"
                   || option == "--session-linger" || option == "--reject-cache" || option == "--max-auth-per-minute" || option == "--udp-idle" || option == "--udp-max-streams" || option == "--udp-max-datagram") {
            if (!parseUnsigned(value, number)) {
                std::fprintf(stderr, "invalid value for %s: %s\n", option.c_str(), value);
                return CommandLineOutcome::Invalid;
            }
            if (option == "--keepalive")
                config.keepAliveSeconds = static_cast<uint32_t>(number);
            else if (option == "--handshake-timeout")
                config.handshakeTimeoutSeconds = static_cast<uint32_t>(number);
            else if (option == "--session-linger")
                config.sessionLingerSeconds = static_cast<uint32_t>(number);
            else if (option == "--reject-cache")
                config.rejectCacheSeconds = static_cast<uint32_t>(number);
            else if (option == "--max-auth-per-minute")
                config.maxAuthPerUserPerMinute = static_cast<uint32_t>(number);
            else if (option == "--udp-idle")
                config.udpIdleSeconds = static_cast<uint32_t>(number);
            else if (option == "--udp-max-streams")
                config.udpMaxStreamsPerTunnel = static_cast<size_t>(number);
            else if (option == "--udp-max-datagram") {
                if (number < 512 || number > 65000) {
                    std::fprintf(stderr, "--udp-max-datagram must be between 512 and 65000\n");
                    return CommandLineOutcome::Invalid;
                }
                config.udpMaxDatagram = static_cast<size_t>(number);
            } else if (option == "--max-streams")
                config.maxStreamsPerTunnel = static_cast<size_t>(number);
            else
                config.threads = static_cast<int>(number);
        } else {
            std::fprintf(stderr, "unknown option: %s\n", option.c_str());
            printUsage(argv[0]);
            return CommandLineOutcome::Invalid;
        }
    }

    if (config.radius.secret.empty()) {
        if (const char* fromEnvironment = std::getenv("ARSPAND_RADIUS_SECRET"))
            config.radius.secret = fromEnvironment;
    }
    if (!config.radius.host.empty()) {
        if (config.radius.secret.empty()) {
            std::fprintf(stderr, "--radius-server needs the shared secret: --radius-secret, --radius-secret-file or ARSPAND_RADIUS_SECRET\n");
            return CommandLineOutcome::Invalid;
        }
        if (!config.users.empty()) {
            std::fprintf(stderr, "--user and --radius-server cannot be used together: with RADIUS the RADIUS server decides\n");
            return CommandLineOutcome::Invalid;
        }
    }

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
