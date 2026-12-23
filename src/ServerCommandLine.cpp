#include "ServerCommandLine.h"

#include "ConfigOptions.h"
#include "HandshakeResponse.h"
#include "splitHostPort.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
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

bool readFirstLine(const std::string& path, std::string& line)
{
    std::ifstream file(path);
    if (!file || !std::getline(file, line))
        return false;
    while (!line.empty() && line.back() == '\r')
        line.pop_back();
    return !line.empty();
}

} // namespace

namespace ServerCommandLine {

CommandLineOutcome parse(int argc, char** argv, Arguments& arguments, ServerConfig& config)
{
    const auto fail = [](const std::string& message) {
        std::fprintf(stderr, "%s\n", message.c_str());
        return CommandLineOutcome::Invalid;
    };

    ConfigOptions::Entries settings;            // of --no-panel
    TunnelConfig tunnel;
    std::string tunnelOption;                   // an option that only --no-panel has, for the error message

    for (int i = 1; i < argc; i++) {
        const std::string option = argv[i];
        if (option == "-h" || option == "--help") {
            printUsage(argv[0]);
            return CommandLineOutcome::ShowedHelp;
        }
        if (option == "--version") {
            std::printf("ArsPandServer %s\n", ARSPANDSERVER_VERSION);
            return CommandLineOutcome::ShowedHelp;
        }
        // switches without a value
        if (option == "-v" || option == "--verbose") {
            arguments.verbose = true;
            continue;
        }
        if (option == "--no-panel") {
            arguments.noPanel = true;
            continue;
        }
        if (option == "--panel-info") {
            arguments.panelInfo = true;
            continue;
        }
        if (option == "--panel-reset") {
            arguments.panelReset = true;
            continue;
        }
        if (option == "--tls") {
            tunnel.tls = true;
            tunnelOption = option;
            continue;
        }
        if (option == "--udp" || option == "--allow-private" || option == "--radius-fail-open" || option == "--no-udp") {
            settings.emplace_back(option == "--no-udp" ? "udp" : option.substr(2), option == "--no-udp" ? "false" : "true");
            tunnelOption = option;
            continue;
        }

        // all remaining options take one value
        if (i + 1 >= argc)
            return fail("missing value for " + option);
        const std::string value = argv[++i];

        if (option == "--db") {
            arguments.database = value;
        } else if (option == "--panel-user" || option == "--panel-password" || option == "--panel-address" || option == "--panel-port"
                   || option == "--panel-path") {
            arguments.panelSettings.emplace_back(option.substr(2), value);
        } else {
            tunnelOption = option;
            if (option == "--listen") {
                if (!splitHostPort(value, tunnel.address, tunnel.port))
                    return fail("--listen: expected IP:PORT");
            } else if (option == "--tls-cert") {
                tunnel.certFile = value;
                tunnel.tls = true;
            } else if (option == "--tls-key") {
                tunnel.keyFile = value;
                tunnel.tls = true;
            } else if (option == "--response") {
                std::string why;
                if (!HandshakeResponse::fromText(value, tunnel.response, why))
                    return fail("--response: " + why);
            } else if (option == "--response-file") {
                std::ifstream file(value, std::ios::binary);
                std::ostringstream bytes;
                if (!file || !(bytes << file.rdbuf()))
                    return fail("cannot read " + value);
                tunnel.response = bytes.str();
            } else if (option == "--user") {
                const size_t colon = value.find(':');
                const std::string name = value.substr(0, colon);
                const std::string password = colon == std::string::npos ? std::string() : value.substr(colon + 1);
                std::string why;
                if (!ConfigOptions::validateUser(name, password, why))
                    return fail("--user NAME:PASSWORD: " + why);
                config.users.push_back({ name, password, true });
            } else if (option == "--radius-server") {
                settings.emplace_back("radius-server", value);
                settings.emplace_back("radius-enabled", "true");
            } else if (option == "--radius-secret-file") {
                std::string secret;
                if (!readFirstLine(value, secret))
                    return fail("cannot read the RADIUS secret from " + value);
                settings.emplace_back("radius-secret", secret);
            } else {
                const ConfigOptions::Option* known = option.rfind("--", 0) == 0 ? ConfigOptions::find(option.substr(2)) : nullptr;
                if (!known || std::string(known->page) == "panel") {
                    std::fprintf(stderr, "unknown option: %s\n", option.c_str());
                    printUsage(argv[0]);
                    return CommandLineOutcome::Invalid;
                }
                settings.emplace_back(option.substr(2), value);
            }
        }
    }

    if (arguments.database.empty())
        arguments.database = executableDirectory() + "/arspandserver.db";

    if (!arguments.noPanel) {
        if (!tunnelOption.empty() || !config.users.empty())
            return fail(tunnelOption + (tunnelOption.empty() ? "--user" : "")
                        + ": with the web panel the server is configured in the panel. Use --no-panel to configure it on the command line.");
        return CommandLineOutcome::Run;
    }
    if (!arguments.panelSettings.empty() || arguments.panelInfo || arguments.panelReset)
        return fail("--no-panel cannot be used with the --panel-... options");

    std::string error;
    if (!ConfigOptions::applyEntries(settings, config, error))
        return fail("--" + error);
    if (config.radius.secret.empty()) {
        if (const char* fromEnvironment = std::getenv("ARSPAND_RADIUS_SECRET"))
            config.radius.secret = fromEnvironment;
    }
    if (arguments.verbose)
        config.verbose = true;
    config.tunnels = { tunnel };
    if (!ConfigOptions::validate(config, error) || !ConfigOptions::validateTunnel(config, tunnel, error))
        return fail(error);
    return CommandLineOutcome::Run;
}

void printUsage(const char* program)
{
    std::fprintf(stderr,
        "ArsPandServer %s\n"
        "usage: %s [--db FILE] [-v]                 run with the web panel (everything is configured there)\n"
        "       %s --no-panel [options]             run without the panel, configured by these options\n"
        "\n"
        "web panel (default http://SERVER:%u/ , first account %s / %s):\n"
        "  --db FILE                 database with all settings (default: arspandserver.db next to the executable)\n"
        "  --panel-info              print the address, user name and password of the panel, then exit\n"
        "  --panel-reset             panel back to the first start (port %u, path /, no HTTPS, %s / %s), then exit\n"
        "  --panel-user NAME, --panel-password P, --panel-address IP, --panel-port N, --panel-path /PATH/\n"
        "                            change these, then exit (restart a running server for address, port and path)\n"
        "  --version, -h, --help, -v (debug log)\n"
        "\n"
        "options of --no-panel:\n"
        "  --listen IP:PORT          the tunnel listener (default %s:%u)\n"
        "  --tls                     accept TLS on it;  --tls-cert FILE --tls-key FILE (without them: self-signed)\n"
        "  --tls-name NAME           name of the self-signed certificate (default %s)\n"
        "  --response TEXT           the answer to the handshake: [crlf], \\xHH, [ws-accept], [random=a,b]\n"
        "  --response-file FILE      the same from a file, byte for byte\n"
        "  --user NAME:PASS          an account (repeatable). Without any account and without RADIUS every login is refused\n"
        "  --radius-server HOST      use RADIUS;  --radius-secret S | --radius-secret-file FILE | ARSPAND_RADIUS_SECRET\n"
        "  --radius-auth-port N (1812)  --radius-acct-port N (1813)  --radius-coa-port N (3799, 0 = off)\n"
        "  --nas-identifier NAME  --nas-ip IP  --radius-timeout MS  --radius-retries N  --acct-interim SEC  --radius-fail-open\n"
        "  --handshake-timeout SEC  --session-linger SEC  --reject-cache SEC  --max-auth-per-minute N\n"
        "  --keepalive SEC  --max-streams N  --allow-private  --no-udp  --udp-idle SEC  --udp-max-streams N\n"
        "  --udp-max-datagram BYTES  --threads N\n",
        ARSPANDSERVER_VERSION, program, program,
        DefaultServerConfig::PanelPort, DefaultServerConfig::PanelUser, DefaultServerConfig::PanelPassword,
        DefaultServerConfig::PanelPort, DefaultServerConfig::PanelUser, DefaultServerConfig::PanelPassword,
        DefaultServerConfig::ListenAddress, DefaultServerConfig::ListenPort, DefaultServerConfig::TlsCommonName);
}

} // namespace ServerCommandLine
