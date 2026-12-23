#include "Database.h"
#include "ServerApplication.h"
#include "ServerCommandLine.h"
#include "ServerConfig.h"

#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

// set across the restart that the panel asked for
const char* const RestartMarker = "ARSPAND_RESTARTED";

// The same program with the same arguments (the process id stays, so systemd sees nothing).
void restart(char** argv)
{
    execv("/proc/self/exe", argv);
    std::perror("cannot restart");
}

// The settings saved before the restart do not let the server start (a port that is taken, ...): back to the previous ones, once.
void restorePreviousSettings(Database& database, char** argv)
{
    if (!std::getenv(RestartMarker))
        return;
    unsetenv(RestartMarker);
    if (!database.restoreSettings())
        return;
    std::fprintf(stderr, "the new settings do not work: the previous ones were restored\n");
    restart(argv);
}

// the addresses of this machine, for "listening on 0.0.0.0"
std::vector<std::string> ownAddresses()
{
    std::vector<std::string> addresses;
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) != 0)
        return addresses;
    for (const ifaddrs* item = list; item; item = item->ifa_next) {
        if (!item->ifa_addr || item->ifa_addr->sa_family != AF_INET || (item->ifa_flags & IFF_LOOPBACK))
            continue;
        char text[INET_ADDRSTRLEN] = {};
        const auto* address = reinterpret_cast<const sockaddr_in*>(item->ifa_addr);
        if (inet_ntop(AF_INET, &address->sin_addr, text, sizeof(text)))
            addresses.push_back(text);
    }
    freeifaddrs(list);
    return addresses;
}

int printPanelInfo(Database& database, const ServerConfig& config)
{
    std::string user;
    std::string password;
    if (!database.account(user, password)) {
        std::fprintf(stderr, "no account in the database\n");
        return 1;
    }
    std::vector<std::string> hosts;
    if (config.panelAddress == "0.0.0.0" || config.panelAddress == "::")
        hosts = ownAddresses();
    else
        hosts = { config.panelAddress };
    if (hosts.empty())
        hosts = { "SERVER-ADDRESS" };

    for (const std::string& host : hosts) {
        const std::string name = host.find(':') == std::string::npos ? host : "[" + host + "]";
        std::printf("address:  %s://%s:%u%s\n", config.panelTls ? "https" : "http", name.c_str(), config.panelPort, config.panelPath.c_str());
    }
    std::printf("username: %s\npassword: %s\ndatabase: %s\n", user.c_str(), password.c_str(), database.path().c_str());
    return 0;
}

// --panel-reset and --panel-user / -password / -address / -port / -path
bool changePanel(Database& database, const ServerCommandLine::Arguments& arguments, ServerConfig config, std::string& error)
{
    std::string user;
    std::string password;
    database.account(user, password);
    if (arguments.panelReset) {
        const ServerConfig defaults;
        config.panelAddress = defaults.panelAddress;
        config.panelPort = defaults.panelPort;
        config.panelPath = defaults.panelPath;
        config.panelTls = false;
        user = DefaultServerConfig::PanelUser;
        password = DefaultServerConfig::PanelPassword;
    }
    for (const auto& setting : arguments.panelSettings) {
        if (setting.first == "panel-user") {
            user = setting.second;
        } else if (setting.first == "panel-password") {
            password = setting.second;
        } else {
            std::string why;
            if (!ConfigOptions::find(setting.first)->set(config, setting.second, why)) {
                error = "--" + setting.first + ": " + why;
                return false;
            }
        }
    }
    return database.saveSettings(ConfigOptions::entriesOf(config), error) && database.setAccount(user, password, error);
}

} // namespace

int main(int argc, char** argv)
{
    ServerConfig config;
    ServerCommandLine::Arguments arguments;

    switch (ServerCommandLine::parse(argc, argv, arguments, config)) {
    case CommandLineOutcome::ShowedHelp:
        return 0;
    case CommandLineOutcome::Invalid:
        return 2;
    case CommandLineOutcome::Run:
        break;
    }

    Database database;
    Database* panelDatabase = nullptr;
    if (!arguments.noPanel) {
        std::string error;
        if (!database.open(arguments.database, error) || !database.load(config, error)) {
            std::fprintf(stderr, "%s\n", error.c_str());
            return 1;
        }
        if (arguments.panelReset || !arguments.panelSettings.empty()) {
            if (!changePanel(database, arguments, config, error) || !database.load(config, error)) {
                std::fprintf(stderr, "%s\n", error.c_str());
                return 1;
            }
            database.forgetPreviousSettings();
            std::printf("saved. A running server has to be restarted for a new address, port or path.\n");
            printPanelInfo(database, config);
            return 0;
        }
        if (arguments.panelInfo)
            return printPanelInfo(database, config);
        if (arguments.verbose)
            config.verbose = true;
        panelDatabase = &database;
    }

    int code = 0;
    bool again = false;
    {
        ServerApplication application(config, panelDatabase);
        code = application.run([](Database* running) {
            unsetenv(RestartMarker);
            if (running)
                running->forgetPreviousSettings();
        });
        again = application.restartRequested();
    }
    if (code != 0 && panelDatabase) {
        restorePreviousSettings(database, argv);
    } else if (again) {
        setenv(RestartMarker, "1", 1);
        restart(argv);
        return 1;
    }
    return code;
}
