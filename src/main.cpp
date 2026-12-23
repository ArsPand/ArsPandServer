#include "ServerApplication.h"
#include "ServerCommandLine.h"
#include "ServerConfig.h"

#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

namespace {

// set across the restart that the panel asked for
const char* const RestartMarker = "ARSPAND_RESTARTED";

// The same program with the same arguments (the process id stays, so systemd sees nothing).
void restart(char** argv)
{
    execv("/proc/self/exe", argv);
    std::perror("cannot restart");
}

// The settings saved before the restart do not work (a port that is taken, ...): go back to the previous file, once.
void restorePreviousSettings(const std::string& configFile, char** argv)
{
    if (!std::getenv(RestartMarker))
        return;
    unsetenv(RestartMarker);
    const std::string backup = configFile + ".bak";
    if (access(backup.c_str(), R_OK) != 0 || rename(backup.c_str(), configFile.c_str()) != 0)
        return;
    std::fprintf(stderr, "the new settings do not work: the previous settings file was restored\n");
    restart(argv);
}

} // namespace

int main(int argc, char** argv)
{
    ServerConfig config;

    switch (ServerCommandLine::parse(argc, argv, config)) {
    case CommandLineOutcome::ShowedHelp:
        return 0;
    case CommandLineOutcome::Invalid:
        restorePreviousSettings(config.configFile, argv);
        return 2;
    case CommandLineOutcome::Run:
        break;
    }

    int code = 0;
    bool again = false;
    {
        ServerApplication application(config);
        code = application.run([] { unsetenv(RestartMarker); });
        again = application.restartRequested();
    }
    if (code != 0) {
        restorePreviousSettings(config.configFile, argv);
    } else if (again) {
        setenv(RestartMarker, "1", 1);
        restart(argv);
        return 1;
    }
    return code;
}
