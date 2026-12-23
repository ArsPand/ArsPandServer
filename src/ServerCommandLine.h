#ifndef SERVERCOMMANDLINE_H
#define SERVERCOMMANDLINE_H

#include "CommandLineOutcome.h"
#include "ServerConfig.h"

#include <string>
#include <utility>
#include <vector>

namespace ServerCommandLine {

struct Arguments {
    std::string database;                   // --db, default: arspandserver.db next to the executable
    bool noPanel = false;                   // --no-panel: the configuration comes from the command line
    bool panelInfo = false;                 // --panel-info: print address, user and password of the panel
    bool panelReset = false;                // --panel-reset: the panel as on the first start
    bool verbose = false;
    // --panel-user / --panel-password / --panel-address / --panel-port / --panel-path: stored in the database
    std::vector<std::pair<std::string, std::string>> panelSettings;
};

// |config| is filled with --no-panel only.
CommandLineOutcome parse(int argc, char** argv, Arguments& arguments, ServerConfig& config);
void printUsage(const char* program);

} // namespace ServerCommandLine

#endif // SERVERCOMMANDLINE_H
