#ifndef CONFIGOPTIONS_H
#define CONFIGOPTIONS_H

#include "ServerConfig.h"

#include <string>
#include <utility>
#include <vector>

// Every single-valued setting of ArsPandServer, described once. The database, the pages of the web panel and the command line
// of --no-panel all go through this table, so they accept the same values and report the same errors. (The tunnels and the
// users are lists with their own pages and tables.)
namespace ConfigOptions {

enum class Type { Flag, Number, Text, Secret };

struct Option {
    const char* key;
    Type type;
    const char* page;                   // page of the panel: "settings", "radius" or "panel"
    const char* group;                  // box on that page
    const char* label;
    const char* help;
    // sets the value; false = invalid, |error| says why
    bool (*set)(ServerConfig&, const std::string& value, std::string& error);
    // the current value, as set() reads it
    std::string (*get)(const ServerConfig&);
};

const std::vector<Option>& all();
const Option* find(const std::string& key);

// checks that need more than one setting, the tunnels included
bool validate(const ServerConfig& config, std::string& error);
// one tunnel on its own, and against the others and the panel
bool validateTunnel(const ServerConfig& config, const TunnelConfig& tunnel, std::string& error);
bool validateUser(const std::string& name, const std::string& password, std::string& error);

// "/", "/secret" ... of what the user typed; false = characters that do not belong in a path
bool normalizePath(const std::string& text, std::string& path, std::string& error);

using Entries = std::vector<std::pair<std::string, std::string>>;

bool applyEntries(const Entries& entries, ServerConfig& config, std::string& error);
// The settings of |config| that differ from the defaults.
Entries entriesOf(const ServerConfig& config);

} // namespace ConfigOptions

#endif // CONFIGOPTIONS_H
