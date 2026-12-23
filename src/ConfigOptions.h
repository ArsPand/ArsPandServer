#ifndef CONFIGOPTIONS_H
#define CONFIGOPTIONS_H

#include "ServerConfig.h"

#include <string>
#include <utility>
#include <vector>

// Every setting of ArsPandServer, described once. The command line ("--key value"), the settings file ("key = value") and the
// settings page of the web panel all go through this table, so they accept the same values and report the same errors.
namespace ConfigOptions {

enum class Type { Flag, Number, Text, Secret, List };

struct Option {
    const char* key;
    Type type;
    const char* group;                  // section of the settings page
    const char* label;
    const char* help;
    // sets one value (a List option: appends it); false = invalid, |error| says why
    bool (*set)(ServerConfig&, const std::string& value, std::string& error);
    // the current values, as set() reads them (a List option has any number of them, the others one)
    std::vector<std::string> (*get)(const ServerConfig&);
};

// in the order in which they are written to the file
const std::vector<Option>& all();
const Option* find(const std::string& key);
void clearList(const std::string& key, ServerConfig& config);

// checks that need more than one setting
bool validate(const ServerConfig& config, std::string& error);

using Entries = std::vector<std::pair<std::string, std::string>>;

// Settings file: one "key = value" per line, '#' starts a comment line. A missing file is not an error (no entries).
bool readFile(const std::string& path, Entries& entries, std::string& error);
bool applyEntries(const Entries& entries, ServerConfig& config, std::string& error);
// The settings of |config| that differ from the defaults.
std::string fileText(const ServerConfig& config);
// Atomic (temporary file, then rename), readable by the owner only; the previous file stays as <path>.bak.
bool writeFile(const std::string& path, const std::string& text, std::string& error);

} // namespace ConfigOptions

#endif // CONFIGOPTIONS_H
