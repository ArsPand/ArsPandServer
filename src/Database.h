#ifndef DATABASE_H
#define DATABASE_H

#include "ConfigOptions.h"
#include "ServerConfig.h"

#include <mutex>
#include <string>
#include <vector>

struct sqlite3;

// The SQLite file that holds everything the web panel manages: settings, tunnels, users and the account of the panel. It holds
// passwords and the RADIUS secret in readable form (--panel-info has to print the panel password, RADIUS PAP needs the secret),
// so the file is readable by its owner only. Thread-safe.
class Database {
public:
    Database() = default;
    ~Database();
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    // Creates the file, the tables and (only the first time) the account admin / admin and one tunnel.
    bool open(const std::string& path, std::string& error);
    const std::string& path() const { return m_path; }

    // the whole configuration: settings, tunnels, users
    bool load(ServerConfig& config, std::string& error);

    // replaces the settings; the ones before are kept for restoreSettings()
    bool saveSettings(const ConfigOptions::Entries& entries, std::string& error);
    // back to the settings before the last saveSettings() (they did not let the server start). false = nothing to restore.
    bool restoreSettings();
    // the server runs with the current settings: nothing to restore any more
    void forgetPreviousSettings();

    // inserts (id 0: |tunnel.id| is set) or updates
    bool saveTunnel(TunnelConfig& tunnel, std::string& error);
    bool removeTunnel(int64_t id, std::string& error);

    // |oldName| empty = a new user; |password| empty = keep the one it has
    bool saveUser(const std::string& oldName, const UserAccount& user, std::string& error);
    bool removeUser(const std::string& name, std::string& error);

    bool account(std::string& user, std::string& password);
    bool setAccount(const std::string& user, const std::string& password, std::string& error);

private:
    bool execute(const char* sql, std::string& error);
    bool readRows(const char* table, ConfigOptions::Entries& entries, std::string& error);

    std::mutex m_mutex;
    sqlite3* m_database = nullptr;
    std::string m_path;
};

#endif // DATABASE_H
