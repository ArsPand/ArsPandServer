#include "Database.h"

#include "sqlite3.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

namespace {

// A prepared statement that is finalized when it leaves the scope.
class Statement {
public:
    Statement(sqlite3* database, const char* sql) { sqlite3_prepare_v2(database, sql, -1, &m_statement, nullptr); }
    ~Statement() { sqlite3_finalize(m_statement); }
    Statement(const Statement&) = delete;

    // values are copied
    Statement& text(const std::string& value)
    {
        sqlite3_bind_text(m_statement, ++m_bound, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT);
        return *this;
    }
    Statement& blob(const std::string& value)
    {
        sqlite3_bind_blob(m_statement, ++m_bound, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT);
        return *this;
    }
    Statement& number(int64_t value)
    {
        sqlite3_bind_int64(m_statement, ++m_bound, value);
        return *this;
    }

    bool row() { return m_statement && sqlite3_step(m_statement) == SQLITE_ROW; }
    bool run() { return m_statement && sqlite3_step(m_statement) == SQLITE_DONE; }

    std::string column(int index) const
    {
        const void* data = sqlite3_column_blob(m_statement, index);
        const int size = sqlite3_column_bytes(m_statement, index);
        return data ? std::string(static_cast<const char*>(data), static_cast<size_t>(size)) : std::string();
    }
    int64_t integer(int index) const { return sqlite3_column_int64(m_statement, index); }

private:
    sqlite3_stmt* m_statement = nullptr;
    int m_bound = 0;
};

} // namespace

Database::~Database()
{
    sqlite3_close(m_database);
}

bool Database::execute(const char* sql, std::string& error)
{
    char* message = nullptr;
    if (sqlite3_exec(m_database, sql, nullptr, nullptr, &message) == SQLITE_OK)
        return true;
    error = m_path + ": " + (message ? message : "database error");
    sqlite3_free(message);
    return false;
}

bool Database::open(const std::string& path, std::string& error)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_path = path;
    // readable by the owner only, from the first byte on
    const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) {
        error = path + ": " + std::strerror(errno);
        return false;
    }
    if (fchmod(fd, 0600) != 0 && errno != EPERM) {
        error = path + ": " + std::strerror(errno);
        close(fd);
        return false;
    }
    close(fd);
    if (sqlite3_open(path.c_str(), &m_database) != SQLITE_OK) {
        error = path + ": " + sqlite3_errmsg(m_database);
        return false;
    }
    sqlite3_busy_timeout(m_database, 5000);     // --panel-info / --panel-reset run next to the server

    if (!execute("BEGIN IMMEDIATE;"
                 "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value BLOB NOT NULL);"
                 "CREATE TABLE IF NOT EXISTS settings_previous (key TEXT PRIMARY KEY, value BLOB NOT NULL);"
                 "CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value BLOB NOT NULL);"
                 "CREATE TABLE IF NOT EXISTS account (id INTEGER PRIMARY KEY CHECK (id = 1), user BLOB NOT NULL, password BLOB NOT NULL);"
                 "CREATE TABLE IF NOT EXISTS tunnels (id INTEGER PRIMARY KEY AUTOINCREMENT, name BLOB NOT NULL, enabled INTEGER NOT NULL,"
                 " address BLOB NOT NULL, port INTEGER NOT NULL, tls INTEGER NOT NULL, cert BLOB NOT NULL, key BLOB NOT NULL, response BLOB NOT NULL);"
                 "CREATE TABLE IF NOT EXISTS users (name BLOB PRIMARY KEY, password BLOB NOT NULL, enabled INTEGER NOT NULL);",
                 error))
        return false;

    bool ok = true;
    Statement account(m_database, "INSERT OR IGNORE INTO account (id, user, password) VALUES (1, ?, ?)");
    ok = account.blob(DefaultServerConfig::PanelUser).blob(DefaultServerConfig::PanelPassword).run();
    if (ok && !Statement(m_database, "SELECT 1 FROM state WHERE key = 'initialized'").row()) {
        const TunnelConfig first;
        Statement insert(m_database, "INSERT INTO tunnels (name, enabled, address, port, tls, cert, key, response) VALUES (?, 1, ?, ?, 0, '', '', ?)");
        ok = insert.blob(first.name).blob(first.address).number(first.port).blob(first.response).run()
             && execute("INSERT INTO state (key, value) VALUES ('initialized', '1')", error);
    }
    if (!ok) {
        error = path + ": " + sqlite3_errmsg(m_database);
        std::string ignored;
        execute("ROLLBACK", ignored);
        return false;
    }
    return execute("COMMIT", error);
}

bool Database::readRows(const char* table, ConfigOptions::Entries& entries, std::string& error)
{
    const std::string sql = std::string("SELECT key, value FROM ") + table;
    Statement select(m_database, sql.c_str());
    while (select.row())
        entries.emplace_back(select.column(0), select.column(1));
    if (sqlite3_errcode(m_database) != SQLITE_OK && sqlite3_errcode(m_database) != SQLITE_DONE) {
        error = m_path + ": " + sqlite3_errmsg(m_database);
        return false;
    }
    return true;
}

bool Database::load(ServerConfig& config, std::string& error)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    ServerConfig loaded;
    ConfigOptions::Entries entries;
    if (!readRows("settings", entries, error) || !ConfigOptions::applyEntries(entries, loaded, error))
        return false;

    Statement tunnels(m_database, "SELECT id, name, enabled, address, port, tls, cert, key, response FROM tunnels ORDER BY id");
    while (tunnels.row()) {
        TunnelConfig t;
        t.id = tunnels.integer(0);
        t.name = tunnels.column(1);
        t.enabled = tunnels.integer(2) != 0;
        t.address = tunnels.column(3);
        t.port = static_cast<uint16_t>(tunnels.integer(4));
        t.tls = tunnels.integer(5) != 0;
        t.certFile = tunnels.column(6);
        t.keyFile = tunnels.column(7);
        t.response = tunnels.column(8);
        loaded.tunnels.push_back(std::move(t));
    }
    Statement users(m_database, "SELECT name, password, enabled FROM users ORDER BY name");
    while (users.row())
        loaded.users.push_back({ users.column(0), users.column(1), users.integer(2) != 0 });

    config = std::move(loaded);
    return true;
}

bool Database::saveSettings(const ConfigOptions::Entries& entries, std::string& error)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!execute("BEGIN IMMEDIATE; DELETE FROM settings_previous; INSERT INTO settings_previous SELECT * FROM settings;"
                 "INSERT OR REPLACE INTO state (key, value) VALUES ('previous', '1'); DELETE FROM settings;", error))
        return false;
    for (const auto& entry : entries) {
        Statement insert(m_database, "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)");
        if (!insert.text(entry.first).blob(entry.second).run()) {
            error = m_path + ": " + sqlite3_errmsg(m_database);
            std::string ignored;
            execute("ROLLBACK", ignored);
            return false;
        }
    }
    return execute("COMMIT", error);
}

bool Database::restoreSettings()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::string error;
    if (!Statement(m_database, "SELECT 1 FROM state WHERE key = 'previous'").row())
        return false;
    return execute("BEGIN IMMEDIATE; DELETE FROM settings; INSERT INTO settings SELECT * FROM settings_previous;"
                   "DELETE FROM state WHERE key = 'previous'; COMMIT;", error);
}

void Database::forgetPreviousSettings()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::string error;
    execute("DELETE FROM state WHERE key = 'previous'", error);
}

bool Database::saveTunnel(TunnelConfig& tunnel, std::string& error)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const char* sql = tunnel.id == 0
        ? "INSERT INTO tunnels (name, enabled, address, port, tls, cert, key, response) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        : "UPDATE tunnels SET name = ?, enabled = ?, address = ?, port = ?, tls = ?, cert = ?, key = ?, response = ? WHERE id = ?";
    Statement save(m_database, sql);
    save.blob(tunnel.name).number(tunnel.enabled).blob(tunnel.address).number(tunnel.port).number(tunnel.tls)
        .blob(tunnel.certFile).blob(tunnel.keyFile).blob(tunnel.response);
    if (tunnel.id != 0)
        save.number(tunnel.id);
    if (!save.run()) {
        error = m_path + ": " + sqlite3_errmsg(m_database);
        return false;
    }
    if (tunnel.id == 0)
        tunnel.id = sqlite3_last_insert_rowid(m_database);
    return true;
}

bool Database::removeTunnel(int64_t id, std::string& error)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    Statement remove(m_database, "DELETE FROM tunnels WHERE id = ?");
    if (remove.number(id).run())
        return true;
    error = m_path + ": " + sqlite3_errmsg(m_database);
    return false;
}

bool Database::saveUser(const std::string& oldName, const UserAccount& user, std::string& error)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::string password = user.password;
    if (!oldName.empty() && password.empty()) {
        Statement old(m_database, "SELECT password FROM users WHERE name = ?");
        if (old.blob(oldName).row())
            password = old.column(0);
    }
    if (!ConfigOptions::validateUser(user.name, password, error))
        return false;
    if (user.name != oldName) {
        Statement exists(m_database, "SELECT 1 FROM users WHERE name = ?");
        if (exists.blob(user.name).row()) {
            error = "there is a user with this name already";
            return false;
        }
    }
    bool ok;
    if (oldName.empty()) {
        Statement insert(m_database, "INSERT INTO users (name, password, enabled) VALUES (?, ?, ?)");
        ok = insert.blob(user.name).blob(password).number(user.enabled).run();
    } else {
        Statement update(m_database, "UPDATE users SET name = ?, password = ?, enabled = ? WHERE name = ?");
        ok = update.blob(user.name).blob(password).number(user.enabled).blob(oldName).run();
    }
    if (!ok)
        error = m_path + ": " + sqlite3_errmsg(m_database);
    return ok;
}

bool Database::removeUser(const std::string& name, std::string& error)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    Statement remove(m_database, "DELETE FROM users WHERE name = ?");
    if (remove.blob(name).run())
        return true;
    error = m_path + ": " + sqlite3_errmsg(m_database);
    return false;
}

bool Database::account(std::string& user, std::string& password)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    Statement select(m_database, "SELECT user, password FROM account WHERE id = 1");
    if (!select.row())
        return false;
    user = select.column(0);
    password = select.column(1);
    return true;
}

bool Database::setAccount(const std::string& user, const std::string& password, std::string& error)
{
    if (user.empty() || password.empty() || user.size() > 128 || password.size() > 256) {
        error = "user name and password must not be empty";
        return false;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    Statement update(m_database, "UPDATE account SET user = ?, password = ? WHERE id = 1");
    if (update.blob(user).blob(password).run())
        return true;
    error = m_path + ": " + sqlite3_errmsg(m_database);
    return false;
}
