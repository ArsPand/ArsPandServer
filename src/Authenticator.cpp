#include "Authenticator.h"

namespace {

// no early exit: the time does not tell how much of a password was right
bool sameText(const std::string& a, const std::string& b)
{
    unsigned char difference = a.size() == b.size() ? 0 : 1;
    const size_t length = a.size() < b.size() ? a.size() : b.size();
    for (size_t i = 0; i < length; i++)
        difference |= static_cast<unsigned char>(a[i] ^ b[i]);
    return difference == 0;
}

} // namespace

LocalAuthenticator::LocalAuthenticator(std::vector<UserAccount> users)
    : m_users(std::move(users))
{
}

void LocalAuthenticator::setUsers(std::vector<UserAccount> users)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_users = std::move(users);
}

void LocalAuthenticator::authenticate(const Request& request, std::function<void(const Decision&)> done)
{
    Decision decision;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        bool accepted = false;
        for (const UserAccount& user : m_users) {
            const bool nameMatches = sameText(user.name, request.username);
            const bool passwordMatches = sameText(user.password, request.password);
            accepted |= nameMatches && passwordMatches && user.enabled;
        }
        decision.accepted = accepted;
        if (!accepted)
            decision.reason = m_users.empty() ? "no user is configured (and RADIUS is off)" : "wrong user name or password, or the user is disabled";
    }
    done(decision);     // outside the lock
}

std::string LocalAuthenticator::description() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    size_t enabled = 0;
    for (const UserAccount& user : m_users)
        enabled += user.enabled ? 1 : 0;
    if (enabled == 0)
        return "no user is enabled: every login is refused";
    return std::to_string(enabled) + " local user(s)";
}
