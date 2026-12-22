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

LocalAuthenticator::LocalAuthenticator(std::vector<std::pair<std::string, std::string>> users)
    : m_users(std::move(users))
{
}

void LocalAuthenticator::authenticate(const Request& request, std::function<void(const Decision&)> done)
{
    Decision decision;
    if (m_users.empty()) {
        decision.accepted = true;
    } else {
        bool accepted = false;
        for (const auto& user : m_users) {
            const bool nameMatches = sameText(user.first, request.username);
            const bool passwordMatches = sameText(user.second, request.password);
            accepted |= nameMatches && passwordMatches;
        }
        decision.accepted = accepted;
        if (!accepted)
            decision.reason = "wrong user name or password";
    }
    done(decision);
}

std::string LocalAuthenticator::description() const
{
    if (m_users.empty())
        return "any user name and password is accepted (no --user given)";
    return std::to_string(m_users.size()) + " local user(s)";
}
