#ifndef AUTHENTICATOR_H
#define AUTHENTICATOR_H

#include <string>
#include <utility>
#include <vector>

// Decides whether a user name and password may open a tunnel. ServerTunnel asks it once per tunnel connection, on the reactor
// thread of that connection, after the handshake and before the first mux frame.
//
// This version answers at once (authenticate() returns the decision). The RADIUS authenticator (libEZRadius) will need an answer
// that arrives later: the interface then gets a completion callback, and ServerTunnel already has the waiting state for it.
class Authenticator {
public:
    struct Request {
        std::string username;
        std::string password;
        std::string peer;           // "ip:port" of the client / CDN
    };

    virtual ~Authenticator() = default;
    virtual bool authenticate(const Request& request) = 0;

    // one line for the log at start-up ("any user name and password", "3 local users", ...)
    virtual std::string description() const = 0;
};

// The authenticator of this version: with no --user given every user name and password is accepted; with --user NAME:PASS
// (repeatable) only those pairs are.
class LocalAuthenticator : public Authenticator {
public:
    explicit LocalAuthenticator(std::vector<std::pair<std::string, std::string>> users);

    bool authenticate(const Request& request) override;
    std::string description() const override;

private:
    std::vector<std::pair<std::string, std::string>> m_users;
};

#endif // AUTHENTICATOR_H
