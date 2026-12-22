#ifndef AUTHENTICATOR_H
#define AUTHENTICATOR_H

#include <functional>
#include <string>
#include <cstdint>
#include <utility>
#include <vector>

// Decides whether a user name and password may open a device session (SessionManager.h). The SessionManager asks it ONCE for a new
// session of a device, not once per tunnel: the tunnels of the same device that arrive meanwhile wait for the same answer, and later
// tunnels of that session are accepted without asking again.
//
// The answer may come at once or later (the RADIUS authenticator waits for the RADIUS server), from any thread: |done| must be
// called exactly once.
class Authenticator {
public:
    struct Request {
        std::string username;
        std::string password;
        std::string peer;           // "ip:port" of the client / CDN (of the tunnel that asked)
        std::string deviceId;       // the 8 bytes of the Device-ID, empty for a client of the first versions
        std::string deviceText;     // Authentication::deviceIdText(deviceId)
    };

    struct Decision {
        bool accepted = false;
        std::string reason;         // for the log, when refused ("wrong password", "RADIUS server did not answer", ...)

        // what the authenticator wants for the session it starts (0 = nothing): RADIUS Session-Timeout / Acct-Interim-Interval
        uint32_t sessionTimeoutSeconds = 0;
        uint32_t interimSeconds = 0;
    };

    virtual ~Authenticator() = default;
    virtual void authenticate(const Request& request, std::function<void(const Decision&)> done) = 0;

    // one line for the log at start-up ("any user name and password", "3 local users", ...)
    virtual std::string description() const = 0;
};

// The authenticator of this version: with no --user given every user name and password is accepted; with --user NAME:PASS
// (repeatable) only those pairs are. It answers at once.
class LocalAuthenticator : public Authenticator {
public:
    explicit LocalAuthenticator(std::vector<std::pair<std::string, std::string>> users);

    void authenticate(const Request& request, std::function<void(const Decision&)> done) override;
    std::string description() const override;

private:
    std::vector<std::pair<std::string, std::string>> m_users;
};

#endif // AUTHENTICATOR_H
