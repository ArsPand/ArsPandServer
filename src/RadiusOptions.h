#ifndef RADIUSOPTIONS_H
#define RADIUSOPTIONS_H

#include <cstdint>
#include <string>

// Settings of the RADIUS client (panel: RADIUS; --no-panel: --radius-server, --radius-secret, ...). Off: the local accounts are used.
struct RadiusOptions {
    bool enabled = false;
    std::string host;                       // the RADIUS server (name or IP)
    uint16_t authPort = 1812;
    uint16_t acctPort = 1813;
    uint16_t coaPort = 3799;                // the port ArsPandServer listens on for Disconnect / CoA requests, 0 = do not listen
    std::string secret;
    std::string nasIdentifier = "ArsPandServer";
    std::string nasIp;                      // NAS-IP-Address, empty = not sent
    uint32_t timeoutMs = 2000;              // per attempt
    uint32_t retries = 2;                   // attempts per request (each one waits timeoutMs)
    uint32_t connections = 1;               // UDP sockets of the pool (not a setting: one is enough for thousands of users)
    uint32_t defaultInterimSeconds = 300;   // when the Access-Accept has no Acct-Interim-Interval
    bool failOpen = false;                  // true: accept the login when the RADIUS server does not answer (OFF by default)
    uint32_t maxQueuedAccounting = 20000;   // Start / Stop records kept while the server is unreachable
};

#endif // RADIUSOPTIONS_H
