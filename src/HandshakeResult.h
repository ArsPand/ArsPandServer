#ifndef HANDSHAKERESULT_H
#define HANDSHAKERESULT_H

// Rejected only with --ws-key; every other handshake is accepted.
enum class HandshakeResult {
    Accepted,
    Rejected
};

#endif // HANDSHAKERESULT_H
