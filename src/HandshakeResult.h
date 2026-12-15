#ifndef HANDSHAKERESULT_H
#define HANDSHAKERESULT_H

enum class HandshakeResult {
    Incomplete,     // more bytes are needed
    Accepted,       // a handshake request was received (its answer is ready)
    NoHandshake,    // the client sends no handshake: the authentication request starts at once
    Rejected        // not a handshake at all (binary garbage, too long) or refused by --ws-key
};

#endif // HANDSHAKERESULT_H
