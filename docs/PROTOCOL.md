# The tunnel protocol of ArsPandServer and ArsPandCore

One tunnel is one TCP connection (wrapped in TLS when the server entry says `"protocol": "tls"`). It has three phases:

```
client                                         server
  |  1. handshake request  (text, optional)  ->  |
  |  <-  101 Switching Protocols                 |
  |  2. user name + password                 ->  |
  |  <-  0x01 0x00   (accepted)                  |
  |  3. mux frames (Yamux) in both directions    |
```

Nothing of phase 3 is sent or interpreted before phase 2 was accepted.

## 1. Handshake

The client sends the **header** of the server entry it connected with (the Base64 `header` of a config of the VPN API, sent as it is; `[random=a,b]`
inside it is replaced by a random string of a to b letters and digits for every connection). It looks like an HTTP request, but it can be any text that ends with a
blank line, with CRLF or bare LF line ends, e.g.

```
SSH /x7KdQ2pLm/ HTTP/1.1
Host: mojz.ir
Upgrade: websocket

```

**ArsPandServer accepts every such request** (printable text, at most 8 KiB, ending with a blank line) and answers

```
HTTP/1.1 101 Switching Protocols
upgrade: websocket
Sec-WebSocket-Accept: <base64(sha1(key + 258EAFA5-E914-47DA-95CA-C5AB0DC85B11))>     only when the request has a Sec-WebSocket-Key (RFC 6455)

```

`--ws-key KEY` makes it accept only requests with that key; `--ws-accept VALUE` sends a fixed Accept value; `--response-header LINE` adds headers.
Binary data or an over-long request gets `404 Not Found` and the connection is closed. The client treats anything but `HTTP/1.1 101` as a refusal.

**No handshake:** a server entry with an empty `header` means the client sends no request. The server recognises that by the first byte: the
authentication request starts with `0x01`, which is never the first byte of a text request.

## 2. Authentication (user name and password)

The username and password of the VPN account (the ones the app signed in with) are sent before the tunnel carries anything. The messages are those of
the SOCKS5 user name / password sub-negotiation (RFC 1929), straight on the tunnel connection:

```
client -> server   0x01 | ULEN | UNAME | PLEN | PASSWD         ULEN 1..255, PLEN 0..255, raw bytes (UTF-8)
server -> client   0x01 | STATUS                               0x00 accepted; any other value refused
```

* Accepted: the mux frames follow at once (the client may send them right behind its request; the server handles bytes that arrive in the same read).
* Refused: the server sends `0x01 0x01` and closes the connection; the client closes the tunnel connection it opened (nothing else is sent) and does not
  use it. A request that is not well formed (wrong version byte, empty user name) is answered the same way.
* One timer covers handshake and authentication (`--handshake-timeout`, default 10 s); a connection that does not finish both is dropped.
* The password is never logged. The refusal is logged with the user name and the peer address.

This version of ArsPandServer decides with the **local authenticator** (`src/Authenticator.h`): without `--user` every user name and password is accepted;
`--user NAME:PASS` (repeatable) limits it to those accounts. The **RADIUS authenticator** (libEZRadius: authentication, later accounting) will implement
the same `Authenticator` interface; the protocol on the wire does not change.

Because the credentials cross the network, use `"protocol": "tls"` entries (or a CDN with TLS) whenever the path is not trusted.

## 3. Mux

Yamux frames (12-byte header: version 0, type, flags, stream id, length) as implemented by netRector's `MultiplexedTunnel`. Every new stream starts
with a SOCKS5 request (`CONNECT`, or the UDP-over-TCP command 0x05) without the SOCKS5 greeting; the server answers with the SOCKS5 reply and relays the data.
Pings keep CDN connections alive (`--keepalive`).
