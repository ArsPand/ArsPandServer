# The tunnel protocol of ArsPandServer and ArsPandCore

One tunnel is one TCP connection (wrapped in TLS when the server entry says `"protocol": "tls"`). It has three phases:

```
client                                         server
  |  1. handshake  (any bytes, optional)     ->  |
  |  <-  101 Switching Protocols                 |
  |  2. login packet (bytes 0..254)          ->  |
  |  <-  answer packet (bytes 0..254)            |      accepted, or refused and the connection is closed
  |  3. mux frames (Yamux) in both directions    |
```

Nothing of phase 3 is sent or interpreted before phase 2 was accepted.

## 1. Handshake

The client sends the **header** of the server entry it connected with (the Base64 `header` of a config of the VPN API, sent as it is; `[random=a,b]`
inside it is replaced by a random string of a to b letters and digits for every connection). It is **any bytes**: an HTTP-like text with CRLF or LF line
ends, a text without any line end, a binary blob, a text with blank lines (`\r\n\r\n`) in the middle. The server does **not parse it and does not look for
its end**. The client sends it first and waits for the answer, so whatever the first read brings is the handshake, and the server answers at once:

```
HTTP/1.1 101 Switching Protocols
upgrade: websocket
Sec-WebSocket-Accept: <base64(sha1(key + 258EAFA5-E914-47DA-95CA-C5AB0DC85B11))>     only when the bytes contain "Sec-WebSocket-Key: ..." (RFC 6455)

```

`--ws-key KEY` is the only thing that makes the server refuse a handshake (`404`, closed): the bytes must contain that key. `--ws-accept VALUE` sends a
fixed Accept value; `--response-header LINE` adds headers. The client treats anything but `HTTP/1.1 101` as a refusal.

If the handshake is longer than one read (a long header in several segments), the rest arrives behind the 101 and is skipped: the login packet is
*searched* in what arrives (see 2), bytes in front of it are ignored.

**No handshake:** a server entry with an empty `header` means the client sends no handshake and starts with its login packet. The server recognises it by
what the bytes are: a valid login packet (no byte of 255, a length and checks that fit, see below) at offset 0. In that case no 101 is sent. The login
answer is the first thing the client receives.

*Limitation:* the server decides from the first bytes. A handshake shorter than 9 bytes that contains no byte of 255 cannot be told from the beginning
of a login packet, so the server waits for more (until the handshake timeout). Use a header of at least 9 bytes (or one with a 0xFF byte). For longer
handshakes the chance that they look like a packet is about 1 in 10^9 per connection.

## 2. Login (user name and password)

The user name and password of the VPN account (the ones the app signed in with) are sent before the tunnel carries anything. Both messages are
**auth packets**: a string of bytes in the range **0..254** (the value 255 never appears), with a **different length and different bytes every time**, so
that no two logins (and no two answers) look alike. It has no magic bytes, no fixed header and no delimiter. This is obfuscation, **not encryption**: it
hides nothing from somebody who knows the format. The password is protected on the wire only by TLS.

The content inside a packet:

```
client -> server   ULEN | UNAME | PLEN | PASSWD | DEVICE_ID   ULEN 1..255, PLEN 0..255, raw bytes (UTF-8); DEVICE_ID = 8 bytes
server -> client   STATUS                                     0 = accepted; any other value = refused
```

**Device-ID.** ArsPandCore generates 8 random bytes (never all zero) every time a core is created and sends the *same* value in the login of
**every tunnel** of that core, including reconnects of a tunnel. The server tells the tunnels of one device from those of another with it: all
tunnels with the same user name and Device-ID are one **session** (see below). It is not a hardware id and not a secret; a new run of the app is a
new device. A login without the 8 bytes (the first versions of the client) is accepted: all of those logins of a user form one "legacy" session.
The content must be exactly `1 + ULEN + 1 + PLEN` bytes (legacy) or that plus 8; any other length is not a login.

### Sessions

* One **session** per (user name, Device-ID). Its tunnels share the counters (uploaded = from the user to the Internet, downloaded = from the
  Internet to the user, UDP included, payload bytes only).
* The authenticator (local now, RADIUS later) is asked **once when a session starts**, never once per tunnel. Tunnels of the same device that log in
  while the answer is awaited wait for the same answer (a core opens several tunnels at once); tunnels that log in later with the same password are
  accepted from the session without a question. A different password is asked again.
* A refused user name + password is remembered for `--reject-cache` seconds (default 30) and is not asked again; one user name causes at most
  `--max-auth-per-minute` questions (default 30). Wrong passwords cannot flood the authenticator.
* When the last tunnel of a session closes, the session stays for `--session-linger` seconds (default 60): a reconnect (screen off/on, network change)
  continues it. After that it ends (the later RADIUS accounting sends its Stop then).
* The password is kept only as an HMAC-SHA256 with a per-process random key (compared in constant time), never as text.
* Stdin command `sessions` prints the online sessions (user, Device-ID, tunnels, bytes, duration); the web panel will show them live.

### Auth packet format

Digits are bytes 0..254, numbers are written in base 255, most significant digit first. All numbers below are digits.

```
packet  = SALT (4) | BODY
BODY[i] = (PLAIN[i] + KEY[i]) mod 255
PLAIN   = LEN3 (3: M, the payload size in digits) | LCHECK (2) | P (M) | CHECK (4)
P       = LEN2 (2: n, the content size in bytes) | n x (byte / 255, byte % 255) | PADDING (random digits, 0..256)
KEY     = xorshift32 stream: state = (salt * 2654435761 + 0x9E3779B9) | 1   (32 bit, salt = the 4 SALT digits as a number)
          each step  x ^= x << 13;  x ^= x >> 17;  x ^= x << 5;  KEY[i] = (x >> 8) mod 255
LCHECK  = FNV-1a 32 bit (offset 2166136261, prime 16777619) over the 4 SALT digits and the 3 LEN3 digits, mod 255^2
CHECK   = the same hash over the 4 SALT digits and the digits of LEN3 | LCHECK | P, mod 255^4
```

LEN3 and LCHECK are decoded first (the first 9 bytes of a packet), so the size of a packet is known and checked before the rest has arrived. Content is
at most 512 bytes. A receiver finds a packet by trying it at an offset: no byte of 255, the sizes fit, both checks match. The request carries 0..96
digits of random padding, the answer 0..24. `src/AuthPacket.{h,cpp}` is the implementation, `tests/authpacket.py` an independent one; both
produce the bytes `0001e524258bc8229e6ea366df8df4c09f82df41b0ee756fbb49aaefb2824450534a0e34d2e8c4fea2f646ad8c4c4f3465f199` (hex) for the content
`05 "alice" 06 "secret"`, salt 123456 and padding 3,1,4,1,5,9,2,6,5,3.

### Behaviour

* The server looks for the first valid packet in everything that has arrived after the handshake, so a handshake of any shape in front of it does no harm.
* Accepted: the server answers with a packet whose content is `00`, and the mux frames follow at once (the client may send them right behind its login;
  the server handles bytes that arrive in the same read).
* Refused: the server sends a packet whose content is `01` and closes the connection; the client closes the tunnel connection it opened and does not use it.
  A packet that is not a login (empty user name, lengths that do not add up) is answered the same way. More than 16 KiB without a login packet is refused as well.
* One timer covers handshake and login (`--handshake-timeout`, default 10 s); a connection that does not finish both is dropped.
* The password is never logged. The refusal is logged with the user name and the peer address.

This version of ArsPandServer decides with the **local authenticator** (`src/Authenticator.h`): without `--user` every user name and password is accepted;
`--user NAME:PASS` (repeatable) limits it to those accounts. The **RADIUS authenticator** (libEZRadius: authentication, later accounting) will implement
the same `Authenticator` interface; the protocol on the wire does not change.

Because the credentials cross the network, use `"protocol": "tls"` entries (or a CDN with TLS) whenever the path is not trusted.

## 3. Mux

Yamux frames (12-byte header: version 0, type, flags, stream id, length) as implemented by netRector's `MultiplexedTunnel`. Every new stream starts
with a SOCKS5 request (`CONNECT`, or the UDP-over-TCP command 0x05) without the SOCKS5 greeting; the server answers with the SOCKS5 reply and relays the data.
Pings keep CDN connections alive (`--keepalive`).
