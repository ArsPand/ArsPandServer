# The tunnel protocol of ArsPandServer and ArsPandCore

One tunnel is one TCP connection (wrapped in TLS when the server entry says `"protocol": "tls"`). It has three phases:

```
client                                         server
  |  1. handshake  (any bytes, optional)     ->  |
  |  <-  handshake answer (any bytes)            |
  |  2. login packet (bytes 0..254)          ->  |
  |  <-  answer packet (bytes 0..254)            |      accepted, or refused and the connection is closed
  |  3. mux frames (Yamux) in both directions    |
```

Nothing of phase 3 is sent or interpreted before phase 2 was accepted.

## 1. Handshake

The client sends the **header** of the server entry it connected with (the Base64 `header` of a config of the VPN API, sent as it is;
`[random=a,b]` inside it is replaced by a random string of a to b letters and digits for every connection). It is **any bytes**: an
HTTP-like text with CRLF or LF line ends, a text without any line end, a binary blob, a text with blank lines in the middle. The server
does **not parse it and does not look for its end**, and accepts every one.

The server answers at once with the **handshake answer configured for that tunnel** (any bytes, 1..8192). The default:

```
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: <base64(sha1(key + 258EAFA5-E914-47DA-95CA-C5AB0DC85B11))>     line left out without a "Sec-WebSocket-Key:" in the header
```

Markers in the configured answer: `[ws-accept]` (the value above; its line is removed when the header has no key) and `[random=a,b]`.

The client does not interpret the answer: the first bytes that arrive make it send its login, and it searches the login answer in what
follows (bytes before it are skipped, at most 16 KiB). Older cores require `HTTP/1.1 101`.

If the header is longer than one read, the rest arrives behind the answer and is skipped: the login packet is *searched* in what arrives.

**No handshake:** with an empty `header` the client starts with its login packet. The server recognises it by what the bytes are: a
valid login packet at offset 0. No handshake answer is sent then.

*Limitation:* the server decides from the first bytes. A header shorter than 9 bytes that contains no byte of 255 cannot be told from the
beginning of a login packet, so the server waits for more (until the handshake timeout). Use a header of at least 9 bytes.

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

| STATUS | Meaning | What the client should do |
|---|---|---|
| 0 | accepted | |
| 1 | refused (wrong password, account not allowed, too many attempts, ...) | try again later |
| 2 | this device was disconnected by an administrator or the RADIUS server | stop; only the user connects again |
| 3 | as 2, because another device of the account logged in just before | stop and tell the user the account is in use on another device |

A client that only knows 0 and "refused" keeps working: it retries later and is refused again.

**Device-ID.** ArsPandCore generates 8 random bytes (never all zero) every time a core is created and sends the *same* value in the login of
**every tunnel** of that core, including reconnects. All tunnels with the same user name and Device-ID are one **session**. It is not a
hardware id and not a secret; a new run of the app is a new device. **A login without the 8 bytes is refused.** The content must be
exactly `1 + ULEN + 1 + PLEN + 8` bytes.

### Sessions

* One **session** per (user name, Device-ID). Its tunnels share the counters (uploaded = from the user to the Internet, downloaded = from the
  Internet to the user, UDP included, payload bytes only).
* The authenticator (local accounts or RADIUS) is asked **once when a session starts**, never once per tunnel. Tunnels of the same device that log in
  while the answer is awaited wait for the same answer (a core opens several tunnels at once); tunnels that log in later with the same password are
  accepted from the session without a question. A different password is asked again.
* A refused user name + password is remembered for `--reject-cache` seconds (default 30) and is not asked again; one user name causes at most
  `--max-auth-per-minute` questions (default 30). Wrong passwords cannot flood the authenticator.
* A session ends **as soon as its last tunnel closes** (RADIUS accounting sends its Stop then). With `--session-linger` above 0 (default 0) it is
  kept that long, so that a reconnect (network change) continues it. A tunnel whose phone vanished without closing the connection is closed by the
  keep-alive (`--keepalive`, default 30 s: after one to two periods).
* **A disconnected device stays refused.** After *Disconnect* (panel) or a Disconnect-Request (RADIUS), the same (user name, Device-ID) is answered
  with status 2 or 3 for one hour, without asking the authenticator. Connecting again in the app makes a new Device-ID, which is asked as usual.
  Status 3 is chosen when the Disconnect-Request came from the RADIUS server and another device logged in with the same password at most 30 s
  before (a RADIUS server with a limit of one session per user does exactly that). This is a deduction, RADIUS has no field that says it. The
  memory is not kept across a restart of the server.
* The password is kept only as an HMAC-SHA256 with a per-process random key (compared in constant time), never as text.
* The stdin command `sessions` prints the online sessions; the web panel shows them live.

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

The server decides with the **local accounts** (enabled users of the panel, or `--user`) or, when RADIUS is on, the **RADIUS server**.
Without accounts and without RADIUS every login is refused.

Because the credentials cross the network, use `"protocol": "tls"` entries (or a CDN with TLS) whenever the path is not trusted.

## 3. Mux

Yamux frames (12-byte header: version 0, type, flags, stream id, length) as implemented by netRector's `MultiplexedTunnel`. Every new stream starts
with a SOCKS5 request (`CONNECT`, or the UDP-over-TCP command 0x05) without the SOCKS5 greeting; the server answers with the SOCKS5 reply and relays the data.
Pings keep CDN connections alive (`--keepalive`).
