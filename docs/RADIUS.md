# RADIUS in ArsPandServer

ArsPandServer can authenticate and account its users through any RADIUS server (MikroBase, FreeRADIUS, ...), using
[libEZRadius](https://github.com/crazyfull/libEZRadius). With RADIUS off the local accounts are used. In the panel: page **RADIUS** (switch *Use RADIUS*, then *Save* and *Restart server*); the options below are the same settings for `--no-panel`.

```
ArsPandServer --no-panel --listen 0.0.0.0:443 --radius-server radius.example --radius-secret-file /etc/arspand/radius.secret
```

| Option | Default | Meaning |
|---|---|---|
| `--radius-server HOST` | | RADIUS server |
| `--radius-auth-port N` | 1812 | authentication port |
| `--radius-secret S` / `--radius-secret-file F` / env `ARSPAND_RADIUS_SECRET` | | shared secret (the file or the variable keep it out of the process list) |
| `--radius-acct-port N` | 1813 | accounting port |
| `--radius-coa-port N` | 3799 | UDP port ArsPandServer listens on for Disconnect / CoA requests; `0` = off |
| `--nas-identifier NAME` | ArsPandServer | NAS-Identifier / Called-Station-Id |
| `--nas-ip IP` | none | NAS-IP-Address |
| `--radius-timeout MS` / `--radius-retries N` | 2000 / 2 | wait per attempt / attempts per request |
| `--acct-interim SEC` | 300 | Interim-Update period when the Access-Accept has no Acct-Interim-Interval (`0` = none) |
| `--radius-fail-open` | off | accept logins while the RADIUS server does not answer. **Off by default: without an answer a new login is refused.** Sessions that already exist are not affected |

`--user` and `--radius-server` cannot be combined. The RADIUS server must know ArsPandServer's address as a client (NAS) with the same
secret, and, for Disconnect / CoA, ArsPandServer must be reachable on UDP `--radius-coa-port` from the RADIUS server.

## One question per device, not per tunnel

ArsPandCore opens several tunnels per user and sends the same Device-ID in all of them (see [PROTOCOL.md](PROTOCOL.md)). The server groups the tunnels of
one (user name, Device-ID) into a **session** and asks RADIUS **once per session**: tunnels that log in together wait for the same answer, tunnels
that log in later with the same password are accepted from the session. The session ends with its last tunnel (`--session-linger`, default 0).
A refused user/password is not asked again for `--reject-cache` seconds, and one user name is limited to `--max-auth-per-minute` questions.
So the load on the RADIUS server is per device and per accounting interval, never per tunnel or per connection.

Everything RADIUS runs on one of the server's reactors (libEZRadius is single-threaded, so it needs one place; no extra thread). The other threads
only hand work over, and all of it is asynchronous, so a slow RADIUS server never blocks a tunnel.

## What is sent

**Access-Request:** User-Name, User-Password (PAP, protected by the secret), NAS-Identifier, NAS-IP-Address (if set), NAS-Port-Type = Virtual,
Service-Type = Framed, Called-Station-Id = NAS-Identifier, Calling-Station-Id = the Device-ID as 16 hex digits,
Framed-IP-Address = the IP address of the user (Framed-IPv6-Address, attribute 168, for IPv6). Accounting requests carry it too.

The user's address is the one of the connection. Behind Cloudflare it is taken from the header `CF-Connecting-IPv6` or `CF-Connecting-IP`
that Cloudflare adds to the handshake. It is the address of the session's first tunnel. The header is believed from any connection: whoever can
reach the listener directly (not through Cloudflare) can send a made-up address. It is for display and logs, not for access control.

**Access-Accept** may carry (all optional): `Session-Timeout` (the session is disconnected when it is over, Terminate-Cause 5) and
`Acct-Interim-Interval`. Access-Reject (with an optional Reply-Message for the log) refuses the login. Nothing else of the reply is used.

**Accounting** (one Acct-Session-Id per session, the same in Start, Interim and Stop):

* `Start` when the session starts.
* `Interim-Update` every Acct-Interim-Interval (±10 % random, so that thousands of sessions do not report in the same second).
* `Stop` when the session ends, with Acct-Terminate-Cause: 1 User-Request (all tunnels closed), 5 Session-Timeout,
  6 Admin-Reset (Disconnect-Request), 11 NAS-Reboot (the server stops).
* Interim and Stop carry Acct-Session-Time and Acct-Input-Octets / Acct-Output-Octets with the Gigawords attributes: the totals of **all tunnels of the
  session** (input = from the user, output = to the user; TCP payload and UDP datagrams, without tunnel overhead).
* A Start or Stop that the server does not acknowledge is kept (at most 20000 records) and sent again every 30 s, up to 20 times. A lost Interim is
  not repeated: the next one carries the totals. On shutdown the server waits up to 3 s for the Stops to be acknowledged.

**Disconnect-Request / CoA-Request** (UDP `--radius-coa-port`, only from the RADIUS server's address, authenticated with the secret):

* Disconnect-Request by `Acct-Session-Id` or by `User-Name` closes the tunnels of the session(s); Disconnect-ACK, or NAK with Error-Cause 503
  (Session-Context-Not-Found). The Stop follows with Admin-Reset. The app is told (Yamux GoAway) and connects again after its reconnect delay.
* CoA-Request with `Session-Timeout` and/or `Acct-Interim-Interval` changes them for the session (ACK); any other CoA is NAKed with
  Error-Cause 401 (Unsupported-Attribute). Rate limits (`Mikrotik-Rate-Limit`) are not enforced by the server.

## MikroTik User Manager

* User Manager must have ArsPandServer as a router with the same shared secret, the **address its packets come from**, and `coa-port` equal to
  `--radius-coa-port` (3799). UDP on that port must reach ArsPandServer (no NAT or firewall in between).
* ArsPandServer accepts requests only from the address given as `--radius-server`. If User Manager sends from another address of the router, the
  packet is dropped.
* To disconnect a user use `/user-manager/session/close-session` (it sends a Disconnect-Request). Removing the session record only deletes the
  record, the NAS is not told.
* With `shared-users=1` User Manager refuses the second login once and disconnects the older session; the second device gets in at its next try
  (ArsPandCore waits 30 s after a refusal). The disconnected device reconnects after its reconnect delay (15 s unless the sync API says
  otherwise): when that is shorter than the 30 s, the old device is back first and the new one may not get in. MikroBase accepts the new login
  at once and disconnects the oldest session.
* In the server log a received request shows as `[radius] Disconnect-Request: ...`. `EZRadiusServer: bad ...` or nothing at all means it was
  dropped (secret, address or port). Disconnect-Requests with a Message-Authenticator need libEZRadius with
  [the fix of 2026-12](https://github.com/crazyfull/libEZRadius/pull/9).

## Statistics

The stdin command `stats` prints a `radius:` line: Access-Requests (accepted / rejected / no answer), accounting sent / failed / queued / dropped,
Disconnect-Requests and CoA requests. `sessions` lists the online sessions.

## Tests

`tests/radiusTest.cpp` runs RadiusService against libEZRadius' own EZRadiusServer as a fake RADIUS server: four simultaneous tunnels make one
Access-Request, Start / Interim (with Gigawords) / Stop totals, Reject (and the refusal cache), Disconnect ACK / NAK, Session-Timeout, the Stop
of open sessions at shutdown, and fail-closed / fail-open with a silent server.
