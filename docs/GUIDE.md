# ArsPandServer: operation guide

## 1. Installation

Copy the single executable to the server, e.g. `/opt/arspand/ArsPandServer`, and run it. It needs no other file.

The database `arspandserver.db` is made next to the executable (another place: `--db FILE`). It holds **all** settings, the
tunnels, the users, their passwords, the RADIUS secret and the login of the panel, **readable**, with file mode 0600. Keep it
private; a copy of this file (made while the server is stopped) is a full backup.

systemd (`/etc/systemd/system/arspand.service`):

```ini
[Unit]
Description=ArsPandServer
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/arspand/ArsPandServer --db /opt/arspand/arspandserver.db
Restart=on-failure
LimitNOFILE=200000

[Install]
WantedBy=multi-user.target
```

`systemctl enable --now arspand`, logs: `journalctl -u arspand -f`. Ports below 1024 need root or
`AmbientCapabilities=CAP_NET_BIND_SERVICE`.

Firewall: open the tunnel ports (TCP), the panel port (TCP 6161 by default, best only for your own address), and with RADIUS
the Disconnect / CoA port (UDP 3799) for the RADIUS server only.

## 2. Two ways to run

| | with the panel (default) | `--no-panel` |
|---|---|---|
| configuration | web panel, stored in the database | command line only, nothing is stored |
| tunnels | any number, changed live | one (`--listen`) |
| users | changed live | `--user NAME:PASS`, repeatable |

The tunnel flags (`--listen`, `--user`, `--radius-server`, ...) are refused without `--no-panel`, so that there is only one
source of the configuration. `ArsPandServer --help` lists every option.

## 3. First start

`http://SERVER:6161/`, user `admin`, password `admin`. The panel listens on every address and without HTTPS until you change it:

1. **Account**: new user name and password (no rules are forced; choose a strong one anyway).
2. **Web Panel**: *Generate certificate*, switch HTTPS on, optionally another port and an *Access path* such as `/s3cr3t/`
   (the panel then answers only below that path; everything else is 404). *Save*, then *Restart server*; the page opens the new
   address. A generated certificate is self-signed: the browser asks once to trust it. For a trusted one enter the files of your
   own certificate. If the server cannot start with the new settings, the previous ones are restored.

## 4. Tunnels

A tunnel is a port the clients connect to (**Tunnels** page). Changes are used at once; switching off, editing or deleting a
tunnel closes the connections of that tunnel only.

| Field | Meaning |
|---|---|
| Name, Enabled | |
| Listen address, Port | `0.0.0.0` = every IPv4 address; `::` = IPv6. Two enabled tunnels cannot share a port |
| TLS | the client uses `"protocol": "tls"`. Give certificate and key files (PEM), press *Generate certificate*, or leave both empty (a temporary self-signed one at every start) |
| Handshake answer | the bytes sent back to the first packet of a client |

**Handshake answer.** The clients send any header and accept any answer, so it can imitate anything. The default is a WebSocket
`101` answer. In *Text* mode: `[crlf]` = CR LF, `\xHH` = a byte, `[ws-accept]` = the `Sec-WebSocket-Accept` value of the request
(its line is left out when the request has no key), `[random=a,b]` = a to b random letters and digits, new every time.
*Hex* mode takes pairs of hexadecimal digits. At most 8192 bytes. A custom (non `101`) answer needs an ArsPandCore that
accepts any answer (with older cores keep the default).

The **server entry** of the app (VPN API, e.g. MikroBase: host, port, `protocol`, header) has to point to a tunnel.

## 5. Users

Two sources, never both:

* **Local** (RADIUS off): the **Users** page. Add, edit (an empty password keeps the old one), switch off, delete. Changes work
  at once; renaming, a new password, switching off or deleting closes the tunnels of that user. Without any enabled user every
  login is refused.
* **RADIUS** (RADIUS on): the server asks the RADIUS server and reports the usage; see [RADIUS.md](RADIUS.md). Quotas, expiry,
  rate and device limits are the job of the RADIUS side.

### Sessions and devices

Every running app makes an 8 byte **Device-ID** and sends it with user name and password on each of its tunnels. A login without
it (old clients) is refused. All tunnels of one (user, Device-ID) are one **session**:

* the user is checked **once per session**, not once per tunnel;
* traffic and time are counted per session;
* a session ends as soon as its last tunnel closed (*Session linger*, 0 by default, can keep it for a reconnect);
* a refused password is not asked again for *Refusal cache* (30 s), and one user name is checked at most *Logins per user per
  minute* (30) times.

**Online Users** shows the sessions live (user, Device-ID, address, tunnels, download, upload, duration). *Disconnect* closes a
session and the app is told to stop (it does not reconnect by itself); the user can connect again in the app. To keep a user out, switch the user
off (or change it in RADIUS). See [PROTOCOL.md](PROTOCOL.md).

## 6. Settings

**Settings** and **RADIUS** are saved to the database and used after *Restart server* (open tunnels close, the clients connect
again). Tunnels, users and the account need no restart.

| Setting (`--option` of `--no-panel`) | Default | Meaning |
|---|---|---|
| `--handshake-timeout` | 10 s | time for handshake and login together |
| `--session-linger` | 0 | see Sessions |
| `--reject-cache` | 30 s | see Sessions |
| `--max-auth-per-minute` | 30 | see Sessions, 0 = no limit |
| `--keepalive` | 30 s | mux ping, keeps CDN connections open; 0 = off |
| `--max-streams` | 32768 | connections per tunnel |
| `--allow-private` | off | let users reach loopback, private and multicast addresses of the server's network |
| `--udp` / `--no-udp` | on | UDP over the tunnels |
| `--udp-idle` | 120 s | an unused UDP stream is closed; 0 = never |
| `--udp-max-streams` | 256 | per tunnel |
| `--udp-max-datagram` | 8192 | bytes |
| `--threads` | 0 | reactor threads, 0 = one per CPU core |
| `--tls-name` | | name in self-signed certificates |
| `-v` | off | debug log |

## 7. Command line

| Option | Effect |
|---|---|
| `--db FILE` | database to use |
| `--panel-info` | print address, user name and password of the panel and the database, then exit |
| `--panel-reset` | panel back to port 6161, path `/`, no HTTPS, `admin` / `admin`; then exit |
| `--panel-user`, `--panel-password`, `--panel-address`, `--panel-port`, `--panel-path` | change these, then exit |
| `--version` | the version (also shown at the bottom of the panel) |

The account works at once on a running server; address, port and path need a restart. When running in a terminal the commands
`stats`, `sessions` and `help` can be typed; `SIGUSR1` prints the statistics, `SIGTERM` stops the server cleanly.

## 8. Troubleshooting

| Symptom | Look at |
|---|---|
| every login is refused, log says "no user is configured" | add a user, or switch RADIUS on |
| "a login without Device-ID" | the client is too old: update the app |
| RADIUS logins refused | RADIUS page (address, secret, ports), the server's address must be a NAS on the RADIUS side; `stats` shows "no answer" |
| a tunnel shows *Error* | the port is in use or below 1024 without permission, or the certificate files are wrong |
| the client waits after the handshake | TLS on one side only, or an old core with a custom handshake answer |
| panel not reachable | `--panel-info`, firewall, `--panel-reset` |
