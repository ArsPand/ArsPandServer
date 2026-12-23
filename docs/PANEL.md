# Web panel

On by default (`--no-panel` switches it off). It listens on `0.0.0.0:6161`, first login `admin` / `admin`. It runs on the server's
own reactor threads (RizWEB) and its files are compiled into the executable (source: `panel/`, Vue as plain ES modules, look of
MikroBase). Address, port, access path and HTTPS are set on the **Web Panel** page or with `--panel-...` (see [GUIDE.md](GUIDE.md)).

A login lasts 8 hours; a restart ends every login. Five wrong passwords lock an address for the rest of the minute. All URLs are
relative, so it works behind a reverse proxy under any prefix (the proxy must forward the WebSocket).

## Pages

| Page | Contents |
|---|---|
| Dashboard | online users, sessions, connections, traffic of the online sessions, server and UDP counters |
| Online Users | live sessions, search, sort, disconnect |
| Tunnels | the listeners: add, edit, enable, delete; handshake answer (text / hex); TLS and certificate generator |
| Users | local accounts (not used while RADIUS is on) |
| RADIUS | all RADIUS settings |
| Settings | sessions, traffic, UDP, server |
| Web Panel | listen address, port, access path, HTTPS, certificate generator |
| Account | user name and password of the panel |

The version of the server is at the bottom of every page.

## HTTP API

All paths are below the access path. A `POST` needs the header `X-Requested-With: arspand` and (except `login`) the session
cookie `arspandPanel`; bodies are `application/x-www-form-urlencoded`, answers JSON (`{"error": "..."}` on failure).

| Method and path | Body / answer |
|---|---|
| `POST api/login` | `username`, `password` (403 wrong, 429 too many) |
| `POST api/logout` | |
| `GET api/me` | `{"username","version","defaultPassword"}` |
| `GET api/state`, `WS api/live` (once a second) | `{"overview":{...},"tunnels":{"<id>":{"listening","error","connections"}},"sessions":[{"id","username","device","address","tunnels","upload","download","duration","lingering"}]}` |
| `POST api/disconnect` | `id` |
| `GET api/tunnels` | `{"tunnels":[{"id","name","enabled","address","port","tls","certFile","keyFile","responseText","responseHex","responseSize","listening","error","connections"}],"defaultResponse"}` |
| `POST api/tunnel` | `id` (0 = new), `name`, `enabled`, `address`, `port`, `tls`, `certFile`, `keyFile`, `response`, `responseFormat` (`text` / `hex`); answer `{}` or `{"warning"}` (saved, cannot listen) |
| `POST api/tunnel/enable` / `api/tunnel/delete` | `id`, `enabled` / `id` |
| `GET api/users` | `{"radius","users":[{"name","enabled","devices"}]}` |
| `POST api/user` | `oldName` (empty = new), `name`, `password` (empty = unchanged), `enabled` |
| `POST api/user/delete` | `name` |
| `GET api/settings` | `{"settings":[{"key","type","page","group","label","help","value","set"}],"restartNeeded"}`; secrets are never sent |
| `POST api/settings` | changed `key=value` pairs (an empty secret keeps it) |
| `POST api/account` | `current`, `username`, `password` (empty = unchanged); ends the other logins |
| `POST api/certificate` | `name` -> `{"certFile","keyFile","name"}` (self-signed, in `certs/` next to the database) |
| `POST api/restart` | `{"port","path","tls"}` of the panel after the restart |
