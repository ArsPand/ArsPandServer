# Web panel

Off unless asked for: `--panel [IP:PORT]` (or `panel = IP:PORT` in the settings file). Without an address it listens on
`127.0.0.1:8090`. It runs on the server's own reactor threads (RizWEB), so it adds no thread to the data path; only the deliberately
slow password check runs on one RizWEB worker thread.

## Access

* Administrator: `panel-admin` (default `admin`).
* Password, in this order:
  1. `ARSPAND_PANEL_PASSWORD` or `--panel-password` (cannot be changed in the panel);
  2. `panel-password-hash` of the settings file (PBKDF2-HMAC-SHA256), written when the password is changed in the panel;
  3. first start: a random one, written to `<settings file>.panel-password` (mode 0600). The file is removed when the password is changed.
* A login lasts 8 hours; a restart ends every login. Five wrong passwords lock an address for the rest of the minute.
* **Reaching it from outside:** the safest way is an SSH tunnel (`ssh -L 8090:127.0.0.1:8090 server`). To expose it, give
  `panel-tls-cert` and `panel-tls-key` (HTTPS); without them the server warns that the password travels unencrypted. Behind a reverse
  proxy the panel works under any path prefix (all URLs are relative; the proxy must forward the WebSocket).

## Pages

* **Dashboard**: online users, sessions, tunnels, traffic of the online sessions, handshake / login refusals, UDP and RADIUS counters.
* **Online Users**: one row per session (user, Device-ID, address, tunnels, download, upload, duration), updated every second over the
  WebSocket; search, sort, disconnect. A greyed name has no tunnel right now (it waits for the linger time). A disconnected client
  that is still running logs in again: to keep a user out, change it in RADIUS (or the local users).
* **Settings**: every setting of the server. Changes are written to the settings file (the previous file stays as `.bak`) and are used
  after **Restart server** (on the same page; open tunnels are closed, the clients connect again). If the server cannot start with the
  new settings, the previous file is restored and the server starts with it. Settings given on the command line are shown locked.
  Passwords and the RADIUS secret are never sent to the browser.

The settings file holds the local users' passwords and the RADIUS secret as text: it is written with mode 0600.

## API

Every `POST` needs the header `X-Requested-With: arspand` and (except `login`) the session cookie; bodies are
`application/x-www-form-urlencoded`, answers JSON (`{"error": "..."}` on failure).

| Method and path | Body / answer |
|---|---|
| `POST api/login` | `username`, `password` -> cookie `arspandPanel` (HttpOnly, SameSite=Strict, Secure with HTTPS) |
| `POST api/logout` | |
| `GET api/me` | `{"username"}` |
| `GET api/state` | `{"overview": {...}, "sessions": [{"id","username","device","address","tunnels","upload","download","duration","lingering"}]}` |
| `WS api/live` | the same object once a second (same origin only) |
| `POST api/disconnect` | `id` |
| `GET api/settings` | `{"settings": [{"key","type","group","label","help","locked","value"}], "restartNeeded"}` |
| `POST api/settings` | changed `key=value` pairs; a list: `key=` first, then one pair per item; a user with an empty password (`name:`) keeps it |
| `POST api/password` | `current`, `password` (8 characters or more) |
| `POST api/restart` | |

## Files

`panel/` (next to the executable, or `panel-root`): `index.html`, `vue/` (the application, plain ES modules, no build step) and
`res/` (Vue, the theme and fonts, as in MikroBase). Edit and reload the page; no rebuild needed.
