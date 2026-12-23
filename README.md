# ArsPandServer

Exit side of the ArsPand VPN tunnels. It accepts mux tunnels from ArsPandCore (directly or through a CDN), checks the user,
performs every SOCKS5 `CONNECT` / UDP request carried by a mux stream and relays the data back. Linux only, one static
executable (x86_64, arm64), built on [netRector](https://github.com/crazyfull/netRector) (epoll, one reactor thread per CPU core
by default).

```
app -> SOCKS5 -> ArsPandCore ==(mux tunnel, TCP or TLS, optional CDN)==> ArsPandServer -> target
```

## Quick start

```sh
./ArsPandServer
```

1. Open `http://SERVER:6161/` and log in with `admin` / `admin`.
2. **Account**: change the password.
3. **Users**: add a user (or switch RADIUS on in **RADIUS**). Without users and without RADIUS every login is refused.
4. **Tunnels**: there is one tunnel on port 8080. Change it or add more (TCP or TLS, each with its own handshake answer).

Everything is configured in the panel and kept in one SQLite database (`arspandserver.db` next to the executable).
Without a panel: `./ArsPandServer --no-panel --listen 0.0.0.0:443 --tls --user alice:secret`.

Forgot the password of the panel: `./ArsPandServer --panel-info`.

## Documentation

| Document | Contents |
|---|---|
| [docs/GUIDE.md](docs/GUIDE.md) | installation, operation, users and sessions, every feature and setting, command line, recovery, troubleshooting |
| [docs/PANEL.md](docs/PANEL.md) | the web panel: pages and HTTP API |
| [docs/RADIUS.md](docs/RADIUS.md) | authentication, accounting, Disconnect / CoA |
| [docs/PROTOCOL.md](docs/PROTOCOL.md) | the tunnel protocol, byte by byte |

## Build (static)

```sh
cmake -S . -B build
cmake --build build -j
# -> build/ArsPandServer (one fully static executable; the files of the panel are inside it)
```

netRector, BoringSSL, libEZRadius and RizWEB are taken from `-DARSPANDSERVER_NETRECTOR_DIR=` / `-DARSPANDSERVER_BORINGSSL_DIR=`
(and the like), else from the sibling directories, else fetched from GitHub into `.deps/`. SQLite is in `third_party/sqlite`.
`-DARSPANDSERVER_STATIC=OFF` links dynamically (sanitizer builds). arm64 cross build (Debian / Ubuntu):
`-DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/linux-aarch64.cmake` (needs `clang lld gcc-aarch64-linux-gnu g++-aarch64-linux-gnu`).

Tests: `-DARSPANDSERVER_BUILD_TESTS=ON`, then `ctest` (Python 3 needed). The GitHub workflow (`Build`, manual: Actions ->
Run workflow) builds linux-x86_64 and linux-arm64, runs the tests on x86_64 and smoke-tests arm64 under qemu.
