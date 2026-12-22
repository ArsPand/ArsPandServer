# ArsPandServer

Exit side of the ArsPand VPN tunnels. It accepts mux tunnels from ArsPandCore (directly or through a CDN),
performs every SOCKS5 `CONNECT` / UDP request carried by a mux stream and relays the data back. Linux only, built on
[netRector](https://github.com/crazyfull/netRector) (epoll, one reactor thread per CPU core by default).

```
app -> SOCKS5 -> ArsPandCore ==(mux tunnel, optional CDN)==> ArsPandServer -> target
```

This repository started as `example/mux-tunnelServer` of netRector (imported unchanged, renamed); its development continues here.

## Connection phases

1. **Handshake**: the client's header is **any bytes** (text with or without line ends, binary, blank lines inside); the server does not parse it and answers a `101` at once; ArsPandServer accepts every handshake.
2. **Authentication**: the client sends the user name and password of the VPN account as an **auth packet** (a jumble of bytes 0..254 of a different size and content every time); the tunnel is used only when the server
   accepts them, otherwise the connection is closed. The login also carries the **Device-ID** (8 random bytes per core, the same in every tunnel of it): tunnels of one device are one **session**, which asks the authenticator once and counts the bytes of all its tunnels. This version accepts any pair, only the accounts given with `--user NAME:PASS`, or asks a RADIUS server (`--radius-server`, see [docs/RADIUS.md](docs/RADIUS.md): authentication, periodic accounting and Disconnect/CoA through libEZRadius, one question per device session);
   the RADIUS authenticator (libEZRadius) and accounting will follow behind the same `Authenticator` interface.
3. **Mux**: Yamux streams, each carrying a SOCKS5 request.

Details and byte layouts: [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Build (static)

```sh
cmake -S . -B build
cmake --build build -j
# -> build/ArsPandServer (fully static executable)
```

netRector and BoringSSL are taken from `-DARSPANDSERVER_NETRECTOR_DIR=` / `-DARSPANDSERVER_BORINGSSL_DIR=`, else from the sibling
directories `../netRector` / `../boringssl`, else fetched from GitHub into `.deps/`. `-DARSPANDSERVER_STATIC=OFF` links dynamically
(sanitizer builds). arm64 cross build (Debian / Ubuntu): `-DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/linux-aarch64.cmake`
(needs `clang lld gcc-aarch64-linux-gnu g++-aarch64-linux-gnu`).

The GitHub workflow (`Build`, manual: Actions -> Run workflow) builds static executables for linux-x86_64 and linux-arm64, runs the tests
(`-DARSPANDSERVER_BUILD_TESTS=ON`, then `ctest`; Python 3 needed) on x86_64 and smoke-tests the arm64 binary under qemu.

The options and the original handshake description: `ArsPandServer --help`.
