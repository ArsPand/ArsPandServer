# ArsPandServer

Exit side of the ArsPand VPN tunnels. It accepts mux tunnels from ArsPandCore (directly or through a CDN),
performs every SOCKS5 `CONNECT` / UDP request carried by a mux stream and relays the data back. Linux only, built on
[netRector](https://github.com/crazyfull/netRector) (epoll, one reactor thread per CPU core by default).

```
app -> SOCKS5 -> ArsPandCore ==(mux tunnel, optional CDN)==> ArsPandServer -> target
```

This repository started as `example/mux-tunnelServer` of netRector (imported unchanged, renamed); its development continues here.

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

The GitHub workflow (`Build`, manual: Actions -> Run workflow) builds static executables for linux-x86_64 and linux-arm64.

The options and the original handshake description: `ArsPandServer --help`.
