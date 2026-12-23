# ArsPandServer: notes for Claude

* Read `README.md` and `docs/` first. The client is ArsPandCore; the protocol (`docs/PROTOCOL.md`, `AuthPacket`) must stay
  compatible with it.
* **Every change of behaviour, options, panel or API updates the documents in the same PR** (`docs/GUIDE.md`, `docs/PANEL.md`,
  `docs/RADIUS.md`, `docs/PROTOCOL.md`, `README.md`). Raise `VERSION` in `CMakeLists.txt` for a new release.
* Documents and code comments are English. The owner writes Persian; answer in Persian script.
* No extra threads: work runs on netRector's reactors. The executable stays static (x86_64, arm64).
* A setting is one entry in `src/ConfigOptions.cpp` (command line, database and panel follow from it).
* The panel (`panel/`) looks like MikroBase (`ui/admin`), no build step; files are embedded at build time.
* GitHub Actions are manual (`workflow_dispatch`) only. The owner merges pull requests himself.
* Never log passwords; never disable TLS verification.
* Tests: `-DARSPANDSERVER_BUILD_TESTS=ON`, `ctest`.
