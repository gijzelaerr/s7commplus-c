# s7commplus-c

[![CI](https://github.com/gijzelaerr/s7commplus-c/actions/workflows/ci.yml/badge.svg)](https://github.com/gijzelaerr/s7commplus-c/actions/workflows/ci.yml)

An unofficial S7CommPlus client for Siemens S7-1200 and S7-1500 PLCs, written in C11
with a header-only C++17 wrapper. The core has no dependencies; TLS uses OpenSSL.

- S7CommPlus V1, V1 with the SessionKey handshake (also S7-PLCSIM Advanced), V2 over TLS and V3 integrity
- DB and memory-area reads and writes, browsing, and typed reads and writes of tags by name
- Password legitimation, data subscriptions and alarms
- CPU state, RUN/STOP, the PLC clock and identification
- Block properties and TIA comments from the PLC's compressed XML metadata
- Text lists, program folders, cycle time and memory, data block snapshots and trace jobs
- Codecs checked against the [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean)
  conformance corpus; client tested against the
  [s7commplus](https://github.com/gijzelaerr/s7commplus-python) emulator on Linux, macOS and Windows

> [!WARNING]
> This is an unofficial implementation, not a Siemens product. It has been tested against the
> s7commplus-python emulator and, for reads only, against real S7-1200 and S7-1500 CPUs. Use it only with an
> isolated, non-safety-critical controller.

## Install

```console
cmake -S . -B build
cmake --build build
ctest --test-dir build
cmake --install build
```

[Getting started](docs/getting-started.md) covers the build options and using the library
from CMake or pkg-config.

## Quick start

```c
#include <s7commplus/s7commplus.h>

s7commplus_connect_options options;
s7commplus_connect_options_init(&options);
options.host = "192.168.0.1";

s7commplus_client *client = s7commplus_client_new();
if (s7commplus_client_connect(client, &options) == S7COMMPLUS_OK) {
    uint8_t data[4];
    s7commplus_db_read(client, 1, 0, data, sizeof data);
}
s7commplus_client_free(client);
```

```cpp
#include <s7commplus/s7commplus.hpp>

s7commplus::Client client;
client.connect({"192.168.0.1"});
auto data = client.db_read(1, 0, 4);  // throws s7commplus::Error
```

## Documentation

- [Getting started](docs/getting-started.md): build options, installing, using it from CMake or pkg-config
- [Usage guide](docs/usage.md): connecting, TLS, passwords, reads and writes, browsing, subscriptions, alarms
- [Command-line client](docs/cli.md)
- [Protocol support](docs/protocol-support.md): what works, what is missing
- [Development](docs/development.md): tests, the conformance corpus, releases

The API reference is generated with Doxygen (`doxygen` in the repository root) from the
comments in [`include/s7commplus/`](include/s7commplus).

## Feedback

Tried it on a real PLC? [Tell us how it went](https://github.com/gijzelaerr/s7commplus-c/issues/new?template=plc-report.yml),
also when everything worked: it shows which CPUs and firmware versions the library works with. For anything that
fails, open a [bug report](https://github.com/gijzelaerr/s7commplus-c/issues/new?template=bug.yml).

## Related projects

This project is one of a family of open-source Siemens S7 libraries and tools:

**Classic S7 (S7-300/400, and PUT/GET on S7-1200/1500)**

- [python-snap7](https://github.com/gijzelaerr/python-snap7): Python client, server emulator and tools (`pip install python-snap7`).
- [s7-lean](https://github.com/gijzelaerr/s7-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the other implementations.
- [s7-c](https://github.com/gijzelaerr/s7-c): C11 client, server and tools with a header-only C++17 wrapper.
- [s7-go](https://github.com/gijzelaerr/s7-go): Go client, server and tools.
- [s7-rust](https://github.com/gijzelaerr/s7-rust): Rust client, server and tools.
- [s7-java](https://github.com/gijzelaerr/s7-java): Java client, server and tools.
- [s7-dotnet](https://github.com/gijzelaerr/s7-dotnet): C# client, server and tools for .NET.
- [s7-node](https://github.com/gijzelaerr/s7-node): TypeScript client, server and tools for Node.js.

**S7CommPlus (S7-1200/1500)**

- [s7commplus-python](https://github.com/gijzelaerr/s7commplus-python): Python client and server emulator (`pip install s7commplus`); the behavioural reference for the other implementations.
- [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the other implementations.
- [s7commplus-go](https://github.com/gijzelaerr/s7commplus-go): Go client.
- [s7commplus-rust](https://github.com/gijzelaerr/s7commplus-rust): Rust client.
- [s7commplus-java](https://github.com/gijzelaerr/s7commplus-java): Java client.
- [s7commplus-dotnet](https://github.com/gijzelaerr/s7commplus-dotnet): C# client for .NET.
- [s7commplus-node](https://github.com/gijzelaerr/s7commplus-node): TypeScript client for Node.js.

**Other S7CommPlus libraries**

- [S7CommPlusDriver](https://github.com/thomas-v2/S7CommPlusDriver) (C#, LGPL-3.0) by Thomas Wiens: much of the public knowledge of the protocol comes from it and from his Wireshark dissector, including ids and the zlib preset dictionaries that the libraries above use.
- [dotnetprojects/S7CommPlusDriver](https://github.com/dotnetprojects/S7CommPlusDriver) (C#, LGPL-3.0): a further developed version of it, with text lists, trace jobs and an online block view among its additions.
- [node-projects/s7commplus](https://github.com/node-projects/s7commplus) (TypeScript, LGPL-3.0): a port of that version to Node.js.
- [S7CommRust](https://github.com/sullibar/S7CommRust) (Rust, LGPL-3.0): a port of S7CommPlusDriver to Rust.
- [HarpoS7](https://github.com/bonk-dev/HarpoS7) (C#, MIT): the authentication of PLCs without TLS; the V1 SessionKey code of the libraries above derives from it.

**Applications, research and test material**

- [ha-s7](https://github.com/gijzelaerr/ha-s7): Home Assistant integration built on python-snap7 and s7commplus-python.
- [s7-ground-truth](https://github.com/gijzelaerr/s7-ground-truth): TIA Portal test project with expected values, for checking S7 client libraries against real PLCs.
- [s7commplus-research](https://github.com/gijzelaerr/s7commplus-research): Research behind the V1 SessionKey implementation of s7commplus-python.

## License

MIT; see [LICENSE](LICENSE). The V1 SessionKey code derives from
[HarpoS7](https://github.com/bonk-dev/HarpoS7) (MIT); its notice is in
[LICENSE-HarpoS7](LICENSE-HarpoS7).
