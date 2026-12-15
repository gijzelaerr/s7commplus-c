# s7commplus-c

[![CI](https://github.com/gijzelaerr/s7commplus-c/actions/workflows/ci.yml/badge.svg)](https://github.com/gijzelaerr/s7commplus-c/actions/workflows/ci.yml)

An unofficial S7CommPlus client for Siemens S7-1200 and S7-1500 PLCs, written in C11
with a header-only C++17 wrapper. The core has no dependencies; TLS uses OpenSSL.

- S7CommPlus V1, V1 with the SessionKey handshake (also S7-PLCSIM Advanced), V2 over TLS and V3 integrity
- DB and memory-area reads and writes, browsing, and typed reads and writes of tags by name
- Password legitimation, data subscriptions and alarms
- CPU state, RUN/STOP, the PLC clock and identification
- Block properties and TIA comments from the PLC's compressed XML metadata
- Codecs checked against the [lean-s7commplus](https://github.com/gijzelaerr/lean-s7commplus)
  conformance corpus; client tested against the
  [s7commplus](https://github.com/gijzelaerr/s7commplus-python) emulator on Linux, macOS and Windows

> This is not a Siemens product and it has not been tested against a real PLC yet. Use it
> only with an isolated, non-safety-critical controller.

## Quick start

```console
cmake -S . -B build
cmake --build build
ctest --test-dir build
```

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

## Licence

MIT, see [LICENSE](LICENSE). The V1 SessionKey code derives from
[HarpoS7](https://github.com/bonk-dev/HarpoS7) (MIT); its notice is in
[LICENSE-HarpoS7](LICENSE-HarpoS7).
