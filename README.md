# s7commplus-c

An unofficial C11 implementation, with a header-only C++17 wrapper, of the Siemens S7CommPlus protocol (S7-1200 and
S7-1500), without dependencies in its core. Its codecs are
checked against the [lean-s7commplus](https://github.com/gijzelaerr/lean-s7commplus)
conformance corpus, the language-neutral cases generated from the Lean model.
The C++ wrapper (`include/s7commplus/*.hpp`) adds RAII types and exceptions over the
C API and lives here so that a fix in C reaches C++ in the same commit. Pass
`-DS7COMMPLUS_CXX=OFF` to build C only.

**Status:** a working client for S7CommPlus V1 (without the SessionKey handshake) and for
V2 over TLS: the session setup, DB and memory-area reads and writes by byte offset (one item
or many, split by the batch limits), symbolic reads and writes by LID path, and EXPLORE. It
is tested against the [s7commplus](https://github.com/gijzelaerr/s7commplus) emulator on
Linux, macOS and Windows, not yet against a real PLC. Still to come: browsing and tag names,
the V1 SessionKey handshake and V3 integrity, password legitimation, subscriptions and
alarms. Do not connect this to production equipment: test only against an isolated,
non-safety-critical controller.

## Build

```console
cmake -S . -B build
cmake --build build
ctest --test-dir build
```

TLS uses OpenSSL 1.1.1 or later: `-DS7COMMPLUS_TLS=AUTO` (the default) builds with it when
CMake finds it, `ON` requires it and `OFF` leaves it out. The rest of the library has no
dependencies.

## Use

```c
#include <s7commplus/s7commplus.h>

s7commplus_connect_options options;
s7commplus_connect_options_init(&options);
options.host = "192.168.0.1";
options.use_tls = 1;            /* V2 and V3 PLCs; leave 0 for V1 */

s7commplus_client *client = s7commplus_client_new();
if (s7commplus_client_connect(client, &options) != S7COMMPLUS_OK) {
    fprintf(stderr, "%s\n", s7commplus_client_last_error(client));
}
uint8_t data[4];
s7commplus_db_read(client, 1, 0, data, sizeof data);
s7commplus_client_free(client); /* disconnects */
```

```cpp
#include <s7commplus/s7commplus.hpp>

s7commplus::Client client;
client.connect({"192.168.0.1"});
std::vector<std::uint8_t> data = client.db_read(1, 0, 4);  // throws s7commplus::Error
client.db_write(1, 0, {0x01, 0x02, 0x03, 0x04});
```

`s7commplus-cli` runs the same operations from the command line, for example
`s7commplus-cli --tls 192.168.0.1 102 read 1 0 4`; see `tools/cli.c` for its commands.

## Tests

`ctest` runs byte-exact checks of the request encoders against the Python reference's
bytes and the reply parsers against malformed and truncated input. CI also runs
`integration/emulator_test.py`, which starts the Python emulator (V1, and V2 over TLS with
a generated certificate) and drives the CLI and the C++ example against it:

```console
python -m pip install "s7commplus @ git+https://github.com/gijzelaerr/s7commplus"
python integration/emulator_test.py build/s7commplus-cli build/s7commplus-example-cpp
```

## Conformance

`CORPUS_PIN` is the lean-s7commplus commit whose `conformance/v1` corpus this library
must pass, and `CORPUS_KINDS` lists the decoder kinds it implements so far. CI runs:

```console
python lean-s7commplus/integration/conformance.py check-oracle --kinds "$(cat CORPUS_KINDS)" build/s7commplus-decode-oracle
python lean-s7commplus/integration/conformance.py check-oracle --kinds "$(cat CORPUS_KINDS)" build/s7commplus-decode-oracle-cpp
```

A scheduled workflow opens a pull request when the corpus changes. A fix for a bug
starts as a corpus case in lean-s7commplus, so it fails here, in the other ports and in
s7commplus until each is fixed.

## Licence

MIT. Code derived from Python s7commplus keeps its attribution; the V1 SessionKey
code, when added, derives from HarpoS7 (MIT) and will carry its notice.
