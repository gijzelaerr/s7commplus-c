# Development

## Tests

```console
cmake -S . -B build -DS7COMMPLUS_TLS=ON -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="-fsanitize=address,undefined" -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined"
cmake --build build
ctest --test-dir build --output-on-failure
```

`ctest` runs byte-exact checks of the request encoders against bytes recorded from the
Python client, the reply parsers against malformed and truncated input, and the
SessionKey cryptography against known answers (`tests/data/session_key_vectors.txt`).

### Against the emulator

`integration/emulator_test.py` starts the Python emulator and drives the CLI and the C++
example against it: V1, TLS with a generated certificate, password-protected PLCs,
SessionKey sessions, browsing and subscriptions. CI pins the emulator's commit in
`S7COMMPLUS_EMULATOR_PIN` in `.github/workflows/ci.yml`.

```console
git clone https://github.com/gijzelaerr/s7commplus-python s7commplus
python -m pip install ./s7commplus
python integration/emulator_test.py --fixtures s7commplus/tests/fixtures \
  build/s7commplus-cli build/s7commplus-example-cpp
python integration/session_key_vectors.py --check   # regenerate the known answers and compare
```

### Conformance corpus

`CORPUS_PIN` names the s7commplus-lean commit whose `conformance/v1` corpus this library
must pass, and `CORPUS_KINDS` the decoder kinds it implements.

```console
git clone https://github.com/gijzelaerr/s7commplus-lean .corpus
git -C .corpus checkout "$(cat CORPUS_PIN)"
python .corpus/integration/conformance.py check-oracle --kinds "$(cat CORPUS_KINDS)" build/s7commplus-decode-oracle
python .corpus/integration/conformance.py check-oracle --kinds "$(cat CORPUS_KINDS)" build/s7commplus-decode-oracle-cpp
```

## Fixing a bug in every language

The same protocol is implemented in Python, Lean, C, Go, Rust and Java. A protocol bug is
fixed once for all of them:

1. Add a case that shows the bug to the s7commplus-lean conformance corpus (or a known
   answer to the Python reference) and fix the Lean model and the Python client.
2. The `corpus-bump` workflow in each port notices the new corpus every day and opens a
   pull request that moves `CORPUS_PIN`. That pull request fails until the port is fixed.
3. Fix the port on that pull request and merge it.

## API documentation

```console
doxygen
```

writes HTML to `build-docs/html` from the comments in `include/s7commplus/` and the pages
in `docs/`. CI builds it on every pull request.

## Releasing

1. Update `project(... VERSION ...)` in `CMakeLists.txt` and add a section to
   `CHANGELOG.md`.
2. Tag the commit `vX.Y.Z` and push the tag, or publish a GitHub release with that tag.

The `release` workflow then builds and tests on Linux, macOS and Windows and publishes a
GitHub release with the source archive and the `s7commplus-cli` binaries. It checks that
the tag matches the CMake version and needs no secrets.

## Stress test

`integration/stress.py` puts the client behind a proxy that delays, drops, repeats and damages the replies of the
s7commplus emulator, and checks that it never hangs, crashes or returns data of the wrong size, and that it recovers
(CI runs it once a week, not on pull requests). `--session` is `plain`, `sessionkey` or `tls`:

```console
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target s7commplus-stress
python integration/stress.py --session tls -- build/s7commplus-stress
```
