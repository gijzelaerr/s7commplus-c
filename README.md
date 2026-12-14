# s7commplus-c

An unofficial C11 implementation, with a header-only C++17 wrapper, of the Siemens S7CommPlus protocol (S7-1200 and
S7-1500), without dependencies in its core. Its codecs are
checked against the [lean-s7commplus](https://github.com/gijzelaerr/lean-s7commplus)
conformance corpus, the language-neutral cases generated from the Lean model.
The C++ wrapper (`include/s7commplus/*.hpp`) adds RAII types and exceptions over the
C API and lives here so that a fix in C reaches C++ in the same commit. Pass
`-DS7COMMPLUS_CXX=OFF` to build C only.

**Status:** started. The VLQ decoders, in C and through the C++ wrapper, pass the corpus's `u32`, `u64`, `i32` and `i64`
cases. There is no client yet. Do not connect this to production equipment: test only
against an isolated, non-safety-critical controller.

## Build

```console
cmake -S . -B build
cmake --build build
ctest --test-dir build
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
