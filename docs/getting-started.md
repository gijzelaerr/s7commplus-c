# Getting started

## Requirements

- A C11 compiler (GCC, Clang or MSVC) and CMake 3.21 or later
- A C++17 compiler for the C++ wrapper (optional)
- OpenSSL 1.1.1 or later for TLS (optional). Everything else, including the SessionKey
  cryptography, is built in.

## Build

```console
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build
```

| CMake option | Default | Meaning |
|---|---|---|
| `S7COMMPLUS_TLS` | `AUTO` | `ON` requires OpenSSL, `OFF` builds without TLS, `AUTO` uses OpenSSL when CMake finds it |
| `S7COMMPLUS_CXX` | `ON` | build the C++17 wrapper, its tests and its decoder oracle |
| `BUILD_SHARED_LIBS` | `OFF` | build `libs7commplus` as a shared library |

When this project is the top-level project, warnings are errors. On macOS point CMake
at Homebrew's OpenSSL with `-DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"`.

## Install

```console
cmake --install build --prefix /usr/local
```

This installs the library, the headers under `include/s7commplus/`, the
`s7commplus-cli` tool, a CMake package and a pkg-config file.

## Use it from CMake

After installing:

```cmake
find_package(s7commplus 0.3 REQUIRED)
target_link_libraries(my_app PRIVATE s7commplus::s7commplus)  # C
target_link_libraries(my_app PRIVATE s7commplus::cpp)         # C++ wrapper
```

Or without installing, straight from the source:

```cmake
include(FetchContent)
FetchContent_Declare(s7commplus
  GIT_REPOSITORY https://github.com/gijzelaerr/s7commplus-c
  GIT_TAG v0.3.0)
FetchContent_MakeAvailable(s7commplus)
target_link_libraries(my_app PRIVATE s7commplus::s7commplus)
```

## Use it with pkg-config

```console
cc main.c $(pkg-config --cflags --libs s7commplus)
```

Add `--static` when linking the static library with TLS, so that OpenSSL comes along.

## Headers

`#include <s7commplus/s7commplus.h>` brings in the whole C API and
`#include <s7commplus/s7commplus.hpp>` the C++ wrapper. The library's version is in
`S7COMMPLUS_VERSION_STRING` at compile time and `s7commplus_version()` at run time.
