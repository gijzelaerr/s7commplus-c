cmake_minimum_required(VERSION 3.16)
project(s7commplus VERSION 0.0.1 LANGUAGES C)

option(S7COMMPLUS_CXX "Build the C++17 wrapper, its tests and its decoder oracle" ON)
set(S7COMMPLUS_TLS "AUTO" CACHE STRING "TLS through OpenSSL: ON, OFF or AUTO (when OpenSSL is found)")

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  set(S7COMMPLUS_C_WARNINGS -Wall -Wextra -Wpedantic -Wconversion -Werror)
endif()

add_library(s7commplus
  src/buffer.c
  src/client.c
  src/codec.c
  src/crypto.c
  src/keyed.c
  src/legitimation.c
  src/notification.c
  src/pvalue.c
  src/session_key.c
  src/status.c
  src/text.c
  src/tls_openssl.c
  src/transport.c
  src/tree.c
  src/typeinfo.c
  src/vlq.c)
target_include_directories(s7commplus PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_compile_options(s7commplus PRIVATE ${S7COMMPLUS_C_WARNINGS})
if(WIN32)
  target_link_libraries(s7commplus PUBLIC ws2_32 bcrypt)
  target_compile_definitions(s7commplus PRIVATE _CRT_SECURE_NO_WARNINGS WIN32_LEAN_AND_MEAN)
endif()
if(NOT S7COMMPLUS_TLS STREQUAL "OFF")
  if(S7COMMPLUS_TLS STREQUAL "ON")
    find_package(OpenSSL 1.1.1 REQUIRED)
  else()
    find_package(OpenSSL 1.1.1)
  endif()
  if(OpenSSL_FOUND)
    target_link_libraries(s7commplus PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    target_compile_definitions(s7commplus PRIVATE S7COMMPLUS_HAVE_OPENSSL)
    message(STATUS "s7commplus: TLS through OpenSSL ${OPENSSL_VERSION}")
  else()
    message(STATUS "s7commplus: no OpenSSL found, building without TLS")
  endif()
endif()

add_executable(s7commplus-cli tools/cli.c)
target_link_libraries(s7commplus-cli PRIVATE s7commplus)
target_compile_options(s7commplus-cli PRIVATE ${S7COMMPLUS_C_WARNINGS})

add_executable(s7commplus-decode-oracle tools/decode_oracle.c)
target_link_libraries(s7commplus-decode-oracle PRIVATE s7commplus)
target_compile_options(s7commplus-decode-oracle PRIVATE ${S7COMMPLUS_C_WARNINGS})

# The C++ wrapper is header-only (include/s7commplus/*.hpp) over the C library.
if(S7COMMPLUS_CXX)
  enable_language(CXX)
  set(CMAKE_CXX_STANDARD 17)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    set(S7COMMPLUS_CXX_WARNINGS -Wall -Wextra -Wpedantic -Werror)
  endif()
  add_library(s7commplus_cpp INTERFACE)
  target_link_libraries(s7commplus_cpp INTERFACE s7commplus)
  add_executable(s7commplus-decode-oracle-cpp tools/decode_oracle_cpp.cpp)
  target_link_libraries(s7commplus-decode-oracle-cpp PRIVATE s7commplus_cpp)
  target_compile_options(s7commplus-decode-oracle-cpp PRIVATE ${S7COMMPLUS_CXX_WARNINGS})
  add_executable(s7commplus-example-cpp examples/read_write.cpp)
  target_link_libraries(s7commplus-example-cpp PRIVATE s7commplus_cpp)
  target_compile_options(s7commplus-example-cpp PRIVATE ${S7COMMPLUS_CXX_WARNINGS})
endif()

if(PROJECT_IS_TOP_LEVEL)
  enable_testing()
  add_executable(test_vlq tests/test_vlq.c)
  target_link_libraries(test_vlq PRIVATE s7commplus)
  add_test(NAME vlq COMMAND test_vlq)
  add_executable(test_codec tests/test_codec.c)
  target_link_libraries(test_codec PRIVATE s7commplus)
  target_include_directories(test_codec PRIVATE src)
  add_test(NAME codec COMMAND test_codec)
  add_executable(test_legitimation tests/test_legitimation.c)
  target_link_libraries(test_legitimation PRIVATE s7commplus)
  target_include_directories(test_legitimation PRIVATE src)
  add_test(NAME legitimation COMMAND test_legitimation)
  add_executable(test_typeinfo tests/test_typeinfo.c)
  target_link_libraries(test_typeinfo PRIVATE s7commplus)
  target_include_directories(test_typeinfo PRIVATE src tests)
  add_test(NAME typeinfo COMMAND test_typeinfo)
  add_executable(test_notification tests/test_notification.c)
  target_link_libraries(test_notification PRIVATE s7commplus)
  target_include_directories(test_notification PRIVATE src)
  add_test(NAME notification COMMAND test_notification)
  add_executable(test_session_key tests/test_session_key.c)
  target_link_libraries(test_session_key PRIVATE s7commplus)
  target_include_directories(test_session_key PRIVATE src)
  add_test(NAME session_key COMMAND test_session_key ${CMAKE_CURRENT_SOURCE_DIR}/tests/data/session_key_vectors.txt)
  if(S7COMMPLUS_CXX)
    add_executable(test_vlq_cpp tests/test_vlq_cpp.cpp)
    target_link_libraries(test_vlq_cpp PRIVATE s7commplus_cpp)
    target_compile_options(test_vlq_cpp PRIVATE ${S7COMMPLUS_CXX_WARNINGS})
    add_test(NAME vlq_cpp COMMAND test_vlq_cpp)
    add_executable(test_client_cpp tests/test_client_cpp.cpp)
    target_link_libraries(test_client_cpp PRIVATE s7commplus_cpp)
    target_compile_options(test_client_cpp PRIVATE ${S7COMMPLUS_CXX_WARNINGS})
    add_test(NAME client_cpp COMMAND test_client_cpp)
  endif()
endif()
