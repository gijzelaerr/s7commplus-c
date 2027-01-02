cmake_minimum_required(VERSION 3.21...3.31)
project(s7commplus
  VERSION 0.3.0
  DESCRIPTION "An unofficial S7CommPlus client for Siemens S7-1200 and S7-1500 PLCs"
  HOMEPAGE_URL "https://github.com/gijzelaerr/s7commplus-c"
  LANGUAGES C)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(S7COMMPLUS_CXX "Build the C++17 wrapper, its tests and its decoder oracle" ON)
set(S7COMMPLUS_TLS "AUTO" CACHE STRING "TLS through OpenSSL: ON, OFF or AUTO (when OpenSSL is found)")

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  set(S7COMMPLUS_C_WARNINGS -Wall -Wextra -Wpedantic -Wconversion -Werror)
endif()

add_library(s7commplus
  src/blob.c
  src/block.c
  src/buffer.c
  src/client.c
  src/codec.c
  src/comments.c
  src/device.c
  src/inflate.c
  src/crypto.c
  src/keyed.c
  src/legitimation.c
  src/notification.c
  src/pvalue.c
  src/pyobject.c
  src/session_key.c
  src/plcsim.c
  src/client_program.c
  src/program.c
  src/status.c
  src/text.c
  src/tls_openssl.c
  src/transport.c
  src/tree.c
  src/typeinfo.c
  src/values.c
  src/vlq.c
  src/xml.c)
add_library(s7commplus::s7commplus ALIAS s7commplus)
target_include_directories(s7commplus PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
                                             $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
                                             $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
set_target_properties(s7commplus PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION ${PROJECT_VERSION_MAJOR}
                                            WINDOWS_EXPORT_ALL_SYMBOLS ON)
configure_file(include/s7commplus/version.h.in include/s7commplus/version.h @ONLY)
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

add_executable(s7commplus-cli tools/cli.c tools/cli_program.c)
target_link_libraries(s7commplus-cli PRIVATE s7commplus)
target_compile_options(s7commplus-cli PRIVATE ${S7COMMPLUS_C_WARNINGS})

add_executable(s7commplus-decode-oracle tools/decode_oracle.c tools/oracle_kinds.c tools/oracle_program.c)
target_link_libraries(s7commplus-decode-oracle PRIVATE s7commplus)
target_compile_options(s7commplus-decode-oracle PRIVATE ${S7COMMPLUS_C_WARNINGS})

add_executable(s7commplus-blob-oracle tools/blob_oracle.c)
target_link_libraries(s7commplus-blob-oracle PRIVATE s7commplus)
target_compile_options(s7commplus-blob-oracle PRIVATE ${S7COMMPLUS_C_WARNINGS})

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
  add_library(s7commplus::cpp ALIAS s7commplus_cpp)
  target_link_libraries(s7commplus_cpp INTERFACE s7commplus)
  target_compile_features(s7commplus_cpp INTERFACE cxx_std_17)
  add_executable(s7commplus-decode-oracle-cpp tools/decode_oracle_cpp.cpp tools/oracle_kinds.c tools/oracle_program.c)
  target_link_libraries(s7commplus-decode-oracle-cpp PRIVATE s7commplus_cpp)
  target_compile_options(s7commplus-decode-oracle-cpp PRIVATE ${S7COMMPLUS_CXX_WARNINGS})
  add_executable(s7commplus-example-cpp examples/read_write.cpp)
  target_link_libraries(s7commplus-example-cpp PRIVATE s7commplus_cpp)
  target_compile_options(s7commplus-example-cpp PRIVATE ${S7COMMPLUS_CXX_WARNINGS})
endif()

# Installation: the library, the headers, the CLI and a CMake package, so that
# find_package(s7commplus) gives s7commplus::s7commplus (C) and s7commplus::cpp (C++).
set(S7COMMPLUS_INSTALL_TARGETS s7commplus)
if(S7COMMPLUS_CXX)
  list(APPEND S7COMMPLUS_INSTALL_TARGETS s7commplus_cpp)
  set_target_properties(s7commplus_cpp PROPERTIES EXPORT_NAME cpp)
endif()
install(TARGETS ${S7COMMPLUS_INSTALL_TARGETS} EXPORT s7commplus-targets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS s7commplus-cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(DIRECTORY include/s7commplus DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
        FILES_MATCHING PATTERN "*.h" PATTERN "*.hpp")
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/include/s7commplus/version.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/s7commplus)
set(S7COMMPLUS_CMAKE_DIR ${CMAKE_INSTALL_LIBDIR}/cmake/s7commplus)
install(EXPORT s7commplus-targets NAMESPACE s7commplus:: DESTINATION ${S7COMMPLUS_CMAKE_DIR})
if(OpenSSL_FOUND)
  set(S7COMMPLUS_WITH_OPENSSL ON)
  set(S7COMMPLUS_PC_REQUIRES "libssl libcrypto")
else()
  set(S7COMMPLUS_WITH_OPENSSL OFF)
  set(S7COMMPLUS_PC_REQUIRES "")
endif()
configure_package_config_file(cmake/s7commplus-config.cmake.in
                              ${CMAKE_CURRENT_BINARY_DIR}/s7commplus-config.cmake
                              INSTALL_DESTINATION ${S7COMMPLUS_CMAKE_DIR})
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/s7commplus-config-version.cmake
                                 COMPATIBILITY SameMinorVersion)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/s7commplus-config.cmake
              ${CMAKE_CURRENT_BINARY_DIR}/s7commplus-config-version.cmake
        DESTINATION ${S7COMMPLUS_CMAKE_DIR})
# Relative to the .pc file, so that `cmake --install --prefix DIR` gives a working file.
if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}" OR IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
  set(S7COMMPLUS_PC_PREFIX "${CMAKE_INSTALL_PREFIX}")
  set(S7COMMPLUS_PC_LIBDIR "${CMAKE_INSTALL_FULL_LIBDIR}")
  set(S7COMMPLUS_PC_INCLUDEDIR "${CMAKE_INSTALL_FULL_INCLUDEDIR}")
else()
  file(RELATIVE_PATH S7COMMPLUS_PC_UP "/root/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "/root")
  string(REGEX REPLACE "/$" "" S7COMMPLUS_PC_UP "${S7COMMPLUS_PC_UP}")
  set(S7COMMPLUS_PC_PREFIX "\${pcfiledir}/${S7COMMPLUS_PC_UP}")
  set(S7COMMPLUS_PC_LIBDIR "\${prefix}/${CMAKE_INSTALL_LIBDIR}")
  set(S7COMMPLUS_PC_INCLUDEDIR "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
endif()
configure_file(cmake/s7commplus.pc.in ${CMAKE_CURRENT_BINARY_DIR}/s7commplus.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/s7commplus.pc DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
install(FILES LICENSE LICENSE-HarpoS7 DESTINATION ${CMAKE_INSTALL_DOCDIR})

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
  add_executable(test_blob tests/test_blob.c)
  target_link_libraries(test_blob PRIVATE s7commplus)
  target_include_directories(test_blob PRIVATE src)
  add_test(NAME blob COMMAND test_blob)
  add_executable(test_block tests/test_block.c)
  target_link_libraries(test_block PRIVATE s7commplus)
  target_include_directories(test_block PRIVATE src)
  add_test(NAME block COMMAND test_block)
  add_executable(test_comments tests/test_comments.c)
  target_link_libraries(test_comments PRIVATE s7commplus)
  add_test(NAME comments COMMAND test_comments)
  add_executable(test_device tests/test_device.c)
  target_link_libraries(test_device PRIVATE s7commplus)
  target_include_directories(test_device PRIVATE src)
  add_test(NAME device COMMAND test_device)
  add_executable(test_values tests/test_values.c)
  target_link_libraries(test_values PRIVATE s7commplus)
  target_include_directories(test_values PRIVATE src)
  add_test(NAME values COMMAND test_values)
  add_executable(test_typeinfo tests/test_typeinfo.c)
  target_link_libraries(test_typeinfo PRIVATE s7commplus)
  target_include_directories(test_typeinfo PRIVATE src tests)
  add_test(NAME typeinfo COMMAND test_typeinfo)
  add_executable(test_notification tests/test_notification.c)
  target_link_libraries(test_notification PRIVATE s7commplus)
  target_include_directories(test_notification PRIVATE src)
  add_test(NAME notification COMMAND test_notification)
  add_executable(test_program tests/test_program.c)
  target_link_libraries(test_program PRIVATE s7commplus)
  target_include_directories(test_program PRIVATE src)
  target_compile_options(test_program PRIVATE ${S7COMMPLUS_C_WARNINGS})
  add_test(NAME program COMMAND test_program ${CMAKE_CURRENT_SOURCE_DIR}/tests/data/lab_program.txt)
  add_executable(test_session_key tests/test_session_key.c)
  target_link_libraries(test_session_key PRIVATE s7commplus)
  target_include_directories(test_session_key PRIVATE src)
  add_test(NAME session_key COMMAND test_session_key ${CMAKE_CURRENT_SOURCE_DIR}/tests/data/session_key_vectors.txt)
  # Driven by integration/stress.py, not by ctest.
  add_executable(s7commplus-stress tests/stress.c)
  target_link_libraries(s7commplus-stress PRIVATE s7commplus)
  target_compile_options(s7commplus-stress PRIVATE ${S7COMMPLUS_C_WARNINGS})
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
