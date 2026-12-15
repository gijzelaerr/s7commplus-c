# Changelog

## Unreleased

- V1 SessionKey sessions send data requests (reads, writes, subscription and alarm deletes)
  with the V2 ObjectQualifier, as the Python client does; a CPU 1512SP F-1 PN with FW V1.8.4
  resets the connection on the V1 layout
- When a PLC names no key and resets the connection on a wrong one, the client now goes on to
  the next bundled key of the family instead of giving up
- `s7commplus_read_value` and `s7commplus_write_value` (and the CLI's `read-value` and
  `write-value`) take the name of a DTL, which the tag list holds as its eight members, as a
  DATE_TIME with all nine fraction digits

## 0.1.0 (2026-12-15)

The first release.

- C11 client for S7CommPlus V1, V1 with the SessionKey handshake and V3 HMAC integrity
  (key families 00 and 01, and 03 for S7-PLCSIM Advanced), and V2/V3 over TLS inside COTP
- Password legitimation over TLS and SessionKey sessions (legacy and new exchange, UMAC users)
- DB and memory-area reads and writes, multi-item requests with batch splitting,
  symbolic access, EXPLORE
- Browsing of program objects, data blocks and tags from the PLC's type information
- Data subscriptions and alarms, with subscription callbacks that survive a resubscribe
- Tag reads and writes by name, as raw bytes or typed values (`s7commplus/values.h`), and a
  program-change check that browses again after a download
- CPU operating state and RUN/STOP, the PLC clock, and the CPU's identification
- Device info from the device string (module names from the Python client's table) and session
  info: OMS versions, ServerSession role and roles
- Reconnect, resubscribe and automatic reconnect of reads
- zlib decompression of the PLC's XML metadata with the Siemens preset dictionaries
  (loaded at runtime from a directory, not shipped) and `s7commplus_explore_xml`
- Block properties: sizes, times, titles, comments, the IdentES header and a data block's kind
- TIA comments resolved onto variable names, with the fallbacks from an element to its array
  (`s7commplus/comments.h`)
- Header-only C++17 wrapper
- `s7commplus-cli` command-line client
- CMake package (`find_package(s7commplus)`), pkg-config file and Doxygen API reference
