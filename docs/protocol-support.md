# Protocol support

The reference for behaviour is the Python
[s7commplus](https://github.com/gijzelaerr/s7commplus-python) client. This page compares
this library with it.

## Sessions

| | Status |
|---|---|
| V1 (no integrity) | supported |
| V1 with the SessionKey handshake, V3 HMAC integrity, fragment HMAC chains | supported for key families 00 and 01 (real S7-1200/1500); data requests use the V2 ObjectQualifier, as the Python client does |
| SessionKey with S7-PLCSIM Advanced (key family 03, P-256) | supported; checked byte for byte against the Python client and run against its emulator, not yet against PLCSIM itself |
| SessionKey renewal | supported, every 25 minutes or on demand (not on PLCSIM, which resets the connection) |
| V2/V3 over TLS 1.3 inside COTP | supported (OpenSSL) |
| Certificate verification and fingerprint pinning, client certificates | supported |
| Password legitimation, legacy and new exchange, UMAC users | supported over TLS and SessionKey |

## Operations

| Operation | Status |
|---|---|
| DB and memory-area reads and writes by byte offset, single and multi-item, batch splitting | supported |
| Symbolic reads and writes by LID path | supported |
| EXPLORE | supported |
| Program objects, data blocks, browse (tag names, access sequences, datatypes, offsets) | supported |
| Data subscriptions, credit handling, diagnostics | supported |
| Alarm subscriptions, alarm notifications with texts, active alarms | supported |
| Tag reads and writes by name, raw and typed, with a tag catalog | supported (structs and arrays: by their leaves) |
| Program-change check of the tag catalog (`refresh_caches_if_program_changed`) | supported |
| CPU state, RUN/STOP, PLC clock, identification (I&M0-3, module name) | supported |
| Device info (order number, firmware, module name, family) and session info (OMS versions, roles) | supported |
| Reconnect, resubscribe, automatic reconnect of reads | supported |
| XML metadata: zlib streams with Siemens preset dictionaries, `explore_xml` | supported (the LGPL dictionaries are loaded at runtime, not shipped) |
| Block properties (sizes, times, titles, comments, IdentES header, data block kind) | supported |
| TIA comments, resolved onto variable names (`get_comments`) | supported (experimental, as in the Python client) |
| Tag details (retain, accessible, writable, visible), SFBs, SFCs and failsafe blocks | supported |
| Station name and network parameters | supported |
| Cycle time, memory usage, communication limits | supported |
| Text lists, project languages, configured alarm texts, alarm classes, program folders | supported (experimental, as in the Python client) |
| Data block snapshots: take, load, reset to start values | supported (loading needs session role 1; no S7-1200 is known to accept it) |
| Trace jobs, stored measurements, block watches | supported (reads tried on PLCs without any; installing jobs was never run on a PLC) |
| Subscription callbacks | supported (they run inside `receive_notification`) |
| Block upload and download | not implemented (not in the Python client either) |

## Testing

- The decoders pass the [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean)
  conformance corpus for every kind listed in `CORPUS_KINDS`.
- The client runs against the Python emulator on Linux, macOS and Windows: V1, TLS,
  password-protected PLCs of both exchanges, SessionKey sessions of both key families,
  browsing (also with type information captured from an S7-1500), subscriptions, and
  reconnects against an emulator that resets the connection after every read.
- Blob decompression is compared with the Python client's on generated streams for all 19
  preset dictionaries (whole, cut short, corrupted, embedded) and on EXPLORE replies captured
  from a CPU 1512SP (`integration/blob_test.py`). Block properties and the XML reader are
  compared the same way on built, cut and corrupted replies and the CPU 1512SP captures
  (`integration/block_test.py`), and against the emulator. Comment resolution is compared on
  generated programs (interfaces with Structs, arrays, sections, UDT and FB members, instance
  DBs and process areas, plus cut and corrupted replies) including the `find` fallbacks
  (`integration/comments_test.py`), and against the emulator.
- Alarms are tested against captured and reference-built frames, because the emulator
  refuses alarm subscriptions.
- **Real S7-1200 and S7-1500 CPUs have been tested with reads only.** Use an isolated, non-safety-critical controller.
