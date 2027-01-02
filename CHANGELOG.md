# Changelog

## Unreleased

- A V1 SessionKey session with a password echoes a SystemOMS version above 704 as 704. An S7-1200 on FW V4.7
  reports 897 and refuses the password otherwise (gijzelaerr/s7commplus-python#353, which reports it for a CPU 1214C).
  Tested against the emulator only, not on a PLC.
- `s7commplus_read_station_name()` reads the CPU's name in the TIA project and `s7commplus_read_network_parameters()` the IP address, subnet mask, router and
  PROFINET device name of its interface X1, as s7commplus-python does.
- A type-safe BLOB with flags 0, which attribute 7921 of a PLC's CPU object is, decodes. It made a read of every
  attribute of that object fail.

## 0.4.0 (2027-01-02)

- **Breaking:** the PLC's certificate is checked by default. With `use_tls`, `connect()` needs `tls_ca_file` or
  `tls_cert_fingerprint`; without one it returns `S7COMMPLUS_ERR_ARGUMENT`. It used to accept any certificate.

  *Upgrade note:* connect once on a network you trust with `s7commplus-cli --insecure HOST 102 info`, which prints the
  certificate's fingerprint, and set it as `tls_cert_fingerprint`. `tls_allow_untrusted = 1` keeps the old behaviour,
  with which someone on the network can pose as the PLC and read the password. In `s7commplus-cli`, `--tls` needs
  `--ca`, `--pin` or the new `--insecure`. `s7commplus_connect_options` has a new field, so code that uses it must be
  compiled again.
- The client asks the PLC for no ServerSession.Role. It asked for role 1, which TIA Portal uses, and
  an S7-1200 was reported to refuse one of the two while the other is connected
  (gijzelaerr/s7commplus-python#11). `session_role` in the connect options asks for a role; 1 is the old behaviour.
- `s7commplus-cli` refuses a data block number over 65535 and an offset over 32 bits in `read`, `write`, `read-multi` and
  `write-multi`. It cut them to their type, so a write to DB65537 went to DB1. The library takes a `uint16_t`.
- `s7commplus_read_identification` works on a CPU with no project loaded. Such a CPU answers the I&M1 to I&M3 reads with empty
  records, which was an error; their fields are now unset (gijzelaerr/s7commplus-python#352).
- New, as in s7commplus-python (gijzelaerr/s7commplus-python#357 to #365), in `s7commplus/program.h` unless it says
  otherwise, and as methods of the C++ `Client`:
  - `s7commplus_variable_retain()`, `_accessible()`, `_writable()` and `_visible()` (`typeinfo.h`) say whether a tag is
    retentive and what an HMI may do with it. `S7COMMPLUS_BLOCK_SFB` and `S7COMMPLUS_BLOCK_SFC` find system blocks, and
    `s7commplus_program_object_is_failsafe()` and `s7commplus_block_properties.is_failsafe` mark safety blocks.
  - `s7commplus_read_cycle_time()`, `s7commplus_read_memory_usage()` and `s7commplus_read_communication_limits()`.
  - `s7commplus_take_snapshot()` reads every value of a data block at once; `s7commplus_load_snapshot()` and
    `s7commplus_reset_to_start_values()` write a snapshot or the start values back. They need `session_role` 1, and no
    S7-1200 is known to accept them.
  - `s7commplus_read_text_lists()`, `s7commplus_read_languages()`, `s7commplus_read_alarm_texts()` and
    `s7commplus_read_alarm_classes()` read the texts the PLC holds, `s7commplus_decode_alarm_hmi_info()` the class and
    priority of an alarm. `s7commplus_client_read_alarms_with()` and `s7commplus_client_receive_alarm_notification_with()`
    fill in the texts of text lists.
  - `s7commplus_read_program_structure()` reads the folders the blocks are in.
  - `s7commplus_read_traces()`, `s7commplus_read_stored_traces()`, `s7commplus_create_trace()`,
    `s7commplus_set_trace_enabled()`, `s7commplus_delete_trace()` and `s7commplus_delete_stored_trace()`, and
    `s7commplus_create_block_watch()`, `s7commplus_receive_block_watch_result()` and `s7commplus_delete_block_watch()`.
    Installing these jobs, and loading a snapshot with this library, has run on the emulator only, never on a PLC.
  - `s7commplus-cli` has commands for all of them, and `--session-role`.

  *Upgrade note:* `s7commplus_variable`, `s7commplus_program_object` and `s7commplus_block_properties` have new fields, so
  code that uses them must be compiled again.
- Alarm texts of system diagnostics alarms, such as `@3W%d@`, are filled in, and `%x` shows a negative integer as the
  unsigned number of its bytes.
- An array with the flags 0x20 is read, as an S7-1500 sends its project languages.
- `s7commplus_browse` reads the type information of all data blocks in one request per 50
  blocks, where it sent a request for each.

## 0.3.0 (2026-12-25)

- A subscription with a credit limit in a V1 SessionKey session (S7-1200/1500 without TLS) grants
  more credit in a sealed frame. It was sent unsealed, so a PLC could stop notifying or close the
  session when the first credits were used up.
- macOS: writing to a connection the PLC has reset returns an error instead of ending the process
  with SIGPIPE.
- A reply in several fragments whose later fragments each carry only an HMAC of their own is
  accepted from an S7-1200 only. S7-1500 controllers and S7-PLCSIM chain the HMACs of a reply, so
  theirs must.
- A read of many items or tags sends up to 8 of the requests it is split into at once instead of
  waiting for each reply. Reading 800 values from lab PLCs over a VPN went from 3239 to 768 ms on an
  S7-1512SP, 3282 to 452 ms on an S7-1511-1 (TLS) and 5566 to 2718 ms on an S7-1215C.
  `s7commplus_client_set_max_parallel()` (CLI: `--max-parallel`) changes the number; 1 is the old
  behaviour. Writes still go one at a time.
- A read of a byte range whose answer is not the size that was asked for fails with `S7COMMPLUS_ERR_PROTOCOL`
  instead of returning the bytes.

## 0.2.0 (2026-12-23)

- An S7-1200 that names no public key, as a CPU 1215C on FW V4.0 (6ES7 215-1HG40-0XB0) does, now
  connects: the client tries the bundled S7-1200 keys and signs with the key inside the SecurityKey
  blob, as s7commplus does (gijzelaerr/s7commplus-python#335). Checked on
  that CPU, read-only: the tag list and 20 tag values equal those of the Python client.
- Password legitimation picks the new exchange for every S7-1200 G2, not only the order numbers
  ending in `50-0XB0`: the CPU 1216C/1217C G2 (`51-0XB0`) and every SIPLUS G2 got none at V4.2,
  so no password was sent. SIPLUS RAIL (`6AG2 ...`) order numbers are read too, as
  s7commplus does (gijzelaerr/s7commplus-python#327).
- The device table holds every CPU of TIA Portal V21.1's catalog (348 entries, was 76).
- The decoder oracles check all 44 kinds of the s7commplus-lean conformance corpus
  (was 12). Fixes for what the new kinds found, each now as strict as s7commplus-lean:
  - A GetMultiVariables or SetMultiVariables reply must end its value and error lists with
    item 0; a reply cut short was read as complete.
  - A read or write reply with a non-zero return value is decided refused before its item
    numbers are checked, and read reply values are read as s7commplus-lean does (flags 0x00,
    0x80, 0x10, 0x90 or 0x40); a NULL value next to an error is the only value an error may
    have.
  - A CreateObject reply whose objects are not a well-formed tree is refused.
  - A GetVarSubStreamed reply may carry any scalar after the zero marker.
  - Device strings are trimmed of 0x1c to 0x1f too, as Python's `str.strip` does.
  - A PLCSIM legitimation password may contain NUL bytes.
  - A SystemEvent's own trailer (`72 fe 00 00`) no longer fails the reply that follows it.
  - A message shorter than a reply header is refused as a short reply, not queued as a
    notification.
- Names of program objects, comment objects and blocks are read as UTF-8 first and as
  Latin-1 when they are not valid UTF-8, as the Python client does since its #326 (they were
  Latin-1, or lossy UTF-8 for blocks).
- A top-level Bool takes both its optimized and standard bit offsets from the
  BitoffsetinfoFlags, as the Python client does since its #310 (an S7-1500, FW V2.9); the
  optimized bit was read from the AttributeFlags.
- `s7commplus_program_object` gains `has_language`/`language`, `knowhow_protected` and
  `unlinked` (C++ `ProgramObject::language`, `knowhow_protected`, `unlinked`), read when the
  reply carries them. `s7commplus_block_text` gains `lcid`, `raw` and `raw_size`. Both
  structs grew: rebuild code that uses them (ABI change).
- The emulator tests run against s7commplus-python master (cc507c0).
- Browsing, `s7commplus_list_datablocks` and `s7commplus_program_object_is_datablock` include
  technology-object data blocks (ClassId 4600), such as a SpeedAxis. New:
  `S7COMMPLUS_DB_KIND_TECHNOLOGY_OBJECT`.
- Fixed: when two lost subscriptions had the same old id, which can happen after a second
  reconnect, only one of them was recreated and the other was silently forgotten.
- The conformance corpus is that of s7commplus-lean v0.3.0.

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
- V1 SessionKey sessions send data requests with the V2 ObjectQualifier, as the Python client
  does, and a PLC that names no key gets the bundled keys of its family one by one, also when it
  resets the connection on a wrong one (checked on a CPU 1512SP F-1 PN, FW V1.8.4)
- A DTL reads and writes by name as a DATE_TIME with all nine fraction digits
