# Command-line client

`s7commplus-cli` runs the library's operations from a shell. The integration tests use
it too.

```console
s7commplus-cli [OPTIONS] HOST PORT COMMAND [ARGS...]
s7commplus-cli --version
```

The password for legitimation comes from the `S7COMMPLUS_PASSWORD` environment variable,
so it stays out of the process list.

## Options

| Option | Meaning |
|---|---|
| `--tls` | connect over TLS (V2 and V3 PLCs); needs `--ca`, `--pin` or `--insecure` |
| `--auto-reconnect` | retry a read once on a new session after a lost connection |
| `--ca FILE` | verify the PLC certificate against this PEM CA |
| `--pin SHA256HEX` | pin the PLC certificate's SHA-256 |
| `--insecure` | connect over TLS and accept any certificate when there is no `--ca` and no `--pin`; prints the certificate's SHA-256 to pin |
| `--cert FILE`, `--key FILE` | client certificate and key |
| `--timeout MS` | connect and request timeout |
| `--tsap NAME` | called TSAP (default `SIMATIC-ROOT-HMI`) |
| `--user NAME` | UMAC user for the password |
| `--max-items N`, `--max-bytes N` | batch limits for multi-item requests |
| `--max-parallel N` | requests of one large read on their way at once (default 8) |
| `--session-key-fingerprint FF:HHHHHHHHHHHHHHHH` | public key for a SessionKey PLC that names only its key family |
| `--session-role N` | the ServerSession role to ask for: 1 is TIA Portal's, 2 an HMI's (default: none) |
| `--zlib-dicts DIR` | load the preset dictionaries for `explore-xml` from this directory |

## Commands

| Command | Output |
|---|---|
| `info` | protocol version, session id, TLS, device, protection level, session key |
| `read DB START SIZE` | hex of the bytes |
| `write DB START HEX` | |
| `read-multi DB:START:SIZE...` | one line per item: hex or `error 0x...` |
| `write-multi DB:START:HEX...` | one line per item: `ok` or `error 0x...` |
| `area-read AREA START SIZE`, `area-write AREA START HEX` | `AREA`: `I`, `Q`, `M` or a number |
| `read-symbolic AREA LID,LID,... [CRC]` | hex of the value |
| `write-symbolic AREA LID,LID,... TYPE VALUE` | |
| `read-tag NAME`, `write-tag NAME HEX` | a browsed tag's raw bytes |
| `read-value NAME`, `write-value NAME VALUE` | a tag's typed value (`true`, `-5`, `1.5`, text, `2024-02-29`, `2024-02-29T13:45:30.123`) |
| `explore ID [ATTR,...]` | hex of the reply |
| `explore-xml ID [ATTR,...]` | the decompressed XML of the reply, or `none` |
| `block-properties TYPE NAME\|NUMBER` | `FIELD<TAB>VALUE` lines; `TYPE` is `DB`, `FB`, `FC`, `OB`, `SFB` or `SFC` |
| `comments [NAME...]` | every `NAME<TAB>LANGUAGE<TAB>TEXT`, or `NAME<TAB>TEXT` (`-` for none) for each name asked; tabs, newlines and backslashes escaped |
| `objects`, `datablocks` | one line per block: RID, class, number, name |
| `browse` | one line per tag: name, access sequence, datatype, offsets, CRC, string length, dimensions |
| `subscribe [--cycle MS] [--credit N] ACCESS[=REF]...` | the subscription id |
| `receive [ID] [TIMEOUT_MS]`, `unsubscribe ID`, `diagnostics ID` | |
| `callback ID`, `uncallback ID`, `callbacks` | count a subscription's notifications with a callback (for tests); `callbacks` prints `ID:CALLS` |
| `alarm-subscribe [LCID,...]`, `receive-alarm [TIMEOUT_MS]`, `alarm-unsubscribe ID` | |
| `alarms [LCID,...]` | the active alarms |
| `authenticate [USER]` | legitimate with each line of standard input in turn |
| `renew` | renew the SessionKey |
| `device` | order number, firmware, module name and family, tab-separated |
| `session-info` | OMS versions, ServerSession role and roles, secured session |
| `program-changed` | `changed` (and browses again) or `unchanged` |
| `reconnect` | a new session; prints `generation N` |
| `lost`, `forget-lost` | the count and ids of the lost subscriptions; forget them |
| `resubscribe` | the count, then `OLD=NEW` per restored and `OLD!STATUS` per failed subscription |
| `cpu-state` | `RUN`, `STOP` or `UNKNOWN` |
| `set-state STOP\|RUN [TIMEOUT_MS]` | change the operating state and wait |
| `time`, `set-time NANOSECONDS` | the PLC clock, ns since 1970 UTC |
| `identification` | the I&M fields and module name, `-` where refused or empty |
| `text-lists [LCID...]` | `name<TAB>NAME<TAB>NUMBER` for the named text lists, then number, LCID, value and text |
| `languages` | the project languages (LCIDs) |
| `alarm-texts [LCID...]` | the texts of every alarm the PLC can raise: id, LCID, kind, text |
| `alarm-classes` | the alarm classes with their names |
| `alarm-messages` | the active alarms with class, producer and priority, and their texts with the text lists filled in |
| `program-structure` | the blocks and tag tables with their TIA Portal folders |
| `tag-details` | per tag: name, retain, accessible, writable, visible |
| `station-name`, `network-parameters` | the CPU's name, and the address, mask, router and device name of its interface X1 |
| `cycle-time`, `memory-usage`, `limits` | the CPU's cycle times (ns), memories (total and used bytes) and communication limits |
| `snapshot DB` | every value of a data block, read at once |
| `traces`, `stored-traces` | the trace jobs, or the measurements saved on the memory card |
| `session` | run the commands of each standard input line on one connection |

These commands change the PLC and run only with `--allow-control` behind them:

| Command | Effect |
|---|---|
| `load-snapshot DB TYPE-INFO STAMP CLASSIC RETAIN VOLATILE` | write what `snapshot` printed over every value (needs `--session-role 1`) |
| `reset-to-start-values DB` | write the start values over every value (needs `--session-role 1`) |
| `create-trace NAME REQUEST TRIGGER INTERPRETATION SIZE` | install a trace job (hex byte strings) and print its id |
| `enable-trace ID on\|off`, `delete-trace ID`, `delete-stored-trace ID` | |
| `watch-block COUNT NAME REQUEST TRIGGER` | print COUNT reports of the values inside a running block |

The full output formats are described at the top of [`tools/cli.c`](../tools/cli.c).
Exit status: 0 on success, 1 on a failure, 2 on a usage error.

```console
s7commplus-cli --tls --pin AB:CD:... 192.168.0.1 102 read 1 0 4
S7COMMPLUS_PASSWORD=secret s7commplus-cli --tls --pin AB:CD:... 192.168.0.1 102 info
```
