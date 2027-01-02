# Usage guide

Every C function returns an `s7commplus_status`. After a failure,
`s7commplus_client_last_error()` describes it, and for `S7COMMPLUS_ERR_PLC`
`s7commplus_client_last_return_value()` holds the PLC's return value. The C++ wrapper
throws `s7commplus::Error` instead, which carries both.

A client holds one session with one PLC and is not thread-safe: use it from one thread at
a time.

## Connecting

```c
s7commplus_connect_options options;
s7commplus_connect_options_init(&options);
options.host = "192.168.0.1";

s7commplus_client *client = s7commplus_client_new();
if (s7commplus_client_connect(client, &options) != S7COMMPLUS_OK) {
    fprintf(stderr, "%s\n", s7commplus_client_last_error(client));
}
/* ... */
s7commplus_client_free(client); /* disconnects */
```

The client negotiates the protocol version with the PLC:

| PLC | Options |
|---|---|
| S7-1200/1500 with old firmware (V1) | none |
| S7-1200/1500 V1 with the SessionKey handshake | none; the client recognises the key family from the PLC's reply |
| V2 and V3 PLCs with TLS | `use_tls = 1` and a way to check the certificate, see below |

`s7commplus_client_protocol_version()`, `s7commplus_client_tls_active()` and
`s7commplus_client_session_key_fingerprint()` tell what was negotiated.

### TLS

```c
options.use_tls = 1;
options.tls_ca_file = "plc-ca.pem";          /* verify the PLC certificate and host name */
options.tls_cert_fingerprint = "AB:CD:...";  /* or pin the certificate's SHA-256 */
options.tls_cert_file = "client.pem";        /* a client certificate, if the PLC asks for one */
options.tls_key_file = "client-key.pem";
```

One of the two is needed: without them `connect()` returns `S7COMMPLUS_ERR_ARGUMENT` before it
sends anything. PLC certificates are often self-signed; pin the fingerprint of such a one. To
read it, connect once on a network you trust with `s7commplus-cli --insecure HOST 102 info`,
which prints it, or with `tls_allow_untrusted = 1` and
`s7commplus_client_peer_certificate_fingerprint()`.

`tls_allow_untrusted = 1` accepts any certificate. The session is then encrypted, but someone on
the network can pose as the PLC and read the password.

### Passwords

Set `options.password`, and for a UMAC user `options.username`, and `connect()`
legitimates the session (over TLS or after a V1 SessionKey handshake). Or call
`s7commplus_client_authenticate()` later. A refused password returns
`S7COMMPLUS_ERR_AUTH`; `s7commplus_client_protection_level()` reports the access level
afterwards.

### SessionKey

V1 SessionKey sessions renew their key every 25 minutes by default
(`session_key_renewal_ms`; a negative value turns it off), or on demand with
`s7commplus_client_renew_session_key()`. When a PLC names only its key family, the client
tries the family's known public keys; `session_key_fingerprint` picks one explicitly.
S7-PLCSIM Advanced (key family 03) gets the same handshake with its P-256 keys, but no
renewal: it resets the connection on a new key.

## Reading and writing

By byte offset in a data block or a memory area:

```c
uint8_t data[4];
s7commplus_db_read(client, 1, 0, data, sizeof data);
s7commplus_db_write(client, 1, 0, data, sizeof data);
s7commplus_area_read(client, S7COMMPLUS_AREA_M, 0, data, sizeof data);
```

`s7commplus_db_read_multi()` and `s7commplus_db_write_multi()` take many items at once and
split them into as many requests as the batch limits allow
(`s7commplus_client_set_batch_limits()`); each item gets its own status.
A read has up to 8 of those requests on their way at once (`s7commplus_client_set_max_parallel()`);
writes go one at a time.

Symbolic access takes the access area and the LIDs of a tag, as `browse` lists them:
`s7commplus_read_symbolic()` and `s7commplus_write_symbolic()`.
`s7commplus_parse_access_sequence()` turns a text such as `8A0E0005.A.1` into that address.

## Browsing

```c
s7commplus_variable *variables;
size_t count;
if (s7commplus_browse(client, &variables, &count) == S7COMMPLUS_OK) {
    for (size_t i = 0; i < count; i++)
        printf("%s %s\n", variables[i].name, variables[i].access_sequence);
    s7commplus_variables_free(variables, count);
}
```

Names follow the Python client: `DB5.motor.speed`, `DB41.aBool2d[0,2]`.
`s7commplus_program_objects()` and `s7commplus_list_datablocks()` list the program's blocks,
and `s7commplus_explore()` sends a raw EXPLORE request.

### XML metadata

S7-1200/1500 PLCs send tag definitions, interface descriptions and comments as XML
compressed with zlib against one of 19 Siemens preset dictionaries. Those dictionaries are
LGPL-3.0 data from S7CommPlusDriver, so this MIT library does not include them: load them
once at startup, for example from the `s7commplus/zlib_dicts` directory of the Python
s7commplus package (`pip install s7commplus`).

```c
#include <s7commplus/blob.h>

size_t loaded;
s7commplus_load_zlib_dictionaries("/path/to/s7commplus/zlib_dicts", &loaded);

char *xml;
if (s7commplus_explore_xml(client, 0, NULL, 0, &xml) == S7COMMPLUS_OK && xml != NULL) {
    puts(xml);
    s7commplus_free(xml);
}
```

### Block properties

```c
#include <s7commplus/block.h>

s7commplus_block_properties p;
if (s7commplus_block_properties_by_name(client, S7COMMPLUS_BLOCK_DB, "Recipe", &p) == S7COMMPLUS_OK) {
    printf("DB%llu, %llu bytes load memory, %s\n", (unsigned long long)p.number,
           (unsigned long long)p.load_memory, s7commplus_db_kind_name(p.db_kind));
    s7commplus_block_properties_free(&p);
}
```

`s7commplus_block_properties_by_number()` takes a number; FBs, FCs and OBs are found among
the program objects first. The author, family, version and the data block's kind come from
the block's IdentES document, which needs the preset dictionaries loaded.

`s7commplus_decompress_blob()`, `s7commplus_find_and_decompress()`,
`s7commplus_next_preset_header()` and `s7commplus_find_preset_stream()` work on EXPLORE replies
you already have, as the Python client's `blob_decompressor` functions do.

### Comments

The comments typed in TIA Portal, keyed by the names `browse` lists. One EXPLORE of the
program returns every block's interface and comments; a member typed with a UDT or an FB gets
that block's comments, and an instance DB those of its FB. Load the preset dictionaries first.

```c
#include <s7commplus/comments.h>

s7commplus_comments comments;
if (s7commplus_get_comments(client, S7COMMPLUS_COMMENTS_MAX_COMMENTS, S7COMMPLUS_COMMENTS_MAX_DEPTH,
                            &comments) == S7COMMPLUS_OK) {
    const char *text = s7commplus_comments_find(&comments, "Tank.limits[2]", NULL);
    printf("%s\n", text != NULL ? text : "(none)");
    s7commplus_comments_free(&comments);
}
```

`s7commplus_comments_find()` falls back from an element to its array (`"DB.values[3]"` to
`"DB.values"`) and from a field of an array element to that field in every element
(`"DB.motors[1].speed"` to `"DB.motors.speed"`); with a NULL language it answers in the first
of `comments.languages` that has a text. `s7commplus_comments_languages()` gives every
language's text, and `comments.entries` lists them all. The C++ `Client::get_comments()`
returns a `s7commplus::Comments`. Like the Python client's, this is experimental and was
verified there on S7-1200 and S7-1500 TLS sessions.

## Tags by name

The names are the ones `browse` lists. The client browses on first use and keeps the result
as its tag catalog; call `s7commplus_refresh_tag_catalog()` after a program download, because
the requests carry no layout check.

```c
s7commplus_value value;
if (s7commplus_read_value(client, "DB5.motor.speed", &value) == S7COMMPLUS_OK) {
    if (value.kind == S7COMMPLUS_VALUE_FLOAT) printf("%g\n", value.as.real);
    s7commplus_value_clear(&value);
}

s7commplus_value speed = {0};
speed.kind = S7COMMPLUS_VALUE_FLOAT;
speed.as.real = 12.5;
s7commplus_write_value(client, "DB5.motor.speed", &speed);
```

`s7commplus/values.h` lists the conversions: integers, floats, characters and UTF-8 text,
dates, times of day, durations and date-times (with nanoseconds). A value that is not valid
for its type comes back as `S7COMMPLUS_VALUE_RAW` with its bytes, so nothing read is lost; a
value that does not fit is refused before anything is sent.

`s7commplus_read_tags()` and `s7commplus_write_tags()` move the raw bytes of many tags at once,
split by the batch limits. For a struct or an array, read its leaves:
`s7commplus_tag_catalog()` lists the tags and `s7commplus_tag_is_member("DB5.motor", name)`
picks the ones inside it.

Named requests carry symbol CRC 0, so the PLC does not check that a cached address still
names the same variable. After a known download call `s7commplus_refresh_tag_catalog()`;
after a possible one, `s7commplus_refresh_caches_if_program_changed(client, &changed)`
compares the data-block list and each block's type-info modification time and browses again
when either changed.

## Subscriptions

The PLC sends the initial values, then each change:

```c
uint32_t lids[] = {0xA};
s7commplus_subscription_item item = {0};
item.access_area = 0x8A0E0005; /* DB5 */
item.lids = lids;
item.lid_count = 1;
uint32_t id;
s7commplus_client_create_subscription(client, &item, 1, NULL, &id);

s7commplus_notification *n;
if (s7commplus_client_receive_notification(client, id, 1000, &n) == S7COMMPLUS_OK) {
    /* n->items: the reference and the value's bytes */
    s7commplus_notification_free(n);
}
s7commplus_client_delete_subscription(client, id);
```

Notifications that arrive while a request waits for its reply are kept, and credit is
granted as the Python client does. `s7commplus_client_subscription_diagnostics()` counts
queued, dropped and missed notifications.

`s7commplus_client_add_subscription_callback()` calls a function with each notification as
the client dispatches it, inside `s7commplus_client_receive_notification()`; the notification
is still queued too. Callbacks stay with a subscription that `s7commplus_client_resubscribe()`
creates again. A callback must not call the client.

```c
static void on_change(void *user_data, const s7commplus_notification *n) {
    ++*(unsigned *)user_data;
}

unsigned changes = 0;
s7commplus_client_add_subscription_callback(client, id, on_change, &changes);
```

## Reconnecting

`s7commplus_client_reconnect()` opens a new session with the options of the last
connect, password included. Data subscriptions that were live when the session ended are
kept: `s7commplus_client_resubscribe()` creates them again and maps each old id to its new
one, and `s7commplus_client_forget_lost_subscriptions()` drops them. Alarm subscriptions
must be created again, and notifications from the gap are lost.

```c
s7commplus_connect_options options;
s7commplus_connect_options_init(&options);
options.host = "192.168.0.1";
options.auto_reconnect = 1;
```

With `auto_reconnect`, a read that finds the connection lost reconnects and runs once
more; writes are never retried, because a lost write may have been applied. It stands down
while subscriptions depend on the session, and tries at most once a second.
`s7commplus_client_connection_generation()` counts the reconnects. Browsing reconnects
between its steps by itself when the PLC resets the connection, as S7-1200 V4.1 does after
a symbolic read.

## Alarms

`s7commplus_client_create_alarm_subscription()` and
`s7commplus_client_receive_alarm_notification()` follow alarms as they change, and
`s7commplus_client_read_alarms()` reads the active alarms without a subscription. Alarm
texts are UTF-8, in the languages you ask for, with their `@N%fmt@` placeholders filled
from the alarm's values. Placeholders that name a text list (`@1%t#Modes@`) stay as they are
unless you read the text lists first:

```c
#include <s7commplus/program.h>

s7commplus_text_lists lists;
s7commplus_alarms *alarms;
if (s7commplus_read_text_lists(client, NULL, 0, &lists) == S7COMMPLUS_OK) {
    if (s7commplus_client_read_alarms_with(client, NULL, 0, &lists, &alarms) == S7COMMPLUS_OK) {
        /* ... */
        s7commplus_alarms_free(alarms);
    }
    s7commplus_text_lists_clear(&lists);
}
```

`s7commplus_read_alarm_texts()` reads the texts of every alarm the PLC can raise, and
`s7commplus_read_alarm_classes()` the classes that `s7commplus_decode_alarm_hmi_info()` numbers.

## The CPU

```c
s7commplus_cpu_state state;
s7commplus_get_cpu_state(client, &state);              /* RUN, STOP or UNKNOWN */

uint64_t now;
s7commplus_get_plc_time(client, &now);                 /* ns since 1970 UTC */
s7commplus_set_plc_time(client, now);

s7commplus_identification id;
if (s7commplus_read_identification(client, &id) == S7COMMPLUS_OK) {
    if (id.has_im0) printf("%s %s\n", id.order_number, id.firmware);
    s7commplus_identification_clear(&id);
}
```

`s7commplus_client_device_info()` splits the device string the PLC sent at connect into order
number and firmware, and names the module and its family from the Python client's device
table, without a request. `s7commplus_client_session_oms_version()`,
`s7commplus_client_server_session_role()` and `s7commplus_client_server_session_roles()`
report what the session negotiated.

`s7commplus_set_operating_state(client, S7COMMPLUS_OPERATING_STATE_STOP, 20000)` stops the
CPU and waits until it reports STOP. It stops or starts the PLC program: use it only where
that is safe.

`s7commplus/program.h` also has the CPU's name (`s7commplus_read_station_name()`), the settings of its
PROFINET interface (`s7commplus_read_network_parameters()`), its cycle times (`s7commplus_read_cycle_time()`), memory usage
(`s7commplus_read_memory_usage()`) and communication limits (`s7commplus_read_communication_limits()`),
and the blocks in their TIA Portal folders (`s7commplus_read_program_structure()`).

## Snapshots and traces

```c
#include <s7commplus/program.h>

s7commplus_snapshot snapshot;
if (s7commplus_take_snapshot(client, 5, &snapshot) == S7COMMPLUS_OK) {   /* every value of DB5 */
    /* s7commplus_load_snapshot(client, &snapshot) writes them all back. */
    s7commplus_snapshot_clear(&snapshot);
}
```

`s7commplus_load_snapshot()` and `s7commplus_reset_to_start_values()` overwrite every value of the
block and need a session with `options.session_role = 1`. An S7-1211C refused them with that role too.

`s7commplus_read_traces()` and `s7commplus_read_stored_traces()` read the trace jobs and saved
measurements. `s7commplus_create_trace()` and `s7commplus_create_block_watch()` install a job from
the byte strings of one that TIA Portal made. They change the PLC and were never run on a real one.

## C++

The wrapper in `<s7commplus/s7commplus.hpp>` maps each C call onto a method of
`s7commplus::Client`, with `std::vector` and `std::string` instead of buffers and RAII
instead of free functions:

```cpp
s7commplus::ConnectOptions options;
options.host = "192.168.0.1";
options.use_tls = true;
options.tls_cert_fingerprint = "AB:CD:...";
options.password = "secret";

s7commplus::Client client;
client.connect(options);
for (const auto &variable : client.browse())
    std::cout << variable.name << '\n';

client.write_value("DB5.motor.speed", s7commplus::Value::real(12.5));
s7commplus::Value speed = client.read_value("DB5.motor.speed");

auto item = s7commplus::SubscriptionItem::from_access_sequence("8A0E0005.A");
auto id = client.create_subscription({item});
auto token = client.add_subscription_callback(id, [](const s7commplus::Notification& n) {
    std::cout << "sequence " << n.sequence_number << '\n';
});
auto notification = client.receive_notification(id, 1000);  // the callback runs in here
client.remove_subscription_callback(id, token);
```

See [`examples/read_write.cpp`](../examples/read_write.cpp) for a complete program.
