/* A command-line client over the C API, also used by the emulator tests.
 *
 *   s7commplus-cli [OPTIONS] HOST PORT COMMAND [ARGS...]
 *
 * Options: --version (print the version and exit), --tls, --auto-reconnect, --ca FILE, --cert FILE,
 *          --key FILE, --pin SHA256HEX, --insecure (TLS with any certificate), --timeout MS, --tsap NAME,
 *          --max-items N, --max-bytes N, --max-parallel N, --user NAME,
 *          --session-role N (the role to ask for: 1 is what TIA Portal sends, 2 an HMI),
 *          --session-key-fingerprint FF:HHHHHHHHHHHHHHHH (the public key of a V1 SessionKey PLC
 *          that names only its key family), --zlib-dicts DIR (the preset dictionaries for
 *          explore-xml), --test-key2 HEX (emulator tests only)
 * The password to legitimate with after connecting (TLS or a V1 SessionKey session) comes
 * from the S7COMMPLUS_PASSWORD environment variable, so that it stays out of the process list.
 * Commands:
 *   info                                   protocol version, session id, TLS, device,
 *                                          protection level, session key ("-" without)
 *   renew                                  renew the V1 SessionKey now; prints "renewed"
 *   device                                 ORDER<TAB>FIRMWARE<TAB>NAME<TAB>FAMILY ("-" when unknown)
 *   session-info                           "oms SYSTEM PROJECT", "role 0x...", "roles 0x...",
 *                                          "secured yes|no" ("-" where the PLC sent none)
 *   block-properties TYPE NAME|NUMBER       a block's properties (TYPE: DB, FB, FC, OB, SFB or SFC), one
 *                                          "FIELD<TAB>VALUE" line each, absent ones left out;
 *                                          title and comment lines carry LANGUAGE<TAB>TEXT
 *   comments [NAME...]                     the TIA comments (needs --zlib-dicts): without
 *                                          names every "NAME<TAB>LANGUAGE<TAB>TEXT", else
 *                                          "NAME<TAB>TEXT" (find, "-" for none) per name;
 *                                          tabs, newlines and backslashes escaped C-style
 *   program-changed                        browse again if the PLC program changed: "changed"
 *                                          or "unchanged"
 *   reconnect                              a new session with the same options; prints
 *                                          "generation N"
 *   lost                                   "COUNT ID..." of the subscriptions lost with an
 *                                          earlier session
 *   forget-lost                            forget them; prints "ok"
 *   resubscribe                            create them again: "COUNT OLD=NEW... OLD!STATUS..."
 *   cpu-state                              RUN, STOP or UNKNOWN
 *   set-state STOP|RUN [TIMEOUT_MS]        change the operating state and wait (default
 *                                          20000 ms, < 0: do not wait); prints "ok"
 *   time                                   the PLC clock, nanoseconds since 1970 UTC
 *   set-time NANOSECONDS                   set the PLC clock; prints "ok"
 *   identification                         one line per field, tab-separated: name, value
 *                                          ("-" when the PLC refused the read)
 *   authenticate [USER]                    legitimate with each line of standard input
 *                                          as a password, in order; one line per
 *                                          attempt: "ok LEVEL" or "refused"
 *   read DB START SIZE                     hex of the bytes
 *   write DB START HEX
 *   read-multi DB:START:SIZE...            one line per item: hex, or "error 0x..."
 *   write-multi DB:START:HEX...            one line per item: "ok" or "error 0x..."
 *   area-read AREA START SIZE              AREA: I, Q, M or a number
 *   area-write AREA START HEX
 *   read-symbolic AREA LID,LID,... [CRC]   AREA: a number (0x8A0E0001 for DB1)
 *   write-symbolic AREA LID,LID,... TYPE VALUE   TYPE: a datatype number; VALUE: an integer
 *                                          (bits for REAL and LREAL)
 *   read-tag NAME                          hex of a browsed tag's raw bytes
 *   write-tag NAME HEX                     write a tag's raw bytes; prints "ok"
 *   read-value NAME                        the tag's typed value: true/false, a number,
 *                                          U+XXXX for a character, text, YYYY-MM-DD,
 *                                          NNNns for a duration, HH:MM:SS.nnnnnnnnn,
 *                                          YYYY-MM-DDTHH:MM:SS.nnnnnnnnn, or "raw HEX"
 *   write-value NAME VALUE                 write a typed value (the forms read-value
 *                                          prints; an integer in the type's own unit for
 *                                          the time types); prints "ok"
 *   explore ID [ATTR,ATTR,...]             hex of the reply payload
 *   explore-xml ID [ATTR,ATTR,...]         the decompressed XML of the reply, or "none"
 *   objects                                one line per program object: RID, class id,
 *                                          block number (or -) and name, tab-separated
 *   datablocks                             the same for the data blocks
 *   browse                                 one line per tag, tab-separated: name, access
 *                                          sequence, datatype, optimized byte and bit,
 *                                          standard byte and bit, symbol CRC, string
 *                                          length, array dimensions (LOWER:COUNT,...)
 *   subscribe [--cycle MS] [--credit N] ACCESS[=REF]...
 *                                          create a data subscription of browse access
 *                                          sequences (8A0E0001.A); prints its id
 *   receive [ID] [TIMEOUT_MS]              the next data notification, as
 *                                          ID:TICK:SEQUENCE:TIMESTAMP:COUNTER:VALUES:ERRORS
 *                                          (REF=HEX and REF=STATUS, sorted), or "timeout"
 *   unsubscribe ID                         delete a data subscription
 *   diagnostics ID                         "queued Q dropped D missed M"
 *   alarm-subscribe [LCID,...]             create an alarm subscription; prints its id
 *   alarm-unsubscribe ID
 *   receive-alarm [TIMEOUT_MS]             the next alarm notification: a header line
 *                                          ID:TICK:SEQUENCE:TIMESTAMP:COUNTER:COUNT, then
 *                                          one line per alarm as `alarms` prints it
 *   alarms [LCID,...]                      the number of active alarms, then a line per
 *                                          alarm, tab-separated: CPU
 *                                          alarm id, state, name, all-states info, domain,
 *                                          message type, sequence counter, timestamp, then
 *                                          LCID=alarm text for each language
 *   text-lists [LCID...]                   the text lists: "name<TAB>NAME<TAB>NUMBER" for the named
 *                                          ones, then NUMBER, LCID, VALUE and TEXT
 *   languages                              the project languages (LCIDs), one per line
 *   alarm-texts [LCID...]                  the texts of every alarm: id, LCID, kind, text
 *   alarm-classes                          the alarm classes with their names
 *   alarm-messages                         the active alarms with their class, producer and
 *                                          priority, and texts with the text lists filled in
 *   program-structure                      the blocks and tag tables with their folders
 *   tag-details                            per tag: name, retain, accessible, writable, visible
 *   station-name                           the CPU's name in the TIA project
 *   network-parameters                     the address, mask, router and device name of interface X1
 *   cycle-time, memory-usage, limits       one "NAME VALUE" line each (nanoseconds, bytes)
 *   snapshot DB                            all values of a data block
 *   traces, stored-traces                  the trace jobs, or the saved measurements
 * These change the PLC and need --allow-control behind them:
 *   load-snapshot DB TYPE-INFO STAMP CLASSIC RETAIN VOLATILE   what `snapshot` printed (needs
 *                                          --session-role 1)
 *   reset-to-start-values DB               (needs --session-role 1)
 *   create-trace NAME REQUEST TRIGGER INTERPRETATION SIZE   prints the id of the job
 *   enable-trace ID on|off, delete-trace ID, delete-stored-trace ID
 *   watch-block COUNT NAME REQUEST TRIGGER COUNT reports of the values inside a block
 *   callback ID                            count ID's notifications with a subscription
 *                                          callback; prints "ok"
 *   uncallback ID                          remove that callback; prints "ok"
 *   callbacks                              "ID:CALLS" for each callback added, ID as added
 *                                          (it stays with a resubscribed subscription)
 *   session                                run the commands of each standard input line
 *                                          on one connection; "error ..." for a failure
 *
 * Exit status: 0 on success, 1 on a failure, 2 on a usage error. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli_program.h"
#include "s7commplus/blob.h"
#include "s7commplus/block.h"
#include "s7commplus/client.h"
#include "s7commplus/comments.h"

static int usage(void) {
    fputs("usage: s7commplus-cli [--tls] [--auto-reconnect] [--ca FILE] [--cert FILE] [--key FILE]\n"
          "                      [--pin HEX] [--insecure] [--timeout MS] [--tsap NAME] [--max-items N] [--max-bytes N]\n"
          "                      [--max-parallel N] [--user NAME] [--session-role N] [--zlib-dicts DIR]\n"
          "                      HOST PORT COMMAND [ARGS...]\n",
          stderr);
    return 2;
}

static unsigned long long number(const char *text, int *ok) {
    char *end;
    unsigned long long value = strtoull(text, &end, 0);
    if (*text == '\0' || *end != '\0') *ok = 0;
    return value;
}

/* `number`, refusing what is over `most`: cut to its type, such a data block or offset would name another place. */
static unsigned long long number_up_to(const char *text, unsigned long long most, int *ok) {
    unsigned long long value = number(text, ok);
    if (value > most) *ok = 0;
    return value;
}

/* The callbacks `callback` added: each counts the notifications it saw. */
typedef struct counted_callback {
    uint32_t id;
    unsigned long calls;
    int active;
} counted_callback;

static counted_callback callbacks[16];
static size_t callback_count;

static void count_notification(void *user_data, const s7commplus_notification *notification) {
    (void)notification;
    ((counted_callback *)user_data)->calls++;
}

/* Text on one line: tab, newline, carriage return and backslash escaped as in C. */
static void print_escaped(const char *text) {
    for (; *text != '\0'; text++) {
        if (*text == '\t') fputs("\\t", stdout);
        else if (*text == '\n') fputs("\\n", stdout);
        else if (*text == '\r') fputs("\\r", stdout);
        else if (*text == '\\') fputs("\\\\", stdout);
        else putchar(*text);
    }
}

static void print_hex(const uint8_t *data, size_t size) {
    for (size_t index = 0; index < size; index++) printf("%02x", data[index]);
    putchar('\n');
}

/* A typed value as read-value prints it. */
static void print_value(const s7commplus_value *v) {
    const s7commplus_datetime *d = &v->as.datetime;
    switch (v->kind) {
    case S7COMMPLUS_VALUE_BOOL: puts(v->as.boolean ? "true" : "false"); break;
    case S7COMMPLUS_VALUE_INT: printf("%lld\n", (long long)v->as.integer); break;
    case S7COMMPLUS_VALUE_UINT: printf("%llu\n", (unsigned long long)v->as.unsigned_integer); break;
    case S7COMMPLUS_VALUE_FLOAT: printf("%.17g\n", v->as.real); break;
    case S7COMMPLUS_VALUE_CHAR: printf("U+%04X\n", (unsigned)v->as.character); break;
    case S7COMMPLUS_VALUE_STRING: printf("%s\n", v->text); break;
    case S7COMMPLUS_VALUE_DATE: printf("%04d-%02u-%02u\n", (int)d->year, d->month, d->day); break;
    case S7COMMPLUS_VALUE_DURATION: printf("%lldns\n", (long long)v->as.nanoseconds); break;
    case S7COMMPLUS_VALUE_TIME_OF_DAY: {
        long long ns = (long long)v->as.nanoseconds;
        printf("%02lld:%02lld:%02lld.%09lld\n", ns / 3600000000000ll, ns / 60000000000ll % 60, ns / 1000000000ll % 60,
               ns % 1000000000ll);
        break;
    }
    case S7COMMPLUS_VALUE_DATE_TIME:
        printf("%04d-%02u-%02uT%02u:%02u:%02u.%09u\n", (int)d->year, d->month, d->day, d->hour, d->minute, d->second,
               (unsigned)d->nanosecond);
        break;
    default:
        fputs("raw ", stdout);
        print_hex(v->raw, v->raw_size);
        break;
    }
}

/* Parse write-value's VALUE for a tag of `softdatatype`: true/false, an integer (in the
 * type's own unit for the time types), a number, text, YYYY-MM-DD or
 * YYYY-MM-DDTHH:MM:SS[.fraction]. */
static int parse_value(uint32_t softdatatype, const char *text, s7commplus_value *value) {
    memset(value, 0, sizeof *value);
    char *end;
    switch (softdatatype) {
    case S7COMMPLUS_SDT_BOOL:
    case S7COMMPLUS_SDT_BBOOL:
        if (strcmp(text, "true") != 0 && strcmp(text, "false") != 0) break;
        value->kind = S7COMMPLUS_VALUE_BOOL;
        value->as.boolean = text[0] == 't';
        return 1;
    case S7COMMPLUS_SDT_REAL:
    case S7COMMPLUS_SDT_LREAL:
        value->kind = S7COMMPLUS_VALUE_FLOAT;
        value->as.real = strtod(text, &end);
        return *text != '\0' && *end == '\0';
    case S7COMMPLUS_SDT_CHAR:
    case S7COMMPLUS_SDT_WCHAR:
    case S7COMMPLUS_SDT_STRING:
    case S7COMMPLUS_SDT_WSTRING:
        value->kind = S7COMMPLUS_VALUE_STRING;
        value->text = (char *)(uintptr_t)text;
        return 1;
    case S7COMMPLUS_SDT_DATE: {
        int year;
        unsigned month, day;
        char extra;
        if (sscanf(text, "%d-%u-%u%c", &year, &month, &day, &extra) != 3 || month > 12 || day > 31) return 0;
        value->kind = S7COMMPLUS_VALUE_DATE;
        value->as.datetime.year = year;
        value->as.datetime.month = (uint8_t)month;
        value->as.datetime.day = (uint8_t)day;
        return 1;
    }
    case S7COMMPLUS_SDT_DATE_AND_TIME:
    case S7COMMPLUS_SDT_LDT: {
        int year;
        unsigned month, day, hour, minute, second;
        int used = 0;
        if (sscanf(text, "%d-%u-%uT%u:%u:%u%n", &year, &month, &day, &hour, &minute, &second, &used) != 6 ||
            month > 12 || day > 31 || hour > 23 || minute > 59 || second > 59) {
            return 0;
        }
        uint32_t nanosecond = 0;
        const char *fraction = text + used;
        if (*fraction == '.') {
            unsigned digits = 0;
            for (fraction++; *fraction >= '0' && *fraction <= '9' && digits < 9; fraction++, digits++) {
                nanosecond = nanosecond * 10 + (uint32_t)(*fraction - '0');
            }
            for (; digits < 9; digits++) nanosecond *= 10;
        }
        if (*fraction != '\0') return 0;
        value->kind = S7COMMPLUS_VALUE_DATE_TIME;
        value->as.datetime.year = year;
        value->as.datetime.month = (uint8_t)month;
        value->as.datetime.day = (uint8_t)day;
        value->as.datetime.hour = (uint8_t)hour;
        value->as.datetime.minute = (uint8_t)minute;
        value->as.datetime.second = (uint8_t)second;
        value->as.datetime.nanosecond = nanosecond;
        return 1;
    }
    default:
        break;
    }
    if (*text == '-') {
        value->kind = S7COMMPLUS_VALUE_INT;
        value->as.integer = strtoll(text, &end, 0);
    } else {
        value->kind = S7COMMPLUS_VALUE_UINT;
        value->as.unsigned_integer = strtoull(text, &end, 0);
    }
    return *text != '\0' && *end == '\0';
}

static int parse_hex(const char *text, uint8_t **out, size_t *size) {
    size_t length = strlen(text);
    if (length % 2 != 0) return 0;
    *size = length / 2;
    *out = malloc(*size + 1);
    if (*out == NULL) return 0;
    for (size_t index = 0; index < *size; index++) {
        unsigned value;
        if (sscanf(text + 2 * index, "%2x", &value) != 1) {
            free(*out);
            return 0;
        }
        (*out)[index] = (uint8_t)value;
    }
    return 1;
}

static int parse_area(const char *text, uint32_t *area) {
    int ok = 1;
    if (strcmp(text, "I") == 0) *area = S7COMMPLUS_AREA_I;
    else if (strcmp(text, "Q") == 0) *area = S7COMMPLUS_AREA_Q;
    else if (strcmp(text, "M") == 0) *area = S7COMMPLUS_AREA_M;
    else *area = (uint32_t)number(text, &ok);
    return ok;
}

static size_t parse_lids(const char *text, uint32_t *lids, size_t capacity, int *ok) {
    size_t count = 0;
    char *copy = malloc(strlen(text) + 1);
    if (copy == NULL) {
        *ok = 0;
        return 0;
    }
    strcpy(copy, text);
    for (char *part = strtok(copy, ","); part != NULL; part = strtok(NULL, ",")) {
        if (count == capacity) {
            *ok = 0;
            break;
        }
        lids[count++] = (uint32_t)number(part, ok);
    }
    free(copy);
    return count;
}

typedef struct reference {
    uint32_t reference;
    size_t index;
} reference;

static int by_reference(const void *a, const void *b) {
    uint32_t left = ((const reference *)a)->reference, right = ((const reference *)b)->reference;
    return left < right ? -1 : left > right;
}

/* Values and errors keyed by reference, the last item of a reference winning, sorted. */
static void print_notification(const s7commplus_notification *n) {
    reference *values = calloc(n->item_count + 1, sizeof *values), *errors = calloc(n->item_count + 1, sizeof *errors);
    size_t value_count = 0, error_count = 0;
    if (values == NULL || errors == NULL) exit(1);
    for (size_t i = 0; i < n->item_count; i++) {
        int is_value = n->items[i].status == S7COMMPLUS_ITEM_VALUE || n->items[i].status == S7COMMPLUS_ITEM_VALUE_VLQ;
        reference *list = is_value ? values : errors;
        size_t *count = is_value ? &value_count : &error_count, at = 0;
        while (at < *count && list[at].reference != n->items[i].reference) at++;
        list[at].reference = n->items[i].reference;
        list[at].index = i;
        if (at == *count) (*count)++;
    }
    qsort(values, value_count, sizeof *values, by_reference);
    qsort(errors, error_count, sizeof *errors, by_reference);
    printf("%lu:%u:%lu:", (unsigned long)n->subscription_id, n->credit_tick, (unsigned long)n->sequence_number);
    if (n->has_timestamp) printf("%llu", (unsigned long long)n->timestamp_us);
    else putchar('-');
    printf(":%u:", n->change_counter);
    for (size_t i = 0; i < value_count; i++) {
        const s7commplus_notification_item *item = &n->items[values[i].index];
        printf("%s%lu=", i ? "," : "", (unsigned long)item->reference);
        for (size_t j = 0; j < item->value_size; j++) printf("%02x", item->value[j]);
    }
    putchar(':');
    for (size_t i = 0; i < error_count; i++) {
        const s7commplus_notification_item *item = &n->items[errors[i].index];
        printf("%s%lu=%u", i ? "," : "", (unsigned long)item->reference, item->status);
    }
    putchar('\n');
    free(values);
    free(errors);
}

static void print_alarm(const s7commplus_alarm *a) {
    static const char *const states[] = {"unknown", "coming", "going"};
    printf("%llu\t%s\t%s\t%lld\t%lld\t%lld\t%lld\t", (unsigned long long)a->cpu_alarm_id, states[a->state], a->name,
           (long long)a->all_states_info, (long long)a->domain, (long long)a->message_type, (long long)a->sequence_counter);
    if (a->has_timestamp) printf("%llu", (unsigned long long)a->timestamp);
    else putchar('-');
    for (size_t t = 0; t < a->text_count; t++) printf("\t%lu=%s", (unsigned long)a->texts[t].language_id, a->texts[t].alarm_text);
    putchar('\n');
}

static int failure(s7commplus_client *client, s7commplus_status status) {
    fprintf(stderr, "error: %s (%s)\n", s7commplus_client_last_error(client), s7commplus_status_string(status));
    return 1;
}

static int run(s7commplus_client *client, int argc, char **argv) {
    const char *command = argv[0];
    int ok = 1;
    s7commplus_status status = S7COMMPLUS_OK;
    if (cli_program_check(argc, argv) == CLI_RUN) {
        status = cli_program_run(client, argc, argv);
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if (strcmp(command, "info") == 0 && argc == 1) {
        const char *key = s7commplus_client_session_key_fingerprint(client);
        printf("protocol V%d\nsession 0x%08x\ntls %s\ndevice %s\nprotection %ld\nsession-key %s\n",
               s7commplus_client_protocol_version(client), s7commplus_client_session_id(client),
               s7commplus_client_tls_active(client) ? "yes" : "no", s7commplus_client_device_string(client),
               s7commplus_client_protection_level(client), key != NULL ? key : "-");
        return 0;
    }
    if (strcmp(command, "device") == 0 && argc == 1) {
        s7commplus_device_info d;
        status = s7commplus_client_device_info(client, &d);
        if (status == S7COMMPLUS_ERR_MALFORMED) {
            puts("-\t-\t-\t-"); /* the PLC sent no device string */
            return 0;
        }
        if (status != S7COMMPLUS_OK) return failure(client, status);
        printf("%s\t%s\t%s\t%s\n", d.order_number, d.firmware, d.name ? d.name : "-", d.family ? d.family : "-");
        return 0;
    }
    if (strcmp(command, "session-info") == 0 && argc == 1) {
        uint32_t system_oms, project_oms, role, roles;
        int has_project;
        if (s7commplus_client_session_oms_version(client, &system_oms, &project_oms, &has_project)) {
            printf("oms %lu ", (unsigned long)system_oms);
            if (has_project) printf("%lu\n", (unsigned long)project_oms);
            else puts("-");
        } else {
            puts("oms - -");
        }
        if (s7commplus_client_server_session_role(client, &role)) printf("role 0x%08lx\n", (unsigned long)role);
        else puts("role -");
        if (s7commplus_client_server_session_roles(client, &roles)) printf("roles 0x%08lx\n", (unsigned long)roles);
        else puts("roles -");
        printf("secured %s\n", s7commplus_client_secured_session(client) ? "yes" : "no");
        return 0;
    }
    if (strcmp(command, "comments") == 0) {
        s7commplus_comments comments;
        status = s7commplus_get_comments(client, S7COMMPLUS_COMMENTS_MAX_COMMENTS, S7COMMPLUS_COMMENTS_MAX_DEPTH, &comments);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        if (argc == 1) {
            for (size_t i = 0; i < comments.count; i++) {
                for (size_t k = 0; k < comments.entries[i].text_count; k++) {
                    print_escaped(comments.entries[i].name);
                    putchar('\t');
                    print_escaped(comments.entries[i].texts[k].language);
                    putchar('\t');
                    print_escaped(comments.entries[i].texts[k].text);
                    putchar('\n');
                }
            }
        }
        for (int i = 1; i < argc; i++) {
            const char *found = s7commplus_comments_find(&comments, argv[i], NULL);
            print_escaped(argv[i]);
            putchar('\t');
            print_escaped(found != NULL ? found : "-");
            putchar('\n');
        }
        s7commplus_comments_free(&comments);
        return 0;
    }
    if (strcmp(command, "block-properties") == 0 && argc == 3) {
        static const char *const TYPES[] = {"DB", "FB", "FC", "OB", "SFB", "SFC"};
        int type = -1;
        for (int i = 0; i < 6; i++) {
            if (strcmp(argv[1], TYPES[i]) == 0) type = i;
        }
        if (type < 0) return usage();
        s7commplus_block_properties p;
        char *end;
        unsigned long block_number = strtoul(argv[2], &end, 10);
        if (*argv[2] != '\0' && *end == '\0') {
            status = s7commplus_block_properties_by_number(client, (s7commplus_block_type)type, (uint32_t)block_number, &p);
        } else {
            status = s7commplus_block_properties_by_name(client, (s7commplus_block_type)type, argv[2], &p);
        }
        if (status != S7COMMPLUS_OK) return failure(client, status);
        if (p.name != NULL) printf("name\t%s\n", p.name);
        if (p.has_number) printf("number\t%llu\n", (unsigned long long)p.number);
        if (p.has_language) {
            const char *language = s7commplus_block_language_name((uint32_t)p.language);
            printf("language\t%llu\t%s\n", (unsigned long long)p.language, language != NULL ? language : "-");
        }
        if (p.has_load_memory) printf("load_memory\t%llu\n", (unsigned long long)p.load_memory);
        if (p.has_work_memory) printf("work_memory\t%llu\n", (unsigned long long)p.work_memory);
        if (p.has_block_modified) printf("block_modified\t%llu\n", (unsigned long long)p.block_modified_ns);
        if (p.has_interface_modified) printf("interface_modified\t%llu\n", (unsigned long long)p.interface_modified_ns);
        if (p.has_data_modified) printf("data_modified\t%llu\n", (unsigned long long)p.data_modified_ns);
        if (p.has_last_loaded) printf("last_loaded\t%llu\n", (unsigned long long)p.last_loaded_ns);
        for (size_t i = 0; i < p.title_count; i++) printf("title\t%s\t%s\n", p.titles[i].language, p.titles[i].text);
        for (size_t i = 0; i < p.comment_count; i++) {
            printf("comment\t%s\t%s\n", p.comments[i].language, p.comments[i].text);
        }
        if (p.author != NULL) printf("author\t%s\n", p.author);
        if (p.family != NULL) printf("family\t%s\n", p.family);
        if (p.user_defined_id != NULL) printf("user_defined_id\t%s\n", p.user_defined_id);
        if (p.version != NULL) printf("version\t%s\n", p.version);
        if (p.block_type != NULL) printf("block_type\t%s\n", p.block_type);
        if (p.db_kind != S7COMMPLUS_DB_KIND_NONE) printf("db_kind\t%s\n", s7commplus_db_kind_name(p.db_kind));
        if (p.db_type_name != NULL) printf("db_type_name\t%s\n", p.db_type_name);
        if (p.has_db_type_number) printf("db_type_number\t%lld\n", (long long)p.db_type_number);
        if (p.datablock_type != NULL) printf("datablock_type\t%s\n", p.datablock_type);
        if (p.has_type_info_rid) printf("type_info_rid\t0x%08x\n", (unsigned)p.type_info_rid);
        printf("is_failsafe\t%s\n", p.is_failsafe ? "yes" : "no");
        s7commplus_block_properties_free(&p);
        return 0;
    }
    if (strcmp(command, "program-changed") == 0 && argc == 1) {
        int changed;
        status = s7commplus_refresh_caches_if_program_changed(client, &changed);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        puts(changed ? "changed" : "unchanged");
        return 0;
    }
    if (strcmp(command, "reconnect") == 0 && argc == 1) {
        status = s7commplus_client_reconnect(client);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        printf("generation %llu\n", (unsigned long long)s7commplus_client_connection_generation(client));
        return 0;
    }
    if (strcmp(command, "lost") == 0 && argc == 1) {
        uint32_t ids[64];
        size_t count = s7commplus_client_lost_subscriptions(client, ids, 64);
        printf("%zu", count);
        for (size_t i = 0; i < count && i < 64; i++) printf(" %lu", (unsigned long)ids[i]);
        putchar('\n');
        return 0;
    }
    if (strcmp(command, "forget-lost") == 0 && argc == 1) {
        s7commplus_client_forget_lost_subscriptions(client);
        puts("ok");
        return 0;
    }
    if (strcmp(command, "resubscribe") == 0 && argc == 1) {
        s7commplus_restored_subscription *results;
        size_t count;
        status = s7commplus_client_resubscribe(client, &results, &count);
        if (status != S7COMMPLUS_OK && results == NULL) return failure(client, status);
        /* One line: "old=new" per restored subscription, "old!status" per failed one. */
        printf("%zu", count);
        for (size_t i = 0; i < count; i++) {
            if (results[i].status == S7COMMPLUS_OK) {
                printf(" %lu=%lu", (unsigned long)results[i].old_id, (unsigned long)results[i].new_id);
            } else {
                printf(" %lu!%s", (unsigned long)results[i].old_id, s7commplus_status_string(results[i].status));
            }
        }
        putchar('\n');
        free(results);
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if (strcmp(command, "renew") == 0 && argc == 1) {
        status = s7commplus_client_renew_session_key(client);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        puts("renewed");
        return 0;
    }
    if (strcmp(command, "cpu-state") == 0 && argc == 1) {
        s7commplus_cpu_state state;
        status = s7commplus_get_cpu_state(client, &state);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        puts(state == S7COMMPLUS_CPU_RUN ? "RUN" : state == S7COMMPLUS_CPU_STOP ? "STOP" : "UNKNOWN");
        return 0;
    }
    if (strcmp(command, "set-state") == 0 && (argc == 2 || argc == 3)) {
        int32_t state = strcmp(argv[1], "STOP") == 0  ? S7COMMPLUS_OPERATING_STATE_STOP
                        : strcmp(argv[1], "RUN") == 0 ? S7COMMPLUS_OPERATING_STATE_RUN
                                                      : 0;
        long timeout = argc == 3 ? strtol(argv[2], NULL, 10) : 20000;
        if (state == 0 || timeout > 0x7fffffffL) return usage();
        status = s7commplus_set_operating_state(client, state, timeout < 0 ? -1 : (int)timeout);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        puts("ok");
        return 0;
    }
    if (strcmp(command, "time") == 0 && argc == 1) {
        uint64_t nanoseconds;
        status = s7commplus_get_plc_time(client, &nanoseconds);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        printf("%llu\n", (unsigned long long)nanoseconds);
        return 0;
    }
    if (strcmp(command, "set-time") == 0 && argc == 2) {
        char *end;
        unsigned long long nanoseconds = strtoull(argv[1], &end, 10);
        if (*argv[1] == '\0' || *end != '\0') return usage();
        status = s7commplus_set_plc_time(client, (uint64_t)nanoseconds);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        puts("ok");
        return 0;
    }
    if (strcmp(command, "identification") == 0 && argc == 1) {
        s7commplus_identification id;
        status = s7commplus_read_identification(client, &id);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        printf("order-number\t%s\nserial-number\t%s\n", id.has_im0 ? id.order_number : "-",
               id.has_im0 ? id.serial_number : "-");
        if (id.has_im0) printf("hardware-revision\t%u\n", (unsigned)id.hardware_revision);
        else puts("hardware-revision\t-");
        printf("firmware\t%s\nplant-designation\t%s\nlocation\t%s\ninstallation-date\t%s\n"
               "additional-information\t%s\nmodule-name\t%s\n",
               id.has_im0 ? id.firmware : "-", id.has_im1 ? id.plant_designation : "-", id.has_im1 ? id.location : "-",
               id.has_im2 ? id.installation_date : "-", id.has_im3 ? id.additional_information : "-",
               id.module_name != NULL ? id.module_name : "-");
        s7commplus_identification_clear(&id);
        return 0;
    }
    if ((strcmp(command, "objects") == 0 || strcmp(command, "datablocks") == 0) && argc == 1) {
        s7commplus_program_object *objects;
        size_t count;
        status = command[0] == 'o' ? s7commplus_program_objects(client, &objects, &count)
                                   : s7commplus_list_datablocks(client, &objects, &count);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        for (size_t i = 0; i < count; i++) {
            printf("%08x\t%u\t", objects[i].rid, objects[i].class_id);
            if (objects[i].has_block_number || s7commplus_program_object_is_datablock(&objects[i])) {
                printf("%u", s7commplus_program_object_number(&objects[i]));
            } else {
                putchar('-');
            }
            printf("\t%s\n", objects[i].name);
        }
        s7commplus_program_objects_free(objects, count);
        return 0;
    }
    if (strcmp(command, "browse") == 0 && argc == 1) {
        s7commplus_variable *variables;
        size_t count;
        status = s7commplus_browse(client, &variables, &count);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        for (size_t i = 0; i < count; i++) {
            const s7commplus_variable *v = &variables[i];
            const char *type = s7commplus_softdatatype_name(v->softdatatype);
            printf("%s\t%s\t", v->name, v->access_sequence);
            if (type != NULL) fputs(type, stdout);
            else printf("%u", v->softdatatype);
            printf("\t%llu\t%u\t%llu\t%u\t%u\t%u\t", (unsigned long long)v->opt_address, v->opt_bitoffset,
                   (unsigned long long)v->nonopt_address, v->nonopt_bitoffset, v->symbol_crc, v->string_length);
            for (size_t d = 0; d < v->dimension_count; d++) {
                printf("%s%d:%u", d ? "," : "", (int)v->dimensions[d].lower_bound, v->dimensions[d].count);
            }
            putchar('\n');
        }
        s7commplus_variables_free(variables, count);
        return 0;
    }
    if (strcmp(command, "authenticate") == 0 && argc <= 2) {
        char line[512];
        int code = 0;
        while (fgets(line, sizeof line, stdin) != NULL) {
            line[strcspn(line, "\r\n")] = '\0';
            status = s7commplus_client_authenticate(client, line, argc == 2 ? argv[1] : NULL);
            if (status == S7COMMPLUS_OK) {
                printf("ok %ld\n", s7commplus_client_protection_level(client));
            } else if (status == S7COMMPLUS_ERR_AUTH) {
                puts("refused");
            } else {
                code = failure(client, status);
                break;
            }
        }
        memset(line, 0, sizeof line);
        return code;
    }
    if (strcmp(command, "read") == 0 && argc == 4) {
        uint16_t db = (uint16_t)number_up_to(argv[1], UINT16_MAX, &ok);
        uint32_t start = (uint32_t)number_up_to(argv[2], UINT32_MAX, &ok);
        size_t size = (size_t)number(argv[3], &ok);
        if (!ok) return usage();
        uint8_t *data = malloc(size + 1);
        status = s7commplus_db_read(client, db, start, data, size);
        if (status == S7COMMPLUS_OK) print_hex(data, size);
        free(data);
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if (strcmp(command, "write") == 0 && argc == 4) {
        uint16_t db = (uint16_t)number_up_to(argv[1], UINT16_MAX, &ok);
        uint32_t start = (uint32_t)number_up_to(argv[2], UINT32_MAX, &ok);
        uint8_t *data;
        size_t size;
        if (!ok || !parse_hex(argv[3], &data, &size)) return usage();
        status = s7commplus_db_write(client, db, start, data, size);
        free(data);
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if ((strcmp(command, "read-multi") == 0 || strcmp(command, "write-multi") == 0) && argc >= 2) {
        int writing = command[0] == 'w';
        size_t count = (size_t)argc - 1;
        s7commplus_db_item *items = calloc(count, sizeof *items);
        for (size_t index = 0; index < count && ok; index++) {
            char *spec = argv[index + 1];
            char *first = strchr(spec, ':');
            char *second = first ? strchr(first + 1, ':') : NULL;
            if (second == NULL) {
                ok = 0;
                break;
            }
            *first = '\0';
            *second = '\0';
            items[index].db = (uint16_t)number_up_to(spec, UINT16_MAX, &ok);
            items[index].start = (uint32_t)number_up_to(first + 1, UINT32_MAX, &ok);
            if (writing) {
                if (!parse_hex(second + 1, &items[index].data, &items[index].size)) ok = 0;
            } else {
                items[index].size = (size_t)number(second + 1, &ok);
                items[index].data = malloc(items[index].size + 1);
            }
        }
        if (ok) {
            status = writing ? s7commplus_db_write_multi(client, items, count) : s7commplus_db_read_multi(client, items, count);
            if (status == S7COMMPLUS_OK || status == S7COMMPLUS_ERR_PLC) {
                for (size_t index = 0; index < count; index++) {
                    if (items[index].error != 0) printf("error 0x%016llx\n", (unsigned long long)items[index].error);
                    else if (writing) puts("ok");
                    else print_hex(items[index].data, items[index].length);
                }
                status = S7COMMPLUS_OK;
            }
        }
        for (size_t index = 0; index < count; index++) free(items[index].data);
        free(items);
        if (!ok) return usage();
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if (strcmp(command, "area-read") == 0 && argc == 4) {
        uint32_t area;
        if (!parse_area(argv[1], &area)) return usage();
        uint32_t start = (uint32_t)number(argv[2], &ok);
        size_t size = (size_t)number(argv[3], &ok);
        if (!ok) return usage();
        uint8_t *data = malloc(size + 1);
        status = s7commplus_area_read(client, area, start, data, size);
        if (status == S7COMMPLUS_OK) print_hex(data, size);
        free(data);
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if (strcmp(command, "area-write") == 0 && argc == 4) {
        uint32_t area;
        uint8_t *data;
        size_t size;
        if (!parse_area(argv[1], &area)) return usage();
        uint32_t start = (uint32_t)number(argv[2], &ok);
        if (!ok || !parse_hex(argv[3], &data, &size)) return usage();
        status = s7commplus_area_write(client, area, start, data, size);
        free(data);
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if (strcmp(command, "read-symbolic") == 0 && (argc == 3 || argc == 4)) {
        uint32_t lids[16];
        s7commplus_symbol_address address;
        address.access_area = (uint32_t)number(argv[1], &ok);
        address.lid_count = parse_lids(argv[2], lids, 16, &ok);
        address.lids = lids;
        address.symbol_crc = argc == 4 ? (uint32_t)number(argv[3], &ok) : 0;
        if (!ok) return usage();
        uint8_t *value;
        size_t size;
        status = s7commplus_read_symbolic(client, &address, &value, &size);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        print_hex(value, size);
        s7commplus_free(value);
        return 0;
    }
    if (strcmp(command, "read-tag") == 0 && argc == 2) {
        uint8_t *data;
        size_t size;
        status = s7commplus_read_tag(client, argv[1], &data, &size);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        print_hex(data, size);
        s7commplus_free(data);
        return 0;
    }
    if (strcmp(command, "write-tag") == 0 && argc == 3) {
        uint8_t *data;
        size_t size;
        if (!parse_hex(argv[2], &data, &size)) return usage();
        status = s7commplus_write_tag(client, argv[1], data, size);
        free(data);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        puts("ok");
        return 0;
    }
    if (strcmp(command, "read-value") == 0 && argc == 2) {
        s7commplus_value value;
        status = s7commplus_read_value(client, argv[1], &value);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        print_value(&value);
        s7commplus_value_clear(&value);
        return 0;
    }
    if (strcmp(command, "write-value") == 0 && argc == 3) {
        const s7commplus_variable *tag;
        uint32_t softdatatype = S7COMMPLUS_SDT_LDT; /* a DTL, listed as its members: a date and time */
        char member[512];
        snprintf(member, sizeof member, "%s.YEAR", argv[1]);
        status = s7commplus_resolve_tag(client, argv[1], &tag);
        if (status == S7COMMPLUS_OK) softdatatype = tag->softdatatype;
        else if (s7commplus_resolve_tag(client, member, &tag) != S7COMMPLUS_OK) return failure(client, status);
        s7commplus_value value;
        if (!parse_value(softdatatype, argv[2], &value)) return usage();
        status = s7commplus_write_value(client, argv[1], &value);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        puts("ok");
        return 0;
    }
    if (strcmp(command, "write-symbolic") == 0 && argc == 5) {
        uint32_t lids[16];
        s7commplus_symbol_address address;
        address.access_area = (uint32_t)number(argv[1], &ok);
        address.lid_count = parse_lids(argv[2], lids, 16, &ok);
        address.lids = lids;
        address.symbol_crc = 0;
        uint8_t datatype = (uint8_t)number(argv[3], &ok);
        uint64_t bits = (uint64_t)strtoll(argv[4], NULL, 0);
        if (argv[4][0] != '-') bits = number(argv[4], &ok);
        if (!ok) return usage();
        uint8_t pvalue[16];
        size_t size = s7commplus_pvalue_encode_number(datatype, bits, pvalue, sizeof pvalue);
        if (size == 0) return usage();
        status = s7commplus_write_symbolic(client, &address, pvalue, size);
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if (strcmp(command, "subscribe") == 0 && argc >= 2) {
        s7commplus_subscription_options options;
        s7commplus_subscription_options_init(&options);
        int first = 1;
        for (; first + 1 < argc && strncmp(argv[first], "--", 2) == 0; first += 2) {
            if (strcmp(argv[first], "--cycle") == 0) options.cycle_ms = (uint32_t)number(argv[first + 1], &ok);
            else if (strcmp(argv[first], "--credit") == 0) options.credit_limit = (int)strtol(argv[first + 1], NULL, 0);
            else return usage();
        }
        size_t count = (size_t)(argc - first);
        if (count == 0 || count > 64) return usage();
        s7commplus_subscription_item items[64];
        uint32_t lids[64][16];
        memset(items, 0, sizeof items);
        for (size_t i = 0; i < count; i++) {
            char text[256];
            snprintf(text, sizeof text, "%s", argv[first + (int)i]);
            char *equals = strchr(text, '=');
            if (equals != NULL) {
                *equals = '\0';
                items[i].reference_id = (uint32_t)number(equals + 1, &ok);
            }
            if (s7commplus_parse_access_sequence(text, &items[i].access_area, lids[i], 16, &items[i].lid_count) !=
                S7COMMPLUS_OK) {
                return usage();
            }
            items[i].lids = lids[i];
        }
        if (!ok) return usage();
        uint32_t id;
        status = s7commplus_client_create_subscription(client, items, count, &options, &id);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        printf("%lu\n", (unsigned long)id);
        return 0;
    }
    if (strcmp(command, "receive") == 0 && argc <= 3) {
        uint32_t id = argc >= 2 ? (uint32_t)number(argv[1], &ok) : 0;
        int timeout = argc >= 3 ? (int)number(argv[2], &ok) : -1;
        if (!ok) return usage();
        s7commplus_notification *n;
        status = s7commplus_client_receive_notification(client, id, timeout, &n);
        if (status == S7COMMPLUS_ERR_TIMEOUT && s7commplus_client_connected(client)) {
            puts("timeout");
            return 1;
        }
        if (status != S7COMMPLUS_OK) return failure(client, status);
        print_notification(n);
        s7commplus_notification_free(n);
        return 0;
    }
    if ((strcmp(command, "unsubscribe") == 0 || strcmp(command, "alarm-unsubscribe") == 0) && argc == 2) {
        uint32_t id = (uint32_t)number(argv[1], &ok);
        if (!ok) return usage();
        status = command[0] == 'u' ? s7commplus_client_delete_subscription(client, id)
                                   : s7commplus_client_delete_alarm_subscription(client, id);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        puts("ok");
        return 0;
    }
    if (strcmp(command, "callback") == 0 && argc == 2) {
        uint32_t id = (uint32_t)number(argv[1], &ok);
        if (!ok || callback_count == sizeof callbacks / sizeof callbacks[0]) return usage();
        counted_callback *entry = &callbacks[callback_count];
        entry->id = id;
        entry->calls = 0;
        status = s7commplus_client_add_subscription_callback(client, id, count_notification, entry);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        entry->active = 1;
        callback_count++;
        puts("ok");
        return 0;
    }
    if (strcmp(command, "uncallback") == 0 && argc == 2) {
        uint32_t id = (uint32_t)number(argv[1], &ok);
        if (!ok) return usage();
        for (size_t i = 0; i < callback_count; i++) {
            if (callbacks[i].active && callbacks[i].id == id) {
                status = s7commplus_client_remove_subscription_callback(client, id, count_notification, &callbacks[i]);
                if (status != S7COMMPLUS_OK) return failure(client, status);
                callbacks[i].active = 0;
                break;
            }
        }
        puts("ok");
        return 0;
    }
    if (strcmp(command, "callbacks") == 0 && argc == 1) {
        for (size_t i = 0; i < callback_count; i++) {
            printf("%s%lu:%lu", i > 0 ? " " : "", (unsigned long)callbacks[i].id, callbacks[i].calls);
        }
        putchar('\n');
        return 0;
    }
    if (strcmp(command, "diagnostics") == 0 && argc == 2) {
        s7commplus_subscription_diagnostics d;
        status = s7commplus_client_subscription_diagnostics(client, (uint32_t)number(argv[1], &ok), &d);
        if (!ok) return usage();
        if (status != S7COMMPLUS_OK) return failure(client, status);
        printf("queued %zu dropped %zu missed %llu\n", d.queued_notifications, d.dropped_notifications,
               (unsigned long long)d.missed_sequence_updates);
        return 0;
    }
    if ((strcmp(command, "alarm-subscribe") == 0 || strcmp(command, "alarms") == 0) && argc <= 2) {
        uint32_t languages[32];
        size_t language_count = argc == 2 ? parse_lids(argv[1], languages, 32, &ok) : 0;
        if (!ok) return usage();
        const uint32_t *wanted = argc == 2 ? languages : NULL;
        if (command[5] == '-') {
            uint32_t id;
            status = s7commplus_client_create_alarm_subscription(client, wanted, language_count, NULL, 0, 10, &id);
            if (status != S7COMMPLUS_OK) return failure(client, status);
            printf("%lu\n", (unsigned long)id);
            return 0;
        }
        s7commplus_alarms *alarms;
        status = s7commplus_client_read_alarms(client, wanted, language_count, &alarms);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        printf("%zu\n", alarms->count);
        for (size_t i = 0; i < alarms->count; i++) print_alarm(&alarms->alarms[i]);
        s7commplus_alarms_free(alarms);
        return 0;
    }
    if (strcmp(command, "receive-alarm") == 0 && argc <= 2) {
        int timeout = argc == 2 ? (int)number(argv[1], &ok) : -1;
        if (!ok) return usage();
        s7commplus_alarm_notification *n;
        status = s7commplus_client_receive_alarm_notification(client, NULL, 0, timeout, &n);
        if (status == S7COMMPLUS_ERR_TIMEOUT && s7commplus_client_connected(client)) {
            puts("timeout");
            return 1;
        }
        if (status != S7COMMPLUS_OK) return failure(client, status);
        printf("%lu:%u:%lu:", (unsigned long)n->subscription_id, n->credit_tick, (unsigned long)n->sequence_number);
        if (n->has_timestamp) printf("%llu", (unsigned long long)n->timestamp_us);
        else putchar('-');
        printf(":%u:%zu\n", n->change_counter, n->alarm_count);
        for (size_t i = 0; i < n->alarm_count; i++) print_alarm(&n->alarms[i]);
        s7commplus_alarm_notification_free(n);
        return 0;
    }
    if (strcmp(command, "session") == 0 && argc == 1) {
        char line[4096];
        while (fgets(line, sizeof line, stdin) != NULL) {
            char *words[80];
            int count = 0;
            for (char *word = strtok(line, " \t\r\n"); word != NULL && count < 80; word = strtok(NULL, " \t\r\n")) {
                words[count++] = word;
            }
            if (count == 0) continue;
            if (strcmp(words[0], "session") == 0) return usage();
            int code = run(client, count, words);
            if (code != 0) printf("error %d\n", code);
            fflush(stdout);
            fflush(stderr);
        }
        return 0;
    }
    if (strcmp(command, "explore") == 0 && (argc == 2 || argc == 3)) {
        uint32_t attributes[64];
        size_t count = argc == 3 ? parse_lids(argv[2], attributes, 64, &ok) : 0;
        uint32_t id = (uint32_t)number(argv[1], &ok);
        if (!ok) return usage();
        uint8_t *reply;
        size_t size;
        status = s7commplus_explore(client, id, attributes, count, &reply, &size);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        print_hex(reply, size);
        s7commplus_free(reply);
        return 0;
    }
    if (strcmp(command, "explore-xml") == 0 && (argc == 2 || argc == 3)) {
        uint32_t attributes[64];
        size_t count = argc == 3 ? parse_lids(argv[2], attributes, 64, &ok) : 0;
        uint32_t id = (uint32_t)number(argv[1], &ok);
        if (!ok) return usage();
        char *xml;
        status = s7commplus_explore_xml(client, id, attributes, count, &xml);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        puts(xml != NULL ? xml : "none");
        s7commplus_free(xml);
        return 0;
    }
    return usage();
}

int main(int argc, char **argv) {
    s7commplus_connect_options options;
    s7commplus_connect_options_init(&options);
    size_t max_items = 50, max_bytes = 900, max_parallel = 8;
    uint8_t test_key2[24];
    int index = 1, ok = 1;
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        printf("s7commplus-cli %s\n", s7commplus_version());
        return 0;
    }
    for (; index < argc && strncmp(argv[index], "--", 2) == 0; index++) {
        const char *option = argv[index];
        if (strcmp(option, "--tls") == 0) {
            options.use_tls = 1;
            continue;
        }
        if (strcmp(option, "--insecure") == 0) {
            options.use_tls = 1;
            options.tls_allow_untrusted = 1;
            continue;
        }
        if (strcmp(option, "--auto-reconnect") == 0) {
            options.auto_reconnect = 1;
            continue;
        }
        if (index + 1 >= argc) return usage();
        const char *value = argv[++index];
        if (strcmp(option, "--ca") == 0) options.tls_ca_file = value;
        else if (strcmp(option, "--cert") == 0) options.tls_cert_file = value;
        else if (strcmp(option, "--key") == 0) options.tls_key_file = value;
        else if (strcmp(option, "--pin") == 0) options.tls_cert_fingerprint = value;
        else if (strcmp(option, "--tsap") == 0) options.remote_tsap = value;
        else if (strcmp(option, "--timeout") == 0) options.timeout_ms = (int)number(value, &ok);
        else if (strcmp(option, "--max-items") == 0) max_items = (size_t)number(value, &ok);
        else if (strcmp(option, "--max-bytes") == 0) max_bytes = (size_t)number(value, &ok);
        else if (strcmp(option, "--max-parallel") == 0) max_parallel = (size_t)number(value, &ok);
        else if (strcmp(option, "--session-role") == 0) options.session_role = (uint32_t)number(value, &ok);
        else if (strcmp(option, "--user") == 0) options.username = value;
        else if (strcmp(option, "--session-key-fingerprint") == 0) options.session_key_fingerprint = value;
        else if (strcmp(option, "--zlib-dicts") == 0) {
            size_t loaded = 0;
            if (s7commplus_load_zlib_dictionaries(value, &loaded) != S7COMMPLUS_OK || loaded == 0) {
                fprintf(stderr, "no preset dictionaries in %s\n", value);
                return 1;
            }
        }
        else if (strcmp(option, "--test-key2") == 0) {
            if (strlen(value) != 48) return usage();
            for (int i = 0; i < 24; i++) {
                unsigned byte;
                if (sscanf(value + 2 * i, "%2x", &byte) != 1) return usage();
                test_key2[i] = (uint8_t)byte;
            }
            options.test_key2 = test_key2;
        } else return usage();
    }
    if (!ok || argc - index < 3) return usage();
    options.host = argv[index];
    options.port = (uint16_t)number(argv[index + 1], &ok);
    if (!ok) return usage();
    cli_program_verdict verdict = cli_program_check(argc - index - 2, argv + index + 2);
    if (verdict == CLI_USAGE) return usage();
    if (verdict == CLI_NOT_ALLOWED) {
        fprintf(stderr, "error: %s changes the PLC; add --allow-control to run it\n", argv[index + 2]);
        return 2;
    }
    options.password = getenv("S7COMMPLUS_PASSWORD");
    s7commplus_client *client = s7commplus_client_new();
    if (client == NULL) return 1;
    s7commplus_client_set_batch_limits(client, max_items, max_bytes);
    s7commplus_client_set_max_parallel(client, max_parallel);
    s7commplus_status status = s7commplus_client_connect(client, &options);
    if (status != S7COMMPLUS_OK) {
        int code = failure(client, status);
        s7commplus_client_free(client);
        return code;
    }
    if (options.tls_allow_untrusted && options.tls_ca_file == NULL && options.tls_cert_fingerprint == NULL) {
        uint8_t fingerprint[32];
        fputs("warning: --insecure accepts any certificate", stderr);
        if (s7commplus_client_peer_certificate_fingerprint(client, fingerprint) == S7COMMPLUS_OK) {
            fputs("; this one is --pin ", stderr);
            for (size_t i = 0; i < sizeof fingerprint; i++) fprintf(stderr, "%02x", fingerprint[i]);
        }
        fputc('\n', stderr);
    }
    int code = run(client, argc - index - 2, argv + index + 2);
    s7commplus_client_free(client);
    return code;
}
