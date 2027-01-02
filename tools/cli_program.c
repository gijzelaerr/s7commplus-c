/* The output is that of s7commplus-lean-cli: the fields of a line separated by tabs, tabs,
 * line ends and backslashes in a text escaped, and "-" for an absent value or no bytes. */
#include "cli_program.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "s7commplus/program.h"

#define MAX_LANGUAGES 64

/* --- Output --- */

static void show_text(const char *text) {
    for (; *text != '\0'; text++) {
        if (*text == '\t') fputs("\\t", stdout);
        else if (*text == '\n') fputs("\\n", stdout);
        else if (*text == '\r') fputs("\\r", stdout);
        else if (*text == '\\') fputs("\\\\", stdout);
        else putchar(*text);
    }
}

/* The last field of a line. */
static void end_text(const char *text) {
    show_text(text);
    putchar('\n');
}

static const char *yes_no(int value) { return value ? "yes" : "no"; }

static const char *optional_yes_no(s7commplus_optional_i64 value) { return value.has_value ? yes_no(value.value != 0) : "-"; }

static void show_i64(s7commplus_optional_i64 value) {
    if (value.has_value) printf("%" PRId64, value.value);
    else putchar('-');
}

static void show_u64(s7commplus_optional_u64 value) {
    if (value.has_value) printf("%" PRIu64, value.value);
    else putchar('-');
}

static void show_bytes(const s7commplus_bytes *bytes) {
    if (bytes->size == 0) putchar('-');
    for (size_t at = 0; at < bytes->size; at++) printf("%02x", bytes->data[at]);
}

static void show_folder(const s7commplus_folder *folder) {
    for (size_t at = 0; at < folder->count; at++) {
        if (at > 0) putchar('/');
        show_text(folder->names[at]);
    }
    putchar('\n');
}

/* --- Arguments --- */

static int parse(const char *text, int base, unsigned long long most, unsigned long long *value) {
    char *end;
    if (*text < '0' || *text > '9') return 0;
    *value = strtoull(text, &end, base);
    return *end == '\0' && *value <= most;
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    c = (char)(c | 0x20);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static int is_hex(const char *text) {
    size_t size = strlen(text);
    if (strcmp(text, "-") == 0) return 1;
    for (size_t at = 0; at < size; at++) {
        if (hex_digit(text[at]) < 0) return 0;
    }
    return size % 2 == 0;
}

/* The bytes of an is_hex text, "-" for none, in place of the text. */
static s7commplus_bytes bytes_of(char *text) {
    s7commplus_bytes out = {(uint8_t *)text, strcmp(text, "-") == 0 ? 0 : strlen(text) / 2};
    for (size_t at = 0; at < out.size; at++) out.data[at] = (uint8_t)(hex_digit(text[2 * at]) << 4 | hex_digit(text[2 * at + 1]));
    return out;
}

static unsigned long long number_of(const char *text, int base) {
    unsigned long long value = 0;
    (void)parse(text, base, UINT64_MAX, &value);
    return value;
}

/* --- Commands that read; the arguments were checked --- */

typedef s7commplus_status (*command_fn)(s7commplus_client *client, int argc, char **argv);

static size_t languages_of(int argc, char **argv, uint32_t *languages) {
    for (int at = 1; at < argc; at++) languages[at - 1] = (uint32_t)number_of(argv[at], 10);
    return (size_t)(argc - 1);
}

static s7commplus_status text_lists(s7commplus_client *client, int argc, char **argv) {
    uint32_t languages[MAX_LANGUAGES];
    size_t count = languages_of(argc, argv, languages);
    s7commplus_text_lists lists;
    s7commplus_status status = s7commplus_read_text_lists(client, count > 0 ? languages : NULL, count, &lists);
    for (size_t at = 0; at < lists.name_count; at++) {
        fputs("name\t", stdout);
        show_text(lists.names[at].name);
        printf("\t%u\n", lists.names[at].number);
    }
    for (size_t at = 0; at < lists.list_count; at++) {
        const s7commplus_text_list *list = &lists.lists[at];
        for (size_t entry = 0; entry < list->entry_count; entry++) {
            printf("%u\t%" PRIu32 "\t%u\t", list->number, list->language_id, list->entries[entry].value);
            end_text(list->entries[entry].text);
        }
    }
    s7commplus_text_lists_clear(&lists);
    return status;
}

static void show_configured(const s7commplus_configured_alarm *alarm, const char *kind, const char *text) {
    if (*text == '\0') return;
    printf("%" PRIu64 "\t%" PRIu32 "\t%s\t", alarm->cpu_alarm_id, alarm->texts.language_id, kind);
    end_text(text);
}

static s7commplus_status alarm_texts(s7commplus_client *client, int argc, char **argv) {
    uint32_t languages[MAX_LANGUAGES];
    size_t language_count = languages_of(argc, argv, languages), count;
    s7commplus_configured_alarm *alarms;
    s7commplus_status status =
        s7commplus_read_alarm_texts(client, language_count > 0 ? languages : NULL, language_count, &alarms, &count);
    for (size_t at = 0; at < count; at++) {
        show_configured(&alarms[at], "info", alarms[at].texts.info_text);
        show_configured(&alarms[at], "alarm", alarms[at].texts.alarm_text);
        for (size_t extra = 0; extra < 9; extra++) {
            char kind[16];
            snprintf(kind, sizeof kind, "additional%u", (unsigned)(extra + 1));
            show_configured(&alarms[at], kind, alarms[at].texts.additional_texts[extra]);
        }
    }
    s7commplus_configured_alarms_free(alarms, count);
    return status;
}

static s7commplus_status show_languages(s7commplus_client *client, int argc, char **argv) {
    (void)argc, (void)argv;
    uint32_t *languages;
    size_t count;
    s7commplus_status status = s7commplus_read_languages(client, &languages, &count);
    for (size_t at = 0; at < count; at++) printf("%" PRIu32 "\n", languages[at]);
    s7commplus_free(languages);
    return status;
}

static void show_localized(const char *kind, int64_t id, const s7commplus_localized_text *texts, size_t count) {
    for (size_t at = 0; at < count; at++) {
        printf("%s\t%" PRId64 "\t%" PRIu32 "\t", kind, id, texts[at].language_id);
        end_text(texts[at].text);
    }
}

static s7commplus_status alarm_classes(s7commplus_client *client, int argc, char **argv) {
    (void)argc, (void)argv;
    s7commplus_alarm_class *classes;
    size_t count;
    s7commplus_status status = s7commplus_read_alarm_classes(client, &classes, &count);
    for (size_t at = 0; at < count; at++) {
        const s7commplus_alarm_class *c = &classes[at];
        printf("class\t%" PRId64 "\t", c->id);
        show_text(c->name);
        putchar('\t');
        show_i64(c->priority);
        printf("\t%s\n", optional_yes_no(c->acknowledge));
        show_localized("display-name", c->id, c->display_names, c->display_name_count);
        show_localized("short-name", c->id, c->short_names, c->short_name_count);
    }
    s7commplus_alarm_classes_free(classes, count);
    return status;
}

static int by_language(const void *a, const void *b) {
    uint32_t x = ((const s7commplus_alarm_text *)a)->language_id, y = ((const s7commplus_alarm_text *)b)->language_id;
    return x < y ? -1 : x > y;
}

static void show_alarm_message(s7commplus_alarm *alarm) {
    static const char *const STATES[] = {"unknown", "coming", "going"};
    s7commplus_alarm_hmi_info info;
    printf("alarm\t%" PRIu64 "\t%s\t", alarm->cpu_alarm_id, STATES[alarm->state]);
    if (s7commplus_decode_alarm_hmi_info(alarm->hmi_info, alarm->hmi_info_size, &info) != S7COMMPLUS_OK) {
        puts("-\t-\t-");
    } else if (info.has_class) {
        printf("%u\t%u\t%u\n", info.alarm_class, info.producer, info.priority);
    } else {
        printf("-\t-\t%u\n", info.priority);
    }
    if (alarm->text_count > 0) qsort(alarm->texts, alarm->text_count, sizeof *alarm->texts, by_language);
    for (size_t at = 0; at < alarm->text_count; at++) {
        const char *const kinds[] = {"info", "alarm"}, *const texts[] = {alarm->texts[at].info_text, alarm->texts[at].alarm_text};
        for (size_t kind = 0; kind < 2; kind++) {
            if (*texts[kind] == '\0') continue;
            printf("%s\t%" PRIu64 "\t%" PRIu32 "\t", kinds[kind], alarm->cpu_alarm_id, alarm->texts[at].language_id);
            end_text(texts[kind]);
        }
    }
}

static s7commplus_status alarm_messages(s7commplus_client *client, int argc, char **argv) {
    (void)argc, (void)argv;
    s7commplus_text_lists lists;
    s7commplus_alarms *alarms = NULL;
    s7commplus_status status = s7commplus_read_text_lists(client, NULL, 0, &lists);
    if (status == S7COMMPLUS_OK) status = s7commplus_client_read_alarms_with(client, NULL, 0, &lists, &alarms);
    if (status == S7COMMPLUS_OK) {
        for (size_t at = 0; at < alarms->count; at++) show_alarm_message(&alarms->alarms[at]);
    }
    s7commplus_alarms_free(alarms);
    s7commplus_text_lists_clear(&lists);
    return status;
}

static s7commplus_status program_structure(s7commplus_client *client, int argc, char **argv) {
    (void)argc, (void)argv;
    s7commplus_program_structure program;
    s7commplus_status status = s7commplus_read_program_structure(client, &program);
    for (size_t at = 0; at < program.block_count; at++) {
        const s7commplus_structure_block *b = &program.blocks[at];
        const char *const texts[] = {b->name, b->subtype, b->language, b->modified};
        printf("block\t%" PRIu32 "\t", b->rid);
        show_text(b->block_type);
        printf("\t%" PRId64 "\t", b->number);
        for (size_t text = 0; text < 4; text++) {
            show_text(texts[text]);
            putchar('\t');
        }
        show_folder(&b->folder);
    }
    for (size_t at = 0; at < program.tag_table_count; at++) {
        fputs("tag-table\t", stdout);
        show_text(program.tag_tables[at].name);
        putchar('\t');
        show_text(program.tag_tables[at].modified);
        putchar('\t');
        show_folder(&program.tag_tables[at].folder);
    }
    s7commplus_program_structure_clear(&program);
    return status;
}

static void show_number(const char *name, s7commplus_optional_i64 value) {
    if (value.has_value) printf("%s %" PRId64 "\n", name, value.value);
}

static s7commplus_status station_name(s7commplus_client *client, int argc, char **argv) {
    (void)argc, (void)argv;
    char *name;
    s7commplus_status status = s7commplus_read_station_name(client, &name);
    if (status == S7COMMPLUS_OK) end_text(name != NULL ? name : "");
    s7commplus_free(name);
    return status;
}

static s7commplus_status network_parameters(s7commplus_client *client, int argc, char **argv) {
    (void)argc, (void)argv;
    s7commplus_network_parameters found;
    s7commplus_status status = s7commplus_read_network_parameters(client, &found);
    if (status != S7COMMPLUS_OK) return status;
    printf("address %s\nmask %s\nrouter %s\n", found.address, found.subnet_mask, found.router);
    if (found.device_name != NULL) printf("device-name %s\n", found.device_name);
    s7commplus_network_parameters_clear(&found);
    return status;
}

static s7commplus_status cycle_time(s7commplus_client *client, int argc, char **argv) {
    (void)argc, (void)argv;
    s7commplus_cycle_time time;
    s7commplus_status status = s7commplus_read_cycle_time(client, &time);
    show_number("current", time.current_ns);
    show_number("shortest", time.shortest_ns);
    show_number("longest", time.longest_ns);
    show_number("minimum", time.minimum_ns);
    show_number("monitoring", time.monitoring_ns);
    return status;
}

static s7commplus_status memory_usage(s7commplus_client *client, int argc, char **argv) {
    (void)argc, (void)argv;
    s7commplus_memory_usage usage;
    s7commplus_status status = s7commplus_read_memory_usage(client, &usage);
    const char *const names[] = {"load", "work", "code", "data", "retain"};
    const s7commplus_memory_area *const areas[] = {&usage.load, &usage.work, &usage.code, &usage.data, &usage.retain};
    for (size_t at = 0; at < 5; at++) {
        if (areas[at]->known) printf("%s %" PRId64 " %" PRId64 "\n", names[at], areas[at]->total, areas[at]->used);
    }
    return status;
}

static s7commplus_status limits(s7commplus_client *client, int argc, char **argv) {
    (void)argc, (void)argv;
    s7commplus_communication_limits found;
    s7commplus_status status = s7commplus_read_communication_limits(client, &found);
    show_number("tags-per-read", found.tags_per_read);
    show_number("tags-per-write", found.tags_per_write);
    show_number("subscriptions", found.subscriptions);
    show_number("subscriptions-free", found.subscriptions_free);
    show_number("subscribed-tags", found.subscribed_tags);
    show_number("subscribed-tags-free", found.subscribed_tags_free);
    show_number("subscription-memory", found.subscription_memory);
    show_number("subscription-memory-free", found.subscription_memory_free);
    return status;
}

static s7commplus_status tag_details(s7commplus_client *client, int argc, char **argv) {
    (void)argc, (void)argv;
    s7commplus_variable *tags = NULL;
    size_t count = 0;
    s7commplus_status status = s7commplus_browse(client, &tags, &count);
    if (status != S7COMMPLUS_OK) return status;
    for (size_t at = 0; at < count; at++) {
        show_text(tags[at].name);
        printf("\t%s\t%s\t%s\t%s\n", yes_no(s7commplus_variable_retain(&tags[at])),
               yes_no(s7commplus_variable_accessible(&tags[at])), yes_no(s7commplus_variable_writable(&tags[at])),
               yes_no(s7commplus_variable_visible(&tags[at])));
    }
    s7commplus_variables_free(tags, count);
    return S7COMMPLUS_OK;
}

static s7commplus_status snapshot(s7commplus_client *client, int argc, char **argv) {
    (void)argc;
    s7commplus_snapshot taken;
    s7commplus_status status = s7commplus_take_snapshot(client, (uint16_t)number_of(argv[1], 10), &taken);
    if (status != S7COMMPLUS_OK) return status;
    printf("type-info 0x%" PRIX32 "\nlayout-stamp 0x%" PRIX64 "\nclassic ", taken.type_info_rid, taken.layout_stamp);
    show_bytes(&taken.classic);
    fputs("\nretain ", stdout);
    show_bytes(&taken.retain);
    fputs("\nvolatile ", stdout);
    show_bytes(&taken.volatile_);
    putchar('\n');
    s7commplus_snapshot_clear(&taken);
    return S7COMMPLUS_OK;
}

static void show_parts(const s7commplus_bytes *const parts[4]) {
    for (size_t at = 0; at < 4; at++) {
        putchar('\t');
        show_bytes(parts[at]);
    }
    putchar('\n');
}

static s7commplus_status traces(s7commplus_client *client, int argc, char **argv) {
    (void)argc, (void)argv;
    s7commplus_trace *found;
    size_t count;
    s7commplus_status status = s7commplus_read_traces(client, 1, &found, &count);
    for (size_t at = 0; at < count; at++) {
        const s7commplus_trace *t = &found[at];
        printf("0x%" PRIX32 "\t", t->object_id);
        show_text(t->name);
        printf("\t%s\t%s\t", optional_yes_no(t->enabled), optional_yes_no(t->permanent));
        show_u64(t->created_ns);
        putchar('\t');
        show_u64(t->buffer_size);
        printf("\t%s", yes_no(s7commplus_trace_completed(t)));
        show_parts((const s7commplus_bytes *const[]){&t->request, &t->trigger, &t->interpretation, &t->samples});
    }
    s7commplus_traces_free(found, count);
    return status;
}

static s7commplus_status stored_traces(s7commplus_client *client, int argc, char **argv) {
    (void)argc, (void)argv;
    s7commplus_stored_trace *found;
    size_t count;
    s7commplus_status status = s7commplus_read_stored_traces(client, 1, &found, &count);
    for (size_t at = 0; at < count; at++) {
        const s7commplus_stored_trace *t = &found[at];
        const s7commplus_optional_u64 numbers[] = {t->activated_ns, t->saved_ns, t->sequence_number, t->buffer_size};
        printf("0x%" PRIX32 "\t", t->object_id);
        show_text(t->name);
        for (size_t n = 0; n < 4; n++) {
            putchar('\t');
            show_u64(numbers[n]);
        }
        show_parts((const s7commplus_bytes *const[]){&t->request, &t->trigger, &t->interpretation, &t->samples});
    }
    s7commplus_stored_traces_free(found, count);
    return status;
}

/* --- Commands that change the PLC --- */

static s7commplus_status load_snapshot(s7commplus_client *client, int argc, char **argv) {
    (void)argc;
    s7commplus_snapshot taken;
    taken.number = (uint16_t)number_of(argv[1], 10);
    taken.type_info_rid = (uint32_t)number_of(argv[2], 0);
    taken.layout_stamp = number_of(argv[3], 0);
    taken.classic = bytes_of(argv[4]);
    taken.retain = bytes_of(argv[5]);
    taken.volatile_ = bytes_of(argv[6]);
    return s7commplus_load_snapshot(client, &taken);
}

static s7commplus_status reset_to_start_values(s7commplus_client *client, int argc, char **argv) {
    (void)argc;
    return s7commplus_reset_to_start_values(client, (uint16_t)number_of(argv[1], 10));
}

static s7commplus_status create_trace(s7commplus_client *client, int argc, char **argv) {
    (void)argc;
    s7commplus_trace_job job;
    uint32_t id;
    memset(&job, 0, sizeof job);
    job.name = argv[1];
    job.request = bytes_of(argv[2]);
    job.trigger = bytes_of(argv[3]);
    job.interpretation = bytes_of(argv[4]);
    job.buffer_size = (uint32_t)number_of(argv[5], 10);
    s7commplus_status status = s7commplus_create_trace(client, &job, &id);
    if (status == S7COMMPLUS_OK) printf("0x%" PRIX32 "\n", id);
    return status;
}

static s7commplus_status enable_trace(s7commplus_client *client, int argc, char **argv) {
    (void)argc;
    return s7commplus_set_trace_enabled(client, (uint32_t)number_of(argv[1], 0), strcmp(argv[2], "on") == 0);
}

static s7commplus_status delete_trace(s7commplus_client *client, int argc, char **argv) {
    (void)argc;
    return s7commplus_delete_trace(client, (uint32_t)number_of(argv[1], 0));
}

static s7commplus_status delete_stored_trace(s7commplus_client *client, int argc, char **argv) {
    (void)argc;
    return s7commplus_delete_stored_trace(client, (uint32_t)number_of(argv[1], 0));
}

static s7commplus_status watch_block(s7commplus_client *client, int argc, char **argv) {
    (void)argc;
    s7commplus_bytes request = bytes_of(argv[3]), trigger = bytes_of(argv[4]);
    uint32_t id;
    s7commplus_status status = s7commplus_create_block_watch(client, argv[2], &request, &trigger, &id);
    if (status != S7COMMPLUS_OK) return status;
    for (unsigned long long left = number_of(argv[1], 10); left > 0 && status == S7COMMPLUS_OK; left--) {
        s7commplus_block_watch_result result;
        status = s7commplus_receive_block_watch_result(client, id, 5000, &result);
        if (status != S7COMMPLUS_OK) {
            fprintf(stderr, "error: %s\n", s7commplus_client_last_error(client));
            break;
        }
        printf("%" PRIu32 " %s ", result.sequence_number, optional_yes_no(result.enabled));
        show_bytes(&result.data);
        putchar('\n');
        s7commplus_block_watch_result_clear(&result);
    }
    s7commplus_status removed = s7commplus_delete_block_watch(client, id);
    return status != S7COMMPLUS_OK ? status : removed;
}

/* --- The commands and their arguments --- */

/* Each letter is an argument: d a 16-bit decimal number, D a 32-bit one, i a 32-bit and I a
 * 64-bit number, x hex bytes or "-", s a text, o "on" or "off", and * any number of d. */
static const struct {
    const char *name, *arguments;
    int changes;
    command_fn run;
} COMMANDS[] = {{"text-lists", "*", 0, text_lists},
                {"alarm-texts", "*", 0, alarm_texts},
                {"languages", "", 0, show_languages},
                {"alarm-classes", "", 0, alarm_classes},
                {"alarm-messages", "", 0, alarm_messages},
                {"program-structure", "", 0, program_structure},
                {"station-name", "", 0, station_name},
                {"network-parameters", "", 0, network_parameters},
                {"cycle-time", "", 0, cycle_time},
                {"memory-usage", "", 0, memory_usage},
                {"limits", "", 0, limits},
                {"tag-details", "", 0, tag_details},
                {"snapshot", "d", 0, snapshot},
                {"traces", "", 0, traces},
                {"stored-traces", "", 0, stored_traces},
                {"load-snapshot", "diIxxx", 1, load_snapshot},
                {"reset-to-start-values", "d", 1, reset_to_start_values},
                {"create-trace", "sxxxD", 1, create_trace},
                {"enable-trace", "io", 1, enable_trace},
                {"delete-trace", "i", 1, delete_trace},
                {"delete-stored-trace", "i", 1, delete_stored_trace},
                {"watch-block", "dsxx", 1, watch_block}};
#define COMMAND_COUNT (sizeof COMMANDS / sizeof COMMANDS[0])

static size_t find_command(const char *name) {
    size_t at = 0;
    while (at < COMMAND_COUNT && strcmp(COMMANDS[at].name, name) != 0) at++;
    return at;
}

static int argument_ok(char kind, const char *text) {
    unsigned long long value;
    switch (kind) {
    case 'd': return parse(text, 10, 0xffff, &value);
    case 'D': return parse(text, 10, UINT32_MAX, &value);
    case 'i': return parse(text, 0, UINT32_MAX, &value);
    case 'I': return parse(text, 0, UINT64_MAX, &value);
    case 'x': return is_hex(text);
    case 'o': return strcmp(text, "on") == 0 || strcmp(text, "off") == 0;
    default: return 1;
    }
}

/* Drop --allow-control from the arguments; gives the number left. */
static int without_flag(int argc, char **argv, int *allowed) {
    int kept = 1;
    *allowed = 0;
    for (int at = 1; at < argc; at++) {
        if (strcmp(argv[at], "--allow-control") == 0) *allowed = 1;
        else argv[kept++] = argv[at];
    }
    return kept;
}

cli_program_verdict cli_program_check(int argc, char **argv) {
    size_t command = find_command(argv[0]);
    if (command == COMMAND_COUNT) return CLI_NOT_MINE;
    const char *kinds = COMMANDS[command].arguments;
    int allowed = 0;
    int left = 1;
    for (int at = 1; at < argc; at++) {
        if (COMMANDS[command].changes && strcmp(argv[at], "--allow-control") == 0) {
            allowed = 1;
            continue;
        }
        if (*kinds == '\0' || !argument_ok(*kinds == '*' ? 'd' : *kinds, argv[at]) || ++left > MAX_LANGUAGES) return CLI_USAGE;
        if (*kinds != '*') kinds++;
    }
    if (*kinds != '\0' && *kinds != '*') return CLI_USAGE;
    return COMMANDS[command].changes && !allowed ? CLI_NOT_ALLOWED : CLI_RUN;
}

s7commplus_status cli_program_run(s7commplus_client *client, int argc, char **argv) {
    size_t command = find_command(argv[0]);
    int allowed;
    if (COMMANDS[command].changes) argc = without_flag(argc, argv, &allowed);
    return COMMANDS[command].run(client, argc, argv);
}
