/* Replies of real CPUs about their program and use (tests/data/lab_program.txt, which says
 * where they come from), whole, truncated and mutated, and text lists in alarm texts. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "notification_internal.h"
#include "program_internal.h"
#include "s7commplus/program.h"

static int failures = 0;

#define CHECK(condition)                                                                  \
    do {                                                                                  \
        if (!(condition)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            failures++;                                                                   \
        }                                                                                 \
    } while (0)

static const char *data_file;
static uint8_t reply[4096];
static size_t reply_size;

/* Read the reply "name<TAB>firmware<TAB>hex" into `reply`. */
static void load(const char *name) {
    static char line[2 * sizeof reply + 256];
    size_t length = strlen(name);
    FILE *file = fopen(data_file, "r");
    reply_size = 0;
    while (file != NULL && fgets(line, sizeof line, file) != NULL) {
        if (strncmp(line, name, length) != 0 || line[length] != '\t') continue;
        const char *hex = strchr(line + length + 1, '\t');
        unsigned byte;
        while (hex != NULL && reply_size < sizeof reply && sscanf(hex + 1 + 2 * reply_size, "%2x", &byte) == 1) {
            reply[reply_size++] = (uint8_t)byte;
        }
        break;
    }
    if (file != NULL) fclose(file);
    if (reply_size == 0) {
        fprintf(stderr, "no reply \"%s\" in %s\n", name, data_file);
        failures++;
    }
}

static int is(s7commplus_optional_i64 value, int64_t expected) { return value.has_value && value.value == expected; }
static int area_is(s7commplus_memory_area area, int64_t total, int64_t used) {
    return area.known && area.total == total && area.used == used;
}

static void load_values(const char *name, size_t count, s7cp_cpu_value *values) {
    uint64_t return_value;
    load(name);
    CHECK(s7cp_parse_cpu_variables(reply, reply_size, count, values, &return_value) == S7COMMPLUS_OK);
}

static void test_limits(void) {
    s7cp_cpu_value values[S7CP_MAX_CPU_VARIABLES];
    s7commplus_communication_limits limits;
    load_values("CPU 1511-1 PN limits and what is free", S7CP_LIMIT_VARIABLES, values);
    s7cp_limits_of(values, &limits);
    CHECK(is(limits.tags_per_read, 250) && is(limits.tags_per_write, 2000) && is(limits.subscriptions, 524288));
    CHECK(!limits.subscriptions_free.has_value && !limits.subscribed_tags.has_value && !limits.subscription_memory.has_value);
    load_values("CPU 1211C limits", S7CP_LIMIT_VARIABLES, values);
    s7cp_limits_of(values, &limits);
    CHECK(is(limits.tags_per_read, 40) && is(limits.tags_per_write, 400) && is(limits.subscriptions, 102400));
    CHECK(is(limits.subscribed_tags, 50) && is(limits.subscribed_tags_free, 50) && !limits.subscriptions_free.has_value);
}

static void test_cycle_time_and_memory(void) {
    s7cp_cpu_value values[S7CP_MAX_CPU_VARIABLES], card[S7CP_MAX_CPU_VARIABLES];
    s7commplus_cycle_time time;
    s7commplus_memory_usage usage;
    load_values("CPU 1211C cycle time", S7CP_CYCLE_TIME_VARIABLES, values);
    s7cp_cycle_time_of(values, &time);
    CHECK(is(time.current_ns, 1000000) && is(time.shortest_ns, 1000000) && is(time.longest_ns, 2000000));
    CHECK(is(time.minimum_ns, 0) && is(time.monitoring_ns, 150000000));
    load_values("CPU 1211C memory", S7CP_MEMORY_VARIABLES, values);
    load_values("CPU 1211C memory card", S7CP_MEMORY_CARD_VARIABLES, card);
    s7cp_memory_usage_of(values, card, &usage);
    CHECK(area_is(usage.load, 1048576, 250183) && area_is(usage.work, 76800, 28801) && area_is(usage.retain, 14336, 1656));
    CHECK(!usage.code.known && !usage.data.known);
    /* An S7-1500's load memory is its memory card. */
    load_values("CPU 1511-1 PN memory", S7CP_MEMORY_VARIABLES, values);
    load_values("CPU 1511-1 PN memory card", S7CP_MEMORY_CARD_VARIABLES, card);
    s7cp_memory_usage_of(values, card, &usage);
    CHECK(usage.load.known && usage.load.total == 4204544);
}

/* An S7-1500 sends its languages as an array with the flags 0x20, an S7-1200 only as the
 * objects of their texts. */
static void test_languages_and_traces(void) {
    s7cp_tree tree;
    uint32_t *languages;
    size_t count;
    load("CPU 1211C languages");
    s7cp_tree_init(&tree);
    CHECK(s7cp_read_explore_reply(reply, reply_size, &tree) == S7COMMPLUS_OK);
    CHECK(s7cp_parse_languages(&tree, &languages, &count) == S7COMMPLUS_OK && count == 1 && languages[0] == 1031);
    s7commplus_free(languages);
    s7cp_tree_free(&tree);
    load("CPU 1511-1 PN languages");
    s7cp_tree_init(&tree);
    CHECK(s7cp_read_explore_reply(reply, reply_size, &tree) == S7COMMPLUS_OK);
    CHECK(s7cp_parse_languages(&tree, &languages, &count) == S7COMMPLUS_OK && count == 2);
    CHECK(count == 2 && languages[0] == 1031 && languages[1] == 1033);
    s7commplus_free(languages);
    s7cp_tree_free(&tree);
    s7commplus_trace *traces;
    load("CPU 1511-1 PN trace jobs");
    s7cp_tree_init(&tree);
    CHECK(s7cp_read_explore_reply(reply, reply_size, &tree) == S7COMMPLUS_OK);
    CHECK(s7cp_parse_traces(&tree, &traces, &count) == S7COMMPLUS_OK && count == 0);
    s7commplus_traces_free(traces, count);
    s7cp_tree_free(&tree);
}

/* Every decoder on a damaged reply: any answer, but no bad access or leak. */
static void decode_all(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size > 0 ? size : 1); /* its own block, for the sanitizer */
    if (copy == NULL) return;
    memcpy(copy, data, size);
    s7cp_cpu_value values[S7CP_MAX_CPU_VARIABLES];
    uint64_t return_value;
    (void)s7cp_parse_cpu_variables(copy, size, S7CP_MAX_CPU_VARIABLES, values, &return_value);
    s7commplus_pvalue value;
    (void)s7cp_parse_substreamed_value(copy, size, 0x14, &value, &return_value);
    s7commplus_alarm_hmi_info info;
    (void)s7commplus_decode_alarm_hmi_info(copy, size, &info);
    s7cp_tree tree;
    s7cp_tree_init(&tree);
    if (s7cp_read_explore_reply(copy, size, &tree) == S7COMMPLUS_OK) {
        size_t count;
        uint32_t *languages;
        s7commplus_text_lists lists;
        s7commplus_configured_alarm *alarms;
        s7commplus_alarm_class *classes;
        s7commplus_program_structure structure;
        s7commplus_trace *traces;
        s7commplus_stored_trace *stored;
        if (s7cp_parse_languages(&tree, &languages, &count) == S7COMMPLUS_OK) s7commplus_free(languages);
        memset(&lists, 0, sizeof lists);
        (void)s7cp_parse_text_lists(&tree, 1031, &lists);
        (void)s7cp_parse_text_list_names(&tree, &lists);
        s7commplus_text_lists_clear(&lists);
        if (s7cp_parse_alarm_texts(&tree, 1031, &alarms, &count) == S7COMMPLUS_OK) s7commplus_configured_alarms_free(alarms, count);
        if (s7cp_parse_alarm_classes(&tree, &classes, &count) == S7COMMPLUS_OK) s7commplus_alarm_classes_free(classes, count);
        if (s7cp_parse_program_structure(&tree, &structure) == S7COMMPLUS_OK) s7commplus_program_structure_clear(&structure);
        if (s7cp_parse_traces(&tree, &traces, &count) == S7COMMPLUS_OK) s7commplus_traces_free(traces, count);
        if (s7cp_parse_stored_traces(&tree, &stored, &count) == S7COMMPLUS_OK) s7commplus_stored_traces_free(stored, count);
    }
    s7cp_tree_free(&tree);
    free(copy);
}

static void test_damaged(void) {
    static const char *const NAMES[] = {"CPU 1211C limits", "CPU 1211C languages", "CPU 1511-1 PN languages",
                                        "CPU 1511-1 PN trace jobs", "CPU 1511-1 PN text list names"};
    uint32_t seed = 1;
    for (size_t name = 0; name < sizeof NAMES / sizeof NAMES[0]; name++) {
        load(NAMES[name]);
        for (size_t size = 0; size < reply_size; size++) decode_all(reply, size);
        for (size_t at = 0; at < reply_size; at++) {
            uint8_t kept = reply[at];
            for (int round = 0; round < 4; round++) {
                seed = seed * 1103515245u + 12345u;
                reply[at] = (uint8_t)(seed >> 16);
                decode_all(reply, reply_size);
            }
            reply[at] = kept;
        }
    }
}

/* --- Alarm texts --- */

static int fills(const char *text, const s7commplus_alarm_value *values, size_t count, const s7commplus_text_lists *lists,
                 const char *expected) {
    s7cp_buf out;
    s7cp_buf_init(&out);
    s7cp_fill_alarm_text(&out, text, strlen(text), values, count, lists, 1031);
    int same = !out.failed && out.size == strlen(expected) && memcmp(out.data, expected, out.size) == 0;
    if (!same) fprintf(stderr, "%s gives %.*s, not %s\n", text, (int)out.size, (const char *)out.data, expected);
    s7cp_buf_free(&out);
    return same;
}

/* A text that the library can free. */
static char *owned(const char *text) {
    size_t size = strlen(text) + 1;
    char *copy = malloc(size);
    if (copy == NULL) abort();
    memcpy(copy, text, size);
    return copy;
}

static void test_text_lists(void) {
    static const uint8_t WORD[] = {0, 8};
    const s7commplus_alarm_value values[] = {{0x02000004, WORD, 2}};
    s7commplus_text_lists lists;
    memset(&lists, 0, sizeof lists);
    lists.list_count = 2;
    lists.lists = calloc(2, sizeof *lists.lists);
    if (lists.lists == NULL) abort();
    lists.lists[0].number = 2;
    lists.lists[0].language_id = 1031;
    lists.lists[1].number = 3;
    for (size_t at = 0; at < 2; at++) {
        lists.lists[at].entry_count = 2 - at;
        lists.lists[at].entries = calloc(2, sizeof *lists.lists[at].entries);
        if (lists.lists[at].entries == NULL) abort();
    }
    lists.lists[0].entries[0] = (s7commplus_text_list_entry){4, owned("STOP")};
    lists.lists[0].entries[1] = (s7commplus_text_list_entry){8, owned("RUN @1%d@")};
    lists.lists[1].entries[0] = (s7commplus_text_list_entry){8, owned("@1%t#3@")};
    CHECK(s7commplus_text_lists_set_name(&lists, "Modes", 2) == S7COMMPLUS_OK);
    CHECK(strcmp(s7commplus_text_lists_find_named(&lists, "Modes", 4, 1031), "STOP") == 0);
    CHECK(s7commplus_text_lists_find(&lists, 2, 4, 1033) == NULL); /* no list of no language has it */
    CHECK(s7commplus_text_lists_find(&lists, 3, 8, 1033) != NULL);
    CHECK(s7commplus_text_lists_find_named(&lists, "Other", 4, 1031) == NULL);

    CHECK(fills("@1%t#2K@ @1%t#Modes@", values, 1, &lists, "@1%t#2K@ @1%t#Modes@"));
    CHECK(fills("@0%t#2K@, @0%t#Modes@ a@b", values, 1, &lists, "RUN @1%d@, RUN @1%d@ a@b"));
    CHECK(fills("@0%t#3@", values, 1, &lists, "@1%t#3@"));
    CHECK(fills("@0%t#9@", values, 1, &lists, "@0%t#9@"));
    CHECK(fills("@0%t#2K@", values, 1, NULL, "@0%t#2K@"));
    CHECK(fills("@0%04x@ @0%99999d@", values, 1, &lists, "0008 @0%99999d@"));
    /* A list whose text uses the list itself ends at the greatest depth. */
    free(lists.lists[1].entries[0].text);
    lists.lists[1].entries[0].text = owned("@0%t#3@");
    CHECK(fills("@0%t#3@", values, 1, &lists, "@0%t#3@"));
    free(lists.lists[1].entries[0].text);
    char twenty[20 * 7 + 1] = "";
    for (size_t at = 0; at < 20; at++) memcpy(twenty + 7 * at, "@0%t#3@", 8);
    lists.lists[1].entries[0].text = owned(twenty);
    s7cp_buf out;
    s7cp_buf_init(&out);
    s7cp_fill_alarm_text(&out, "@0%t#3@", 7, values, 1, &lists, 1031);
    CHECK(out.size < 200000);
    s7cp_buf_free(&out);
    s7commplus_text_lists_clear(&lists);
    CHECK(lists.list_count == 0 && lists.name_count == 0);
}

/* A system diagnostics alarm has one block of bytes, whose elements a token names; expected
 * texts from s7commplus _interpolate_associated_values. */
static void test_packed_values(void) {
    static const uint8_t TWO[] = {1, 2};
    static const uint8_t BYTES[] = {0x12, 0xff, 0x80, 0x01, 0x3f, 0xc0, 0, 0, 0, 'M', 'o', 't', 'o', 'r', '1', 0};
    const s7commplus_alarm_value values[] = {{0, TWO, sizeof TWO}, {0, BYTES, sizeof BYTES}};
    CHECK(fills("@2W%d@ @2W%u@ @2W%x@", values, 2, NULL, "-32767 32769 8001"));
    CHECK(fills("@1Y%2X@-@2Y%2X@", values, 2, NULL, "12-FF"));
    CHECK(fills("@2R%.2f@ @2R%g@ @2R%e@", values, 2, NULL, "1.50 1.5 1.500000e+00"));
    CHECK(fills("@5O%d@ @3%d@ @0W%d@", values, 2, NULL, "@5O%d@ @3%d@ @0W%d@"));
    CHECK(fills("@1B%b@ @1B%#x@ @1B%-5d|@", values, 2, NULL, "10010 0x12 18   |"));
}

/* Typed values as Python's `%` shows them. */
static void test_typed_values(void) {
    static const uint8_t ONE[] = {1}, MINUS_TWO[] = {0xff, 0xfe};
    static const uint8_t SMALL[] = {0x3e, 0x7a, 0xd7, 0xf2, 0x9a, 0xbc, 0xaf, 0x48};    /* 1e-7 */
    static const uint8_t NEGATIVE[] = {0xc0, 0xfe, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00}; /* -123456.5 */
    static const uint8_t ENDLESS[] = {0x7f, 0xf0, 0, 0, 0, 0, 0, 0};
    const s7commplus_alarm_value values[] = {{0x02000001, ONE, 1},
                                             {0x02000005, MINUS_TWO, 2},
                                             {0x02000030, SMALL, 8},
                                             {0x02000030, NEGATIVE, 8},
                                             {0x02000030, ENDLESS, 8}};
    CHECK(fills("@0%s@ @0%d@", values, 5, NULL, "True 1"));
    CHECK(fills("@1%x@ @1%#X@ @1%+05d@", values, 5, NULL, "fffe 0XFFFE -0002"));
    CHECK(fills("@2%s@ @2%g@ @2%.1E@", values, 5, NULL, "1e-07 1e-07 1.0E-07"));
    CHECK(fills("@3%s@ @3%g@ @3%.3g@ @3%012.2f@", values, 5, NULL, "-123456.5 -123456 -1.23e+05 -00123456.50"));
    CHECK(fills("@4%s@ @4%f@ @4%d@", values, 5, NULL, "inf inf @4%d@"));
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: test_program lab_program.txt\n");
        return 2;
    }
    data_file = argv[1];
    test_limits();
    test_cycle_time_and_memory();
    test_languages_and_traces();
    test_damaged();
    test_text_lists();
    test_packed_values();
    test_typed_values();
    return failures == 0 ? 0 : 1;
}
