/* The tag list of captured type information against the Python reference's, and the
 * type-info and program-object parsers against truncated, mutated and cyclic input. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "fixtures/alltypes_type_info.h"
#include "s7commplus/typeinfo.h"
#include "typeinfo_internal.h"

static int failures = 0;

#define CHECK(condition)                                                                  \
    do {                                                                                  \
        if (!(condition)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            failures++;                                                                   \
        }                                                                                 \
    } while (0)

static size_t from_hex(const char *hex, uint8_t *out) {
    size_t size = strlen(hex) / 2;
    for (size_t index = 0; index < size; index++) {
        unsigned value;
        sscanf(hex + 2 * index, "%2x", &value);
        out[index] = (uint8_t)value;
    }
    return size;
}

static const s7commplus_type_root ROOTS[] = {
    {"DB41", 0x8a0e0029u, 0x92000029u},
    {"IArea", 0x50u, 0x90010000u},
};

/* The variable in the CLI's browse format. */
static void format(const s7commplus_variable *v, char *out, size_t size) {
    const char *type = s7commplus_softdatatype_name(v->softdatatype);
    char number[16];
    if (type == NULL) snprintf(number, sizeof number, "%u", v->softdatatype), type = number;
    int length = snprintf(out, size, "%s\t%s\t%s\t%llu\t%u\t%llu\t%u\t%u\t%u\t", v->name, v->access_sequence, type,
                          (unsigned long long)v->opt_address, v->opt_bitoffset, (unsigned long long)v->nonopt_address,
                          v->nonopt_bitoffset, v->symbol_crc, v->string_length);
    for (size_t d = 0; d < v->dimension_count && length > 0 && (size_t)length < size; d++) {
        length += snprintf(out + length, size - (size_t)length, "%s%d:%u", d ? "," : "",
                           (int)v->dimensions[d].lower_bound, v->dimensions[d].count);
    }
}

static void test_captured(void) {
    static uint8_t reply[sizeof ALLTYPES_TYPE_INFO_HEX / 2];
    size_t size = from_hex(ALLTYPES_TYPE_INFO_HEX, reply);
    s7commplus_variable *variables;
    size_t count;
    CHECK(s7commplus_build_variables(reply, size, ROOTS, 2, &variables, &count) == S7COMMPLUS_OK);
    size_t expected = sizeof ALLTYPES_TAGS / sizeof ALLTYPES_TAGS[0];
    CHECK(count == expected);
    for (size_t i = 0; i < count && i < expected; i++) {
        char line[512];
        format(&variables[i], line, sizeof line);
        if (strcmp(line, ALLTYPES_TAGS[i]) != 0) {
            fprintf(stderr, "tag %zu:\n  got      %s\n  expected %s\n", i, line, ALLTYPES_TAGS[i]);
            failures++;
        }
    }
    s7commplus_variables_free(variables, count);

    /* Every truncation and many mutations: an error or a list, never a crash. */
    for (size_t cut = 0; cut < size; cut++) {
        if (s7commplus_build_variables(reply, cut, ROOTS, 2, &variables, &count) == S7COMMPLUS_OK) {
            s7commplus_variables_free(variables, count);
        }
    }
    s7cp_typeinfo_node_limit = 20000; /* a mutated element count would expand for long */
    uint32_t state = 12345;
    static uint8_t mutated[sizeof reply];
    for (int round = 0; round < 3000; round++) {
        memcpy(mutated, reply, size);
        for (int changes = 0; changes < 3; changes++) {
            state = state * 1103515245u + 12345u;
            size_t at = (state >> 8) % size;
            state = state * 1103515245u + 12345u;
            mutated[at] = (uint8_t)(state >> 16);
        }
        if (s7commplus_build_variables(mutated, size, ROOTS, 2, &variables, &count) == S7COMMPLUS_OK) {
            s7commplus_variables_free(variables, count);
        }
        s7commplus_program_object *objects;
        if (s7cp_parse_program_objects(mutated, size, &objects, &count) == S7COMMPLUS_OK) {
            s7commplus_program_objects_free(objects, count);
        }
    }
}

/* A type whose member is a struct of the type itself: the walk must stop. */
static void test_cycle(void) {
    uint8_t reply[128];
    size_t size = from_hex("00"                    /* return value */
                           "a1000000008416" "0000"     /* container: RID 0, class 534 */
                           "a192000001" "000000"       /* type object 0x92000001 */
                           "ab"
                           "0030"                       /* one block of 48 bytes */
                           "00000000"                   /* FirstId */
                           "09000000" "00000000" "11" "5000" "00" /* LID 9, STRUCT, offset info kind 5 */
                           "0000" "0000" "00000000" "00000000" "01000092" "00000000000000000000000000000000"
                           "0000"
                           "a2a2",
                           reply);
    s7commplus_type_root root = {"DB1", 0x8a0e0001u, 0x92000001u};
    s7commplus_variable *variables;
    size_t count;
    s7cp_typeinfo_node_limit = 4000000u;
    CHECK(s7commplus_build_variables(reply, size, &root, 1, &variables, &count) == S7COMMPLUS_ERR_TOO_LONG);
}

/* Bool bits (s7commplus #310): a top-level member (POffsetInfoType 8) takes both bits from
 * the BitoffsetinfoFlags; another member keeps the AttributeFlags bit when optimized. */
static void test_bool_bits(void) {
    uint8_t reply[128];
    size_t size = from_hex("00"
                           "a1000000008416" "0000"
                           "a192000001" "000000"
                           "ab"
                           "002c" "00000000"
                           "09000000" "00000000" "01" "8ac1" "3b" "00000000"          /* top level */
                           "0a000000" "00000000" "01" "9ac1" "3b" "000000000000000000000000" /* kind 9 */
                           "0000"
                           "ac" "0006" "01" "61" "00" "01" "62" "00" "0000"
                           "a2a2",
                           reply);
    s7commplus_type_root root = {"DB1", 0x8a0e0001u, 0x92000001u};
    s7commplus_variable *variables;
    size_t count;
    CHECK(s7commplus_build_variables(reply, size, &root, 1, &variables, &count) == S7COMMPLUS_OK);
    CHECK(count == 2);
    if (count == 2) {
        CHECK(strcmp(variables[0].name, "DB1.a") == 0);
        CHECK(variables[0].opt_bitoffset == 3 && variables[0].nonopt_bitoffset == 3);
        CHECK(strcmp(variables[1].name, "DB1.b") == 0);
        CHECK(variables[1].opt_bitoffset == 1 && variables[1].nonopt_bitoffset == 3);
    }
    s7commplus_variables_free(variables, count);
}

static void test_program_objects(void) {
    uint8_t reply[128];
    /* PLCProgram holding DB1 ("DB1" in one byte per character, block number UINT 1) and
     * a block named in UTF-16BE. */
    size_t size = from_hex("00"
                           "a1" "00000003" "9358" "0000"           /* PLCProgram, class 2520 */
                           "a1" "8a0e0001" "940e" "0000"           /* DB1, class 2574 */
                           "a3" "8169" "0015" "03" "444231"        /* name: WString "DB1" */
                           "a3" "9359" "0003" "0001" "a2"          /* block number: UInt 1 */
                           "a1" "8a0e0002" "940e" "0000"
                           "a3" "8169" "0015" "04" "00e900e9" "a2" /* name in UTF-16BE */
                           "a2",
                           reply);
    s7commplus_program_object *objects;
    size_t count;
    CHECK(s7cp_parse_program_objects(reply, size, &objects, &count) == S7COMMPLUS_OK);
    CHECK(count == 3);
    if (count == 3) {
        CHECK(objects[0].rid == 0x8a0e0001u && objects[0].class_id == 2574 && strcmp(objects[0].name, "DB1") == 0);
        CHECK(objects[0].has_block_number && objects[0].block_number == 1);
        CHECK(strcmp(objects[1].name, "\xc3\xa9\xc3\xa9") == 0 && !objects[1].has_block_number);
        CHECK(objects[2].rid == 3 && objects[2].name[0] == '\0');
    }
    s7commplus_program_objects_free(objects, count);
}

/* Names in UTF-8 (issue #325 of the Python reference) or Latin-1, and the language,
 * know-how and unlinked attributes. */
static void test_program_object_attributes(void) {
    uint8_t reply[128];
    size_t size = from_hex("00"
                           "a1" "8a0e0001" "940e" "0000"
                           "a3" "8169" "0015" "03" "41c3a9"        /* name: UTF-8 "A\u00e9" */
                           "a3" "935b" "0002" "05"                 /* language: USInt 5 */
                           "a3" "935c" "000b" "0001"               /* know-how: Word 1 */
                           "a3" "935f" "0001" "01" "a2"            /* unlinked: Bool true */
                           "a1" "8a0e0002" "940e" "0000"
                           "a3" "8169" "0015" "02" "41e9"          /* name: Latin-1 "A\u00e9" */
                           "a3" "935c" "000b" "0000" "a2",         /* know-how: Word 0 */
                           reply);
    s7commplus_program_object *objects;
    size_t count;
    CHECK(s7cp_parse_program_objects(reply, size, &objects, &count) == S7COMMPLUS_OK && count == 2);
    if (count == 2) {
        CHECK(strcmp(objects[0].name, "A\xc3\xa9") == 0 && objects[0].has_language && objects[0].language == 5 &&
              objects[0].knowhow_protected && objects[0].unlinked);
        CHECK(strcmp(objects[1].name, "A\xc3\xa9") == 0 && !objects[1].has_language && !objects[1].knowhow_protected &&
              !objects[1].unlinked);
    }
    s7commplus_program_objects_free(objects, count);
}

static int time_of(const char *hex, uint32_t rid, const char *expected) {
    static uint8_t reply[4096];
    size_t size = from_hex(hex, reply);
    s7cp_buf time;
    s7cp_buf_init(&time);
    int found = s7cp_find_type_info_time(reply, size, rid, &time);
    int ok;
    if (expected == NULL) {
        ok = !found;
    } else {
        uint8_t want[64];
        size_t want_size = from_hex(expected, want);
        ok = found && time.size == want_size && memcmp(time.data, want, want_size) == 0;
    }
    s7cp_buf_free(&time);
    return ok;
}

/* The modification times the program-change check compares, as s7commplus
 * find_object_attribute and _type_info_times (tests/test_s7_stale_tags.py) read them. */
static void test_modification_times(void) {
    /* EXPLORE(0x92000001, [529]) answered by PLCSIM Advanced V8.0 (CPU 1511, FW V2.9). */
    CHECK(time_of("000000021909a192000001837f2000a384110005a8dbe6da96e7caf3f6a200000000", 0x92000001u,
                  "516f35a2d9e573f6"));
    /* Built as the reference's tests build them (_object, _explore_response). */
    CHECK(time_of("00a190000001837f0000a38169000501a38411000582a3a2d9f110a2", 0x90000001u, "0000001234567890"));
    /* A stray object tag in the header, and a nested object. */
    CHECK(time_of("0000a109a190000001837f0000a38411000507a2", 0x90000001u, "0000000000000007"));
    CHECK(time_of("00a100000001837f0000a190000001837f0000a38411000507a2a2", 0x90000001u, "0000000000000007"));
    /* Nothing learned: absent attribute, another object, a PLC error, no object, a cut value. */
    CHECK(time_of("00a190000001837f0000a38169000501a2", 0x90000001u, NULL));
    CHECK(time_of("00a190000002837f0000a38411000507a2", 0x90000001u, NULL));
    CHECK(time_of("828001a190000001837f0000a38411000507a2", 0x90000001u, NULL));
    CHECK(time_of("00", 0x90000001u, NULL));
    CHECK(time_of("00a190000001837f0000a3", 0x90000001u, NULL));
    CHECK(time_of("", 0x90000001u, NULL));
    /* Nested past the depth limit, as the reference's DEEPLY_NESTED. */
    static char deep[2 + 16 * 200 + 1];
    strcpy(deep, "00");
    for (int i = 0; i < 200; i++) strcat(deep, "a190000001000000");
    CHECK(time_of(deep, 0x90000001u, NULL));

    /* The captured container: DB41's type has a time; IArea's type is not in it. */
    static uint8_t reply[sizeof ALLTYPES_TYPE_INFO_HEX / 2];
    size_t size = from_hex(ALLTYPES_TYPE_INFO_HEX, reply);
    CHECK(time_of(ALLTYPES_TYPE_INFO_HEX, 0x92000029u, "61a36bbb4ce8f328"));
    s7commplus_variable *variables;
    size_t count;
    s7cp_type_time *times;
    size_t time_count;
    CHECK(s7cp_build_variables_timed(reply, size, ROOTS, 2, &variables, &count, &times, &time_count) == S7COMMPLUS_OK);
    CHECK(time_count == 1);
    if (time_count == 1) {
        static const uint8_t expected[] = {0x61, 0xa3, 0x6b, 0xbb, 0x4c, 0xe8, 0xf3, 0x28};
        CHECK(times[0].rid == 0x92000029u && times[0].size == 8 && memcmp(times[0].time, expected, 8) == 0);
    }
    s7cp_type_times_free(times, time_count);
    s7commplus_variables_free(variables, count);
    /* Only roots count: without DB41 as a root, no time. */
    CHECK(s7cp_build_variables_timed(reply, size, ROOTS + 1, 1, &variables, &count, &times, &time_count) == S7COMMPLUS_OK);
    CHECK(time_count == 0);
    s7cp_type_times_free(times, time_count);
    s7commplus_variables_free(variables, count);
}

int main(void) {
    test_captured();
    test_modification_times();
    test_cycle();
    test_bool_bits();
    test_program_objects();
    test_program_object_attributes();
    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    puts("typeinfo: ok");
    return 0;
}
