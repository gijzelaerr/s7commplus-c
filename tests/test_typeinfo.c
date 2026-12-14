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

int main(void) {
    test_captured();
    test_cycle();
    test_program_objects();
    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    puts("typeinfo: ok");
    return 0;
}
