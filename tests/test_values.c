/* Typed tag values and the write PValues of named tags, checked against the Python reference
 * (gijzelaerr/s7commplus-python at 417562b: values.py encode/decode, catalog.py _WRITE_FORMS
 * and _WIRE_TYPES, codec.py encode_pvalue_typed/encode_pvalue_array). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "codec.h"
#include "s7commplus/values.h"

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

static void check_bytes(const char *name, const uint8_t *data, size_t size, const char *hex) {
    uint8_t expected[256];
    size_t expected_size = from_hex(hex, expected);
    if (size != expected_size || memcmp(data, expected, size) != 0) {
        fprintf(stderr, "%s: got ", name);
        for (size_t index = 0; index < size; index++) fprintf(stderr, "%02x", data[index]);
        fprintf(stderr, ", expected %s\n", hex);
        failures++;
    }
}

static s7commplus_value v_bool(int b) {
    s7commplus_value v = {0};
    v.kind = S7COMMPLUS_VALUE_BOOL;
    v.as.boolean = b;
    return v;
}
static s7commplus_value v_int(int64_t i) {
    s7commplus_value v = {0};
    v.kind = S7COMMPLUS_VALUE_INT;
    v.as.integer = i;
    return v;
}
static s7commplus_value v_uint(uint64_t u) {
    s7commplus_value v = {0};
    v.kind = S7COMMPLUS_VALUE_UINT;
    v.as.unsigned_integer = u;
    return v;
}
static s7commplus_value v_float(double d) {
    s7commplus_value v = {0};
    v.kind = S7COMMPLUS_VALUE_FLOAT;
    v.as.real = d;
    return v;
}
static s7commplus_value v_char(uint32_t c) {
    s7commplus_value v = {0};
    v.kind = S7COMMPLUS_VALUE_CHAR;
    v.as.character = c;
    return v;
}
static s7commplus_value v_text(const char *text) {
    s7commplus_value v = {0};
    v.kind = S7COMMPLUS_VALUE_STRING;
    v.text = (char *)(uintptr_t)text;
    return v;
}
static s7commplus_value v_ns(s7commplus_value_kind kind, int64_t ns) {
    s7commplus_value v = {0};
    v.kind = kind;
    v.as.nanoseconds = ns;
    return v;
}
static s7commplus_value v_dt(s7commplus_value_kind kind, int32_t y, uint8_t mo, uint8_t d, uint8_t h, uint8_t mi,
                             uint8_t s, uint32_t ns) {
    s7commplus_value v = {0};
    v.kind = kind;
    v.as.datetime.year = y;
    v.as.datetime.month = mo;
    v.as.datetime.day = d;
    v.as.datetime.hour = h;
    v.as.datetime.minute = mi;
    v.as.datetime.second = s;
    v.as.datetime.nanosecond = ns;
    return v;
}

static int same_value(const s7commplus_value *a, const s7commplus_value *b) {
    if (a->kind != b->kind) return 0;
    switch (a->kind) {
    case S7COMMPLUS_VALUE_BOOL: return !a->as.boolean == !b->as.boolean;
    case S7COMMPLUS_VALUE_INT: return a->as.integer == b->as.integer;
    case S7COMMPLUS_VALUE_UINT: return a->as.unsigned_integer == b->as.unsigned_integer;
    case S7COMMPLUS_VALUE_FLOAT: return a->as.real == b->as.real;
    case S7COMMPLUS_VALUE_CHAR: return a->as.character == b->as.character;
    case S7COMMPLUS_VALUE_STRING: return strcmp(a->text, b->text) == 0;
    case S7COMMPLUS_VALUE_DURATION:
    case S7COMMPLUS_VALUE_TIME_OF_DAY: return a->as.nanoseconds == b->as.nanoseconds;
    case S7COMMPLUS_VALUE_DATE:
    case S7COMMPLUS_VALUE_DATE_TIME: {
        const s7commplus_datetime *x = &a->as.datetime, *y = &b->as.datetime;
        return x->year == y->year && x->month == y->month && x->day == y->day && x->hour == y->hour &&
               x->minute == y->minute && x->second == y->second && x->nanosecond == y->nanosecond;
    }
    default: return 0;
    }
}

static void test_known_answers(void) {
    struct {
        const char *name;
        uint32_t softdatatype;
        s7commplus_value value;
        uint32_t string_length;
        const char *raw, *pvalue;
    } cases[] = {
        {"BOOL", 1, v_bool(1), 0, "01", "000101"},
        {"BYTE", 2, v_uint(0xab), 0, "ab", "000aab"},
        {"SINT", 55, v_int(-5), 0, "fb", "0006fb"},
        {"USINT", 52, v_uint(200), 0, "c8", "0002c8"},
        {"INT", 5, v_int(-1234), 0, "fb2e", "0007fb2e"},
        {"UINT", 53, v_uint(65535), 0, "ffff", "0003ffff"},
        {"WORD", 4, v_uint(0x1234), 0, "1234", "000b1234"},
        {"DINT", 7, v_int(-2000000000), 0, "88ca6c00", "0008f8c6a9d800"},
        {"UDINT", 54, v_uint(4000000000u), 0, "ee6b2800", "00048ef3acd000"},
        {"DWORD", 6, v_uint(0xdeadbeefu), 0, "deadbeef", "000cdeadbeef"},
        {"LINT", 50, v_int(-4611686018427387904ll), 0, "c000000000000000", "0009e08080808080808000"},
        {"ULINT", 49, v_uint(UINT64_MAX), 0, "ffffffffffffffff", "0005ffffffffffffffffff"},
        {"LWORD", 51, v_uint(0x0102030405060708ull), 0, "0102030405060708", "000d0102030405060708"},
        {"REAL", 8, v_float(1.5), 0, "3fc00000", "000e3fc00000"},
        {"LREAL", 48, v_float(-2.25), 0, "c002000000000000", "000fc002000000000000"},
        {"CHAR", 3, v_char('A'), 0, "41", "000241"},
        {"WCHAR", 61, v_char(0x20ac), 0, "20ac", "000320ac"},
        {"STRING", 19, v_text("h\xc3\xa9llo"), 10, "0a0568e96c6c6f0000000000", "10020c0a0568e96c6c6f0000000000"},
        {"WSTRING", 62, v_text("h\xe2\x82\xac\xf0\x9f\x98\x80"), 6, "00060004006820acd83dde0000000000",
         "10030800060004006820acd83dde0000000000"},
        {"DATE", 9, v_dt(S7COMMPLUS_VALUE_DATE, 2024, 2, 29, 0, 0, 0, 0), 0, "30bd", "000330bd"},
        {"TIME", 11, v_ns(S7COMMPLUS_VALUE_DURATION, -1500000000ll), 0, "fffffa24", "0008f424"},
        {"LTIME", 64, v_ns(S7COMMPLUS_VALUE_DURATION, 123456789), 0, "00000000075bcd15", "0011baef9a15"},
        {"TIME_OF_DAY", 10, v_ns(S7COMMPLUS_VALUE_TIME_OF_DAY, 49530250000000ll), 0, "02f3c58a", "000497cf8b0a"},
        {"LTOD", 65, v_ns(S7COMMPLUS_VALUE_TIME_OF_DAY, 49530250000001ll), 0, "00002d0c28f4f681", "00058ba1c2c7d3ed01"},
        {"S5TIME", 12, v_ns(S7COMMPLUS_VALUE_DURATION, 99000000000ll), 0, "1990", "000b1990"},
        {"DATE_AND_TIME", 14, v_dt(S7COMMPLUS_VALUE_DATE_TIME, 2024, 2, 29, 13, 45, 30, 123000000), 0, "2402291345301235",
         "1002082402291345301235"},
        {"LDT", 66, v_dt(S7COMMPLUS_VALUE_DATE_TIME, 2024, 2, 29, 13, 45, 30, 123456000), 0, "17b85960a0040e00",
         "001017b85960a0040e00"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t *raw = NULL;
        size_t size = 0;
        s7commplus_status status =
            s7commplus_value_encode(cases[i].softdatatype, &cases[i].value, cases[i].string_length, &raw, &size);
        if (status != S7COMMPLUS_OK) {
            fprintf(stderr, "%s: encode failed (%d)\n", cases[i].name, (int)status);
            failures++;
            continue;
        }
        check_bytes(cases[i].name, raw, size, cases[i].raw);
        s7cp_buf pvalue;
        s7cp_buf_init(&pvalue);
        CHECK(s7cp_tag_write_pvalue(cases[i].softdatatype, raw, size, &pvalue) == S7COMMPLUS_OK);
        check_bytes(cases[i].name, pvalue.data, pvalue.size, cases[i].pvalue);
        s7cp_buf_free(&pvalue);
        s7commplus_value decoded;
        CHECK(s7commplus_value_decode(cases[i].softdatatype, raw, size, &decoded) == S7COMMPLUS_OK);
        if (!same_value(&decoded, &cases[i].value)) {
            fprintf(stderr, "%s: decoded value differs (kind %d)\n", cases[i].name, (int)decoded.kind);
            failures++;
        }
        s7commplus_value_clear(&decoded);
        free(raw);
    }
}

static void expect_refused(uint32_t softdatatype, s7commplus_value value, uint32_t string_length,
                           s7commplus_status expected) {
    uint8_t *raw = NULL;
    size_t size = 0;
    s7commplus_status status = s7commplus_value_encode(softdatatype, &value, string_length, &raw, &size);
    if (status != expected) {
        fprintf(stderr, "softdatatype %u: status %d, expected %d\n", (unsigned)softdatatype, (int)status, (int)expected);
        failures++;
    }
    if (status == S7COMMPLUS_OK) free(raw);
}

static void test_refusals(void) {
    expect_refused(S7COMMPLUS_SDT_BOOL, v_int(2), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_BOOL, v_float(1), 0, S7COMMPLUS_ERR_ARGUMENT);
    expect_refused(S7COMMPLUS_SDT_SINT, v_int(128), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_SINT, v_int(-129), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_USINT, v_int(-1), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_UINT, v_uint(65536), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_LINT, v_uint(UINT64_MAX), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_REAL, v_float(1e39), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_CHAR, v_char(0x100), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_CHAR, v_text("ab"), 0, S7COMMPLUS_ERR_ARGUMENT);
    expect_refused(S7COMMPLUS_SDT_STRING, v_text("abc"), 0, S7COMMPLUS_ERR_RANGE);   /* unknown length */
    expect_refused(S7COMMPLUS_SDT_STRING, v_text("abc"), 2, S7COMMPLUS_ERR_RANGE);   /* too long */
    expect_refused(S7COMMPLUS_SDT_STRING, v_text("\xe2\x82\xac"), 5, S7COMMPLUS_ERR_RANGE); /* not Latin-1 */
    expect_refused(S7COMMPLUS_SDT_STRING, v_text("\xff"), 5, S7COMMPLUS_ERR_ARGUMENT); /* invalid UTF-8 */
    expect_refused(S7COMMPLUS_SDT_STRING, v_text("a"), 255, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_DATE, v_dt(S7COMMPLUS_VALUE_DATE, 1989, 12, 31, 0, 0, 0, 0), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_DATE, v_dt(S7COMMPLUS_VALUE_DATE, 2023, 2, 29, 0, 0, 0, 0), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_TIME, v_ns(S7COMMPLUS_VALUE_DURATION, 1500), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_S5TIME, v_ns(S7COMMPLUS_VALUE_DURATION, 10000000000000ll), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_TIME_OF_DAY, v_int(86400000), 0, S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_DATE_AND_TIME, v_dt(S7COMMPLUS_VALUE_DATE_TIME, 2090, 1, 1, 0, 0, 0, 0), 0,
                   S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_DATE_AND_TIME, v_dt(S7COMMPLUS_VALUE_DATE_TIME, 2024, 1, 1, 0, 0, 0, 1), 0,
                   S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_LDT, v_dt(S7COMMPLUS_VALUE_DATE_TIME, 1969, 12, 31, 23, 59, 59, 0), 0,
                   S7COMMPLUS_ERR_RANGE);
    expect_refused(S7COMMPLUS_SDT_DTL, v_int(0), 0, S7COMMPLUS_ERR_UNSUPPORTED);
}

static void test_raw_fallback(void) {
    /* Wrong length, out of range, invalid BCD, a STRING longer than its header allows: RAW. */
    static const struct {
        uint32_t softdatatype;
        const char *hex;
    } cases[] = {{S7COMMPLUS_SDT_INT, "01"},          {S7COMMPLUS_SDT_DATE, "ffff"},
                 {S7COMMPLUS_SDT_TIME_OF_DAY, "05265c00"}, {S7COMMPLUS_SDT_DATE_AND_TIME, "2413291345301235"},
                 {S7COMMPLUS_SDT_STRING, "0a0b41"},   {S7COMMPLUS_SDT_WSTRING, "00010001d800"},
                 {S7COMMPLUS_SDT_DTL, "07e80201"}};
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t raw[32];
        size_t size = from_hex(cases[i].hex, raw);
        s7commplus_value value;
        CHECK(s7commplus_value_decode(cases[i].softdatatype, raw, size, &value) == S7COMMPLUS_OK);
        CHECK(value.kind == S7COMMPLUS_VALUE_RAW && value.raw_size == size && memcmp(value.raw, raw, size) == 0);
        s7commplus_value_clear(&value);
    }
    /* A truncated value of every converting type never reads past its bytes. */
    for (uint32_t code = 0; code < 256; code++) {
        uint8_t raw[16] = {0x09, 0x02, 0x41, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        for (size_t size = 0; size <= sizeof raw; size++) {
            s7commplus_value value;
            CHECK(s7commplus_value_decode(code, raw, size, &value) == S7COMMPLUS_OK);
            s7commplus_value_clear(&value);
        }
    }
}

static void test_members(void) {
    CHECK(s7commplus_tag_is_member("DB1.s", "DB1.s.a"));
    CHECK(s7commplus_tag_is_member("DB1.s", "DB1.s[0]"));
    CHECK(!s7commplus_tag_is_member("DB1.s", "DB1.sx"));
    CHECK(!s7commplus_tag_is_member("DB1.s", "DB1.s"));
}

int main(void) {
    test_known_answers();
    test_refusals();
    test_raw_fallback();
    test_members();
    if (failures) fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
