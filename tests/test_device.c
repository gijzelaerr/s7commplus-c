/* The CPU state, operating-state request, clock and identification checked against the
 * Python reference (gijzelaerr/s7commplus-python at 417562b: _handshake.py
 * _build_set_operating_state_payload, identification.py clock_write_payload and the
 * emulator's default_identification_records and _cpu_exec_unit_object). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "data/device_answers.h"
#include "device.h"
#include "s7commplus/legitimation.h"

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

static void check_hex(const char *name, const s7cp_buf *buf, const char *hex) {
    uint8_t expected[512];
    size_t expected_size = from_hex(hex, expected);
    if (buf->size != expected_size || memcmp(buf->data, expected, expected_size) != 0) {
        fprintf(stderr, "%s: got ", name);
        for (size_t index = 0; index < buf->size; index++) fprintf(stderr, "%02x", buf->data[index]);
        fprintf(stderr, "\n%s: expected %s\n", name, hex);
        failures++;
    }
}

#define QUALIFIER "000004e88969001200000000896a001300896b000400000000000000"

static void test_requests(void) {
    s7cp_buf out;
    s7cp_buf_init(&out);
    s7cp_encode_operating_state_request(&out, 1);
    check_hex("STOP", &out, "00000034019077000801" QUALIFIER);
    s7cp_buf_clear(&out);
    s7cp_encode_operating_state_request(&out, 3);
    check_hex("RUN", &out, "00000034019077000803" QUALIFIER);
    s7cp_buf_clear(&out);
    s7cp_encode_clock_write(&out, 1796000000ull * 1000000000ull);
    check_hex("clock", &out, "00000032019275001018ecac7c009a0000" QUALIFIER);
    s7cp_buf_free(&out);
}

static s7commplus_cpu_state state_of(const char *hex) {
    uint8_t data[256];
    size_t size = from_hex(hex, data);
    return s7cp_parse_cpu_state(data, size);
}

static void test_cpu_state(void) {
    CHECK(state_of("00a10000003491030000a3913d001700000d999b1e00080800a2") == S7COMMPLUS_CPU_RUN);
    CHECK(state_of("00a10000003491030000a3913d001700000d999b1e00080400a2") == S7COMMPLUS_CPU_STOP);
    /* Another code (startup) and two conflicting structs. */
    CHECK(state_of("00a10000003491030000a3913d001700000d999b1e00080200a2") == S7COMMPLUS_CPU_UNKNOWN);
    CHECK(state_of("00a3913d001700000d999b1e00080800a3913d001700000d999b1e00080400") == S7COMMPLUS_CPU_UNKNOWN);
    /* A struct with another id is not read. */
    CHECK(state_of("00a3913d001700000d989b1e00080800") == S7COMMPLUS_CPU_UNKNOWN);
    /* The fallback attributes 0x1F80/0x1F81: 1/7 is RUN, 0/0 is STOP, one alone decides nothing. */
    CHECK(state_of("00a3bf0000030001a3bf0100030007") == S7COMMPLUS_CPU_RUN);
    CHECK(state_of("00a3bf0000030000a3bf0100030000") == S7COMMPLUS_CPU_STOP);
    CHECK(state_of("00a3bf0000030001") == S7COMMPLUS_CPU_UNKNOWN);
    CHECK(state_of("00a3bf0000030001a3bf0100030000") == S7COMMPLUS_CPU_UNKNOWN);
    /* Truncated anywhere: never a crash, never a state. */
    const char *run = "00a10000003491030000a3913d001700000d999b1e00080800a2";
    uint8_t data[64];
    size_t size = from_hex(run, data);
    for (size_t cut = 0; cut < size - 2; cut++) CHECK(s7cp_parse_cpu_state(data, cut) == S7COMMPLUS_CPU_UNKNOWN);
}

static void test_variable_reply(void) {
    uint8_t data[64];
    uint64_t return_value;
    s7commplus_pvalue value;
    /* ReturnValue 0, Timestamp. */
    size_t size = from_hex("000010" "18ecac7c009a0000", data);
    CHECK(s7cp_parse_variable_reply(data, size, &return_value, &value) == S7COMMPLUS_OK);
    CHECK(value.datatype == S7COMMPLUS_DT_TIMESTAMP && value.bits == 1796000000ull * 1000000000ull);
    /* After a zero marker, a WString. */
    size = from_hex("0000001505504c435f31", data);
    CHECK(s7cp_parse_variable_reply(data, size, &return_value, &value) == S7COMMPLUS_OK);
    CHECK(value.datatype == S7COMMPLUS_DT_WSTRING && value.size == 5 && memcmp(value.data, "PLC_1", 5) == 0);
    /* Refused, and malformed. */
    size = from_hex("8180808001", data);
    CHECK(s7cp_parse_variable_reply(data, size, &return_value, &value) == S7COMMPLUS_ERR_PLC && return_value != 0);
    size = from_hex("000003", data);
    CHECK(s7cp_parse_variable_reply(data, size, &return_value, &value) != S7COMMPLUS_OK);
    /* Any scalar after the zero marker, as s7commplus-lean decodeVariableReply reads it. */
    size = from_hex("000000080000002a", data);
    CHECK(s7cp_parse_variable_reply(data, size, &return_value, &value) == S7COMMPLUS_OK && value.datatype == 8);
    size = from_hex("00001018ecac", data);
    CHECK(s7cp_parse_variable_reply(data, size, &return_value, &value) != S7COMMPLUS_OK);
}

static void test_identification(void) {
    static const struct {
        uint32_t address;
        const char *hex;
    } records[] = {
        {S7CP_ID_IM0_DATA, "002000380100002a36455337203231352d31414734302d30584230205320432d454d554c41544f52303030310005560402"
                           "000000000000000101000e"},
        {S7CP_ID_IM1_DATA, "002100380100506c616e742020202020202020202020202020202020202020202020202020204c6f636174696f6e20"
                           "20202020202020202020202020"},
        {S7CP_ID_IM2_DATA, "002200120100323032362d30312d30312030303a3030"},
        {S7CP_ID_IM3_DATA, "002300380100456d756c61746f72" "20202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020"},
    };
    s7commplus_identification id;
    memset(&id, 0, sizeof id);
    uint8_t data[128];
    for (size_t index = 0; index < 4; index++) {
        size_t size = from_hex(records[index].hex, data);
        CHECK(s7cp_parse_im_record(records[index].address, data, size, &id) == S7COMMPLUS_OK);
        /* Short records and the wrong block type are refused. */
        CHECK(s7cp_parse_im_record(records[index].address, data, size - 1, &id) == S7COMMPLUS_ERR_PROTOCOL);
        data[1] ^= 1;
        CHECK(s7cp_parse_im_record(records[index].address, data, size, &id) == S7COMMPLUS_ERR_PROTOCOL);
    }
    CHECK(id.has_im0 && id.has_im1 && id.has_im2 && id.has_im3);
    CHECK(strcmp(id.order_number, "6ES7 215-1AG40-0XB0") == 0);
    CHECK(strcmp(id.serial_number, "S C-EMULATOR0001") == 0);
    CHECK(id.hardware_revision == 5);
    CHECK(strcmp(id.firmware, "V4.2.0") == 0);
    CHECK(strcmp(id.plant_designation, "Plant") == 0);
    CHECK(strcmp(id.location, "Location") == 0);
    CHECK(strcmp(id.installation_date, "2026-01-01 00:00") == 0);
    CHECK(strcmp(id.additional_information, "Emulator") == 0);
    /* Empty I&M1 to I&M3 records, as a CPU 1214C (firmware V4.7.3) with no project loaded returns them
     * (gijzelaerr/s7commplus-python#352), leave their fields unset; an empty I&M0 is an error. */
    static const char *const empty[] = {"0000001400000900000000", "0000001400000b00000000", "0000001400000d00000000"};
    s7commplus_identification none;
    memset(&none, 0, sizeof none);
    for (size_t index = 0; index < 3; index++) {
        uint64_t return_value;
        s7commplus_pvalue value;
        size_t reply = from_hex(empty[index], data);
        CHECK(s7cp_parse_variable_reply(data, reply, &return_value, &value) == S7COMMPLUS_OK);
        CHECK(value.datatype == S7COMMPLUS_DT_BLOB && value.size == 0);
        CHECK(s7cp_parse_im_record(records[index + 1].address, value.data, value.size, &none) == S7COMMPLUS_OK);
    }
    CHECK(!none.has_im1 && !none.has_im2 && !none.has_im3);
    CHECK(s7cp_parse_im_record(S7CP_ID_IM0_DATA, data, 0, &none) == S7COMMPLUS_ERR_PROTOCOL);
    /* An unknown firmware prefix. */
    size_t size = from_hex(records[0].hex, data);
    data[6 + 40] = 'X';
    CHECK(s7cp_parse_im_record(S7CP_ID_IM0_DATA, data, size, &id) == S7COMMPLUS_ERR_PROTOCOL);
}

static int same_text(const char *a, const char *b) {
    return (a == NULL && b == NULL) || (a != NULL && b != NULL && strcmp(a, b) == 0);
}

/* Names and families of every table entry, and device strings, as s7commplus devices.py gives them. */
static void test_device_names(void) {
    for (size_t i = 0; i < sizeof DEVICE_ANSWERS / sizeof DEVICE_ANSWERS[0]; i++) {
        const char *order = DEVICE_ANSWERS[i].order_number;
        if (!same_text(s7commplus_device_name(order), DEVICE_ANSWERS[i].name) ||
            !same_text(s7commplus_device_family(order), DEVICE_ANSWERS[i].family)) {
            fprintf(stderr, "device %s: name or family differs\n", order);
            failures++;
        }
    }
    for (size_t i = 0; i < sizeof DEVICE_STRINGS / sizeof DEVICE_STRINGS[0]; i++) {
        s7commplus_device_info info;
        s7commplus_status status = s7commplus_parse_device_string(DEVICE_STRINGS[i].device_string, &info);
        if (DEVICE_STRINGS[i].order_number == NULL) {
            CHECK(status == S7COMMPLUS_ERR_MALFORMED);
            continue;
        }
        CHECK(status == S7COMMPLUS_OK);
        CHECK(strcmp(info.order_number, DEVICE_STRINGS[i].order_number) == 0);
        CHECK(strcmp(info.firmware, DEVICE_STRINGS[i].firmware) == 0);
        CHECK(same_text(info.name, DEVICE_STRINGS[i].name) && same_text(info.family, DEVICE_STRINGS[i].family));
    }
    CHECK(s7commplus_device_name(NULL) == NULL);
    CHECK(s7commplus_parse_device_string(NULL, NULL) == S7COMMPLUS_ERR_ARGUMENT);
}

/* The OMS versions past the device string (the Rust port's session.rs vector). */
static void test_oms_version(void) {
    static const uint8_t raw[] = {0x00, 0x17, 0, 0, 0, 1, 0x82, 0x3f, 0x00, 0x15, 3, 'a', ';', 'b',
                                  0x82, 0x3b, 0x00, 0x04, 0x82, 0x40, 0x82, 0x3c, 0x00, 0x04, 0x00, 0x00};
    uint32_t system_oms, project_oms;
    int has_project;
    CHECK(s7commplus_session_oms_version(raw, sizeof raw, &system_oms, &project_oms, &has_project) == 1);
    CHECK(system_oms == 320 && has_project && project_oms == 0);
    /* Without element 316: no ProjectOMS, which is not the same as 0. */
    CHECK(s7commplus_session_oms_version(raw, sizeof raw - 6, &system_oms, &project_oms, &has_project) == 1);
    CHECK(system_oms == 320 && !has_project);
    /* A bare UDInt, and a struct cut before 315. */
    static const uint8_t bare[] = {0x00, 0x04, 0x05};
    CHECK(s7commplus_session_oms_version(bare, sizeof bare, &system_oms, &project_oms, &has_project) == 0);
    CHECK(s7commplus_session_oms_version(raw, 10, &system_oms, &project_oms, &has_project) == 0);
    /* An element the walk cannot size stops it. */
    static const uint8_t stopped[] = {0x00, 0x17, 0, 0, 0, 1, 0x82, 0x3e, 0x00, 0x01, 0x01, 0x82, 0x3b, 0x00, 0x04, 0x05, 0x00};
    CHECK(s7commplus_session_oms_version(stopped, sizeof stopped, &system_oms, &project_oms, &has_project) == 0);
}

int main(void) {
    test_device_names();
    test_oms_version();
    test_requests();
    test_cpu_state();
    test_variable_reply();
    test_identification();
    if (failures) fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
