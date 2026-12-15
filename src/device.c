/* The CPU's operating state, clock and identification, without I/O.
 *
 * Follows s7commplus identification.py (TIA Portal V21 captures of a CPU 1211C FW V4.5.2
 * and a CPU 1512SP F-1 PN FW V1.8.4) and client.py's _parse_cpu_state (PLCSIM Advanced CPU
 * 1511 FW V2.9, and a hardware capture for the fallback attributes). */
#include "device.h"

#include <stdio.h>
#include <string.h>

#include "codec.h"
#include "s7commplus/vlq.h"

#define ID_EXECUTING 0x1f80u
#define ID_OPERATING_MODE 0x1f81u
#define ID_STATE_STRUCT 0x8bdu
#define ID_STATE_STRUCT_ID 0xd99u
#define ID_STATE 0xd9eu
#define STATE_STOP_OBSERVED 4
#define STATE_RUN_OBSERVED 8

static int scalar_flags(uint8_t flags) { return flags == 0x00 || flags == 0x80; }

/* The OperatingState code in the Struct value at `offset`, or 0 when it is not there. */
static int state_struct_code(const uint8_t *payload, size_t size, size_t offset, int32_t *code) {
    if (offset + 6 > size || payload[offset] != 0x00 || payload[offset + 1] != S7COMMPLUS_DT_STRUCT) return 0;
    if (s7cp_get_u32(payload + offset + 2) != ID_STATE_STRUCT_ID) return 0;
    s7cp_reader reader = s7cp_reader_make(payload, size);
    reader.offset = offset + 6;
    while (s7cp_reader_left(&reader) > 0 && payload[reader.offset] != 0x00) {
        uint32_t member;
        if (s7cp_read_vlq_u32(&reader, &member) != S7COMMPLUS_OK || s7cp_reader_left(&reader) < 2) return 0;
        uint8_t flags = payload[reader.offset], datatype = payload[reader.offset + 1];
        if (member == ID_STATE) {
            if (!scalar_flags(flags) || datatype != S7COMMPLUS_DT_DINT) return 0;
            reader.offset += 2;
            return s7cp_read_vlq_i32(&reader, code) == S7COMMPLUS_OK;
        }
        if (s7cp_skip_value(&reader) != S7COMMPLUS_OK) return 0;
    }
    return 0;
}

s7commplus_cpu_state s7cp_parse_cpu_state(const uint8_t *payload, size_t size) {
    int run_code = 0, stop_code = 0, other_code = 0;
    /* Bit 0 and 1: the attribute had value 0 or 1 (executing) / 0 or 7 (mode); bit 2: another value. */
    unsigned executing = 0, mode = 0;
    for (size_t offset = 0; offset < size; offset++) {
        if (payload[offset] != S7CP_ELEMENT_ATTRIBUTE) continue;
        uint32_t attribute;
        size_t consumed;
        if (s7commplus_vlq_decode_u32(payload + offset + 1, size - offset - 1, &attribute, &consumed) != S7COMMPLUS_OK) {
            continue;
        }
        size_t value = offset + 1 + consumed;
        if (attribute == ID_STATE_STRUCT) {
            int32_t code;
            if (state_struct_code(payload, size, value, &code)) {
                if (code == STATE_RUN_OBSERVED) run_code = 1;
                else if (code == STATE_STOP_OBSERVED) stop_code = 1;
                else other_code = 1;
            }
            continue;
        }
        if (attribute != ID_EXECUTING && attribute != ID_OPERATING_MODE) continue;
        /* Both are scalar UINTs; the exact header also keeps a chance match in opaque data inert. */
        if (value + 4 > size || !scalar_flags(payload[value]) || payload[value + 1] != S7COMMPLUS_DT_UINT) continue;
        uint16_t number = s7cp_get_u16(payload + value + 2);
        if (attribute == ID_EXECUTING) executing |= number == 0 ? 1u : number == 1 ? 2u : 4u;
        else mode |= number == 0 ? 1u : number == 7 ? 2u : 4u;
    }
    if (run_code || stop_code || other_code) {
        if (run_code && !stop_code && !other_code) return S7COMMPLUS_CPU_RUN;
        if (stop_code && !run_code && !other_code) return S7COMMPLUS_CPU_STOP;
        return S7COMMPLUS_CPU_UNKNOWN;
    }
    if (executing == 2u && mode == 2u) return S7COMMPLUS_CPU_RUN;
    if (executing == 1u && mode == 1u) return S7COMMPLUS_CPU_STOP;
    return S7COMMPLUS_CPU_UNKNOWN;
}

void s7cp_encode_operating_state_request(s7cp_buf *out, int32_t state) {
    uint8_t value[2 + 5];
    value[0] = 0x00;
    value[1] = S7COMMPLUS_DT_DINT;
    size_t length = s7commplus_vlq_encode_i32(state, value + 2);
    s7cp_encode_set_variable(out, S7CP_ID_CPU_EXEC_UNIT_RID, S7CP_ID_OPERATING_STATE_REQ, value, 2 + length);
}

void s7cp_encode_clock_write(s7cp_buf *out, uint64_t nanoseconds) {
    uint8_t value[10];
    value[0] = 0x00;
    value[1] = S7COMMPLUS_DT_TIMESTAMP;
    for (int index = 0; index < 8; index++) value[2 + index] = (uint8_t)(nanoseconds >> (56 - 8 * index));
    s7cp_encode_set_variable(out, S7CP_ID_CPU_COMMON_RID, S7CP_ID_CPU_COMMON_TIME, value, sizeof value);
}

static int reply_type(uint8_t flags, uint8_t datatype) {
    return flags == 0 && (datatype == S7COMMPLUS_DT_BLOB || datatype == S7COMMPLUS_DT_WSTRING ||
                          datatype == S7COMMPLUS_DT_TIMESTAMP);
}

s7commplus_status s7cp_parse_variable_reply(const uint8_t *payload, size_t size, uint64_t *return_value,
                                            s7commplus_pvalue *value) {
    size_t offset;
    S7CP_TRY(s7commplus_vlq_decode_u64(payload, size, return_value, &offset));
    if (*return_value != 0) return S7COMMPLUS_ERR_PLC;
    /* The PValue follows the ReturnValue directly or after a zero byte. */
    if (!(offset + 2 <= size && reply_type(payload[offset], payload[offset + 1])) && offset < size &&
        payload[offset] == 0x00) {
        offset++;
    }
    if (offset + 2 > size || !reply_type(payload[offset], payload[offset + 1])) return S7COMMPLUS_ERR_PROTOCOL;
    size_t consumed;
    S7CP_TRY(s7commplus_pvalue_decode(payload + offset, size - offset, value, &consumed));
    return S7COMMPLUS_OK;
}

/* Copy a space-padded ASCII field without its padding (and NULs), replacing non-ASCII bytes. */
static void text_field(char *out, const uint8_t *field, size_t length) {
    size_t start = 0, end = length;
    while (start < end && (field[start] == ' ' || field[start] == 0)) start++;
    while (end > start && (field[end - 1] == ' ' || field[end - 1] == 0)) end--;
    size_t written = 0;
    for (size_t index = start; index < end; index++) out[written++] = field[index] < 0x80 ? (char)field[index] : '?';
    out[written] = '\0';
}

#define HEADER 6u

s7commplus_status s7cp_parse_im_record(uint32_t address, const uint8_t *record, size_t size,
                                       s7commplus_identification *identification) {
    static const struct {
        uint32_t address;
        uint16_t block_type;
        size_t size;
    } layouts[] = {{S7CP_ID_IM0_DATA, 0x0020, HEADER + 54},
                   {S7CP_ID_IM1_DATA, 0x0021, HEADER + 54},
                   {S7CP_ID_IM2_DATA, 0x0022, HEADER + 16},
                   {S7CP_ID_IM3_DATA, 0x0023, HEADER + 54}};
    size_t which = 0;
    while (which < 4 && layouts[which].address != address) which++;
    if (which == 4) return S7COMMPLUS_ERR_ARGUMENT;
    if (size < layouts[which].size || s7cp_get_u16(record) != layouts[which].block_type) return S7COMMPLUS_ERR_PROTOCOL;
    switch (which) {
    case 0: {
        const uint8_t *software = record + HEADER + 40;
        if (strchr("VRPUT", software[0]) == NULL || software[0] == 0) return S7COMMPLUS_ERR_PROTOCOL;
        text_field(identification->order_number, record + HEADER + 2, 20);
        text_field(identification->serial_number, record + HEADER + 22, 16);
        identification->hardware_revision = s7cp_get_u16(record + HEADER + 38);
        snprintf(identification->firmware, sizeof identification->firmware, "%c%u.%u.%u", software[0],
                 software[1], software[2], software[3]);
        identification->has_im0 = 1;
        break;
    }
    case 1:
        text_field(identification->plant_designation, record + HEADER, 32);
        text_field(identification->location, record + HEADER + 32, 22);
        identification->has_im1 = 1;
        break;
    case 2:
        text_field(identification->installation_date, record + HEADER, 16);
        identification->has_im2 = 1;
        break;
    default:
        text_field(identification->additional_information, record + HEADER, 54);
        identification->has_im3 = 1;
        break;
    }
    return S7COMMPLUS_OK;
}
