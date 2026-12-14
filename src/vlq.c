#include "s7commplus/vlq.h"

/* Up to `limit` seven-bit groups; the last group has its high bit clear. */
static s7commplus_status read_groups(const uint8_t *data, size_t size, unsigned limit, uint64_t *unsigned_value,
                             size_t *consumed) {
    uint64_t accumulator = 0;
    for (size_t index = 0; index < limit; index++) {
        if (index >= size) {
            return S7COMMPLUS_ERR_TRUNCATED;
        }
        uint8_t byte = data[index];
        accumulator = accumulator * 128u + (byte & 0x7fu);
        if (byte < 0x80u) {
            *unsigned_value = accumulator;
            *consumed = index + 1;
            return S7COMMPLUS_OK;
        }
    }
    return S7COMMPLUS_ERR_TOO_LONG;
}

/* Up to eight seven-bit groups; when all eight continue, a ninth byte of eight bits. */
static s7commplus_status read_groups_then_byte(const uint8_t *data, size_t size, uint64_t *unsigned_value,
                                       size_t *consumed) {
    uint64_t accumulator = 0;
    for (size_t index = 0; index < 8; index++) {
        if (index >= size) {
            return S7COMMPLUS_ERR_TRUNCATED;
        }
        uint8_t byte = data[index];
        accumulator = accumulator * 128u + (byte & 0x7fu);
        if (byte < 0x80u) {
            *unsigned_value = accumulator;
            *consumed = index + 1;
            return S7COMMPLUS_OK;
        }
    }
    if (size < 9) {
        return S7COMMPLUS_ERR_TRUNCATED;
    }
    /* accumulator < 2^56 here, so this cannot overflow. */
    *unsigned_value = accumulator * 256u + data[8];
    *consumed = 9;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_vlq_decode_u32(const uint8_t *data, size_t size, uint32_t *value, size_t *consumed) {
    uint64_t raw;
    size_t read;
    s7commplus_status status = read_groups(data, size, 5, &raw, &read);
    if (status != S7COMMPLUS_OK) {
        return status;
    }
    if (raw > UINT32_MAX) {
        return S7COMMPLUS_ERR_RANGE;
    }
    *value = (uint32_t)raw;
    *consumed = read;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_vlq_decode_u64(const uint8_t *data, size_t size, uint64_t *value, size_t *consumed) {
    uint64_t raw;
    size_t read;
    s7commplus_status status = read_groups_then_byte(data, size, &raw, &read);
    if (status != S7COMMPLUS_OK) {
        return status;
    }
    *value = raw;
    *consumed = read;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_vlq_decode_i32(const uint8_t *data, size_t size, int32_t *value, size_t *consumed) {
    uint64_t raw;
    size_t read;
    s7commplus_status status = read_groups(data, size, 5, &raw, &read);
    if (status != S7COMMPLUS_OK) {
        return status;
    }
    /* Two's complement over 7 * read bits (at most 35, so int64_t holds every step). */
    int64_t width = (int64_t)1 << (7 * read);
    int64_t signed_value = 2 * (int64_t)raw >= width ? (int64_t)raw - width : (int64_t)raw;
    if (signed_value < INT32_MIN || signed_value > INT32_MAX) {
        return S7COMMPLUS_ERR_RANGE;
    }
    *value = (int32_t)signed_value;
    *consumed = read;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_vlq_decode_i64(const uint8_t *data, size_t size, int64_t *value, size_t *consumed) {
    uint64_t raw;
    size_t read;
    s7commplus_status status = read_groups_then_byte(data, size, &raw, &read);
    if (status != S7COMMPLUS_OK) {
        return status;
    }
    if (read == 9) {
        /* The 64-bit pattern itself: every value is in range. */
        *value = raw >= ((uint64_t)1 << 63) ? -(int64_t)(~raw) - 1 : (int64_t)raw;
    } else {
        /* At most 56 bits, so int64_t holds every step. */
        int64_t width = (int64_t)1 << (7 * read);
        *value = 2 * (int64_t)raw >= width ? (int64_t)raw - width : (int64_t)raw;
    }
    *consumed = read;
    return S7COMMPLUS_OK;
}
