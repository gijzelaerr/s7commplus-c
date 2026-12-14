#include "buffer.h"

#include <stdlib.h>
#include <string.h>

#include "s7commplus/vlq.h"

void s7cp_buf_init(s7cp_buf *buf) {
    buf->data = NULL;
    buf->size = 0;
    buf->capacity = 0;
    buf->failed = 0;
}

void s7cp_buf_free(s7cp_buf *buf) {
    free(buf->data);
    s7cp_buf_init(buf);
}

void s7cp_buf_clear(s7cp_buf *buf) {
    buf->size = 0;
    buf->failed = 0;
}

int s7cp_buf_reserve(s7cp_buf *buf, size_t extra) {
    if (buf->failed) return 0;
    if (extra > SIZE_MAX - buf->size) {
        buf->failed = 1;
        return 0;
    }
    size_t needed = buf->size + extra;
    if (needed <= buf->capacity) return 1;
    size_t capacity = buf->capacity ? buf->capacity : 64;
    while (capacity < needed) {
        if (capacity > SIZE_MAX / 2) {
            capacity = needed;
            break;
        }
        capacity *= 2;
    }
    uint8_t *grown = realloc(buf->data, capacity);
    if (grown == NULL) {
        buf->failed = 1;
        return 0;
    }
    buf->data = grown;
    buf->capacity = capacity;
    return 1;
}

void s7cp_buf_append(s7cp_buf *buf, const void *data, size_t size) {
    if (size == 0 || !s7cp_buf_reserve(buf, size)) return;
    memcpy(buf->data + buf->size, data, size);
    buf->size += size;
}

void s7cp_buf_u8(s7cp_buf *buf, uint8_t value) { s7cp_buf_append(buf, &value, 1); }

void s7cp_buf_u16(s7cp_buf *buf, uint16_t value) {
    uint8_t bytes[2];
    s7cp_put_u16(bytes, value);
    s7cp_buf_append(buf, bytes, 2);
}

void s7cp_buf_u32(s7cp_buf *buf, uint32_t value) {
    uint8_t bytes[4];
    s7cp_put_u32(bytes, value);
    s7cp_buf_append(buf, bytes, 4);
}

void s7cp_buf_u64(s7cp_buf *buf, uint64_t value) {
    s7cp_buf_u32(buf, (uint32_t)(value >> 32));
    s7cp_buf_u32(buf, (uint32_t)value);
}

void s7cp_buf_vlq_u32(s7cp_buf *buf, uint32_t value) {
    uint8_t bytes[S7COMMPLUS_VLQ_MAX];
    s7cp_buf_append(buf, bytes, s7commplus_vlq_encode_u32(value, bytes));
}

void s7cp_buf_vlq_u64(s7cp_buf *buf, uint64_t value) {
    uint8_t bytes[S7COMMPLUS_VLQ_MAX];
    s7cp_buf_append(buf, bytes, s7commplus_vlq_encode_u64(value, bytes));
}

void s7cp_buf_vlq_i32(s7cp_buf *buf, int32_t value) {
    uint8_t bytes[S7COMMPLUS_VLQ_MAX];
    s7cp_buf_append(buf, bytes, s7commplus_vlq_encode_i32(value, bytes));
}

void s7cp_buf_vlq_i64(s7cp_buf *buf, int64_t value) {
    uint8_t bytes[S7COMMPLUS_VLQ_MAX];
    s7cp_buf_append(buf, bytes, s7commplus_vlq_encode_i64(value, bytes));
}

void s7cp_buf_consume(s7cp_buf *buf, size_t count) {
    if (count >= buf->size) {
        buf->size = 0;
        return;
    }
    memmove(buf->data, buf->data + count, buf->size - count);
    buf->size -= count;
}

s7commplus_status s7cp_read_u8(s7cp_reader *reader, uint8_t *value) {
    if (s7cp_reader_left(reader) < 1) return S7COMMPLUS_ERR_TRUNCATED;
    *value = reader->data[reader->offset++];
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_read_u16(s7cp_reader *reader, uint16_t *value) {
    if (s7cp_reader_left(reader) < 2) return S7COMMPLUS_ERR_TRUNCATED;
    *value = s7cp_get_u16(reader->data + reader->offset);
    reader->offset += 2;
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_read_u32(s7cp_reader *reader, uint32_t *value) {
    if (s7cp_reader_left(reader) < 4) return S7COMMPLUS_ERR_TRUNCATED;
    *value = s7cp_get_u32(reader->data + reader->offset);
    reader->offset += 4;
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_read_u64(s7cp_reader *reader, uint64_t *value) {
    if (s7cp_reader_left(reader) < 8) return S7COMMPLUS_ERR_TRUNCATED;
    *value = s7cp_get_u64(reader->data + reader->offset);
    reader->offset += 8;
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_read_bytes(s7cp_reader *reader, size_t count, const uint8_t **bytes) {
    if (s7cp_reader_left(reader) < count) return S7COMMPLUS_ERR_TRUNCATED;
    *bytes = reader->data + reader->offset;
    reader->offset += count;
    return S7COMMPLUS_OK;
}

#define S7CP_READ_VLQ(name, type, decoder)                                                         \
    s7commplus_status name(s7cp_reader *reader, type *value) {                                     \
        size_t consumed;                                                                           \
        s7commplus_status status = decoder(reader->data + reader->offset, s7cp_reader_left(reader), \
                                           value, &consumed);                                      \
        if (status == S7COMMPLUS_OK) reader->offset += consumed;                                   \
        return status;                                                                             \
    }

S7CP_READ_VLQ(s7cp_read_vlq_u32, uint32_t, s7commplus_vlq_decode_u32)
S7CP_READ_VLQ(s7cp_read_vlq_u64, uint64_t, s7commplus_vlq_decode_u64)
S7CP_READ_VLQ(s7cp_read_vlq_i32, int32_t, s7commplus_vlq_decode_i32)
S7CP_READ_VLQ(s7cp_read_vlq_i64, int64_t, s7commplus_vlq_decode_i64)
