/* Internal: a growable byte buffer for encoding and a bounded reader for decoding. */
#ifndef S7COMMPLUS_BUFFER_H
#define S7COMMPLUS_BUFFER_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/status.h"

/* An append-only buffer. An allocation failure sets `failed`; later appends do nothing, so
 * a builder checks once at the end. */
typedef struct s7cp_buf {
    uint8_t *data;
    size_t size;
    size_t capacity;
    int failed;
} s7cp_buf;

void s7cp_buf_init(s7cp_buf *buf);
void s7cp_buf_free(s7cp_buf *buf);
void s7cp_buf_clear(s7cp_buf *buf);
int s7cp_buf_reserve(s7cp_buf *buf, size_t extra);
void s7cp_buf_append(s7cp_buf *buf, const void *data, size_t size);
void s7cp_buf_u8(s7cp_buf *buf, uint8_t value);
void s7cp_buf_u16(s7cp_buf *buf, uint16_t value);
void s7cp_buf_u32(s7cp_buf *buf, uint32_t value);
void s7cp_buf_u64(s7cp_buf *buf, uint64_t value);
void s7cp_buf_vlq_u32(s7cp_buf *buf, uint32_t value);
void s7cp_buf_vlq_u64(s7cp_buf *buf, uint64_t value);
void s7cp_buf_vlq_i32(s7cp_buf *buf, int32_t value);
void s7cp_buf_vlq_i64(s7cp_buf *buf, int64_t value);
/* Remove the first `count` bytes. */
void s7cp_buf_consume(s7cp_buf *buf, size_t count);

/* A reader over data[0..size). Every read checks the bounds and leaves the position
 * unchanged on failure. */
typedef struct s7cp_reader {
    const uint8_t *data;
    size_t size;
    size_t offset;
} s7cp_reader;

static inline s7cp_reader s7cp_reader_make(const uint8_t *data, size_t size) {
    static const uint8_t empty[1] = {0};
    s7cp_reader reader = {data != NULL ? data : empty, data != NULL ? size : 0, 0};
    return reader;
}
static inline size_t s7cp_reader_left(const s7cp_reader *reader) { return reader->size - reader->offset; }

s7commplus_status s7cp_read_u8(s7cp_reader *reader, uint8_t *value);
s7commplus_status s7cp_read_u16(s7cp_reader *reader, uint16_t *value);
s7commplus_status s7cp_read_u32(s7cp_reader *reader, uint32_t *value);
s7commplus_status s7cp_read_u64(s7cp_reader *reader, uint64_t *value);
s7commplus_status s7cp_read_bytes(s7cp_reader *reader, size_t count, const uint8_t **bytes);
s7commplus_status s7cp_read_vlq_u32(s7cp_reader *reader, uint32_t *value);
s7commplus_status s7cp_read_vlq_u64(s7cp_reader *reader, uint64_t *value);
s7commplus_status s7cp_read_vlq_i32(s7cp_reader *reader, int32_t *value);
s7commplus_status s7cp_read_vlq_i64(s7cp_reader *reader, int64_t *value);

static inline uint16_t s7cp_get_u16(const uint8_t *p) { return (uint16_t)((unsigned)p[0] << 8 | p[1]); }
static inline uint32_t s7cp_get_u32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static inline uint64_t s7cp_get_u64(const uint8_t *p) {
    return (uint64_t)s7cp_get_u32(p) << 32 | s7cp_get_u32(p + 4);
}
static inline void s7cp_put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static inline void s7cp_put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

#define S7CP_TRY(expr)                                   \
    do {                                                 \
        s7commplus_status s7cp_try_status_ = (expr);     \
        if (s7cp_try_status_ != S7COMMPLUS_OK) return s7cp_try_status_; \
    } while (0)

#endif
