/* Variable-length quantities (VLQ) of S7CommPlus.
 *
 * Decoders follow lean-s7commplus (LeanS7CommPlus/Vlq.lean, VlqSigned.lean): seven-bit
 * groups, most significant first, the high bit marking a continuation. 32-bit values take
 * at most five groups. 64-bit values take at most eight groups and then, when all eight
 * continue, a ninth byte carrying eight bits. Signed values are the two's-complement
 * pattern over the groups read (or over 64 bits for the nine-byte form).
 *
 * The decoders never read past `size` bytes and never allocate.
 */
#ifndef S7COMMPLUS_VLQ_H
#define S7COMMPLUS_VLQ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum s7commplus_status {
    S7COMMPLUS_OK = 0,
    S7COMMPLUS_ERR_TRUNCATED = -1,  /* the input ends inside the value */
    S7COMMPLUS_ERR_TOO_LONG = -2,   /* more groups than the type allows */
    S7COMMPLUS_ERR_RANGE = -3       /* the value does not fit the type */
} s7commplus_status;

/* Each decoder reads from data[0..size), stores the value and the number of bytes read
 * on success, and leaves both untouched on failure. */
s7commplus_status s7commplus_vlq_decode_u32(const uint8_t *data, size_t size, uint32_t *value, size_t *consumed);
s7commplus_status s7commplus_vlq_decode_u64(const uint8_t *data, size_t size, uint64_t *value, size_t *consumed);
s7commplus_status s7commplus_vlq_decode_i32(const uint8_t *data, size_t size, int32_t *value, size_t *consumed);
s7commplus_status s7commplus_vlq_decode_i64(const uint8_t *data, size_t size, int64_t *value, size_t *consumed);

#ifdef __cplusplus
}
#endif

#endif
