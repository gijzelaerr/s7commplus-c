/**
 * @file
 * Variable-length quantities (VLQ) of S7CommPlus.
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

#include "s7commplus/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Each decoder reads from data[0..size), stores the value and the number of bytes read
 * on success, and leaves both untouched on failure. */
s7commplus_status s7commplus_vlq_decode_u32(const uint8_t *data, size_t size, uint32_t *value, size_t *consumed);
s7commplus_status s7commplus_vlq_decode_u64(const uint8_t *data, size_t size, uint64_t *value, size_t *consumed);
s7commplus_status s7commplus_vlq_decode_i32(const uint8_t *data, size_t size, int32_t *value, size_t *consumed);
s7commplus_status s7commplus_vlq_decode_i64(const uint8_t *data, size_t size, int64_t *value, size_t *consumed);

/** The shortest encoding of each value, as the Python reference and the PLC send it, into
 * `out`, which must hold S7COMMPLUS_VLQ_MAX (9) bytes. Return the number of bytes written. */
#define S7COMMPLUS_VLQ_MAX 9
size_t s7commplus_vlq_encode_u32(uint32_t value, uint8_t *out);
size_t s7commplus_vlq_encode_u64(uint64_t value, uint8_t *out);
size_t s7commplus_vlq_encode_i32(int32_t value, uint8_t *out);
size_t s7commplus_vlq_encode_i64(int64_t value, uint8_t *out);

#ifdef __cplusplus
}
#endif

#endif
