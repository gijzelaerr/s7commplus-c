/**
 * @file
 * Typed values (PValues): a flags byte, a datatype byte and the value.
 *
 * s7commplus_pvalue_decode follows s7commplus-lean (LeanS7CommPlus/PValue.lean): a scalar
 * with flags 0x00 or 0x80, the fixed-width types big-endian, the integer types marked VLQ
 * there as VLQs, BLOBs (root id 0 or 1, or a type-safe BLOB with root id 2 or more, an
 * eight-byte header and flags 0x02, 0x03 or 0x83) and WSTRINGs. Arrays and structs are
 * refused there; s7commplus_value_to_bytes reads them as the Python reference's
 * decode_pvalue_to_bytes does, for read replies.
 */
#ifndef S7COMMPLUS_PVALUE_H
#define S7COMMPLUS_PVALUE_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum s7commplus_datatype {
    S7COMMPLUS_DT_NULL = 0x00,
    S7COMMPLUS_DT_BOOL = 0x01,
    S7COMMPLUS_DT_USINT = 0x02,
    S7COMMPLUS_DT_UINT = 0x03,
    S7COMMPLUS_DT_UDINT = 0x04,
    S7COMMPLUS_DT_ULINT = 0x05,
    S7COMMPLUS_DT_SINT = 0x06,
    S7COMMPLUS_DT_INT = 0x07,
    S7COMMPLUS_DT_DINT = 0x08,
    S7COMMPLUS_DT_LINT = 0x09,
    S7COMMPLUS_DT_BYTE = 0x0a,
    S7COMMPLUS_DT_WORD = 0x0b,
    S7COMMPLUS_DT_DWORD = 0x0c,
    S7COMMPLUS_DT_LWORD = 0x0d,
    S7COMMPLUS_DT_REAL = 0x0e,
    S7COMMPLUS_DT_LREAL = 0x0f,
    S7COMMPLUS_DT_TIMESTAMP = 0x10,
    S7COMMPLUS_DT_TIMESPAN = 0x11,
    S7COMMPLUS_DT_RID = 0x12,
    S7COMMPLUS_DT_AID = 0x13,
    S7COMMPLUS_DT_BLOB = 0x14,
    S7COMMPLUS_DT_WSTRING = 0x15,
    S7COMMPLUS_DT_VARIANT = 0x16,
    S7COMMPLUS_DT_STRUCT = 0x17,
    S7COMMPLUS_DT_S7STRING = 0x19
} s7commplus_datatype;

/** A decoded scalar. `bits` holds integers, fixed-width values and IEEE bit patterns: signed
 * values as their two's-complement pattern widened to 64 bits. `data` and `size` hold the
 * bytes of a BLOB or WSTRING; `data` points into the decoded input. */
typedef struct s7commplus_pvalue {
    uint8_t flags;
    uint8_t datatype;
    uint64_t bits;
    const uint8_t *data;
    size_t size;
    uint32_t blob_root;
    uint64_t blob_header; /**< type-safe BLOBs (blob_root >= 2) only */
    uint32_t blob_flags;  /**< type-safe BLOBs only */
} s7commplus_pvalue;

/** Decode one scalar PValue from data[0..size). */
s7commplus_status s7commplus_pvalue_decode(const uint8_t *data, size_t size, s7commplus_pvalue *value,
                                           size_t *consumed);

/** The value's bytes as the Python reference's decode_pvalue_to_bytes gives them: fixed-width
 * values in their width, VLQ integers widened to 4 or 8 big-endian bytes, the bytes of a BLOB
 * or WSTRING. Writes at most `capacity` bytes to `out` (which may be NULL when capacity is 0)
 * and returns the full length. */
size_t s7commplus_pvalue_raw(const s7commplus_pvalue *value, uint8_t *out, size_t capacity);

/** Encode a scalar of a fixed-width or VLQ datatype from its `bits` (as s7commplus_pvalue
 * holds them), with flags 0x00. Writes at most `capacity` bytes and returns the full length,
 * or 0 for a datatype without a numeric encoding. */
size_t s7commplus_pvalue_encode_number(uint8_t datatype, uint64_t bits, uint8_t *out, size_t capacity);

/** The width in bytes of a datatype's big-endian value (1, 2, 4 or 8), or 0 for a datatype
 * with no fixed width (NULL, BLOB, WSTRING, STRUCT, ...). VLQ integers count their widened
 * width. */
size_t s7commplus_datatype_width(uint8_t datatype);

#ifdef __cplusplus
}
#endif

#endif
