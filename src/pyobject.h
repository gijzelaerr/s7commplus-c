/* Internal: PValues and objects read exactly as the Python client's
 * codec.decode_pvalue_to_bytes and typeinfo.parse_object read them, so that the C
 * client accepts, rejects and returns what the reference does for the same reply.
 *
 * decode_pvalue_to_bytes returns a fixed-size value or a string cut short as it is and
 * moves past the end of the reply; these functions do the same, so a caller must check
 * the position against the size. */
#ifndef S7COMMPLUS_PYOBJECT_H
#define S7COMMPLUS_PYOBJECT_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"

#define S7CP_PY_MAX_NESTING 200u

/* A VLQ at *pos as decode_uint32_vlq (kind 0), decode_uint64_vlq (1), decode_int32_vlq (2)
 * or decode_int64_vlq (3); 0 when it raises. Signed values come back in *value as int64
 * bits. */
int s7cp_py_vlq(const uint8_t *d, size_t n, size_t *pos, int kind, uint64_t *value);

/* decode_pvalue_to_bytes from *pos: moves *pos where it leaves the offset (possibly past
 * the end) and, when `out` is not NULL, appends the bytes it returns. 0 when it raises. */
int s7cp_py_value(const uint8_t *d, size_t n, size_t *pos, unsigned depth, s7cp_buf *out);

/* typeinfo.parse_object from the 0xA1 at *pos, without keeping anything; 0 when it raises. */
int s7cp_py_object(const uint8_t *d, size_t n, size_t *pos, unsigned depth);

/* An object as typeinfo.parse_object keeps it, with only the attributes asked for. */
typedef struct s7cp_py_obj {
    uint32_t relation_id;
    uint32_t class_id;
    s7cp_buf *values; /* one per wanted attribute; the last occurrence wins */
    uint8_t *present;
    struct s7cp_py_obj *children;
    size_t child_count, child_capacity;
} s7cp_py_obj;

/* typeinfo.parse_object_list at *pos, keeping the attributes in `wanted`. Returns 0 when
 * the reference raises (malformed or cut short inside a value), -1 when out of memory,
 * else 1 with the objects in *objects (free with s7cp_py_objects_free). */
int s7cp_py_object_list(const uint8_t *d, size_t n, size_t pos, const uint32_t *wanted, size_t wanted_count,
                        s7cp_py_obj **objects, size_t *count);
void s7cp_py_objects_free(s7cp_py_obj *objects, size_t count, size_t wanted_count);

#endif
