/* Internal: raw DEFLATE (RFC 1951) decoding with an optional preset dictionary. */
#ifndef S7COMMPLUS_INFLATE_H
#define S7COMMPLUS_INFLATE_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"

typedef enum s7cp_inflate_result {
    S7CP_INFLATE_DONE = 0,      /* the final block ended */
    S7CP_INFLATE_TRUNCATED = 1, /* the input ended first; `out` holds what was decoded */
    S7CP_INFLATE_CORRUPT = 2,
    S7CP_INFLATE_TOO_LARGE = 3, /* more than max_output bytes */
    S7CP_INFLATE_NO_MEMORY = 4
} s7cp_inflate_result;

/* Decode a raw deflate stream and append the output to `out`. The dictionary (its last
 * 32 KiB) is the window the stream may refer back into, as zlib's inflateSetDictionary.
 * `consumed` gets the number of input bytes up to the end of the last byte that was read. */
s7cp_inflate_result s7cp_inflate(const uint8_t *in, size_t in_size, const uint8_t *dictionary, size_t dictionary_size,
                                 size_t max_output, s7cp_buf *out, size_t *consumed);

#endif
