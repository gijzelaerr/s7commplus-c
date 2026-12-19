/* The conformance-corpus kinds both decoder oracles share (tools/oracle_kinds.c). */
#ifndef S7CP_ORACLE_KINDS_H
#define S7CP_ORACLE_KINDS_H

#include <stddef.h>
#include <stdint.h>

#include "../src/buffer.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Answer one corpus case: 1 with RESULT in `out` and CONSUMED in *consumed, 0 for `err`,
 * -1 for a kind this file does not decode. */
int s7cp_oracle_kind(const char *kind, const uint8_t *data, size_t size, s7cp_buf *out, size_t *consumed);

#ifdef __cplusplus
}
#endif

#endif
