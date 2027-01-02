/* The corpus kinds of a program's texts, alarm classes, folders, tag flags, limits, snapshots,
 * traces and block watches (tools/oracle_program.c). */
#ifndef S7CP_ORACLE_PROGRAM_H
#define S7CP_ORACLE_PROGRAM_H

#include <stddef.h>
#include <stdint.h>

#include "../src/buffer.h"

/* As s7cp_oracle_kind. */
int s7cp_oracle_program_kind(const char *kind, const uint8_t *data, size_t size, s7cp_buf *out);

#endif
