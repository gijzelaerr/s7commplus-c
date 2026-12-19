/* Internal: text conversions to UTF-8, with U+FFFD for what cannot be decoded, as
 * Python's errors="replace" does. */
#ifndef S7COMMPLUS_TEXT_H
#define S7COMMPLUS_TEXT_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"

/* UTF-8 with each maximal invalid subpart replaced by U+FFFD. */
void s7cp_utf8_lossy(s7cp_buf *out, const uint8_t *text, size_t size);
void s7cp_utf8_from_latin1(s7cp_buf *out, const uint8_t *text, size_t size);
/* UTF-16BE; an unpaired surrogate or a trailing odd byte becomes U+FFFD. */
void s7cp_utf8_from_utf16be(s7cp_buf *out, const uint8_t *text, size_t size);
/* 1 when text is strict UTF-8, as Python's bytes.decode("utf-8") accepts it. */
int s7cp_utf8_valid(const uint8_t *text, size_t size);
/* An object name (ObjectVariableTypeName), as codec.decode_object_name reads it: UTF-16BE
 * when it holds a zero byte, else UTF-8, else latin-1; trailing NULs are removed. */
void s7cp_utf8_from_object_name(s7cp_buf *out, const uint8_t *text, size_t size);

#endif
