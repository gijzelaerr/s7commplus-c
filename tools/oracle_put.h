/* How the decoder oracles write their answers. */
#ifndef S7CP_ORACLE_PUT_H
#define S7CP_ORACLE_PUT_H

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/buffer.h"

static inline void put(s7cp_buf *out, const char *format, ...) {
    char text[256];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(text, sizeof text, format, args);
    va_end(args);
    if (n > 0) s7cp_buf_append(out, text, (size_t)n < sizeof text ? (size_t)n : sizeof text - 1);
}

static inline void put_hex(s7cp_buf *out, const uint8_t *data, size_t size) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < size; i++) {
        char pair[2] = {digits[data[i] >> 4], digits[data[i] & 15]};
        s7cp_buf_append(out, pair, 2);
    }
}

static inline void put_str_hex(s7cp_buf *out, const char *text) { put_hex(out, (const uint8_t *)text, strlen(text)); }

static inline void put_text_hex(s7cp_buf *out, const char *text) {
    if (text == NULL || *text == '\0') s7cp_buf_append(out, "-", 1);
    else put_hex(out, (const uint8_t *)text, strlen(text));
}

#endif
