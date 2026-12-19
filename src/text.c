#include "text.h"

#include <string.h>

static void put_code_point(s7cp_buf *out, uint32_t c) {
    if (c < 0x80) {
        s7cp_buf_u8(out, (uint8_t)c);
    } else if (c < 0x800) {
        s7cp_buf_u8(out, (uint8_t)(0xc0 | (c >> 6)));
        s7cp_buf_u8(out, (uint8_t)(0x80 | (c & 0x3f)));
    } else if (c < 0x10000) {
        s7cp_buf_u8(out, (uint8_t)(0xe0 | (c >> 12)));
        s7cp_buf_u8(out, (uint8_t)(0x80 | ((c >> 6) & 0x3f)));
        s7cp_buf_u8(out, (uint8_t)(0x80 | (c & 0x3f)));
    } else {
        s7cp_buf_u8(out, (uint8_t)(0xf0 | (c >> 18)));
        s7cp_buf_u8(out, (uint8_t)(0x80 | ((c >> 12) & 0x3f)));
        s7cp_buf_u8(out, (uint8_t)(0x80 | ((c >> 6) & 0x3f)));
        s7cp_buf_u8(out, (uint8_t)(0x80 | (c & 0x3f)));
    }
}

#define REPLACEMENT 0xfffdu

void s7cp_utf8_lossy(s7cp_buf *out, const uint8_t *text, size_t size) {
    size_t at = 0;
    while (at < size) {
        uint8_t lead = text[at];
        size_t length;
        uint8_t low = 0x80, high = 0xbf; /* the range of the second byte */
        if (lead < 0x80) {
            s7cp_buf_u8(out, lead);
            at++;
            continue;
        } else if (lead >= 0xc2 && lead <= 0xdf) {
            length = 2;
        } else if (lead >= 0xe0 && lead <= 0xef) {
            length = 3;
            if (lead == 0xe0) low = 0xa0;
            if (lead == 0xed) high = 0x9f;
        } else if (lead >= 0xf0 && lead <= 0xf4) {
            length = 4;
            if (lead == 0xf0) low = 0x90;
            if (lead == 0xf4) high = 0x8f;
        } else {
            put_code_point(out, REPLACEMENT);
            at++;
            continue;
        }
        size_t valid = 1;
        while (valid < length && at + valid < size) {
            uint8_t c = text[at + valid];
            uint8_t lo = valid == 1 ? low : 0x80, hi = valid == 1 ? high : 0xbf;
            if (c < lo || c > hi) break;
            valid++;
        }
        if (valid == length) {
            s7cp_buf_append(out, text + at, length);
        } else {
            put_code_point(out, REPLACEMENT);
        }
        at += valid;
    }
}

void s7cp_utf8_from_latin1(s7cp_buf *out, const uint8_t *text, size_t size) {
    for (size_t at = 0; at < size; at++) put_code_point(out, text[at]);
}

void s7cp_utf8_from_utf16be(s7cp_buf *out, const uint8_t *text, size_t size) {
    size_t at = 0;
    while (at + 2 <= size) {
        uint32_t unit = ((uint32_t)text[at] << 8) | text[at + 1];
        at += 2;
        if (unit >= 0xd800 && unit <= 0xdbff && at + 2 <= size) {
            uint32_t next = ((uint32_t)text[at] << 8) | text[at + 1];
            if (next >= 0xdc00 && next <= 0xdfff) {
                put_code_point(out, 0x10000u + ((unit - 0xd800u) << 10) + (next - 0xdc00u));
                at += 2;
                continue;
            }
        }
        put_code_point(out, unit >= 0xd800 && unit <= 0xdfff ? REPLACEMENT : unit);
    }
    if (at < size) put_code_point(out, REPLACEMENT);
}

int s7cp_utf8_valid(const uint8_t *text, size_t size) {
    size_t i = 0;
    while (i < size) {
        uint8_t c = text[i];
        if (c < 0x80) {
            i++;
            continue;
        }
        size_t extra;
        uint8_t low = 0x80, high = 0xbf; /* the range of the second byte */
        if (c >= 0xc2 && c <= 0xdf) {
            extra = 1;
        } else if (c >= 0xe0 && c <= 0xef) {
            extra = 2;
            if (c == 0xe0) low = 0xa0;
            if (c == 0xed) high = 0x9f;
        } else if (c >= 0xf0 && c <= 0xf4) {
            extra = 3;
            if (c == 0xf0) low = 0x90;
            if (c == 0xf4) high = 0x8f;
        } else {
            return 0;
        }
        if (size - i <= extra) return 0;
        if (text[i + 1] < low || text[i + 1] > high) return 0;
        for (size_t k = 2; k <= extra; k++) {
            if ((text[i + k] & 0xc0) != 0x80) return 0;
        }
        i += extra + 1;
    }
    return 1;
}

void s7cp_utf8_from_object_name(s7cp_buf *out, const uint8_t *text, size_t size) {
    size_t start = out->size;
    if (size == 0) return;
    if (memchr(text, 0, size) != NULL) {
        s7cp_utf8_from_utf16be(out, text, size);
    } else if (s7cp_utf8_valid(text, size)) {
        s7cp_buf_append(out, text, size);
    } else {
        s7cp_utf8_from_latin1(out, text, size);
    }
    while (out->size > start && out->data[out->size - 1] == 0) out->size--;
}
