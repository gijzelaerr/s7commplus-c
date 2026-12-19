#include "s7commplus/legitimation.h"

#include <string.h>

#include "buffer.h"
#include "crypto.h"
#include "s7commplus/pvalue.h"
#include "s7commplus/vlq.h"

#define PAOM_STRING_ID 319u
#define LEGITIMATION_PAYLOAD_STRUCT 40400u
#define LEGITIMATION_PAYLOAD_TYPE 40401u
#define LEGITIMATION_PAYLOAD_USERNAME 40402u
#define LEGITIMATION_PAYLOAD_PASSWORD 40403u

const char *s7commplus_legitimation_mode_name(s7commplus_legitimation_mode mode) {
    switch (mode) {
    case S7COMMPLUS_LEGITIMATION_LEGACY: return "legacy";
    case S7COMMPLUS_LEGITIMATION_NEW: return "new";
    default: return "none";
    }
}

/* --- The device string --- */

static int is_space(uint8_t c) { return c == ' ' || (c >= 0x09 && c <= 0x0d) || (c >= 0x1c && c <= 0x1f); }
static int is_digit(uint8_t c) { return c >= '0' && c <= '9'; }

/* The series digit of the last model number in an order number: the first of three
 * digits after a '1' or '7' and optional whitespace, from the last place one starts. */
static int model_series(const uint8_t *field, size_t size) {
    int found = 0;
    for (size_t index = 0; index < size; index++) {
        if (field[index] != '1' && field[index] != '7') continue;
        size_t at = index + 1;
        while (at < size && is_space(field[at])) at++;
        if (at + 3 <= size && is_digit(field[at]) && is_digit(field[at + 1]) && is_digit(field[at + 2])) {
            found = field[at];
        }
    }
    return found;
}

/* major * 100 + minor of a field that is exactly V or S (any case), one or two digits, a
 * dot and one to four digits; -1 otherwise. */
static long firmware_number(const uint8_t *field, size_t size) {
    if (size == 0) return -1;
    uint8_t letter = field[0];
    if (letter != 'V' && letter != 'v' && letter != 'S' && letter != 's') return -1;
    size_t at = 1;
    long major = 0, minor = 0;
    size_t major_digits = 0, minor_digits = 0;
    while (at < size && is_digit(field[at])) {
        if (major_digits < 3) major = major * 10 + (field[at] - '0');
        major_digits++, at++;
    }
    if (at >= size || field[at] != '.') return -1;
    at++;
    while (at < size && is_digit(field[at])) {
        if (minor_digits < 5) minor = minor * 10 + (field[at] - '0');
        minor_digits++, at++;
    }
    if (at != size || major_digits < 1 || major_digits > 2 || minor_digits < 1 || minor_digits > 4) return -1;
    return major * 100 + minor;
}

static uint8_t upper(uint8_t c) { return (c >= 'a' && c <= 'z') ? (uint8_t)(c - 'a' + 'A') : c; }
static int is_letter(uint8_t c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }

/* Whether field[at..] starts with the upper-case ASCII prefix in any case; moves at past it. */
static int skip_prefix(const uint8_t *field, size_t size, size_t *at, const char *prefix) {
    size_t length = strlen(prefix);
    if (*at + length > size) return 0;
    for (size_t i = 0; i < length; i++) {
        if (upper(field[*at + i]) != (uint8_t)prefix[i]) return 0;
    }
    *at += length;
    return 1;
}

/* The series of a SIPLUS RAIL order number ("6AG2 214-..."): the 2 or 5 that starts the three
 * digits after 6AG2, as s7commplus's _SIPLUS_RAIL_MODEL_NUMBER reads it; 0 otherwise. */
static int siplus_rail_series(const uint8_t *field, size_t size) {
    size_t at = 0;
    while (at < size && is_space(field[at])) at++;
    if (!skip_prefix(field, size, &at, "6AG2")) return 0;
    while (at < size && is_space(field[at])) at++;
    if (at + 3 > size || (field[at] != '2' && field[at] != '5') || !is_digit(field[at + 1]) || !is_digit(field[at + 2]))
        return 0;
    return field[at];
}

/* An S7-1200 G2 order number, as s7commplus's _S7_1200_G2_ORDER_NUMBER matches it: an S7-1200
 * number (21x) whose second group has a 5 in its fourth place ("6ES7 214-1AH50-0XB0",
 * "6ES7 216-1AL51-0XB0", "6AG1 214-1AF50-2XB0"). */
static int is_s7_1200_g2(const uint8_t *field, size_t size) {
    size_t at = 0;
    while (at < size && is_space(field[at])) at++;
    if (at >= size || field[at] != '6') return 0;
    at++;
    if (!skip_prefix(field, size, &at, "ES7")) {
        if (!skip_prefix(field, size, &at, "AG") || at >= size || !is_digit(field[at])) return 0;
        at++;
    }
    while (at < size && is_space(field[at])) at++;
    if (at + 10 > size) return 0;
    const uint8_t *p = field + at;
    return p[0] == '2' && p[1] == '1' && is_digit(p[2]) && p[3] == '-' && is_digit(p[4]) && is_letter(p[5]) &&
           is_letter(p[6]) && p[7] == '5' && is_digit(p[8]) && p[9] == '-';
}

s7commplus_legitimation_mode s7commplus_decide_legitimation_mode(const char *device, size_t size) {
    if (device == NULL) return S7COMMPLUS_LEGITIMATION_NONE;
    const uint8_t *text = (const uint8_t *)device;
    if (memchr(text, '\n', size) != NULL) return S7COMMPLUS_LEGITIMATION_NONE;
    const uint8_t *first = memchr(text, ';', size);
    if (first == NULL) return S7COMMPLUS_LEGITIMATION_NONE;
    const uint8_t *model = first + 1;
    const uint8_t *end = text + size;
    const uint8_t *second = memchr(model, ';', (size_t)(end - model));
    if (second == NULL) return S7COMMPLUS_LEGITIMATION_NONE;
    const uint8_t *last = second + 1;
    for (const uint8_t *p = last; p < end; p++) {
        if (*p == ';') last = p + 1;
    }
    size_t model_size = (size_t)(second - model);
    /* A SINUMERIK ONE NCU (6FC5 5xx or 6FC5 317) counts as an S7-1500; a SIPLUS RAIL number
     * (6AG2 ...) has its series after 6AG2; anything else the last model number's. */
    int series = 0;
    size_t at = 0;
    if (skip_prefix(model, model_size, &at, "6FC5")) {
        while (at < model_size && is_space(model[at])) at++;
        if (at + 3 <= model_size && ((model[at] == '5' && is_digit(model[at + 1]) && is_digit(model[at + 2])) ||
                                     (model[at] == '3' && model[at + 1] == '1' && model[at + 2] == '7'))) {
            series = '5';
        }
    }
    if (series == 0) series = siplus_rail_series(model, model_size);
    if (series == 0) series = model_series(model, model_size);
    long firmware = firmware_number(last, (size_t)(end - last));
    if (series == 0 || firmware < 0) return S7COMMPLUS_LEGITIMATION_NONE;
    if (series == '5') {
        if (firmware < 209) return S7COMMPLUS_LEGITIMATION_NONE;
        return firmware < 301 ? S7COMMPLUS_LEGITIMATION_LEGACY : S7COMMPLUS_LEGITIMATION_NEW;
    }
    if (series == '2' && is_s7_1200_g2(model, model_size)) return S7COMMPLUS_LEGITIMATION_NEW;
    if (series == '2') {
        if (firmware < 403) return S7COMMPLUS_LEGITIMATION_NONE;
        return firmware < 407 ? S7COMMPLUS_LEGITIMATION_LEGACY : S7COMMPLUS_LEGITIMATION_NEW;
    }
    if (series == '6') return firmware < 2109 ? S7COMMPLUS_LEGITIMATION_NONE : S7COMMPLUS_LEGITIMATION_LEGACY;
    return S7COMMPLUS_LEGITIMATION_NONE;
}

/* Whether bytes are valid UTF-8 (no overlong forms, surrogates or values past U+10FFFF). */
static int valid_utf8(const uint8_t *text, size_t size) {
    size_t at = 0;
    while (at < size) {
        uint8_t c = text[at];
        size_t extra;
        uint32_t value, minimum;
        if (c < 0x80) {
            at++;
            continue;
        } else if ((c & 0xe0) == 0xc0) {
            extra = 1, value = c & 0x1fu, minimum = 0x80;
        } else if ((c & 0xf0) == 0xe0) {
            extra = 2, value = c & 0x0fu, minimum = 0x800;
        } else if ((c & 0xf8) == 0xf0) {
            extra = 3, value = c & 0x07u, minimum = 0x10000;
        } else {
            return 0;
        }
        if (size - at <= extra) return 0;
        for (size_t i = 1; i <= extra; i++) {
            if ((text[at + i] & 0xc0) != 0x80) return 0;
            value = (value << 6) | (text[at + i] & 0x3fu);
        }
        if (value < minimum || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) return 0;
        at += extra + 1;
    }
    return 1;
}

int s7commplus_session_version_string(const uint8_t *raw, size_t size, const uint8_t **text, size_t *text_size) {
    static const uint8_t needle[2] = {0x82, 0x3f}; /* VLQ of 319 */
    if (raw == NULL) return 0;
    for (size_t index = 0; index + 4 <= size; index++) {
        if (memcmp(raw + index, needle, 2) != 0 || raw[index + 3] != S7COMMPLUS_DT_WSTRING) continue;
        uint32_t length;
        size_t consumed;
        size_t at = index + 4;
        if (s7commplus_vlq_decode_u32(raw + at, size - at, &length, &consumed) != S7COMMPLUS_OK) continue;
        if (length > size - at - consumed) continue;
        if (!valid_utf8(raw + at + consumed, length)) continue;
        *text = raw + at + consumed;
        *text_size = length;
        return 1;
    }
    return 0;
}

int s7commplus_session_oms_version(const uint8_t *raw, size_t size, uint32_t *system_oms, uint32_t *project_oms,
                                   int *has_project_oms) {
    int has_system = 0;
    *has_project_oms = 0;
    *system_oms = 0;
    *project_oms = 0;
    if (raw == NULL || size < 2 || raw[1] != S7COMMPLUS_DT_STRUCT) return 0;
    size_t at = 6; /* flags, datatype and the 4-byte struct id */
    while (at < size) {
        uint32_t key, value;
        size_t consumed;
        if (s7commplus_vlq_decode_u32(raw + at, size - at, &key, &consumed) != S7COMMPLUS_OK) break;
        at += consumed;
        if (key == 0 || at + 2 > size) break; /* the terminator, or cut off */
        uint8_t flags = raw[at], datatype = raw[at + 1];
        at += 2;
        if (flags & 0x10) break;
        if (datatype == S7COMMPLUS_DT_UDINT) {
            if (s7commplus_vlq_decode_u32(raw + at, size - at, &value, &consumed) != S7COMMPLUS_OK) break;
            at += consumed;
            if (key == 315) {
                *system_oms = value;
                has_system = 1;
            } else if (key == 316) {
                *project_oms = value;
                *has_project_oms = 1;
            }
        } else if (datatype == S7COMMPLUS_DT_WSTRING || datatype == S7COMMPLUS_DT_BLOB ||
                   datatype == S7COMMPLUS_DT_S7STRING) {
            if (s7commplus_vlq_decode_u32(raw + at, size - at, &value, &consumed) != S7COMMPLUS_OK) break;
            at += consumed;
            if (value > size - at) break;
            at += value;
        } else {
            break; /* an element the walk cannot size: stop rather than guess */
        }
    }
    if (!has_system) *has_project_oms = 0, *project_oms = 0;
    return has_system;
}

s7commplus_legitimation_mode s7commplus_session_version_legitimation_mode(const uint8_t *raw, size_t size) {
    const uint8_t *text;
    size_t text_size;
    if (!s7commplus_session_version_string(raw, size, &text, &text_size)) return S7COMMPLUS_LEGITIMATION_NONE;
    return s7commplus_decide_legitimation_mode((const char *)text, text_size);
}

/* --- GetVarSubStreamed replies --- */

typedef int (*header_fn)(uint8_t flags, uint8_t datatype);

static int challenge_header(uint8_t flags, uint8_t datatype) {
    return datatype == S7COMMPLUS_DT_BLOB || (datatype == S7COMMPLUS_DT_USINT && (flags & 0x10));
}
static int level_header(uint8_t flags, uint8_t datatype) {
    return datatype == S7COMMPLUS_DT_UDINT && !(flags & 0x10);
}

/* Read the return value; then skip a zero marker unless a value `header` accepts starts
 * right there (a value's own flags byte may be 00). */
static s7commplus_status value_start(s7cp_reader *reader, header_fn header, uint64_t *return_value) {
    uint64_t value = 0;
    S7CP_TRY(s7cp_read_vlq_u64(reader, &value));
    if (return_value != NULL) *return_value = value;
    if (value != 0) return S7COMMPLUS_ERR_PLC;
    if (s7cp_reader_left(reader) >= 2) {
        uint8_t flags = reader->data[reader->offset];
        uint8_t datatype = reader->data[reader->offset + 1];
        if (!header(flags, datatype) && flags == 0) reader->offset++;
    }
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_decode_legitimation_challenge(const uint8_t *payload, size_t size,
                                                          const uint8_t **challenge, size_t *challenge_size,
                                                          uint64_t *return_value) {
    s7cp_reader reader = s7cp_reader_make(payload, size);
    S7CP_TRY(value_start(&reader, challenge_header, return_value));
    uint8_t flags, datatype;
    S7CP_TRY(s7cp_read_u8(&reader, &flags));
    S7CP_TRY(s7cp_read_u8(&reader, &datatype));
    if (datatype == S7COMMPLUS_DT_BLOB) {
        uint32_t root;
        S7CP_TRY(s7cp_read_vlq_u32(&reader, &root));
    } else if (!(datatype == S7COMMPLUS_DT_USINT && (flags & 0x10))) {
        return S7COMMPLUS_ERR_MALFORMED;
    }
    uint32_t length;
    S7CP_TRY(s7cp_read_vlq_u32(&reader, &length));
    const uint8_t *bytes;
    S7CP_TRY(s7cp_read_bytes(&reader, length, &bytes));
    *challenge = bytes;
    *challenge_size = length;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_decode_protection_level(const uint8_t *payload, size_t size, uint32_t *level,
                                                     uint64_t *return_value) {
    s7cp_reader reader = s7cp_reader_make(payload, size);
    S7CP_TRY(value_start(&reader, level_header, return_value));
    uint8_t flags, datatype;
    S7CP_TRY(s7cp_read_u8(&reader, &flags));
    S7CP_TRY(s7cp_read_u8(&reader, &datatype));
    if (!level_header(flags, datatype)) return S7COMMPLUS_ERR_MALFORMED;
    return s7cp_read_vlq_u32(&reader, level);
}

int s7commplus_legitimation_credentials_refused(uint64_t value) {
    uint64_t source = (value >> 32) & 0xffu;
    uint64_t generic = (value >> 40) & 0x7fu;
    int delegitimated;
    if (source == 0) {
        uint64_t code = value & 0xffffu;
        delegitimated = code == 22 || code == 0xff8a;
    } else {
        uint64_t code = value & 0xffffffffu;
        delegitimated = code == 22 || code == 0xffffff8au;
    }
    return delegitimated || (source == 24 && generic == 3);
}

/* --- Responses --- */

s7commplus_status s7commplus_legacy_legitimation_response(const char *password, const uint8_t *challenge,
                                                          size_t challenge_size, uint8_t out[20]) {
    if (challenge_size != 20) return S7COMMPLUS_ERR_MALFORMED;
    const char *text = password != NULL ? password : "";
    s7cp_sha1((const uint8_t *)text, strlen(text), out);
    for (size_t i = 0; i < 20; i++) out[i] ^= challenge[i];
    return S7COMMPLUS_OK;
}

static void blob_value(s7cp_buf *out, const uint8_t *data, size_t size) {
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_BLOB);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_vlq_u32(out, (uint32_t)size);
    s7cp_buf_append(out, data, size);
}

static void build_payload(s7cp_buf *out, const char *password, const char *username) {
    const char *secret_text = password != NULL ? password : "";
    const char *user = username != NULL ? username : "";
    uint8_t hash[20];
    const uint8_t *secret;
    size_t secret_size;
    uint32_t type;
    if (user[0] == '\0') {
        type = S7COMMPLUS_LEGITIMATION_LEGACY;
        s7cp_sha1((const uint8_t *)secret_text, strlen(secret_text), hash);
        secret = hash, secret_size = sizeof hash;
    } else {
        type = S7COMMPLUS_LEGITIMATION_NEW;
        secret = (const uint8_t *)secret_text, secret_size = strlen(secret_text);
    }
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_STRUCT);
    s7cp_buf_u32(out, LEGITIMATION_PAYLOAD_STRUCT);
    s7cp_buf_vlq_u32(out, LEGITIMATION_PAYLOAD_TYPE);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, type);
    s7cp_buf_vlq_u32(out, LEGITIMATION_PAYLOAD_USERNAME);
    blob_value(out, (const uint8_t *)user, strlen(user));
    s7cp_buf_vlq_u32(out, LEGITIMATION_PAYLOAD_PASSWORD);
    blob_value(out, secret, secret_size);
    s7cp_buf_u8(out, 0x00);
    s7cp_wipe(hash, sizeof hash);
}

static size_t copy_out(s7cp_buf *buf, uint8_t *out, size_t capacity) {
    if (buf->failed) return 0;
    size_t size = buf->size;
    if (out != NULL) memcpy(out, buf->data, size < capacity ? size : capacity);
    s7cp_wipe(buf->data, buf->size);
    s7cp_buf_free(buf);
    return size;
}

size_t s7commplus_legitimation_payload(const char *password, const char *username, uint8_t *out, size_t capacity) {
    s7cp_buf buf;
    s7cp_buf_init(&buf);
    build_payload(&buf, password, username);
    return copy_out(&buf, out, capacity);
}

size_t s7commplus_new_legitimation_response(const char *password, const char *username, const uint8_t *challenge,
                                            size_t challenge_size, const uint8_t oms_secret[32], uint8_t *out,
                                            size_t capacity) {
    if (challenge == NULL || challenge_size < 16 || oms_secret == NULL) return 0;
    s7cp_buf plain, cipher;
    s7cp_buf_init(&plain);
    s7cp_buf_init(&cipher);
    build_payload(&plain, password, username);
    uint8_t key[32];
    s7cp_sha256(oms_secret, 32, key);
    if (!plain.failed) s7cp_aes256_cbc_encrypt(key, challenge, plain.data, plain.size, &cipher);
    s7cp_wipe(key, sizeof key);
    size_t size = plain.failed ? 0 : copy_out(&cipher, out, capacity);
    if (plain.data != NULL) s7cp_wipe(plain.data, plain.size);
    s7cp_buf_free(&plain);
    s7cp_buf_free(&cipher);
    return size;
}
