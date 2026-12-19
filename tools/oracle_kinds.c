/* The decoder kinds of the s7commplus-lean conformance corpus beyond the VLQ, PValue,
 * legitimation, type-info, notification and alarm kinds: each reads its input as
 * DecodeMain.lean does and writes its RESULT. Shared by the C and C++ oracles. */
#include "oracle_kinds.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/codec.h"
#include "../src/device.h"
#include "../src/inflate.h"
#include "../src/keyed.h"
#include "../src/session_key.h"
#include "s7commplus/blob.h"
#include "s7commplus/legitimation.h"
#include "s7commplus/pvalue.h"
#include "s7commplus/vlq.h"

static void put(s7cp_buf *out, const char *format, ...) {
    char text[256];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(text, sizeof text, format, args);
    va_end(args);
    if (n > 0) s7cp_buf_append(out, text, (size_t)n < sizeof text ? (size_t)n : sizeof text - 1);
}

static void put_hex(s7cp_buf *out, const uint8_t *data, size_t size) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < size; i++) {
        char pair[2] = {digits[data[i] >> 4], digits[data[i] & 15]};
        s7cp_buf_append(out, pair, 2);
    }
}

static void put_text_hex(s7cp_buf *out, const char *text) {
    if (text == NULL || *text == '\0') s7cp_buf_append(out, "-", 1);
    else put_hex(out, (const uint8_t *)text, strlen(text));
}


static void put_pvalue_bytes(s7cp_buf *out, const s7commplus_pvalue *value) {
    size_t length = s7commplus_pvalue_raw(value, NULL, 0);
    if (value->data != NULL) {
        put_hex(out, value->data, length);
    } else {
        uint8_t raw[8];
        s7commplus_pvalue_raw(value, raw, sizeof raw);
        put_hex(out, raw, length);
    }
}

static int sessioninfo(const uint8_t *data, size_t size, s7cp_buf *out) {
    uint32_t system, project;
    int has_project;
    if (s7commplus_session_oms_version(data, size, &system, &project, &has_project)) {
        put(out, "%" PRIu32 "/", system);
        if (has_project) put(out, "%" PRIu32, project);
        else put(out, "-");
    } else {
        put(out, "-");
    }
    put(out, "|");
    const uint8_t *text;
    size_t text_size;
    s7commplus_device_info info;
    int found = 0;
    if (s7commplus_session_version_string(data, size, &text, &text_size)) {
        char *copy = malloc(text_size + 1);
        if (copy == NULL) return 0;
        memcpy(copy, text, text_size);
        copy[text_size] = '\0';
        found = memchr(text, 0, text_size) == NULL && s7commplus_parse_device_string(copy, &info) == S7COMMPLUS_OK;
        free(copy);
    }
    if (!found) {
        put(out, "-");
        return 1;
    }
    put_text_hex(out, info.order_number);
    put(out, "/");
    put_text_hex(out, info.firmware);
    put(out, "/");
    put_text_hex(out, info.name);
    put(out, "/%s", info.family != NULL ? info.family : "-");
    return 1;
}

static int variable_reply(const uint8_t *data, size_t size, s7commplus_pvalue *value) {
    uint64_t return_value;
    return s7cp_parse_variable_reply(data, size, &return_value, value) == S7COMMPLUS_OK;
}

static int im_record(const char *kind, const uint8_t *data, size_t size, s7cp_buf *out) {
    static const uint32_t addresses[] = {S7CP_ID_IM0_DATA, S7CP_ID_IM1_DATA, S7CP_ID_IM2_DATA, S7CP_ID_IM3_DATA};
    static const size_t widths[4][6] = {{2, 20, 16, 2, 4, 10}, {32, 22}, {16}, {54}};
    int which = kind[2] - '0';
    s7commplus_identification id;
    memset(&id, 0, sizeof id);
    if (s7cp_parse_im_record(addresses[which], data, size, &id) != S7COMMPLUS_OK) return 0;
    if (which == 0) {
        put_hex(out, data + 8, 20);
        put(out, "/");
        put_hex(out, data + 28, 16);
        put(out, "/%u/%s", id.hardware_revision, id.firmware);
        return 1;
    }
    size_t offset = 6;
    for (int i = 0; i < 6 && widths[which][i] != 0; i++) {
        if (i) put(out, "/");
        put_hex(out, data + offset, widths[which][i]);
        offset += widths[which][i];
    }
    return 1;
}

static int read_reply(const uint8_t *data, size_t size, s7cp_buf *out) {
    if (size < 1 || data[0] == 0) return 0;
    size_t count = data[0];
    s7cp_read_result results[256];
    for (size_t i = 0; i < count; i++) s7cp_buf_init(&results[i].value);
    uint64_t return_value = 0;
    int refused = 0;
    s7commplus_status status = s7cp_parse_read_reply(data + 1, size - 1, count, results, &return_value, &refused);
    int ok = status == S7COMMPLUS_OK || status == S7COMMPLUS_ERR_PLC;
    if (ok && refused) {
        put(out, "refused");
    } else if (ok) {
        for (size_t i = 0; i < count; i++) {
            if (i) put(out, ",");
            if (results[i].has_value) {
                put(out, "v");
                put_hex(out, results[i].value.data, results[i].value.size);
            } else {
                put(out, "-");
            }
        }
    }
    for (size_t i = 0; i < count; i++) s7cp_buf_free(&results[i].value);
    return ok;
}

static int write_reply(const uint8_t *data, size_t size, s7cp_buf *out) {
    if (size < 1 || data[0] == 0) return 0;
    size_t count = data[0];
    uint64_t errors[256], return_value = 0;
    int refused = 0;
    s7commplus_status status = s7cp_parse_write_reply(data + 1, size - 1, count, errors, &return_value, &refused);
    if (status != S7COMMPLUS_OK && status != S7COMMPLUS_ERR_PLC) return 0;
    if (refused) {
        put(out, "refused");
        return 1;
    }
    for (size_t i = 0; i < count; i++) {
        if (i) put(out, ",");
        if (errors[i] != 0) put(out, "%" PRIu64, errors[i]);
        else put(out, "-");
    }
    return 1;
}

static int create_object(const uint8_t *data, size_t size, s7cp_buf *out) {
    s7cp_create_object_reply reply;
    if (s7cp_parse_create_object_reply(data, size, &reply) != S7COMMPLUS_OK || reply.session_version == NULL) return 0;
    put_hex(out, reply.session_version, reply.session_version_size);
    put(out, "/");
    put_text_hex(out, reply.public_key_fingerprint);
    put(out, "/");
    if (reply.challenge != NULL) put_hex(out, reply.challenge, reply.challenge_size);
    else put(out, "-");
    if (reply.has_role) put(out, "/%" PRIu32, reply.role);
    else put(out, "/-");
    if (reply.has_roles) put(out, "/%" PRIu32, reply.roles);
    else put(out, "/-");
    return 1;
}

static int split_dictionary(const uint8_t *data, size_t size, const uint8_t **dictionary, size_t *dictionary_size,
                            const uint8_t **rest, size_t *rest_size) {
    if (size < 2) return 0;
    size_t n = s7cp_get_u16(data);
    if (2 + n > size) return 0;
    *dictionary = data + 2;
    *dictionary_size = n;
    *rest = data + 2 + n;
    *rest_size = size - 2 - n;
    return 1;
}

static int inflate_kind(const uint8_t *data, size_t size, s7cp_buf *out) {
    const uint8_t *dictionary, *stream;
    size_t dictionary_size, stream_size, consumed;
    if (!split_dictionary(data, size, &dictionary, &dictionary_size, &stream, &stream_size)) return 0;
    s7cp_buf result;
    s7cp_buf_init(&result);
    s7cp_inflate_result r =
        s7cp_inflate(stream, stream_size, dictionary, dictionary_size, (size_t)1 << 30, &result, &consumed);
    int ok = r == S7CP_INFLATE_DONE || r == S7CP_INFLATE_TRUNCATED;
    if (r == S7CP_INFLATE_TRUNCATED) put(out, "truncated");
    else if (ok) put_hex(out, result.data, result.size);
    s7cp_buf_free(&result);
    return ok;
}

static int presets(const uint8_t *data, size_t size, s7cp_buf *out) {
    size_t found = 0, position = 0;
    const s7commplus_preset *preset;
    while (s7commplus_next_preset_header(data, size, &position, &preset)) {
        if (found++) put(out, ";");
        put(out, "%zu:", position);
        for (const char *c = preset->kind; *c; c++) s7cp_buf_append(out, *c == ' ' ? "_" : c, 1);
        put(out, ":%08" PRIx32, preset->version);
        position++;
    }
    if (!found) put(out, "none");
    return 1;
}

/* Whether data is UTF-8 as Python decodes it (no surrogates, no overlong forms). */
static int utf8_valid(const uint8_t *data, size_t size) {
    for (size_t i = 0; i < size;) {
        uint8_t c = data[i];
        size_t n = c < 0x80 ? 1 : (c & 0xe0) == 0xc0 ? 2 : (c & 0xf0) == 0xe0 ? 3 : (c & 0xf8) == 0xf0 ? 4 : 0;
        if (n == 0 || i + n > size) return 0;
        uint32_t cp = n == 1 ? c : n == 2 ? c & 0x1fu : n == 3 ? c & 0x0fu : c & 0x07u;
        for (size_t k = 1; k < n; k++) {
            if ((data[i + k] & 0xc0) != 0x80) return 0;
            cp = cp << 6 | (data[i + k] & 0x3fu);
        }
        if ((n == 2 && cp < 0x80) || (n == 3 && cp < 0x800) || (n == 4 && (cp < 0x10000 || cp > 0x10ffff)) ||
            (cp >= 0xd800 && cp <= 0xdfff)) {
            return 0;
        }
        i += n;
    }
    return 1;
}

static int plcsim_kind(const char *kind, const uint8_t *data, size_t size, s7cp_buf *out) {
    if (strcmp(kind, "gcm24") == 0) {
        if (size < 32) return 0;
        uint8_t *sealed = malloc(size - 32 + 1), tag[16];
        if (sealed == NULL) return 0;
        s7cp_gcm24_encrypt(data, data + 16, data + 32, size - 32, sealed, tag);
        put_hex(out, sealed, size - 32);
        put(out, "/");
        put_hex(out, tag, 16);
        free(sealed);
        return 1;
    }
    if (strcmp(kind, "plcsimecho") == 0) {
        s7cp_buf patched;
        s7cp_buf_init(&patched);
        s7cp_append_plcsim_session_version(&patched, data, size);
        if (patched.size == 0) put(out, "-");
        else put_hex(out, patched.data, patched.size);
        s7cp_buf_free(&patched);
        return 1;
    }
    if (strcmp(kind, "plcsimblob") == 0) {
        if (size != 20 + 24 + 24 + 16 + 32 + 64) return 0;
        s7cp_plcsim_draws draws;
        memcpy(draws.key1, data + 20, 24);
        memcpy(draws.key2, data + 44, 24);
        memcpy(draws.iv, data + 68, 16);
        memcpy(draws.scalar, data + 84, 32);
        uint8_t blob[S7CP_PLCSIM_BLOB_SIZE], session_key[S7CP_SESSION_KEY_SIZE];
        if (s7cp_build_plcsim_blob(data + 116, data, 20, &draws, blob, session_key) != S7COMMPLUS_OK) return 0;
        put_hex(out, blob, sizeof blob);
        put(out, "/");
        put_hex(out, session_key, sizeof session_key);
        return 1;
    }
    /* plcsimlegit */
    if (size < 20 + 24 + 16 + 32 + 64) return 0;
    if (!utf8_valid(data + 156, size - 156)) return 0;
    const char *password = (const char *)data + 156;
    s7cp_plcsim_legitimation_draws draws;
    memcpy(draws.iv, data + 44, 16);
    memcpy(draws.scalar, data + 60, 32);
    uint8_t blob[S7CP_PLCSIM_LEGITIMATION_BLOB_SIZE];
    s7commplus_status status = s7cp_build_plcsim_legitimation_blob(data + 92, data, 20, data + 20, password, size - 156,
                                                                   &draws, blob);
    if (status != S7COMMPLUS_OK) return 0;
    put_hex(out, blob, sizeof blob);
    return 1;
}

int s7cp_oracle_kind(const char *kind, const uint8_t *data, size_t size, s7cp_buf *out, size_t *consumed) {
    *consumed = 0;
    s7commplus_pvalue value;
    if (strcmp(kind, "sessioninfo") == 0) return sessioninfo(data, size, out);
    if (strcmp(kind, "varreply") == 0) {
        if (!variable_reply(data, size, &value)) return 0;
        put(out, "%u/", value.datatype);
        put_pvalue_bytes(out, &value);
        return 1;
    }
    if (strcmp(kind, "clock") == 0) {
        if (!variable_reply(data, size, &value) || value.datatype != S7COMMPLUS_DT_TIMESTAMP) return 0;
        put(out, "%" PRIu64, value.bits / 1000u);
        return 1;
    }
    if (strncmp(kind, "im", 2) == 0 && kind[2] >= '0' && kind[2] <= '3' && kind[3] == '\0') {
        return im_record(kind, data, size, out);
    }
    if (strcmp(kind, "readreply") == 0) return read_reply(data, size, out);
    if (strcmp(kind, "writereply") == 0) return write_reply(data, size, out);
    if (strcmp(kind, "createobj") == 0) return create_object(data, size, out);
    if (strcmp(kind, "inflate") == 0) return inflate_kind(data, size, out);
    if (strcmp(kind, "presets") == 0) return presets(data, size, out);
    if (strcmp(kind, "gcm24") == 0 || strncmp(kind, "plcsim", 6) == 0) return plcsim_kind(kind, data, size, out);
    return -1;
}
