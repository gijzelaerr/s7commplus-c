#include "keyed.h"

#include <string.h>

#include "codec.h"
#include "crypto.h"
#include "s7commplus/pvalue.h"
#include "s7commplus/vlq.h"
#include "session_key.h"

#define STRUCT_SECURITY_KEY 1800u
#define STRUCT_SECURITY_KEY_ID 1825u

static void udint(s7cp_buf *out, uint32_t value) {
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, value);
}

/* The object qualifier with a 4-byte key qualifier, as the V1 SessionKey requests carry it. */
static void fixed_qualifier(s7cp_buf *out, uint32_t key_qualifier) {
    s7cp_buf_u32(out, S7CP_ID_OBJECT_QUALIFIER);
    s7cp_buf_vlq_u32(out, S7CP_ID_PARENT_RID);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_RID);
    s7cp_buf_u32(out, 0);
    s7cp_buf_vlq_u32(out, S7CP_ID_COMPOSITION_AID);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_AID);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_vlq_u32(out, S7CP_ID_KEY_QUALIFIER);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    s7cp_buf_u32(out, key_qualifier);
}

static void key_descriptor(s7cp_buf *out, const uint8_t key_id[8], uint32_t flags) {
    uint64_t id = 0;
    for (int i = 7; i >= 0; i--) id = id << 8 | key_id[i];
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_STRUCT);
    s7cp_buf_u32(out, STRUCT_SECURITY_KEY_ID);
    s7cp_buf_vlq_u32(out, 1826);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_ULINT);
    s7cp_buf_vlq_u64(out, id);
    s7cp_buf_vlq_u32(out, 1827);
    udint(out, flags);
    s7cp_buf_vlq_u32(out, 1828);
    udint(out, 0);
    s7cp_buf_u8(out, 0x00);
}

static uint32_t public_key_flags(int family) {
    return family == S7CP_KEY_FAMILY_PLCSIM ? 0x310u : family == S7CP_KEY_FAMILY_S7_1200 ? 0x110u : 0x010u;
}

static uint32_t symmetric_key_flags(int family) {
    return family == S7CP_KEY_FAMILY_PLCSIM ? 0x301u : family == S7CP_KEY_FAMILY_S7_1200 ? 0x101u : 0x001u;
}

void s7cp_encode_security_key(s7cp_buf *out, int family, const uint8_t *public_key, const uint8_t session_key[24],
                              const uint8_t *blob, size_t blob_size) {
    uint8_t id[8];
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_STRUCT);
    s7cp_buf_u32(out, STRUCT_SECURITY_KEY);
    s7cp_buf_vlq_u32(out, 1801);
    udint(out, 0);
    s7cp_buf_vlq_u32(out, 1802);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_USINT);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_vlq_u32(out, 1803);
    s7cp_key_id(public_key, id);
    key_descriptor(out, id, public_key_flags(family));
    s7cp_buf_vlq_u32(out, 1804);
    s7cp_key_id(session_key, id);
    key_descriptor(out, id, symmetric_key_flags(family) | 0x10000u);
    s7cp_buf_vlq_u32(out, 1805);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_BLOB);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_vlq_u32(out, (uint32_t)blob_size);
    s7cp_buf_append(out, blob, blob_size);
    s7cp_buf_u8(out, 0x00);
}

/* ServerSessionVersion elements 315-318 as an S7-1500 sends them (VLQ UDINTs 512, 512,
 * 0x2041, 0x2041), from the S7-1500 session setup in bonk-dev/HarpoS7
 * HarpoS7.PoC/Packets/SetMultiVarsRequest.cs (S71500Data), as s7commplus
 * _PLCSIM_SERVER_SESSION_VERSION_REWRITES cites it. PLCSIM Advanced accepts a session with
 * its own values but then refuses the password legitimation (verified by s7commplus
 * against PLCSIM Advanced V8, #66). */
static const struct {
    uint32_t key;
    uint8_t size;
    uint8_t value[4];
} PLCSIM_REWRITES[4] = {
    {315, 2, {0x84, 0x00}},
    {316, 2, {0x84, 0x00}},
    {317, 4, {0x84, 0x81, 0x82, 0x40}},
    {318, 4, {0x84, 0x81, 0x82, 0x40}},
};

/* One element of a struct value: its key, its datatype and where its value starts and ends. */
typedef struct {
    uint32_t key;
    uint8_t datatype;
    size_t value_start, end;
} struct_element;

/* Read the element at *at and move past it. 0 at the terminator, at an element whose length
 * cannot be told and at damage (s7commplus iter_struct_elements). */
static int next_struct_element(const uint8_t *raw, size_t size, size_t *at, struct_element *element) {
    uint32_t value;
    size_t consumed;
    if (raw == NULL || size < 2 || raw[1] != S7COMMPLUS_DT_STRUCT || *at >= size) return 0;
    if (s7commplus_vlq_decode_u32(raw + *at, size - *at, &element->key, &consumed) != S7COMMPLUS_OK) return 0;
    size_t flags_at = *at + consumed;
    if (element->key == 0 || flags_at + 2 > size || raw[flags_at] & 0x10) return 0;
    element->datatype = raw[flags_at + 1];
    element->value_start = flags_at + 2;
    if (s7commplus_vlq_decode_u32(raw + element->value_start, size - element->value_start, &value, &consumed) !=
        S7COMMPLUS_OK) {
        return 0;
    }
    element->end = element->value_start + consumed;
    if (element->datatype == S7COMMPLUS_DT_WSTRING || element->datatype == S7COMMPLUS_DT_BLOB ||
        element->datatype == S7COMMPLUS_DT_S7STRING) {
        if (value > size - element->end) return 0;
        element->end += value;
    } else if (element->datatype != S7COMMPLUS_DT_UDINT) {
        return 0;
    }
    *at = element->end;
    return 1;
}

#define STRUCT_ELEMENTS 6 /* after the flags, the datatype and the 4-byte struct id */

void s7cp_append_plcsim_session_version(s7cp_buf *out, const uint8_t *raw, size_t size) {
    size_t copied = 0, at = STRUCT_ELEMENTS;
    struct_element element;
    while (next_struct_element(raw, size, &at, &element)) {
        for (size_t r = 0; r < sizeof PLCSIM_REWRITES / sizeof PLCSIM_REWRITES[0]; r++) {
            if (PLCSIM_REWRITES[r].key != element.key) continue;
            s7cp_buf_append(out, raw + copied, element.value_start - copied);
            s7cp_buf_append(out, PLCSIM_REWRITES[r].value, PLCSIM_REWRITES[r].size);
            copied = element.end;
        }
    }
    s7cp_buf_append(out, raw + copied, size - copied);
}

/* The SystemOMS an older engineering tool echoes (s7commplus LEGACY_SYSTEM_OMS). */
#define LEGACY_SYSTEM_OMS 704u

void s7cp_append_legacy_oms_session_version(s7cp_buf *out, const uint8_t *raw, size_t size) {
    size_t copied = 0, at = STRUCT_ELEMENTS;
    struct_element element;
    while (next_struct_element(raw, size, &at, &element)) {
        uint32_t value;
        size_t consumed;
        if (element.key != 315) continue;
        if (element.datatype == S7COMMPLUS_DT_UDINT &&
            s7commplus_vlq_decode_u32(raw + element.value_start, size - element.value_start, &value, &consumed) ==
                S7COMMPLUS_OK &&
            value > LEGACY_SYSTEM_OMS) {
            s7cp_buf_append(out, raw, element.value_start);
            s7cp_buf_vlq_u32(out, LEGACY_SYSTEM_OMS);
            copied = element.end;
        }
        break;
    }
    s7cp_buf_append(out, raw + copied, size - copied);
}

void s7cp_encode_keyed_session_setup(s7cp_buf *out, uint32_t session_id, const uint8_t *session_version,
                                     size_t session_version_size, const uint8_t *security_key,
                                     size_t security_key_size, int v2_qualifier) {
    s7cp_buf_u32(out, session_id);
    s7cp_buf_vlq_u32(out, 2); /* item count */
    s7cp_buf_vlq_u32(out, 2); /* address count */
    s7cp_buf_vlq_u32(out, S7CP_ID_SESSION_SETUP_SECURITY_KEY);
    s7cp_buf_vlq_u32(out, S7CP_ID_SERVER_SESSION_VERSION);
    s7cp_buf_vlq_u32(out, 1);
    s7cp_buf_append(out, security_key, security_key_size);
    s7cp_buf_vlq_u32(out, 2);
    s7cp_append_session_version_without_device(out, session_version, session_version_size);
    s7cp_buf_u8(out, 0x00);
    if (v2_qualifier) s7cp_encode_object_qualifier(out, S7CP_V2);
    else fixed_qualifier(out, 0);
    s7cp_buf_u32(out, 0);
}

void s7cp_encode_session_activation(s7cp_buf *out, uint32_t session_id, uint16_t sequence) {
    s7cp_buf_u32(out, session_id);
    s7cp_buf_vlq_u32(out, 1);
    s7cp_buf_vlq_u32(out, S7CP_ID_SESSION_ACTIVATION);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_USINT);
    s7cp_buf_u8(out, 5);
    fixed_qualifier(out, sequence);
    s7cp_buf_u8(out, 0);
    s7cp_buf_u8(out, 0);
    s7cp_buf_u8(out, 0);
}

void s7cp_encode_keyed_challenge_read(s7cp_buf *out, int family, uint32_t session_id, uint16_t sequence) {
    if (family != S7CP_KEY_FAMILY_S7_1200) {
        s7cp_encode_get_var_substreamed(out, session_id, S7CP_ID_SERVER_SESSION_REQUEST);
        return;
    }
    s7cp_buf_u32(out, session_id);
    s7cp_buf_u8(out, 0x20);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, 1);
    s7cp_buf_vlq_u32(out, S7CP_ID_SERVER_SESSION_REQUEST);
    fixed_qualifier(out, sequence);
    s7cp_buf_vlq_u32(out, 1);
    s7cp_buf_u8(out, 0);
    s7cp_buf_u8(out, 0);
    s7cp_buf_u8(out, 0);
}

size_t s7cp_keyed_challenge_read_tail(int family) { return family == S7CP_KEY_FAMILY_S7_1200 ? 3 : 4; }

void s7cp_encode_keyed_legitimation(s7cp_buf *out, uint32_t session_id, const uint8_t *blob, size_t blob_size) {
    s7cp_buf_u32(out, session_id);
    s7cp_buf_u8(out, 0x20);
    s7cp_buf_u8(out, 0x04);
    s7cp_buf_u8(out, 0x01);
    s7cp_buf_vlq_u32(out, S7CP_ID_LEGITIMATE);
    fixed_qualifier(out, 1);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_BLOB);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_vlq_u32(out, (uint32_t)blob_size);
    s7cp_buf_append(out, blob, blob_size);
    s7cp_buf_u32(out, 0);
}

/* --- Sealed frames --- */

void s7cp_seal_v3(s7cp_buf *out, const uint8_t key[24], const uint8_t *message, size_t size) {
    uint8_t digest[32];
    s7cp_hmac_sha256(key, 24, message, size, digest);
    s7cp_buf_u8(out, S7CP_PROTOCOL_ID);
    s7cp_buf_u8(out, S7CP_V3);
    s7cp_buf_u16(out, (uint16_t)(33u + size));
    s7cp_buf_u8(out, 0x20);
    s7cp_buf_append(out, digest, sizeof digest);
    s7cp_buf_append(out, message, size);
    s7cp_buf_u8(out, S7CP_PROTOCOL_ID);
    s7cp_buf_u8(out, S7CP_V3);
    s7cp_buf_u16(out, 0);
}

static int same(const uint8_t *a, const uint8_t *b, size_t size) {
    uint8_t diff = 0;
    for (size_t i = 0; i < size; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

void s7cp_fragment_verifier_init(s7cp_fragment_verifier *verifier, const uint8_t key[24], int family) {
    memset(verifier, 0, sizeof *verifier);
    memcpy(verifier->key, key, 24);
    verifier->accept_independent = family == S7CP_KEY_FAMILY_S7_1200;
    verifier->inner_count = 64;
    verifier->outer_count = 64;
}

/* HMAC-SHA256(key, last || data): the feed-forward chain. */
static void feed_forward(const s7cp_fragment_verifier *verifier, const uint8_t *data, size_t size, uint8_t out[32]) {
    s7cp_buf joined;
    s7cp_buf_init(&joined);
    s7cp_buf_append(&joined, verifier->last, 32);
    s7cp_buf_append(&joined, data, size);
    if (joined.failed) memset(out, 0, 32);
    else s7cp_hmac_sha256(verifier->key, 24, joined.data, joined.size, out);
    s7cp_buf_free(&joined);
}

s7commplus_status s7cp_fragment_verifier_open(s7cp_fragment_verifier *verifier, const uint8_t *fragment,
                                              size_t fragment_size, const uint8_t **data, size_t *size) {
    if (fragment_size < 33 || fragment[0] != 32) return S7COMMPLUS_ERR_INTEGRITY;
    const uint8_t *received = fragment + 1;
    const uint8_t *body = fragment + 33;
    size_t body_size = fragment_size - 33;
    uint8_t independent[32];
    s7cp_hmac_sha256(verifier->key, 24, body, body_size, independent);
    if (!verifier->started) {
        if (!same(received, independent, 32)) return S7COMMPLUS_ERR_INTEGRITY;
        /* The inner hash SHA-256(key ^ ipad || data), finished, and the outer HMAC. */
        s7cp_buf inner;
        s7cp_buf_init(&inner);
        for (int i = 0; i < 64; i++) s7cp_buf_u8(&inner, (uint8_t)((i < 24 ? verifier->key[i] : 0) ^ 0x36u));
        s7cp_buf_append(&inner, body, body_size);
        if (inner.failed) {
            s7cp_buf_free(&inner);
            return S7COMMPLUS_ERR_NO_MEMORY;
        }
        s7cp_sha256(inner.data, inner.size, verifier->inner);
        s7cp_wipe(inner.data, 64);
        s7cp_buf_free(&inner);
        memcpy(verifier->outer, independent, 32);
        verifier->inner_count += body_size;
        verifier->outer_count += 32;
        memcpy(verifier->last, received, 32);
        verifier->started = 1;
        *data = body;
        *size = body_size;
        return S7COMMPLUS_OK;
    }
    uint64_t inner_count = verifier->inner_count + body_size;
    uint64_t outer_count = verifier->outer_count + 32;
    uint8_t next_inner[32], next_outer[32], forward[32];
    s7cp_sha256_resume(verifier->inner, body, body_size, inner_count, next_inner);
    s7cp_sha256_resume(verifier->outer, next_inner, 32, outer_count, next_outer);
    feed_forward(verifier, body, body_size, forward);
    int chain = verifier->chain;
    if (chain == 0) {
        if (verifier->accept_independent && same(received, independent, 32)) chain = 1;
        else if (same(received, next_outer, 32)) chain = 2;
        else if (same(received, forward, 32)) chain = 3;
        else return S7COMMPLUS_ERR_INTEGRITY;
    }
    int ok = chain == 1 ? same(received, independent, 32)
                        : chain == 2 ? same(received, next_outer, 32) : same(received, forward, 32);
    if (!ok) return S7COMMPLUS_ERR_INTEGRITY;
    if (chain == 2) {
        memcpy(verifier->inner, next_inner, 32);
        memcpy(verifier->outer, next_outer, 32);
        verifier->inner_count = inner_count;
        verifier->outer_count = outer_count;
    }
    verifier->chain = chain;
    memcpy(verifier->last, received, 32);
    *data = body;
    *size = body_size;
    return S7COMMPLUS_OK;
}

/* --- Replies --- */

int s7cp_keyed_id_follows_body(int family, uint16_t function) {
    if (family == S7CP_KEY_FAMILY_PLCSIM) return 1;
    if (function == S7CP_FN_GET_MULTI_VARIABLES || function == S7CP_FN_EXPLORE) return 1;
    /* a SetVarSubStreamed reply starts with its return value on every CPU seen (s7commplus #360) */
    if (function == S7CP_FN_GET_VAR_SUBSTREAMED || function == S7CP_FN_SET_VAR_SUBSTREAMED) return 1;
    if (family == S7CP_KEY_FAMILY_S7_1500) {
        return function == S7CP_FN_SET_MULTI_VARIABLES || function == S7CP_FN_SET_VARIABLE ||
               function == S7CP_FN_CREATE_OBJECT || function == S7CP_FN_DELETE_OBJECT;
    }
    return function == S7CP_FN_CREATE_OBJECT || function == S7CP_FN_SET_MULTI_VARIABLES ||
           function == S7CP_FN_SET_VARIABLE;
}

size_t s7cp_keyed_reply_id_size(int family, uint16_t function, const uint8_t *payload, size_t size) {
    if (s7cp_keyed_id_follows_body(family, function) || size <= 1) return 0;
    uint32_t id;
    size_t consumed;
    if (s7commplus_vlq_decode_u32(payload, size, &id, &consumed) != S7COMMPLUS_OK) return 0;
    return consumed;
}

static int64_t return_value_code(uint64_t value) {
    if ((uint8_t)(value >> 32) == 0) return (int16_t)(uint16_t)value;
    return (int32_t)(uint32_t)value;
}

static int delegitimated(int64_t code) { return code == 22 || code == -118; }

s7cp_keyed_legitimation_outcome s7cp_keyed_legitimation_outcome_of(const uint8_t *raw, size_t raw_size,
                                                                   const uint8_t *stripped, size_t stripped_size,
                                                                   uint64_t *value) {
    const uint8_t *candidates[2] = {raw, stripped};
    size_t sizes[2] = {raw_size, stripped_size};
    int have_stripped = 0;
    uint64_t stripped_value = 0;
    *value = 0;
    for (int i = 0; i < 2; i++) {
        uint64_t v;
        size_t consumed;
        if (sizes[i] == 0 || s7commplus_vlq_decode_u64(candidates[i], sizes[i], &v, &consumed) != S7COMMPLUS_OK) continue;
        if (i == 1) {
            have_stripped = 1;
            stripped_value = v;
        }
        uint8_t source = (uint8_t)(v >> 32);
        uint8_t generic = (uint8_t)((v >> 40) & 0x7fu);
        if (source == 0 && generic == 25 && delegitimated(return_value_code(v))) {
            *value = v;
            return S7CP_KEYED_LEGITIMATION_WRONG_PASSWORD;
        }
        if ((int64_t)v < 0) {
            *value = v;
            return delegitimated((int16_t)(uint16_t)v) ? S7CP_KEYED_LEGITIMATION_WRONG_PASSWORD
                                                       : S7CP_KEYED_LEGITIMATION_REFUSED;
        }
    }
    if (have_stripped && delegitimated((int64_t)stripped_value)) {
        *value = stripped_value;
        return S7CP_KEYED_LEGITIMATION_WRONG_PASSWORD;
    }
    return S7CP_KEYED_LEGITIMATION_ACCEPTED;
}
