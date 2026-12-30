/* The decoder kinds of the s7commplus-lean conformance corpus beyond the VLQ, PValue,
 * legitimation, type-info, notification and alarm kinds: each reads its input as
 * DecodeMain.lean does and writes its RESULT. Shared by the C and C++ oracles. */
#include "oracle_kinds.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/blob_internal.h"
#include "../src/block_internal.h"
#include "../src/codec.h"
#include "../src/comments_internal.h"
#include "../src/device.h"
#include "../src/inflate.h"
#include "../src/notification_internal.h"
#include "../src/keyed.h"
#include "../src/session_key.h"
#include "../src/tree.h"
#include "../src/xml.h"
#include "../src/typeinfo_internal.h"
#include "s7commplus/block.h"
#include "s7commplus/client.h"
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

static void put_str_hex(s7cp_buf *out, const char *text) { put_hex(out, (const uint8_t *)text, strlen(text)); }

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
    /* The client skips an empty I&M1 to I&M3 record; it is not a record that decodes. */
    if (size == 0) return 0;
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


static int has_object(const s7cp_tree *tree, uint32_t relation_id) {
    for (size_t i = 0; i < tree->count; i++) {
        if (tree->items[i].kind == S7CP_ITEM_OBJECT_START && tree->items[i].id == relation_id) return 1;
    }
    return 0;
}

static int cpu_state(const uint8_t *data, size_t size, s7cp_buf *out) {
    s7cp_tree tree;
    s7cp_tree_init(&tree);
    int ok = s7cp_decode_explore_reply(data, size, 1, &tree) == S7COMMPLUS_OK && has_object(&tree, S7CP_ID_CPU_EXEC_UNIT_RID);
    s7cp_tree_free(&tree);
    if (!ok) return 0;
    s7commplus_cpu_state state = s7cp_parse_cpu_state(data, size);
    put(out, "%s", state == S7COMMPLUS_CPU_RUN ? "RUN" : state == S7COMMPLUS_CPU_STOP ? "STOP" : "UNKNOWN");
    return 1;
}

static void put_texts(s7cp_buf *out, const s7commplus_block_text *texts, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (i) put(out, ",");
        put(out, "%" PRIu32 "=", texts[i].lcid);
        put_hex(out, texts[i].raw, texts[i].raw_size);
    }
}

static void put_optional(s7cp_buf *out, int has, uint64_t value) {
    if (has) put(out, "/%" PRIu64, value);
    else put(out, "/-");
}

static int block_properties(const uint8_t *data, size_t size, s7cp_buf *out) {
    if (size < 4) return 0;
    uint32_t rid = (uint32_t)data[0] << 24 | (uint32_t)data[1] << 16 | (uint32_t)data[2] << 8 | data[3];
    s7cp_tree tree;
    s7cp_tree_init(&tree);
    s7commplus_status status = s7cp_decode_explore_reply(data + 4, size - 4, 1, &tree);
    s7cp_tree_free(&tree);
    if (status != S7COMMPLUS_OK) return 0;
    s7commplus_block_properties p;
    if (s7commplus_parse_block_properties(data + 4, size - 4, rid, &p) != S7COMMPLUS_OK) return 0;
    put(out, "%s/", p.block_type != NULL ? p.block_type : "-");
    if (p.name != NULL) put_hex(out, (const uint8_t *)p.name, strlen(p.name));
    else put(out, "-");
    put_optional(out, p.has_number, p.number);
    put_optional(out, p.has_language, p.language);
    put_optional(out, p.has_load_memory, p.load_memory);
    put_optional(out, p.has_work_memory, p.work_memory);
    put_optional(out, p.has_block_modified, p.block_modified_ns);
    put_optional(out, p.has_interface_modified, p.interface_modified_ns);
    put_optional(out, p.has_data_modified, p.data_modified_ns);
    put_optional(out, p.has_last_loaded, p.last_loaded_ns);
    put(out, "/");
    put_texts(out, p.titles, p.title_count);
    put(out, "/");
    put_texts(out, p.comments, p.comment_count);
    put_optional(out, p.has_type_info_rid, p.type_info_rid);
    /* The data block kind comes from the IdentES document, which the reply does not carry. */
    put(out, "/%s", p.block_type != NULL && strcmp(p.block_type, "DB") == 0 ? "?" : "-");
    s7commplus_block_properties_free(&p);
    return 1;
}

static int incoming(const uint8_t *data, size_t size, s7cp_buf *out) {
    if (size < 2) return 0;
    uint16_t expected = s7cp_get_u16(data);
    const uint8_t *frame = data + 2;
    size_t frame_size = size - 2;
    if (frame_size < 4 || frame[0] != S7CP_PROTOCOL_ID) return 0;
    size_t length = s7cp_get_u16(frame + 2);
    size_t end = 4 + length < frame_size ? 4 + length : frame_size;
    const uint8_t *message = frame + 4;
    size_t message_size = end - 4;
    if (frame[1] == S7CP_SYSTEM_EVENT) {
        int64_t return_value;
        if (s7cp_check_system_event(message, message_size, &return_value) != S7COMMPLUS_OK) return 0;
        put(out, "skip");
        return 1;
    }
    if (frame[1] == S7CP_V3) {
        size_t envelope;
        if (s7cp_v3_envelope_size(message, message_size, &envelope) != S7COMMPLUS_OK) return 0;
        message += envelope;
        message_size -= envelope;
    }
    switch (s7cp_sort_incoming(message, message_size, expected)) {
    case S7CP_INCOMING_REPLY: put(out, "reply"); return 1;
    case S7CP_INCOMING_STALE: put(out, "stale"); return 1;
    case S7CP_INCOMING_NOTIFICATION:
        put(out, "note:");
        put_hex(out, message, message_size);
        return 1;
    default: return 0;
    }
}

static int reassemble(const uint8_t *data, size_t size, s7cp_buf *out) {
    uint8_t version = 0;
    s7cp_buf message;
    if (s7cp_reassemble_message(data, size, &version, &message) != S7COMMPLUS_OK) {
        s7cp_buf_free(&message);
        return 0;
    }
    put(out, "%u:", version);
    put_hex(out, message.data, message.size);
    s7cp_buf_free(&message);
    return 1;
}

static int reference_list(const uint8_t *data, size_t size, s7cp_buf *out, size_t *consumed) {
    uint8_t counter;
    uint32_t *values;
    s7cp_reference_item *items;
    size_t count;
    if (s7cp_decode_reference_list(data, size, &counter, &values, &items, &count, consumed) != S7COMMPLUS_OK) return 0;
    int ok = *consumed == size;
    if (ok) {
        put(out, "%u|", counter);
        for (size_t index = 0; index < count; index++) {
            put(out, "%s%" PRIu32 "/%" PRIu32 "/", index ? "," : "", items[index].reference, items[index].area);
            for (size_t lid = 0; lid < items[index].lid_count; lid++) {
                put(out, "%s%" PRIu32, lid ? "." : "", items[index].lids[lid]);
            }
        }
    }
    free(values);
    free(items);
    return ok;
}

static int all_zero(const uint8_t *data, size_t size) {
    for (size_t i = 0; i < size; i++) {
        if (data[i] != 0) return 0;
    }
    return 1;
}

static int program_objects(const uint8_t *data, size_t size, s7cp_buf *out) {
    s7cp_reader reader = s7cp_reader_make(data, size);
    uint64_t return_value;
    s7cp_tree tree;
    s7cp_tree_init(&tree);
    int ok = s7cp_read_vlq_u64(&reader, &return_value) == S7COMMPLUS_OK &&
             s7cp_decode_trees(&reader, 0, &tree) == S7COMMPLUS_OK &&
             all_zero(reader.data + reader.offset, s7cp_reader_left(&reader));
    /* The walk steps over relations and tag lists byte by byte: the oracle refuses them. */
    for (size_t i = 0; ok && i < tree.count; i++) {
        s7cp_item_kind kind = tree.items[i].kind;
        if (kind == S7CP_ITEM_RELATION || kind == S7CP_ITEM_VARTYPES || kind == S7CP_ITEM_VARNAMES) ok = 0;
    }
    s7cp_tree_free(&tree);
    if (!ok) return 0;
    s7commplus_program_object *objects;
    size_t count;
    if (s7cp_parse_program_objects(data, size, &objects, &count) != S7COMMPLUS_OK) return 0;
    for (size_t i = 0; i < count; i++) {
        const s7commplus_program_object *o = &objects[i];
        put(out, "%s%" PRIu32 ":%" PRIu32 ":", i ? ";" : "", o->rid, o->class_id);
        put_hex(out, (const uint8_t *)o->name, strlen(o->name));
        put(out, ":");
        if (o->has_language) put(out, "%" PRIu32, o->language); else put(out, "-");
        put(out, ":%d:%d:", o->knowhow_protected != 0, o->unlinked != 0);
        if (o->has_block_number) put(out, "%" PRIu32, o->block_number); else put(out, "-");
    }
    if (count == 0) put(out, "none");
    s7commplus_program_objects_free(objects, count);
    return 1;
}

typedef struct candidate_text {
    s7cp_buf *out;
    size_t count;
} candidate_text;

static void put_candidate(void *context, const s7cp_comment_candidate *c) {
    candidate_text *text = context;
    put(text->out, "%s%" PRIu32 ":%" PRIu32 ":", text->count++ ? ";" : "", c->rid, c->class_id);
    put_hex(text->out, (const uint8_t *)c->name, strlen(c->name));
    put(text->out, ":%d:%d", c->area != 0, c->root != 0);
    for (size_t a = 0; a < 3; a++) {
        put(text->out, ":");
        put_hex(text->out, c->documents[a], c->document_sizes[a]);
    }
}

static int comment_objects(const uint8_t *data, size_t size, s7cp_buf *out) {
    s7cp_reader reader = s7cp_reader_make(data, size);
    uint64_t return_value;
    if (s7cp_read_vlq_u64(&reader, &return_value) != S7COMMPLUS_OK) return 0;
    /* The reference scans for the first object; the oracle takes only replies where it
     * follows the return value. */
    size_t at = reader.offset;
    if (at < size && data[at] != 0xa1 && memchr(data + at, 0xa1, size - at) != NULL) return 0;
    s7cp_tree tree;
    s7cp_tree_init(&tree);
    int ok = s7cp_decode_trees(&reader, 0, &tree) == S7COMMPLUS_OK;
    s7cp_tree_free(&tree);
    if (!ok) return 0;
    candidate_text text = {out, 0};
    if (s7cp_comment_candidates(data, size, put_candidate, &text) != S7COMMPLUS_OK) return 0;
    if (text.count == 0) put(out, "none");
    return 1;
}

static void put_xml(s7cp_buf *out, const s7cp_xml_node *node) {
    put(out, "(");
    put_str_hex(out, node->name);
    for (size_t i = 0; i < node->attr_count; i++) {
        put(out, ",");
        put_str_hex(out, node->attrs[i].name);
        put(out, "=");
        put_str_hex(out, node->attrs[i].value);
    }
    if (node->text != NULL) {
        put(out, ",t");
        put_str_hex(out, node->text);
    } else {
        put(out, ",-");
    }
    for (size_t i = 0; i < node->child_count; i++) {
        put(out, ",");
        put_xml(out, &node->children[i]);
    }
    if (node->tail != NULL) {
        put(out, ",t");
        put_str_hex(out, node->tail);
    } else {
        put(out, ",-");
    }
    put(out, ")");
}

static int xml_kind(const uint8_t *data, size_t size, s7cp_buf *out) {
    if (!utf8_valid(data, size)) return 0;
    s7cp_xml_node *root;
    if (s7cp_xml_parse((const char *)data, size, &root) != S7COMMPLUS_OK) return 0;
    put_xml(out, root);
    s7cp_xml_free(root);
    return 1;
}

typedef struct comment_text {
    s7cp_buf *out;
    size_t count;
} comment_text;

static void put_line_comment(void *context, const char *value, size_t index, const char *language, const char *text) {
    comment_text *c = context;
    if (index == 0) {
        if (c->count++) put(c->out, ";");
        put_str_hex(c->out, value);
        put(c->out, "=");
    } else {
        put(c->out, ",");
    }
    put_str_hex(c->out, language);
    put(c->out, ":");
    put_str_hex(c->out, text);
}

static int line_comments(const uint8_t *data, size_t size, s7cp_buf *out) {
    if (size < 1 || 1u + data[0] > size) return 0;
    size_t key_size = data[0];
    if (!utf8_valid(data + 1, key_size) || !utf8_valid(data + 1 + key_size, size - 1 - key_size)) return 0;
    char *key = malloc(key_size + 1);
    if (key == NULL) return 0;
    memcpy(key, data + 1, key_size);
    key[key_size] = '\0';
    comment_text c = {out, 0};
    s7commplus_status status =
        s7cp_line_comments((const char *)data + 1 + key_size, size - 1 - key_size, key, put_line_comment, &c);
    free(key);
    if (status != S7COMMPLUS_OK) return 0;
    if (c.count == 0) put(out, "none");
    return 1;
}

static int interface_kind(const char *kind, const uint8_t *data, size_t size, s7cp_buf *out) {
    int tag_xml = strcmp(kind, "tagxml") == 0;
    size_t skip = tag_xml ? 0 : 3;
    if (size < skip || !utf8_valid(data + skip, size - skip)) return 0;
    size_t max_members = tag_xml ? 0 : s7cp_get_u16(data), max_depth = tag_xml ? 0 : data[2];
    return s7cp_describe_interface((const char *)data + skip, size - skip, max_members, max_depth, tag_xml, out) ==
           S7COMMPLUS_OK;
}

/* A NUL-terminated copy of `size` bytes, or NULL. */
static char *copy_text(const uint8_t *data, size_t size) {
    char *text = malloc(size + 1);
    if (text == NULL) return NULL;
    if (size > 0) memcpy(text, data, size);
    text[size] = '\0';
    return text;
}

static int id_path(const uint8_t *data, size_t size, s7cp_buf *out) {
    if (size < 1) return 0;
    size_t n = data[0];
    if (1 + n + 2 > size || !utf8_valid(data + 1, n)) return 0;
    size_t m = s7cp_get_u16(data + 1 + n), start = 3 + n;
    if (start + m > size || !utf8_valid(data + start, m) || !utf8_valid(data + start + m, size - start - m)) return 0;
    char *path = copy_text(data + 1, n);
    if (path == NULL) return 0;
    char *name = NULL;
    size_t rest = size - start - m;
    s7commplus_status status = s7cp_resolve_id_path_of((const char *)data + start, m,
                                                       rest > 0 ? (const char *)data + start + m : NULL, rest, path, &name);
    free(path);
    if (status != S7COMMPLUS_OK) return 0;
    if (name == NULL) put(out, "none");
    else put_str_hex(out, name);
    free(name);
    return 1;
}

typedef struct cursor {
    const uint8_t *data;
    size_t size, at;
} cursor;

/* A UInt16 length and that much UTF-8. */
static int read_text(cursor *c, const uint8_t **text, size_t *size) {
    if (c->at + 2 > c->size) return 0;
    *size = s7cp_get_u16(c->data + c->at);
    if (c->at + 2 + *size > c->size || !utf8_valid(c->data + c->at + 2, *size)) return 0;
    *text = c->data + c->at + 2;
    c->at += 2 + *size;
    return 1;
}

static void put_texts_of(s7cp_buf *out, const s7commplus_comment_text *texts, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (i) put(out, ",");
        put_str_hex(out, texts[i].language);
        put(out, ":");
        put_str_hex(out, texts[i].text);
    }
}

static int resolve(const uint8_t *data, size_t size, s7cp_buf *out) {
    if (size < 6) return 0;
    size_t max_comments = s7cp_get_u32(data), max_depth = data[4], count = data[5];
    cursor c = {data, size, 6};
    s7cp_comment_document *documents = calloc(count ? count : 1, sizeof *documents);
    char **names = calloc(count ? count : 1, sizeof *names);
    int ok = documents != NULL && names != NULL;
    for (size_t i = 0; ok && i < count; i++) {
        s7cp_comment_document *d = &documents[i];
        ok = c.at < size;
        if (!ok) break;
        uint8_t kind = data[c.at++];
        const uint8_t *text = NULL;
        size_t text_size = 0;
        if (kind <= 1) {
            d->kind = kind == 0 ? S7CP_COMMENT_DATA_BLOCK : S7CP_COMMENT_BLOCK;
            ok = read_text(&c, &text, &text_size) && (names[i] = copy_text(text, text_size)) != NULL;
            d->name = names[i];
            for (size_t t = 0; ok && t < 2; t++) {
                ok = read_text(&c, &text, &text_size);
                d->texts[t] = (const char *)text;
                d->sizes[t] = text_size;
            }
        } else if (kind == 2) {
            d->kind = S7CP_COMMENT_AREA;
            ok = c.at < size;
            if (ok) d->area = data[c.at++];
            for (size_t t = 0; ok && t < 2; t++) {
                ok = read_text(&c, &text, &text_size);
                d->texts[t] = (const char *)text;
                d->sizes[t] = text_size;
            }
            ok = ok && d->area < 5;
        } else {
            ok = 0;
        }
    }
    size_t query_count = 0;
    if (ok) ok = c.at < size;
    if (ok) query_count = data[c.at++];
    char **queries = ok ? calloc(2 * (query_count ? query_count : 1), sizeof *queries) : NULL;
    ok = ok && queries != NULL;
    for (size_t q = 0; ok && q < 2 * query_count; q++) {
        const uint8_t *text;
        size_t text_size;
        ok = read_text(&c, &text, &text_size) && (queries[q] = copy_text(text, text_size)) != NULL;
    }
    s7commplus_comments comments;
    memset(&comments, 0, sizeof comments);
    if (ok) ok = s7cp_comments_from_documents(documents, count, max_comments, max_depth, &comments) == S7COMMPLUS_OK;
    if (ok) {
        for (size_t e = 0; e < comments.count; e++) {
            if (e) put(out, ";");
            put_str_hex(out, comments.entries[e].name);
            put(out, "=");
            put_texts_of(out, comments.entries[e].texts, comments.entries[e].text_count);
        }
        put(out, "|");
        for (size_t l = 0; l < comments.language_count; l++) {
            if (l) put(out, ",");
            put_str_hex(out, comments.languages[l]);
        }
        put(out, "|");
        s7commplus_comment_text *texts = calloc(comments.language_count + 1, sizeof *texts);
        ok = texts != NULL;
        for (size_t q = 0; ok && q < query_count; q++) {
            if (q) put(out, ",");
            const char *language = queries[2 * q + 1][0] != '\0' ? queries[2 * q + 1] : NULL;
            const char *found = s7commplus_comments_find(&comments, queries[2 * q], language);
            if (found != NULL) put_str_hex(out, found);
            else put(out, "-");
            put(out, "/");
            size_t n = s7commplus_comments_languages(&comments, queries[2 * q], texts, comments.language_count + 1);
            put_texts_of(out, texts, n);
        }
        free(texts);
    }
    s7commplus_comments_free(&comments);
    for (size_t q = 0; queries != NULL && q < 2 * query_count; q++) free(queries[q]);
    free(queries);
    for (size_t i = 0; names != NULL && i < count; i++) free(names[i]);
    free(names);
    free(documents);
    return ok;
}

static int explore_xml(const uint8_t *data, size_t size, s7cp_buf *out) {
    if (size < 2) return 0;
    size_t n = s7cp_get_u16(data);
    if (2 + n > size) return 0;
    char *text;
    size_t text_size;
    if (s7cp_find_and_decompress_with(data + 2 + n, size - 2 - n, n > 0 ? data + 2 : NULL, n, &text, &text_size) !=
        S7COMMPLUS_OK) {
        return 0;
    }
    if (text == NULL) {
        put(out, "none");
    } else {
        put(out, "t");
        put_hex(out, (const uint8_t *)text, text_size);
    }
    s7commplus_free(text);
    return 1;
}

static int ident_es_details(const uint8_t *data, size_t size, s7cp_buf *out) {
    if (size < 9 || !utf8_valid(data + 9, size - 9)) return 0;
    s7commplus_block_properties p;
    memset(&p, 0, sizeof p);
    p.block_type = data[0] & 1 ? "DB" : "FB";
    if (data[0] & 2) {
        p.has_type_info_rid = 1;
        p.type_info_rid = s7cp_get_u32(data + 1);
    }
    if (data[0] & 4) {
        p.has_number = 1;
        p.number = s7cp_get_u32(data + 5);
    }
    if (s7cp_block_ident_details((const char *)data + 9, size - 9, &p) != S7COMMPLUS_OK) {
        s7commplus_block_properties_free(&p);
        return 0;
    }
    const char *fields[] = {p.author, p.family, p.user_defined_id, p.version, p.datablock_type};
    for (size_t i = 0; i < 5; i++) {
        if (fields[i] != NULL) put_str_hex(out, fields[i]);
        else put(out, "-");
        put(out, "/");
    }
    const char *kind = s7commplus_db_kind_name(p.db_kind);
    put(out, "%s/", kind != NULL ? kind : "-");
    if (p.db_type_name != NULL) put_str_hex(out, p.db_type_name);
    else put(out, "-");
    if (p.has_db_type_number) put(out, "/%lld", (long long)p.db_type_number);
    else put(out, "/-");
    s7commplus_block_properties_free(&p);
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
    if (strcmp(kind, "cpustate") == 0) return cpu_state(data, size, out);
    if (strcmp(kind, "blockprops") == 0) return block_properties(data, size, out);
    if (strcmp(kind, "incoming") == 0) return incoming(data, size, out);
    if (strcmp(kind, "reassemble") == 0) return reassemble(data, size, out);
    if (strcmp(kind, "reflist") == 0) return reference_list(data, size, out, consumed);
    if (strcmp(kind, "programobjects") == 0) return program_objects(data, size, out);
    if (strcmp(kind, "commentobjects") == 0) return comment_objects(data, size, out);
    if (strcmp(kind, "xml") == 0) return xml_kind(data, size, out);
    if (strcmp(kind, "linecomments") == 0) return line_comments(data, size, out);
    if (strcmp(kind, "interface") == 0 || strcmp(kind, "tagxml") == 0) return interface_kind(kind, data, size, out);
    if (strcmp(kind, "idpath") == 0) return id_path(data, size, out);
    if (strcmp(kind, "resolve") == 0) return resolve(data, size, out);
    if (strcmp(kind, "explorexml") == 0) return explore_xml(data, size, out);
    if (strcmp(kind, "identes") == 0) return ident_es_details(data, size, out);
    if (strcmp(kind, "alarmrecords") == 0) {
        return s7cp_alarm_records_oracle_text(data, size, out, consumed) == S7COMMPLUS_OK;
    }
    if (strcmp(kind, "inflate") == 0) return inflate_kind(data, size, out);
    if (strcmp(kind, "presets") == 0) return presets(data, size, out);
    if (strcmp(kind, "gcm24") == 0 || strncmp(kind, "plcsim", 6) == 0) return plcsim_kind(kind, data, size, out);
    return -1;
}
