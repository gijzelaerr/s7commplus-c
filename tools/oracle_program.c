/* The corpus kinds of a program's texts, alarm classes, folders, tag flags, limits, snapshots,
 * traces and block watches; s7commplus-lean's DecodeMain.lean describes what each answer
 * holds. Each function gives 1 with the answer in `out`, or 0 for `err`. */
#include "oracle_program.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "../src/block_internal.h"
#include "../src/client_internal.h"
#include "../src/codec.h"
#include "../src/notification_internal.h"
#include "../src/program_internal.h"
#include "../src/text.h"
#include "../src/tree.h"
#include "oracle_put.h"
#include "s7commplus/typeinfo.h"

/* --- Reading a case: numbers and texts one after another; a read past the end sets failed --- */

#define MAX_KEPT 4096

typedef struct spec {
    const uint8_t *data;
    size_t size;
    int failed;
    char *kept[MAX_KEPT]; /* texts that live until the case is answered */
    size_t kept_count;
} spec;

static const uint8_t *take(spec *s, size_t n) {
    if (n > s->size) {
        s->failed = 1;
        s->size = 0;
        return NULL;
    }
    const uint8_t *at = s->data;
    s->data += n;
    s->size -= n;
    return at;
}

static uint8_t u8(spec *s) {
    const uint8_t *at = take(s, 1);
    return at != NULL ? *at : 0;
}
static uint16_t u16(spec *s) {
    const uint8_t *at = take(s, 2);
    return at != NULL ? s7cp_get_u16(at) : 0;
}
static uint32_t u32(spec *s) {
    const uint8_t *at = take(s, 4);
    return at != NULL ? s7cp_get_u32(at) : 0;
}

/* Bytes behind a 16-bit length. */
static s7commplus_bytes raw(spec *s) {
    s7commplus_bytes out = {NULL, 0};
    size_t size = u16(s);
    const uint8_t *at = take(s, size);
    if (at == NULL) return out;
    out.data = (uint8_t *)(uintptr_t)at; /* only read */
    out.size = size;
    return out;
}

static char *keep(spec *s, s7cp_buf *text) {
    s7cp_buf_u8(text, 0);
    if (text->failed || s->kept_count == MAX_KEPT) {
        s7cp_buf_free(text);
        s->failed = 1;
        return "";
    }
    return s->kept[s->kept_count++] = (char *)text->data;
}

/* Bytes as UTF-8, with U+FFFD for what is not. */
static char *lossy(spec *s, const uint8_t *data, size_t size) {
    s7cp_buf text;
    s7cp_buf_init(&text);
    s7cp_utf8_lossy(&text, data, size);
    return keep(s, &text);
}

/* A text that must be UTF-8. */
static char *text(spec *s) {
    s7commplus_bytes bytes = raw(s);
    if (!s7cp_utf8_valid(bytes.data, bytes.size)) s->failed = 1;
    return lossy(s, bytes.data, bytes.size);
}

static int finished(const spec *s) { return !s->failed && s->size == 0; }

/* --- Writing answers --- */

static void put_i64(s7cp_buf *out, s7commplus_optional_i64 n) {
    if (n.has_value) put(out, "%" PRId64, n.value);
    else put(out, "-");
}

static void put_u64(s7cp_buf *out, s7commplus_optional_u64 n) {
    if (n.has_value) put(out, "%" PRIu64, n.value);
    else put(out, "-");
}

static void put_microseconds(s7cp_buf *out, s7commplus_optional_u64 ns) {
    ns.value /= 1000u;
    put_u64(out, ns);
}

static void put_bytes(s7cp_buf *out, const char *separator, const s7commplus_bytes *bytes) {
    put(out, "%s", separator);
    put_hex(out, bytes->data, bytes->size);
}

static void put_folder(s7cp_buf *out, const s7commplus_folder *folder) {
    for (size_t i = 0; i < folder->count; i++) {
        put(out, "%s", i ? ">" : "");
        put_str_hex(out, folder->names[i]);
    }
}

/* --- The kinds that read one EXPLORE reply --- */

static int by_value(const void *a, const void *b) {
    return (int)((const s7commplus_text_list_entry *)a)->value - (int)((const s7commplus_text_list_entry *)b)->value;
}

static int text_lists(const s7cp_tree *tree, uint32_t language, s7cp_buf *out) {
    s7commplus_text_lists lists;
    memset(&lists, 0, sizeof lists);
    int ok = s7cp_parse_text_lists(tree, language, &lists) == S7COMMPLUS_OK;
    for (size_t i = 0; ok && i < lists.list_count; i++) {
        s7commplus_text_list *list = &lists.lists[i];
        if (list->entry_count > 0) qsort(list->entries, list->entry_count, sizeof *list->entries, by_value);
        put(out, "%s%u/%" PRIu32 "/", i ? ";" : "", list->number, list->language_id);
        for (size_t j = 0; j < list->entry_count; j++) {
            put(out, "%s%u=", j ? "," : "", list->entries[j].value);
            put_str_hex(out, list->entries[j].text);
        }
    }
    s7commplus_text_lists_clear(&lists);
    return ok;
}

static int by_alarm_id(const void *a, const void *b) {
    uint64_t x = ((const s7commplus_configured_alarm *)a)->cpu_alarm_id, y = ((const s7commplus_configured_alarm *)b)->cpu_alarm_id;
    return x < y ? -1 : x > y;
}

static int alarm_texts(const s7cp_tree *tree, uint32_t language, s7cp_buf *out) {
    s7commplus_configured_alarm *alarms;
    size_t count;
    if (s7cp_parse_alarm_texts(tree, language, &alarms, &count) != S7COMMPLUS_OK) return 0;
    if (count > 0) qsort(alarms, count, sizeof *alarms, by_alarm_id);
    for (size_t i = 0; i < count; i++) {
        put(out, "%s%" PRIu64 "/", i ? ";" : "", alarms[i].cpu_alarm_id);
        put_str_hex(out, alarms[i].texts.info_text);
        put(out, "/");
        put_str_hex(out, alarms[i].texts.alarm_text);
        for (size_t j = 0; j < 9; j++) {
            put(out, "/");
            put_str_hex(out, alarms[i].texts.additional_texts[j]);
        }
    }
    s7commplus_configured_alarms_free(alarms, count);
    return 1;
}

static int languages(const s7cp_tree *tree, s7cp_buf *out) {
    /* s7commplus-lean reads only an array of UInt, as PLCs send it. */
    size_t container = s7cp_find_object(tree, S7CP_ID_TEXT_CONTAINER);
    if (container == tree->count) return 0;
    const s7cp_item *item = s7cp_object_attribute(tree, container, S7CP_ID_TEXT_CONTAINER_LANGUAGES);
    if (item != NULL && (item->kind != S7CP_ITEM_ATTRIBUTE || item->value.kind != S7CP_VALUE_ARRAY ||
                         item->value.datatype != S7COMMPLUS_DT_UINT)) {
        return 0;
    }
    uint32_t *ids;
    size_t count;
    if (s7cp_parse_languages(tree, &ids, &count) != S7COMMPLUS_OK) return 0;
    for (size_t i = 0; i < count; i++) put(out, "%s%" PRIu32, i ? "," : "", ids[i]);
    free(ids);
    return 1;
}

static int station(const s7cp_tree *tree, s7cp_buf *out) {
    char *name;
    if (s7cp_parse_station_name(tree, &name) != S7COMMPLUS_OK) return 0;
    if (name != NULL) put_str_hex(out, name);
    else put(out, "-");
    free(name);
    return 1;
}

static int network(const s7cp_tree *tree, s7cp_buf *out) {
    s7commplus_network_parameters p;
    if (s7cp_parse_network_parameters(tree, &p) != S7COMMPLUS_OK) return 0;
    put(out, "%s/%s/%s/", p.address, p.subnet_mask, p.router);
    if (p.device_name != NULL) put_str_hex(out, p.device_name);
    else put(out, "-");
    s7commplus_network_parameters_clear(&p);
    return 1;
}

static int list_names(const s7cp_tree *tree, s7cp_buf *out) {
    s7commplus_text_lists lists;
    memset(&lists, 0, sizeof lists);
    int ok = s7cp_parse_text_list_names(tree, &lists) == S7COMMPLUS_OK;
    for (size_t i = 0; ok && i < lists.name_count; i++) {
        put(out, "%s", i ? "," : "");
        put_str_hex(out, lists.names[i].name);
        put(out, "=%u", lists.names[i].number);
    }
    s7commplus_text_lists_clear(&lists);
    return ok;
}

static void put_localized(s7cp_buf *out, const s7commplus_localized_text *texts, size_t count) {
    for (size_t i = 0; i < count; i++) {
        put(out, "%s%" PRIu32 "=", i ? "," : "", texts[i].language_id);
        put_str_hex(out, texts[i].text);
    }
}

static int alarm_classes(const s7cp_tree *tree, s7cp_buf *out) {
    s7commplus_alarm_class *classes;
    size_t count;
    if (s7cp_parse_alarm_classes(tree, &classes, &count) != S7COMMPLUS_OK) return 0;
    for (size_t i = 0; i < count; i++) {
        const s7commplus_alarm_class *c = &classes[i];
        put(out, "%s%" PRId64 "/", i ? ";" : "", c->id);
        put_str_hex(out, c->name);
        put(out, "/");
        put_i64(out, c->priority);
        put(out, "/");
        put_i64(out, c->acknowledge);
        put(out, "/");
        put_localized(out, c->display_names, c->display_name_count);
        put(out, "/");
        put_localized(out, c->short_names, c->short_name_count);
    }
    s7commplus_alarm_classes_free(classes, count);
    return 1;
}

static int program_structure(const s7cp_tree *tree, s7cp_buf *out) {
    s7commplus_program_structure program;
    if (s7cp_parse_program_structure(tree, &program) != S7COMMPLUS_OK) return 0;
    /* s7commplus-lean refuses a document that is not UTF-8. */
    int ok = strstr(program.xml, "\xEF\xBF\xBD") == NULL;
    for (size_t i = 0; ok && i < program.block_count; i++) {
        const s7commplus_structure_block *b = &program.blocks[i];
        const char *const texts[] = {b->name, b->block_type, b->subtype, b->language, b->modified};
        put(out, "%s%" PRIu32 "/%" PRId64 "/", i ? ";" : "", b->rid, b->number);
        for (size_t j = 0; j < 5; j++) {
            put_str_hex(out, texts[j]);
            put(out, "/");
        }
        put_folder(out, &b->folder);
    }
    put(out, "|");
    for (size_t i = 0; ok && i < program.tag_table_count; i++) {
        const s7commplus_structure_tag_table *t = &program.tag_tables[i];
        put(out, "%s", i ? ";" : "");
        put_str_hex(out, t->name);
        put(out, "/");
        put_str_hex(out, t->modified);
        put(out, "/");
        put_folder(out, &t->folder);
    }
    s7commplus_program_structure_clear(&program);
    return ok;
}

static int traces(const s7cp_tree *tree, s7cp_buf *out) {
    s7commplus_trace *found;
    size_t count;
    if (s7cp_parse_traces(tree, &found, &count) != S7COMMPLUS_OK) return 0;
    for (size_t i = 0; i < count; i++) {
        const s7commplus_trace *t = &found[i];
        put(out, "%s%" PRIu32 "/", i ? ";" : "", t->object_id);
        put_str_hex(out, t->name);
        put(out, "/");
        put_i64(out, t->enabled);
        put(out, "/");
        put_i64(out, t->permanent);
        put(out, "/");
        put_microseconds(out, t->created_ns);
        put(out, "/");
        put_u64(out, t->buffer_size);
        put_bytes(out, "/", &t->request);
        put_bytes(out, "/", &t->trigger);
        put_bytes(out, "/", &t->interpretation);
        put_bytes(out, "/", &t->client_data);
        put_bytes(out, "/", &t->result);
        put_bytes(out, "/", &t->samples);
        put(out, "/%d", s7commplus_trace_completed(t));
    }
    s7commplus_traces_free(found, count);
    return 1;
}

static int measurements(const s7cp_tree *tree, s7cp_buf *out) {
    s7commplus_stored_trace *found;
    size_t count;
    if (s7cp_parse_stored_traces(tree, &found, &count) != S7COMMPLUS_OK) return 0;
    for (size_t i = 0; i < count; i++) {
        const s7commplus_stored_trace *t = &found[i];
        put(out, "%s%" PRIu32 "/", i ? ";" : "", t->object_id);
        put_str_hex(out, t->name);
        put(out, "/");
        put_microseconds(out, t->activated_ns);
        put(out, "/");
        put_microseconds(out, t->saved_ns);
        put(out, "/");
        put_u64(out, t->sequence_number);
        put(out, "/");
        put_u64(out, t->buffer_size);
        put_bytes(out, "/", &t->request);
        put_bytes(out, "/", &t->trigger);
        put_bytes(out, "/", &t->interpretation);
        put_bytes(out, "/", &t->result);
        put_bytes(out, "/", &t->samples);
    }
    s7commplus_stored_traces_free(found, count);
    return 1;
}

/* --- The other kinds --- */

static int hmi_info(spec *s, s7cp_buf *out) {
    s7commplus_alarm_hmi_info i;
    if (s7commplus_decode_alarm_hmi_info(s->data, s->size, &i) != S7COMMPLUS_OK) return 0;
    put(out, "%u/%u/%" PRIu32 "/%u/", i.syntax_id, i.version, i.client_alarm_id, i.priority);
    if (i.has_class) put(out, "%u/%u/%u/%u", i.alarm_class, i.producer, i.group_id, i.flags);
    else put(out, "-/-/-/-");
    return 1;
}

static int list_text(spec *s, s7cp_buf *out) {
    enum { MAX_LISTS = 255 };
    static s7commplus_text_list lists[MAX_LISTS];
    static s7commplus_text_list_entry entries[MAX_LISTS];
    static s7commplus_alarm_value values[255];
    s7commplus_text_lists named;
    memset(&named, 0, sizeof named);
    uint32_t language = u16(s);
    int ok = s7cp_add_prodiag_names(&named) == S7COMMPLUS_OK;
    for (unsigned n = u8(s); ok && n > 0; n--) {
        const char *name = text(s);
        ok = s7commplus_text_lists_set_name(&named, name, u16(s)) == S7COMMPLUS_OK;
    }
    size_t list_count = u8(s), value_count;
    for (size_t i = 0; i < list_count; i++) {
        lists[i].number = u16(s);
        lists[i].language_id = u16(s);
        entries[i].value = u16(s);
        s7commplus_bytes bytes = raw(s);
        entries[i].text = lossy(s, bytes.data, bytes.size);
        lists[i].entries = &entries[i];
        lists[i].entry_count = 1;
    }
    value_count = u8(s);
    for (size_t i = 0; i < value_count; i++) {
        memset(&values[i], 0, sizeof values[i]);
        values[i].root_id = u32(s);
        s7commplus_bytes bytes = raw(s);
        values[i].data = bytes.data;
        values[i].size = bytes.size;
    }
    ok = ok && !s->failed;
    if (ok) {
        s7commplus_text_lists all = named;
        all.lists = lists;
        all.list_count = list_count;
        s7cp_buf filled, tokens; /* which may hold a zero byte */
        s7cp_buf_init(&filled);
        s7cp_buf_init(&tokens);
        s7cp_utf8_lossy(&tokens, s->data, s->size);
        s7cp_fill_alarm_text(&filled, (const char *)tokens.data, tokens.size, values, value_count, &all, language);
        ok = !filled.failed && !tokens.failed;
        s7cp_buf_free(&tokens);
        if (ok) put_hex(out, filled.data, filled.size);
        s7cp_buf_free(&filled);
    }
    s7commplus_text_lists_clear(&named);
    return ok;
}

static void put_cpu_value(s7cp_buf *out, const s7cp_cpu_value *value) {
    if (value->known) put(out, "%s%" PRIu64, value->negative ? "-" : "", value->magnitude);
    else put(out, "-");
}

static int cpu_variables(spec *s, s7cp_buf *out) {
    s7cp_cpu_value values[S7CP_MAX_CPU_VARIABLES], card[S7CP_MEMORY_CARD_VARIABLES];
    uint64_t return_value;
    unsigned what = u8(s);
    if (s->failed || what > 2) return 0;
    if (what < 2) {
        size_t count = what == 0 ? S7CP_CYCLE_TIME_VARIABLES : S7CP_LIMIT_VARIABLES;
        if (s7cp_parse_cpu_variables(s->data, s->size, count, values, &return_value) != S7COMMPLUS_OK) return 0;
        for (size_t i = 0; i < count; i++) {
            put(out, "%s", i ? "/" : "");
            put_cpu_value(out, &values[what == 0 ? count - 1 - i : i]);
        }
        return 1;
    }
    s7commplus_bytes reply = raw(s);
    if (s->failed ||
        s7cp_parse_cpu_variables(reply.data, reply.size, S7CP_MEMORY_VARIABLES, values, &return_value) != S7COMMPLUS_OK) {
        return 0;
    }
    s7commplus_status status = s7cp_parse_cpu_variables(s->data, s->size, S7CP_MEMORY_CARD_VARIABLES, card, &return_value);
    if (status != S7COMMPLUS_OK && status != S7COMMPLUS_ERR_PLC) return 0;
    s7commplus_memory_usage usage;
    s7cp_memory_usage_of(values, card, &usage);
    const s7commplus_memory_area *const areas[] = {&usage.load, &usage.work, &usage.code, &usage.data, &usage.retain};
    for (size_t i = 0; i < 5; i++) {
        put(out, "%s", i ? "/" : "");
        if (areas[i]->known) put(out, "%" PRId64 ":%" PRId64, areas[i]->total, areas[i]->used);
        else put(out, "-");
    }
    return 1;
}

static int snapshot_value(spec *s, s7cp_buf *out) {
    static const uint8_t DATATYPES[] = {S7COMMPLUS_DT_RID, S7COMMPLUS_DT_ULINT, S7COMMPLUS_DT_BLOB, S7COMMPLUS_DT_UDINT};
    unsigned what = u8(s);
    s7commplus_pvalue value;
    uint64_t return_value;
    if (s->failed || what > 3 ||
        s7cp_parse_substreamed_value(s->data, s->size, DATATYPES[what], &value, &return_value) != S7COMMPLUS_OK) {
        return 0;
    }
    if (what == 2) put_hex(out, value.data, value.size);
    else put(out, "%" PRIu64, value.bits);
    return 1;
}

static int watch(spec *s, s7cp_buf *out) {
    size_t offset = u16(s), consumed;
    s7commplus_notification *notification;
    s7commplus_block_watch_result result;
    if (s->failed || s7commplus_decode_notification(s->data, s->size, &notification, &consumed) != S7COMMPLUS_OK) return 0;
    s7commplus_status status = s7cp_watch_result(notification, &result);
    s7commplus_notification_free(notification);
    if (status != S7COMMPLUS_OK) return 0;
    put(out, "%" PRIu32 "/", result.sequence_number);
    put_i64(out, result.enabled);
    put_bytes(out, "/", &result.data);
    uint32_t executions;
    int rlo;
    if (s7commplus_block_watch_point(&result, offset, &executions, &rlo) != S7COMMPLUS_OK) put(out, "/end/end");
    else if (rlo < 0) put(out, "/-/%" PRIu32, executions);
    else put(out, "/%d/%" PRIu32, rlo, executions);
    s7commplus_block_watch_result_clear(&result);
    return 1;
}

static uint8_t qualifier(spec *s) {
    unsigned version = u8(s);
    if (version > 1) s->failed = 1;
    return version == 0 ? S7CP_V1 : S7CP_V2;
}

static int job_request(spec *s, s7cp_buf *out) {
    s7cp_buf payload;
    uint32_t path[255], object;
    size_t count;
    s7commplus_status status = S7COMMPLUS_OK;
    s7cp_buf_init(&payload);
    unsigned what = u8(s);
    uint8_t version = what == 0 || what == 3 ? qualifier(s) : 0;
    if (what <= 2) {
        object = u32(s);
        count = u8(s);
        for (size_t i = 0; i < count; i++) path[i] = u32(s);
        if (what == 0) {
            s7cp_encode_variables_read(&payload, object, path, count, version);
        } else if (what == 1) {
            s7cp_encode_get_substreamed_path(&payload, object, path, count);
        } else {
            s7cp_encode_set_substreamed_path(&payload, object, path, count, s->data, s->size);
            s->size = 0;
        }
    } else if (what == 3) {
        s7cp_encode_limits_read(&payload, version);
    } else if (what == 4) {
        s7commplus_trace_job job;
        memset(&job, 0, sizeof job);
        job.name = text(s);
        job.request = raw(s);
        job.trigger = raw(s);
        job.interpretation = raw(s);
        job.buffer_size = u32(s);
        unsigned flags = u8(s);
        if (flags > 3) s->failed = 1;
        job.has_client_data = (flags & 1u) != 0;
        if (job.has_client_data) job.client_data = raw(s);
        job.temporary = (flags & 2u) == 0;
        status = s7cp_encode_trace_job(&payload, &job);
    } else if (what == 5) {
        uint32_t session = u32(s);
        const char *name = text(s);
        s7commplus_bytes request = raw(s), trigger = raw(s);
        status = s7cp_encode_watch_job(&payload, session, name, &request, &trigger);
    } else if (what == 6) {
        uint32_t container = u32(s), session = u32(s), job = u32(s);
        s7cp_encode_watch_subscription(&payload, container, session, job, text(s));
    } else {
        s->failed = 1;
    }
    int ok = status == S7COMMPLUS_OK && finished(s) && !payload.failed;
    if (ok) put_hex(out, payload.data, payload.size);
    s7cp_buf_free(&payload);
    return ok;
}

static int block_type(spec *s, s7cp_buf *out) {
    s7commplus_program_object object;
    memset(&object, 0, sizeof object);
    object.class_id = u32(s);
    object.rid = u32(s);
    object.class_flags = u32(s);
    const char *type = s7commplus_program_object_block_type(&object);
    put(out, "%s/%d", type != NULL ? type : "-", s7commplus_program_object_is_failsafe(&object));
    return finished(s);
}

static int find_block(spec *s, s7cp_buf *out) {
    static s7commplus_program_object objects[255];
    size_t count = u8(s);
    memset(objects, 0, sizeof objects);
    for (size_t i = 0; i < count; i++) {
        objects[i].rid = u32(s);
        objects[i].class_id = u32(s);
        objects[i].name = text(s);
        objects[i].block_number = u32(s);
        objects[i].has_block_number = objects[i].block_number != 0;
    }
    unsigned type = u8(s);
    if (type > S7COMMPLUS_BLOCK_SFC) type = S7COMMPLUS_BLOCK_OB;
    int by_name = u8(s) == 0;
    const char *name = by_name ? text(s) : NULL;
    uint32_t number = by_name ? 0 : u32(s), rid;
    if (!finished(s) || (!by_name && (number == 0 || number > 0xffff)) ||
        !s7cp_find_block(objects, count, (s7commplus_block_type)type, name, number, &rid)) {
        return 0;
    }
    put(out, "%" PRIu32, rid);
    return 1;
}

/* Whether an array of the type has more than 1000 elements, which the corpus leaves out. */
static int is_huge(const s7commplus_vartype *member) {
    unsigned kind = (unsigned)(member->attribute_flags >> 12);
    int array = kind == 3 || kind == 10 || kind == 4 || kind == 11 || kind == 6 || kind == 13 || kind == 7 || kind == 14;
    const uint8_t *count = member->offset_info + 16;
    return array && ((uint32_t)count[3] << 24 | (uint32_t)count[2] << 16 | (uint32_t)count[1] << 8 | count[0]) > 1000;
}

/* Retain, accessible, writable and visible of every tag of a small program: its types go into
 * the reply of a type-info EXPLORE. */
static int tag_flags(spec *s, s7cp_buf *out) {
    static const uint8_t CONTAINER[] = {0x00, 0xA1, 0x00, 0x00, 0x02, 0x19, 0x84, 0x16, 0x00, 0x00};
    static s7commplus_type_root roots[255];
    s7cp_buf reply;
    s7cp_buf_init(&reply);
    s7cp_buf_append(&reply, CONTAINER, sizeof CONTAINER);
    int ok = 1;
    for (unsigned n = u8(s); ok && n > 0; n--) {
        uint32_t rid = u32(s);
        u32(s); /* its size */
        s7commplus_vartype *types = NULL;
        s7commplus_varname *names = NULL;
        size_t type_count = 0, name_count = 0, types_size = 0, names_size = 0;
        const uint8_t *lists = s->data;
        ok = !s->failed && s7commplus_decode_vartype_list(lists, s->size, &types, &type_count, &types_size) == S7COMMPLUS_OK &&
             s7commplus_decode_varname_list(lists + types_size, s->size - types_size, &names, &name_count, &names_size) ==
                 S7COMMPLUS_OK;
        for (size_t i = 0; ok && i < type_count; i++) ok = !is_huge(&types[i]);
        if (ok && type_count > 0) {
            s7cp_buf_u8(&reply, 0xA1);
            s7cp_buf_u32(&reply, rid);
            s7cp_buf_append(&reply, (const uint8_t[]){0, 0, 0, 0xAB}, 4);
            s7cp_buf_append(&reply, lists, types_size);
            s7cp_buf_u8(&reply, 0xAC);
            s7cp_buf_append(&reply, lists + types_size, names_size);
            s7cp_buf_u8(&reply, 0xA2);
        }
        s7commplus_free(types);
        s7commplus_free(names);
        if (ok) take(s, types_size + names_size);
    }
    s7cp_buf_u8(&reply, 0xA2);
    size_t root_count = u8(s), count = 0;
    for (size_t i = 0; i < root_count; i++) {
        roots[i].name = text(s);
        roots[i].access_rid = u32(s);
        roots[i].type_info_rid = u32(s);
    }
    for (unsigned n = u8(s); n > 0; n--) text(s); /* a name to find */
    s7commplus_variable *tags = NULL;
    ok = ok && !s->failed && !reply.failed &&
         s7commplus_build_variables(reply.data, reply.size, roots, root_count, &tags, &count) == S7COMMPLUS_OK && count <= 1000;
    for (size_t i = 0; ok && i < count; i++) {
        put(out, "%s", i ? ";" : "");
        put_str_hex(out, tags[i].name);
        put(out, "/%d%d%d%d", s7commplus_variable_retain(&tags[i]), s7commplus_variable_accessible(&tags[i]),
            s7commplus_variable_writable(&tags[i]), s7commplus_variable_visible(&tags[i]));
    }
    s7commplus_variables_free(tags, count);
    s7cp_buf_free(&reply);
    return ok;
}

int s7cp_oracle_program_kind(const char *kind, const uint8_t *data, size_t size, s7cp_buf *out) {
    static const struct {
        const char *name;
        int (*read)(const s7cp_tree *tree, uint32_t language, s7cp_buf *out);
    } LANGUAGE_KINDS[] = {{"textlists", text_lists}, {"alarmtexts", alarm_texts}};
    static const struct {
        const char *name;
        int (*read)(const s7cp_tree *tree, s7cp_buf *out);
    } REPLY_KINDS[] = {{"languages", languages},       {"listnames", list_names}, {"alarmclasses", alarm_classes},
                       {"program", program_structure}, {"traces", traces},        {"measurements", measurements},
                       {"station", station},          {"network", network}};
    static const struct {
        const char *name;
        int (*read)(spec *s, s7cp_buf *out);
    } OTHER_KINDS[] = {{"hmiinfo", hmi_info},         {"listtext", list_text},  {"cpuvars", cpu_variables},
                       {"snapvalue", snapshot_value}, {"watch", watch},         {"jobrequest", job_request},
                       {"blocktype", block_type},     {"tagflags", tag_flags},  {"findblock", find_block}};
    for (size_t i = 0; i < sizeof OTHER_KINDS / sizeof OTHER_KINDS[0]; i++) {
        if (strcmp(kind, OTHER_KINDS[i].name) != 0) continue;
        spec *s = calloc(1, sizeof *s);
        if (s == NULL) return 0;
        s->data = data;
        s->size = size;
        int ok = OTHER_KINDS[i].read(s, out);
        for (size_t at = 0; at < s->kept_count; at++) free(s->kept[at]);
        free(s);
        return ok;
    }
    const size_t REPLY_COUNT = sizeof REPLY_KINDS / sizeof REPLY_KINDS[0];
    size_t language_kind = 0, reply_kind = 0;
    while (language_kind < 2 && strcmp(kind, LANGUAGE_KINDS[language_kind].name) != 0) language_kind++;
    while (reply_kind < REPLY_COUNT && strcmp(kind, REPLY_KINDS[reply_kind].name) != 0) reply_kind++;
    if (language_kind == 2 && reply_kind == REPLY_COUNT) return -1;
    size_t skip = language_kind < 2 ? 2 : 0;
    if (size < skip) return 0;
    s7cp_tree tree;
    s7cp_tree_init(&tree);
    int ok = s7cp_decode_explore_reply(data + skip, size - skip, 1, &tree) == S7COMMPLUS_OK &&
             (skip > 0 ? LANGUAGE_KINDS[language_kind].read(&tree, s7cp_get_u16(data), out)
                       : REPLY_KINDS[reply_kind].read(&tree, out));
    s7cp_tree_free(&tree);
    return ok;
}
