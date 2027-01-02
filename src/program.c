#include "program_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "codec.h"
#include "inflate.h"
#include "text.h"
#include "xml.h"

/* --- Lists and copies --- */

/* Room for one more element; the capacity is the next power of two, so it needs no field. */
static int make_room(void **list, size_t count, size_t width) {
    if (count != 0 && (count & (count - 1)) != 0) return 1;
    void *grown = realloc(*list, (count == 0 ? 1 : 2 * count) * width);
    if (grown == NULL) return 0;
    *list = grown;
    return 1;
}

/* A new zeroed element at the end of `list`, or NULL when out of memory. */
static void *append_element(void **list, size_t *count, size_t width) {
    if (!make_room(list, *count, width)) return NULL;
    void *element = (uint8_t *)*list + *count * width;
    memset(element, 0, width);
    (*count)++;
    return element;
}

static char *copy_text(const char *text) {
    size_t size = strlen(text) + 1;
    char *copy = malloc(size);
    if (copy != NULL) memcpy(copy, text, size);
    return copy;
}

/* UTF-8 from bytes, with U+FFFD for what is not; NULL when out of memory. */
static char *utf8_text(const uint8_t *data, size_t size) {
    s7cp_buf text;
    s7cp_buf_init(&text);
    s7cp_utf8_lossy(&text, data, size);
    s7cp_buf_u8(&text, 0);
    if (text.failed) {
        s7cp_buf_free(&text);
        return NULL;
    }
    return (char *)text.data;
}

static int copy_bytes(s7commplus_bytes *out, const uint8_t *data, size_t size) {
    out->data = malloc(size > 0 ? size : 1);
    if (out->data == NULL) return 0;
    if (size > 0) memcpy(out->data, data, size);
    out->size = size;
    return 1;
}

static uint16_t le16(const uint8_t *data) { return (uint16_t)((unsigned)data[1] << 8 | data[0]); }
static uint32_t le32(const uint8_t *data) { return (uint32_t)le16(data + 2) << 16 | le16(data); }

/* Python's int() of a decimal text: 0 when it is none; a number out of range is INT64_MIN. */
static int parse_decimal(const char *text, int64_t *value) {
    if (text == NULL) return 0;
    while (*text == ' ' || (*text >= '\t' && *text <= '\r')) text++;
    int negative = *text == '-', range = 1;
    if (*text == '+' || *text == '-') text++;
    if (*text < '0' || *text > '9') return 0;
    uint64_t magnitude = 0;
    for (; *text >= '0' && *text <= '9'; text++) {
        uint64_t digit = (uint64_t)(*text - '0');
        if (magnitude > (INT64_MAX - digit) / 10) range = 0;
        else magnitude = magnitude * 10 + digit;
    }
    while (*text == ' ' || (*text >= '\t' && *text <= '\r')) text++;
    if (*text != '\0') return 0;
    *value = !range ? INT64_MIN : negative ? -(int64_t)magnitude : (int64_t)magnitude;
    return 1;
}

/* --- Objects of an EXPLORE reply --- */

s7commplus_status s7cp_read_explore_reply(const uint8_t *payload, size_t size, s7cp_tree *tree) {
    s7cp_reader reader = s7cp_reader_make(payload, size);
    uint64_t return_value;
    uint32_t ignored;
    S7CP_TRY(s7cp_read_vlq_u64(&reader, &return_value));
    if (return_value != 0) return S7COMMPLUS_ERR_PLC;
    if (s7cp_reader_left(&reader) > 0 && reader.data[reader.offset] != S7CP_ELEMENT_START_OF_OBJECT) {
        S7CP_TRY(s7cp_read_u32(&reader, &ignored)); /* the ExploreId, which the emulator leaves out */
        /* the IntegrityId, on V2 and later */
        while (s7cp_reader_left(&reader) > 0 && reader.data[reader.offset] != S7CP_ELEMENT_START_OF_OBJECT) {
            if (s7cp_read_vlq_u32(&reader, &ignored) != S7COMMPLUS_OK) return S7COMMPLUS_OK;
        }
    }
    return s7cp_decode_trees(&reader, 1, tree);
}

static int is_object(const s7cp_item *item) { return item->kind == S7CP_ITEM_OBJECT_START; }

size_t s7cp_find_object(const s7cp_tree *tree, uint32_t relation_id) {
    for (size_t at = 0; at < tree->count; at++) {
        if (is_object(&tree->items[at]) && tree->items[at].id == relation_id) return at;
    }
    return tree->count;
}

/* The item that ends the object. */
static size_t object_end(const s7cp_tree *tree, size_t object) {
    unsigned depth = tree->items[object].depth + 1;
    for (size_t at = object + 1; at < tree->count; at++) {
        if (tree->items[at].kind == S7CP_ITEM_OBJECT_END && tree->items[at].depth == depth) return at;
    }
    return tree->count;
}

const s7cp_item *s7cp_object_attribute(const s7cp_tree *tree, size_t object, uint32_t id) {
    unsigned depth = tree->items[object].depth + 1;
    const s7cp_item *found = NULL;
    for (size_t at = object + 1; at < tree->count; at++) {
        const s7cp_item *item = &tree->items[at];
        if (item->depth != depth) continue;
        if (item->kind == S7CP_ITEM_OBJECT_END) break;
        if (item->id == id && (item->kind == S7CP_ITEM_ATTRIBUTE || item->kind == S7CP_ITEM_ATTRIBUTE_STRUCT)) found = item;
    }
    return found;
}

const s7cp_value *s7cp_object_value(const s7cp_tree *tree, size_t object, uint32_t id) {
    const s7cp_item *item = s7cp_object_attribute(tree, object, id);
    return item != NULL && item->kind == S7CP_ITEM_ATTRIBUTE ? &item->value : NULL;
}

/* A BLOB attribute, or NULL. */
static const s7commplus_pvalue *object_blob(const s7cp_tree *tree, size_t object, uint32_t id) {
    const s7cp_value *value = s7cp_object_value(tree, object, id);
    return value != NULL && value->kind == S7CP_VALUE_SCALAR && value->datatype == S7COMMPLUS_DT_BLOB ? &value->scalar : NULL;
}

typedef struct keyed_blob {
    uint32_t key;
    const uint8_t *data;
    size_t size, order;
} keyed_blob;

static int by_key(const void *a, const void *b) {
    const keyed_blob *x = a, *y = b;
    if (x->key != y->key) return x->key < y->key ? -1 : 1;
    return x->order < y->order ? -1 : x->order > y->order;
}

/* The BLOBs of a sparse array by key, of a repeated key the last one. 0 when out of memory. */
static int sparse_blobs(const s7cp_value *value, keyed_blob **blobs, size_t *count) {
    *blobs = NULL;
    *count = 0;
    if (value == NULL || value->kind != S7CP_VALUE_SPARSE || value->datatype != S7COMMPLUS_DT_BLOB || value->count == 0) return 1;
    keyed_blob *all = calloc(value->count, sizeof *all);
    if (all == NULL) return 0;
    s7cp_value_iter iter;
    s7commplus_pvalue element;
    uint32_t key;
    size_t used = 0, kept = 0;
    s7cp_value_iter_init(&iter, value);
    while (s7cp_value_iter_next(&iter, &key, &element)) {
        all[used].key = key;
        all[used].data = element.data;
        all[used].size = element.size;
        all[used].order = used;
        used++;
    }
    qsort(all, used, sizeof *all, by_key);
    for (size_t at = 0; at < used; at++) {
        if (at + 1 == used || all[at + 1].key != all[at].key) all[kept++] = all[at];
    }
    *blobs = all;
    *count = kept;
    return 1;
}

/* A BLOB attribute, or the first BLOB of a sparse array that holds something. */
static int copy_first_blob(const s7cp_tree *tree, size_t object, uint32_t id, s7commplus_bytes *out) {
    const s7commplus_pvalue *blob = object_blob(tree, object, id);
    if (blob != NULL) return copy_bytes(out, blob->data, blob->size);
    keyed_blob *blobs;
    size_t count, at = 0;
    if (!sparse_blobs(s7cp_object_value(tree, object, id), &blobs, &count)) return 0;
    while (at < count && blobs[at].size == 0) at++;
    int copied = at < count ? copy_bytes(out, blobs[at].data, blobs[at].size) : copy_bytes(out, NULL, 0);
    free(blobs);
    return copied;
}

static s7commplus_optional_u64 object_uint(const s7cp_tree *tree, size_t object, uint32_t id) {
    s7commplus_optional_u64 out = {0, 0};
    const s7cp_value *value = s7cp_object_value(tree, object, id);
    int negative;
    uint64_t magnitude;
    if (value != NULL && value->datatype != S7COMMPLUS_DT_BOOL && s7cp_value_int(value, &negative, &magnitude) && !negative) {
        out.has_value = 1;
        out.value = magnitude;
    }
    return out;
}

/* A timestamp in nanoseconds since 1970 UTC; none for a zero. Like s7commplus it drops the
 * part of a microsecond. */
static s7commplus_optional_u64 object_time(const s7cp_tree *tree, size_t object, uint32_t id) {
    s7commplus_optional_u64 out = object_uint(tree, object, id);
    out.value = out.value / 1000u * 1000u;
    if (object_uint(tree, object, id).value == 0) out.has_value = 0;
    return out;
}

static s7commplus_optional_i64 object_bool(const s7cp_tree *tree, size_t object, uint32_t id) {
    s7commplus_optional_i64 out = {0, 0};
    const s7cp_value *value = s7cp_object_value(tree, object, id);
    if (value != NULL && value->kind == S7CP_VALUE_SCALAR && value->datatype == S7COMMPLUS_DT_BOOL) {
        out.has_value = 1;
        out.value = value->scalar.bits != 0;
    }
    return out;
}

static char *object_text(const s7cp_tree *tree, size_t object, uint32_t id) {
    const s7cp_value *value = s7cp_object_value(tree, object, id);
    if (value == NULL || value->kind != S7CP_VALUE_SCALAR || value->datatype != S7COMMPLUS_DT_WSTRING) return copy_text("");
    return utf8_text(value->scalar.data, value->scalar.size);
}

/* --- The station name and network parameters (s7commplus network.py) ---
 *
 * The layouts come from replies of a CPU 1211C FW V4.7, a CPU 1512SP F-1 PN FW V1.8.4, a CPU
 * 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6 (gijzelaerr/s7commplus-python#298). */

#define NETWORK_IP_RECORD 4097u
#define NETWORK_NAME_RECORD 4100u

s7commplus_status s7cp_parse_station_name(const s7cp_tree *tree, char **name) {
    *name = NULL;
    size_t station = s7cp_find_object(tree, S7CP_ID_STATION);
    if (station == tree->count) return S7COMMPLUS_ERR_MALFORMED;
    const s7cp_value *value = s7cp_object_value(tree, station, S7CP_ID_STATION_NAME);
    if (value == NULL) return S7COMMPLUS_OK;
    s7cp_buf raw, text;
    s7cp_buf_init(&raw);
    s7cp_buf_init(&text);
    s7cp_value_raw(value, &raw);
    s7cp_object_name(&text, raw.data != NULL ? raw.data : (const uint8_t *)"", raw.size);
    s7cp_buf_u8(&text, 0);
    if (!raw.failed && !text.failed) *name = copy_text((const char *)text.data);
    s7cp_buf_free(&raw);
    s7cp_buf_free(&text);
    return *name != NULL ? S7COMMPLUS_OK : S7COMMPLUS_ERR_NO_MEMORY;
}

static void put_address(char out[16], const uint8_t *at) {
    snprintf(out, 16, "%u.%u.%u.%u", (unsigned)at[0], (unsigned)at[1], (unsigned)at[2], (unsigned)at[3]);
}

/* A record of type 0xA201: its length, 01 00 00 00, the length of the name, two bytes sent as
 * zero, the ASCII name and zeros up to four bytes. */
static s7commplus_status network_device_name(const uint8_t *record, size_t size, char **name) {
    static const uint8_t PREFIX[] = {1, 0, 0, 0};
    if (size < 12 || s7cp_get_u16(record) != 0xA201 || (size_t)s7cp_get_u16(record + 2) != size - 4 ||
        memcmp(record + 4, PREFIX, sizeof PREFIX) != 0) {
        return S7COMMPLUS_ERR_MALFORMED;
    }
    size_t length = s7cp_get_u16(record + 8);
    const uint8_t *text = record + 12;
    if (length > size - 12) return S7COMMPLUS_ERR_MALFORMED;
    for (size_t at = 0; at < size - 12; at++) {
        if (at < length ? text[at] >= 0x80 : text[at] != 0) return S7COMMPLUS_ERR_MALFORMED;
    }
    if ((*name = malloc(length + 1)) == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    memcpy(*name, text, length);
    (*name)[length] = '\0';
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_parse_network_parameters(const s7cp_tree *tree, s7commplus_network_parameters *parameters) {
    static const uint8_t IP_HEADER[] = {0x30, 0, 0, 16, 1, 0, 0, 0};
    memset(parameters, 0, sizeof *parameters);
    size_t interface = s7cp_find_object(tree, S7CP_ID_NETWORK_PARAMETERS);
    if (interface == tree->count) return S7COMMPLUS_ERR_MALFORMED;
    const s7cp_value *records = s7cp_object_value(tree, interface, S7CP_ID_NETWORK_PARAMETER_RECORDS);
    if (records == NULL || records->kind != S7CP_VALUE_SPARSE || records->datatype != S7COMMPLUS_DT_BLOB) {
        return S7COMMPLUS_ERR_MALFORMED;
    }
    s7commplus_pvalue ip = {0}, name = {0}, record;
    int has_ip = 0, has_name = 0;
    uint32_t key;
    s7cp_value_iter iter;
    s7cp_value_iter_init(&iter, records);
    while (s7cp_value_iter_next(&iter, &key, &record)) {
        if (key == NETWORK_IP_RECORD && !has_ip) has_ip = 1, ip = record;
        if (key == NETWORK_NAME_RECORD && !has_name) has_name = 1, name = record;
    }
    if (!has_ip || ip.size != 20 || memcmp(ip.data, IP_HEADER, sizeof IP_HEADER) != 0) return S7COMMPLUS_ERR_MALFORMED;
    if (has_name) S7CP_TRY(network_device_name(name.data, name.size, &parameters->device_name));
    put_address(parameters->address, ip.data + 8);
    put_address(parameters->subnet_mask, ip.data + 12);
    put_address(parameters->router, ip.data + 16);
    return S7COMMPLUS_OK;
}

void s7commplus_network_parameters_clear(s7commplus_network_parameters *parameters) {
    if (parameters == NULL) return;
    free(parameters->device_name);
    memset(parameters, 0, sizeof *parameters);
}

/* --- Text libraries: text lists and alarm texts (s7commplus text_library.py) --- */

#define ID_TEXT_LIBRARY_OFFSETS 608u
#define ID_TEXT_LIBRARY_STRINGS 609u
#define ID_LANGUAGE_TEXTS_BASE 0x8A380000u /* plus the LCID */
#define TEXT_LIBRARY_VERSION 2u
#define TEXT_TABLE_HEADER_SIZE 16u
#define MAX_TABLES 3u

/* The index tables and texts of a text library object. */
typedef struct text_library {
    const uint8_t *tables[MAX_TABLES];
    size_t sizes[MAX_TABLES];
    /* How many bytes of each table indexes may still use. Indexes that do not overlap fit in
     * their table, so a reply cannot ask for more work. */
    size_t left[MAX_TABLES];
    const uint8_t *texts;
    size_t texts_size;
} text_library;

static int library_part_ok(const uint8_t *data, size_t size, size_t size_at) {
    return size >= size_at + 4 && le32(data) == TEXT_LIBRARY_VERSION && le32(data + size_at) == size;
}

static s7commplus_status open_library(const s7cp_tree *tree, uint32_t relation_id, size_t tables, text_library *library) {
    size_t object = s7cp_find_object(tree, relation_id), count = 0;
    if (object == tree->count) return S7COMMPLUS_ERR_MALFORMED;
    const s7cp_value *offsets = s7cp_object_value(tree, object, ID_TEXT_LIBRARY_OFFSETS);
    const s7commplus_pvalue *texts = object_blob(tree, object, ID_TEXT_LIBRARY_STRINGS);
    if (offsets == NULL || offsets->kind != S7CP_VALUE_BLOB_ARRAY || offsets->count != tables || texts == NULL) {
        return S7COMMPLUS_ERR_MALFORMED;
    }
    s7cp_value_iter iter;
    s7commplus_pvalue table;
    uint32_t key;
    s7cp_value_iter_init(&iter, offsets);
    while (count < tables && s7cp_value_iter_next(&iter, &key, &table)) {
        if (!library_part_ok(table.data, table.size, 12)) return S7COMMPLUS_ERR_MALFORMED;
        library->tables[count] = table.data;
        library->sizes[count] = library->left[count] = table.size;
        count++;
    }
    if (count != tables || !library_part_ok(texts->data, texts->size, 4)) return S7COMMPLUS_ERR_MALFORMED;
    library->texts = texts->data;
    library->texts_size = texts->size;
    return S7COMMPLUS_OK;
}

/* The records of an index, each a key of `key_size` bytes and an offset. */
typedef struct text_index {
    const uint8_t *records;
    size_t count, key_size;
} text_index;

static s7commplus_status open_index(text_library *library, size_t table, uint32_t offset, size_t key_size, text_index *index) {
    size_t size = library->sizes[table];
    if (size < 4 || offset > size - 4) return S7COMMPLUS_ERR_MALFORMED;
    uint64_t bytes = (uint64_t)le32(library->tables[table] + offset) * (key_size + 4);
    if (bytes > size - 4 - offset || bytes + 4 > library->left[table]) return S7COMMPLUS_ERR_MALFORMED;
    library->left[table] -= 4 + (size_t)bytes;
    index->records = library->tables[table] + offset + 4;
    index->count = (size_t)bytes / (key_size + 4);
    index->key_size = key_size;
    return S7COMMPLUS_OK;
}

static uint32_t index_key(const text_index *index, size_t at) {
    const uint8_t *record = index->records + at * (index->key_size + 4);
    return index->key_size == 1 ? record[0] : index->key_size == 2 ? le16(record) : le32(record);
}

static uint32_t index_offset(const text_index *index, size_t at) {
    return le32(index->records + at * (index->key_size + 4) + index->key_size);
}

static s7commplus_status library_text(const text_library *library, uint32_t offset, char **text) {
    if (library->texts_size < 2 || offset > library->texts_size - 2) return S7COMMPLUS_ERR_MALFORMED;
    size_t start = (size_t)offset + 2, size = le16(library->texts + offset);
    if (size > library->texts_size - start) return S7COMMPLUS_ERR_MALFORMED;
    char *decoded = utf8_text(library->texts + start, size);
    if (decoded == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    free(*text);
    *text = decoded;
    return S7COMMPLUS_OK;
}

/* One list: of a value listed twice the last text counts, in the place of the first. `seen`
 * holds 1 + the entry of each value, all 0 before and after. */
static s7commplus_status read_list(text_library *library, uint32_t offset, size_t *seen, s7commplus_text_list *list) {
    text_index values;
    S7CP_TRY(open_index(library, 1, offset, 2, &values));
    s7commplus_status status = S7COMMPLUS_OK;
    for (size_t at = 0; at < values.count && status == S7COMMPLUS_OK; at++) {
        uint16_t value = (uint16_t)index_key(&values, at);
        if (seen[value] == 0) {
            s7commplus_text_list_entry *entry =
                append_element((void **)&list->entries, &list->entry_count, sizeof *list->entries);
            if (entry == NULL) {
                status = S7COMMPLUS_ERR_NO_MEMORY;
                break;
            }
            entry->value = value;
            seen[value] = list->entry_count;
        }
        status = library_text(library, index_offset(&values, at), &list->entries[seen[value] - 1].text);
    }
    for (size_t at = 0; at < list->entry_count; at++) seen[list->entries[at].value] = 0;
    return status;
}

s7commplus_status s7cp_parse_text_lists(const s7cp_tree *tree, uint32_t language_id, s7commplus_text_lists *lists) {
    text_library library;
    text_index numbers;
    S7CP_TRY(open_library(tree, S7CP_ID_TEXT_LISTS_BASE + language_id, 2, &library));
    S7CP_TRY(open_index(&library, 0, TEXT_TABLE_HEADER_SIZE, 2, &numbers));
    size_t *seen = calloc(0x10000, sizeof *seen);
    s7commplus_status status = seen != NULL ? S7COMMPLUS_OK : S7COMMPLUS_ERR_NO_MEMORY;
    for (size_t at = 0; at < numbers.count && status == S7COMMPLUS_OK; at++) {
        s7commplus_text_list *list = append_element((void **)&lists->lists, &lists->list_count, sizeof *lists->lists);
        if (list == NULL) {
            status = S7COMMPLUS_ERR_NO_MEMORY;
            break;
        }
        list->number = (uint16_t)index_key(&numbers, at);
        list->language_id = language_id;
        status = read_list(&library, index_offset(&numbers, at), seen, list);
    }
    free(seen);
    return status;
}

static void free_alarm_text(s7commplus_alarm_text *text) {
    free(text->info_text);
    free(text->alarm_text);
    for (size_t at = 0; at < 9; at++) free(text->additional_texts[at]);
}

void s7commplus_configured_alarms_free(s7commplus_configured_alarm *alarms, size_t count) {
    for (size_t at = 0; at < count; at++) free_alarm_text(&alarms[at].texts);
    free(alarms);
}

/* The texts of one alarm; a kind it does not have is "". */
static s7commplus_status read_alarm_kinds(text_library *library, uint32_t offset, s7commplus_alarm_text *texts) {
    char **fields[11] = {&texts->info_text, &texts->alarm_text};
    for (size_t at = 0; at < 9; at++) fields[2 + at] = &texts->additional_texts[at];
    text_index kinds;
    S7CP_TRY(open_index(library, 2, offset, 1, &kinds));
    for (size_t at = 0; at < kinds.count; at++) {
        uint32_t kind = index_key(&kinds, at);
        /* 255 is no text but a number of unknown meaning */
        if (kind < 11) S7CP_TRY(library_text(library, index_offset(&kinds, at), fields[kind]));
    }
    for (size_t at = 0; at < 11; at++) {
        if (*fields[at] == NULL && (*fields[at] = copy_text("")) == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    }
    return S7COMMPLUS_OK;
}

typedef struct alarm_place {
    uint64_t id;
    size_t at;
} alarm_place;

static int by_alarm(const void *a, const void *b) {
    const alarm_place *x = a, *y = b;
    if (x->id != y->id) return x->id < y->id ? -1 : 1;
    return x->at < y->at ? -1 : x->at > y->at;
}

/* Of an alarm listed twice the last texts count, in the place of the first. */
static s7commplus_status drop_repeated_alarms(s7commplus_configured_alarm *alarms, size_t *count) {
    if (*count == 0) return S7COMMPLUS_OK;
    alarm_place *places = malloc(*count * sizeof *places);
    uint8_t *dropped = calloc(*count, 1);
    if (places == NULL || dropped == NULL) {
        free(places);
        free(dropped);
        return S7COMMPLUS_ERR_NO_MEMORY;
    }
    for (size_t at = 0; at < *count; at++) places[at].id = alarms[at].cpu_alarm_id, places[at].at = at;
    qsort(places, *count, sizeof *places, by_alarm);
    for (size_t at = 0, first = 0; at < *count; at++) {
        if (places[at].id != places[first].id) first = at;
        if (at == first) continue;
        s7commplus_alarm_text texts = alarms[places[first].at].texts;
        alarms[places[first].at].texts = alarms[places[at].at].texts;
        alarms[places[at].at].texts = texts;
        dropped[places[at].at] = 1;
    }
    size_t kept = 0;
    for (size_t at = 0; at < *count; at++) {
        if (dropped[at]) free_alarm_text(&alarms[at].texts);
        else alarms[kept++] = alarms[at];
    }
    *count = kept;
    free(places);
    free(dropped);
    return S7COMMPLUS_OK;
}

static s7commplus_status read_alarms(text_library *library, uint32_t language_id, s7commplus_configured_alarm **alarms,
                                     size_t *count) {
    text_index blocks, of_block;
    S7CP_TRY(open_index(library, 0, TEXT_TABLE_HEADER_SIZE, 4, &blocks));
    for (size_t block = 0; block < blocks.count; block++) {
        S7CP_TRY(open_index(library, 1, index_offset(&blocks, block), 2, &of_block));
        for (size_t at = 0; at < of_block.count; at++) {
            s7commplus_configured_alarm *alarm = append_element((void **)alarms, count, sizeof **alarms);
            if (alarm == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
            alarm->cpu_alarm_id = (uint64_t)index_key(&blocks, block) << 32 | (uint64_t)index_key(&of_block, at) << 16;
            alarm->texts.language_id = language_id;
            S7CP_TRY(read_alarm_kinds(library, index_offset(&of_block, at), &alarm->texts));
        }
    }
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_parse_alarm_texts(const s7cp_tree *tree, uint32_t language_id,
                                         s7commplus_configured_alarm **alarms, size_t *count) {
    *alarms = NULL;
    *count = 0;
    text_library library;
    S7CP_TRY(open_library(tree, S7CP_ID_ALARM_TEXTS_BASE + language_id, 3, &library));
    s7commplus_status status = read_alarms(&library, language_id, alarms, count);
    if (status == S7COMMPLUS_OK) status = drop_repeated_alarms(*alarms, count);
    if (status != S7COMMPLUS_OK) {
        s7commplus_configured_alarms_free(*alarms, *count);
        *alarms = NULL;
        *count = 0;
    }
    return status;
}

/* --- Languages and the names of text lists --- */

static int add_language(uint32_t **languages, size_t *count, uint64_t language) {
    if (language == 0 || language > UINT32_MAX) return 1;
    for (size_t at = 0; at < *count; at++) {
        if ((*languages)[at] == language) return 1;
    }
    uint32_t *added = append_element((void **)languages, count, sizeof **languages);
    if (added == NULL) return 0;
    *added = (uint32_t)language;
    return 1;
}

s7commplus_status s7cp_parse_languages(const s7cp_tree *tree, uint32_t **languages, size_t *count) {
    *languages = NULL;
    *count = 0;
    size_t container = s7cp_find_object(tree, S7CP_ID_TEXT_CONTAINER);
    if (container == tree->count) return S7COMMPLUS_ERR_MALFORMED;
    const s7cp_value *value = s7cp_object_value(tree, container, S7CP_ID_TEXT_CONTAINER_LANGUAGES);
    int ok = 1, negative;
    uint64_t language;
    if (value != NULL && value->kind == S7CP_VALUE_ARRAY) {
        s7cp_value_iter iter;
        uint32_t key;
        s7cp_value element = {0};
        element.kind = S7CP_VALUE_SCALAR;
        s7cp_value_iter_init(&iter, value);
        while (ok && s7cp_value_iter_next(&iter, &key, &element.scalar)) {
            if (s7cp_value_int(&element, &negative, &language) && !negative) ok = add_language(languages, count, language);
        }
    } else if (value != NULL && s7cp_value_int(value, &negative, &language) && !negative) {
        ok = add_language(languages, count, language);
    }
    size_t end = object_end(tree, container);
    for (size_t at = container + 1; ok && at < end; at++) {
        const s7cp_item *item = &tree->items[at];
        if (is_object(item) && item->depth == tree->items[container].depth + 1 &&
            (item->id & 0xffff0000u) == ID_LANGUAGE_TEXTS_BASE) {
            ok = add_language(languages, count, item->id & 0xffffu);
        }
    }
    if (ok) return S7COMMPLUS_OK;
    free(*languages);
    *languages = NULL;
    *count = 0;
    return S7COMMPLUS_ERR_NO_MEMORY;
}

s7commplus_status s7commplus_text_lists_set_name(s7commplus_text_lists *lists, const char *name, uint16_t number) {
    if (lists == NULL || name == NULL) return S7COMMPLUS_ERR_ARGUMENT;
    for (size_t at = 0; at < lists->name_count; at++) {
        if (strcmp(lists->names[at].name, name) == 0) {
            lists->names[at].number = number;
            return S7COMMPLUS_OK;
        }
    }
    char *copy = copy_text(name);
    if (copy == NULL || !make_room((void **)&lists->names, lists->name_count, sizeof *lists->names)) {
        free(copy);
        return S7COMMPLUS_ERR_NO_MEMORY;
    }
    lists->names[lists->name_count].name = copy;
    lists->names[lists->name_count++].number = number;
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_add_prodiag_names(s7commplus_text_lists *lists) {
    /* Source of the numbers: dotnetprojects/S7CommPlusDriver, S7CommPlusTextLists.cs. */
    S7CP_TRY(s7commplus_text_lists_set_name(lists, "SYSTEM_Global_ProDiag_SupervisionCategories", 0x8200));
    S7CP_TRY(s7commplus_text_lists_set_name(lists, "SYSTEM_Global_ProDiag_SupervisionSubCategories1", 0x8201));
    S7CP_TRY(s7commplus_text_lists_set_name(lists, "SYSTEM_Global_ProDiag_SupervisionSubCategories2", 0x8202));
    return s7commplus_text_lists_set_name(lists, "SYSTEM_Global_ProDiag_SupervisionTypes", 0x8203);
}

s7commplus_status s7cp_parse_text_list_names(const s7cp_tree *tree, s7commplus_text_lists *lists) {
    size_t object = s7cp_find_object(tree, S7CP_ID_SYSTEM_DIAGNOSTICS);
    if (object == tree->count) return S7COMMPLUS_ERR_MALFORMED;
    const s7commplus_pvalue *blob = object_blob(tree, object, S7CP_ID_TEXT_LIST_NAMES);
    if (blob == NULL || blob->size == 0) return S7COMMPLUS_OK;
    if (blob->size < 4 || s7cp_get_u32(blob->data) > (blob->size - 4) / 4) return S7COMMPLUS_ERR_MALFORMED;
    size_t count = s7cp_get_u32(blob->data);
    const uint8_t *entries = blob->data + 4, *names = entries + 4 * count;
    size_t names_size = blob->size - 4 - 4 * count;
    for (size_t at = 0; at < count; at++, entries += 4) {
        size_t offset = s7cp_get_u16(entries + 2);
        const uint8_t *end = offset < names_size ? memchr(names + offset, 0, names_size - offset) : NULL;
        if (end == NULL) return S7COMMPLUS_ERR_MALFORMED;
        char *name = utf8_text(names + offset, (size_t)(end - names) - offset);
        if (name == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
        s7commplus_status status = s7commplus_text_lists_set_name(lists, name, s7cp_get_u16(entries));
        free(name);
        S7CP_TRY(status);
    }
    return S7COMMPLUS_OK;
}

const char *s7commplus_text_lists_find(const s7commplus_text_lists *lists, uint16_t number, uint16_t value,
                                       uint32_t language_id) {
    const uint32_t languages[2] = {language_id, 0};
    for (size_t try_at = 0; try_at < 2; try_at++) {
        for (size_t at = 0; at < lists->list_count; at++) {
            const s7commplus_text_list *list = &lists->lists[at];
            if (list->number != number || list->language_id != languages[try_at]) continue;
            for (size_t entry = 0; entry < list->entry_count; entry++) {
                if (list->entries[entry].value == value) return list->entries[entry].text;
            }
            break;
        }
    }
    return NULL;
}

const char *s7commplus_text_lists_find_named(const s7commplus_text_lists *lists, const char *name, uint16_t value,
                                             uint32_t language_id) {
    for (size_t at = 0; at < lists->name_count; at++) {
        if (strcmp(lists->names[at].name, name) == 0) {
            return s7commplus_text_lists_find(lists, lists->names[at].number, value, language_id);
        }
    }
    return NULL;
}

void s7commplus_text_lists_clear(s7commplus_text_lists *lists) {
    if (lists == NULL) return;
    for (size_t at = 0; at < lists->list_count; at++) {
        for (size_t entry = 0; entry < lists->lists[at].entry_count; entry++) free(lists->lists[at].entries[entry].text);
        free(lists->lists[at].entries);
    }
    for (size_t at = 0; at < lists->name_count; at++) free(lists->names[at].name);
    free(lists->lists);
    free(lists->names);
    free(lists->languages);
    memset(lists, 0, sizeof *lists);
}

/* --- Alarm classes --- */

static void free_localized(s7commplus_localized_text *texts, size_t count) {
    for (size_t at = 0; at < count; at++) free(texts[at].text);
    free(texts);
}

static void free_class(s7commplus_alarm_class *item) {
    free(item->name);
    free_localized(item->display_names, item->display_name_count);
    free_localized(item->short_names, item->short_name_count);
}

void s7commplus_alarm_classes_free(s7commplus_alarm_class *classes, size_t count) {
    for (size_t at = 0; at < count; at++) free_class(&classes[at]);
    free(classes);
}

static int set_localized(s7commplus_localized_text **texts, size_t *count, uint32_t language_id, const char *text) {
    char *copy = copy_text(text);
    if (copy == NULL) return 0;
    for (size_t at = 0; at < *count; at++) {
        if ((*texts)[at].language_id == language_id) {
            free((*texts)[at].text);
            (*texts)[at].text = copy;
            return 1;
        }
    }
    s7commplus_localized_text *added = append_element((void **)texts, count, sizeof **texts);
    if (added == NULL) {
        free(copy);
        return 0;
    }
    added->language_id = language_id;
    added->text = copy;
    return 1;
}

static s7commplus_status read_localized(const s7cp_xml_node *element, const char *tag, s7commplus_localized_text **texts,
                                        size_t *count) {
    for (size_t at = 0; at < element->child_count; at++) {
        const s7cp_xml_node *child = &element->children[at];
        if (!s7cp_xml_is(child, tag)) continue;
        const char *lcid = s7cp_xml_attr_value(child, "LCID");
        int64_t language;
        if (!parse_decimal(lcid != NULL ? lcid : "0", &language) || language < 0 || language > (int64_t)UINT32_MAX) {
            return S7COMMPLUS_ERR_MALFORMED;
        }
        if (!set_localized(texts, count, (uint32_t)language, child->text != NULL ? child->text : "")) {
            return S7COMMPLUS_ERR_NO_MEMORY;
        }
    }
    return S7COMMPLUS_OK;
}

static s7commplus_status read_class(const s7cp_xml_node *element, s7commplus_alarm_class *item) {
    const char *name = s7cp_xml_attr_value(element, "Name"), *priority = s7cp_xml_attr_value(element, "Prio"),
               *acknowledge = s7cp_xml_attr_value(element, "Ack");
    memset(item, 0, sizeof *item);
    if (!parse_decimal(s7cp_xml_attr_value(element, "Id"), &item->id)) return S7COMMPLUS_ERR_MALFORMED;
    if (priority != NULL) {
        item->priority.has_value = 1;
        if (!parse_decimal(priority, &item->priority.value)) return S7COMMPLUS_ERR_MALFORMED;
    }
    if (acknowledge != NULL) {
        static const char TRUE_TEXT[] = "true";
        size_t at = 0;
        while (TRUE_TEXT[at] != '\0' && (acknowledge[at] | 0x20) == TRUE_TEXT[at]) at++;
        item->acknowledge.has_value = 1;
        item->acknowledge.value = (at == 4 && acknowledge[4] == '\0') || strcmp(acknowledge, "1") == 0;
    }
    if ((item->name = copy_text(name != NULL ? name : "")) == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    S7CP_TRY(read_localized(element, "DisplayName", &item->display_names, &item->display_name_count));
    return read_localized(element, "ShortName", &item->short_names, &item->short_name_count);
}

/* `mine` followed by what `old` has in other languages, in the order of `old` first. Takes
 * both lists. */
static int merge_localized(s7commplus_localized_text **mine, size_t *count, s7commplus_localized_text *old, size_t old_count) {
    int ok = 1;
    for (size_t at = 0; at < *count && ok; at++) ok = set_localized(&old, &old_count, (*mine)[at].language_id, (*mine)[at].text);
    free_localized(*mine, *count);
    *mine = old;
    *count = old_count;
    return ok;
}

/* Keep the classes sorted by id. Of a class listed twice the last one counts, with the names
 * of both. Takes `item`. */
static s7commplus_status add_class(s7commplus_alarm_class **classes, size_t *count, s7commplus_alarm_class *item) {
    size_t at = 0;
    while (at < *count && (*classes)[at].id < item->id) at++;
    if (at < *count && (*classes)[at].id == item->id) {
        s7commplus_alarm_class *old = &(*classes)[at];
        int ok = merge_localized(&item->display_names, &item->display_name_count, old->display_names, old->display_name_count);
        ok = merge_localized(&item->short_names, &item->short_name_count, old->short_names, old->short_name_count) && ok;
        free(old->name);
        *old = *item;
        return ok ? S7COMMPLUS_OK : S7COMMPLUS_ERR_NO_MEMORY;
    }
    if (!make_room((void **)classes, *count, sizeof **classes)) {
        free_class(item);
        return S7COMMPLUS_ERR_NO_MEMORY;
    }
    memmove(*classes + at + 1, *classes + at, (*count - at) * sizeof **classes);
    (*classes)[at] = *item;
    (*count)++;
    return S7COMMPLUS_OK;
}

/* The classes every TIA project has; a PLC lists only those its blocks use. */
static s7commplus_status add_standard_classes(s7commplus_alarm_class **classes, size_t *count) {
    static const struct {
        int64_t id;
        const char *name;
        int acknowledge;
    } STANDARD[] = {{33, "Acknowledgement", 1}, {34, "No Acknowledgement", 0}};
    for (size_t at = 0; at < 2; at++) {
        s7commplus_alarm_class item;
        memset(&item, 0, sizeof item);
        item.id = STANDARD[at].id;
        item.priority.has_value = item.acknowledge.has_value = 1;
        item.acknowledge.value = STANDARD[at].acknowledge;
        if ((item.name = copy_text(STANDARD[at].name)) == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
        S7CP_TRY(add_class(classes, count, &item));
    }
    return S7COMMPLUS_OK;
}

static int contains(const uint8_t *data, size_t size, const char *text) {
    size_t length = strlen(text);
    for (size_t at = 0; at + length <= size; at++) {
        if (data[at] == (uint8_t)text[0] && memcmp(data + at, text, length) == 0) return 1;
    }
    return 0;
}

static s7commplus_status read_class_list(const keyed_blob *document, s7commplus_alarm_class **classes, size_t *count) {
    if (!contains(document->data, document->size, "<AlarmClassList")) return S7COMMPLUS_OK;
    s7cp_xml_node *root;
    if (!s7cp_utf8_valid(document->data, document->size)) return S7COMMPLUS_ERR_MALFORMED;
    S7CP_TRY(s7cp_xml_parse((const char *)document->data, document->size, &root));
    s7commplus_status status = S7COMMPLUS_OK;
    for (size_t at = 0; at < root->child_count && status == S7COMMPLUS_OK; at++) {
        if (!s7cp_xml_is(&root->children[at], "AlarmClass")) continue;
        s7commplus_alarm_class item;
        status = read_class(&root->children[at], &item);
        if (status == S7COMMPLUS_OK) status = add_class(classes, count, &item);
        else free_class(&item);
    }
    s7cp_xml_free(root);
    return status;
}

s7commplus_status s7cp_parse_alarm_classes(const s7cp_tree *tree, s7commplus_alarm_class **classes, size_t *count) {
    *classes = NULL;
    *count = 0;
    size_t program = s7cp_find_object(tree, S7CP_ID_PLC_PROGRAM_RID);
    if (program == tree->count) return S7COMMPLUS_ERR_MALFORMED;
    s7commplus_status status = add_standard_classes(classes, count);
    size_t end = object_end(tree, program);
    for (size_t at = program; at < end && status == S7COMMPLUS_OK; at++) {
        if (!is_object(&tree->items[at])) continue;
        keyed_blob *documents;
        size_t document_count;
        if (!sparse_blobs(s7cp_object_value(tree, at, S7CP_ID_BLOCK_ALARM_DESCRIPTION), &documents, &document_count)) {
            status = S7COMMPLUS_ERR_NO_MEMORY;
            break;
        }
        for (size_t document = 0; document < document_count && status == S7COMMPLUS_OK; document++) {
            status = read_class_list(&documents[document], classes, count);
        }
        free(documents);
    }
    if (status != S7COMMPLUS_OK) {
        s7commplus_alarm_classes_free(*classes, *count);
        *classes = NULL;
        *count = 0;
    }
    return status;
}

s7commplus_status s7commplus_decode_alarm_hmi_info(const uint8_t *data, size_t size, s7commplus_alarm_hmi_info *info) {
    if (info == NULL) return S7COMMPLUS_ERR_ARGUMENT;
    memset(info, 0, sizeof *info);
    if (data == NULL || size < 9 || s7cp_get_u16(data) < 256) return S7COMMPLUS_ERR_MALFORMED;
    int has_class = s7cp_get_u16(data) >= 258;
    if (has_class && size < 17) return S7COMMPLUS_ERR_MALFORMED;
    info->syntax_id = s7cp_get_u16(data);
    info->version = s7cp_get_u16(data + 2);
    info->client_alarm_id = s7cp_get_u32(data + 4);
    info->priority = data[8];
    if (has_class) {
        info->has_class = 1;
        info->alarm_class = s7cp_get_u16(data + 12);
        info->producer = data[14];
        info->group_id = data[15];
        info->flags = data[16];
    }
    return S7COMMPLUS_OK;
}

/* --- The program in its folders (s7commplus program_structure.py) --- */

#define MAX_STRUCTURE_DOCUMENT ((size_t)64 << 20)

/* A group of the project, whose path is its parent's and its name. */
typedef struct group_path {
    const char *name;
    const struct group_path *parent;
    const s7cp_xml_node *group; /* while it is pending */
} group_path;

/* The folder of an online id: a block's RID or the name of a tag table. */
typedef struct online_id {
    char *id;
    const group_path *folder;
    size_t order;
} online_id;

typedef struct folder_index {
    group_path **paths; /* owned */
    size_t path_count;
    online_id *ids; /* sorted before use */
    size_t id_count;
} folder_index;

static void free_folder_index(folder_index *index) {
    for (size_t at = 0; at < index->path_count; at++) free(index->paths[at]);
    for (size_t at = 0; at < index->id_count; at++) free(index->ids[at].id);
    free(index->paths);
    free(index->ids);
}

static const char *attribute(const s7cp_xml_node *node, const char *name) {
    const char *value = s7cp_xml_attr_value(node, name);
    return value != NULL ? value : "";
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    c = (char)(c | 0x20);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* Undo the _xHHHH_ escapes of an XML name. */
static char *unescape_name(const char *text) {
    s7cp_buf out;
    s7cp_buf_init(&out);
    while (*text != '\0') {
        if (text[0] == '_' && text[1] == 'x') {
            unsigned code = 0;
            int digits = 0;
            for (; digits < 4 && hex_digit(text[2 + digits]) >= 0; digits++) code = code << 4 | (unsigned)hex_digit(text[2 + digits]);
            if (digits == 4 && text[6] == '_') {
                const uint8_t unit[2] = {(uint8_t)(code >> 8), (uint8_t)code};
                s7cp_utf8_from_utf16be(&out, unit, 2);
                text += 7;
                continue;
            }
        }
        s7cp_buf_u8(&out, (uint8_t)*text++);
    }
    s7cp_buf_u8(&out, 0);
    if (!out.failed) return (char *)out.data;
    s7cp_buf_free(&out);
    return NULL;
}

static group_path *add_path(folder_index *index, const char *name, const group_path *parent, const s7cp_xml_node *group) {
    if (!make_room((void **)&index->paths, index->path_count, sizeof *index->paths)) return NULL;
    group_path *path = malloc(sizeof *path);
    if (path == NULL) return NULL;
    path->name = name;
    path->parent = parent;
    path->group = group;
    index->paths[index->path_count++] = path;
    return path;
}

/* The groups directly in `node` become pending. */
static int add_groups(folder_index *index, const s7cp_xml_node *node, const group_path *parent, group_path ***pending,
                      size_t *pending_count) {
    for (size_t at = 0; at < node->child_count; at++) {
        const s7cp_xml_node *child = &node->children[at];
        if (!s7cp_xml_is(child, "Group")) continue;
        group_path *path = add_path(index, attribute(child, "Name"), parent, child);
        if (path == NULL || !make_room((void **)pending, *pending_count, sizeof **pending)) return 0;
        (*pending)[(*pending_count)++] = path;
    }
    return 1;
}

/* The folders of one unit. Of an id listed twice the last counts, in the order s7commplus
 * reads them: of the folders side by side the last one first. */
static int index_unit(folder_index *index, const s7cp_xml_node *unit) {
    const group_path *top = NULL;
    if (*attribute(unit, "Name") != '\0' && (top = add_path(index, attribute(unit, "Name"), NULL, NULL)) == NULL) return 0;
    group_path **pending = NULL;
    size_t pending_count = 0;
    int ok = 1;
    for (size_t at = 0; at < unit->child_count && ok; at++) ok = add_groups(index, &unit->children[at], top, &pending, &pending_count);
    while (ok && pending_count > 0) {
        const group_path *path = pending[--pending_count];
        for (size_t at = 0; at < path->group->child_count && ok; at++) {
            const s7cp_xml_node *child = &path->group->children[at];
            if (!s7cp_xml_is(child, "OnlineId")) continue;
            online_id *id = append_element((void **)&index->ids, &index->id_count, sizeof *index->ids);
            ok = id != NULL && (id->id = unescape_name(child->text != NULL ? child->text : "")) != NULL;
            if (ok) id->folder = path, id->order = index->id_count;
        }
        ok = ok && add_groups(index, path->group, path, &pending, &pending_count);
    }
    free(pending);
    return ok;
}

static int by_online_id(const void *a, const void *b) {
    const online_id *x = a, *y = b;
    int order = strcmp(x->id, y->id);
    return order != 0 ? order : x->order < y->order ? -1 : x->order > y->order;
}

static int index_folders(folder_index *index, const s7cp_xml_node *target) {
    for (size_t at = 0; at < target->child_count; at++) {
        const s7cp_xml_node *structure = &target->children[at];
        if (!s7cp_xml_is(structure, "GroupStructureV2")) continue;
        for (size_t unit = 0; unit < structure->child_count; unit++) {
            if (s7cp_xml_is(&structure->children[unit], "Unit") && !index_unit(index, &structure->children[unit])) return 0;
        }
    }
    if (index->id_count > 0) qsort(index->ids, index->id_count, sizeof *index->ids, by_online_id);
    return 1;
}

static int copy_folder(const folder_index *index, const char *id, s7commplus_folder *out) {
    size_t low = 0, high = index->id_count; /* the end of the ids up to `id` */
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (strcmp(index->ids[middle].id, id) <= 0) low = middle + 1;
        else high = middle;
    }
    if (low == 0 || strcmp(index->ids[low - 1].id, id) != 0) return 1;
    size_t count = 0;
    for (const group_path *at = index->ids[low - 1].folder; at != NULL; at = at->parent) count++;
    if ((out->names = calloc(count, sizeof *out->names)) == NULL) return 0;
    out->count = count;
    for (const group_path *at = index->ids[low - 1].folder; at != NULL; at = at->parent) {
        if ((out->names[--count] = copy_text(at->name)) == NULL) return 0;
    }
    return 1;
}

static void free_folder(s7commplus_folder *folder) {
    for (size_t at = 0; at < folder->count; at++) free(folder->names[at]);
    free(folder->names);
}

void s7commplus_program_structure_clear(s7commplus_program_structure *structure) {
    if (structure == NULL) return;
    for (size_t at = 0; at < structure->block_count; at++) {
        s7commplus_structure_block *block = &structure->blocks[at];
        free(block->name);
        free(block->block_type);
        free(block->subtype);
        free(block->language);
        free(block->modified);
        free_folder(&block->folder);
    }
    for (size_t at = 0; at < structure->tag_table_count; at++) {
        free(structure->tag_tables[at].name);
        free(structure->tag_tables[at].modified);
        free_folder(&structure->tag_tables[at].folder);
    }
    free(structure->blocks);
    free(structure->tag_tables);
    free(structure->xml);
    memset(structure, 0, sizeof *structure);
}

static uint32_t adler32(const uint8_t *data, size_t size) {
    uint32_t a = 1, b = 0;
    for (size_t at = 0; at < size; at++) {
        a = (a + data[at]) % 65521u;
        b = (b + a) % 65521u;
    }
    return b << 16 | a;
}

/* Decompress a zlib stream without a preset dictionary that may end before its last block, as
 * a PLC sends the program structure. */
static s7commplus_status inflate_open_ended(const uint8_t *data, size_t size, s7cp_buf *out) {
    if (size < 2) return S7COMMPLUS_OK;
    if ((data[0] & 0x0f) != 8 || data[0] >> 4 > 7 || s7cp_get_u16(data) % 31 != 0 || (data[1] & 0x20) != 0) {
        return S7COMMPLUS_ERR_MALFORMED;
    }
    size_t used = 0;
    s7cp_inflate_result result = s7cp_inflate(data + 2, size - 2, NULL, 0, MAX_STRUCTURE_DOCUMENT, out, &used);
    if (result == S7CP_INFLATE_NO_MEMORY || out->failed) return S7COMMPLUS_ERR_NO_MEMORY;
    if (result == S7CP_INFLATE_TRUNCATED) return S7COMMPLUS_OK;
    if (result != S7CP_INFLATE_DONE) return S7COMMPLUS_ERR_MALFORMED;
    if (size - 2 - used >= 4 && s7cp_get_u32(data + 2 + used) != adler32(out->data, out->size)) return S7COMMPLUS_ERR_MALFORMED;
    return S7COMMPLUS_OK;
}

static const s7cp_xml_node *direct_child(const s7cp_xml_node *node, const char *name) {
    for (size_t at = 0; at < node->child_count; at++) {
        if (s7cp_xml_is(&node->children[at], name)) return &node->children[at];
    }
    return NULL;
}

static s7commplus_status add_structure_block(s7commplus_program_structure *structure, const s7cp_xml_node *entity,
                                             const s7cp_xml_node *header, const folder_index *index) {
    s7commplus_structure_block *block =
        append_element((void **)&structure->blocks, &structure->block_count, sizeof *structure->blocks);
    if (block == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    int64_t rid;
    if (!parse_decimal(attribute(entity, "Rid"), &rid) || rid < 0 || rid > (int64_t)UINT32_MAX ||
        !parse_decimal(attribute(header, "Number"), &block->number)) {
        return S7COMMPLUS_ERR_MALFORMED;
    }
    block->rid = (uint32_t)rid;
    if ((block->name = copy_text(attribute(header, "Name"))) == NULL ||
        (block->block_type = copy_text(attribute(header, "Type"))) == NULL ||
        (block->subtype = copy_text(attribute(header, "SubType"))) == NULL ||
        (block->language = copy_text(attribute(header, "ProgrammingLanguage"))) == NULL ||
        (block->modified = copy_text(attribute(header, "LastModified"))) == NULL ||
        !copy_folder(index, attribute(entity, "Rid"), &block->folder)) {
        return S7COMMPLUS_ERR_NO_MEMORY;
    }
    return S7COMMPLUS_OK;
}

/* The tag tables anywhere in `node`, in document order. */
static s7commplus_status add_tag_tables(s7commplus_program_structure *structure, const s7cp_xml_node *node,
                                        const folder_index *index) {
    if (s7cp_xml_is(node, "TagTable")) {
        s7commplus_structure_tag_table *table =
            append_element((void **)&structure->tag_tables, &structure->tag_table_count, sizeof *structure->tag_tables);
        if (table == NULL || (table->name = copy_text(attribute(node, "Name"))) == NULL ||
            (table->modified = copy_text(attribute(node, "LoadRelevantModifiedTime"))) == NULL ||
            !copy_folder(index, table->name, &table->folder)) {
            return S7COMMPLUS_ERR_NO_MEMORY;
        }
    }
    for (size_t at = 0; at < node->child_count; at++) S7CP_TRY(add_tag_tables(structure, &node->children[at], index));
    return S7COMMPLUS_OK;
}

static s7commplus_status read_structure(const s7cp_xml_node *root, s7commplus_program_structure *structure,
                                        folder_index *index) {
    const s7cp_xml_node *target = NULL;
    for (size_t at = 0; at < root->child_count && target == NULL; at++) {
        const s7cp_xml_node *entity = &root->children[at];
        if (s7cp_xml_is(entity, "Entity") && strcmp(attribute(entity, "Id"), "Target") == 0) target = entity;
    }
    if (target != NULL && !index_folders(index, target)) return S7COMMPLUS_ERR_NO_MEMORY;
    for (size_t at = 0; at < root->child_count; at++) {
        const s7cp_xml_node *entity = &root->children[at];
        if (!s7cp_xml_is(entity, "Entity") || strcmp(attribute(entity, "Id"), "Block") != 0) continue;
        const s7cp_xml_node *header = direct_child(entity, "Header");
        if (header != NULL) S7CP_TRY(add_structure_block(structure, entity, header, index));
    }
    return target != NULL ? add_tag_tables(structure, target, index) : S7COMMPLUS_OK;
}

s7commplus_status s7cp_parse_program_structure(const s7cp_tree *tree, s7commplus_program_structure *structure) {
    memset(structure, 0, sizeof *structure);
    size_t object = s7cp_find_object(tree, S7CP_ID_ES_INFO);
    const s7commplus_pvalue *blob =
        object != tree->count ? object_blob(tree, object, S7CP_ID_CONSTANTS_GLOBAL_SYMBOLICS) : NULL;
    if (blob == NULL) return S7COMMPLUS_ERR_MALFORMED;
    s7cp_buf document, text;
    s7cp_buf_init(&document);
    s7cp_buf_init(&text);
    s7cp_xml_node *root = NULL;
    folder_index index = {0};
    s7commplus_status status = inflate_open_ended(blob->data, blob->size, &document);
    if (status == S7COMMPLUS_OK) {
        s7cp_utf8_lossy(&text, document.data, document.size);
        s7cp_buf_u8(&text, 0);
        if (text.failed) status = S7COMMPLUS_ERR_NO_MEMORY;
    }
    if (status == S7COMMPLUS_OK) status = s7cp_xml_parse((const char *)text.data, text.size - 1, &root);
    if (status == S7COMMPLUS_OK) status = read_structure(root, structure, &index);
    if (status == S7COMMPLUS_OK) {
        structure->xml = (char *)text.data;
        s7cp_buf_init(&text);
    } else {
        s7commplus_program_structure_clear(structure);
    }
    free_folder_index(&index);
    s7cp_xml_free(root);
    s7cp_buf_free(&document);
    s7cp_buf_free(&text);
    return status;
}

/* --- The CPU's variables (s7commplus cpu_usage.py and cpu_limits.py) --- */

#define ID_OBJECT_ROOT 201u
#define ID_SYSTEM_LIMITS 1037u
#define ID_FREE_ITEMS 1081u

/* In the order TIA Portal asks for them: the monitoring, minimum, longest, shortest and current
 * cycle time of theCPUexecUnit, and the memories of theCPUcommon and the card reader. */
const uint32_t s7cp_cycle_time_variables[S7CP_CYCLE_TIME_VARIABLES] = {2171, 2172, 2173, 2174, 2175};
const uint32_t s7cp_memory_variables[S7CP_MEMORY_VARIABLES] = {2343, 2344, 2416, 2417, 2418, 2419, 4554, 4555, 4556, 4557};
const uint32_t s7cp_memory_card_variables[S7CP_MEMORY_CARD_VARIABLES] = {2116, 2117};

/* The array and element of each field of s7commplus_communication_limits. */
static const uint32_t LIMIT_VARIABLES[S7CP_LIMIT_VARIABLES][2] = {
    {ID_SYSTEM_LIMITS, 1000}, {ID_SYSTEM_LIMITS, 1001}, {ID_SYSTEM_LIMITS, 0}, {ID_FREE_ITEMS, 0},
    {ID_SYSTEM_LIMITS, 1},    {ID_FREE_ITEMS, 1},       {ID_SYSTEM_LIMITS, 2}, {ID_FREE_ITEMS, 2}};

s7commplus_status s7cp_parse_cpu_variables(const uint8_t *payload, size_t size, size_t count, s7cp_cpu_value *values,
                                           uint64_t *return_value) {
    s7cp_reader reader = s7cp_reader_make(payload, size);
    int any = 0;
    memset(values, 0, count * sizeof *values);
    S7CP_TRY(s7cp_read_vlq_u64(&reader, return_value));
    for (;;) {
        uint32_t item;
        s7cp_value value;
        S7CP_TRY(s7cp_read_vlq_u32(&reader, &item));
        if (item == 0) break;
        if (item > count) return S7COMMPLUS_ERR_MALFORMED;
        S7CP_TRY(s7cp_decode_value(&reader, 0, &value));
        s7cp_cpu_value *out = &values[item - 1];
        if ((value.datatype != S7COMMPLUS_DT_UDINT && value.datatype != S7COMMPLUS_DT_DINT &&
             value.datatype != S7COMMPLUS_DT_ULINT && value.datatype != S7COMMPLUS_DT_TIMESPAN) ||
            !s7cp_value_int(&value, &out->negative, &out->magnitude)) {
            return S7COMMPLUS_ERR_MALFORMED;
        }
        out->known = any = 1;
    }
    return !any && *return_value != 0 ? S7COMMPLUS_ERR_PLC : S7COMMPLUS_OK;
}

static s7commplus_optional_i64 to_i64(const s7cp_cpu_value *value) {
    s7commplus_optional_i64 out = {0, 0};
    if (!value->known || value->magnitude > (uint64_t)INT64_MAX + (value->negative ? 1u : 0u)) return out;
    out.has_value = 1;
    out.value = value->negative ? -(int64_t)(value->magnitude - 1) - 1 : (int64_t)value->magnitude;
    return out;
}

void s7cp_cycle_time_of(const s7cp_cpu_value *values, s7commplus_cycle_time *out) {
    out->monitoring_ns = to_i64(&values[0]);
    out->minimum_ns = to_i64(&values[1]);
    out->longest_ns = to_i64(&values[2]);
    out->shortest_ns = to_i64(&values[3]);
    out->current_ns = to_i64(&values[4]);
}

static s7commplus_memory_area memory_area(const s7cp_cpu_value *values, size_t size, size_t used) {
    s7commplus_memory_area out = {0, 0, 0};
    s7commplus_optional_i64 total = to_i64(&values[size]), in_use = to_i64(&values[used]);
    /* An S7-1200 answers 0 for the size of a memory it does not have. */
    if (!total.has_value || !in_use.has_value || total.value == 0) return out;
    out.known = 1;
    out.total = total.value;
    out.used = in_use.value;
    return out;
}

void s7cp_memory_usage_of(const s7cp_cpu_value *values, const s7cp_cpu_value *card, s7commplus_memory_usage *out) {
    out->load = memory_area(values, 0, 1);
    out->work = memory_area(values, 4, 5);
    out->code = memory_area(values, 6, 9);
    out->data = memory_area(values, 7, 8);
    out->retain = memory_area(values, 2, 3);
    s7commplus_memory_area on_card = memory_area(card, 0, 1);
    if (on_card.known && out->code.known) out->load = on_card;
}

void s7cp_limits_of(const s7cp_cpu_value *values, s7commplus_communication_limits *out) {
    out->tags_per_read = to_i64(&values[0]);
    out->tags_per_write = to_i64(&values[1]);
    out->subscriptions = to_i64(&values[2]);
    out->subscriptions_free = to_i64(&values[3]);
    out->subscribed_tags = to_i64(&values[4]);
    out->subscribed_tags_free = to_i64(&values[5]);
    out->subscription_memory = to_i64(&values[6]);
    out->subscription_memory_free = to_i64(&values[7]);
}

void s7cp_encode_variables_read(s7cp_buf *out, uint32_t object, const uint32_t *variables, size_t count,
                                uint8_t protocol_version) {
    s7cp_buf_u32(out, object);
    s7cp_buf_vlq_u32(out, (uint32_t)count);
    s7cp_buf_vlq_u32(out, (uint32_t)count);
    for (size_t at = 0; at < count; at++) s7cp_buf_vlq_u32(out, variables[at]);
    s7cp_encode_object_qualifier(out, protocol_version);
    s7cp_buf_u32(out, 0);
}

void s7cp_encode_limits_read(s7cp_buf *out, uint8_t protocol_version) {
    s7cp_buf_u32(out, 0);
    s7cp_buf_vlq_u32(out, S7CP_LIMIT_VARIABLES);
    s7cp_buf_vlq_u32(out, 5 * S7CP_LIMIT_VARIABLES);
    for (size_t at = 0; at < S7CP_LIMIT_VARIABLES; at++) {
        s7cp_buf_vlq_u32(out, 0);
        s7cp_buf_vlq_u32(out, ID_OBJECT_ROOT);
        s7cp_buf_vlq_u32(out, 2);
        s7cp_buf_vlq_u32(out, LIMIT_VARIABLES[at][0]);
        s7cp_buf_vlq_u32(out, LIMIT_VARIABLES[at][1]);
    }
    s7cp_encode_object_qualifier(out, protocol_version);
    s7cp_buf_u32(out, 0);
}

/* --- Snapshots (s7commplus snapshot.py) --- */

s7commplus_status s7cp_parse_substreamed_value(const uint8_t *payload, size_t size, uint8_t datatype,
                                               s7commplus_pvalue *value, uint64_t *return_value) {
    s7cp_reader reader = s7cp_reader_make(payload, size);
    const uint8_t *head;
    S7CP_TRY(s7cp_read_vlq_u64(&reader, return_value));
    if (*return_value != 0) return S7COMMPLUS_ERR_PLC;
    S7CP_TRY(s7cp_read_bytes(&reader, 3, &head));
    if (head[0] != 0 || head[1] != 0 || head[2] != datatype) return S7COMMPLUS_ERR_MALFORMED;
    return s7cp_read_scalar_body(&reader, datatype, value);
}

static void put_path(s7cp_buf *out, uint32_t object, const uint32_t *path, size_t count) {
    s7cp_buf_u32(out, object);
    s7cp_buf_u8(out, 0x20);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, (uint32_t)count);
    for (size_t at = 0; at < count; at++) s7cp_buf_vlq_u32(out, path[at]);
    s7cp_encode_object_qualifier(out, S7CP_V2);
    s7cp_buf_u16(out, 1);
}

void s7cp_encode_get_substreamed_path(s7cp_buf *out, uint32_t object, const uint32_t *path, size_t count) {
    put_path(out, object, path, count);
    s7cp_buf_u32(out, 0);
}

void s7cp_encode_set_substreamed_path(s7cp_buf *out, uint32_t object, const uint32_t *path, size_t count,
                                      const uint8_t *value, size_t value_size) {
    put_path(out, object, path, count);
    s7cp_buf_append(out, value, value_size);
    s7cp_buf_u32(out, 0);
}

void s7commplus_snapshot_clear(s7commplus_snapshot *snapshot) {
    if (snapshot == NULL) return;
    free(snapshot->classic.data);
    free(snapshot->retain.data);
    free(snapshot->volatile_.data);
    memset(snapshot, 0, sizeof *snapshot);
}

/* --- Trace jobs and block watches (s7commplus trace.py, which has the sources) --- */

#define ID_TRACE_JOB_CLASS 8138u
#define ID_MEASUREMENT_CLASS 8143u
#define ID_WATCH_JOB_CLASS 2709u
#define ID_WATCH_REF_CLASS 2712u
#define ID_WATCH_REF_JOB 2697u
#define ID_JOB_ENABLED 2688u
#define ID_JOB_CONTINUING 2689u
#define ID_JOB_CREATED 2690u
#define ID_JOB_MODIFYING 2691u
#define ID_JOB_CREDIT 2692u
#define ID_JOB_REQUEST 2693u
#define ID_JOB_TRIGGER 2694u
#define ID_JOB_RESULT 2695u
#define ID_JOB_BUFFER_SIZE 7647u
#define ID_JOB_CLIENT_DATA 7648u
#define ID_JOB_INTERPRETATION 8140u
#define ID_JOB_SAMPLES 8142u
#define ID_MEASUREMENT_ACTIVATED 8145u
#define ID_MEASUREMENT_INTERPRETATION 8147u
#define ID_MEASUREMENT_SAMPLES 8148u
#define ID_MEASUREMENT_BUFFER_SIZE 8149u
#define ID_MEASUREMENT_SEQUENCE 8150u
#define ID_MEASUREMENT_REQUEST 8151u
#define ID_MEASUREMENT_RESULT 8152u
#define ID_MEASUREMENT_SAVED 8153u
#define ID_MEASUREMENT_TRIGGER 8154u
#define WATCH_RESULT_REFERENCE 9u
#define WATCH_CREDIT_REFERENCE 10u
#define WATCH_ENABLED_REFERENCE 11u

int s7commplus_trace_completed(const s7commplus_trace *trace) {
    const uint8_t *result = trace->result.data;
    return trace->result.size > 18 && result[0] == 0x0C && result[16] != 0 && result[17] != 0 && result[18] != 0;
}

void s7commplus_traces_free(s7commplus_trace *traces, size_t count) {
    for (size_t at = 0; at < count; at++) {
        free(traces[at].name);
        free(traces[at].request.data);
        free(traces[at].trigger.data);
        free(traces[at].interpretation.data);
        free(traces[at].client_data.data);
        free(traces[at].result.data);
        free(traces[at].samples.data);
    }
    free(traces);
}

static int read_trace(const s7cp_tree *tree, size_t at, s7commplus_trace *trace) {
    trace->object_id = tree->items[at].id;
    trace->enabled = object_bool(tree, at, ID_JOB_ENABLED);
    if (!trace->enabled.has_value) trace->enabled = object_bool(tree, at, S7CP_ID_JOB_ENABLED_CONFIGURED);
    trace->permanent = object_bool(tree, at, ID_JOB_CONTINUING);
    trace->created_ns = object_time(tree, at, ID_JOB_CREATED);
    trace->buffer_size = object_uint(tree, at, ID_JOB_BUFFER_SIZE);
    return (trace->name = object_text(tree, at, S7CP_ID_OBJECT_VARIABLE_TYPE_NAME)) != NULL &&
           copy_first_blob(tree, at, ID_JOB_REQUEST, &trace->request) &&
           copy_first_blob(tree, at, ID_JOB_TRIGGER, &trace->trigger) &&
           copy_first_blob(tree, at, ID_JOB_INTERPRETATION, &trace->interpretation) &&
           copy_first_blob(tree, at, ID_JOB_CLIENT_DATA, &trace->client_data) &&
           copy_first_blob(tree, at, ID_JOB_RESULT, &trace->result) &&
           copy_first_blob(tree, at, ID_JOB_SAMPLES, &trace->samples);
}

s7commplus_status s7cp_parse_traces(const s7cp_tree *tree, s7commplus_trace **traces, size_t *count) {
    *traces = NULL;
    *count = 0;
    size_t container = s7cp_find_object(tree, S7CP_ID_JOB_CONTAINER);
    if (container == tree->count) return S7COMMPLUS_ERR_MALFORMED;
    size_t end = object_end(tree, container);
    for (size_t at = container; at < end; at++) {
        /* The class of a trace job is said to differ by firmware. */
        if (!is_object(&tree->items[at]) || (tree->items[at].class_id != ID_TRACE_JOB_CLASS &&
                                             s7cp_object_attribute(tree, at, ID_JOB_INTERPRETATION) == NULL)) {
            continue;
        }
        s7commplus_trace *trace = append_element((void **)traces, count, sizeof **traces);
        if (trace == NULL || !read_trace(tree, at, trace)) {
            s7commplus_traces_free(*traces, *count);
            *traces = NULL;
            *count = 0;
            return S7COMMPLUS_ERR_NO_MEMORY;
        }
    }
    return S7COMMPLUS_OK;
}

void s7commplus_stored_traces_free(s7commplus_stored_trace *traces, size_t count) {
    for (size_t at = 0; at < count; at++) {
        free(traces[at].name);
        free(traces[at].request.data);
        free(traces[at].trigger.data);
        free(traces[at].interpretation.data);
        free(traces[at].result.data);
        free(traces[at].samples.data);
    }
    free(traces);
}

static int read_stored_trace(const s7cp_tree *tree, size_t at, s7commplus_stored_trace *trace) {
    trace->object_id = tree->items[at].id;
    trace->activated_ns = object_time(tree, at, ID_MEASUREMENT_ACTIVATED);
    trace->saved_ns = object_time(tree, at, ID_MEASUREMENT_SAVED);
    trace->sequence_number = object_uint(tree, at, ID_MEASUREMENT_SEQUENCE);
    trace->buffer_size = object_uint(tree, at, ID_MEASUREMENT_BUFFER_SIZE);
    return (trace->name = object_text(tree, at, S7CP_ID_OBJECT_VARIABLE_TYPE_NAME)) != NULL &&
           copy_first_blob(tree, at, ID_MEASUREMENT_REQUEST, &trace->request) &&
           copy_first_blob(tree, at, ID_MEASUREMENT_TRIGGER, &trace->trigger) &&
           copy_first_blob(tree, at, ID_MEASUREMENT_INTERPRETATION, &trace->interpretation) &&
           copy_first_blob(tree, at, ID_MEASUREMENT_RESULT, &trace->result) &&
           copy_first_blob(tree, at, ID_MEASUREMENT_SAMPLES, &trace->samples);
}

s7commplus_status s7cp_parse_stored_traces(const s7cp_tree *tree, s7commplus_stored_trace **traces, size_t *count) {
    *traces = NULL;
    *count = 0;
    size_t container = s7cp_find_object(tree, S7CP_ID_MEASUREMENTS);
    if (container == tree->count) return S7COMMPLUS_ERR_MALFORMED;
    size_t end = object_end(tree, container);
    for (size_t at = container; at < end; at++) {
        if (!is_object(&tree->items[at]) || tree->items[at].class_id != ID_MEASUREMENT_CLASS) continue;
        s7commplus_stored_trace *trace = append_element((void **)traces, count, sizeof **traces);
        if (trace == NULL || !read_stored_trace(tree, at, trace)) {
            s7commplus_stored_traces_free(*traces, *count);
            *traces = NULL;
            *count = 0;
            return S7COMMPLUS_ERR_NO_MEMORY;
        }
    }
    return S7COMMPLUS_OK;
}

static void put_attribute(s7cp_buf *out, uint32_t id, uint8_t datatype) {
    s7cp_buf_u8(out, S7CP_ELEMENT_ATTRIBUTE);
    s7cp_buf_vlq_u32(out, id);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, datatype);
}

/* An attribute of one byte: a Bool or a USInt. */
static void put_small(s7cp_buf *out, uint32_t id, uint8_t datatype, uint8_t value) {
    put_attribute(out, id, datatype);
    s7cp_buf_u8(out, value);
}

static void put_name(s7cp_buf *out, const char *prefix, const char *name) {
    size_t prefix_size = strlen(prefix), name_size = strlen(name);
    put_attribute(out, S7CP_ID_OBJECT_VARIABLE_TYPE_NAME, S7COMMPLUS_DT_WSTRING);
    s7cp_buf_vlq_u32(out, (uint32_t)(prefix_size + name_size));
    s7cp_buf_append(out, prefix, prefix_size);
    s7cp_buf_append(out, name, name_size);
}

static void put_blob(s7cp_buf *out, uint32_t id, const s7commplus_bytes *value) {
    put_attribute(out, id, S7COMMPLUS_DT_BLOB);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_vlq_u32(out, (uint32_t)value->size);
    s7cp_buf_append(out, value->data, value->size);
}

/* The start of a CreateObject payload of one object in `parent`; the IntegrityId goes before
 * its 0xA1. */
static void begin_object(s7cp_buf *out, uint32_t parent, uint32_t relation_id, uint32_t class_id, uint32_t class_flags) {
    s7cp_buf_u32(out, parent);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_u32(out, 0);
    s7cp_buf_u8(out, S7CP_ELEMENT_START_OF_OBJECT);
    s7cp_buf_u32(out, relation_id);
    s7cp_buf_vlq_u32(out, class_id);
    s7cp_buf_vlq_u32(out, class_flags);
    s7cp_buf_vlq_u32(out, 0);
}

static void finish_object(s7cp_buf *out) {
    s7cp_buf_u8(out, S7CP_ELEMENT_TERMINATING_OBJECT);
    s7cp_buf_u32(out, 0);
}

static int has_bytes(const s7commplus_bytes *bytes) {
    return bytes != NULL && bytes->data != NULL && bytes->size > 0 && bytes->size <= UINT32_MAX;
}

s7commplus_status s7cp_encode_trace_job(s7cp_buf *out, const s7commplus_trace_job *job) {
    if (job == NULL || job->name == NULL || !has_bytes(&job->request) || !has_bytes(&job->trigger) ||
        !has_bytes(&job->interpretation) || (job->has_client_data && job->client_data.size > UINT32_MAX)) {
        return S7COMMPLUS_ERR_ARGUMENT;
    }
    begin_object(out, S7CP_ID_JOB_CONTAINER, S7CP_ID_GET_NEW_RID_ON_SERVER, ID_TRACE_JOB_CLASS, 0x20);
    put_name(out, "", job->name);
    put_blob(out, ID_JOB_REQUEST, &job->request);
    put_blob(out, ID_JOB_TRIGGER, &job->trigger);
    put_attribute(out, ID_JOB_BUFFER_SIZE, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, job->buffer_size);
    put_blob(out, ID_JOB_INTERPRETATION, &job->interpretation);
    if (job->has_client_data) put_blob(out, ID_JOB_CLIENT_DATA, &job->client_data);
    /* a trace job is permanent unless told otherwise */
    if (job->temporary) put_small(out, ID_JOB_CONTINUING, S7COMMPLUS_DT_BOOL, 0);
    finish_object(out);
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_encode_watch_job(s7cp_buf *out, uint32_t session, const char *name,
                                        const s7commplus_bytes *request, const s7commplus_bytes *trigger) {
    if (name == NULL || !has_bytes(request) || !has_bytes(trigger)) return S7COMMPLUS_ERR_ARGUMENT;
    begin_object(out, session, S7CP_ID_GET_NEW_RID_ON_SERVER, ID_WATCH_JOB_CLASS, 0);
    put_name(out, "", name);
    put_blob(out, ID_JOB_REQUEST, request);
    put_blob(out, ID_JOB_TRIGGER, trigger);
    put_small(out, ID_JOB_MODIFYING, S7COMMPLUS_DT_BOOL, 0);
    finish_object(out);
    return S7COMMPLUS_OK;
}

/* The subscription to a block watch job with its reference object. */
void s7cp_encode_watch_subscription(s7cp_buf *out, uint32_t container, uint32_t session, uint32_t job, const char *name) {
    static const uint32_t REFERENCES[3][2] = {{WATCH_RESULT_REFERENCE, ID_JOB_RESULT},
                                              {WATCH_CREDIT_REFERENCE, ID_JOB_CREDIT},
                                              {WATCH_ENABLED_REFERENCE, ID_JOB_ENABLED}};
    begin_object(out, container, 0x7FFFC001u, 1001, 0);
    put_name(out, "Subscription_", name);
    put_small(out, 1082, S7COMMPLUS_DT_USINT, 1); /* FunctionClassId */
    put_attribute(out, 1002, S7COMMPLUS_DT_UINT); /* MissedSendings */
    s7cp_buf_u16(out, 0);
    put_small(out, 1003, S7COMMPLUS_DT_LINT, 0);  /* SubsystemError */
    put_small(out, 1040, S7COMMPLUS_DT_USINT, 1); /* RouteMode */
    put_small(out, 1041, S7COMMPLUS_DT_BOOL, 1);  /* Active */
    s7cp_buf_u8(out, S7CP_ELEMENT_ATTRIBUTE);
    s7cp_buf_vlq_u32(out, 1048); /* ReferenceList */
    s7cp_buf_u8(out, 0x20);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, 21);
    s7cp_buf_vlq_u32(out, 0x80010000u);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_vlq_u32(out, 3);
    for (size_t at = 0; at < 3; at++) {
        s7cp_buf_vlq_u32(out, 0x80120001u);
        s7cp_buf_vlq_u32(out, REFERENCES[at][0]);
        s7cp_buf_vlq_u32(out, session);
        s7cp_buf_vlq_u32(out, job);
        s7cp_buf_vlq_u32(out, 0);
        s7cp_buf_vlq_u32(out, REFERENCES[at][1]);
    }
    put_small(out, 1049, S7COMMPLUS_DT_UDINT, 0); /* CycleTime */
    put_small(out, 1051, S7COMMPLUS_DT_USINT, 0); /* Disabled */
    put_small(out, 1052, S7COMMPLUS_DT_USINT, 0); /* Count */
    put_attribute(out, 1053, S7COMMPLUS_DT_INT);  /* CreditLimit: none */
    s7cp_buf_u16(out, 0xFFFF);
    put_attribute(out, 1054, S7COMMPLUS_DT_UINT); /* Ticks */
    s7cp_buf_u16(out, 0xFFFF);
    put_small(out, 1055, S7COMMPLUS_DT_USINT, 0);
    s7cp_buf_u8(out, S7CP_ELEMENT_START_OF_OBJECT);
    s7cp_buf_u32(out, S7CP_ID_GET_NEW_RID_ON_SERVER);
    s7cp_buf_vlq_u32(out, ID_WATCH_REF_CLASS);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_vlq_u32(out, 0);
    put_name(out, "TisSubscriptionRef_", name);
    put_small(out, 1005, S7COMMPLUS_DT_USINT, 1); /* ReferenceTriggerMode */
    put_small(out, S7CP_ID_WATCH_REF_ADD_CREDIT, S7COMMPLUS_DT_USINT, 0);
    s7cp_buf_u8(out, 0xA4); /* the relation to the job */
    s7cp_buf_vlq_u32(out, ID_WATCH_REF_JOB);
    s7cp_buf_u32(out, job);
    s7cp_buf_u8(out, S7CP_ELEMENT_TERMINATING_OBJECT);
    finish_object(out);
}

void s7commplus_block_watch_result_clear(s7commplus_block_watch_result *result) {
    if (result == NULL) return;
    free(result->data.data);
    memset(result, 0, sizeof *result);
}

s7commplus_status s7cp_watch_result(const s7commplus_notification *notification, s7commplus_block_watch_result *result) {
    memset(result, 0, sizeof *result);
    result->watch_id = notification->subscription_id;
    result->sequence_number = notification->sequence_number;
    const s7commplus_notification_item *data = NULL;
    for (size_t at = 0; at < notification->item_count; at++) {
        const s7commplus_notification_item *item = &notification->items[at];
        if (item->status != S7COMMPLUS_ITEM_VALUE && item->status != S7COMMPLUS_ITEM_VALUE_VLQ) continue;
        if (item->reference == WATCH_ENABLED_REFERENCE) {
            result->enabled.has_value = item->value_size > 0;
            result->enabled.value = item->value_size > 0 && item->value[0] != 0;
        } else if (item->reference == WATCH_RESULT_REFERENCE) {
            data = item;
        }
    }
    int copied = data != NULL ? copy_bytes(&result->data, data->value, data->value_size) : copy_bytes(&result->data, NULL, 0);
    return copied ? S7COMMPLUS_OK : S7COMMPLUS_ERR_NO_MEMORY;
}

s7commplus_status s7commplus_block_watch_point(const s7commplus_block_watch_result *result, size_t offset,
                                               uint32_t *executions, int *rlo) {
    if (result == NULL || executions == NULL || rlo == NULL) return S7COMMPLUS_ERR_ARGUMENT;
    if (result->data.size < 4 || offset > result->data.size - 4) return S7COMMPLUS_ERR_RANGE;
    uint32_t word = s7cp_get_u32(result->data.data + offset);
    *executions = word & 0x3FFFFFFFu;
    *rlo = word == 0 ? -1 : (int)(word >> 31);
    return S7COMMPLUS_OK;
}
