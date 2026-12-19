/* The comments typed in TIA Portal, resolved onto variable names as the Python client's
 * comments.py and block_interface.py resolve them.
 *
 * Each block's interface document (DebugInfo IntfDesc or IntfDesc) gives its member tree,
 * whose ids the LineComm document keys each comment by (Path="52:51[2]"). A process area
 * gives its tags in IntfDescTag and their comments in TagLineComm, keyed by the tag's LID.
 * A member typed with a UDT or an FB takes a copy of that block's comments, and an instance
 * DB the comments of its FB. Every ordering here is the Python dicts' insertion order, so
 * the default language and the order of the names match the reference's. */
#include "s7commplus/comments.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "pyobject.h"
#include "s7commplus/blob.h"
#include "text.h"
#include "comments_internal.h"
#include "xml.h"

#define ID_OBJECT_VARIABLE_TYPE_NAME 233u
#define ID_INTERFACE_DESCRIPTION 2544u
#define ID_LINE_COMMENTS 2546u
#define ID_DB_CLASS 2574u
#define ID_FB_CLASS 2578u
#define ID_UDT_CLASS 3932u

/* block_interface.parse_block_interface's defaults, which the collector uses */
#define INTERFACE_MAX_MEMBERS 250000u
#define INTERFACE_MAX_DEPTH 64u
/* Far deeper than any program nests UDTs; the reference gives up at its recursion limit. */
#define RESOLVE_MAX_DEPTH 10000u

const uint32_t s7commplus_comment_attributes[3] = {ID_OBJECT_VARIABLE_TYPE_NAME, ID_INTERFACE_DESCRIPTION,
                                                   ID_LINE_COMMENTS};

/* typeinfo.PROCESS_AREAS: the name browse() gives the tags of each process area. */
static const struct {
    uint32_t rid;
    const char *name;
} AREAS[] = {{80u, "IArea"}, {81u, "QArea"}, {82u, "MArea"}, {84u, "S7Timers"}, {83u, "S7Counters"}};

static const char *area_name(uint32_t rid) {
    for (size_t i = 0; i < sizeof AREAS / sizeof AREAS[0]; i++) {
        if (AREAS[i].rid == rid) return AREAS[i].name;
    }
    return NULL;
}

/* Siemens SoftDataType names by id, as block_interface.SOFTDATATYPE lists them (constants
 * from thomas-v2/S7CommPlusDriver Core/Softdatatype.cs, most confirmed on an S7-1500). */
static const struct {
    uint16_t id;
    const char *name;
} SOFTDATATYPES[] = {
    {0, "Void"}, {1, "Bool"}, {2, "Byte"}, {3, "Char"}, {4, "Word"}, {5, "Int"}, {6, "DWord"}, {7, "DInt"},
    {8, "Real"}, {9, "Date"}, {10, "TimeOfDay"}, {11, "Time"}, {12, "S5Time"}, {13, "S5Count"},
    {14, "DateAndTime"}, {15, "InternetTime"}, {16, "Array"}, {17, "Struct"}, {18, "EndStruct"}, {19, "String"},
    {20, "Pointer"}, {21, "MultiFB"}, {22, "Any"}, {23, "BlockFB"}, {24, "BlockFC"}, {25, "BlockDB"},
    {26, "BlockSDB"}, {28, "Counter"}, {29, "Timer"}, {30, "IEC_COUNTER"}, {31, "IEC_TIMER"}, {37, "BlockUDT"},
    {40, "BBool"}, {48, "LReal"}, {49, "ULInt"}, {50, "LInt"}, {51, "LWord"}, {52, "USInt"}, {53, "UInt"},
    {54, "UDInt"}, {55, "SInt"}, {61, "WChar"}, {62, "WString"}, {63, "Variant"}, {64, "LTime"},
    {65, "LTimeOfDay"}, {66, "LDT"}, {67, "DTL"}, {68, "IEC_LTIMER"}, {69, "IEC_SCOUNTER"}, {70, "IEC_DCOUNTER"},
    {71, "IEC_LCOUNTER"}, {72, "IEC_UCOUNTER"}, {73, "IEC_USCOUNTER"}, {74, "IEC_UDCOUNTER"},
    {75, "IEC_ULCOUNTER"}, {96, "Remote"}, {97, "ErrorStruct"}, {98, "NREF"}, {101, "CREF"}, {128, "AOM_IDENT"},
    {129, "EVENT_ANY"}, {130, "EVENT_ATT"}, {134, "EVENT_HWINT"}, {144, "HW_ANY"}, {145, "HW_IOSYSTEM"},
    {146, "HW_DPMASTER"}, {147, "HW_DEVICE"}, {148, "HW_DPSLAVE"}, {149, "HW_IO"}, {150, "HW_MODULE"},
    {151, "HW_SUBMODULE"}, {152, "HW_HSC"}, {153, "HW_PWM"}, {154, "HW_PTO"}, {155, "HW_INTERFACE"},
    {156, "HW_IEPORT"}, {160, "OB_ANY"}, {161, "OB_DELAY"}, {162, "OB_TOD"}, {163, "OB_CYCLIC"}, {164, "OB_ATT"},
    {168, "CONN_ANY"}, {169, "CONN_PRG"}, {170, "CONN_OUC"}, {171, "CONN_R_ID"}, {173, "PORT"}, {174, "RTM"},
    {175, "PIP"}, {192, "OB_PCYCLE"}, {193, "OB_HWINT"}, {195, "OB_DIAG"}, {196, "OB_TIMEERROR"},
    {197, "OB_STARTUP"}, {200, "OPC_UA_LocalizedTextEncodingMask"}, {201, "OPC_UA_ByteStringActualLength"},
    {208, "DB_ANY"}, {209, "DB_WWW"}, {210, "DB_DYN"},
};

/* ------------------------------------------------------------------------------------ */
/* Strings and maps                                                                       */

static char *dup_n(const char *text, size_t size) {
    char *out = malloc(size + 1);
    if (out == NULL) return NULL;
    if (size > 0) memcpy(out, text, size);
    out[size] = '\0';
    return out;
}

static char *dup(const char *text) { return dup_n(text, strlen(text)); }

/* "a" + "." + "b" */
static char *join3(const char *a, const char *separator, const char *b) {
    size_t la = strlen(a), ls = strlen(separator), lb = strlen(b);
    char *out = malloc(la + ls + lb + 1);
    if (out == NULL) return NULL;
    memcpy(out, a, la);
    memcpy(out + la, separator, ls);
    memcpy(out + la + ls, b, lb + 1);
    return out;
}

static int ends_with(const char *text, const char *suffix) {
    size_t lt = strlen(text), ls = strlen(suffix);
    return lt >= ls && memcmp(text + lt - ls, suffix, ls) == 0;
}

static uint64_t hash_string(const char *text) {
    uint64_t hash = 1469598103934665603ull;
    for (; *text; text++) hash = (hash ^ (uint8_t)*text) * 1099511628211ull;
    return hash;
}

/* A string to index map; the keys are borrowed and must outlive it. */
typedef struct strmap {
    const char **keys;
    size_t *values;
    size_t capacity, count;
} strmap;

static void strmap_free(strmap *map) {
    free(map->keys);
    free(map->values);
    memset(map, 0, sizeof *map);
}

static int strmap_get(const strmap *map, const char *key, size_t *value) {
    if (map->capacity == 0) return 0;
    size_t mask = map->capacity - 1;
    for (size_t i = (size_t)hash_string(key) & mask;; i = (i + 1) & mask) {
        if (map->keys[i] == NULL) return 0;
        if (strcmp(map->keys[i], key) == 0) {
            *value = map->values[i];
            return 1;
        }
    }
}

/* Add a key that is not in the map; 0 when out of memory. */
static int strmap_add(strmap *map, const char *key, size_t value) {
    if ((map->count + 1) * 2 > map->capacity) {
        size_t capacity = map->capacity ? map->capacity * 2 : 16;
        const char **keys = calloc(capacity, sizeof *keys);
        size_t *values = calloc(capacity, sizeof *values);
        if (keys == NULL || values == NULL) {
            free(keys);
            free(values);
            return 0;
        }
        for (size_t i = 0; i < map->capacity; i++) {
            if (map->keys[i] == NULL) continue;
            size_t j = (size_t)hash_string(map->keys[i]) & (capacity - 1);
            while (keys[j] != NULL) j = (j + 1) & (capacity - 1);
            keys[j] = map->keys[i];
            values[j] = map->values[i];
        }
        free(map->keys);
        free(map->values);
        map->keys = keys;
        map->values = values;
        map->capacity = capacity;
    }
    size_t mask = map->capacity - 1;
    size_t i = (size_t)hash_string(key) & mask;
    while (map->keys[i] != NULL) i = (i + 1) & mask;
    map->keys[i] = key;
    map->values[i] = value;
    map->count++;
    return 1;
}

static int grow(void **items, size_t *capacity, size_t count, size_t size) {
    if (count < *capacity) return 1;
    size_t next = *capacity ? *capacity * 2 : 8;
    void *grown = realloc(*items, next * size);
    if (grown == NULL) return 0;
    *items = grown;
    *capacity = next;
    return 1;
}

/* {language: text}, in insertion order. */
typedef struct texts {
    s7commplus_comment_text *items;
    size_t count, capacity;
} texts;

static void texts_free(texts *t) {
    for (size_t i = 0; i < t->count; i++) {
        free(t->items[i].language);
        free(t->items[i].text);
    }
    free(t->items);
    memset(t, 0, sizeof *t);
}

static s7commplus_comment_text *texts_find(const texts *t, const char *language) {
    for (size_t i = 0; i < t->count; i++) {
        if (t->items[i].language != NULL && strcmp(t->items[i].language, language) == 0) return &t->items[i];
    }
    return NULL;
}

/* t[language] = text, as a dict assignment does. */
static s7commplus_status texts_set(texts *t, const char *language, const char *text) {
    char *copy = dup(text);
    if (copy == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    s7commplus_comment_text *found = texts_find(t, language);
    if (found != NULL) {
        free(found->text);
        found->text = copy;
        return S7COMMPLUS_OK;
    }
    if (t->count == t->capacity) {
        size_t capacity = t->capacity ? t->capacity * 2 : 2;
        s7commplus_comment_text *grown = realloc(t->items, capacity * sizeof *grown);
        if (grown == NULL) {
            free(copy);
            return S7COMMPLUS_ERR_NO_MEMORY;
        }
        t->items = grown;
        t->capacity = capacity;
    }
    char *language_copy = dup(language);
    if (language_copy == NULL) {
        free(copy);
        return S7COMMPLUS_ERR_NO_MEMORY;
    }
    t->items[t->count].language = language_copy;
    t->items[t->count].text = copy;
    t->count++;
    return S7COMMPLUS_OK;
}

/* t.update(other) */
static s7commplus_status texts_update(texts *t, const texts *other) {
    for (size_t i = 0; i < other->count; i++) {
        s7commplus_status status = texts_set(t, other->items[i].language, other->items[i].text);
        if (status != S7COMMPLUS_OK) return status;
    }
    return S7COMMPLUS_OK;
}

/* {key: {language: text}}, in insertion order. */
typedef struct entry {
    char *key;
    texts texts;
} entry;

typedef struct cmap {
    entry *items;
    size_t count, capacity;
    strmap index;
} cmap;

static void cmap_free(cmap *map) {
    for (size_t i = 0; i < map->count; i++) {
        free(map->items[i].key);
        texts_free(&map->items[i].texts);
    }
    free(map->items);
    strmap_free(&map->index);
    memset(map, 0, sizeof *map);
}

/* The entry for `key`, added empty at the end when absent (`added` says so); takes `key`. */
static entry *cmap_entry(cmap *map, char *key, int *added, s7commplus_status *status) {
    size_t index;
    *added = 0;
    if (strmap_get(&map->index, key, &index)) {
        free(key);
        return &map->items[index];
    }
    if (map->count == map->capacity) {
        size_t capacity = map->capacity ? map->capacity * 2 : 8;
        entry *grown = realloc(map->items, capacity * sizeof *grown);
        if (grown == NULL) {
            free(key);
            *status = S7COMMPLUS_ERR_NO_MEMORY;
            return NULL;
        }
        map->items = grown;
        map->capacity = capacity;
    }
    if (!strmap_add(&map->index, key, map->count)) {
        free(key);
        *status = S7COMMPLUS_ERR_NO_MEMORY;
        return NULL;
    }
    entry *e = &map->items[map->count++];
    e->key = key;
    memset(&e->texts, 0, sizeof e->texts);
    *added = 1;
    return e;
}

/* ------------------------------------------------------------------------------------ */
/* Python's int() of an XML attribute                                                     */

/* The length of the whitespace str.strip() removes at `p`, or 0. */
static size_t py_space(const char *p) {
    const unsigned char *u = (const unsigned char *)p;
    if (*u == ' ' || (*u >= '\t' && *u <= '\r') || (*u >= 0x1c && *u <= 0x1f)) return 1;
    if (u[0] == 0xc2 && (u[1] == 0x85 || u[1] == 0xa0)) return 2;
    if (u[0] == 0xe1 && u[1] == 0x9a && u[2] == 0x80) return 3;
    if (u[0] == 0xe2 && u[1] == 0x80 && ((u[2] >= 0x80 && u[2] <= 0x8a) || u[2] == 0xa8 || u[2] == 0xa9 || u[2] == 0xaf)) {
        return 3;
    }
    if (u[0] == 0xe2 && u[1] == 0x81 && u[2] == 0x9f) return 3;
    if (u[0] == 0xe3 && u[1] == 0x80 && u[2] == 0x80) return 3;
    return 0;
}

static int digit_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 99;
}

/* int(text, base) for base 10 or 16. Returns 0 when it raises. Else sets *negative, the
 * significant digits (upper case, without leading zeros, "0" for zero) into `digits` when
 * not NULL, and *value: the value, or INT64_MIN when it is beyond 2**62 in magnitude.
 * *low32 is the value modulo 2**32 in two's complement. */
static int py_int(const char *text, int base, int *negative, int64_t *value, uint32_t *low32, s7cp_buf *digits) {
    size_t skip;
    while ((skip = py_space(text)) > 0) text += skip;
    *negative = *text == '-';
    if (*text == '+' || *text == '-') text++;
    if (base == 16 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        text += 2;
        if (*text == '_') text++; /* int("0x_1", 16) */
    }
    if (digit_value(*text) >= base) return 0;
    uint64_t magnitude = 0;
    int big = 0, significant = 0;
    uint32_t low = 0;
    for (;;) {
        int d = digit_value(*text);
        if (d < base) {
            if (magnitude > (UINT64_C(1) << 62) / (uint64_t)base) big = 1;
            else magnitude = magnitude * (uint64_t)base + (uint64_t)d;
            low = low * (uint32_t)base + (uint32_t)d;
            if (digits != NULL && (d != 0 || significant)) {
                significant = 1;
                s7cp_buf_u8(digits, (uint8_t)"0123456789ABCDEF"[d]);
            }
            text++;
        } else if (*text == '_' && digit_value(text[1]) < base) {
            text++;
        } else {
            break;
        }
    }
    while ((skip = py_space(text)) > 0) text += skip;
    if (*text != '\0') return 0;
    if (digits != NULL && !significant) s7cp_buf_u8(digits, '0');
    if (big) *value = INT64_MIN;
    else *value = *negative ? -(int64_t)magnitude : (int64_t)magnitude;
    *low32 = *negative ? (uint32_t)(0u - low) : low;
    return 1;
}

/* int(text) for an attribute that the reference reads with a default. */
static int py_int10(const char *text, int64_t *value) {
    int negative;
    uint32_t low;
    return py_int(text, 10, &negative, value, &low, NULL);
}

/* ------------------------------------------------------------------------------------ */
/* Block interfaces (block_interface.BlockInterface.from_xml)                             */

typedef struct member member;

typedef struct mlist {
    member *items;
    size_t count, capacity;
    /* an index by id, built the first time it is searched (block_interface._IdIndex) */
    int64_t *index_ids;
    size_t *index_positions;
    size_t index_capacity;
} mlist;

struct member {
    char *name;
    char *data_type;
    int64_t lid, offset, rid; /* INT64_MIN beyond 2**62 in magnitude */
    char *section;
    int64_t id;
    char *referenced_type; /* NULL: None */
    mlist fields;
    char *element_type;   /* Member.element_type */
    char *typed_block;    /* Member.typed_block, or NULL */
    size_t prefix_end;    /* where the array bounds end in data_type, 0 when not an array */
    size_t dimensions;    /* the dimensions of the array, 0 when not an array */
};

static void mlist_free(mlist *list);

static void member_free(member *m) {
    free(m->name);
    free(m->data_type);
    free(m->section);
    free(m->referenced_type);
    free(m->element_type);
    free(m->typed_block);
    mlist_free(&m->fields);
}

static void mlist_free(mlist *list) {
    for (size_t i = 0; i < list->count; i++) member_free(&list->items[i]);
    free(list->items);
    free(list->index_ids);
    free(list->index_positions);
    memset(list, 0, sizeof *list);
}

static member *mlist_push(mlist *list) {
    if (list->count == list->capacity) {
        size_t capacity = list->capacity ? list->capacity * 2 : 4;
        member *grown = realloc(list->items, capacity * sizeof *grown);
        if (grown == NULL) return NULL;
        list->items = grown;
        list->capacity = capacity;
    }
    member *m = &list->items[list->count++];
    memset(m, 0, sizeof *m);
    return m;
}

/* The first member with this id (0 names none); NULL when out of memory sets *oom. */
static const member *mlist_find(mlist *list, int64_t id, int *oom) {
    if (id == 0 || id == INT64_MIN) return NULL;
    if (list->count < 16) {
        for (size_t i = 0; i < list->count; i++) {
            if (list->items[i].id == id) return &list->items[i];
        }
        return NULL;
    }
    if (list->index_capacity == 0) {
        size_t capacity = 32;
        while (capacity < list->count * 2) capacity *= 2;
        list->index_ids = malloc(capacity * sizeof *list->index_ids);
        list->index_positions = malloc(capacity * sizeof *list->index_positions);
        if (list->index_ids == NULL || list->index_positions == NULL) {
            free(list->index_ids);
            free(list->index_positions);
            list->index_ids = NULL;
            list->index_positions = NULL;
            *oom = 1;
            return NULL;
        }
        for (size_t i = 0; i < capacity; i++) list->index_ids[i] = 0; /* 0: an empty slot */
        for (size_t i = 0; i < list->count; i++) {
            int64_t key = list->items[i].id;
            if (key == 0 || key == INT64_MIN) continue;
            size_t j = (size_t)((uint64_t)key * 0x9e3779b97f4a7c15ull) & (capacity - 1);
            while (list->index_ids[j] != 0 && list->index_ids[j] != key) j = (j + 1) & (capacity - 1);
            if (list->index_ids[j] == 0) { /* the first with an id wins */
                list->index_ids[j] = key;
                list->index_positions[j] = i;
            }
        }
        list->index_capacity = capacity;
    }
    size_t mask = list->index_capacity - 1;
    for (size_t j = (size_t)((uint64_t)id * 0x9e3779b97f4a7c15ull) & mask;; j = (j + 1) & mask) {
        if (list->index_ids[j] == 0) return NULL;
        if (list->index_ids[j] == id) return &list->items[list->index_positions[j]];
    }
}

/* _ARRAY_PREFIX = r"Array\[[^\]]*\] of ": where it ends at the start of `type`, or 0. */
static size_t array_prefix(const char *type, size_t *dimensions) {
    if (strncmp(type, "Array[", 6) != 0) return 0;
    const char *close = strchr(type + 6, ']');
    if (close == NULL || strncmp(close, "] of ", 5) != 0) return 0;
    size_t commas = 0;
    for (const char *p = type; p < close; p++) commas += *p == ',';
    *dimensions = commas + 1;
    return (size_t)(close - type) + 5;
}

/* _TYPE_BLOCK.fullmatch(type): r'(?:Array\[.*\] of )?"([^"]+)"'. The quoted name, or NULL. */
static char *type_block(const char *type) {
    size_t length = strlen(type);
    if (length < 3 || type[length - 1] != '"') return NULL;
    size_t open = length - 1;
    while (open > 0 && type[open - 1] != '"') open--;
    if (open == 0) return NULL; /* no opening quote */
    open--;
    if (open + 2 >= length) return NULL; /* an empty name */
    if (open > 0) {
        /* Array\[.*\] of : '.' takes anything but a newline */
        if (open < 11 || strncmp(type, "Array[", 6) != 0 || strncmp(type + open - 5, "] of ", 5) != 0) return NULL;
        for (size_t i = 6; i < open - 5; i++) {
            if (type[i] == '\n') return NULL;
        }
    }
    return dup_n(type + open + 1, length - open - 2);
}

/* Fill in element_type, typed_block, prefix_end and dimensions from data_type. */
static int member_derive(member *m) {
    m->dimensions = 0;
    m->prefix_end = array_prefix(m->data_type, &m->dimensions);
    const char *element = m->data_type + m->prefix_end;
    size_t length = strlen(element);
    while (length > 0 && *element == '"') {
        element++;
        length--;
    }
    while (length > 0 && element[length - 1] == '"') length--;
    m->element_type = dup_n(element, length);
    if (m->element_type == NULL) return 0;
    if (m->referenced_type != NULL && m->referenced_type[0] != '\0') {
        m->typed_block = dup(m->referenced_type);
        return m->typed_block != NULL;
    }
    m->typed_block = type_block(m->data_type);
    return 1; /* a NULL typed_block for a quoted type is an allocation failure, which the next call reports */
}

typedef struct limits {
    size_t max_members, used, max_depth;
} limits;

/* The parts being expanded on the current path. */
typedef struct seen {
    const s7cp_xml_node *const *parts;
    size_t count;
} seen;

static int is_seen(const seen *path, const s7cp_xml_node *node) {
    for (size_t i = 0; i < path->count; i++) {
        if (path->parts[i] == node) return 1;
    }
    return 0;
}

typedef struct nodes {
    const s7cp_xml_node **items;
    size_t count, capacity;
} nodes;

static int nodes_push(nodes *list, const s7cp_xml_node *node) {
    if (list->count == list->capacity) {
        size_t capacity = list->capacity ? list->capacity * 2 : 8;
        const s7cp_xml_node **grown = realloc(list->items, capacity * sizeof *grown);
        if (grown == NULL) return 0;
        list->items = grown;
        list->capacity = capacity;
    }
    list->items[list->count++] = node;
    return 1;
}

/* ElementTree's findall("./a/b/..."): the elements along a path of child names. */
static int find_path(const s7cp_xml_node *node, const char *const *path, size_t depth, nodes *out) {
    if (depth == 0) return nodes_push(out, node);
    for (size_t i = 0; i < node->child_count; i++) {
        if (s7cp_xml_is(&node->children[i], path[0]) && !find_path(&node->children[i], path + 1, depth - 1, out)) {
            return 0;
        }
    }
    return 1;
}

static const s7cp_xml_node *child(const s7cp_xml_node *node, const char *name) {
    for (size_t i = 0; i < node->child_count; i++) {
        if (s7cp_xml_is(&node->children[i], name)) return &node->children[i];
    }
    return NULL;
}

static const char *attr_or(const s7cp_xml_node *node, const char *name, const char *otherwise) {
    const char *value = s7cp_xml_attr_value(node, name);
    return value != NULL ? value : otherwise;
}

typedef struct parts {
    const s7cp_xml_node *items; /* SubParts' children */
    size_t count;
} parts;

static s7commplus_status parse_source_part(const s7cp_xml_node *part, const char *section, const seen *path,
                                           limits *lim, mlist *out);

/* _subpart: what a member's SubPartIndex selects, or NULL. */
static s7commplus_status subpart(const s7cp_xml_node *m, const parts *subparts, const seen *path,
                                 const s7cp_xml_node **target) {
    int64_t index;
    *target = NULL;
    if (!py_int10(attr_or(m, "SubPartIndex", "-1"), &index)) return S7COMMPLUS_ERR_MALFORMED;
    if (index < 0 || (uint64_t)index >= subparts->count || is_seen(path, &subparts->items[index])) return S7COMMPLUS_OK;
    *target = &subparts->items[index];
    return S7COMMPLUS_OK;
}

/* _member_type */
static char *member_type(const s7cp_xml_node *m, const s7cp_xml_node *target) {
    const char *explicit_type = s7cp_xml_attr_value(m, "Type");
    if (explicit_type != NULL && explicit_type[0] != '\0') return dup(explicit_type);
    const char *kind = target != NULL ? s7cp_xml_attr_value(target, "Kind") : NULL;
    if (kind != NULL && strcmp(kind, "Structure") == 0) return dup("Struct");
    const char *rid_text = attr_or(m, "RID", "0");
    if (rid_text[0] == '\0') rid_text = "0";
    int negative;
    int64_t value;
    uint32_t low;
    s7cp_buf digits;
    s7cp_buf_init(&digits);
    if (!py_int(rid_text, 16, &negative, &value, &low, &digits)) {
        s7cp_buf_free(&digits);
        return dup("");
    }
    char *out = NULL;
    if (!digits.failed) {
        if ((low & 0xffff0000u) == 0x02000000u) {
            unsigned id = low & 0xffffu;
            const char *name = NULL;
            for (size_t i = 0; i < sizeof SOFTDATATYPES / sizeof SOFTDATATYPES[0]; i++) {
                if (SOFTDATATYPES[i].id == id) name = SOFTDATATYPES[i].name;
            }
            char numbered[32];
            if (name == NULL) {
                snprintf(numbered, sizeof numbered, "SoftType#%u", id);
                name = numbered;
            }
            out = dup(name);
        } else {
            /* f"0x{rid:08X}": the sign counts towards the width */
            size_t width = negative ? 7 : 8;
            size_t pad = digits.size < width ? width - digits.size : 0;
            out = malloc(3 + (size_t)negative + pad + digits.size + 1);
            if (out != NULL) {
                char *p = out;
                *p++ = '0';
                *p++ = 'x';
                if (negative) *p++ = '-';
                memset(p, '0', pad);
                p += pad;
                memcpy(p, digits.data, digits.size);
                p[digits.size] = '\0';
            }
        }
    }
    s7cp_buf_free(&digits);
    return out;
}

static s7commplus_status build_members(const nodes *containers, const char *section, const parts *subparts,
                                       const seen *path, limits *lim, mlist *out);

/* _member_fields */
static s7commplus_status member_fields(const s7cp_xml_node *target, const char *section, const parts *subparts,
                                       const seen *path, limits *lim, mlist *out) {
    if (target == NULL) return S7COMMPLUS_OK;
    if (path->count >= lim->max_depth) return S7COMMPLUS_ERR_MALFORMED;
    const char *kind = attr_or(target, "Kind", "");
    int source = ends_with(kind, "Source");
    if (!source && strcmp(kind, "Structure") != 0) return S7COMMPLUS_OK;
    const s7cp_xml_node **deeper = malloc((path->count + 1) * sizeof *deeper);
    if (deeper == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    if (path->count > 0) memcpy(deeper, path->parts, path->count * sizeof *deeper);
    deeper[path->count] = target;
    seen next = {deeper, path->count + 1};
    s7commplus_status status;
    if (source) {
        status = parse_source_part(target, section, &next, lim, out);
    } else {
        static const char *const PAYLOAD_MEMBER[] = {"Payload", "Member"};
        nodes containers = {0};
        status = find_path(target, PAYLOAD_MEMBER, 2, &containers) ? S7COMMPLUS_OK : S7COMMPLUS_ERR_NO_MEMORY;
        if (status == S7COMMPLUS_OK) status = build_members(&containers, section, subparts, &next, lim, out);
        free(containers.items);
    }
    free(deeper);
    return status;
}

/* _build_member */
static s7commplus_status build_member(const s7cp_xml_node *m, const char *section, const parts *subparts,
                                      const seen *path, limits *lim, member *out) {
    if (lim->used == lim->max_members) return S7COMMPLUS_ERR_MALFORMED;
    lim->used++;
    const s7cp_xml_node *target;
    s7commplus_status status = subpart(m, subparts, path, &target);
    if (status != S7COMMPLUS_OK) return status;
    const char *rid = attr_or(m, "RID", "0");
    int negative;
    uint32_t low;
    if (!py_int10(attr_or(m, "LID", "0"), &out->lid) || !py_int10(attr_or(m, "StdO", "0"), &out->offset) ||
        !py_int(rid[0] != '\0' ? rid : "0", 16, &negative, &out->rid, &low, NULL) ||
        !py_int10(attr_or(m, "ID", "0"), &out->id)) {
        return S7COMMPLUS_ERR_MALFORMED;
    }
    out->name = dup(attr_or(m, "Name", ""));
    out->data_type = member_type(m, target);
    out->section = dup(section);
    if (out->name == NULL || out->data_type == NULL || out->section == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    if (target != NULL) {
        const char *kind = s7cp_xml_attr_value(target, "Kind");
        const char *block = s7cp_xml_attr_value(target, "Block");
        if ((kind == NULL || kind[0] == '\0') && block != NULL && block[0] != '\0') {
            out->referenced_type = dup(block);
            if (out->referenced_type == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
        }
    }
    status = member_fields(target, section, subparts, path, lim, &out->fields);
    if (status != S7COMMPLUS_OK) return status;
    if (!member_derive(out)) return S7COMMPLUS_ERR_NO_MEMORY;
    return S7COMMPLUS_OK;
}

/* _build_members: the RID-carrying Member children of each container. */
static s7commplus_status build_members(const nodes *containers, const char *section, const parts *subparts,
                                       const seen *path, limits *lim, mlist *out) {
    for (size_t c = 0; c < containers->count; c++) {
        const s7cp_xml_node *container = containers->items[c];
        for (size_t i = 0; i < container->child_count; i++) {
            const s7cp_xml_node *m = &container->children[i];
            if (!s7cp_xml_is(m, "Member") || s7cp_xml_attr_value(m, "RID") == NULL) continue;
            member *slot = mlist_push(out);
            if (slot == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
            s7commplus_status status = build_member(m, section, subparts, path, lim, slot);
            if (status != S7COMMPLUS_OK) return status;
        }
    }
    return S7COMMPLUS_OK;
}

/* A section's name: its part's Kind without "Section". */
static char *section_name(const char *kind) { return dup_n(kind, strlen(kind) - 7); }

static s7commplus_status section_members(const s7cp_xml_node *part, const char *kind, const parts *subparts,
                                         const seen *path, limits *lim, mlist *out) {
    static const char *const PAYLOAD_MEMBER[] = {"Payload", "Member"};
    nodes containers = {0};
    char *section = section_name(kind);
    s7commplus_status status = S7COMMPLUS_ERR_NO_MEMORY;
    if (section != NULL && find_path(part, PAYLOAD_MEMBER, 2, &containers)) {
        status = build_members(&containers, section, subparts, path, lim, out);
    }
    free(section);
    free(containers.items);
    return status;
}

/* _parse_source_part */
static s7commplus_status parse_source_part(const s7cp_xml_node *part, const char *section, const seen *path,
                                           limits *lim, mlist *out) {
    static const char *const PAYLOAD_ROOT[] = {"Payload", "Root"};
    static const char *const PAYLOAD_ROOT_MEMBER[] = {"Payload", "Root", "Member"};
    const s7cp_xml_node *sub = child(part, "SubParts");
    parts subparts = {sub != NULL ? sub->children : NULL, sub != NULL ? sub->child_count : 0};
    nodes roots = {0}, headers = {0}, read = {0};
    s7commplus_status status = S7COMMPLUS_ERR_NO_MEMORY;
    if (!find_path(part, PAYLOAD_ROOT, 2, &roots) || !find_path(part, PAYLOAD_ROOT_MEMBER, 3, &headers)) goto done;
    status = build_members(&roots, section, &subparts, path, lim, out);
    for (size_t h = 0; h < headers.count && status == S7COMMPLUS_OK; h++) {
        const s7cp_xml_node *header = headers.items[h];
        if (s7cp_xml_attr_value(header, "RID") != NULL) continue;
        nodes single = {&header, 1, 1};
        status = build_members(&single, attr_or(header, "Name", ""), &subparts, path, lim, out);
        if (status != S7COMMPLUS_OK) break;
        const s7cp_xml_node *target;
        status = subpart(header, &subparts, path, &target);
        if (status != S7COMMPLUS_OK || target == NULL) continue;
        const char *kind = attr_or(target, "Kind", "");
        int already = 0;
        for (size_t r = 0; r < read.count; r++) already |= read.items[r] == target;
        if (already || !ends_with(kind, "Section")) continue;
        if (!nodes_push(&read, target)) {
            status = S7COMMPLUS_ERR_NO_MEMORY;
            break;
        }
        status = section_members(target, kind, &subparts, path, lim, out);
    }
    /* a section part that no header selects is still read, after the declared ones */
    for (size_t i = 0; i < subparts.count && status == S7COMMPLUS_OK; i++) {
        const s7cp_xml_node *sp = &subparts.items[i];
        const char *kind = attr_or(sp, "Kind", "");
        int already = 0;
        for (size_t r = 0; r < read.count; r++) already |= read.items[r] == sp;
        if (!already && ends_with(kind, "Section")) status = section_members(sp, kind, &subparts, path, lim, out);
    }
done:
    free(roots.items);
    free(headers.items);
    free(read.items);
    return status;
}

typedef struct interface {
    mlist members;
    char *source; /* NULL: None */
    char *kind;   /* the source's part's Kind; NULL: None */
    char **references; /* sorted, without duplicates */
    size_t reference_count;
} interface;

static void interface_free(interface *i) {
    mlist_free(&i->members);
    free(i->source);
    free(i->kind);
    for (size_t r = 0; r < i->reference_count; r++) free(i->references[r]);
    free(i->references);
    memset(i, 0, sizeof *i);
}

/* Preorder over the elements named `name`, the node itself included (Element.iter). */
static int iter_named(const s7cp_xml_node *node, const char *name, nodes *out) {
    if (s7cp_xml_is(node, name) && !nodes_push(out, node)) return 0;
    for (size_t i = 0; i < node->child_count; i++) {
        if (!iter_named(&node->children[i], name, out)) return 0;
    }
    return 1;
}

static int compare_strings(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* Add `name` (taken) to the references unless it is empty. */
static int reference_add(interface *i, char *name, size_t *capacity) {
    if (name == NULL) return 0;
    if (name[0] == '\0') {
        free(name);
        return 1;
    }
    if (!grow((void **)&i->references, capacity, i->reference_count, sizeof *i->references)) {
        free(name);
        return 0;
    }
    i->references[i->reference_count++] = name;
    return 1;
}

/* Remove `name` from the sorted references. */
static void reference_discard(interface *i, const char *name) {
    size_t kept = 0;
    for (size_t r = 0; r < i->reference_count; r++) {
        if (strcmp(i->references[r], name) == 0) free(i->references[r]);
        else i->references[kept++] = i->references[r];
    }
    i->reference_count = kept;
}

/* BlockInterface.references, before the primary part's block and the source are taken out. */
static s7commplus_status collect_references(const s7cp_xml_node *root, interface *out) {
    nodes found = {0};
    size_t capacity = 0;
    int ok = iter_named(root, "Part", &found);
    for (size_t n = 0; ok && n < found.count; n++) ok = reference_add(out, dup(attr_or(found.items[n], "Block", "")), &capacity);
    found.count = 0;
    ok = ok && iter_named(root, "ExternalType", &found);
    for (size_t n = 0; ok && n < found.count; n++) ok = reference_add(out, dup(attr_or(found.items[n], "Name", "")), &capacity);
    found.count = 0;
    ok = ok && iter_named(root, "Member", &found);
    for (size_t n = 0; ok && n < found.count; n++) {
        char *block = type_block(attr_or(found.items[n], "Type", ""));
        if (block != NULL) ok = reference_add(out, block, &capacity);
    }
    free(found.items);
    if (!ok) return S7COMMPLUS_ERR_NO_MEMORY;
    if (out->reference_count > 1) qsort(out->references, out->reference_count, sizeof *out->references, compare_strings);
    size_t kept = 0;
    for (size_t r = 0; r < out->reference_count; r++) {
        if (kept > 0 && strcmp(out->references[kept - 1], out->references[r]) == 0) free(out->references[r]);
        else out->references[kept++] = out->references[r];
    }
    out->reference_count = kept;
    return S7COMMPLUS_OK;
}

/* BlockInterface.from_xml */
static s7commplus_status interface_from_xml(const char *text, size_t size, size_t max_members, size_t max_depth,
                                            interface *out) {
    memset(out, 0, sizeof *out);
    s7cp_xml_node *root = NULL;
    s7commplus_status status = s7cp_xml_parse(text, size, &root);
    if (status != S7COMMPLUS_OK) return status;
    status = collect_references(root, out);
    const s7cp_xml_node *primary = child(root, "Part");
    if (primary != NULL) reference_discard(out, attr_or(primary, "Block", ""));
    if (primary != NULL && strcmp(attr_or(primary, "Kind", ""), "Values") == 0) {
        static const char *const SUBPARTS_PART[] = {"SubParts", "Part"};
        nodes found = {0};
        if (!find_path(primary, SUBPARTS_PART, 2, &found)) {
            s7cp_xml_free(root);
            return S7COMMPLUS_ERR_NO_MEMORY;
        }
        primary = found.count > 0 ? found.items[0] : NULL;
        free(found.items);
        const char *block = primary != NULL ? s7cp_xml_attr_value(primary, "Block") : NULL;
        if (block != NULL && block[0] != '\0') {
            const char *kind = s7cp_xml_attr_value(primary, "Kind");
            if (kind != NULL && (strcmp(kind, "BlockSource") == 0 || strcmp(kind, "DataTypeSource") == 0)) {
                out->source = dup(block);
                out->kind = dup(kind);
                if (out->source == NULL || out->kind == NULL) status = S7COMMPLUS_ERR_NO_MEMORY;
                else reference_discard(out, block);
            }
        }
    }
    if (primary != NULL && status == S7COMMPLUS_OK) {
        limits lim = {max_members, 0, max_depth};
        seen path = {NULL, 0};
        status = parse_source_part(primary, "", &path, &lim, &out->members);
    }
    s7cp_xml_free(root);
    if (status != S7COMMPLUS_OK) interface_free(out);
    return status;
}

/* str.isdecimal() for ASCII digits */
static int is_decimal(const char *text) {
    if (*text == '\0') return 0;
    for (; *text; text++) {
        if (*text < '0' || *text > '9') return 0;
    }
    return 1;
}


/* BlockInterface.from_tag_xml for one document: each Ident as a member with its LID as id. */
static s7commplus_status tags_from_xml(const char *text, size_t size, mlist *out) {
    s7cp_xml_node *root = NULL;
    s7commplus_status status = s7cp_xml_parse(text, size, &root);
    if (status != S7COMMPLUS_OK) return status;
    nodes idents = {0};
    if (!iter_named(root, "Ident", &idents)) status = S7COMMPLUS_ERR_NO_MEMORY;
    for (size_t i = 0; i < idents.count && status == S7COMMPLUS_OK; i++) {
        const s7cp_xml_node *ident = idents.items[i];
        const char *name = s7cp_xml_attr_value(ident, "Name");
        const char *lid = attr_or(ident, "LID", "");
        if (name == NULL || name[0] == '\0' || !is_decimal(lid)) continue;
        member *m = mlist_push(out);
        if (m == NULL) {
            status = S7COMMPLUS_ERR_NO_MEMORY;
            break;
        }
        py_int10(lid, &m->id);
        m->lid = m->id;
        const s7cp_xml_node *udt = child(ident, "UserDataType");
        const char *udt_name = udt != NULL && udt->text != NULL ? udt->text : "";
        m->name = dup(name);
        m->data_type = udt_name[0] != '\0' ? join3("\"", udt_name, "\"") : dup("");
        m->section = dup("");
        if (m->name == NULL || m->data_type == NULL || m->section == NULL || !member_derive(m)) {
            status = S7COMMPLUS_ERR_NO_MEMORY;
        }
    }
    free(idents.items);
    s7cp_xml_free(root);
    return status;
}

/* ------------------------------------------------------------------------------------ */
/* The decoder oracle's view of an interface                                              */

static void describe_hex(s7cp_buf *out, const char *text) {
    static const char digits[] = "0123456789abcdef";
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        s7cp_buf_u8(out, (uint8_t)digits[*p >> 4]);
        s7cp_buf_u8(out, (uint8_t)digits[*p & 15]);
    }
}

static void describe_int(s7cp_buf *out, int64_t value) {
    char text[32];
    int n = snprintf(text, sizeof text, "%lld", (long long)value);
    s7cp_buf_append(out, text, (size_t)n);
}

static void describe_member(s7cp_buf *out, const member *m) {
    s7cp_buf_u8(out, '(');
    describe_hex(out, m->name);
    s7cp_buf_u8(out, ':');
    describe_hex(out, m->data_type);
    s7cp_buf_u8(out, ':');
    describe_int(out, m->lid);
    s7cp_buf_u8(out, ':');
    describe_int(out, m->offset);
    s7cp_buf_u8(out, ':');
    describe_int(out, m->rid);
    s7cp_buf_u8(out, ':');
    describe_hex(out, m->section);
    s7cp_buf_u8(out, ':');
    describe_int(out, m->id);
    s7cp_buf_u8(out, ':');
    if (m->referenced_type != NULL && m->referenced_type[0] != '\0') describe_hex(out, m->referenced_type);
    else s7cp_buf_u8(out, '-');
    for (size_t i = 0; i < m->fields.count; i++) {
        s7cp_buf_u8(out, ',');
        describe_member(out, &m->fields.items[i]);
    }
    s7cp_buf_u8(out, ')');
}

s7commplus_status s7cp_describe_interface(const char *xml, size_t size, size_t max_members, size_t max_depth, int tag_xml,
                                          s7cp_buf *out) {
    interface i;
    memset(&i, 0, sizeof i);
    s7commplus_status status;
    if (tag_xml) {
        status = tags_from_xml(xml, size, &i.members);
        size_t capacity = 0;
        for (size_t m = 0; m < i.members.count && status == S7COMMPLUS_OK; m++) {
            if (i.members.items[m].data_type[0] == '\0') continue;
            if (!reference_add(&i, dup(i.members.items[m].element_type), &capacity)) status = S7COMMPLUS_ERR_NO_MEMORY;
        }
        if (i.reference_count > 1) qsort(i.references, i.reference_count, sizeof *i.references, compare_strings);
        size_t kept = 0;
        for (size_t r = 0; r < i.reference_count; r++) {
            if (kept > 0 && strcmp(i.references[kept - 1], i.references[r]) == 0) free(i.references[r]);
            else i.references[kept++] = i.references[r];
        }
        i.reference_count = kept;
    } else {
        status = interface_from_xml(xml, size, max_members, max_depth, &i);
    }
    if (status == S7COMMPLUS_OK) {
        s7cp_buf_u8(out, '[');
        for (size_t m = 0; m < i.members.count; m++) describe_member(out, &i.members.items[m]);
        s7cp_buf_append(out, "];", 2);
        if (i.source != NULL && i.source[0] != '\0') describe_hex(out, i.source);
        else s7cp_buf_u8(out, '-');
        s7cp_buf_u8(out, ';');
        if (i.kind != NULL && i.kind[0] != '\0') describe_hex(out, i.kind);
        else s7cp_buf_u8(out, '-');
        s7cp_buf_u8(out, ';');
        for (size_t r = 0; r < i.reference_count; r++) {
            if (r) s7cp_buf_u8(out, ',');
            describe_hex(out, i.references[r]);
        }
        if (out->failed) status = S7COMMPLUS_ERR_NO_MEMORY;
    }
    interface_free(&i);
    return status;
}

/* ------------------------------------------------------------------------------------ */
/* Documents of a block or process area (comments._BlockComments)                        */

typedef struct stream {
    const s7commplus_preset *preset;
    char *text;
    size_t size;
} stream;

typedef struct streams {
    stream *items;
    size_t count, capacity;
} streams;

static void streams_free(streams *s) {
    for (size_t i = 0; i < s->count; i++) s7commplus_free(s->items[i].text);
    free(s->items);
    memset(s, 0, sizeof *s);
}

/* iter_preset_streams: every preset stream that decompresses to a non-empty document. */
static s7commplus_status add_streams(const uint8_t *data, size_t size, streams *out) {
    size_t position = 0;
    const s7commplus_preset *preset;
    while (s7commplus_next_preset_header(data, size, &position, &preset)) {
        char *text = NULL;
        size_t text_size = 0;
        s7commplus_status status = s7commplus_decompress_blob(data, size, position, &text, &text_size);
        if (status == S7COMMPLUS_ERR_NO_MEMORY) return status;
        if (status == S7COMMPLUS_OK && text_size > 0) {
            if (out->count == out->capacity) {
                size_t capacity = out->capacity ? out->capacity * 2 : 4;
                stream *grown = realloc(out->items, capacity * sizeof *grown);
                if (grown == NULL) {
                    s7commplus_free(text);
                    return S7COMMPLUS_ERR_NO_MEMORY;
                }
                out->items = grown;
                out->capacity = capacity;
            }
            out->items[out->count].preset = preset;
            out->items[out->count].text = text;
            out->items[out->count].size = text_size;
            out->count++;
        } else {
            s7commplus_free(text);
        }
        position++;
    }
    return S7COMMPLUS_OK;
}

/* The <Comment> entries of one document into `out` (part of _parse_comments). */
static s7commplus_status document_comments(const s7cp_xml_node *root, const char *key, cmap *out) {
    s7commplus_status status = S7COMMPLUS_OK;
    nodes comments = {0};
    if (!iter_named(root, "Comment", &comments)) status = S7COMMPLUS_ERR_NO_MEMORY;
    for (size_t c = 0; c < comments.count && status == S7COMMPLUS_OK; c++) {
        const char *value = s7cp_xml_attr_value(comments.items[c], key);
        if (value == NULL) continue;
        nodes entries = {0};
        texts found = {0};
        if (!iter_named(comments.items[c], "DictEntry", &entries)) status = S7COMMPLUS_ERR_NO_MEMORY;
        for (size_t e = 0; e < entries.count && status == S7COMMPLUS_OK; e++) {
            if (entries.items[e]->text == NULL) continue;
            status = texts_set(&found, attr_or(entries.items[e], "Language", ""), entries.items[e]->text);
        }
        if (status == S7COMMPLUS_OK && found.count > 0) {
            char *copy = dup(value);
            int added;
            if (copy == NULL) {
                status = S7COMMPLUS_ERR_NO_MEMORY;
            } else {
                entry *target = cmap_entry(out, copy, &added, &status);
                if (target != NULL) status = texts_update(&target->texts, &found);
            }
        }
        texts_free(&found);
        free(entries.items);
    }
    free(comments.items);
    return status;
}

/* _parse_comments: {key: {language: text}} from the <Comment> entries of the `kind` documents. */
static s7commplus_status parse_comments(const streams *s, const char *kind, const char *key, cmap *out) {
    for (size_t i = 0; i < s->count; i++) {
        if (strcmp(s->items[i].preset->kind, kind) != 0) continue;
        s7cp_xml_node *root = NULL;
        s7commplus_status status = s7cp_xml_parse(s->items[i].text, s->items[i].size, &root);
        if (status != S7COMMPLUS_OK) return status;
        status = document_comments(root, key, out);
        s7cp_xml_free(root);
        if (status != S7COMMPLUS_OK) return status;
    }
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_line_comments(const char *xml, size_t size, const char *key, s7cp_line_comment_fn fn,
                                     void *context) {
    s7cp_xml_node *root = NULL;
    S7CP_TRY(s7cp_xml_parse(xml, size, &root));
    cmap found = {0};
    s7commplus_status status = document_comments(root, key, &found);
    s7cp_xml_free(root);
    for (size_t i = 0; i < found.count && status == S7COMMPLUS_OK; i++) {
        for (size_t t = 0; t < found.items[i].texts.count; t++) {
            fn(context, found.items[i].key, t, found.items[i].texts.items[t].language, found.items[i].texts.items[t].text);
        }
    }
    cmap_free(&found);
    return status;
}

typedef struct block {
    char *name; /* the block's name, or NULL for a process area */
    uint32_t rid;
    interface interface;
    cmap line_comments;
} block;

static void block_clear(block *b) {
    interface_free(&b->interface);
    cmap_free(&b->line_comments);
}

/* _BlockComments.for_block */
static s7commplus_status for_block(const streams *s, block *out) {
    static const char *const KINDS[] = {"DebugInfo IntfDesc", "IntfDesc"};
    s7commplus_status status = S7COMMPLUS_OK;
    const stream *chosen = NULL;
    for (size_t k = 0; k < 2 && chosen == NULL; k++) {
        for (size_t i = 0; i < s->count && chosen == NULL; i++) {
            if (strcmp(s->items[i].preset->kind, KINDS[k]) == 0) chosen = &s->items[i];
        }
    }
    if (chosen != NULL) status = interface_from_xml(chosen->text, chosen->size, INTERFACE_MAX_MEMBERS, INTERFACE_MAX_DEPTH, &out->interface);
    if (status == S7COMMPLUS_OK) status = parse_comments(s, "LineComm", "Path", &out->line_comments);
    return status;
}

/* _BlockComments.for_area */
static s7commplus_status for_area(const streams *s, block *out) {
    s7commplus_status status = S7COMMPLUS_OK;
    for (size_t i = 0; i < s->count && status == S7COMMPLUS_OK; i++) {
        if (strcmp(s->items[i].preset->kind, "IntfDescTag") == 0) {
            status = tags_from_xml(s->items[i].text, s->items[i].size, &out->interface.members);
        }
    }
    if (status == S7COMMPLUS_OK) status = parse_comments(s, "TagLineComm", "RefID", &out->line_comments);
    return status;
}

/* ------------------------------------------------------------------------------------ */
/* The collector (comments.CommentCollector)                                              */

typedef struct collector {
    block *blocks; /* by name, in insertion order */
    size_t block_count, block_capacity;
    strmap block_index;
    block *areas; /* by RID, in insertion order */
    size_t area_count, area_capacity;
    char **roots; /* the data blocks, in the order they arrived */
    size_t root_count, root_capacity;
    strmap root_index;
} collector;

static void collector_free(collector *c) {
    for (size_t i = 0; i < c->block_count; i++) {
        free(c->blocks[i].name);
        block_clear(&c->blocks[i]);
    }
    free(c->blocks);
    strmap_free(&c->block_index);
    for (size_t i = 0; i < c->area_count; i++) block_clear(&c->areas[i]);
    free(c->areas);
    for (size_t i = 0; i < c->root_count; i++) free(c->roots[i]);
    free(c->roots);
    strmap_free(&c->root_index);
}


/* The name of an object, as CommentCollector.add decodes it (codec.decode_object_name). */
static char *object_name(const s7cp_buf *raw) {
    s7cp_buf text;
    s7cp_buf_init(&text);
    s7cp_object_name(&text, raw->data != NULL ? raw->data : (const uint8_t *)"", raw->size);
    char *out = text.failed ? NULL : dup_n((const char *)text.data, text.size);
    s7cp_buf_free(&text);
    return out;
}

/* One object of the reply, in the order the reference's breadth-first walk takes them. */
/* Whether CommentCollector.add takes the object: a process area, or a named block. *name
 * is its name (allocated) when it does. */
static s7commplus_status comment_candidate(const s7cp_py_obj *obj, char **name, int *is_area, int *is_root) {
    s7cp_buf empty = {0};
    *is_area = area_name(obj->relation_id) != NULL;
    *is_root = obj->class_id == ID_DB_CLASS && (obj->relation_id & 0xffff0000u) == 0x8a0e0000u;
    *name = object_name(obj->present[0] ? &obj->values[0] : &empty);
    if (*name == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    int is_block = (*name)[0] != '\0' &&
                   (obj->class_id == ID_DB_CLASS || obj->class_id == ID_FB_CLASS || obj->class_id == ID_UDT_CLASS);
    if (!*is_area && !is_block) {
        free(*name);
        *name = NULL;
    }
    return S7COMMPLUS_OK;
}

static s7commplus_status collect_object(void *context, const s7cp_py_obj *obj) {
    collector *c = context;
    uint32_t rid = obj->relation_id;
    char *name;
    int is_area, is_root;
    S7CP_TRY(comment_candidate(obj, &name, &is_area, &is_root));
    if (name == NULL) return S7COMMPLUS_OK;
    size_t index;
    if (is_root && !strmap_get(&c->root_index, name, &index)) {
        char *root = dup(name);
        if (root == NULL || !grow((void **)&c->roots, &c->root_capacity, c->root_count, sizeof *c->roots) ||
            !strmap_add(&c->root_index, root, c->root_count)) {
            free(root);
            free(name);
            return S7COMMPLUS_ERR_NO_MEMORY;
        }
        c->roots[c->root_count++] = root;
    }
    streams s = {0};
    s7commplus_status status = S7COMMPLUS_OK;
    for (size_t a = 0; a < 3 && status == S7COMMPLUS_OK; a++) {
        if (obj->present[a]) status = add_streams(obj->values[a].data, obj->values[a].size, &s);
    }
    if (status != S7COMMPLUS_OK || s.count == 0) {
        streams_free(&s);
        free(name);
        return status;
    }
    block parsed;
    memset(&parsed, 0, sizeof parsed);
    status = is_area ? for_area(&s, &parsed) : for_block(&s, &parsed);
    streams_free(&s);
    if (status == S7COMMPLUS_ERR_NO_MEMORY) {
        block_clear(&parsed);
        free(name);
        return status;
    }
    if (status != S7COMMPLUS_OK) { /* a corrupt document: the object is skipped */
        block_clear(&parsed);
        free(name);
        return S7COMMPLUS_OK;
    }
    parsed.rid = rid;
    if (is_area) {
        free(name);
        for (size_t i = 0; i < c->area_count; i++) {
            if (c->areas[i].rid == rid) { /* replaced in its place, as a dict does */
                block_clear(&c->areas[i]);
                c->areas[i] = parsed;
                return S7COMMPLUS_OK;
            }
        }
        if (!grow((void **)&c->areas, &c->area_capacity, c->area_count, sizeof *c->areas)) {
            block_clear(&parsed);
            return S7COMMPLUS_ERR_NO_MEMORY;
        }
        c->areas[c->area_count++] = parsed;
        return S7COMMPLUS_OK;
    }
    if (strmap_get(&c->block_index, name, &index)) {
        free(name);
        block_clear(&c->blocks[index]);
        parsed.name = c->blocks[index].name;
        c->blocks[index] = parsed;
        return S7COMMPLUS_OK;
    }
    if (!grow((void **)&c->blocks, &c->block_capacity, c->block_count, sizeof *c->blocks) ||
        !strmap_add(&c->block_index, name, c->block_count)) {
        block_clear(&parsed);
        free(name);
        return S7COMMPLUS_ERR_NO_MEMORY;
    }
    parsed.name = name;
    c->blocks[c->block_count++] = parsed;
    return S7COMMPLUS_OK;
}

/* The objects of an EXPLORE reply in the order CommentCollector.add takes them. */
static s7commplus_status walk_objects(const uint8_t *reply, size_t size,
                                      s7commplus_status (*visit)(void *context, const s7cp_py_obj *obj), void *context) {
    size_t position = 0;
    uint64_t return_value;
    if (!s7cp_py_vlq(reply, size, &position, 1, &return_value)) return S7COMMPLUS_ERR_MALFORMED;
    while (position < size && reply[position] != 0xa1u) position++;
    s7cp_py_obj *objects = NULL;
    size_t count = 0;
    if (position < size) {
        int parsed = s7cp_py_object_list(reply, size, position, s7commplus_comment_attributes, 3, &objects, &count);
        if (parsed == 0) return S7COMMPLUS_ERR_MALFORMED;
        if (parsed < 0) return S7COMMPLUS_ERR_NO_MEMORY;
    }
    /* breadth first: a queue of the objects still to look at */
    const s7cp_py_obj **queue = malloc((count ? count : 1) * sizeof *queue);
    size_t head = 0, tail = 0, capacity = count ? count : 1;
    s7commplus_status status = queue != NULL ? S7COMMPLUS_OK : S7COMMPLUS_ERR_NO_MEMORY;
    for (size_t i = 0; i < count && status == S7COMMPLUS_OK; i++) queue[tail++] = &objects[i];
    while (head < tail && status == S7COMMPLUS_OK) {
        const s7cp_py_obj *obj = queue[head++];
        if (tail + obj->child_count > capacity) {
            size_t next = capacity;
            while (tail + obj->child_count > next) next *= 2;
            const s7cp_py_obj **grown = realloc(queue, next * sizeof *grown);
            if (grown == NULL) {
                status = S7COMMPLUS_ERR_NO_MEMORY;
                break;
            }
            queue = grown;
            capacity = next;
        }
        for (size_t i = 0; i < obj->child_count; i++) queue[tail++] = &obj->children[i];
        status = visit(context, obj);
    }
    free(queue);
    s7cp_py_objects_free(objects, count, 3);
    return status;
}

/* CommentCollector.add */
static s7commplus_status collector_add(collector *c, const uint8_t *reply, size_t size) {
    return walk_objects(reply, size, collect_object, c);
}

typedef struct candidate_walk {
    s7cp_comment_candidate_fn fn;
    void *context;
} candidate_walk;

static s7commplus_status visit_candidate(void *context, const s7cp_py_obj *obj) {
    candidate_walk *walk = context;
    char *name;
    int is_area, is_root;
    S7CP_TRY(comment_candidate(obj, &name, &is_area, &is_root));
    if (name == NULL) return S7COMMPLUS_OK;
    s7cp_comment_candidate found;
    found.rid = obj->relation_id;
    found.class_id = obj->class_id;
    found.name = name;
    found.area = is_area;
    found.root = is_root;
    for (size_t a = 0; a < 3; a++) {
        found.documents[a] = obj->present[a] ? obj->values[a].data : NULL;
        found.document_sizes[a] = obj->present[a] ? obj->values[a].size : 0;
    }
    walk->fn(walk->context, &found);
    free(name);
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_comment_candidates(const uint8_t *reply, size_t size, s7cp_comment_candidate_fn fn,
                                          void *context) {
    candidate_walk walk = {fn, context};
    return walk_objects(reply, size, visit_candidate, &walk);
}

/* ------------------------------------------------------------------------------------ */
/* Resolving (comments._Resolver)                                                         */

typedef struct resolver {
    collector *c;
    size_t max_comments, max_depth, count;
    size_t *resolving; /* the blocks on the way down */
    size_t resolving_count;
    cmap **resolved; /* per block, once */
} resolver;

static s7commplus_status merge(resolver *r, cmap *comments, char *name_path, const texts *t) {
    int added;
    s7commplus_status status = S7COMMPLUS_OK;
    entry *e = cmap_entry(comments, name_path, &added, &status);
    if (e == NULL) return status;
    if (added && ++r->count > r->max_comments) return S7COMMPLUS_ERR_RANGE;
    return texts_update(&e->texts, t);
}

static block *find_block(resolver *r, const char *name, size_t *index) {
    if (name == NULL || !strmap_get(&r->c->block_index, name, index)) return NULL;
    return &r->c->blocks[*index];
}

static s7commplus_status resolve_block(resolver *r, size_t index, cmap **out);

/* _resolve_id_path: the dotted name path of a LineComm id path, NULL when it names none. */
static char *resolve_id_path(resolver *r, mlist *members, const char *id_path, int *oom) {
    s7cp_buf names;
    s7cp_buf_init(&names);
    const char *segment = id_path;
    int first = 1;
    for (;;) {
        const char *end = strchr(segment, ':');
        size_t length = end != NULL ? (size_t)(end - segment) : strlen(segment);
        /* (\d{1,10})(\[-?\d{1,10}(?:,-?\d{1,10})*])? */
        size_t digits = 0;
        while (digits < length && segment[digits] >= '0' && segment[digits] <= '9') digits++;
        size_t index_start = digits, index_commas = 0;
        int valid = digits >= 1 && digits <= 10;
        if (valid && digits < length) {
            size_t p = digits;
            valid = segment[p++] == '[';
            while (valid) {
                if (p < length && segment[p] == '-') p++;
                size_t n = 0;
                while (p < length && segment[p] >= '0' && segment[p] <= '9') {
                    p++;
                    n++;
                }
                valid = n >= 1 && n <= 10 && p < length;
                if (!valid) break;
                if (segment[p] == ']') {
                    valid = p + 1 == length;
                    break;
                }
                valid = segment[p++] == ',';
                index_commas++;
            }
        }
        if (!valid) break;
        int64_t member_id = 0;
        for (size_t i = 0; i < digits; i++) member_id = member_id * 10 + (segment[i] - '0');
        const member *found = mlist_find(members, member_id, oom);
        if (found == NULL) break;
        int has_index = index_start < length;
        if (has_index && index_commas + 1 != found->dimensions) break;
        if (!first) s7cp_buf_u8(&names, '.');
        s7cp_buf_append(&names, found->name, strlen(found->name));
        s7cp_buf_append(&names, segment + index_start, length - index_start);
        first = 0;
        if (found->fields.count > 0 || strcmp(found->data_type + found->prefix_end, "Struct") == 0) {
            members = (mlist *)&found->fields;
        } else {
            const char *type = found->referenced_type != NULL && found->referenced_type[0] != '\0'
                                   ? found->referenced_type
                                   : found->element_type;
            size_t index;
            block *b = find_block(r, type, &index);
            static mlist none;
            members = b != NULL ? &b->interface.members : &none;
        }
        if (end == NULL) {
            s7cp_buf_u8(&names, 0);
            if (names.failed) {
                *oom = 1;
                s7cp_buf_free(&names);
                return NULL;
            }
            return (char *)names.data;
        }
        segment = end + 1;
    }
    s7cp_buf_free(&names);
    return NULL;
}

/* _own_members, with a member typed with a block taking a copy of that block's comments. */
static s7commplus_status typed_copies(resolver *r, const mlist *members, const char *prefix, cmap *comments) {
    for (size_t i = 0; i < members->count; i++) {
        const member *m = &members->items[i];
        char *owner_path = join3(prefix, "", m->name);
        if (owner_path == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
        s7commplus_status status = S7COMMPLUS_OK;
        size_t index;
        if (m->typed_block != NULL && find_block(r, m->typed_block, &index) != NULL) {
            int on_the_way = 0;
            for (size_t k = 0; k < r->resolving_count; k++) on_the_way |= r->resolving[k] == index;
            if (!on_the_way) {
                cmap *typed;
                status = resolve_block(r, index, &typed);
                for (size_t k = 0; k < (status == S7COMMPLUS_OK ? typed->count : 0) && status == S7COMMPLUS_OK; k++) {
                    char *name_path = join3(owner_path, ".", typed->items[k].key);
                    status = name_path != NULL ? merge(r, comments, name_path, &typed->items[k].texts)
                                               : S7COMMPLUS_ERR_NO_MEMORY;
                }
            }
        }
        if (status == S7COMMPLUS_OK && m->typed_block == NULL && strcmp(m->element_type, "Struct") == 0) {
            char *deeper = join3(owner_path, ".", "");
            status = deeper != NULL ? typed_copies(r, &m->fields, deeper, comments) : S7COMMPLUS_ERR_NO_MEMORY;
            free(deeper);
        }
        free(owner_path);
        if (status != S7COMMPLUS_OK) return status;
    }
    return S7COMMPLUS_OK;
}

/* _Resolver.comments */
static s7commplus_status block_comments(resolver *r, block *b, cmap *out) {
    s7commplus_status status = typed_copies(r, &b->interface.members, "", out);
    if (status != S7COMMPLUS_OK) return status;
    size_t index;
    block *source = find_block(r, b->interface.source, &index);
    const cmap *lists[2] = {source != NULL ? &source->line_comments : NULL, &b->line_comments};
    for (size_t l = 0; l < 2; l++) {
        if (lists[l] == NULL) continue;
        for (size_t i = 0; i < lists[l]->count; i++) {
            int oom = 0;
            char *name_path = resolve_id_path(r, &b->interface.members, lists[l]->items[i].key, &oom);
            if (oom) return S7COMMPLUS_ERR_NO_MEMORY;
            if (name_path == NULL) continue;
            if (name_path[0] == '\0') {
                free(name_path);
                continue;
            }
            status = merge(r, out, name_path, &lists[l]->items[i].texts);
            if (status != S7COMMPLUS_OK) return status;
        }
    }
    return S7COMMPLUS_OK;
}

/* _Resolver.block */
static s7commplus_status resolve_block(resolver *r, size_t index, cmap **out) {
    if (r->resolved[index] == NULL) {
        if (r->resolving_count > r->max_depth || r->resolving_count >= RESOLVE_MAX_DEPTH) return S7COMMPLUS_ERR_RANGE;
        cmap *comments = calloc(1, sizeof *comments);
        if (comments == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
        r->resolving[r->resolving_count++] = index;
        s7commplus_status status = block_comments(r, &r->c->blocks[index], comments);
        r->resolving_count--;
        if (status != S7COMMPLUS_OK) {
            cmap_free(comments);
            free(comments);
            return status;
        }
        r->resolved[index] = comments;
    }
    *out = r->resolved[index];
    return S7COMMPLUS_OK;
}

/* _Resolver.program */
static s7commplus_status resolve_program(resolver *r, cmap *result) {
    collector *c = r->c;
    for (size_t i = 0; i < c->root_count; i++) {
        size_t index;
        if (find_block(r, c->roots[i], &index) == NULL) continue;
        cmap *comments;
        s7commplus_status status = resolve_block(r, index, &comments);
        if (status != S7COMMPLUS_OK) return status;
        for (size_t k = 0; k < comments->count; k++) {
            /* a dict display: a repeated name takes the later texts in the earlier place, uncounted */
            char *name_path = join3(c->roots[i], ".", comments->items[k].key);
            if (name_path == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
            int added;
            entry *e = cmap_entry(result, name_path, &added, &status);
            if (e == NULL) return status;
            texts_free(&e->texts);
            status = texts_update(&e->texts, &comments->items[k].texts);
            if (status != S7COMMPLUS_OK) return status;
        }
    }
    for (size_t i = 0; i < c->area_count; i++) {
        cmap comments;
        memset(&comments, 0, sizeof comments);
        s7commplus_status status = block_comments(r, &c->areas[i], &comments);
        const char *area = area_name(c->areas[i].rid);
        for (size_t k = 0; k < comments.count && status == S7COMMPLUS_OK; k++) {
            char *name_path = join3(area, ".", comments.items[k].key);
            status = name_path != NULL ? merge(r, result, name_path, &comments.items[k].texts) : S7COMMPLUS_ERR_NO_MEMORY;
        }
        cmap_free(&comments);
        if (status != S7COMMPLUS_OK) return status;
    }
    return S7COMMPLUS_OK;
}

/* ------------------------------------------------------------------------------------ */
/* The result (comments.Comments)                                                         */

typedef struct layouts {
    size_t **items; /* each a sorted list of offsets, items[i][0] holding its length */
    size_t count, capacity;
} layouts;

struct s7commplus_comments_index {
    strmap names;
    strmap shapes;
    char **shape_keys;
    layouts *shape_layouts;
    size_t shape_count, shape_capacity;
};

typedef struct split {
    char *shape;
    size_t *offsets; /* each index's offset in the shape */
    const char **indexes;
    size_t *index_lengths;
    size_t count;
} split;

static void split_free(split *s) {
    free(s->shape);
    free(s->offsets);
    free(s->indexes);
    free(s->index_lengths);
}

/* _split_indexes: "DB.m[1].s[2,3]" -> "DB.m.s" and [(4, "[1]"), (6, "[2,3]")]. */
static int split_indexes(const char *name, split *out) {
    memset(out, 0, sizeof *out);
    size_t length = strlen(name), brackets = 0;
    for (size_t i = 0; i < length; i++) brackets += name[i] == '[';
    out->shape = malloc(length + 1);
    out->offsets = malloc((brackets + 1) * sizeof *out->offsets);
    out->indexes = malloc((brackets + 1) * sizeof *out->indexes);
    out->index_lengths = malloc((brackets + 1) * sizeof *out->index_lengths);
    if (out->shape == NULL || out->offsets == NULL || out->indexes == NULL || out->index_lengths == NULL) {
        split_free(out);
        return 0;
    }
    size_t shape = 0;
    for (size_t i = 0; i < length;) {
        if (name[i] == '[') {
            const char *close = strchr(name + i + 1, ']');
            if (close != NULL) {
                out->offsets[out->count] = shape;
                out->indexes[out->count] = name + i;
                out->index_lengths[out->count] = (size_t)(close - (name + i)) + 1;
                i += out->index_lengths[out->count];
                out->count++;
                continue;
            }
        }
        out->shape[shape++] = name[i++];
    }
    out->shape[shape] = '\0';
    return 1;
}

static int contains(const size_t *list, size_t count, size_t value) {
    for (size_t i = 0; i < count; i++) {
        if (list[i] == value) return 1;
    }
    return 0;
}

/* Record where an entry's name keeps its indexes. */
static int add_layout(s7commplus_comments_index *index, const char *name) {
    split s;
    if (!split_indexes(name, &s)) return 0;
    size_t *layout = malloc((s.count + 1) * sizeof *layout);
    if (layout == NULL) {
        split_free(&s);
        return 0;
    }
    size_t used = 0;
    for (size_t i = 0; i < s.count; i++) {
        if (!contains(layout + 1, used, s.offsets[i])) layout[1 + used++] = s.offsets[i];
    }
    layout[0] = used; /* offsets only grow, so the list is sorted */
    size_t shape;
    if (!strmap_get(&index->shapes, s.shape, &shape)) {
        if (!grow((void **)&index->shape_keys, &index->shape_capacity, index->shape_count, sizeof *index->shape_keys)) {
            goto fail;
        }
        layouts *grown = realloc(index->shape_layouts, index->shape_capacity * sizeof *grown);
        if (grown == NULL) goto fail;
        index->shape_layouts = grown;
        shape = index->shape_count;
        index->shape_keys[shape] = s.shape;
        memset(&index->shape_layouts[shape], 0, sizeof index->shape_layouts[shape]);
        if (!strmap_add(&index->shapes, s.shape, shape)) goto fail;
        index->shape_count++;
        s.shape = NULL; /* kept as the key */
    }
    layouts *list = &index->shape_layouts[shape];
    for (size_t i = 0; i < list->count; i++) {
        if (list->items[i][0] == used && memcmp(list->items[i] + 1, layout + 1, used * sizeof *layout) == 0) {
            free(layout);
            split_free(&s);
            return 1;
        }
    }
    if (!grow((void **)&list->items, &list->capacity, list->count, sizeof *list->items)) goto fail;
    list->items[list->count++] = layout;
    split_free(&s);
    return 1;
fail:
    free(layout);
    split_free(&s);
    return 0;
}

static void index_free(s7commplus_comments_index *index) {
    if (index == NULL) return;
    strmap_free(&index->names);
    strmap_free(&index->shapes);
    for (size_t i = 0; i < index->shape_count; i++) {
        free(index->shape_keys[i]);
        for (size_t k = 0; k < index->shape_layouts[i].count; k++) free(index->shape_layouts[i].items[k]);
        free(index->shape_layouts[i].items);
    }
    free(index->shape_keys);
    free(index->shape_layouts);
    free(index);
}

void s7commplus_comments_free(s7commplus_comments *comments) {
    if (comments == NULL) return;
    for (size_t i = 0; i < comments->count; i++) {
        s7commplus_comment *e = &comments->entries[i];
        free(e->name);
        for (size_t k = 0; k < e->text_count; k++) {
            free(e->texts[k].language);
            free(e->texts[k].text);
        }
        free(e->texts);
    }
    free(comments->entries);
    for (size_t i = 0; i < comments->language_count; i++) free(comments->languages[i]);
    free(comments->languages);
    index_free(comments->index);
    memset(comments, 0, sizeof *comments);
}

/* Comments(entries): each entry's texts in the order of languages_present. */
static s7commplus_status build_result(cmap *entries, s7commplus_comments *out) {
    memset(out, 0, sizeof *out);
    size_t capacity = 0;
    for (size_t i = 0; i < entries->count; i++) {
        texts *t = &entries->items[i].texts;
        for (size_t k = 0; k < t->count; k++) {
            int known = 0;
            for (size_t l = 0; l < out->language_count && !known; l++) {
                known = strcmp(out->languages[l], t->items[k].language) == 0;
            }
            if (known) continue;
            char *copy = dup(t->items[k].language);
            if (copy == NULL || !grow((void **)&out->languages, &capacity, out->language_count, sizeof *out->languages)) {
                free(copy);
                return S7COMMPLUS_ERR_NO_MEMORY;
            }
            out->languages[out->language_count++] = copy;
        }
    }
    out->index = calloc(1, sizeof *out->index);
    out->entries = calloc(entries->count ? entries->count : 1, sizeof *out->entries);
    if (out->index == NULL || out->entries == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    for (size_t i = 0; i < entries->count; i++) {
        texts *t = &entries->items[i].texts;
        if (t->count == 0) continue;
        s7commplus_comment *e = &out->entries[out->count];
        e->texts = calloc(t->count, sizeof *e->texts);
        if (e->texts == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
        e->name = entries->items[i].key;
        entries->items[i].key = NULL;
        out->count++;
        for (size_t l = 0; l < out->language_count; l++) {
            s7commplus_comment_text *found = texts_find(t, out->languages[l]);
            if (found == NULL) continue;
            e->texts[e->text_count++] = *found;
            found->language = NULL;
            found->text = NULL;
        }
        if (!strmap_add(&out->index->names, e->name, out->count - 1) || !add_layout(out->index, e->name)) {
            return S7COMMPLUS_ERR_NO_MEMORY;
        }
    }
    return S7COMMPLUS_OK;
}

static s7commplus_status collect_resolve(collector *collected, s7commplus_status status, size_t max_comments,
                                         size_t max_depth, s7commplus_comments *comments);

s7commplus_status s7commplus_collect_comments(const uint8_t *reply, size_t size, size_t max_comments, size_t max_depth,
                                              s7commplus_comments *comments) {
    if (comments == NULL || (reply == NULL && size > 0)) return S7COMMPLUS_ERR_ARGUMENT;
    memset(comments, 0, sizeof *comments);
    collector c;
    memset(&c, 0, sizeof c);
    s7commplus_status status = collector_add(&c, reply, size);
    return collect_resolve(&c, status, max_comments, max_depth, comments);
}

/* Resolve the collector's comments into `comments` (when `status` is OK) and free it. */
static s7commplus_status collect_resolve(collector *collected, s7commplus_status status, size_t max_comments,
                                         size_t max_depth, s7commplus_comments *comments) {
    collector c = *collected;
    resolver r = {&c, max_comments, max_depth, 0, NULL, 0, NULL};
    cmap result;
    memset(&result, 0, sizeof result);
    if (status == S7COMMPLUS_OK) {
        size_t depth = (max_depth < RESOLVE_MAX_DEPTH ? max_depth : RESOLVE_MAX_DEPTH) + 2;
        r.resolving = malloc(depth * sizeof *r.resolving);
        r.resolved = calloc(c.block_count ? c.block_count : 1, sizeof *r.resolved);
        status = r.resolving != NULL && r.resolved != NULL ? resolve_program(&r, &result) : S7COMMPLUS_ERR_NO_MEMORY;
    }
    if (status == S7COMMPLUS_OK) status = build_result(&result, comments);
    if (status != S7COMMPLUS_OK) s7commplus_comments_free(comments);
    cmap_free(&result);
    if (r.resolved != NULL) {
        for (size_t i = 0; i < c.block_count; i++) {
            if (r.resolved[i] != NULL) {
                cmap_free(r.resolved[i]);
                free(r.resolved[i]);
            }
        }
    }
    free(r.resolved);
    free(r.resolving);
    collector_free(&c);
    return status;
}

/* ------------------------------------------------------------------------------------ */
/* Lookups                                                                                */

static const s7commplus_comment *entry_named(const s7commplus_comments *comments, const char *name) {
    size_t index;
    if (comments == NULL || comments->index == NULL || name == NULL) return NULL;
    return strmap_get(&comments->index->names, name, &index) ? &comments->entries[index] : NULL;
}

const char *s7commplus_comments_get(const s7commplus_comments *comments, const char *name) {
    const s7commplus_comment *e = entry_named(comments, name);
    return e != NULL && e->text_count > 0 ? e->texts[0].text : NULL;
}

typedef struct candidate {
    const size_t *layout; /* [length, offsets...] */
    size_t *dropped;      /* the dropped positions counted from the last index, sorted */
    size_t dropped_count;
} candidate;

static int compare_candidates(const void *a, const void *b) {
    const candidate *x = a, *y = b;
    if (x->layout[0] != y->layout[0]) return x->layout[0] > y->layout[0] ? -1 : 1;
    for (size_t i = 0; i < x->dropped_count && i < y->dropped_count; i++) {
        if (x->dropped[i] != y->dropped[i]) return x->dropped[i] < y->dropped[i] ? -1 : 1;
    }
    if (x->dropped_count != y->dropped_count) return x->dropped_count < y->dropped_count ? -1 : 1;
    return 0;
}

static int compare_sizes(const void *a, const void *b) {
    size_t x = *(const size_t *)a, y = *(const size_t *)b;
    return x < y ? -1 : x > y;
}

/* Comments.languages: the nearest name's text for each language. */
size_t s7commplus_comments_languages(const s7commplus_comments *comments, const char *name,
                                     s7commplus_comment_text *out, size_t capacity) {
    if (comments == NULL || comments->index == NULL || name == NULL) return 0;
    split s;
    if (!split_indexes(name, &s)) return 0;
    size_t shape, found = 0;
    if (!strmap_get(&comments->index->shapes, s.shape, &shape)) {
        split_free(&s);
        return 0;
    }
    const layouts *list = &comments->index->shape_layouts[shape];
    candidate *candidates = calloc(list->count ? list->count : 1, sizeof *candidates);
    size_t candidate_count = 0;
    /* merged {language: text}, the nearest first; borrowed */
    s7commplus_comment_text *merged = calloc(comments->language_count ? comments->language_count : 1, sizeof *merged);
    size_t merged_count = 0;
    char *rebuilt = malloc(strlen(name) + 1);
    if (candidates == NULL || merged == NULL || rebuilt == NULL) goto done;
    for (size_t i = 0; i < list->count; i++) {
        const size_t *layout = list->items[i];
        int fits = 1;
        for (size_t k = 0; k < layout[0] && fits; k++) fits = contains(s.offsets, s.count, layout[1 + k]);
        if (!fits) continue;
        candidate *cand = &candidates[candidate_count];
        cand->layout = layout;
        cand->dropped = malloc((s.count ? s.count : 1) * sizeof *cand->dropped);
        if (cand->dropped == NULL) goto done;
        candidate_count++;
        for (size_t k = 0; k < s.count; k++) {
            if (!contains(layout + 1, layout[0], s.offsets[k])) cand->dropped[cand->dropped_count++] = s.count - 1 - k;
        }
        qsort(cand->dropped, cand->dropped_count, sizeof *cand->dropped, compare_sizes);
    }
    qsort(candidates, candidate_count, sizeof *candidates, compare_candidates);
    for (size_t i = 0; i < candidate_count; i++) {
        /* put the indexes the layout keeps back into the shape */
        size_t at = 0, last = 0;
        for (size_t k = 0; k < s.count; k++) {
            if (!contains(candidates[i].layout + 1, candidates[i].layout[0], s.offsets[k])) continue;
            memcpy(rebuilt + at, s.shape + last, s.offsets[k] - last);
            at += s.offsets[k] - last;
            memcpy(rebuilt + at, s.indexes[k], s.index_lengths[k]);
            at += s.index_lengths[k];
            last = s.offsets[k];
        }
        strcpy(rebuilt + at, s.shape + last);
        const s7commplus_comment *e = entry_named(comments, rebuilt);
        if (e == NULL) continue;
        for (size_t t = 0; t < e->text_count; t++) {
            int known = 0;
            for (size_t m = 0; m < merged_count && !known; m++) known = strcmp(merged[m].language, e->texts[t].language) == 0;
            if (!known && merged_count < comments->language_count) merged[merged_count++] = e->texts[t];
        }
    }
    found = merged_count;
    for (size_t i = 0; i < merged_count && i < capacity; i++) out[i] = merged[i];
done:
    for (size_t i = 0; i < candidate_count; i++) free(candidates[i].dropped);
    free(candidates);
    free(merged);
    free(rebuilt);
    split_free(&s);
    return found;
}

const char *s7commplus_comments_find(const s7commplus_comments *comments, const char *name, const char *language) {
    if (comments == NULL || comments->language_count == 0) return NULL;
    s7commplus_comment_text *texts_found = calloc(comments->language_count, sizeof *texts_found);
    if (texts_found == NULL) return NULL;
    size_t count = s7commplus_comments_languages(comments, name, texts_found, comments->language_count);
    const char *result = NULL;
    if (language != NULL) {
        for (size_t i = 0; i < count && result == NULL; i++) {
            if (strcmp(texts_found[i].language, language) == 0) result = texts_found[i].text;
        }
    } else {
        for (size_t l = 0; l < comments->language_count && result == NULL; l++) {
            for (size_t i = 0; i < count && result == NULL; i++) {
                if (strcmp(texts_found[i].language, comments->languages[l]) == 0) result = texts_found[i].text;
            }
        }
    }
    free(texts_found);
    return result;
}

/* ------------------------------------------------------------------------------------ */
/* The decoder oracle's collector of documents                                            */

static const s7commplus_preset PRESET_INTERFACE = {0, "IntfDesc", 0};
static const s7commplus_preset PRESET_LINE_COMMENTS = {0, "LineComm", 0};
static const s7commplus_preset PRESET_TAGS = {0, "IntfDescTag", 0};
static const s7commplus_preset PRESET_TAG_COMMENTS = {0, "TagLineComm", 0};

/* The non-empty documents as streams; they borrow the texts. */
static void document_streams(const char *const texts[2], const size_t sizes[2], const s7commplus_preset *kinds[2],
                             stream items[2], streams *out) {
    out->items = items;
    out->count = 0;
    out->capacity = 2;
    for (size_t i = 0; i < 2; i++) {
        if (sizes[i] == 0) continue;
        items[out->count].preset = kinds[i];
        items[out->count].text = (char *)texts[i];
        items[out->count].size = sizes[i];
        out->count++;
    }
}

s7commplus_status s7cp_comments_from_documents(const s7cp_comment_document *documents, size_t count, size_t max_comments,
                                               size_t max_depth, s7commplus_comments *comments) {
    memset(comments, 0, sizeof *comments);
    collector c;
    memset(&c, 0, sizeof c);
    s7commplus_status status = S7COMMPLUS_OK;
    for (size_t d = 0; d < count && status == S7COMMPLUS_OK; d++) {
        const s7cp_comment_document *doc = &documents[d];
        stream items[2];
        streams st;
        block parsed;
        memset(&parsed, 0, sizeof parsed);
        if (doc->kind == S7CP_COMMENT_AREA) {
            if (doc->area >= sizeof AREAS / sizeof AREAS[0]) return S7COMMPLUS_ERR_ARGUMENT;
            const s7commplus_preset *kinds[2] = {&PRESET_TAGS, &PRESET_TAG_COMMENTS};
            document_streams(doc->texts, doc->sizes, kinds, items, &st);
            if (st.count == 0) continue;
            s7commplus_status parsed_status = for_area(&st, &parsed);
            if (parsed_status == S7COMMPLUS_ERR_NO_MEMORY) status = parsed_status;
            if (parsed_status != S7COMMPLUS_OK) {
                block_clear(&parsed);
                continue;
            }
            parsed.rid = AREAS[doc->area].rid;
            size_t i = 0;
            while (i < c.area_count && c.areas[i].rid != parsed.rid) i++;
            if (i < c.area_count) {
                block_clear(&c.areas[i]);
                c.areas[i] = parsed;
            } else if (grow((void **)&c.areas, &c.area_capacity, c.area_count, sizeof *c.areas)) {
                c.areas[c.area_count++] = parsed;
            } else {
                block_clear(&parsed);
                status = S7COMMPLUS_ERR_NO_MEMORY;
            }
            continue;
        }
        if (doc->name[0] == '\0') continue;
        size_t index;
        if (doc->kind == S7CP_COMMENT_DATA_BLOCK && !strmap_get(&c.root_index, doc->name, &index)) {
            char *root = dup(doc->name);
            if (root == NULL || !grow((void **)&c.roots, &c.root_capacity, c.root_count, sizeof *c.roots) ||
                !strmap_add(&c.root_index, root, c.root_count)) {
                free(root);
                status = S7COMMPLUS_ERR_NO_MEMORY;
                break;
            }
            c.roots[c.root_count++] = root;
        }
        const s7commplus_preset *kinds[2] = {&PRESET_INTERFACE, &PRESET_LINE_COMMENTS};
        document_streams(doc->texts, doc->sizes, kinds, items, &st);
        if (st.count == 0) continue;
        s7commplus_status parsed_status = for_block(&st, &parsed);
        if (parsed_status == S7COMMPLUS_ERR_NO_MEMORY) status = parsed_status;
        if (parsed_status != S7COMMPLUS_OK) {
            block_clear(&parsed);
            continue;
        }
        if (strmap_get(&c.block_index, doc->name, &index)) {
            block_clear(&c.blocks[index]);
            parsed.name = c.blocks[index].name;
            c.blocks[index] = parsed;
            continue;
        }
        parsed.name = dup(doc->name);
        if (parsed.name == NULL || !grow((void **)&c.blocks, &c.block_capacity, c.block_count, sizeof *c.blocks) ||
            !strmap_add(&c.block_index, parsed.name, c.block_count)) {
            free(parsed.name);
            block_clear(&parsed);
            status = S7COMMPLUS_ERR_NO_MEMORY;
            break;
        }
        c.blocks[c.block_count++] = parsed;
    }
    return collect_resolve(&c, status, max_comments, max_depth, comments);
}

s7commplus_status s7cp_resolve_id_path_of(const char *xml, size_t size, const char *types_xml, size_t types_size,
                                          const char *id_path, char **name) {
    *name = NULL;
    interface main_interface;
    S7CP_TRY(interface_from_xml(xml, size, INTERFACE_MAX_MEMBERS, INTERFACE_MAX_DEPTH, &main_interface));
    collector c;
    memset(&c, 0, sizeof c);
    s7commplus_status status = S7COMMPLUS_OK;
    if (types_xml != NULL) {
        /* The types document must parse even when nothing references it. */
        interface check;
        status = interface_from_xml(types_xml, types_size, INTERFACE_MAX_MEMBERS, INTERFACE_MAX_DEPTH, &check);
        if (status == S7COMMPLUS_OK) interface_free(&check);
        for (size_t i = 0; i < main_interface.reference_count && status == S7COMMPLUS_OK; i++) {
            block typed;
            memset(&typed, 0, sizeof typed);
            status = interface_from_xml(types_xml, types_size, INTERFACE_MAX_MEMBERS, INTERFACE_MAX_DEPTH, &typed.interface);
            if (status != S7COMMPLUS_OK) break;
            typed.name = dup(main_interface.references[i]);
            if (typed.name == NULL || !grow((void **)&c.blocks, &c.block_capacity, c.block_count, sizeof *c.blocks) ||
                !strmap_add(&c.block_index, typed.name, c.block_count)) {
                free(typed.name);
                block_clear(&typed);
                status = S7COMMPLUS_ERR_NO_MEMORY;
                break;
            }
            c.blocks[c.block_count++] = typed;
        }
    }
    if (status == S7COMMPLUS_OK) {
        resolver r = {&c, S7COMMPLUS_COMMENTS_MAX_COMMENTS, S7COMMPLUS_COMMENTS_MAX_DEPTH, 0, NULL, 0, NULL};
        int oom = 0;
        *name = resolve_id_path(&r, &main_interface.members, id_path, &oom);
        if (oom) status = S7COMMPLUS_ERR_NO_MEMORY;
    }
    interface_free(&main_interface);
    collector_free(&c);
    return status;
}
