/* Block properties from an EXPLORE of the block (s7commplus block_properties.py). */
#include "s7commplus/block.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "codec.h"
#include "s7commplus/blob.h"
#include "text.h"
#include "s7commplus/typeinfo.h"
#include "typeinfo_internal.h"
#include "xml.h"

#define ID_OBJECT_VARIABLE_TYPE_NAME 233u
#define ID_BLOCK_BLOCK_NUMBER 2521u
#define ID_BLOCK_BLOCK_LANGUAGE 2523u
#define ID_BLOCK_LOAD_MEMORY 2454u
#define ID_BLOCK_WORK_MEMORY 2451u
#define ID_BLOCK_CODE_MODIFIED 2453u
#define ID_BLOCK_INTERFACE_MODIFIED 2543u
#define ID_BLOCK_DATA_MODIFIED 2529u
#define ID_BLOCK_LAST_LOADED 8067u
#define ID_AS_OBJECT_ES_TITLE 4287u
#define ID_AS_OBJECT_ES_COMMENT 4288u
#define ID_BLOCK_IDENT_ES 2449u
#define ID_DB_TYPE_INFO_RID 7833u
#define ELEMENT_RELATION 0xa4u

const uint32_t s7commplus_block_property_attributes[] = {
    ID_OBJECT_VARIABLE_TYPE_NAME, ID_BLOCK_BLOCK_NUMBER,       ID_BLOCK_BLOCK_LANGUAGE, ID_BLOCK_LOAD_MEMORY,
    ID_BLOCK_WORK_MEMORY,         ID_BLOCK_CODE_MODIFIED,      ID_BLOCK_INTERFACE_MODIFIED, ID_BLOCK_DATA_MODIFIED,
    ID_BLOCK_LAST_LOADED,         ID_AS_OBJECT_ES_TITLE,       ID_AS_OBJECT_ES_COMMENT, ID_BLOCK_IDENT_ES,
    ID_DB_TYPE_INFO_RID,
};
const size_t s7commplus_block_property_attribute_count =
    sizeof s7commplus_block_property_attributes / sizeof s7commplus_block_property_attributes[0];

/* The block type of each ClassId seen for a block object. */
static const struct {
    uint32_t class_id;
    const char *type;
} BLOCK_CLASSES[] = {{2574u, "DB"}, {2578u, "FB"}, {2579u, "FC"}, {2640u, "OB"}, {2647u, "OB"}};

/* Microsoft's [MS-LCID], the languages a TIA project is most likely to use. */
static const struct {
    uint32_t lcid;
    const char *tag;
} LANGUAGE_TAGS[] = {
    {1028, "zh-TW"}, {1029, "cs-CZ"}, {1030, "da-DK"}, {1031, "de-DE"}, {1032, "el-GR"}, {1033, "en-US"},
    {1034, "es-ES"}, {1035, "fi-FI"}, {1036, "fr-FR"}, {1038, "hu-HU"}, {1040, "it-IT"}, {1041, "ja-JP"},
    {1042, "ko-KR"}, {1043, "nl-NL"}, {1044, "nb-NO"}, {1045, "pl-PL"}, {1046, "pt-BR"}, {1048, "ro-RO"},
    {1049, "ru-RU"}, {1051, "sk-SK"}, {1053, "sv-SE"}, {1055, "tr-TR"}, {1060, "sl-SI"}, {2052, "zh-CN"},
    {2057, "en-GB"}, {2067, "nl-BE"}, {2070, "pt-PT"}, {3082, "es-ES"},
};

/* s7commplus protocol.BlockLanguage */
static const struct {
    uint32_t code;
    const char *name;
} LANGUAGES[] = {
    {0, "UNDEF"},       {1, "STL"},       {2, "LAD"},        {3, "FBD"},           {4, "SCL"},
    {5, "DB"},          {6, "GRAPH"},     {7, "SDB"},        {8, "CPU_DB"},        {17, "CPU_SDB"},
    {21, "C_FOR_S7"},   {22, "HIGRAPH"},  {23, "CFC"},       {24, "SFC"},          {29, "S7_PDIAG"},
    {31, "RSE"},        {32, "F_STL"},    {33, "F_LAD"},     {34, "F_FBD"},        {35, "F_DB"},
    {36, "F_CALL"},     {37, "TECHNO_DB"}, {38, "F_LAD_LIB"}, {39, "F_FDB_LIB"},   {41, "CLASSIC_ENCRYPTION"},
    {50, "FCP"},        {100, "LAD_IEC"}, {101, "FBD_IEC"},  {102, "FLD"},         {201, "MOTION_DB"},
    {300, "GRAPH_ACTIONS"}, {301, "GRAPH_SEQUENCE"}, {303, "GRAPH_ADDINFOS"}, {310, "GRAPH_PLUS"}, {400, "MC7PLUS"},
};

const char *s7commplus_language_tag(uint32_t lcid) {
    for (size_t i = 0; i < sizeof LANGUAGE_TAGS / sizeof LANGUAGE_TAGS[0]; i++) {
        if (LANGUAGE_TAGS[i].lcid == lcid) return LANGUAGE_TAGS[i].tag;
    }
    return NULL;
}

const char *s7commplus_block_language_name(uint32_t code) {
    for (size_t i = 0; i < sizeof LANGUAGES / sizeof LANGUAGES[0]; i++) {
        if (LANGUAGES[i].code == code) return LANGUAGES[i].name;
    }
    return NULL;
}

const char *s7commplus_db_kind_name(s7commplus_db_kind kind) {
    switch (kind) {
    case S7COMMPLUS_DB_KIND_GLOBAL: return "global";
    case S7COMMPLUS_DB_KIND_INSTANCE: return "instance";
    case S7COMMPLUS_DB_KIND_UDT: return "udt";
    case S7COMMPLUS_DB_KIND_UNKNOWN: return "unknown";
    case S7COMMPLUS_DB_KIND_NONE: break;
    }
    return NULL;
}

static void free_texts(s7commplus_block_text *texts, size_t count) {
    for (size_t i = 0; i < count; i++) {
        free(texts[i].language);
        free(texts[i].text);
    }
    free(texts);
}

void s7commplus_block_properties_free(s7commplus_block_properties *p) {
    if (p == NULL) return;
    free(p->name);
    free_texts(p->titles, p->title_count);
    free_texts(p->comments, p->comment_count);
    free(p->author);
    free(p->family);
    free(p->user_defined_id);
    free(p->version);
    free(p->db_type_name);
    free(p->datablock_type);
    memset(p, 0, sizeof *p);
}

/* Where an attribute's PValue starts (the first occurrence, as setdefault keeps). */
typedef struct found {
    int present;
    uint8_t flags, datatype;
    size_t offset;
} found;

#define ATTRIBUTE_SLOTS 13

static int slot_of(uint32_t attribute) {
    for (size_t i = 0; i < ATTRIBUTE_SLOTS; i++) {
        if (s7commplus_block_property_attributes[i] == attribute) return (int)i;
    }
    return -1;
}

/* Whether the codec can read a PValue with this header (block_properties._decodable). */
static int decodable(uint8_t flags, uint8_t datatype) {
    unsigned kind = flags & 0x70u;
    if (kind != 0x00 && kind != 0x10 && kind != 0x20 && kind != 0x40) return 0;
    if (kind == 0x40) return datatype == S7COMMPLUS_DT_BLOB || datatype == S7COMMPLUS_DT_WSTRING;
    return datatype <= S7COMMPLUS_DT_WSTRING || datatype == S7COMMPLUS_DT_S7STRING || datatype == S7COMMPLUS_DT_STRUCT;
}

/* --- The objects inside the block, skipped as s7commplus typeinfo.parse_object reads them ---
 *
 * decode_pvalue_to_bytes returns a fixed-size value or a string cut short as it is and
 * moves past the end of the reply; the walk then finds the block unterminated. Any other
 * failure inside such an object makes the reference give up on the rest of the block. */

#define MAX_NESTING 200u

static int py_vlq(const uint8_t *d, size_t n, size_t *pos, int kind, uint64_t *value) {
    if (*pos >= n) return 0;
    s7cp_reader reader = s7cp_reader_make(d, n);
    reader.offset = *pos;
    s7commplus_status status;
    if (kind == 0) {
        uint32_t v = 0;
        status = s7cp_read_vlq_u32(&reader, &v);
        *value = v;
    } else if (kind == 1) {
        status = s7cp_read_vlq_u64(&reader, value);
    } else if (kind == 2) {
        int32_t v;
        status = s7cp_read_vlq_i32(&reader, &v);
        *value = 0;
    } else {
        int64_t v;
        status = s7cp_read_vlq_i64(&reader, &v);
        *value = 0;
    }
    if (status != S7COMMPLUS_OK) return 0;
    *pos = reader.offset;
    return 1;
}

/* codec.decode_blob_element */
static int py_blob(const uint8_t *d, size_t n, size_t *pos) {
    uint64_t root, flags, length;
    if (!py_vlq(d, n, pos, 0, &root)) return 0;
    if (root > 1) {
        if (*pos + 8 > n) return 0;
        *pos += 8;
        if (!py_vlq(d, n, pos, 0, &flags) || (flags != 0x02 && flags != 0x03 && flags != 0x83)) return 0;
    }
    if (!py_vlq(d, n, pos, 0, &length) || *pos + length > n) return 0;
    *pos += (size_t)length;
    return 1;
}

static size_t py_element_size(uint8_t datatype) {
    switch (datatype) {
    case S7COMMPLUS_DT_BOOL: case S7COMMPLUS_DT_USINT: case S7COMMPLUS_DT_BYTE: case S7COMMPLUS_DT_SINT: return 1;
    case S7COMMPLUS_DT_UINT: case S7COMMPLUS_DT_WORD: case S7COMMPLUS_DT_INT: return 2;
    case S7COMMPLUS_DT_REAL: case S7COMMPLUS_DT_DWORD: case S7COMMPLUS_DT_RID: return 4;
    case S7COMMPLUS_DT_LREAL: case S7COMMPLUS_DT_TIMESTAMP: case S7COMMPLUS_DT_LWORD: return 8;
    default: return 0;
    }
}

static int py_vlq_kind(uint8_t datatype) {
    if (datatype == S7COMMPLUS_DT_ULINT) return 1;
    if (datatype == S7COMMPLUS_DT_DINT) return 2;
    if (datatype == S7COMMPLUS_DT_LINT || datatype == S7COMMPLUS_DT_TIMESPAN) return 3;
    return 0;
}

/* Where decode_pvalue_to_bytes leaves the offset (possibly past the end); 0 when it raises. */
static int py_value(const uint8_t *d, size_t n, size_t *pos, unsigned depth) {
    if (depth > MAX_NESTING || *pos + 2 > n) return 0;
    uint8_t flags = d[*pos], datatype = d[*pos + 1];
    unsigned kind = flags & 0x70u;
    *pos += 2;
    uint64_t value;
    if (kind == 0x40) {
        if (datatype != S7COMMPLUS_DT_BLOB && datatype != S7COMMPLUS_DT_WSTRING) return 0;
        uint64_t keys[64];
        size_t key_count = 0;
        for (;;) {
            if (!py_vlq(d, n, pos, 0, &value)) return 0;
            if (value == 0) return 1;
            for (size_t i = 0; i < key_count; i++) {
                if (keys[i] == value) return 0;
            }
            if (key_count < 64) keys[key_count++] = value;
            if (datatype == S7COMMPLUS_DT_BLOB) {
                if (!py_blob(d, n, pos)) return 0;
            } else {
                uint64_t length;
                if (!py_vlq(d, n, pos, 0, &length) || *pos + length > n) return 0;
                *pos += (size_t)length;
            }
        }
    }
    if (kind == 0x10 || kind == 0x20) {
        uint64_t count;
        if (!py_vlq(d, n, pos, 0, &count)) return 0;
        if (datatype == S7COMMPLUS_DT_BLOB) {
            for (uint64_t i = 0; i < count; i++) {
                if (!py_blob(d, n, pos)) return 0;
            }
            return 1;
        }
        size_t width = py_element_size(datatype);
        if (width > 0) {
            *pos += (size_t)count * width;
            return 1;
        }
        for (uint64_t i = 0; i < count; i++) {
            if (!py_vlq(d, n, pos, py_vlq_kind(datatype), &value)) return 0;
        }
        return 1;
    }
    if (kind != 0x00) return 0;
    switch (datatype) {
    case S7COMMPLUS_DT_NULL: return 1;
    case S7COMMPLUS_DT_BOOL: case S7COMMPLUS_DT_USINT: case S7COMMPLUS_DT_BYTE: case S7COMMPLUS_DT_SINT:
    case S7COMMPLUS_DT_UINT: case S7COMMPLUS_DT_WORD: case S7COMMPLUS_DT_INT: case S7COMMPLUS_DT_DWORD:
    case S7COMMPLUS_DT_REAL: case S7COMMPLUS_DT_LREAL: case S7COMMPLUS_DT_LWORD: case S7COMMPLUS_DT_TIMESTAMP:
    case S7COMMPLUS_DT_RID:
        *pos += py_element_size(datatype);
        return 1;
    case S7COMMPLUS_DT_UDINT: case S7COMMPLUS_DT_AID: return py_vlq(d, n, pos, 0, &value);
    case S7COMMPLUS_DT_DINT: return py_vlq(d, n, pos, 2, &value);
    case S7COMMPLUS_DT_ULINT: return py_vlq(d, n, pos, 1, &value);
    case S7COMMPLUS_DT_LINT: case S7COMMPLUS_DT_TIMESPAN: return py_vlq(d, n, pos, 3, &value);
    case S7COMMPLUS_DT_BLOB: return py_blob(d, n, pos);
    case S7COMMPLUS_DT_WSTRING: case S7COMMPLUS_DT_S7STRING: {
        uint64_t length;
        if (!py_vlq(d, n, pos, 0, &length)) return 0;
        *pos += (size_t)length;
        return 1;
    }
    case S7COMMPLUS_DT_STRUCT: {
        uint32_t id = 0;
        for (size_t i = 0; i < 4 && *pos + i < n; i++) id = id << 8 | d[*pos + i]; /* a short id as it is */
        *pos += 4;
        if ((id > 0x90000000u && id < 0x9fffffffu) || (id > 0x02000000u && id < 0x02ffffffu)) {
            uint64_t transport, count;
            *pos += 8;
            if (!py_vlq(d, n, pos, 0, &transport) || !py_vlq(d, n, pos, 0, &count)) return 0;
            if ((transport & 0x400u) && !py_vlq(d, n, pos, 0, &count)) return 0;
            *pos += (size_t)count;
            return 1;
        }
        for (;;) {
            if (!py_vlq(d, n, pos, 0, &value)) return 0;
            if (value == 0) return 1;
            if (!py_value(d, n, pos, depth + 1)) return 0;
        }
    }
    default: return 0;
    }
}

/* typeinfo.parse_object from the 0xA1 at *pos; 0 when it raises. */
static int py_object(const uint8_t *d, size_t n, size_t *pos, unsigned depth) {
    if (depth > MAX_NESTING || *pos + 5 > n) return 0;
    *pos += 5;
    uint64_t value;
    for (int i = 0; i < 3; i++) {
        if (!py_vlq(d, n, pos, 0, &value)) return 0;
    }
    while (*pos < n) {
        uint8_t tag = d[*pos];
        if (tag == S7CP_ELEMENT_TERMINATING_OBJECT) {
            (*pos)++;
            return 1;
        }
        if (tag == S7CP_ELEMENT_ATTRIBUTE) {
            (*pos)++;
            if (!py_vlq(d, n, pos, 0, &value) || !py_value(d, n, pos, depth)) return 0;
        } else if (tag == 0xab || tag == 0xac) {
            (*pos)++;
            size_t consumed = 0;
            s7commplus_status status;
            if (tag == 0xab) {
                s7commplus_vartype *types = NULL;
                size_t count = 0;
                status = s7commplus_decode_vartype_list(d + *pos, n - *pos, &types, &count, &consumed);
                free(types);
            } else {
                s7commplus_varname *names = NULL;
                size_t count = 0;
                status = s7commplus_decode_varname_list(d + *pos, n - *pos, &names, &count, &consumed);
                free(names);
            }
            if (status != S7COMMPLUS_OK) return 0;
            *pos += consumed;
        } else if (tag == S7CP_ELEMENT_START_OF_OBJECT) {
            if (!py_object(d, n, pos, depth + 1)) return 0;
        } else {
            (*pos)++;
        }
    }
    return 1;
}

/* block_properties._object_attributes: the ClassId and the attributes of the object,
 * skipping the objects it holds. */
static s7commplus_status object_attributes(const uint8_t *data, size_t size, uint32_t relation_id, uint32_t *class_id,
                                           found *attributes) {
    s7cp_reader reader = s7cp_reader_make(data, size);
    uint64_t return_value;
    S7CP_TRY(s7cp_read_vlq_u64(&reader, &return_value) == S7COMMPLUS_OK ? S7COMMPLUS_OK : S7COMMPLUS_ERR_MALFORMED);
    uint8_t needle[5] = {S7CP_ELEMENT_START_OF_OBJECT};
    s7cp_put_u32(needle + 1, relation_id);
    size_t start = reader.offset;
    while (start + 5 <= size && memcmp(data + start, needle, 5) != 0) start++;
    if (start + 5 > size) return S7COMMPLUS_ERR_MALFORMED; /* no such object */
    reader.offset = start + 5;
    uint32_t ignored;
    if (s7cp_read_vlq_u32(&reader, class_id) != S7COMMPLUS_OK || s7cp_read_vlq_u32(&reader, &ignored) != S7COMMPLUS_OK ||
        s7cp_read_vlq_u32(&reader, &ignored) != S7COMMPLUS_OK) {
        return S7COMMPLUS_ERR_MALFORMED;
    }
    s7commplus_status status = S7COMMPLUS_OK;
    for (;;) {
        if (reader.offset >= size) {
            status = S7COMMPLUS_ERR_MALFORMED; /* ends inside the object */
            break;
        }
        uint8_t tag = data[reader.offset];
        if (tag == S7CP_ELEMENT_TERMINATING_OBJECT) break;
        if (tag == S7CP_ELEMENT_ATTRIBUTE) {
            reader.offset++;
            uint32_t attribute;
            if (s7cp_read_vlq_u32(&reader, &attribute) != S7COMMPLUS_OK || reader.offset + 2 > size) {
                status = S7COMMPLUS_ERR_MALFORMED;
                break;
            }
            size_t at = reader.offset;
            uint8_t flags = data[at], datatype = data[at + 1];
            if (!decodable(flags, datatype)) break; /* the rest of the object is lost: partial */
            size_t end = at;
            if (!py_value(data, size, &end, 0) || end > size) {
                status = S7COMMPLUS_ERR_MALFORMED; /* cut short or malformed */
                break;
            }
            reader.offset = end;
            int slot = slot_of(attribute);
            if (slot >= 0 && !attributes[slot].present) {
                attributes[slot].present = 1;
                attributes[slot].flags = flags;
                attributes[slot].datatype = datatype;
                attributes[slot].offset = at;
            }
        } else if (tag == ELEMENT_RELATION) {
            reader.offset++;
            if (s7cp_read_vlq_u32(&reader, &ignored) != S7COMMPLUS_OK) {
                status = S7COMMPLUS_ERR_MALFORMED;
                break;
            }
            reader.offset = reader.offset + 4 <= size ? reader.offset + 4 : size;
        } else if (tag == S7CP_ELEMENT_START_OF_OBJECT) {
            size_t position = reader.offset;
            if (!py_object(data, size, &position, 0)) break; /* unreadable: the rest is hidden, partial */
            reader.offset = position < size ? position : size;
        } else {
            reader.offset++;
        }
    }
    return status;
}

/* The value bytes of a scalar attribute of one of `datatypes`; 0 when absent or of another form. */
static int scalar_value(const uint8_t *data, size_t size, const found *f, const uint8_t *datatypes, size_t count,
                        s7cp_buf *out) {
    if (!f->present || (f->flags & 0x70u) != 0) return 0;
    int wanted = 0;
    for (size_t i = 0; i < count; i++) wanted |= f->datatype == datatypes[i];
    if (!wanted) return 0;
    s7cp_reader reader = s7cp_reader_make(data, size);
    reader.offset = f->offset;
    out->size = 0;
    return s7cp_value_to_bytes(&reader, out, 0) == S7COMMPLUS_OK && !out->failed;
}

static uint64_t big_endian(const uint8_t *p, size_t size) {
    uint64_t value = 0;
    for (size_t i = 0; i < size; i++) value = value << 8 | p[i];
    return value;
}

static int unsigned_value(const uint8_t *data, size_t size, const found *f, s7cp_buf *scratch, uint64_t *value) {
    static const uint8_t TYPES[] = {S7COMMPLUS_DT_USINT, S7COMMPLUS_DT_UINT, S7COMMPLUS_DT_UDINT, S7COMMPLUS_DT_ULINT};
    if (!scalar_value(data, size, f, TYPES, 4, scratch)) return 0;
    if (scratch->size != s7commplus_datatype_width(f->datatype)) return 0;
    *value = big_endian(scratch->data, scratch->size);
    return 1;
}

static int nanoseconds(const uint8_t *data, size_t size, const found *f, s7cp_buf *scratch, uint64_t *value) {
    static const uint8_t TYPES[] = {S7COMMPLUS_DT_ULINT, S7COMMPLUS_DT_TIMESTAMP};
    if (!scalar_value(data, size, f, TYPES, 2, scratch) || scratch->size != 8) return 0;
    *value = big_endian(scratch->data, 8);
    return 1;
}

static char *take(s7cp_buf *text) {
    char *out = malloc(text->size + 1);
    if (out == NULL) return NULL;
    if (text->size > 0) memcpy(out, text->data, text->size);
    out[text->size] = '\0';
    return out;
}

static char *copy_string(const char *text) {
    if (text == NULL) return NULL;
    size_t length = strlen(text);
    char *out = malloc(length + 1);
    if (out != NULL) memcpy(out, text, length + 1);
    return out;
}

/* A sparse WString array keyed by LCID plus one, as {language tag: text}; a repeated tag
 * keeps its first place and its last text, as a dict does. */
static s7commplus_status texts(const uint8_t *data, size_t size, const found *f, s7commplus_block_text **out,
                               size_t *count) {
    *out = NULL;
    *count = 0;
    if (!f->present || (f->flags & 0x70u) != 0x40 || f->datatype != S7COMMPLUS_DT_WSTRING) return S7COMMPLUS_OK;
    s7cp_reader reader = s7cp_reader_make(data, size);
    reader.offset = f->offset + 2;
    s7commplus_block_text *list = NULL;
    size_t used = 0, capacity = 0;
    s7commplus_status status = S7COMMPLUS_OK;
    for (;;) {
        uint32_t key;
        s7commplus_pvalue element;
        if (s7cp_read_vlq_u32(&reader, &key) != S7COMMPLUS_OK || key == 0) break;
        if (s7cp_read_scalar_body(&reader, S7COMMPLUS_DT_WSTRING, &element) != S7COMMPLUS_OK) break;
        if (element.size == 0) continue;
        char number[16];
        const char *tag = s7commplus_language_tag(key - 1);
        if (tag == NULL) {
            snprintf(number, sizeof number, "%lu", (unsigned long)(key - 1));
            tag = number;
        }
        s7cp_buf text;
        s7cp_buf_init(&text);
        s7cp_utf8_lossy(&text, element.data, element.size);
        char *value = text.failed ? NULL : take(&text);
        s7cp_buf_free(&text);
        if (value == NULL) {
            status = S7COMMPLUS_ERR_NO_MEMORY;
            break;
        }
        size_t index = 0;
        while (index < used && strcmp(list[index].language, tag) != 0) index++;
        if (index < used) {
            free(list[index].text);
            list[index].text = value;
            continue;
        }
        if (used == capacity) {
            size_t grown = capacity ? 2 * capacity : 4;
            s7commplus_block_text *bigger = realloc(list, grown * sizeof *bigger);
            if (bigger == NULL) {
                free(value);
                status = S7COMMPLUS_ERR_NO_MEMORY;
                break;
            }
            list = bigger, capacity = grown;
        }
        list[used].text = value;
        list[used].language = copy_string(tag);
        used++;
        if (list[used - 1].language == NULL) {
            status = S7COMMPLUS_ERR_NO_MEMORY;
            break;
        }
    }
    if (status != S7COMMPLUS_OK) {
        free_texts(list, used);
        return status;
    }
    *out = list;
    *count = used;
    return S7COMMPLUS_OK;
}

/* The IdentES document: the first IdentES stream of the BLOB that decompresses to text. */
static s7commplus_status ident_es(const uint8_t *data, size_t size, const found *f, s7cp_xml_node **document) {
    static const uint8_t TYPES[] = {S7COMMPLUS_DT_BLOB};
    *document = NULL;
    s7cp_buf blob;
    s7cp_buf_init(&blob);
    if (!scalar_value(data, size, f, TYPES, 1, &blob)) {
        s7cp_buf_free(&blob);
        return S7COMMPLUS_OK;
    }
    s7commplus_status status = S7COMMPLUS_OK;
    size_t position = 0;
    const s7commplus_preset *preset;
    while (s7commplus_next_preset_header(blob.data, blob.size, &position, &preset)) {
        if (strcmp(preset->kind, "IdentES") == 0) {
            char *text = NULL;
            size_t text_size = 0;
            status = s7commplus_decompress_blob(blob.data, blob.size, position, &text, &text_size);
            if (status == S7COMMPLUS_ERR_NO_MEMORY) break;
            if (status == S7COMMPLUS_OK && text_size > 0) {
                status = s7cp_xml_parse(text, text_size, document);
                s7commplus_free(text);
                if (status == S7COMMPLUS_ERR_MALFORMED) status = S7COMMPLUS_OK; /* not well formed: none */
                break;
            }
            s7commplus_free(text);
            status = S7COMMPLUS_OK;
        }
        position++;
    }
    s7cp_buf_free(&blob);
    return status;
}

/* Python's int() of a decimal string: white space around, a sign, digits with single
 * underscores between them. */
static int parse_int(const char *text, int64_t *value) {
    if (text == NULL) return 0;
    while (*text == ' ' || (*text >= '\t' && *text <= '\r')) text++;
    int negative = *text == '-';
    if (*text == '+' || *text == '-') text++;
    if (*text < '0' || *text > '9') return 0;
    uint64_t magnitude = 0;
    for (;;) {
        if (*text >= '0' && *text <= '9') {
            if (magnitude > (UINT64_C(1) << 62)) return 0; /* beyond what this field holds */
            magnitude = magnitude * 10 + (uint64_t)(*text - '0');
            text++;
        } else if (*text == '_' && text[1] >= '0' && text[1] <= '9') {
            text++;
        } else break;
    }
    while (*text == ' ' || (*text >= '\t' && *text <= '\r')) text++;
    if (*text != '\0') return 0;
    *value = negative ? -(int64_t)magnitude : (int64_t)magnitude;
    return 1;
}

static s7commplus_db_kind datablock_kind(const s7cp_xml_node *datablock, int has_rid, uint32_t rid, int has_number,
                                         uint64_t number) {
    const char *type = s7cp_xml_attr_value(datablock, "type");
    if (type != NULL) {
        const char *of = s7cp_xml_attr_value(datablock, "oftype");
        if (strcmp(type, "SharedDB") == 0) return S7COMMPLUS_DB_KIND_GLOBAL;
        if (of != NULL && strcmp(type, "IDBofFB") == 0 && strcmp(of, "FB") == 0) return S7COMMPLUS_DB_KIND_INSTANCE;
        if (of != NULL && strcmp(type, "DBOfType") == 0 && strcmp(of, "UDT") == 0) return S7COMMPLUS_DB_KIND_UDT;
        return S7COMMPLUS_DB_KIND_UNKNOWN;
    }
    if (!has_rid) return S7COMMPLUS_DB_KIND_UNKNOWN;
    uint32_t area = rid >> 16;
    if (area == 0x9200u && has_number && (rid & 0xffffu) == number) return S7COMMPLUS_DB_KIND_GLOBAL;
    if (area == 0x9300u) return S7COMMPLUS_DB_KIND_INSTANCE;
    if (area == 0x91fdu || area == 0x91ffu) return S7COMMPLUS_DB_KIND_UDT;
    return S7COMMPLUS_DB_KIND_UNKNOWN;
}

static int copy_attr(const s7cp_xml_node *node, const char *name, char **out) {
    const char *value = s7cp_xml_attr_value(node, name);
    if (value == NULL) return 1;
    *out = copy_string(value);
    return *out != NULL;
}

s7commplus_status s7commplus_parse_block_properties(const uint8_t *reply, size_t size, uint32_t relation_id,
                                                    s7commplus_block_properties *p) {
    if (p == NULL || (reply == NULL && size > 0)) return S7COMMPLUS_ERR_ARGUMENT;
    memset(p, 0, sizeof *p);
    found attributes[ATTRIBUTE_SLOTS];
    memset(attributes, 0, sizeof attributes);
    uint32_t class_id = 0;
    S7CP_TRY(object_attributes(reply, size, relation_id, &class_id, attributes));
#define FOUND(id) (&attributes[slot_of(id)])
    s7cp_buf scratch;
    s7cp_buf_init(&scratch);
    s7commplus_status status = S7COMMPLUS_OK;
    p->has_number = unsigned_value(reply, size, FOUND(ID_BLOCK_BLOCK_NUMBER), &scratch, &p->number);
    p->has_language = unsigned_value(reply, size, FOUND(ID_BLOCK_BLOCK_LANGUAGE), &scratch, &p->language);
    p->has_load_memory = unsigned_value(reply, size, FOUND(ID_BLOCK_LOAD_MEMORY), &scratch, &p->load_memory);
    p->has_work_memory = unsigned_value(reply, size, FOUND(ID_BLOCK_WORK_MEMORY), &scratch, &p->work_memory);
    p->has_block_modified = nanoseconds(reply, size, FOUND(ID_BLOCK_CODE_MODIFIED), &scratch, &p->block_modified_ns);
    p->has_interface_modified =
        nanoseconds(reply, size, FOUND(ID_BLOCK_INTERFACE_MODIFIED), &scratch, &p->interface_modified_ns);
    p->has_data_modified = nanoseconds(reply, size, FOUND(ID_BLOCK_DATA_MODIFIED), &scratch, &p->data_modified_ns);
    p->has_last_loaded = nanoseconds(reply, size, FOUND(ID_BLOCK_LAST_LOADED), &scratch, &p->last_loaded_ns);
    static const uint8_t RID[] = {S7COMMPLUS_DT_RID};
    if (scalar_value(reply, size, FOUND(ID_DB_TYPE_INFO_RID), RID, 1, &scratch) && scratch.size == 4) {
        p->has_type_info_rid = 1;
        p->type_info_rid = (uint32_t)big_endian(scratch.data, 4);
    }
    static const uint8_t WSTRING[] = {S7COMMPLUS_DT_WSTRING};
    if (scalar_value(reply, size, FOUND(ID_OBJECT_VARIABLE_TYPE_NAME), WSTRING, 1, &scratch)) {
        /* as the program-object list reads it: a NUL byte means UTF-16 */
        s7cp_buf text;
        s7cp_buf_init(&text);
        if (scratch.size > 0 && memchr(scratch.data, 0, scratch.size) != NULL) {
            s7cp_utf8_from_utf16be(&text, scratch.data, scratch.size);
        } else {
            s7cp_utf8_lossy(&text, scratch.data, scratch.size);
        }
        while (text.size > 0 && text.data[text.size - 1] == 0) text.size--;
        p->name = text.failed ? NULL : take(&text);
        s7cp_buf_free(&text);
        if (p->name == NULL) status = S7COMMPLUS_ERR_NO_MEMORY;
    }
    if (status == S7COMMPLUS_OK) status = texts(reply, size, FOUND(ID_AS_OBJECT_ES_TITLE), &p->titles, &p->title_count);
    if (status == S7COMMPLUS_OK) {
        status = texts(reply, size, FOUND(ID_AS_OBJECT_ES_COMMENT), &p->comments, &p->comment_count);
    }
    for (size_t i = 0; i < sizeof BLOCK_CLASSES / sizeof BLOCK_CLASSES[0]; i++) {
        if (BLOCK_CLASSES[i].class_id == class_id) p->block_type = BLOCK_CLASSES[i].type;
    }
    s7cp_xml_node *document = NULL;
    if (status == S7COMMPLUS_OK) status = ident_es(reply, size, FOUND(ID_BLOCK_IDENT_ES), &document);
    if (status == S7COMMPLUS_OK) {
        const s7cp_xml_node *header = document != NULL ? s7cp_xml_find(document, "HeaderData") : NULL;
        if (!copy_attr(header, "Author", &p->author) || !copy_attr(header, "Family", &p->family) ||
            !copy_attr(header, "Name", &p->user_defined_id) || !copy_attr(header, "Version", &p->version)) {
            status = S7COMMPLUS_ERR_NO_MEMORY;
        }
    }
    if (status == S7COMMPLUS_OK && p->block_type != NULL && strcmp(p->block_type, "DB") == 0) {
        const s7cp_xml_node *datablock = document != NULL ? s7cp_xml_find(document, "DatablockType") : NULL;
        if (!copy_attr(datablock, "type", &p->datablock_type)) status = S7COMMPLUS_ERR_NO_MEMORY;
        p->db_kind = datablock_kind(datablock, p->has_type_info_rid, p->type_info_rid, p->has_number, p->number);
        if (status == S7COMMPLUS_OK &&
            (p->db_kind == S7COMMPLUS_DB_KIND_INSTANCE || p->db_kind == S7COMMPLUS_DB_KIND_UDT)) {
            if (!copy_attr(datablock, "ofname", &p->db_type_name)) status = S7COMMPLUS_ERR_NO_MEMORY;
            p->has_db_type_number = parse_int(s7cp_xml_attr_value(datablock, "ofnumber"), &p->db_type_number);
        }
    }
#undef FOUND
    s7cp_xml_free(document);
    s7cp_buf_free(&scratch);
    if (status != S7COMMPLUS_OK) s7commplus_block_properties_free(p);
    return status;
}
