#include "s7commplus/typeinfo.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "codec.h"
#include "text.h"
#include "typeinfo_internal.h"

/* --- The software datatypes (s7commplus typeinfo.Softdatatype, SUPPORTED_SOFTDATATYPES
 * and datatype_size) --- */

typedef struct softdatatype_info {
    uint32_t code;
    const char *name;
    int supported; /* a leaf browse() lists */
    uint32_t size;  /* element stride; STRING and WSTRING depend on their length */
} softdatatype_info;

static const softdatatype_info SOFTDATATYPES[] = {
    {0, "VOID", 0, 0},
    {1, "BOOL", 1, 1},
    {2, "BYTE", 1, 1},
    {3, "CHAR", 1, 1},
    {4, "WORD", 1, 2},
    {5, "INT", 1, 2},
    {6, "DWORD", 1, 4},
    {7, "DINT", 1, 4},
    {8, "REAL", 1, 4},
    {9, "DATE", 1, 2},
    {10, "TIMEOFDAY", 1, 4},
    {11, "TIME", 1, 4},
    {12, "S5TIME", 1, 2},
    {14, "DATEANDTIME", 1, 8},
    {15, "INTERNETTIME", 0, 0},
    {16, "ARRAY", 0, 0},
    {17, "STRUCT", 0, 0},
    {18, "ENDSTRUCT", 0, 0},
    {19, "STRING", 1, 2},
    {20, "POINTER", 1, 6},
    {21, "MULTIFB", 0, 0},
    {22, "ANY", 1, 10},
    {23, "BLOCKFB", 0, 0},
    {24, "BLOCKFC", 0, 0},
    {25, "BLOCKDB", 0, 0},
    {26, "BLOCKSDB", 0, 0},
    {28, "COUNTER", 0, 0},
    {29, "TIMER", 0, 0},
    {40, "BBOOL", 1, 1},
    {48, "LREAL", 1, 8},
    {49, "ULINT", 1, 8},
    {50, "LINT", 1, 8},
    {51, "LWORD", 1, 8},
    {52, "USINT", 1, 1},
    {53, "UINT", 1, 2},
    {54, "UDINT", 1, 4},
    {55, "SINT", 1, 1},
    {61, "WCHAR", 1, 2},
    {62, "WSTRING", 1, 4},
    {63, "VARIANT", 0, 0},
    {64, "LTIME", 1, 8},
    {65, "LTOD", 1, 8},
    {66, "LDT", 1, 8},
    {67, "DTL", 0, 12},
    {96, "REMOTE", 0, 10},
    {128, "AOMIDENT", 1, 4},
    {129, "EVENT_ANY", 1, 4},
    {130, "EVENT_ATT", 1, 4},
    {134, "EVENT_HWINT", 1, 4},
    {144, "HW_ANY", 1, 2},
    {145, "HW_IOSYSTEM", 1, 2},
    {146, "HW_DPMASTER", 1, 2},
    {147, "HW_DEVICE", 1, 2},
    {148, "HW_DPSLAVE", 1, 2},
    {149, "HW_IO", 1, 2},
    {150, "HW_MODULE", 1, 2},
    {151, "HW_SUBMODULE", 1, 2},
    {152, "HW_HSC", 1, 2},
    {153, "HW_PWM", 1, 2},
    {154, "HW_PTO", 1, 2},
    {155, "HW_INTERFACE", 1, 2},
    {156, "HW_IEPORT", 1, 2},
    {160, "OB_ANY", 1, 2},
    {161, "OB_DELAY", 1, 2},
    {162, "OB_TOD", 1, 2},
    {163, "OB_CYCLIC", 1, 2},
    {164, "OB_ATT", 1, 2},
    {168, "CONN_ANY", 1, 2},
    {169, "CONN_PRG", 1, 2},
    {170, "CONN_OUC", 1, 2},
    {171, "CONN_R_ID", 1, 4},
    {173, "PORT", 1, 2},
    {174, "RTM", 1, 2},
    {175, "PIP", 1, 2},
    {192, "OB_PCYCLE", 1, 2},
    {193, "OB_HWINT", 1, 2},
    {195, "OB_DIAG", 1, 2},
    {196, "OB_TIMEERROR", 1, 2},
    {197, "OB_STARTUP", 1, 2},
    {200, "OPC_UA_LOCALIZEDTEXTENCODINGMASK", 1, 1},
    {201, "OPC_UA_BYTESTRINGACTUALLENGTH", 1, 4},
    {208, "DB_ANY", 1, 2},
    {209, "DB_WWW", 1, 2},
    {210, "DB_DYN", 1, 2},};

#define SDT_BOOL 1u
#define SDT_STRING 19u
#define SDT_BBOOL 40u
#define SDT_WSTRING 62u

static const softdatatype_info *softdatatype(uint32_t code) {
    for (size_t i = 0; i < sizeof SOFTDATATYPES / sizeof SOFTDATATYPES[0]; i++) {
        if (SOFTDATATYPES[i].code == code) return &SOFTDATATYPES[i];
    }
    return NULL;
}

const char *s7commplus_softdatatype_name(uint32_t code) {
    const softdatatype_info *info = softdatatype(code);
    return info != NULL ? info->name : NULL;
}

static int softdatatype_supported(uint32_t code) {
    const softdatatype_info *info = softdatatype(code);
    return info != NULL && info->supported;
}

static uint64_t datatype_size(uint32_t code, uint32_t string_length) {
    if (code == SDT_STRING) return (uint64_t)string_length + 2;
    if (code == SDT_WSTRING) return 2 * ((uint64_t)string_length + 2);
    const softdatatype_info *info = softdatatype(code);
    return info != NULL ? info->size : 0;
}

/* --- Vartype and varname lists (TypeInfo.lean decodeBlocked) --- */

/* The byte size of each POffsetInfoType (s7commplus parse_offset_info). */
static size_t offset_info_size(unsigned kind) {
    static const size_t sizes[16] = {104, 4, 12, 20, 68, 32, 48, 96, 4, 12, 20, 68, 32, 48, 96, 40};
    return sizes[kind & 15u];
}

typedef s7commplus_status (*element_fn)(s7cp_reader *reader, void *element);

static s7commplus_status read_vartype(s7cp_reader *reader, void *out) {
    s7commplus_vartype *element = out;
    const uint8_t *header;
    S7CP_TRY(s7cp_read_bytes(reader, 12, &header));
    element->lid = (uint32_t)header[0] | ((uint32_t)header[1] << 8) | ((uint32_t)header[2] << 16) |
                   ((uint32_t)header[3] << 24);
    element->symbol_crc = (uint32_t)header[4] | ((uint32_t)header[5] << 8) | ((uint32_t)header[6] << 16) |
                          ((uint32_t)header[7] << 24);
    element->softdatatype = header[8];
    element->attribute_flags = (uint16_t)((header[9] << 8) | header[10]);
    element->bitoffset_flags = header[11];
    element->offset_info_size = offset_info_size((unsigned)(header[9] >> 4));
    return s7cp_read_bytes(reader, element->offset_info_size, &element->offset_info);
}

static s7commplus_status read_varname(s7cp_reader *reader, void *out) {
    s7commplus_varname *element = out;
    uint8_t length, zero;
    S7CP_TRY(s7cp_read_u8(reader, &length));
    S7CP_TRY(s7cp_read_bytes(reader, length, &element->name));
    element->size = length;
    S7CP_TRY(s7cp_read_u8(reader, &zero));
    return zero == 0 ? S7COMMPLUS_OK : S7COMMPLUS_ERR_MALFORMED;
}

/* Decode a blocked list into a growing array of `element_size` elements. */
static s7commplus_status decode_blocked(const uint8_t *data, size_t size, size_t prefix_size, element_fn read,
                                        size_t element_size, void **items, size_t *count, size_t *consumed) {
    s7cp_reader reader = s7cp_reader_make(data, size);
    uint8_t *array = NULL;
    size_t used = 0, capacity = 0;
    s7commplus_status status = S7COMMPLUS_OK;
    int first = 1;
    for (;;) {
        uint16_t length;
        status = s7cp_read_u16(&reader, &length);
        if (status != S7COMMPLUS_OK || length == 0) break;
        const uint8_t *body;
        status = s7cp_read_bytes(&reader, length, &body);
        if (status != S7COMMPLUS_OK) break;
        s7cp_reader block = s7cp_reader_make(body, length);
        if (first) {
            if (length < prefix_size) {
                status = S7COMMPLUS_ERR_MALFORMED;
                break;
            }
            block.offset = prefix_size;
            first = 0;
        }
        while (status == S7COMMPLUS_OK && s7cp_reader_left(&block) > 0) {
            if (used == capacity) {
                size_t grown = capacity ? 2 * capacity : 16;
                uint8_t *bigger = realloc(array, grown * element_size);
                if (bigger == NULL) {
                    status = S7COMMPLUS_ERR_NO_MEMORY;
                    break;
                }
                array = bigger, capacity = grown;
            }
            status = read(&block, array + used * element_size);
            if (status == S7COMMPLUS_OK) used++;
        }
        if (status != S7COMMPLUS_OK) break;
    }
    if (status != S7COMMPLUS_OK) {
        free(array);
        return status;
    }
    *items = array;
    *count = used;
    if (consumed != NULL) *consumed = reader.offset;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_decode_vartype_list(const uint8_t *data, size_t size, s7commplus_vartype **items,
                                                 size_t *count, size_t *consumed) {
    void *array = NULL;
    S7CP_TRY(decode_blocked(data, size, 4, read_vartype, sizeof(s7commplus_vartype), &array, count, consumed));
    *items = array;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_decode_varname_list(const uint8_t *data, size_t size, s7commplus_varname **names,
                                                 size_t *count, size_t *consumed) {
    void *array = NULL;
    S7CP_TRY(decode_blocked(data, size, 0, read_varname, sizeof(s7commplus_varname), &array, count, consumed));
    *names = array;
    return S7COMMPLUS_OK;
}

/* --- POffsetInfoType (s7commplus parse_offset_info) --- */

typedef struct offset_info {
    uint32_t opt_addr, nonopt_addr;
    uint32_t unspecified1;
    int32_t array_lower_bound;
    uint32_t array_element_count;
    int32_t mdim_lower_bounds[6];
    uint32_t mdim_element_count[6];
    uint32_t opt_struct_size;
    uint32_t relation_id;
    int is_1dim, is_mdim, has_relation;
} offset_info;

static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static int32_t le32s(const uint8_t *p) {
    uint32_t value = le32(p);
    return value < 0x80000000u ? (int32_t)value : (int32_t)(value - 0x80000000u) - INT32_MAX - 1;
}

static void read_dimensions(const uint8_t *p, offset_info *oi) {
    for (int i = 0; i < 6; i++) oi->mdim_lower_bounds[i] = le32s(p + 4 * i);
    for (int i = 0; i < 6; i++) oi->mdim_element_count[i] = le32(p + 24 + 4 * i);
}

static void parse_offset_info(const s7commplus_vartype *vte, offset_info *oi) {
    memset(oi, 0, sizeof *oi);
    const uint8_t *p = vte->offset_info;
    unsigned kind = (unsigned)(vte->attribute_flags >> 12) & 15u;
    switch (kind) {
    case 1: /* Std, legacy order */
        oi->nonopt_addr = le16(p), oi->opt_addr = le16(p + 2);
        break;
    case 8:
        oi->opt_addr = le16(p), oi->nonopt_addr = le16(p + 2);
        break;
    case 2: /* String in a struct: the two u16 fields swapped */
    case 9:
        oi->unspecified1 = kind == 2 ? le16(p + 2) : le16(p);
        oi->opt_addr = le32(p + 4), oi->nonopt_addr = le32(p + 8);
        break;
    case 3:
    case 10:
    case 4:
    case 11:
    case 7:
    case 14:
        oi->unspecified1 = le16(p);
        oi->opt_addr = le32(p + 4), oi->nonopt_addr = le32(p + 8);
        oi->array_lower_bound = le32s(p + 12), oi->array_element_count = le32(p + 16);
        if (kind == 3 || kind == 10) {
            oi->is_1dim = 1;
        } else {
            read_dimensions(p + 20, oi);
            oi->is_mdim = 1;
            if (kind == 7 || kind == 14) {
                oi->opt_struct_size = le32(p + 72);
                oi->relation_id = le32(p + 76);
                oi->has_relation = 1;
            }
        }
        break;
    case 5:
    case 12:
    case 15:
        oi->unspecified1 = le16(p);
        oi->opt_addr = le32(p + 4), oi->nonopt_addr = le32(p + 8);
        oi->relation_id = le32(p + 12);
        oi->has_relation = 1;
        break;
    case 6:
    case 13:
        oi->unspecified1 = le16(p);
        oi->opt_addr = le32(p + 4), oi->nonopt_addr = le32(p + 8);
        oi->array_lower_bound = le32s(p + 12), oi->array_element_count = le32(p + 16);
        oi->opt_struct_size = le32(p + 24);
        oi->relation_id = le32(p + 28);
        oi->has_relation = 1, oi->is_1dim = 1;
        break;
    default: /* 0: FbArray */
        oi->unspecified1 = le16(p);
        oi->opt_addr = le32(p + 4), oi->nonopt_addr = le32(p + 8);
        oi->relation_id = le32(p + 12);
        oi->array_element_count = le32(p + 32 + 8);
        read_dimensions(p + 56, oi);
        oi->has_relation = 1;
        break;
    }
}

/* Most tree nodes a walk visits: arrays expand to one node per element. */
size_t s7cp_typeinfo_node_limit = 4000000u;

/* --- The PObject tree of a type-info reply (s7commplus parse_object) --- */

#define TI_TCOM_SIZE 1502u
#define CLASS_OMS_TYPE_INFO_CONTAINER 534u
#define MAX_OBJECT_DEPTH 64u

typedef struct ti_object {
    uint32_t relation_id;
    uint32_t class_id;
    uint64_t tcom_size;
    s7commplus_vartype *vartypes;
    size_t vartype_count;
    s7commplus_varname *varnames;
    size_t varname_count;
    struct ti_object *children;
    size_t child_count;
    s7cp_buf modification_time; /* attribute 529, when the object has it */
    int has_modification_time;
} ti_object;

static void free_object(ti_object *object) {
    for (size_t i = 0; i < object->child_count; i++) free_object(&object->children[i]);
    free(object->children);
    s7cp_buf_free(&object->modification_time);
    free(object->vartypes);
    free(object->varnames);
}

static s7commplus_status parse_object(s7cp_reader *reader, ti_object *object, unsigned depth) {
    memset(object, 0, sizeof *object);
    if (depth > MAX_OBJECT_DEPTH) return S7COMMPLUS_ERR_MALFORMED;
    uint8_t tag;
    uint32_t ignored;
    S7CP_TRY(s7cp_read_u8(reader, &tag));
    if (tag != S7CP_ELEMENT_START_OF_OBJECT) return S7COMMPLUS_ERR_MALFORMED;
    S7CP_TRY(s7cp_read_u32(reader, &object->relation_id));
    S7CP_TRY(s7cp_read_vlq_u32(reader, &object->class_id));
    S7CP_TRY(s7cp_read_vlq_u32(reader, &ignored)); /* ClassFlags */
    S7CP_TRY(s7cp_read_vlq_u32(reader, &ignored)); /* AttributeId */
    s7commplus_status status = S7COMMPLUS_OK;
    size_t capacity = 0;
    s7cp_buf value;
    s7cp_buf_init(&value);
    while (status == S7COMMPLUS_OK && s7cp_reader_left(reader) > 0) {
        tag = reader->data[reader->offset];
        if (tag == S7CP_ELEMENT_TERMINATING_OBJECT) {
            reader->offset++;
            break;
        }
        if (tag == S7CP_ELEMENT_ATTRIBUTE) {
            reader->offset++;
            uint32_t id;
            status = s7cp_read_vlq_u32(reader, &id);
            if (status != S7COMMPLUS_OK) break;
            s7cp_buf_clear(&value);
            status = s7cp_value_to_bytes(reader, &value, 0);
            if (status == S7COMMPLUS_OK && value.failed) status = S7COMMPLUS_ERR_NO_MEMORY;
            if (status == S7COMMPLUS_OK && id == TI_TCOM_SIZE) {
                /* A big-endian u32; shorter values are read as they are. */
                uint64_t size = 0;
                size_t used = value.size < 4 ? value.size : 4;
                for (size_t i = 0; i < used; i++) size = (size << 8) | value.data[i];
                object->tcom_size = size;
            }
            if (status == S7COMMPLUS_OK && id == S7CP_ID_TYPE_MODIFICATION_TIME) {
                s7cp_buf_clear(&object->modification_time);
                s7cp_buf_append(&object->modification_time, value.data, value.size);
                if (object->modification_time.failed) status = S7COMMPLUS_ERR_NO_MEMORY;
                object->has_modification_time = 1;
            }
        } else if (tag == 0xab || tag == 0xac) {
            reader->offset++;
            size_t consumed = 0;
            const uint8_t *at = reader->data + reader->offset;
            size_t left = s7cp_reader_left(reader);
            if (tag == 0xab) {
                free(object->vartypes);
                object->vartypes = NULL;
                status = s7commplus_decode_vartype_list(at, left, &object->vartypes, &object->vartype_count, &consumed);
            } else {
                free(object->varnames);
                object->varnames = NULL;
                status = s7commplus_decode_varname_list(at, left, &object->varnames, &object->varname_count, &consumed);
            }
            reader->offset += consumed;
        } else if (tag == S7CP_ELEMENT_START_OF_OBJECT) {
            if (object->child_count == capacity) {
                size_t grown = capacity ? 2 * capacity : 4;
                ti_object *bigger = realloc(object->children, grown * sizeof *bigger);
                if (bigger == NULL) {
                    status = S7COMMPLUS_ERR_NO_MEMORY;
                    break;
                }
                object->children = bigger, capacity = grown;
            }
            status = parse_object(reader, &object->children[object->child_count], depth + 1);
            object->child_count++; /* parse_object leaves a failed child freeable */
        } else {
            reader->offset++; /* an unknown tag: skip it, as the reference does */
        }
    }
    s7cp_buf_free(&value);
    return status;
}

s7commplus_status s7cp_skip_object(s7cp_reader *reader) {
    ti_object object;
    s7commplus_status status = parse_object(reader, &object, 0);
    free_object(&object);
    return status;
}

static const ti_object *find_container(const ti_object *objects, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (objects[i].class_id == CLASS_OMS_TYPE_INFO_CONTAINER) return &objects[i];
        const ti_object *found = find_container(objects[i].children, objects[i].child_count);
        if (found != NULL) return found;
    }
    return NULL;
}

/* --- The tag tree, walked as s7commplus build_tree and build_flat_list do --- */

typedef struct walker {
    const ti_object *types;
    size_t type_count;
    s7cp_buf name;   /* the path so far, without a terminator */
    s7cp_buf access;
    s7commplus_dimension *dims;
    size_t dim_count, dim_capacity;
    s7commplus_variable *out;
    size_t out_count, out_capacity;
    size_t nodes;
    const s7commplus_vartype *declared; /* the member of the root that is being walked */
    s7commplus_status status;
} walker;

static const ti_object *find_type(const walker *w, uint32_t relation_id) {
    for (size_t i = 0; i < w->type_count; i++) {
        if (w->types[i].relation_id == relation_id) return &w->types[i];
    }
    return NULL;
}

static void append_hex(s7cp_buf *buf, uint64_t value) {
    char text[24];
    int length = snprintf(text, sizeof text, "%" PRIX64, value);
    if (length > 0) s7cp_buf_append(buf, text, (size_t)length);
}

static char *copy_string(const s7cp_buf *buf) {
    char *text = malloc(buf->size + 1);
    if (text == NULL) return NULL;
    if (buf->size) memcpy(text, buf->data, buf->size);
    text[buf->size] = '\0';
    return text;
}

static int push_dimensions(walker *w, const offset_info *oi) {
    s7commplus_dimension add[6];
    size_t n = 0;
    if (oi->is_mdim) {
        for (int i = 0; i < 6; i++) {
            if (oi->mdim_element_count[i] > 0) {
                add[n].lower_bound = oi->mdim_lower_bounds[i];
                add[n].count = oi->mdim_element_count[i];
                n++;
            }
        }
    } else if (oi->is_1dim) {
        add[0].lower_bound = oi->array_lower_bound;
        add[0].count = oi->array_element_count;
        n = 1;
    }
    if (w->dim_count + n > w->dim_capacity) {
        size_t grown = (w->dim_capacity + n) * 2;
        s7commplus_dimension *bigger = realloc(w->dims, grown * sizeof *bigger);
        if (bigger == NULL) return 0;
        w->dims = bigger, w->dim_capacity = grown;
    }
    memcpy(w->dims + w->dim_count, add, n * sizeof add[0]);
    w->dim_count += n;
    return 1;
}

typedef enum node_kind { NODE_MEMBER, NODE_ARRAY, NODE_STRUCT_ARRAY } node_kind;

static void emit(walker *w, const s7commplus_vartype *vte, const offset_info *oi, node_kind kind, uint64_t opt_off,
                 uint64_t nonopt_off, uint32_t array_bit_nonopt) {
    if (!softdatatype_supported(vte->softdatatype)) return;
    if (w->out_count == w->out_capacity) {
        size_t grown = w->out_capacity ? 2 * w->out_capacity : 64;
        s7commplus_variable *bigger = realloc(w->out, grown * sizeof *bigger);
        if (bigger == NULL) {
            w->status = S7COMMPLUS_ERR_NO_MEMORY;
            return;
        }
        w->out = bigger, w->out_capacity = grown;
    }
    s7commplus_variable *v = &w->out[w->out_count];
    memset(v, 0, sizeof *v);
    v->name = copy_string(&w->name);
    v->access_sequence = copy_string(&w->access);
    v->dimensions = w->dim_count ? malloc(w->dim_count * sizeof *v->dimensions) : NULL;
    if (v->name == NULL || v->access_sequence == NULL || (w->dim_count && v->dimensions == NULL) ||
        w->name.failed || w->access.failed) {
        free(v->name), free(v->access_sequence), free(v->dimensions);
        w->status = S7COMMPLUS_ERR_NO_MEMORY;
        return;
    }
    if (w->dim_count) memcpy(v->dimensions, w->dims, w->dim_count * sizeof *v->dimensions);
    v->dimension_count = w->dim_count;
    v->softdatatype = vte->softdatatype;
    v->symbol_crc = vte->symbol_crc;
    v->string_length = oi->unspecified1;
    v->attribute_flags = w->declared->attribute_flags;
    v->bitoffset_flags = w->declared->bitoffset_flags;
    if (kind == NODE_ARRAY) {
        v->opt_address = opt_off, v->nonopt_address = nonopt_off;
    } else {
        v->opt_address = opt_off + oi->opt_addr, v->nonopt_address = nonopt_off + oi->nonopt_addr;
    }
    unsigned attribute_bit = vte->attribute_flags & 7u;
    if (vte->softdatatype == SDT_BOOL) {
        /* A top-level member (POffsetInfoType 8) keeps both bits in the BitoffsetinfoFlags,
         * standard in bits 4..6 and optimized in bits 0..2 (an S7-1500, FW V2.9; s7commplus
         * #310); a struct member keeps its bit in the AttributeFlags. */
        int top_level = (vte->attribute_flags >> 12) == 8;
        uint32_t standard_bit = (uint32_t)((vte->bitoffset_flags & 0x70) >> 4);
        v->opt_bitoffset = top_level ? (uint32_t)(vte->bitoffset_flags & 7u) : attribute_bit;
        v->nonopt_bitoffset = top_level || (vte->bitoffset_flags & 0x08) ? standard_bit : attribute_bit;
    } else if (vte->softdatatype == SDT_BBOOL) {
        v->opt_bitoffset = vte->bitoffset_flags & 7u;
    }
    if (kind == NODE_ARRAY && vte->softdatatype == SDT_BOOL) v->nonopt_bitoffset = array_bit_nonopt;
    w->out_count++;
}

static void walk_members(walker *w, const ti_object *type, uint64_t opt_off, uint64_t nonopt_off, unsigned depth);

/* Count a node against the limit; 0 when the walk must stop. */
static int visit(walker *w, unsigned depth) {
    if (w->status != S7COMMPLUS_OK) return 0;
    if (++w->nodes > s7cp_typeinfo_node_limit || depth > MAX_OBJECT_DEPTH) {
        w->status = S7COMMPLUS_ERR_TOO_LONG;
        return 0;
    }
    return 1;
}

/* An array element whose type is a struct: its label, its access id and ".1", then the
 * struct's members. */
static void walk_struct_element(walker *w, const s7commplus_vartype *vte, const offset_info *oi,
                                const ti_object *struct_type, const char *label, size_t label_size, uint64_t access_id,
                                uint64_t opt_off, uint64_t nonopt_off, uint64_t element_opt, uint64_t element_nonopt,
                                unsigned depth) {
    if (!visit(w, depth)) return;
    size_t name_mark = w->name.size, access_mark = w->access.size, dim_mark = w->dim_count;
    s7cp_buf_append(&w->name, label, label_size);
    s7cp_buf_u8(&w->access, '.');
    append_hex(&w->access, access_id);
    s7cp_buf_append(&w->access, ".1", 2);
    if (!push_dimensions(w, oi)) w->status = S7COMMPLUS_ERR_NO_MEMORY;
    if (struct_type != NULL && struct_type->vartype_count > 0) {
        walk_members(w, struct_type, opt_off + element_opt, nonopt_off + element_nonopt, depth + 1);
    } else {
        emit(w, vte, oi, NODE_STRUCT_ARRAY, opt_off, nonopt_off, 0);
    }
    w->name.size = name_mark, w->access.size = access_mark, w->dim_count = dim_mark;
}

/* An element of an array of a basic type: a leaf. */
static void walk_basic_element(walker *w, const s7commplus_vartype *vte, const offset_info *oi, const char *label,
                               size_t label_size, uint64_t access_id, uint64_t opt_off, uint64_t nonopt_off,
                               uint64_t element_opt, uint64_t element_nonopt, uint32_t element_bit, unsigned depth) {
    if (!visit(w, depth)) return;
    size_t name_mark = w->name.size, access_mark = w->access.size, dim_mark = w->dim_count;
    s7cp_buf_append(&w->name, label, label_size);
    s7cp_buf_u8(&w->access, '.');
    append_hex(&w->access, access_id);
    if (!push_dimensions(w, oi)) w->status = S7COMMPLUS_ERR_NO_MEMORY;
    emit(w, vte, oi, NODE_ARRAY, opt_off + element_opt, nonopt_off + element_nonopt, element_bit);
    w->name.size = name_mark, w->access.size = access_mark, w->dim_count = dim_mark;
}

/* A member (an entry of a type object's vartype list) at the given offsets of its parent. */
static void walk_member(walker *w, const s7commplus_vartype *vte, const s7commplus_varname *name, uint64_t opt_off,
                        uint64_t nonopt_off, unsigned depth) {
    if (!visit(w, depth)) return;
    offset_info oi;
    parse_offset_info(vte, &oi);
    size_t name_mark = w->name.size, access_mark = w->access.size;
    s7cp_buf_u8(&w->name, '.');
    if (name != NULL) s7cp_utf8_lossy(&w->name, name->name, name->size);
    s7cp_buf_u8(&w->access, '.');
    append_hex(&w->access, vte->lid);

    const ti_object *struct_type = oi.has_relation ? find_type(w, oi.relation_id) : NULL;
    int has_children;
    if (oi.is_1dim || oi.is_mdim) has_children = oi.array_element_count > 0;
    else has_children = struct_type != NULL && struct_type->vartype_count > 0;
    if (!has_children) {
        emit(w, vte, &oi, NODE_MEMBER, opt_off, nonopt_off, 0);
    } else {
        /* Descend: the member's own offsets start its children's. */
        uint64_t base_opt = opt_off + oi.opt_addr, base_nonopt = nonopt_off + oi.nonopt_addr;
        char label[96];
        if (oi.is_1dim) {
            uint64_t stride = oi.has_relation ? (struct_type != NULL ? struct_type->tcom_size : 0)
                                              : datatype_size(vte->softdatatype, oi.unspecified1);
            for (uint64_t elem = 0; elem < oi.array_element_count && w->status == S7COMMPLUS_OK; elem++) {
                int length = snprintf(label, sizeof label, "[%" PRId64 "]", (int64_t)elem + oi.array_lower_bound);
                size_t label_size = length > 0 ? (size_t)length : 0;
                if (oi.has_relation) {
                    walk_struct_element(w, vte, &oi, struct_type, label, label_size, elem, base_opt, base_nonopt,
                                        elem * oi.opt_struct_size, elem * stride, depth + 1);
                } else {
                    uint64_t element_nonopt = elem * stride;
                    uint32_t bit = 0;
                    if (vte->softdatatype == SDT_BOOL) element_nonopt = elem / 8, bit = (uint32_t)(elem % 8);
                    walk_basic_element(w, vte, &oi, label, label_size, elem, base_opt, base_nonopt, elem * stride,
                                       element_nonopt, bit, depth + 1);
                }
            }
        } else if (oi.is_mdim) {
            unsigned dimensions = 0;
            for (int i = 0; i < 6; i++) dimensions += oi.mdim_element_count[i] > 0;
            uint64_t stride = oi.has_relation ? (struct_type != NULL ? struct_type->tcom_size : 0)
                                              : datatype_size(vte->softdatatype, oi.unspecified1);
            int64_t xx[6] = {0};
            uint64_t arr_id = 0;
            for (uint64_t n = 1; n <= oi.array_element_count && w->status == S7COMMPLUS_OK; n++) {
                size_t length = 0;
                label[length++] = '[';
                for (int j = (int)dimensions - 1; j >= 0; j--) {
                    int written = snprintf(label + length, sizeof label - length, "%" PRId64 "%s",
                                           xx[j] + oi.mdim_lower_bounds[j], j > 0 ? "," : "");
                    if (written > 0) length += (size_t)written;
                }
                label[length++] = ']';
                uint64_t element = (n - 1) * stride;
                if (oi.has_relation) {
                    walk_struct_element(w, vte, &oi, struct_type, label, length, arr_id, base_opt, base_nonopt,
                                        (n - 1) * oi.opt_struct_size, element, depth + 1);
                } else {
                    uint64_t element_nonopt = element;
                    uint32_t bit = 0;
                    if (vte->softdatatype == SDT_BOOL) element_nonopt = arr_id / 8, bit = (uint32_t)(arr_id % 8);
                    walk_basic_element(w, vte, &oi, label, length, arr_id, base_opt, base_nonopt, element,
                                       element_nonopt, bit, depth + 1);
                }
                /* The odometer, axis 0 fastest; rows of Bools pad up to a byte. */
                xx[0]++;
                if ((vte->softdatatype == SDT_BOOL || vte->softdatatype == SDT_BBOOL) &&
                    xx[0] >= (int64_t)oi.mdim_element_count[0] && oi.mdim_element_count[0] % 8 != 0) {
                    arr_id += (uint64_t)(8 - xx[0] % 8);
                }
                for (int dim = 0; dim < 5; dim++) {
                    if (xx[dim] >= (int64_t)oi.mdim_element_count[dim]) xx[dim] = 0, xx[dim + 1]++;
                }
                arr_id++;
            }
        } else {
            walk_members(w, struct_type, base_opt, base_nonopt, depth + 1);
        }
    }
    w->name.size = name_mark, w->access.size = access_mark;
}

static void walk_members(walker *w, const ti_object *type, uint64_t opt_off, uint64_t nonopt_off, unsigned depth) {
    for (size_t i = 0; i < type->vartype_count && w->status == S7COMMPLUS_OK; i++) {
        if (depth == 0) w->declared = &type->vartypes[i];
        walk_member(w, &type->vartypes[i], i < type->varname_count ? &type->varnames[i] : NULL, opt_off, nonopt_off,
                    depth);
    }
}

/* s7commplus DeclaredFlags (#357), from TIA Portal's interface columns compared with the PLC's flags. */
int s7commplus_variable_retain(const s7commplus_variable *v) { return (v->bitoffset_flags & 0x80u) != 0; }
int s7commplus_variable_accessible(const s7commplus_variable *v) { return (v->attribute_flags & 0x200u) != 0; }
int s7commplus_variable_writable(const s7commplus_variable *v) { return (v->attribute_flags & 0x600u) == 0x200u; }
int s7commplus_variable_visible(const s7commplus_variable *v) { return (v->attribute_flags & 0xa00u) == 0xa00u; }

void s7commplus_variables_free(s7commplus_variable *variables, size_t count) {
    if (variables == NULL) return;
    for (size_t i = 0; i < count; i++) {
        free(variables[i].name);
        free(variables[i].access_sequence);
        free(variables[i].dimensions);
    }
    free(variables);
}

void s7cp_type_times_free(s7cp_type_time *times, size_t count) {
    for (size_t i = 0; i < count; i++) free(times[i].time);
    free(times);
}

/* Each root's type-info RID with its modification time, where the container reports one
 * (s7commplus _type_info_times). */
static s7commplus_status collect_times(const ti_object *container, const s7commplus_type_root *roots, size_t root_count,
                                       s7cp_type_time **times, size_t *time_count) {
    s7cp_type_time *out = calloc(container->child_count + 1, sizeof *out);
    if (out == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    size_t used = 0;
    for (size_t i = 0; i < container->child_count; i++) {
        const ti_object *type = &container->children[i];
        if (!type->has_modification_time) continue;
        int is_root = 0;
        for (size_t r = 0; r < root_count && !is_root; r++) is_root = roots[r].type_info_rid == type->relation_id;
        int seen = 0;
        for (size_t k = 0; k < used && !seen; k++) seen = out[k].rid == type->relation_id;
        if (!is_root || seen) continue;
        out[used].rid = type->relation_id;
        out[used].size = type->modification_time.size;
        out[used].time = malloc(out[used].size > 0 ? out[used].size : 1);
        if (out[used].time == NULL) {
            s7cp_type_times_free(out, used);
            return S7COMMPLUS_ERR_NO_MEMORY;
        }
        if (out[used].size > 0) memcpy(out[used].time, type->modification_time.data, out[used].size);
        used++;
    }
    *times = out;
    *time_count = used;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_build_variables(const uint8_t *explore_reply, size_t size,
                                             const s7commplus_type_root *roots, size_t root_count,
                                             s7commplus_variable **variables, size_t *count) {
    return s7cp_build_variables_timed(explore_reply, size, roots, root_count, variables, count, NULL, NULL);
}

s7commplus_status s7cp_build_variables_timed(const uint8_t *explore_reply, size_t size, const s7commplus_type_root *roots,
                                             size_t root_count, s7commplus_variable **variables, size_t *count,
                                             s7cp_type_time **times, size_t *time_count) {
    *variables = NULL;
    *count = 0;
    if (times != NULL) {
        *times = NULL;
        *time_count = 0;
    }
    s7cp_reader reader = s7cp_reader_make(explore_reply, size);
    uint32_t return_value;
    S7CP_TRY(s7cp_read_vlq_u32(&reader, &return_value));
    while (s7cp_reader_left(&reader) > 0 && reader.data[reader.offset] != S7CP_ELEMENT_START_OF_OBJECT) reader.offset++;
    ti_object *objects = NULL;
    size_t object_count = 0, capacity = 0;
    s7commplus_status status = S7COMMPLUS_OK;
    while (status == S7COMMPLUS_OK && s7cp_reader_left(&reader) > 0 &&
           reader.data[reader.offset] == S7CP_ELEMENT_START_OF_OBJECT) {
        if (object_count == capacity) {
            size_t grown = capacity ? 2 * capacity : 4;
            ti_object *bigger = realloc(objects, grown * sizeof *bigger);
            if (bigger == NULL) {
                status = S7COMMPLUS_ERR_NO_MEMORY;
                break;
            }
            objects = bigger, capacity = grown;
        }
        status = parse_object(&reader, &objects[object_count], 0);
        object_count++;
    }
    walker w;
    memset(&w, 0, sizeof w);
    s7cp_buf_init(&w.name);
    s7cp_buf_init(&w.access);
    w.status = status;
    const ti_object *container = status == S7COMMPLUS_OK ? find_container(objects, object_count) : NULL;
    if (container != NULL) {
        w.types = container->children;
        w.type_count = container->child_count;
        for (size_t i = 0; i < root_count && w.status == S7COMMPLUS_OK; i++) {
            const ti_object *type = find_type(&w, roots[i].type_info_rid);
            if (type == NULL || type->vartype_count == 0) continue;
            s7cp_buf_clear(&w.name);
            s7cp_buf_clear(&w.access);
            s7cp_buf_append(&w.name, roots[i].name, strlen(roots[i].name));
            append_hex(&w.access, roots[i].access_rid);
            walk_members(&w, type, 0, 0, 0);
        }
        if (w.status == S7COMMPLUS_OK && times != NULL) w.status = collect_times(container, roots, root_count, times, time_count);
    }
    for (size_t i = 0; i < object_count; i++) free_object(&objects[i]);
    free(objects);
    s7cp_buf_free(&w.name);
    s7cp_buf_free(&w.access);
    free(w.dims);
    if (w.status != S7COMMPLUS_OK) {
        s7commplus_variables_free(w.out, w.out_count);
        return w.status;
    }
    *variables = w.out;
    *count = w.out_count;
    return S7COMMPLUS_OK;
}

#define MAX_OBJECT_START_CANDIDATES 8u

static const ti_object *find_object(const ti_object *objects, size_t count, uint32_t relation_id) {
    for (size_t i = 0; i < count; i++) {
        if (objects[i].relation_id == relation_id && objects[i].has_modification_time) return &objects[i];
        const ti_object *found = find_object(objects[i].children, objects[i].child_count, relation_id);
        if (found != NULL) return found;
    }
    return NULL;
}

int s7cp_find_type_info_time(const uint8_t *payload, size_t size, uint32_t relation_id, s7cp_buf *time) {
    s7cp_reader reader = s7cp_reader_make(payload, size);
    uint32_t return_value;
    if (s7cp_read_vlq_u32(&reader, &return_value) != S7COMMPLUS_OK || return_value != 0) return 0;
    size_t offset = reader.offset;
    /* Try the first object starts until one holds the object (find_object_attribute). */
    for (unsigned candidate = 0; candidate < MAX_OBJECT_START_CANDIDATES; candidate++) {
        while (offset < size && payload[offset] != S7CP_ELEMENT_START_OF_OBJECT) offset++;
        if (offset >= size) break;
        s7cp_reader list = s7cp_reader_make(payload, size);
        list.offset = offset;
        ti_object *objects = NULL;
        size_t count = 0, capacity = 0;
        s7commplus_status status = S7COMMPLUS_OK;
        while (status == S7COMMPLUS_OK && s7cp_reader_left(&list) > 0 &&
               list.data[list.offset] == S7CP_ELEMENT_START_OF_OBJECT) {
            if (count == capacity) {
                size_t grown = capacity ? 2 * capacity : 4;
                ti_object *bigger = realloc(objects, grown * sizeof *bigger);
                if (bigger == NULL) {
                    status = S7COMMPLUS_ERR_NO_MEMORY;
                    break;
                }
                objects = bigger, capacity = grown;
            }
            status = parse_object(&list, &objects[count], 0);
            count++;
        }
        const ti_object *found = status == S7COMMPLUS_OK ? find_object(objects, count, relation_id) : NULL;
        int ok = 0;
        if (found != NULL) {
            s7cp_buf_clear(time);
            s7cp_buf_append(time, found->modification_time.data, found->modification_time.size);
            ok = !time->failed;
        }
        for (size_t i = 0; i < count; i++) free_object(&objects[i]);
        free(objects);
        if (ok) return 1;
        offset++;
    }
    return 0;
}

/* --- Program objects (s7commplus _parse_program_objects) --- */

#define ID_BLOCK_BLOCK_NUMBER 2521u
#define ID_BLOCK_BLOCK_LANGUAGE 2523u
#define ID_BLOCK_KNOWHOW_PROTECTED 0x9DCu
#define ID_BLOCK_UNLINKED 0x9DFu

typedef struct open_object {
    uint32_t rid, class_id, class_flags;
    char *name;
    int has_block_number;
    uint32_t block_number;
    int has_language;
    uint32_t language;
    int knowhow_protected;
    int unlinked;
} open_object;

void s7commplus_program_objects_free(s7commplus_program_object *objects, size_t count) {
    if (objects == NULL) return;
    for (size_t i = 0; i < count; i++) free(objects[i].name);
    free(objects);
}

/* A block name: UTF-16BE when it holds a zero byte, else one byte per character
 * (latin-1), with trailing NULs removed. */
static char *object_name(const uint8_t *value, size_t size) {
    s7cp_buf text;
    s7cp_buf_init(&text);
    s7cp_object_name(&text, value, size);
    char *name = text.failed ? NULL : copy_string(&text);
    s7cp_buf_free(&text);
    return name;
}

s7commplus_status s7cp_parse_program_objects(const uint8_t *payload, size_t size, s7commplus_program_object **objects,
                                             size_t *count) {
    s7cp_reader reader = s7cp_reader_make(payload, size);
    uint64_t return_value;
    *objects = NULL;
    *count = 0;
    s7commplus_program_object *out = NULL;
    size_t used = 0, capacity = 0;
    open_object *stack = NULL;
    size_t depth = 0, stack_capacity = 0;
    s7commplus_status status = S7COMMPLUS_OK;
    s7cp_buf value;
    s7cp_buf_init(&value);
    if (size > 0) status = s7cp_read_vlq_u64(&reader, &return_value);
    while (status == S7COMMPLUS_OK && s7cp_reader_left(&reader) > 0) {
        uint8_t tag = reader.data[reader.offset];
        if (tag == S7CP_ELEMENT_START_OF_OBJECT) {
            reader.offset++;
            if (s7cp_reader_left(&reader) < 4) break;
            open_object object;
            memset(&object, 0, sizeof object);
            uint32_t ignored;
            s7cp_read_u32(&reader, &object.rid);
            status = s7cp_read_vlq_u32(&reader, &object.class_id);
            if (status == S7COMMPLUS_OK) status = s7cp_read_vlq_u32(&reader, &object.class_flags);
            if (status == S7COMMPLUS_OK) status = s7cp_read_vlq_u32(&reader, &ignored);
            if (status != S7COMMPLUS_OK) break;
            if (depth == stack_capacity) {
                size_t grown = stack_capacity ? 2 * stack_capacity : 8;
                open_object *bigger = realloc(stack, grown * sizeof *bigger);
                if (bigger == NULL) {
                    status = S7COMMPLUS_ERR_NO_MEMORY;
                    break;
                }
                stack = bigger, stack_capacity = grown;
            }
            stack[depth++] = object;
        } else if (tag == S7CP_ELEMENT_TERMINATING_OBJECT) {
            reader.offset++;
            if (depth == 0) continue;
            if (used == capacity) {
                size_t grown = capacity ? 2 * capacity : 16;
                s7commplus_program_object *bigger = realloc(out, grown * sizeof *bigger);
                if (bigger == NULL) {
                    status = S7COMMPLUS_ERR_NO_MEMORY;
                    break;
                }
                out = bigger, capacity = grown;
            }
            open_object *object = &stack[--depth];
            s7commplus_program_object *done = &out[used++];
            done->rid = object->rid;
            done->class_id = object->class_id;
            done->class_flags = object->class_flags;
            done->has_block_number = object->has_block_number;
            done->block_number = object->block_number;
            done->has_language = object->has_language;
            done->language = object->language;
            done->knowhow_protected = object->knowhow_protected;
            done->unlinked = object->unlinked;
            done->name = object->name != NULL ? object->name : calloc(1, 1);
            object->name = NULL;
            if (done->name == NULL) {
                status = S7COMMPLUS_ERR_NO_MEMORY;
                break;
            }
        } else if (tag == S7CP_ELEMENT_ATTRIBUTE) {
            reader.offset++;
            uint32_t id;
            status = s7cp_read_vlq_u32(&reader, &id);
            if (status != S7COMMPLUS_OK) break;
            size_t start = reader.offset;
            s7cp_buf_clear(&value);
            if (s7cp_value_to_bytes(&reader, &value, 0) != S7COMMPLUS_OK || value.failed) {
                break; /* an undecodable value: the list stops here, as the reference's does */
            }
            uint8_t flags = reader.data[start], datatype = reader.data[start + 1];
            if (depth == 0) continue;
            open_object *object = &stack[depth - 1];
            if (id == S7CP_ID_OBJECT_VARIABLE_TYPE_NAME) {
                char *name = object_name(value.data != NULL ? value.data : (const uint8_t *)"", value.size);
                if (name == NULL) {
                    status = S7COMMPLUS_ERR_NO_MEMORY;
                    break;
                }
                free(object->name);
                object->name = name;
            } else if (id == ID_BLOCK_BLOCK_LANGUAGE) {
                /* A USInt's first byte, or a UInt's or Word's first two. */
                if (value.size > 0 && !(flags & 0x10) && datatype == S7COMMPLUS_DT_USINT) {
                    object->language = value.data[0];
                    object->has_language = 1;
                } else if (value.size >= 2 && !(flags & 0x10) &&
                           (datatype == S7COMMPLUS_DT_UINT || datatype == S7COMMPLUS_DT_WORD)) {
                    object->language = (uint32_t)value.data[0] << 8 | value.data[1];
                    object->has_language = 1;
                }
            } else if (id == ID_BLOCK_KNOWHOW_PROTECTED) {
                /* A scalar integer counts by being zero or not; any other value protects. */
                int integer = !(flags & 0x10) &&
                              (datatype == S7COMMPLUS_DT_USINT || datatype == S7COMMPLUS_DT_UINT ||
                               datatype == S7COMMPLUS_DT_UDINT || datatype == S7COMMPLUS_DT_BYTE ||
                               datatype == S7COMMPLUS_DT_WORD || datatype == S7COMMPLUS_DT_DWORD);
                int nonzero = 0;
                for (size_t i = 0; i < value.size; i++) nonzero |= value.data[i] != 0;
                object->knowhow_protected = integer ? nonzero : 1;
            } else if (id == ID_BLOCK_UNLINKED) {
                if (value.size > 0) object->unlinked = value.data[0] != 0;
            } else if (id == ID_BLOCK_BLOCK_NUMBER && value.size > 0 && !(flags & 0x10) &&
                       (datatype == S7COMMPLUS_DT_UINT || datatype == S7COMMPLUS_DT_UDINT)) {
                uint32_t number = 0;
                for (size_t i = 0; i < value.size; i++) number = (number << 8) | value.data[i];
                object->block_number = number;
                object->has_block_number = 1;
            }
        } else {
            reader.offset++;
        }
    }
    for (size_t i = 0; i < depth; i++) free(stack[i].name);
    free(stack);
    s7cp_buf_free(&value);
    if (status != S7COMMPLUS_OK) {
        s7commplus_program_objects_free(out, used);
        return status;
    }
    *objects = out;
    *count = used;
    return S7COMMPLUS_OK;
}
