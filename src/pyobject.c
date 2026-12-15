/* PValues and objects read as the Python client reads them (see pyobject.h). */
#include "pyobject.h"

#include <stdlib.h>
#include <string.h>

#include "codec.h"
#include "s7commplus/pvalue.h"
#include "s7commplus/typeinfo.h"

int s7cp_py_vlq(const uint8_t *d, size_t n, size_t *pos, int kind, uint64_t *value) {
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
        int32_t v = 0;
        status = s7cp_read_vlq_i32(&reader, &v);
        *value = (uint64_t)(int64_t)v;
    } else {
        int64_t v = 0;
        status = s7cp_read_vlq_i64(&reader, &v);
        *value = (uint64_t)v;
    }
    if (status != S7COMMPLUS_OK) return 0;
    *pos = reader.offset;
    return 1;
}

/* data[from:from + count] as Python slices it: cut short at the end. */
static void slice(s7cp_buf *out, const uint8_t *d, size_t n, size_t from, size_t count) {
    if (out == NULL || from >= n) return;
    s7cp_buf_append(out, d + from, count < n - from ? count : n - from);
}

/* codec.decode_blob_element */
static int py_blob(const uint8_t *d, size_t n, size_t *pos, s7cp_buf *out) {
    uint64_t root, flags, length;
    if (!s7cp_py_vlq(d, n, pos, 0, &root)) return 0;
    if (root > 1) {
        if (*pos + 8 > n) return 0;
        *pos += 8;
        if (!s7cp_py_vlq(d, n, pos, 0, &flags) || (flags != 0x02 && flags != 0x03 && flags != 0x83)) return 0;
    }
    if (!s7cp_py_vlq(d, n, pos, 0, &length) || *pos + length > n) return 0;
    if (out != NULL) s7cp_buf_append(out, d + *pos, (size_t)length);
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

/* An array element re-encoded as _vlq_element_codec's encoder writes it. */
static void encode_vlq(s7cp_buf *out, int kind, uint64_t value) {
    if (out == NULL) return;
    if (kind == 0) s7cp_buf_vlq_u32(out, (uint32_t)value);
    else if (kind == 1) s7cp_buf_vlq_u64(out, value);
    else if (kind == 2) s7cp_buf_vlq_i32(out, (int32_t)(int64_t)value);
    else s7cp_buf_vlq_i64(out, (int64_t)value);
}

int s7cp_py_value(const uint8_t *d, size_t n, size_t *pos, unsigned depth, s7cp_buf *out) {
    if (depth > S7CP_PY_MAX_NESTING || *pos + 2 > n) return 0;
    uint8_t flags = d[*pos], datatype = d[*pos + 1];
    unsigned kind = flags & 0x70u;
    *pos += 2;
    uint64_t value;
    if (kind == 0x40) {
        if (datatype != S7COMMPLUS_DT_BLOB && datatype != S7COMMPLUS_DT_WSTRING) return 0;
        uint64_t keys[64];
        size_t key_count = 0;
        for (;;) {
            if (!s7cp_py_vlq(d, n, pos, 0, &value)) return 0;
            if (value == 0) return 1;
            for (size_t i = 0; i < key_count; i++) {
                if (keys[i] == value) return 0;
            }
            if (key_count < 64) keys[key_count++] = value;
            if (datatype == S7COMMPLUS_DT_BLOB) {
                if (!py_blob(d, n, pos, out)) return 0;
            } else {
                uint64_t length;
                if (!s7cp_py_vlq(d, n, pos, 0, &length) || *pos + length > n) return 0;
                if (out != NULL) s7cp_buf_append(out, d + *pos, (size_t)length);
                *pos += (size_t)length;
            }
        }
    }
    if (kind == 0x10 || kind == 0x20) {
        uint64_t count;
        if (!s7cp_py_vlq(d, n, pos, 0, &count)) return 0;
        if (datatype == S7COMMPLUS_DT_BLOB) {
            for (uint64_t i = 0; i < count; i++) {
                if (!py_blob(d, n, pos, out)) return 0;
            }
            return 1;
        }
        size_t width = py_element_size(datatype);
        if (width > 0) {
            slice(out, d, n, *pos, (size_t)count * width);
            *pos += (size_t)count * width;
            return 1;
        }
        int vlq_kind = py_vlq_kind(datatype);
        for (uint64_t i = 0; i < count; i++) {
            if (!s7cp_py_vlq(d, n, pos, vlq_kind, &value)) return 0;
            encode_vlq(out, vlq_kind, value);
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
        slice(out, d, n, *pos, py_element_size(datatype));
        *pos += py_element_size(datatype);
        return 1;
    case S7COMMPLUS_DT_UDINT: case S7COMMPLUS_DT_AID:
        if (!s7cp_py_vlq(d, n, pos, 0, &value)) return 0;
        if (out != NULL) s7cp_buf_u32(out, (uint32_t)value);
        return 1;
    case S7COMMPLUS_DT_DINT:
        if (!s7cp_py_vlq(d, n, pos, 2, &value)) return 0;
        if (out != NULL) s7cp_buf_u32(out, (uint32_t)value);
        return 1;
    case S7COMMPLUS_DT_ULINT:
    case S7COMMPLUS_DT_LINT:
    case S7COMMPLUS_DT_TIMESPAN:
        if (!s7cp_py_vlq(d, n, pos, py_vlq_kind(datatype), &value)) return 0;
        if (out != NULL) s7cp_buf_u64(out, value);
        return 1;
    case S7COMMPLUS_DT_BLOB: return py_blob(d, n, pos, out);
    case S7COMMPLUS_DT_WSTRING: case S7COMMPLUS_DT_S7STRING: {
        uint64_t length;
        if (!s7cp_py_vlq(d, n, pos, 0, &length)) return 0;
        slice(out, d, n, *pos, (size_t)length);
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
            if (!s7cp_py_vlq(d, n, pos, 0, &transport) || !s7cp_py_vlq(d, n, pos, 0, &count)) return 0;
            if ((transport & 0x400u) && !s7cp_py_vlq(d, n, pos, 0, &count)) return 0;
            slice(out, d, n, *pos, (size_t)count);
            *pos += (size_t)count;
            return 1;
        }
        for (;;) {
            if (!s7cp_py_vlq(d, n, pos, 0, &value)) return 0;
            if (value == 0) return 1;
            if (!s7cp_py_value(d, n, pos, depth + 1, out)) return 0;
        }
    }
    default: return 0;
    }
}

/* The vartype or varname list after a 0xAB or 0xAC tag, as parse_vartype_list and
 * parse_varname_list read it. */
static int py_list(const uint8_t *d, size_t n, size_t *pos, uint8_t tag) {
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
    return 1;
}

/* parse_object, keeping what `obj` asks for when it is not NULL. -1: out of memory. */
static int parse(const uint8_t *d, size_t n, size_t *pos, unsigned depth, s7cp_py_obj *obj, const uint32_t *wanted,
                 size_t wanted_count) {
    if (depth > S7CP_PY_MAX_NESTING || *pos >= n || d[*pos] != S7CP_ELEMENT_START_OF_OBJECT || *pos + 5 > n) return 0;
    if (obj != NULL) obj->relation_id = s7cp_get_u32(d + *pos + 1);
    *pos += 5;
    uint64_t value;
    for (int i = 0; i < 3; i++) {
        if (!s7cp_py_vlq(d, n, pos, 0, &value)) return 0;
        if (i == 0 && obj != NULL) obj->class_id = (uint32_t)value;
    }
    while (*pos < n) {
        uint8_t tag = d[*pos];
        if (tag == S7CP_ELEMENT_TERMINATING_OBJECT) {
            (*pos)++;
            return 1;
        }
        if (tag == S7CP_ELEMENT_ATTRIBUTE) {
            (*pos)++;
            if (!s7cp_py_vlq(d, n, pos, 0, &value)) return 0;
            s7cp_buf *out = NULL;
            if (obj != NULL) {
                for (size_t i = 0; i < wanted_count; i++) {
                    if (wanted[i] == value) {
                        out = &obj->values[i];
                        s7cp_buf_clear(out);
                        obj->present[i] = 1;
                        break;
                    }
                }
            }
            if (!s7cp_py_value(d, n, pos, depth, out)) return 0;
            if (out != NULL && out->failed) return -1;
        } else if (tag == 0xab || tag == 0xac) {
            (*pos)++;
            if (!py_list(d, n, pos, tag)) return 0;
        } else if (tag == S7CP_ELEMENT_START_OF_OBJECT) {
            s7cp_py_obj *child = NULL;
            if (obj != NULL) {
                if (obj->child_count == obj->child_capacity) {
                    size_t capacity = obj->child_capacity ? obj->child_capacity * 2 : 4;
                    s7cp_py_obj *grown = realloc(obj->children, capacity * sizeof *grown);
                    if (grown == NULL) return -1;
                    obj->children = grown;
                    obj->child_capacity = capacity;
                }
                child = &obj->children[obj->child_count];
                memset(child, 0, sizeof *child);
                child->values = calloc(wanted_count ? wanted_count : 1, sizeof *child->values);
                child->present = calloc(wanted_count ? wanted_count : 1, 1);
                if (child->values == NULL || child->present == NULL) {
                    free(child->values);
                    free(child->present);
                    return -1;
                }
                obj->child_count++;
            }
            int result = parse(d, n, pos, depth + 1, child, wanted, wanted_count);
            if (result != 1) return result;
        } else {
            (*pos)++;
        }
    }
    return 1;
}

int s7cp_py_object(const uint8_t *d, size_t n, size_t *pos, unsigned depth) {
    return parse(d, n, pos, depth, NULL, NULL, 0) == 1;
}

static void free_obj(s7cp_py_obj *obj, size_t wanted_count) {
    for (size_t i = 0; i < obj->child_count; i++) free_obj(&obj->children[i], wanted_count);
    free(obj->children);
    if (obj->values != NULL) {
        for (size_t i = 0; i < wanted_count; i++) s7cp_buf_free(&obj->values[i]);
    }
    free(obj->values);
    free(obj->present);
}

void s7cp_py_objects_free(s7cp_py_obj *objects, size_t count, size_t wanted_count) {
    if (objects == NULL) return;
    for (size_t i = 0; i < count; i++) free_obj(&objects[i], wanted_count);
    free(objects);
}

int s7cp_py_object_list(const uint8_t *d, size_t n, size_t pos, const uint32_t *wanted, size_t wanted_count,
                        s7cp_py_obj **objects, size_t *count) {
    /* the list is kept as the children of a holder object */
    s7cp_py_obj holder;
    memset(&holder, 0, sizeof holder);
    int result = 1;
    while (pos < n && d[pos] == S7CP_ELEMENT_START_OF_OBJECT) {
        if (holder.child_count == holder.child_capacity) {
            size_t capacity = holder.child_capacity ? holder.child_capacity * 2 : 4;
            s7cp_py_obj *grown = realloc(holder.children, capacity * sizeof *grown);
            if (grown == NULL) {
                result = -1;
                break;
            }
            holder.children = grown;
            holder.child_capacity = capacity;
        }
        s7cp_py_obj *obj = &holder.children[holder.child_count];
        memset(obj, 0, sizeof *obj);
        obj->values = calloc(wanted_count ? wanted_count : 1, sizeof *obj->values);
        obj->present = calloc(wanted_count ? wanted_count : 1, 1);
        if (obj->values == NULL || obj->present == NULL) {
            free(obj->values);
            free(obj->present);
            result = -1;
            break;
        }
        holder.child_count++;
        result = parse(d, n, &pos, 0, obj, wanted, wanted_count);
        if (result != 1) break;
    }
    if (result != 1) {
        s7cp_py_objects_free(holder.children, holder.child_count, wanted_count);
        return result;
    }
    *objects = holder.children;
    *count = holder.child_count;
    return 1;
}
