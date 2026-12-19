#include "tree.h"

#include <stdlib.h>
#include <string.h>

#include "codec.h"
#include "s7commplus/typeinfo.h"
#include "s7commplus/vlq.h"

/* The element size of a fixed-size array datatype, or 0 (Tree.lean arrayElementSize). */
static size_t array_element_size(uint8_t datatype) {
    switch (datatype) {
    case S7COMMPLUS_DT_BOOL:
    case S7COMMPLUS_DT_USINT:
    case S7COMMPLUS_DT_BYTE:
    case S7COMMPLUS_DT_SINT:
        return 1;
    case S7COMMPLUS_DT_UINT:
    case S7COMMPLUS_DT_WORD:
    case S7COMMPLUS_DT_INT:
        return 2;
    case S7COMMPLUS_DT_REAL:
    case S7COMMPLUS_DT_RID:
        return 4;
    case S7COMMPLUS_DT_LREAL:
    case S7COMMPLUS_DT_TIMESTAMP:
        return 8;
    default:
        return 0;
    }
}

static void clear_value(s7cp_value *value) { memset(value, 0, sizeof *value); }

s7commplus_status s7cp_decode_value(s7cp_reader *reader, int lenient, s7cp_value *value) {
    s7cp_reader probe = *reader;
    uint8_t flags, datatype;
    clear_value(value);
    S7CP_TRY(s7cp_read_u8(&probe, &flags));
    S7CP_TRY(s7cp_read_u8(&probe, &datatype));
    value->flags = flags;
    value->datatype = datatype;
    int array = flags == 0x10 || flags == 0x90 || (lenient && flags == 0x20);
    if (array) {
        uint32_t count;
        S7CP_TRY(s7cp_read_vlq_u32(&probe, &count));
        value->count = count;
        value->body = probe.data + probe.offset;
        size_t start = probe.offset;
        size_t width = array_element_size(datatype);
        if (datatype == S7COMMPLUS_DT_BLOB) {
            value->kind = S7CP_VALUE_BLOB_ARRAY;
            for (uint32_t index = 0; index < count; index++) {
                s7commplus_pvalue element;
                S7CP_TRY(s7cp_read_blob_body(&probe, &element));
            }
        } else if (width != 0) {
            value->kind = S7CP_VALUE_ARRAY;
            value->fixed_width = 1;
            if ((uint64_t)count * width > s7cp_reader_left(&probe)) return S7COMMPLUS_ERR_TRUNCATED;
            const uint8_t *elements;
            S7CP_TRY(s7cp_read_bytes(&probe, (size_t)count * width, &elements));
        } else if (lenient) {
            value->kind = S7CP_VALUE_ARRAY;
            for (uint32_t index = 0; index < count; index++) {
                s7commplus_pvalue element;
                S7CP_TRY(s7cp_read_scalar_body(&probe, datatype, &element));
            }
        } else {
            return S7COMMPLUS_ERR_UNSUPPORTED;
        }
        value->body_size = probe.offset - start;
    } else if (flags == 0x40) {
        if (!lenient && datatype != S7COMMPLUS_DT_BLOB && datatype != S7COMMPLUS_DT_WSTRING) {
            return S7COMMPLUS_ERR_UNSUPPORTED;
        }
        value->kind = S7CP_VALUE_SPARSE;
        value->body = probe.data + probe.offset;
        size_t start = probe.offset;
        for (;;) {
            uint32_t key;
            S7CP_TRY(s7cp_read_vlq_u32(&probe, &key));
            if (key == 0) break;
            s7commplus_pvalue element;
            S7CP_TRY(s7cp_read_scalar_body(&probe, datatype, &element));
            value->count++;
        }
        value->body_size = probe.offset - start;
    } else {
        if (!lenient && flags != 0x00 && flags != 0x80) return S7COMMPLUS_ERR_UNSUPPORTED;
        value->kind = S7CP_VALUE_SCALAR;
        S7CP_TRY(s7cp_read_scalar_body(&probe, datatype, &value->scalar));
        value->scalar.flags = flags;
    }
    *reader = probe;
    return S7COMMPLUS_OK;
}

void s7cp_value_iter_init(s7cp_value_iter *iter, const s7cp_value *value) {
    iter->value = value;
    iter->reader = s7cp_reader_make(value->body, value->body_size);
    iter->index = 0;
}

int s7cp_value_iter_next(s7cp_value_iter *iter, uint32_t *key, s7commplus_pvalue *element) {
    const s7cp_value *value = iter->value;
    if (value->kind == S7CP_VALUE_SCALAR || iter->index >= value->count) return 0;
    *key = 0;
    if (value->kind == S7CP_VALUE_SPARSE) {
        if (s7cp_read_vlq_u32(&iter->reader, key) != S7COMMPLUS_OK || *key == 0) return 0;
    }
    if (value->kind == S7CP_VALUE_ARRAY && value->fixed_width) {
        size_t width = array_element_size(value->datatype);
        const uint8_t *bytes;
        if (s7cp_read_bytes(&iter->reader, width, &bytes) != S7COMMPLUS_OK) return 0;
        s7cp_reader one = s7cp_reader_make(bytes, width);
        if (s7cp_read_scalar_body(&one, value->datatype, element) != S7COMMPLUS_OK) return 0;
    } else if (s7cp_read_scalar_body(&iter->reader, value->datatype, element) != S7COMMPLUS_OK) {
        return 0;
    }
    element->flags = 0;
    iter->index++;
    return 1;
}

static void append_raw(s7cp_buf *out, const s7commplus_pvalue *scalar) {
    if (scalar->data != NULL) {
        s7cp_buf_append(out, scalar->data, scalar->size);
    } else {
        uint8_t raw[8];
        size_t length = s7commplus_pvalue_raw(scalar, raw, sizeof raw);
        if (length <= sizeof raw) s7cp_buf_append(out, raw, length);
    }
}

void s7cp_value_raw(const s7cp_value *value, s7cp_buf *out) {
    if (value->kind == S7CP_VALUE_SCALAR) {
        append_raw(out, &value->scalar);
        return;
    }
    if (value->kind == S7CP_VALUE_ARRAY && value->fixed_width) {
        s7cp_buf_append(out, value->body, value->body_size);
        return;
    }
    s7cp_value_iter iter;
    uint32_t key;
    s7commplus_pvalue element;
    s7cp_value_iter_init(&iter, value);
    while (s7cp_value_iter_next(&iter, &key, &element)) append_raw(out, &element);
}

int s7cp_value_int(const s7cp_value *value, int *negative, uint64_t *magnitude) {
    if (value->kind != S7CP_VALUE_SCALAR) return 0;
    const s7commplus_pvalue *scalar = &value->scalar;
    uint64_t bits = scalar->bits;
    int is_signed = 0;
    switch (scalar->datatype) {
    case S7COMMPLUS_DT_BOOL:
        bits = bits != 0;
        break;
    case S7COMMPLUS_DT_USINT:
    case S7COMMPLUS_DT_BYTE:
    case S7COMMPLUS_DT_UINT:
    case S7COMMPLUS_DT_WORD:
    case S7COMMPLUS_DT_UDINT:
    case S7COMMPLUS_DT_AID:
    case S7COMMPLUS_DT_DWORD:
    case S7COMMPLUS_DT_RID:
    case S7COMMPLUS_DT_ULINT:
    case S7COMMPLUS_DT_LWORD:
    case S7COMMPLUS_DT_TIMESTAMP:
        break;
    case S7COMMPLUS_DT_SINT:
    case S7COMMPLUS_DT_INT:
    case S7COMMPLUS_DT_DINT:
    case S7COMMPLUS_DT_LINT:
    case S7COMMPLUS_DT_TIMESPAN:
        is_signed = 1;
        break;
    default:
        return 0;
    }
    /* Signed values are held sign-extended to 64 bits. */
    if (is_signed && (bits >> 63) != 0) {
        *negative = 1;
        *magnitude = ~bits + 1u;
    } else {
        *negative = 0;
        *magnitude = bits;
    }
    return 1;
}

void s7cp_tree_init(s7cp_tree *tree) { memset(tree, 0, sizeof *tree); }

void s7cp_tree_free(s7cp_tree *tree) {
    free(tree->items);
    s7cp_tree_init(tree);
}

static s7cp_item *push_item(s7cp_tree *tree) {
    if (tree->count == tree->capacity) {
        size_t capacity = tree->capacity ? tree->capacity * 2 : 32;
        s7cp_item *grown = realloc(tree->items, capacity * sizeof *grown);
        if (grown == NULL) return NULL;
        tree->items = grown;
        tree->capacity = capacity;
    }
    s7cp_item *item = &tree->items[tree->count++];
    memset(item, 0, sizeof *item);
    return item;
}

/* The value after an attribute id or member key: a struct header opens a struct (decodeSlot). */
static s7commplus_status decode_slot(s7cp_reader *reader, int lenient, s7cp_item *item, int *opens_struct) {
    s7cp_reader probe = *reader;
    uint8_t flags, datatype;
    S7CP_TRY(s7cp_read_u8(&probe, &flags));
    S7CP_TRY(s7cp_read_u8(&probe, &datatype));
    if (flags == 0x00 && datatype == S7COMMPLUS_DT_STRUCT) {
        S7CP_TRY(s7cp_read_u32(&probe, &item->target));
        *opens_struct = 1;
        *reader = probe;
        return S7COMMPLUS_OK;
    }
    *opens_struct = 0;
    return s7cp_decode_value(reader, lenient, &item->value);
}

enum { FRAME_OBJECT = 1, FRAME_STRUCT = 2 };

s7commplus_status s7cp_decode_tree(s7cp_reader *reader, int lenient, s7cp_tree *tree) {
    s7cp_reader probe = *reader;
    size_t first = tree->count;
    unsigned char *stack = NULL;
    size_t depth = 0, capacity = 0;
    s7commplus_status status = S7COMMPLUS_OK;
    for (;;) {
        int top = depth == 0 ? FRAME_OBJECT : stack[depth - 1];
        s7cp_item *item = push_item(tree);
        if (item == NULL) {
            status = S7COMMPLUS_ERR_NO_MEMORY;
            break;
        }
        item->depth = (unsigned)depth;
        int push = 0, pop = 0;
        if (top == FRAME_OBJECT) {
            uint8_t tag;
            if ((status = s7cp_read_u8(&probe, &tag)) != S7COMMPLUS_OK) break;
            if (tag == 0xa1) {
                item->kind = S7CP_ITEM_OBJECT_START;
                if ((status = s7cp_read_u32(&probe, &item->id)) != S7COMMPLUS_OK ||
                    (status = s7cp_read_vlq_u32(&probe, &item->class_id)) != S7COMMPLUS_OK ||
                    (status = s7cp_read_vlq_u32(&probe, &item->class_flags)) != S7COMMPLUS_OK ||
                    (status = s7cp_read_vlq_u32(&probe, &item->attribute_id)) != S7COMMPLUS_OK) {
                    break;
                }
                if (item->attribute_id != 0 &&
                    (status = s7cp_read_vlq_u32(&probe, &item->attribute_flags)) != S7COMMPLUS_OK) {
                    break;
                }
                push = FRAME_OBJECT;
            } else if (depth == 0) {
                status = S7COMMPLUS_ERR_MALFORMED; /* a tree starts with an object */
                break;
            } else if (tag == 0xa2) {
                item->kind = S7CP_ITEM_OBJECT_END;
                pop = 1;
            } else if (tag == 0xa3) {
                int opens;
                if ((status = s7cp_read_vlq_u32(&probe, &item->id)) != S7COMMPLUS_OK ||
                    (status = decode_slot(&probe, lenient, item, &opens)) != S7COMMPLUS_OK) {
                    break;
                }
                item->kind = opens ? S7CP_ITEM_ATTRIBUTE_STRUCT : S7CP_ITEM_ATTRIBUTE;
                if (opens) push = FRAME_STRUCT;
            } else if (tag == 0xa4) {
                item->kind = S7CP_ITEM_RELATION;
                if ((status = s7cp_read_vlq_u32(&probe, &item->id)) != S7COMMPLUS_OK ||
                    (status = s7cp_read_u32(&probe, &item->target)) != S7COMMPLUS_OK) {
                    break;
                }
            } else if (tag == 0xab || tag == 0xac) {
                size_t count, consumed;
                const uint8_t *rest = probe.data + probe.offset;
                size_t left = s7cp_reader_left(&probe);
                if (tag == 0xab) {
                    s7commplus_vartype *list;
                    status = s7commplus_decode_vartype_list(rest, left, &list, &count, &consumed);
                    if (status == S7COMMPLUS_OK) free(list);
                } else {
                    s7commplus_varname *list;
                    status = s7commplus_decode_varname_list(rest, left, &list, &count, &consumed);
                    if (status == S7COMMPLUS_OK) free(list);
                }
                if (status != S7COMMPLUS_OK) break;
                item->kind = tag == 0xab ? S7CP_ITEM_VARTYPES : S7CP_ITEM_VARNAMES;
                item->value.body = rest;
                item->value.body_size = consumed;
                probe.offset += consumed;
            } else {
                status = S7COMMPLUS_ERR_MALFORMED;
                break;
            }
        } else {
            uint8_t first_byte;
            if ((status = s7cp_read_u8(&probe, &first_byte)) != S7COMMPLUS_OK) break;
            if (first_byte == 0x00) {
                item->kind = S7CP_ITEM_STRUCT_END;
                pop = 1;
            } else {
                probe.offset--;
                int opens;
                if ((status = s7cp_read_vlq_u32(&probe, &item->id)) != S7COMMPLUS_OK) break;
                if (item->id == 0) {
                    status = S7COMMPLUS_ERR_MALFORMED;
                    break;
                }
                if ((status = decode_slot(&probe, lenient, item, &opens)) != S7COMMPLUS_OK) break;
                item->kind = opens ? S7CP_ITEM_MEMBER_STRUCT : S7CP_ITEM_MEMBER;
                if (opens) push = FRAME_STRUCT;
            }
        }
        if (push) {
            if (depth == capacity) {
                size_t grown_capacity = capacity ? capacity * 2 : 16;
                unsigned char *grown = realloc(stack, grown_capacity);
                if (grown == NULL) {
                    status = S7COMMPLUS_ERR_NO_MEMORY;
                    break;
                }
                stack = grown;
                capacity = grown_capacity;
            }
            stack[depth++] = (unsigned char)push;
        } else if (pop) {
            depth--;
            if (depth == 0) break;
        }
    }
    free(stack);
    if (status != S7COMMPLUS_OK) {
        tree->count = first;
        return status;
    }
    *reader = probe;
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_decode_trees(s7cp_reader *reader, int lenient, s7cp_tree *tree) {
    while (s7cp_reader_left(reader) > 0 && reader->data[reader->offset] == 0xa1) {
        S7CP_TRY(s7cp_decode_tree(reader, lenient, tree));
    }
    return S7COMMPLUS_OK;
}

static int all_zero(const uint8_t *data, size_t size) {
    for (size_t i = 0; i < size; i++) {
        if (data[i] != 0) return 0;
    }
    return 1;
}

s7commplus_status s7cp_decode_explore_reply(const uint8_t *payload, size_t size, int integrity_id, s7cp_tree *tree) {
    s7cp_reader reader = s7cp_reader_make(payload, size);
    uint64_t return_value;
    uint32_t explore_id, integrity;
    S7CP_TRY(s7cp_read_vlq_u64(&reader, &return_value));
    if (return_value != 0) return S7COMMPLUS_ERR_PLC;
    S7CP_TRY(s7cp_read_u32(&reader, &explore_id));
    if (integrity_id) S7CP_TRY(s7cp_read_vlq_u32(&reader, &integrity));
    S7CP_TRY(s7cp_decode_trees(&reader, 0, tree));
    /* A controller ends its objects with zero bytes, or an IntegrityId and zero bytes; any
     * other bytes after them, such as the rest of an object a damaged byte closed early,
     * are refused (s7commplus-lean exploreItems). */
    const uint8_t *rest = reader.data + reader.offset;
    size_t left = s7cp_reader_left(&reader);
    if (all_zero(rest, left)) return S7COMMPLUS_OK;
    uint32_t trailer;
    size_t consumed;
    if (s7commplus_vlq_decode_u32(rest, left, &trailer, &consumed) == S7COMMPLUS_OK && all_zero(rest + consumed, left - consumed)) {
        return S7COMMPLUS_OK;
    }
    return S7COMMPLUS_ERR_PROTOCOL;
}

s7commplus_status s7cp_check_explore_reply(const uint8_t *payload, size_t size) {
    s7cp_reader reader = s7cp_reader_make(payload, size);
    uint64_t return_value;
    S7CP_TRY(s7cp_read_vlq_u64(&reader, &return_value));
    if (return_value != 0) return S7COMMPLUS_ERR_PLC;
    s7commplus_status status;
    s7cp_tree tree;
    if (s7cp_reader_left(&reader) > 0 && reader.data[reader.offset] == 0xa1) {
        /* No ExploreId, as the emulator answers: the objects follow the return value. */
        s7cp_tree_init(&tree);
        status = s7cp_decode_trees(&reader, 0, &tree);
        s7cp_tree_free(&tree);
        return status;
    }
    for (int integrity_id = 1; integrity_id >= 0; integrity_id--) {
        s7cp_tree_init(&tree);
        status = s7cp_decode_explore_reply(payload, size, integrity_id, &tree);
        s7cp_tree_free(&tree);
        if (status == S7COMMPLUS_OK || status == S7COMMPLUS_ERR_NO_MEMORY) break;
    }
    return status;
}
