/* Internal: attribute values and object trees as s7commplus-lean decodes them
 * (LeanS7CommPlus/Tree.lean), for notifications, alarms and alarm explores.
 *
 * A value is a scalar PValue (flags 0x00 or 0x80), a fixed-size array (flags 0x10 or 0x90)
 * of a fixed-width element type, an array of BLOBs (flags 0x10 or 0x90, datatype BLOB) or a
 * sparse array (flags 0x40) of BLOBs or WSTRINGs. An object tree is read as a flat list of
 * items with a stack of open objects and structs.
 *
 * The lenient mode reads values as the Python reference's alarm decoder does as well:
 * arrays (flags 0x10, 0x20 or 0x90) of any scalar datatype, element by element, sparse
 * arrays of any scalar datatype, and scalars with any other flags byte. It accepts every
 * input the strict mode accepts, with the same result. The conformance oracle uses the
 * strict mode; the client reads PLC replies in the lenient one.
 */
#ifndef S7COMMPLUS_TREE_H
#define S7COMMPLUS_TREE_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"
#include "s7commplus/pvalue.h"

typedef enum s7cp_value_kind {
    S7CP_VALUE_SCALAR,
    S7CP_VALUE_ARRAY,      /* elements back to back in `body`; fixed width in the strict mode */
    S7CP_VALUE_BLOB_ARRAY, /* `count` BLOB bodies in `body` */
    S7CP_VALUE_SPARSE      /* `count` entries (a nonzero VLQ key and a body) in `body`, then key 0 */
} s7cp_value_kind;

typedef struct s7cp_value {
    s7cp_value_kind kind;
    uint8_t flags;
    uint8_t datatype;
    s7commplus_pvalue scalar; /* S7CP_VALUE_SCALAR */
    const uint8_t *body;      /* the other kinds: the bytes after the count (or the datatype) */
    size_t body_size;
    uint32_t count;
    int fixed_width; /* S7CP_VALUE_ARRAY: elements of a fixed-width type, read as one slice */
} s7cp_value;

s7commplus_status s7cp_decode_value(s7cp_reader *reader, int lenient, s7cp_value *value);

/* Walk the elements of an array, BLOB array or sparse array; `key` is 0 for arrays. */
typedef struct s7cp_value_iter {
    const s7cp_value *value;
    s7cp_reader reader;
    uint32_t index;
} s7cp_value_iter;
void s7cp_value_iter_init(s7cp_value_iter *iter, const s7cp_value *value);
/* 1 and the next element, or 0 at the end. */
int s7cp_value_iter_next(s7cp_value_iter *iter, uint32_t *key, s7commplus_pvalue *element);

/* Append the bytes s7commplus decode_pvalue_to_bytes returns for the value. */
void s7cp_value_raw(const s7cp_value *value, s7cp_buf *out);

/* The integer Python's int() gives a scalar of an integer datatype, as a sign and a
 * magnitude; 0 for any other value. */
int s7cp_value_int(const s7cp_value *value, int *negative, uint64_t *magnitude);

typedef enum s7cp_item_kind {
    S7CP_ITEM_OBJECT_START,
    S7CP_ITEM_OBJECT_END,
    S7CP_ITEM_ATTRIBUTE,
    S7CP_ITEM_ATTRIBUTE_STRUCT,
    S7CP_ITEM_RELATION,
    S7CP_ITEM_VARTYPES,
    S7CP_ITEM_VARNAMES,
    S7CP_ITEM_MEMBER,
    S7CP_ITEM_MEMBER_STRUCT,
    S7CP_ITEM_STRUCT_END
} s7cp_item_kind;

typedef struct s7cp_item {
    s7cp_item_kind kind;
    unsigned depth; /* open objects and structs before the item */
    uint32_t id;    /* object start: relation id; attribute id, member key or relation id */
    uint32_t class_id, class_flags, attribute_id, attribute_flags; /* object start */
    uint32_t target; /* relation target or struct id */
    s7cp_value value;
} s7cp_item;

typedef struct s7cp_tree {
    s7cp_item *items;
    size_t count;
    size_t capacity;
} s7cp_tree;

void s7cp_tree_init(s7cp_tree *tree);
void s7cp_tree_free(s7cp_tree *tree);
/* Decode one object tree, from its 0xA1 until it closes, appending its items. */
s7commplus_status s7cp_decode_tree(s7cp_reader *reader, int lenient, s7cp_tree *tree);
/* Decode the object trees that follow back to back (each starting with 0xA1). */
s7commplus_status s7cp_decode_trees(s7cp_reader *reader, int lenient, s7cp_tree *tree);
/* An EXPLORE reply as a controller sends it: a zero return value (else S7COMMPLUS_ERR_PLC),
 * the ExploreId, the IntegrityId when `integrity_id`, the object trees (strict) and only
 * zero bytes, or a VLQ and zero bytes, after them (s7commplus-lean exploreItems). */
s7commplus_status s7cp_decode_explore_reply(const uint8_t *payload, size_t size, int integrity_id, s7cp_tree *tree);
/* Whether an EXPLORE reply has that form, with or without an IntegrityId, or is the return
 * value and object trees alone (s7commplus-lean exploreItems without a header). */
s7commplus_status s7cp_check_explore_reply(const uint8_t *payload, size_t size);

#endif
