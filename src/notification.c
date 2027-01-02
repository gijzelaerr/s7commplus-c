#include "notification_internal.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "codec.h"
#include "s7commplus/program.h"
#include "text.h"

#define ALARM_CLASS_ID 2681u
#define ALARM_RETURN_VALUE 0x81u
#define ID_OBJECT_VARIABLE_TYPE_NAME 233u
#define ID_ALARM_CPU_ALARM_ID 2670u
#define ID_ALARM_ALL_STATES_INFO 2671u
#define ID_ALARM_DOMAIN 2672u
#define ID_ALARM_COMING 2673u
#define ID_ALARM_GOING 2677u
#define ID_ALARM_TEXTS 2715u
#define ID_ALARM_MESSAGE_TYPE 4079u
#define ID_ALARM_HMI_INFO 7813u
#define ID_ALARM_SEQUENCE_COUNTER 7917u
#define ID_STATE_TIMESTAMP 3475u
#define ID_STATE_ASSOCIATED_VALUES 3476u
#define ID_STATE_ACKNOWLEDGE_TIMESTAMP 3646u

/* --- Notifications --- */

typedef struct head {
    uint32_t subscription_id;
    uint16_t reserved[3];
    uint8_t credit_tick;
    uint32_t sequence_number;
    int has_timestamp;
    uint64_t timestamp;
    uint8_t change_counter;
} head;

/* The opcode up to the change counter (decodeNotification, decodeNotificationStamp). */
static s7commplus_status decode_head(s7cp_reader *reader, head *out) {
    uint8_t opcode, first;
    S7CP_TRY(s7cp_read_u8(reader, &opcode));
    if (opcode != S7CP_OPCODE_NOTIFICATION) return S7COMMPLUS_ERR_MALFORMED;
    S7CP_TRY(s7cp_read_u32(reader, &out->subscription_id));
    for (int index = 0; index < 3; index++) S7CP_TRY(s7cp_read_u16(reader, &out->reserved[index]));
    S7CP_TRY(s7cp_read_u8(reader, &out->credit_tick));
    S7CP_TRY(s7cp_read_vlq_u32(reader, &out->sequence_number));
    s7cp_reader probe = *reader;
    S7CP_TRY(s7cp_read_u8(&probe, &first));
    if (first == 0x00) {
        S7CP_TRY(s7cp_read_u64(reader, &out->timestamp));
        S7CP_TRY(s7cp_read_u8(reader, &out->change_counter));
        out->has_timestamp = 1;
    } else {
        *reader = probe;
        out->change_counter = first;
        out->has_timestamp = 0;
        out->timestamp = 0;
    }
    return S7COMMPLUS_OK;
}

typedef struct pending_item {
    uint8_t status;
    uint32_t reference;
    uint8_t datatype;
    size_t offset, size; /* of the value bytes in the shared buffer */
} pending_item;

static s7commplus_status decode_items(s7cp_reader *reader, int lenient, pending_item **items, size_t *count,
                                      s7cp_buf *values) {
    size_t capacity = 0;
    *items = NULL;
    *count = 0;
    for (;;) {
        uint8_t status;
        S7CP_TRY(s7cp_read_u8(reader, &status));
        if (status == 0x00) return S7COMMPLUS_OK;
        pending_item item;
        memset(&item, 0, sizeof item);
        item.status = status;
        if (status == S7COMMPLUS_ITEM_VALUE || status == S7COMMPLUS_ITEM_VALUE_VLQ) {
            s7cp_value value;
            if (status == S7COMMPLUS_ITEM_VALUE) S7CP_TRY(s7cp_read_u32(reader, &item.reference));
            else S7CP_TRY(s7cp_read_vlq_u32(reader, &item.reference));
            S7CP_TRY(s7cp_decode_value(reader, lenient, &value));
            item.datatype = value.datatype;
            item.offset = values->size;
            s7cp_value_raw(&value, values);
            item.size = values->size - item.offset;
        } else if (status == S7COMMPLUS_ITEM_ERROR || status == S7COMMPLUS_ITEM_REFUSED) {
            S7CP_TRY(s7cp_read_u32(reader, &item.reference));
        } else {
            return S7COMMPLUS_ERR_MALFORMED;
        }
        if (*count == capacity) {
            capacity = capacity ? capacity * 2 : 8;
            pending_item *grown = realloc(*items, capacity * sizeof *grown);
            if (grown == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
            *items = grown;
        }
        (*items)[(*count)++] = item;
    }
}

s7commplus_status s7cp_decode_notification(const uint8_t *data, size_t size, int lenient,
                                          s7commplus_notification **notification, size_t *consumed) {
    s7cp_reader reader = s7cp_reader_make(data, size);
    head h;
    pending_item *items = NULL;
    size_t count = 0;
    s7cp_buf values;
    s7cp_buf_init(&values);
    *notification = NULL;
    s7commplus_status status = decode_head(&reader, &h);
    if (status == S7COMMPLUS_OK) status = decode_items(&reader, lenient, &items, &count, &values);
    if (status == S7COMMPLUS_OK && values.failed) status = S7COMMPLUS_ERR_NO_MEMORY;
    if (status == S7COMMPLUS_OK) {
        /* One block: the notification, its items and their value bytes. */
        size_t total = sizeof(s7commplus_notification) + count * sizeof(s7commplus_notification_item) + values.size;
        s7commplus_notification *result = calloc(1, total);
        if (result == NULL) {
            status = S7COMMPLUS_ERR_NO_MEMORY;
        } else {
            result->subscription_id = h.subscription_id;
            memcpy(result->reserved, h.reserved, sizeof h.reserved);
            result->credit_tick = h.credit_tick;
            result->sequence_number = h.sequence_number;
            result->has_timestamp = h.has_timestamp;
            result->timestamp_us = h.timestamp;
            result->change_counter = h.change_counter;
            result->item_count = count;
            result->items = (s7commplus_notification_item *)(result + 1);
            uint8_t *bytes = (uint8_t *)(result->items + count);
            if (values.size) memcpy(bytes, values.data, values.size);
            for (size_t index = 0; index < count; index++) {
                s7commplus_notification_item *item = &result->items[index];
                item->status = items[index].status;
                item->reference = items[index].reference;
                item->datatype = items[index].datatype;
                item->value = bytes + items[index].offset;
                item->value_size = items[index].size;
            }
            *notification = result;
            if (consumed != NULL) *consumed = reader.offset;
        }
    }
    free(items);
    s7cp_buf_free(&values);
    return status;
}

s7commplus_status s7commplus_decode_notification(const uint8_t *data, size_t size, s7commplus_notification **notification,
                                                 size_t *consumed) {
    if (notification == NULL) return S7COMMPLUS_ERR_ARGUMENT;
    return s7cp_decode_notification(data, size, 0, notification, consumed);
}

void s7commplus_notification_free(s7commplus_notification *notification) { free(notification); }

s7commplus_status s7commplus_notification_subscription_id(const uint8_t *data, size_t size, uint32_t *subscription_id) {
    if (data == NULL || size < 5 || data[0] != S7CP_OPCODE_NOTIFICATION) return S7COMMPLUS_ERR_MALFORMED;
    *subscription_id = s7cp_get_u32(data + 1);
    return S7COMMPLUS_OK;
}

/* --- Alarm objects --- */

/* The index of the last top-level attribute `id` of the object at items[first..end), or
 * `end` (topAttributes: attributes whose depth is 1). */
static size_t find_attribute(const s7cp_tree *tree, size_t first, size_t end, uint32_t id) {
    size_t found = end;
    for (size_t index = first; index < end; index++) {
        const s7cp_item *item = &tree->items[index];
        if (item->depth == 1 && item->id == id &&
            (item->kind == S7CP_ITEM_ATTRIBUTE || item->kind == S7CP_ITEM_ATTRIBUTE_STRUCT)) {
            found = index;
        }
    }
    return found;
}

/* The index after the struct opened at items[open]. */
static size_t struct_end(const s7cp_tree *tree, size_t open, size_t end) {
    unsigned inside = tree->items[open].depth + 1;
    for (size_t index = open + 1; index < end; index++) {
        if (tree->items[index].depth == inside && tree->items[index].kind == S7CP_ITEM_STRUCT_END) return index + 1;
    }
    return end;
}

/* The last direct member `key` of the struct opened at items[open], or `end`. */
static size_t find_member(const s7cp_tree *tree, size_t open, size_t end, uint32_t key) {
    unsigned inside = tree->items[open].depth + 1;
    size_t stop = struct_end(tree, open, end), found = end;
    for (size_t index = open + 1; index < stop; index++) {
        const s7cp_item *item = &tree->items[index];
        if (item->depth == inside && item->id == key &&
            (item->kind == S7CP_ITEM_MEMBER || item->kind == S7CP_ITEM_MEMBER_STRUCT)) {
            found = index;
        }
    }
    return found;
}

/* The end of the object starting at items[first]. */
static size_t object_end(const s7cp_tree *tree, size_t first) {
    for (size_t index = first + 1; index < tree->count; index++) {
        if (tree->items[index].depth == 1 && tree->items[index].kind == S7CP_ITEM_OBJECT_END) return index + 1;
    }
    return tree->count;
}

static void append_int(s7cp_buf *out, int negative, uint64_t magnitude) {
    char text[24];
    int length = snprintf(text, sizeof text, "%s%" PRIu64, negative ? "-" : "", magnitude);
    if (length > 0) s7cp_buf_append(out, text, (size_t)length);
}

static const uint32_t ALARM_VIEW_FIELDS[5] = {ID_ALARM_CPU_ALARM_ID, ID_ALARM_ALL_STATES_INFO, ID_ALARM_DOMAIN,
                                              ID_ALARM_MESSAGE_TYPE, ID_ALARM_SEQUENCE_COUNTER};

/* int() of an alarm field: 0 when absent, or 0 (the function's result) when it is not an
 * integer. */
static int alarm_field(const s7cp_tree *tree, size_t first, size_t end, uint32_t id, int *negative,
                       uint64_t *magnitude) {
    size_t at = find_attribute(tree, first, end, id);
    *negative = 0;
    *magnitude = 0;
    if (at == end) return 1;
    if (tree->items[at].kind != S7CP_ITEM_ATTRIBUTE) return 0;
    return s7cp_value_int(&tree->items[at].value, negative, magnitude);
}

/* --- Associated values and text placeholders (alarm._decode_associated_value) --- */

/* PY_UNSIGNED is an integer whose bits are unsigned, PY_BYTES `size` bytes of a value as such. */
enum { PY_NONE, PY_STR, PY_BOOL, PY_INT, PY_FLOAT, PY_UNSIGNED, PY_BYTES };

typedef struct pyvalue {
    int type;
    s7cp_buf text; /* PY_STR: UTF-8 */
    int64_t integer;
    double real;
    size_t size; /* PY_BYTES */
} pyvalue;

static uint64_t be(const uint8_t *data, size_t size) {
    uint64_t value = 0;
    for (size_t index = 0; index < size; index++) value = value << 8 | data[index];
    return value;
}

static void decode_associated(const s7commplus_alarm_value *value, pyvalue *out) {
    const uint8_t *data = value->data;
    size_t size = value->size;
    uint32_t root = value->root_id;
    out->type = PY_NONE;
    if (root == 0x02000013u || (root >= 0x020A0000u && root <= 0x020AFFFFu)) { /* STRING */
        if (size < 2) return;
        size_t length = data[1];
        size_t available = size - 2;
        s7cp_utf8_from_latin1(&out->text, data + 2, length < available ? length : available);
        out->type = PY_STR;
    } else if (root == 0x0200003Eu || (root >= 0x020B0000u && root <= 0x020BFFFFu)) { /* WSTRING */
        if (size < 4) return;
        size_t length = 2u * (size_t)be(data + 2, 2);
        size_t available = size - 4;
        s7cp_utf8_from_utf16be(&out->text, data + 4, length < available ? length : available);
        out->type = PY_STR;
    } else if (root == 0x02000001u) { /* BOOL */
        if (size < 1) return;
        out->type = PY_BOOL;
        out->integer = data[0] != 0;
    } else if (root == 0x02000002u || root == 0x02000034u) { /* BYTE, USINT */
        if (size < 1) return;
        out->type = PY_INT;
        out->integer = data[0];
    } else if (root == 0x02000003u) { /* CHAR */
        s7cp_utf8_from_latin1(&out->text, data, size < 1 ? size : 1);
        out->type = PY_STR;
    } else if (root == 0x02000037u) { /* SINT */
        if (size != 1) return;
        out->type = PY_INT;
        out->integer = (int8_t)data[0];
    } else if (root == 0x02000004u || root == 0x02000035u) { /* WORD, UINT */
        if (size != 2) return;
        out->type = PY_INT;
        out->integer = (int64_t)be(data, 2);
    } else if (root == 0x02000005u) { /* INT */
        if (size != 2) return;
        out->type = PY_INT;
        out->integer = (int16_t)be(data, 2);
    } else if (root == 0x02000006u || root == 0x02000036u) { /* DWORD, UDINT */
        if (size != 4) return;
        out->type = PY_INT;
        out->integer = (int64_t)be(data, 4);
    } else if (root == 0x02000007u) { /* DINT */
        if (size != 4) return;
        out->type = PY_INT;
        out->integer = (int32_t)be(data, 4);
    } else if (root == 0x02000008u) { /* REAL */
        if (size != 4) return;
        uint32_t bits = (uint32_t)be(data, 4);
        float real;
        memcpy(&real, &bits, sizeof real);
        out->type = PY_FLOAT;
        out->real = real;
    } else if (root == 0x02000030u) { /* LREAL */
        if (size != 8) return;
        uint64_t bits = be(data, 8);
        memcpy(&out->real, &bits, sizeof out->real);
        out->type = PY_FLOAT;
    } else if (root == 0x0200003Du) { /* WCHAR */
        s7cp_utf8_from_utf16be(&out->text, data, size < 2 ? size : 2);
        out->type = PY_STR;
    }
}

/* Python's repr() of a float: the shortest digits that read back, fixed notation for
 * exponents -4 to 15. */
static void float_repr(s7cp_buf *out, double value) {
    char text[64];
    if (isnan(value)) {
        s7cp_buf_append(out, "nan", 3);
        return;
    }
    if (isinf(value)) {
        if (value < 0) s7cp_buf_append(out, "-inf", 4);
        else s7cp_buf_append(out, "inf", 3);
        return;
    }
    int precision = 1;
    for (; precision < 17; precision++) {
        snprintf(text, sizeof text, "%.*e", precision - 1, value);
        if (strtod(text, NULL) == value) break;
    }
    snprintf(text, sizeof text, "%.*e", precision - 1, value);
    /* text: [-]d[.ddd]e[+-]XX */
    char digits[32];
    size_t count = 0;
    const char *at = text;
    int negative = *at == '-';
    if (negative) at++;
    for (; *at != 'e'; at++) {
        if (*at != '.') digits[count++] = *at;
    }
    int exponent = atoi(at + 1);
    while (count > 1 && digits[count - 1] == '0') count--;
    if (negative) s7cp_buf_u8(out, '-');
    if (exponent >= -4 && exponent < 16) {
        if (exponent < 0) {
            s7cp_buf_append(out, "0.", 2);
            for (int zero = 0; zero < -exponent - 1; zero++) s7cp_buf_u8(out, '0');
            s7cp_buf_append(out, digits, count);
        } else {
            size_t whole = (size_t)exponent + 1;
            for (size_t index = 0; index < whole; index++) s7cp_buf_u8(out, (uint8_t)(index < count ? digits[index] : '0'));
            s7cp_buf_u8(out, '.');
            if (count > whole) s7cp_buf_append(out, digits + whole, count - whole);
            else s7cp_buf_u8(out, '0');
        }
    } else {
        s7cp_buf_u8(out, (uint8_t)digits[0]);
        if (count > 1) {
            s7cp_buf_u8(out, '.');
            s7cp_buf_append(out, digits + 1, count - 1);
        }
        char tail[16];
        int length = snprintf(tail, sizeof tail, "e%c%02d", exponent < 0 ? '-' : '+', exponent < 0 ? -exponent : exponent);
        s7cp_buf_append(out, tail, (size_t)length);
    }
}

/* str() of a value. */
static void py_str(s7cp_buf *out, const pyvalue *value) {
    if (value->type == PY_STR) {
        s7cp_buf_append(out, value->text.data, value->text.size);
    } else if (value->type == PY_BOOL) {
        if (value->integer) s7cp_buf_append(out, "True", 4);
        else s7cp_buf_append(out, "False", 5);
    } else if (value->type == PY_UNSIGNED) {
        append_int(out, 0, (uint64_t)value->integer);
    } else if (value->type == PY_INT) {
        append_int(out, value->integer < 0, value->integer < 0 ? 0u - (uint64_t)value->integer : (uint64_t)value->integer);
    } else {
        float_repr(out, value->real);
    }
}

static size_t utf8_length(const uint8_t *text, size_t size) {
    size_t count = 0;
    for (size_t index = 0; index < size; index++) count += (text[index] & 0xC0u) != 0x80u;
    return count;
}

/* The byte length of the first `count` code points. */
static size_t utf8_prefix(const uint8_t *text, size_t size, size_t count) {
    size_t index = 0;
    while (index < size && count > 0) {
        index++;
        while (index < size && (text[index] & 0xC0u) == 0x80u) index++;
        count--;
    }
    return index;
}

static void put_code_point(s7cp_buf *out, uint32_t code) {
    if (code < 0x80u) {
        s7cp_buf_u8(out, (uint8_t)code);
    } else if (code < 0x800u) {
        s7cp_buf_u8(out, (uint8_t)(0xC0u | code >> 6));
        s7cp_buf_u8(out, (uint8_t)(0x80u | (code & 0x3Fu)));
    } else if (code < 0x10000u) {
        s7cp_buf_u8(out, (uint8_t)(0xE0u | code >> 12));
        s7cp_buf_u8(out, (uint8_t)(0x80u | (code >> 6 & 0x3Fu)));
        s7cp_buf_u8(out, (uint8_t)(0x80u | (code & 0x3Fu)));
    } else {
        s7cp_buf_u8(out, (uint8_t)(0xF0u | code >> 18));
        s7cp_buf_u8(out, (uint8_t)(0x80u | (code >> 12 & 0x3Fu)));
        s7cp_buf_u8(out, (uint8_t)(0x80u | (code >> 6 & 0x3Fu)));
        s7cp_buf_u8(out, (uint8_t)(0x80u | (code & 0x3Fu)));
    }
}

/* repr() (ascii() when `ascii`) of a str. */
static void str_repr(s7cp_buf *out, const s7cp_buf *text, int ascii) {
    const uint8_t *data = text->data;
    size_t size = text->size;
    int single = 0, dbl = 0;
    for (size_t index = 0; index < size; index++) {
        single |= data[index] == '\'';
        dbl |= data[index] == '"';
    }
    uint8_t quote = single && !dbl ? '"' : '\'';
    s7cp_buf_u8(out, quote);
    for (size_t index = 0; index < size;) {
        uint32_t code = data[index];
        size_t width = 1;
        if (code >= 0xF0u && index + 3 < size) {
            code = (code & 0x07u) << 18 | (uint32_t)(data[index + 1] & 0x3Fu) << 12 | (uint32_t)(data[index + 2] & 0x3Fu) << 6 |
                   (data[index + 3] & 0x3Fu);
            width = 4;
        } else if (code >= 0xE0u && index + 2 < size) {
            code = (code & 0x0Fu) << 12 | (uint32_t)(data[index + 1] & 0x3Fu) << 6 | (data[index + 2] & 0x3Fu);
            width = 3;
        } else if (code >= 0xC0u && index + 1 < size) {
            code = (code & 0x1Fu) << 6 | (data[index + 1] & 0x3Fu);
            width = 2;
        }
        char escape[16];
        int length = 0;
        if (code == '\\' || code == quote) {
            length = snprintf(escape, sizeof escape, "\\%c", (char)code);
        } else if (code == '\n') {
            length = snprintf(escape, sizeof escape, "\\n");
        } else if (code == '\r') {
            length = snprintf(escape, sizeof escape, "\\r");
        } else if (code == '\t') {
            length = snprintf(escape, sizeof escape, "\\t");
        } else if (code < 0x20u || code == 0x7Fu || (code >= 0x80u && code < 0xA0u) || (ascii && code >= 0x80u)) {
            if (code < 0x100u) length = snprintf(escape, sizeof escape, "\\x%02x", (unsigned)code);
            else if (code < 0x10000u) length = snprintf(escape, sizeof escape, "\\u%04x", (unsigned)code);
            else length = snprintf(escape, sizeof escape, "\\U%08x", (unsigned)code);
        }
        if (length > 0) s7cp_buf_append(out, escape, (size_t)length);
        else s7cp_buf_append(out, data + index, width);
        index += width;
    }
    s7cp_buf_u8(out, quote);
}

typedef struct spec {
    int left, plus, space, alternate, zero;
    long width;
    long precision; /* -1 when absent */
} spec;

static void pad(s7cp_buf *out, const s7cp_buf *body, size_t length, const spec *format) {
    size_t width = format->width > 0 ? (size_t)format->width : 0;
    size_t fill = width > length ? width - length : 0;
    if (!format->left)
        for (size_t index = 0; index < fill; index++) s7cp_buf_u8(out, ' ');
    s7cp_buf_append(out, body->data, body->size);
    if (format->left)
        for (size_t index = 0; index < fill; index++) s7cp_buf_u8(out, ' ');
}

/* An integer conversion (d, i, u, o, x, X) as Python formats it. */
static void format_integer(s7cp_buf *out, int negative, uint64_t magnitude, char conversion, const spec *format) {
    char digits[72];
    size_t count = 0;
    unsigned base = conversion == 'o' ? 8u : (conversion == 'x' || conversion == 'X') ? 16u : 10u;
    const char *alphabet = conversion == 'X' ? "0123456789ABCDEF" : "0123456789abcdef";
    do {
        digits[count++] = alphabet[magnitude % base];
        magnitude /= base;
    } while (magnitude != 0);
    size_t precision = format->precision > 0 ? (size_t)format->precision : 0;
    char prefix[4];
    size_t prefix_size = 0;
    if (negative) prefix[prefix_size++] = '-';
    else if (format->plus) prefix[prefix_size++] = '+';
    else if (format->space) prefix[prefix_size++] = ' ';
    if (format->alternate && base != 10) {
        prefix[prefix_size++] = '0';
        prefix[prefix_size++] = conversion == 'o' ? 'o' : conversion;
    }
    size_t number = count > precision ? count : precision;
    size_t width = format->width > 0 ? (size_t)format->width : 0;
    size_t zeros = number - count;
    size_t spaces = 0;
    if (width > prefix_size + number) {
        if (format->zero && !format->left) zeros += width - prefix_size - number;
        else spaces = width - prefix_size - number;
    }
    if (!format->left)
        for (size_t index = 0; index < spaces; index++) s7cp_buf_u8(out, ' ');
    s7cp_buf_append(out, prefix, prefix_size);
    for (size_t index = 0; index < zeros; index++) s7cp_buf_u8(out, '0');
    while (count > 0) s7cp_buf_u8(out, (uint8_t)digits[--count]);
    if (format->left)
        for (size_t index = 0; index < spaces; index++) s7cp_buf_u8(out, ' ');
}

/* `spec % value` for one value; 0 where Python raises. */
static int python_format(s7cp_buf *out, const char *text, size_t size, const pyvalue *value) {
    int used = 0;
    for (size_t at = 0; at < size;) {
        char c = text[at++];
        if (c != '%') {
            s7cp_buf_u8(out, (uint8_t)c);
            continue;
        }
        if (at >= size) return 0;
        if (text[at] == '%') {
            s7cp_buf_u8(out, '%');
            at++;
            continue;
        }
        spec format = {0, 0, 0, 0, 0, 0, -1};
        if (text[at] == '(') return 0;
        for (; at < size; at++) {
            if (text[at] == '-') format.left = 1;
            else if (text[at] == '+') format.plus = 1;
            else if (text[at] == ' ') format.space = 1;
            else if (text[at] == '#') format.alternate = 1;
            else if (text[at] == '0') format.zero = 1;
            else break;
        }
        if (at < size && text[at] == '*') return 0;
        for (; at < size && text[at] >= '0' && text[at] <= '9'; at++) {
            format.width = format.width * 10 + (text[at] - '0');
            if (format.width > 4096) return 0;
        }
        if (at < size && text[at] == '.') {
            at++;
            format.precision = 0;
            if (at < size && text[at] == '*') return 0;
            for (; at < size && text[at] >= '0' && text[at] <= '9'; at++) {
                format.precision = format.precision * 10 + (text[at] - '0');
                if (format.precision > 4096) return 0;
            }
        }
        if (at < size && (text[at] == 'h' || text[at] == 'l' || text[at] == 'L')) at++;
        if (at >= size || used) return 0;
        char conversion = text[at++];
        used = 1;
        int is_number = value->type == PY_INT || value->type == PY_BOOL || value->type == PY_FLOAT;
        switch (conversion) {
        case 'd':
        case 'i':
        case 'u':
        case 'o':
        case 'x':
        case 'X': {
            int negative;
            uint64_t magnitude;
            if (value->type == PY_UNSIGNED) {
                negative = 0;
                magnitude = (uint64_t)value->integer;
            } else if (value->type == PY_INT || value->type == PY_BOOL) {
                negative = value->integer < 0;
                magnitude = negative ? 0u - (uint64_t)value->integer : (uint64_t)value->integer;
            } else if (value->type == PY_FLOAT && (conversion == 'd' || conversion == 'i' || conversion == 'u')) {
                if (!isfinite(value->real) || value->real >= 9.2e18 || value->real <= -9.2e18) return 0;
                int64_t truncated = (int64_t)value->real; /* toward zero, as int() */
                negative = truncated < 0;
                magnitude = negative ? 0u - (uint64_t)truncated : (uint64_t)truncated;
            } else {
                return 0;
            }
            format_integer(out, negative, magnitude, conversion, &format);
            break;
        }
        case 'e':
        case 'E':
        case 'f':
        case 'F':
        case 'g':
        case 'G': {
            if (!is_number) return 0;
            double real = value->type == PY_FLOAT ? value->real : (double)value->integer;
            char directive[32], number[512];
            int length = snprintf(directive, sizeof directive, "%%%s%s%s%s%s%ld.%ld%c", format.left ? "-" : "",
                                  format.plus ? "+" : "", format.space ? " " : "", format.alternate ? "#" : "",
                                  format.zero ? "0" : "", format.width, format.precision < 0 ? 6 : format.precision,
                                  conversion);
            if (length <= 0) return 0;
            length = snprintf(number, sizeof number, directive, real);
            if (length <= 0 || (size_t)length >= sizeof number) return 0;
            s7cp_buf_append(out, number, (size_t)length);
            break;
        }
        case 'c': {
            s7cp_buf body;
            s7cp_buf_init(&body);
            if (value->type == PY_INT || value->type == PY_BOOL || value->type == PY_UNSIGNED) {
                if (value->integer < 0 || value->integer > 0x10FFFF) return 0;
                put_code_point(&body, (uint32_t)value->integer);
            } else if (value->type == PY_STR && utf8_length(value->text.data, value->text.size) == 1) {
                s7cp_buf_append(&body, value->text.data, value->text.size);
            } else {
                s7cp_buf_free(&body);
                return 0;
            }
            pad(out, &body, 1, &format);
            s7cp_buf_free(&body);
            break;
        }
        case 's':
        case 'r':
        case 'a': {
            s7cp_buf body;
            s7cp_buf_init(&body);
            if (conversion != 's' && value->type == PY_STR) str_repr(&body, &value->text, conversion == 'a');
            else py_str(&body, value);
            if (format.precision >= 0) {
                body.size = utf8_prefix(body.data, body.size, (size_t)format.precision);
            }
            pad(out, &body, utf8_length(body.data, body.size), &format);
            s7cp_buf_free(&body);
            break;
        }
        default:
            return 0;
        }
    }
    return used;
}

/* --- The tokens of alarm texts (alarm._interpolate_associated_values) --- */

/* How deep texts of text lists may use other text lists, and how many texts one alarm text
 * may look up. */
#define MAX_TEXT_LIST_DEPTH 8u
#define MAX_TEXT_LIST_LOOKUPS 1000u

/* An alarm of a Program_Alarm has one typed value per number, as in @1%d@. A system
 * diagnostics alarm has one block of bytes instead: untyped BLOBs, of which the second holds
 * them, and @3W%d@ is its third word. */
typedef struct filler {
    const s7commplus_alarm_value *values;
    size_t count;
    int packed; /* values[1] holds the bytes */
    const s7commplus_text_lists *lists;
    uint32_t language;
    unsigned lookups;
} filler;

/* The size of an element type a token can name, as in @5W%d@; 0 for none. */
static size_t element_size(char element) {
    switch (element) {
    case 'B':
    case 'C':
    case 'Y': return 1;
    case 'W':
    case 'I': return 2;
    case 'D':
    case 'X':
    case 'R': return 4;
    case 'O': return 8;
    default: return 0;
    }
}

static int is_digit(char c) { return c >= '0' && c <= '9'; }
static int is_letter(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

/* Value `index`: the bytes of an integer or of an element of the packed values, else what
 * decode_associated gives; PY_NONE without one. */
static void filler_value(const filler *f, size_t index, char element, pyvalue *out) {
    size_t size = element_size(element);
    memset(out, 0, sizeof *out);
    s7cp_buf_init(&out->text);
    if (f->packed) {
        const s7commplus_alarm_value *bytes = &f->values[1];
        if (size == 0 || index < 1 || index > bytes->size / size) return;
        out->type = PY_BYTES;
        out->size = size;
        out->integer = (int64_t)be(bytes->data + (index - 1) * size, size);
        return;
    }
    if (index >= f->count) return;
    decode_associated(&f->values[index], out);
    if (size != 0 && (out->type == PY_INT || out->type == PY_BOOL)) {
        out->type = PY_BYTES;
        out->size = size;
        if (size < 8) out->integer &= ((int64_t)1 << 8 * size) - 1;
    }
}

/* A value as the unsigned number of its bytes; 0 for one that is no integer. */
static int filler_unsigned(const filler *f, const pyvalue *value, size_t index, uint64_t *number) {
    if (value->type != PY_BYTES && value->type != PY_BOOL && value->type != PY_INT) return 0;
    *number = (uint64_t)value->integer;
    if (value->type == PY_INT && value->integer < 0) {
        size_t size = f->values[index].size;
        if (size < 8) *number &= ((uint64_t)1 << 8 * size) - 1;
    }
    return 1;
}

static const char *find_list_text(const s7commplus_text_lists *lists, uint64_t number, uint64_t value, uint32_t language) {
    return number > 0xffff || value > 0xffff
               ? NULL
               : s7commplus_text_lists_find(lists, (uint16_t)number, (uint16_t)value, language);
}

static void fill_text(filler *f, s7cp_buf *out, const char *text, size_t size, unsigned depth);

/* A token that names a text list: @1%t#280K@ uses list 280, @1W%t#7W@ the list whose number
 * is in word 7 and @1%t#Name@ a named one. */
static int fill_listed(filler *f, s7cp_buf *out, size_t index, char element, const char *name, size_t size,
                       unsigned depth) {
    pyvalue value;
    uint64_t key = 0;
    filler_value(f, index, element, &value);
    int known = filler_unsigned(f, &value, index, &key);
    s7cp_buf_free(&value.text);
    if (f->lists == NULL || !known || depth >= MAX_TEXT_LIST_DEPTH || f->lookups >= MAX_TEXT_LIST_LOOKUPS) return 0;
    f->lookups++;
    const char *found = NULL;
    size_t digits = 0;
    uint64_t number = 0;
    while (digits < size && digits < 9 && is_digit(name[digits])) number = number * 10 + (uint64_t)(name[digits++] - '0');
    char of = digits + 1 == size ? name[digits] : '\0';
    if (digits > 0 && (digits == size || (of != '\0' && strchr("BCDIWXYK", of) != NULL))) {
        if (of != '\0' && of != 'K') {
            size_t at = (size_t)number;
            filler_value(f, at, of, &value);
            known = filler_unsigned(f, &value, at, &number);
            s7cp_buf_free(&value.text);
            if (!known) return 0;
        }
        found = find_list_text(f->lists, number, key, f->language);
    } else {
        for (size_t at = 0; at < f->lists->name_count; at++) {
            const s7commplus_text_list_name *entry = &f->lists->names[at];
            if (strlen(entry->name) == size && memcmp(entry->name, name, size) == 0) {
                found = find_list_text(f->lists, entry->number, key, f->language);
                break;
            }
        }
    }
    if (found == NULL) return 0;
    fill_text(f, out, found, strlen(found), depth + 1);
    return 1;
}

/* The letter of the first conversion in a format, or 0. */
static char conversion_kind(const char *text, size_t size) {
    for (size_t start = 0; start < size; start++) {
        if (text[start] != '%') continue;
        size_t at = start + 1;
        while (at < size && strchr("-+ #0", text[at]) != NULL && text[at] != '\0') at++;
        while (at < size && is_digit(text[at])) at++;
        if (at < size && text[at] == '.') {
            at++;
            while (at < size && is_digit(text[at])) at++;
        }
        if (at + 1 < size && (text[at] == 'h' || text[at] == 'l' || text[at] == 'L') && is_letter(text[at + 1])) at++;
        if (at < size && is_letter(text[at])) return text[at];
    }
    return 0;
}

/* Whether a conversion has a width or precision of four digits or more: no alarm text has
 * one, and it would make a string of that size. */
static int huge_conversion(const char *text, size_t size) {
    unsigned run = 0;
    int inside = 0;
    for (size_t at = 0; at < size; at++) {
        if (text[at] == '%') inside = 1, run = 0;
        else if (is_letter(text[at])) inside = 0;
        else if (!is_digit(text[at])) run = 0;
        else if (inside && ++run == 4) return 1;
    }
    return 0;
}

/* %x, %X and %b with at most a width, padded with zeros: system diagnostics texts show a MAC
 * address as @35Y%2X@-@36Y%2X@. */
static int hex_or_binary(s7cp_buf *out, const char *text, size_t size, uint64_t number) {
    size_t at = 1, width = 0;
    while (at < size && at < 4 && is_digit(text[at])) width = width * 10 + (size_t)(text[at++] - '0');
    if (at + 1 != size || (text[at] != 'x' && text[at] != 'X' && text[at] != 'b')) return 0;
    const char *alphabet = text[at] == 'X' ? "0123456789ABCDEF" : "0123456789abcdef";
    unsigned base = text[at] == 'b' ? 2 : 16;
    char digits[64];
    size_t count = 0;
    do digits[count++] = alphabet[number % base];
    while ((number /= base) != 0);
    for (size_t pad_at = count; pad_at < width; pad_at++) s7cp_buf_u8(out, '0');
    while (count > 0) s7cp_buf_u8(out, (uint8_t)digits[--count]);
    return 1;
}

/* A value as the conversion of a token shows it; 0 when it cannot be shown. */
static int fill_shown(const filler *f, s7cp_buf *out, pyvalue *value, size_t index, char element, const char *text,
                      size_t size) {
    char kind = conversion_kind(text, size);
    uint64_t number = 0;
    if (kind == 0 || huge_conversion(text, size)) return 0;
    int integer = filler_unsigned(f, value, index, &number);
    int bytes = value->type == PY_BYTES;
    if (integer && strchr("xXbuo", kind) != NULL) {
        if (hex_or_binary(out, text, size, number)) return 1;
        value->type = PY_UNSIGNED;
    } else if (bytes && strchr("eEfFgG", kind) != NULL) {
        if (element == 'O') {
            memcpy(&value->real, &number, sizeof value->real);
        } else if (element == 'R' || element == 'X' || element == 'D') {
            uint32_t bits = (uint32_t)number;
            float real;
            memcpy(&real, &bits, sizeof real);
            value->real = real;
        } else {
            return 0;
        }
        value->type = PY_FLOAT;
    } else if (bytes && kind == 's') {
        uint8_t raw[8];
        size_t first = 0, end = value->size;
        for (size_t at = 0; at < value->size; at++) {
            raw[at] = (uint8_t)(number >> 8 * (value->size - 1 - at));
            if (raw[at] < 0x20 || (raw[at] >= 0x7f && raw[at] <= 0xa0) || raw[at] == 0xad) raw[at] = ' ';
        }
        while (first < end && raw[first] == ' ') first++;
        while (end > first && raw[end - 1] == ' ') end--;
        s7cp_utf8_from_latin1(&value->text, raw + first, end - first);
        value->type = PY_STR;
    } else if (bytes && (kind == 'd' || kind == 'i')) {
        if (value->size < 8 && (number >> (8 * value->size - 1)) != 0) number |= ~(((uint64_t)1 << 8 * value->size) - 1);
        value->integer = (int64_t)number;
        value->type = PY_INT;
    } else if (bytes) {
        value->type = PY_UNSIGNED;
    }
    if (value->type == PY_UNSIGNED) value->integer = (int64_t)number;
    s7cp_buf shown;
    s7cp_buf_init(&shown);
    int done = python_format(&shown, text, size, value);
    if (done) s7cp_buf_append(out, shown.data, shown.size);
    s7cp_buf_free(&shown);
    return done;
}

/* Replace the tokens of a text; one that cannot be filled in stays as it is. */
static void fill_text(filler *f, s7cp_buf *out, const char *text, size_t size, unsigned depth) {
    size_t at = 0;
    while (at < size) {
        if (text[at] != '@') {
            s7cp_buf_u8(out, (uint8_t)text[at++]);
            continue;
        }
        /* @(\d{1,9})([BCDIORTWXY]?)(%[^@]+)@ */
        size_t percent = at + 1, index = 0;
        while (percent < size && percent < at + 10 && is_digit(text[percent])) {
            index = index * 10 + (size_t)(text[percent++] - '0');
        }
        int numbered = percent > at + 1;
        char element = '\0';
        if (percent < size && text[percent] != '\0' && strchr("BCDIORTWXY", text[percent]) != NULL) element = text[percent++];
        size_t close = percent + 1;
        while (close < size && text[close] != '@') close++;
        if (!numbered || percent >= size || text[percent] != '%' || close >= size || close == percent + 1) {
            s7cp_buf_u8(out, '@');
            at++;
            continue;
        }
        const char *format = text + percent;
        size_t format_size = close - percent, digits = 1;
        while (digits < format_size && is_digit(format[digits])) digits++;
        int done = 0;
        if (digits + 2 < format_size && format[digits] == 't' && format[digits + 1] == '#') {
            done = fill_listed(f, out, index, element, format + digits + 2, format_size - digits - 2, depth);
        } else {
            pyvalue value;
            filler_value(f, index, element, &value);
            if (value.type != PY_NONE) done = fill_shown(f, out, &value, index, element, format, format_size);
            s7cp_buf_free(&value.text);
        }
        if (!done) s7cp_buf_append(out, text + at, close + 1 - at);
        at = close + 1;
    }
}

void s7cp_fill_alarm_text(s7cp_buf *out, const char *text, size_t size, const s7commplus_alarm_value *values,
                          size_t value_count, const s7commplus_text_lists *lists, uint32_t language) {
    filler f = {values, value_count, value_count > 1, lists, language, 0};
    for (size_t index = 0; index < value_count; index++) f.packed = f.packed && values[index].root_id == 0;
    fill_text(&f, out, text, size, 0);
}

/* --- Alarms --- */

static char *buf_to_string(s7cp_buf *buf) {
    s7cp_buf_u8(buf, 0);
    if (buf->failed) return NULL;
    char *text = (char *)buf->data;
    buf->data = NULL;
    buf->size = buf->capacity = 0;
    return text;
}

static char *copy_string(const char *text) {
    size_t length = strlen(text);
    char *copy = malloc(length + 1);
    if (copy != NULL) memcpy(copy, text, length + 1);
    return copy;
}

static void free_alarm(s7commplus_alarm *alarm) {
    free(alarm->name);
    free((void *)alarm->hmi_info);
    for (size_t index = 0; index < alarm->associated_value_count; index++) free((void *)alarm->associated_values[index].data);
    free(alarm->associated_values);
    for (size_t index = 0; index < alarm->text_count; index++) {
        s7commplus_alarm_text *text = &alarm->texts[index];
        free(text->info_text);
        free(text->alarm_text);
        for (size_t extra = 0; extra < 9; extra++) free(text->additional_texts[extra]);
    }
    free(alarm->texts);
}

void s7cp_alarm_list_free(s7commplus_alarm *alarms, size_t count) {
    if (alarms == NULL) return;
    for (size_t index = 0; index < count; index++) free_alarm(&alarms[index]);
    free(alarms);
}

static uint8_t *copy_bytes(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (copy != NULL && size) memcpy(copy, data, size);
    return copy;
}

static int wanted_language(uint32_t language, const uint32_t *language_ids, size_t language_count) {
    if (language_ids == NULL) return 1;
    for (size_t index = 0; index < language_count; index++) {
        if (language_ids[index] == language) return 1;
    }
    return 0;
}

typedef struct text_entry {
    uint32_t key;
    const uint8_t *data;
    size_t size;
} text_entry;

/* The language id of alarm texts that hold for every language. */
#define INVARIANT_LANGUAGE 127u

static int has_language(const text_entry *entries, size_t count, uint32_t language) {
    for (size_t index = 0; index < count; index++) {
        if (entries[index].key >> 16 == language) return 1;
    }
    return 0;
}

/* Add the texts for every language, which only text lists translate, once for each project
 * language without texts of its own. 0 when out of memory. */
static int translate_invariant(text_entry **entries, size_t *count, const s7commplus_text_lists *lists) {
    size_t known = *count, invariant = 0;
    for (size_t index = 0; index < known; index++) invariant += (*entries)[index].key >> 16 == INVARIANT_LANGUAGE;
    if (invariant == 0) return 1;
    for (size_t at = 0; at < lists->language_count; at++) {
        uint32_t language = lists->languages[at];
        if (language > 0xffff || has_language(*entries, *count, language)) continue;
        text_entry *grown = realloc(*entries, (*count + invariant) * sizeof *grown);
        if (grown == NULL) return 0;
        *entries = grown;
        for (size_t index = 0; index < known; index++) {
            if (grown[index].key >> 16 != INVARIANT_LANGUAGE) continue;
            grown[*count] = grown[index];
            grown[(*count)++].key = language << 16 | (grown[index].key & 0xFFFFu);
        }
    }
    return 1;
}

/* The alarm's texts (alarm._alarm_texts): a sparse BLOB array keyed by language << 16 | text id. */
static s7commplus_status alarm_texts(s7commplus_alarm *alarm, const s7cp_value *value, const uint32_t *language_ids,
                                     size_t language_count, const s7commplus_text_lists *lists, int raw) {
    if (value->kind != S7CP_VALUE_SPARSE || value->datatype != S7COMMPLUS_DT_BLOB || value->count == 0) {
        return S7COMMPLUS_OK;
    }
    /* A dictionary: the first position of a key, its last value. */
    text_entry *entries = calloc(value->count, sizeof *entries);
    if (entries == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    size_t entry_count = 0;
    s7cp_value_iter iter;
    uint32_t key;
    s7commplus_pvalue element;
    s7cp_value_iter_init(&iter, value);
    while (s7cp_value_iter_next(&iter, &key, &element)) {
        size_t index = 0;
        while (index < entry_count && entries[index].key != key) index++;
        entries[index].key = key;
        entries[index].data = element.data;
        entries[index].size = element.size;
        if (index == entry_count) entry_count++;
    }
    if (lists != NULL && !translate_invariant(&entries, &entry_count, lists)) {
        free(entries);
        return S7COMMPLUS_ERR_NO_MEMORY;
    }
    s7commplus_status status = S7COMMPLUS_OK;
    alarm->texts = calloc(entry_count ? entry_count : 1, sizeof *alarm->texts);
    if (alarm->texts == NULL) status = S7COMMPLUS_ERR_NO_MEMORY;
    for (size_t index = 0; status == S7COMMPLUS_OK && index < entry_count; index++) {
        uint32_t language = entries[index].key >> 16, text_id = entries[index].key & 0xFFFFu;
        if (!wanted_language(language, language_ids, language_count)) continue;
        size_t slot = 0;
        while (slot < alarm->text_count && alarm->texts[slot].language_id != language) slot++;
        if (slot == alarm->text_count) {
            alarm->texts[slot].language_id = language;
            alarm->text_count++;
        }
        s7commplus_alarm_text *text = &alarm->texts[slot];
        char **target = text_id == 1 ? &text->info_text
                        : text_id == 2 ? &text->alarm_text
                        : text_id >= 3 && text_id <= 11 ? &text->additional_texts[text_id - 3]
                                                         : NULL;
        if (target == NULL) continue;
        s7cp_buf decoded, filled;
        s7cp_buf_init(&decoded);
        s7cp_buf_init(&filled);
        if (raw) { /* the decoder oracle's: the bytes in hex */
            for (size_t i = 0; i < entries[index].size; i++) {
                s7cp_buf_u8(&filled, (uint8_t)"0123456789abcdef"[entries[index].data[i] >> 4]);
                s7cp_buf_u8(&filled, (uint8_t)"0123456789abcdef"[entries[index].data[i] & 15]);
            }
        } else {
            s7cp_utf8_lossy(&decoded, entries[index].data, entries[index].size);
            s7cp_fill_alarm_text(&filled, (const char *)decoded.data, decoded.size, alarm->associated_values,
                                 alarm->associated_value_count, lists, language);
        }
        s7cp_buf_free(&decoded);
        free(*target);
        *target = buf_to_string(&filled);
        s7cp_buf_free(&filled);
        if (*target == NULL) status = S7COMMPLUS_ERR_NO_MEMORY;
    }
    /* Texts the PLC did not send are empty strings. */
    for (size_t slot = 0; status == S7COMMPLUS_OK && slot < alarm->text_count; slot++) {
        s7commplus_alarm_text *text = &alarm->texts[slot];
        char **all[11] = {&text->info_text, &text->alarm_text};
        for (size_t extra = 0; extra < 9; extra++) all[2 + extra] = &text->additional_texts[extra];
        for (size_t field = 0; field < 11; field++) {
            if (*all[field] == NULL && (*all[field] = copy_string("")) == NULL) status = S7COMMPLUS_ERR_NO_MEMORY;
        }
    }
    free(entries);
    return status;
}

/* One alarm-class object (alarm._alarm_from_object). */
static s7commplus_status build_alarm(const s7cp_tree *tree, size_t first, size_t end, const uint32_t *language_ids,
                                     size_t language_count, const s7commplus_text_lists *lists, int raw,
                                     s7commplus_alarm *alarm) {
    memset(alarm, 0, sizeof *alarm);
    int64_t *fields[4] = {&alarm->all_states_info, &alarm->domain, &alarm->message_type, &alarm->sequence_counter};
    for (size_t field = 0; field < 5; field++) {
        int negative;
        uint64_t magnitude;
        if (!alarm_field(tree, first, end, ALARM_VIEW_FIELDS[field], &negative, &magnitude)) return S7COMMPLUS_ERR_MALFORMED;
        uint64_t bits = negative ? 0u - magnitude : magnitude;
        if (field == 0) alarm->cpu_alarm_id = bits;
        else *fields[field - 1] = (int64_t)bits;
    }
    size_t at = find_attribute(tree, first, end, ID_OBJECT_VARIABLE_TYPE_NAME);
    s7cp_buf name;
    s7cp_buf_init(&name);
    if (at != end && tree->items[at].kind == S7CP_ITEM_ATTRIBUTE) {
        const s7cp_value *value = &tree->items[at].value;
        int negative;
        uint64_t magnitude;
        if (value->kind == S7CP_VALUE_SCALAR && value->datatype == S7COMMPLUS_DT_WSTRING) {
            s7cp_utf8_lossy(&name, value->scalar.data, value->scalar.size);
        } else if (s7cp_value_int(value, &negative, &magnitude)) {
            append_int(&name, negative, magnitude);
        }
    }
    alarm->name = buf_to_string(&name);
    s7cp_buf_free(&name);
    if (alarm->name == NULL) return S7COMMPLUS_ERR_NO_MEMORY;

    size_t coming = find_attribute(tree, first, end, ID_ALARM_COMING);
    size_t state = coming != end ? coming : find_attribute(tree, first, end, ID_ALARM_GOING);
    if (state != end) {
        const s7cp_item *item = &tree->items[state];
        int is_null = item->kind == S7CP_ITEM_ATTRIBUTE && item->value.kind == S7CP_VALUE_SCALAR &&
                      item->value.datatype == S7COMMPLUS_DT_NULL;
        if (!is_null) alarm->state = coming != end ? S7COMMPLUS_ALARM_COMING : S7COMMPLUS_ALARM_GOING;
        if (item->kind == S7CP_ITEM_ATTRIBUTE_STRUCT) {
            int negative;
            uint64_t magnitude;
            size_t member = find_member(tree, state, end, ID_STATE_TIMESTAMP);
            if (member != end && tree->items[member].kind == S7CP_ITEM_MEMBER &&
                s7cp_value_int(&tree->items[member].value, &negative, &magnitude)) {
                alarm->has_timestamp = 1;
                alarm->timestamp = negative ? 0u - magnitude : magnitude;
            }
            member = find_member(tree, state, end, ID_STATE_ACKNOWLEDGE_TIMESTAMP);
            if (member != end && tree->items[member].kind == S7CP_ITEM_MEMBER &&
                s7cp_value_int(&tree->items[member].value, &negative, &magnitude)) {
                alarm->has_acknowledge_timestamp = 1;
                alarm->acknowledge_timestamp = negative ? 0u - magnitude : magnitude;
            }
            member = find_member(tree, state, end, ID_STATE_ASSOCIATED_VALUES);
            if (member != end && tree->items[member].kind == S7CP_ITEM_MEMBER &&
                tree->items[member].value.kind == S7CP_VALUE_BLOB_ARRAY) {
                const s7cp_value *values = &tree->items[member].value;
                alarm->associated_values = calloc(values->count ? values->count : 1, sizeof *alarm->associated_values);
                if (alarm->associated_values == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
                s7cp_value_iter iter;
                uint32_t key;
                s7commplus_pvalue element;
                s7cp_value_iter_init(&iter, values);
                while (s7cp_value_iter_next(&iter, &key, &element)) {
                    s7commplus_alarm_value *target = &alarm->associated_values[alarm->associated_value_count];
                    target->root_id = element.blob_root;
                    target->size = element.size;
                    if ((target->data = copy_bytes(element.data, element.size)) == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
                    alarm->associated_value_count++;
                }
            }
        }
    }
    at = find_attribute(tree, first, end, ID_ALARM_HMI_INFO);
    if (at != end && tree->items[at].kind == S7CP_ITEM_ATTRIBUTE && tree->items[at].value.kind == S7CP_VALUE_SCALAR &&
        tree->items[at].value.datatype == S7COMMPLUS_DT_BLOB) {
        const s7commplus_pvalue *blob = &tree->items[at].value.scalar;
        if ((alarm->hmi_info = copy_bytes(blob->data, blob->size)) == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
        alarm->hmi_info_size = blob->size;
    }
    at = find_attribute(tree, first, end, ID_ALARM_TEXTS);
    if (at != end && tree->items[at].kind == S7CP_ITEM_ATTRIBUTE) {
        S7CP_TRY(alarm_texts(alarm, &tree->items[at].value, language_ids, language_count, lists, raw));
    }
    return S7COMMPLUS_OK;
}

static int is_alarm_object(const s7cp_tree *tree) {
    return tree->count > 0 && tree->items[0].kind == S7CP_ITEM_OBJECT_START && tree->items[0].class_id == ALARM_CLASS_ID;
}

s7commplus_status s7cp_alarms_from_trees(const s7cp_tree *trees, size_t count, const uint32_t *language_ids,
                                         size_t language_count, const s7commplus_text_lists *lists,
                                         s7commplus_alarm **alarms, size_t *alarm_count) {
    *alarms = NULL;
    *alarm_count = 0;
    size_t wanted = 0;
    for (size_t index = 0; index < count; index++) wanted += (size_t)is_alarm_object(&trees[index]);
    if (wanted == 0) return S7COMMPLUS_OK;
    s7commplus_alarm *list = calloc(wanted, sizeof *list);
    if (list == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    size_t built = 0;
    for (size_t index = 0; index < count; index++) {
        if (!is_alarm_object(&trees[index])) continue;
        s7commplus_status status =
            build_alarm(&trees[index], 0, object_end(&trees[index], 0), language_ids, language_count, lists, 0, &list[built]);
        built++;
        if (status != S7COMMPLUS_OK) {
            s7cp_alarm_list_free(list, built);
            return status;
        }
    }
    *alarms = list;
    *alarm_count = built;
    return S7COMMPLUS_OK;
}

void s7commplus_alarms_free(s7commplus_alarms *alarms) {
    if (alarms == NULL) return;
    s7cp_alarm_list_free(alarms->alarms, alarms->count);
    free(alarms);
}

/* --- Alarm notifications --- */

typedef struct alarm_parts {
    head h;
    int has_section;
    uint32_t section_id;
    s7cp_tree *trees;
    size_t tree_count;
} alarm_parts;

static void free_parts(alarm_parts *parts) {
    for (size_t index = 0; index < parts->tree_count; index++) s7cp_tree_free(&parts->trees[index]);
    free(parts->trees);
    parts->trees = NULL;
    parts->tree_count = 0;
}

/* decodeAlarmNotification. */
static s7commplus_status decode_alarm_parts(s7cp_reader *reader, int lenient, alarm_parts *parts) {
    uint8_t next, return_value;
    uint16_t reserved;
    memset(parts, 0, sizeof *parts);
    S7CP_TRY(decode_head(reader, &parts->h));
    S7CP_TRY(s7cp_read_u8(reader, &next));
    if (next != 0x00) return S7COMMPLUS_ERR_MALFORMED; /* data-change values in an alarm notification */
    s7cp_reader probe = *reader;
    if (s7cp_read_u8(&probe, &next) != S7COMMPLUS_OK || next == 0x00) return S7COMMPLUS_OK;
    S7CP_TRY(s7cp_read_u32(reader, &parts->section_id));
    S7CP_TRY(s7cp_read_u16(reader, &reserved));
    S7CP_TRY(s7cp_read_u8(reader, &return_value));
    if (return_value != ALARM_RETURN_VALUE) return S7COMMPLUS_ERR_MALFORMED;
    parts->has_section = 1;
    size_t capacity = 0;
    for (;;) {
        probe = *reader;
        if (s7cp_read_u8(&probe, &next) != S7COMMPLUS_OK || next != 0xa1) return S7COMMPLUS_OK;
        if (parts->tree_count == capacity) {
            capacity = capacity ? capacity * 2 : 4;
            s7cp_tree *grown = realloc(parts->trees, capacity * sizeof *grown);
            if (grown == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
            parts->trees = grown;
        }
        s7cp_tree *tree = &parts->trees[parts->tree_count];
        s7cp_tree_init(tree);
        s7commplus_status status = s7cp_decode_tree(reader, lenient, tree);
        if (status != S7COMMPLUS_OK) {
            s7cp_tree_free(tree);
            return status;
        }
        parts->tree_count++;
    }
}

static uint32_t parts_subscription_id(const alarm_parts *parts) {
    return parts->has_section && parts->h.subscription_id == 0 ? parts->section_id : parts->h.subscription_id;
}

s7commplus_status s7cp_decode_alarm_notification(const uint8_t *data, size_t size, int lenient,
                                                 const uint32_t *language_ids, size_t language_count,
                                                 const s7commplus_text_lists *lists,
                                                 s7commplus_alarm_notification **notification, size_t *consumed) {
    s7cp_reader reader = s7cp_reader_make(data, size);
    alarm_parts parts;
    *notification = NULL;
    s7commplus_status status = decode_alarm_parts(&reader, lenient, &parts);
    if (status == S7COMMPLUS_OK) {
        s7commplus_alarm_notification *result = calloc(1, sizeof *result);
        if (result == NULL) {
            status = S7COMMPLUS_ERR_NO_MEMORY;
        } else {
            result->subscription_id = parts_subscription_id(&parts);
            result->credit_tick = parts.h.credit_tick;
            result->sequence_number = parts.h.sequence_number;
            result->change_counter = parts.h.change_counter;
            result->has_timestamp = parts.h.has_timestamp;
            result->timestamp_us = parts.h.timestamp;
            status = s7cp_alarms_from_trees(parts.trees, parts.tree_count, language_ids, language_count, lists,
                                            &result->alarms, &result->alarm_count);
            if (status == S7COMMPLUS_OK) {
                *notification = result;
                if (consumed != NULL) *consumed = reader.offset;
            } else {
                free(result);
            }
        }
    }
    free_parts(&parts);
    return status;
}

s7commplus_status s7commplus_decode_alarm_notification(const uint8_t *data, size_t size, const uint32_t *language_ids,
                                                       size_t language_count,
                                                       s7commplus_alarm_notification **notification, size_t *consumed) {
    if (notification == NULL) return S7COMMPLUS_ERR_ARGUMENT;
    return s7cp_decode_alarm_notification(data, size, 0, language_ids, language_count, NULL, notification, consumed);
}

void s7commplus_alarm_notification_free(s7commplus_alarm_notification *notification) {
    if (notification == NULL) return;
    s7cp_alarm_list_free(notification->alarms, notification->alarm_count);
    free(notification);
}

s7commplus_status s7cp_alarm_oracle_text(const uint8_t *data, size_t size, s7cp_buf *out) {
    s7cp_reader reader = s7cp_reader_make(data, size);
    alarm_parts parts;
    s7commplus_status status = decode_alarm_parts(&reader, 0, &parts);
    if (status == S7COMMPLUS_OK && reader.offset != size) status = S7COMMPLUS_ERR_MALFORMED;
    if (status == S7COMMPLUS_OK) {
        char text[96];
        int length = snprintf(text, sizeof text, "%" PRIu32 ":%u:%" PRIu32 ":", parts_subscription_id(&parts),
                              parts.h.credit_tick, parts.h.sequence_number);
        s7cp_buf_append(out, text, (size_t)length);
        if (parts.h.has_timestamp) length = snprintf(text, sizeof text, "%" PRIu64, parts.h.timestamp);
        else length = snprintf(text, sizeof text, "-");
        s7cp_buf_append(out, text, (size_t)length);
        length = snprintf(text, sizeof text, ":%u:", parts.h.change_counter);
        s7cp_buf_append(out, text, (size_t)length);
        int first_alarm = 1;
        for (size_t index = 0; status == S7COMMPLUS_OK && index < parts.tree_count; index++) {
            const s7cp_tree *tree = &parts.trees[index];
            if (!is_alarm_object(tree)) continue;
            if (!first_alarm) s7cp_buf_u8(out, ',');
            first_alarm = 0;
            size_t end = object_end(tree, 0);
            for (size_t field = 0; field < 5; field++) {
                int negative;
                uint64_t magnitude;
                if (!alarm_field(tree, 0, end, ALARM_VIEW_FIELDS[field], &negative, &magnitude)) {
                    status = S7COMMPLUS_ERR_MALFORMED;
                    break;
                }
                if (field) s7cp_buf_u8(out, '/');
                append_int(out, negative, magnitude);
            }
        }
    }
    free_parts(&parts);
    return status;
}

/* A state member's int(), as the record keeps it. */
static void append_member_int(s7cp_buf *out, const s7cp_tree *tree, size_t end, uint32_t key, int has) {
    size_t coming = find_attribute(tree, 0, end, ID_ALARM_COMING);
    size_t state = coming != end ? coming : find_attribute(tree, 0, end, ID_ALARM_GOING);
    int negative;
    uint64_t magnitude;
    size_t member = has && state != end ? find_member(tree, state, end, key) : end;
    if (member != end && s7cp_value_int(&tree->items[member].value, &negative, &magnitude)) append_int(out, negative, magnitude);
    else s7cp_buf_u8(out, '-');
}

static void append_hex(s7cp_buf *out, const uint8_t *data, size_t size) {
    for (size_t i = 0; i < size; i++) {
        s7cp_buf_u8(out, (uint8_t)"0123456789abcdef"[data[i] >> 4]);
        s7cp_buf_u8(out, (uint8_t)"0123456789abcdef"[data[i] & 15]);
    }
}

s7commplus_status s7cp_alarm_records_oracle_text(const uint8_t *data, size_t size, s7cp_buf *out, size_t *consumed) {
    s7cp_reader reader = s7cp_reader_make(data, size);
    s7commplus_status status = S7COMMPLUS_OK;
    int first_record = 1;
    while (status == S7COMMPLUS_OK && s7cp_reader_left(&reader) > 0 && reader.data[reader.offset] == 0xa1) {
        s7cp_tree tree;
        s7cp_tree_init(&tree);
        status = s7cp_decode_tree(&reader, 0, &tree);
        if (status != S7COMMPLUS_OK || !is_alarm_object(&tree)) {
            s7cp_tree_free(&tree);
            continue;
        }
        size_t end = object_end(&tree, 0);
        s7commplus_alarm alarm;
        status = build_alarm(&tree, 0, end, NULL, 0, NULL, 1, &alarm);
        if (status == S7COMMPLUS_OK) {
            if (!first_record) s7cp_buf_u8(out, ';');
            first_record = 0;
            for (size_t field = 0; field < 5; field++) {
                int negative;
                uint64_t magnitude;
                alarm_field(&tree, 0, end, ALARM_VIEW_FIELDS[field], &negative, &magnitude);
                append_int(out, negative, magnitude);
                s7cp_buf_u8(out, '|');
            }
            size_t at = find_attribute(&tree, 0, end, ID_OBJECT_VARIABLE_TYPE_NAME);
            if (at == end) {
                /* no name: empty */
            } else if (tree.items[at].kind == S7CP_ITEM_ATTRIBUTE && tree.items[at].value.kind == S7CP_VALUE_SCALAR &&
                       tree.items[at].value.datatype == S7COMMPLUS_DT_WSTRING) {
                append_hex(out, tree.items[at].value.scalar.data, tree.items[at].value.scalar.size);
            } else {
                s7cp_buf_u8(out, '?'); /* not a string: the Python name is str() of it */
            }
            const char *state = alarm.state == S7COMMPLUS_ALARM_COMING  ? "coming"
                                : alarm.state == S7COMMPLUS_ALARM_GOING ? "going"
                                                                        : "unknown";
            s7cp_buf_u8(out, '|');
            s7cp_buf_append(out, state, strlen(state));
            s7cp_buf_u8(out, '|');
            append_member_int(out, &tree, end, ID_STATE_TIMESTAMP, alarm.has_timestamp);
            s7cp_buf_u8(out, '|');
            append_member_int(out, &tree, end, ID_STATE_ACKNOWLEDGE_TIMESTAMP, alarm.has_acknowledge_timestamp);
            s7cp_buf_u8(out, '|');
            append_hex(out, alarm.hmi_info, alarm.hmi_info_size);
            s7cp_buf_u8(out, '|');
            for (size_t v = 0; v < alarm.associated_value_count; v++) {
                if (v) s7cp_buf_u8(out, ',');
                append_hex(out, alarm.associated_values[v].data, alarm.associated_values[v].size);
            }
            s7cp_buf_u8(out, '|');
            for (size_t t = 0; t < alarm.text_count; t++) {
                const s7commplus_alarm_text *text = &alarm.texts[t];
                char number[16];
                int length = snprintf(number, sizeof number, "%s%" PRIu32 "=", t ? "," : "", text->language_id);
                s7cp_buf_append(out, number, (size_t)length);
                s7cp_buf_append(out, text->info_text, strlen(text->info_text));
                s7cp_buf_u8(out, '/');
                s7cp_buf_append(out, text->alarm_text, strlen(text->alarm_text));
                for (size_t extra = 0; extra < 9; extra++) {
                    s7cp_buf_u8(out, '/');
                    s7cp_buf_append(out, text->additional_texts[extra], strlen(text->additional_texts[extra]));
                }
            }
        }
        free_alarm(&alarm);
        s7cp_tree_free(&tree);
    }
    *consumed = reader.offset;
    if (status == S7COMMPLUS_OK && out->failed) status = S7COMMPLUS_ERR_NO_MEMORY;
    return status;
}
