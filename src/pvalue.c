#include "s7commplus/pvalue.h"

#include <string.h>

#include "buffer.h"
#include "codec.h"

size_t s7commplus_datatype_width(uint8_t datatype) {
    switch (datatype) {
    case S7COMMPLUS_DT_BOOL:
    case S7COMMPLUS_DT_USINT:
    case S7COMMPLUS_DT_SINT:
    case S7COMMPLUS_DT_BYTE: return 1;
    case S7COMMPLUS_DT_UINT:
    case S7COMMPLUS_DT_INT:
    case S7COMMPLUS_DT_WORD: return 2;
    case S7COMMPLUS_DT_UDINT:
    case S7COMMPLUS_DT_DINT:
    case S7COMMPLUS_DT_DWORD:
    case S7COMMPLUS_DT_REAL:
    case S7COMMPLUS_DT_RID:
    case S7COMMPLUS_DT_AID: return 4;
    case S7COMMPLUS_DT_ULINT:
    case S7COMMPLUS_DT_LINT:
    case S7COMMPLUS_DT_LWORD:
    case S7COMMPLUS_DT_LREAL:
    case S7COMMPLUS_DT_TIMESTAMP:
    case S7COMMPLUS_DT_TIMESPAN: return 8;
    default: return 0;
    }
}

/* Whether a datatype travels as a VLQ, and which. */
enum vlq_kind { NOT_VLQ, VLQ_U32, VLQ_U64, VLQ_I32, VLQ_I64 };

static enum vlq_kind vlq_kind_of(uint8_t datatype) {
    switch (datatype) {
    case S7COMMPLUS_DT_UDINT:
    case S7COMMPLUS_DT_AID: return VLQ_U32;
    case S7COMMPLUS_DT_ULINT: return VLQ_U64;
    case S7COMMPLUS_DT_DINT: return VLQ_I32;
    case S7COMMPLUS_DT_LINT:
    case S7COMMPLUS_DT_TIMESPAN: return VLQ_I64;
    default: return NOT_VLQ;
    }
}

static s7commplus_status read_number(s7cp_reader *reader, uint8_t datatype, uint64_t *bits) {
    switch (vlq_kind_of(datatype)) {
    case VLQ_U32: {
        uint32_t value;
        S7CP_TRY(s7cp_read_vlq_u32(reader, &value));
        *bits = value;
        return S7COMMPLUS_OK;
    }
    case VLQ_U64: return s7cp_read_vlq_u64(reader, bits);
    case VLQ_I32: {
        int32_t value;
        S7CP_TRY(s7cp_read_vlq_i32(reader, &value));
        *bits = (uint64_t)(int64_t)value;
        return S7COMMPLUS_OK;
    }
    case VLQ_I64: {
        int64_t value;
        S7CP_TRY(s7cp_read_vlq_i64(reader, &value));
        *bits = (uint64_t)value;
        return S7COMMPLUS_OK;
    }
    case NOT_VLQ: break;
    }
    size_t width = s7commplus_datatype_width(datatype);
    const uint8_t *bytes;
    S7CP_TRY(s7cp_read_bytes(reader, width, &bytes));
    uint64_t value = 0;
    for (size_t index = 0; index < width; index++) value = value << 8 | bytes[index];
    *bits = value;
    return S7COMMPLUS_OK;
}

/* What a type-safe BLOB with flags 0 holds instead of a length and bytes: members, each a key
 * and a plain BLOB, up to the key 0. `value` gets them as sent, without that key. Attribute
 * 7921 of the CPU object of a CPU 1211C FW V4.7, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP
 * F-1 PN FW V4.1.6 is such a BLOB. */
static s7commplus_status read_blob_members(s7cp_reader *reader, s7commplus_pvalue *value) {
    size_t start = reader->offset;
    for (;;) {
        size_t end = reader->offset;
        uint32_t key, root, length;
        uint16_t header;
        const uint8_t *bytes;
        S7CP_TRY(s7cp_read_vlq_u32(reader, &key));
        if (key == 0) {
            value->data = reader->data + start;
            value->size = end - start;
            return S7COMMPLUS_OK;
        }
        S7CP_TRY(s7cp_read_u16(reader, &header));
        S7CP_TRY(s7cp_read_vlq_u32(reader, &root));
        if (header != S7COMMPLUS_DT_BLOB || root > 1) return S7COMMPLUS_ERR_MALFORMED;
        S7CP_TRY(s7cp_read_vlq_u32(reader, &length));
        S7CP_TRY(s7cp_read_bytes(reader, length, &bytes));
    }
}

s7commplus_status s7cp_read_blob_body(s7cp_reader *reader, s7commplus_pvalue *value) {
    s7cp_reader probe = *reader;
    uint32_t root, length;
    S7CP_TRY(s7cp_read_vlq_u32(&probe, &root));
    value->blob_root = root;
    value->blob_header = 0;
    value->blob_flags = 0;
    if (root >= 2) {
        S7CP_TRY(s7cp_read_u64(&probe, &value->blob_header));
        S7CP_TRY(s7cp_read_vlq_u32(&probe, &value->blob_flags));
        if (value->blob_flags == 0) {
            S7CP_TRY(read_blob_members(&probe, value));
            *reader = probe;
            return S7COMMPLUS_OK;
        }
        if (value->blob_flags != 0x02 && value->blob_flags != 0x03 && value->blob_flags != 0x83) {
            return S7COMMPLUS_ERR_MALFORMED;
        }
    }
    S7CP_TRY(s7cp_read_vlq_u32(&probe, &length));
    S7CP_TRY(s7cp_read_bytes(&probe, length, &value->data));
    value->size = length;
    *reader = probe;
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_read_scalar_body(s7cp_reader *reader, uint8_t datatype, s7commplus_pvalue *value) {
    s7cp_reader probe = *reader;
    value->datatype = datatype;
    value->bits = 0;
    value->data = NULL;
    value->size = 0;
    value->blob_root = 0;
    value->blob_header = 0;
    value->blob_flags = 0;
    if (datatype == S7COMMPLUS_DT_NULL) return S7COMMPLUS_OK;
    if (datatype == S7COMMPLUS_DT_BLOB) {
        S7CP_TRY(s7cp_read_blob_body(&probe, value));
    } else if (datatype == S7COMMPLUS_DT_WSTRING) {
        uint32_t length;
        S7CP_TRY(s7cp_read_vlq_u32(&probe, &length));
        S7CP_TRY(s7cp_read_bytes(&probe, length, &value->data));
        value->size = length;
    } else if (s7commplus_datatype_width(datatype) != 0) {
        S7CP_TRY(read_number(&probe, datatype, &value->bits));
    } else {
        return S7COMMPLUS_ERR_UNSUPPORTED;
    }
    *reader = probe;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_pvalue_decode(const uint8_t *data, size_t size, s7commplus_pvalue *value,
                                           size_t *consumed) {
    s7cp_reader reader = s7cp_reader_make(data, size);
    uint8_t flags, datatype;
    s7commplus_pvalue decoded;
    S7CP_TRY(s7cp_read_u8(&reader, &flags));
    if (flags != 0x00 && flags != 0x80) return S7COMMPLUS_ERR_UNSUPPORTED;
    S7CP_TRY(s7cp_read_u8(&reader, &datatype));
    S7CP_TRY(s7cp_read_scalar_body(&reader, datatype, &decoded));
    decoded.flags = flags;
    *value = decoded;
    *consumed = reader.offset;
    return S7COMMPLUS_OK;
}

size_t s7commplus_pvalue_raw(const s7commplus_pvalue *value, uint8_t *out, size_t capacity) {
    if (value->datatype == S7COMMPLUS_DT_BLOB || value->datatype == S7COMMPLUS_DT_WSTRING) {
        size_t count = value->size < capacity ? value->size : capacity;
        if (count > 0) memcpy(out, value->data, count);
        return value->size;
    }
    size_t width = s7commplus_datatype_width(value->datatype);
    for (size_t index = 0; index < width && index < capacity; index++) {
        out[index] = (uint8_t)(value->bits >> (8 * (width - 1 - index)));
    }
    return width;
}

size_t s7commplus_pvalue_encode_number(uint8_t datatype, uint64_t bits, uint8_t *out, size_t capacity) {
    uint8_t encoded[2 + 9];
    size_t length = 2;
    encoded[0] = 0x00;
    encoded[1] = datatype;
    size_t width = s7commplus_datatype_width(datatype);
    if (width == 0) return 0;
    switch (vlq_kind_of(datatype)) {
    case VLQ_U32:
    case VLQ_U64: length += s7commplus_vlq_encode_u64(bits, encoded + 2); break;
    case VLQ_I32:
    case VLQ_I64: length += s7commplus_vlq_encode_i64((int64_t)bits, encoded + 2); break;
    case NOT_VLQ:
        for (size_t index = 0; index < width; index++) {
            encoded[2 + index] = (uint8_t)(bits >> (8 * (width - 1 - index)));
        }
        length += width;
        break;
    }
    memcpy(out, encoded, length < capacity ? length : capacity);
    return length;
}

static int is_packed_struct(uint32_t id) {
    return (id > 0x90000000u && id < 0x9fffffffu) || (id > 0x02000000u && id < 0x02ffffffu);
}

/* A struct after its datatype byte. */
static s7commplus_status struct_to_bytes(s7cp_reader *reader, s7cp_buf *out, unsigned depth) {
    uint32_t id;
    S7CP_TRY(s7cp_read_u32(reader, &id));
    if (is_packed_struct(id)) {
        uint64_t timestamp;
        uint32_t transport_flags, count;
        const uint8_t *bytes;
        S7CP_TRY(s7cp_read_u64(reader, &timestamp));
        S7CP_TRY(s7cp_read_vlq_u32(reader, &transport_flags));
        S7CP_TRY(s7cp_read_vlq_u32(reader, &count));
        if (transport_flags & 0x400u) S7CP_TRY(s7cp_read_vlq_u32(reader, &count));
        S7CP_TRY(s7cp_read_bytes(reader, count, &bytes));
        s7cp_buf_append(out, bytes, count);
        return S7COMMPLUS_OK;
    }
    for (;;) {
        uint32_t key;
        S7CP_TRY(s7cp_read_vlq_u32(reader, &key));
        if (key == 0) return S7COMMPLUS_OK;
        S7CP_TRY(s7cp_value_to_bytes(reader, out, depth + 1));
    }
}

static void append_number(s7cp_buf *out, uint8_t datatype, uint64_t bits) {
    uint8_t bytes[8];
    size_t width = s7commplus_datatype_width(datatype);
    for (size_t index = 0; index < width; index++) bytes[index] = (uint8_t)(bits >> (8 * (width - 1 - index)));
    s7cp_buf_append(out, bytes, width);
}

s7commplus_status s7cp_value_to_bytes(s7cp_reader *reader, s7cp_buf *out, unsigned depth) {
    if (depth > 32) return S7COMMPLUS_ERR_UNSUPPORTED;
    s7cp_reader probe = *reader;
    size_t start = out->size;
    uint8_t flags, datatype;
    s7commplus_status status;
    S7CP_TRY(s7cp_read_u8(&probe, &flags));
    S7CP_TRY(s7cp_read_u8(&probe, &datatype));
    uint8_t kind = flags & 0x70u;
    if (kind == 0x40) {
        /* Sparse: (key, element) pairs up to key 0, BLOB and WSTRING elements only. */
        if (datatype != S7COMMPLUS_DT_BLOB && datatype != S7COMMPLUS_DT_WSTRING) return S7COMMPLUS_ERR_UNSUPPORTED;
        for (;;) {
            uint32_t key;
            s7commplus_pvalue element;
            status = s7cp_read_vlq_u32(&probe, &key);
            if (status != S7COMMPLUS_OK) goto fail;
            if (key == 0) break;
            status = s7cp_read_scalar_body(&probe, datatype, &element);
            if (status != S7COMMPLUS_OK) goto fail;
            s7cp_buf_append(out, element.data, element.size);
        }
    } else if (kind == 0x10 || kind == 0x20) {
        uint32_t count;
        status = s7cp_read_vlq_u32(&probe, &count);
        if (status != S7COMMPLUS_OK) goto fail;
        size_t width = s7commplus_datatype_width(datatype);
        if (datatype == S7COMMPLUS_DT_BLOB || datatype == S7COMMPLUS_DT_WSTRING) {
            for (uint32_t index = 0; index < count; index++) {
                s7commplus_pvalue element;
                status = s7cp_read_scalar_body(&probe, datatype, &element);
                if (status != S7COMMPLUS_OK) goto fail;
                s7cp_buf_append(out, element.data, element.size);
            }
        } else if (width != 0 && vlq_kind_of(datatype) == NOT_VLQ) {
            const uint8_t *bytes;
            if ((uint64_t)count * width > s7cp_reader_left(&probe)) {
                status = S7COMMPLUS_ERR_TRUNCATED;
                goto fail;
            }
            status = s7cp_read_bytes(&probe, (size_t)count * width, &bytes);
            if (status != S7COMMPLUS_OK) goto fail;
            s7cp_buf_append(out, bytes, (size_t)count * width);
        } else if (width != 0) {
            for (uint32_t index = 0; index < count; index++) {
                uint64_t bits;
                status = read_number(&probe, datatype, &bits);
                if (status != S7COMMPLUS_OK) goto fail;
                append_number(out, datatype, bits);
            }
        } else {
            status = S7COMMPLUS_ERR_UNSUPPORTED;
            goto fail;
        }
    } else if (kind == 0x00) {
        if (datatype == S7COMMPLUS_DT_STRUCT) {
            status = struct_to_bytes(&probe, out, depth);
            if (status != S7COMMPLUS_OK) goto fail;
        } else if (datatype == S7COMMPLUS_DT_S7STRING) {
            uint32_t length;
            const uint8_t *bytes;
            status = s7cp_read_vlq_u32(&probe, &length);
            if (status == S7COMMPLUS_OK) status = s7cp_read_bytes(&probe, length, &bytes);
            if (status != S7COMMPLUS_OK) goto fail;
            s7cp_buf_append(out, bytes, length);
        } else {
            s7commplus_pvalue value;
            status = s7cp_read_scalar_body(&probe, datatype, &value);
            if (status != S7COMMPLUS_OK) goto fail;
            if (datatype == S7COMMPLUS_DT_BLOB || datatype == S7COMMPLUS_DT_WSTRING) {
                s7cp_buf_append(out, value.data, value.size);
            } else {
                append_number(out, datatype, value.bits);
            }
        }
    } else {
        return S7COMMPLUS_ERR_MALFORMED;
    }
    if (out->failed) return S7COMMPLUS_ERR_NO_MEMORY;
    *reader = probe;
    return S7COMMPLUS_OK;
fail:
    out->size = start;
    return status;
}

s7commplus_status s7cp_skip_value(s7cp_reader *reader) {
    s7cp_buf scratch;
    s7cp_buf_init(&scratch);
    s7commplus_status status = s7cp_value_to_bytes(reader, &scratch, 0);
    s7cp_buf_free(&scratch);
    return status;
}
