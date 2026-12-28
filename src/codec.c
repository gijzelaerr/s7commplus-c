#include "codec.h"
#include "tree.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void s7cp_encode_request_header(s7cp_buf *out, uint16_t function, uint16_t sequence, uint32_t session,
                                uint8_t transport_flags) {
    s7cp_buf_u8(out, S7CP_OPCODE_REQUEST);
    s7cp_buf_u16(out, 0);
    s7cp_buf_u16(out, function);
    s7cp_buf_u16(out, 0);
    s7cp_buf_u16(out, sequence);
    s7cp_buf_u32(out, session);
    s7cp_buf_u8(out, transport_flags);
}

void s7cp_encode_frame(s7cp_buf *out, uint8_t version, const uint8_t *data, size_t size) {
    s7cp_buf_u8(out, S7CP_PROTOCOL_ID);
    s7cp_buf_u8(out, version);
    s7cp_buf_u16(out, (uint16_t)size);
    s7cp_buf_append(out, data, size);
    s7cp_buf_u8(out, S7CP_PROTOCOL_ID);
    s7cp_buf_u8(out, version);
    s7cp_buf_u16(out, 0);
}

int s7cp_is_read_function(uint16_t function) {
    switch (function) {
    case S7CP_FN_GET_VARIABLES_ADDRESS:
    case S7CP_FN_GET_LINK:
    case S7CP_FN_GET_VARIABLE:
    case S7CP_FN_GET_VAR_SUBSTREAMED:
    case S7CP_FN_EXPLORE:
    case S7CP_FN_GET_MULTI_VARIABLES: return 1;
    default: return 0;
    }
}

uint8_t s7cp_transport_flags(uint16_t function) {
    switch (function) {
    case S7CP_FN_SET_MULTI_VARIABLES:
    case S7CP_FN_SET_VARIABLE:
    case S7CP_FN_DELETE_OBJECT:
    case S7CP_FN_GET_VAR_SUBSTREAMED:
    case S7CP_FN_EXPLORE:
    case S7CP_FN_GET_MULTI_VARIABLES: return 0x34;
    default: return 0x36;
    }
}

void s7cp_encode_init_ssl(s7cp_buf *out, uint16_t sequence) {
    s7cp_encode_request_header(out, S7CP_FN_INIT_SSL, sequence, 0, 0x30);
    s7cp_buf_u32(out, 0);
}

static void wstring_attribute(s7cp_buf *out, uint32_t id, const char *text) {
    size_t length = strlen(text);
    s7cp_buf_u8(out, S7CP_ELEMENT_ATTRIBUTE);
    s7cp_buf_vlq_u32(out, id);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_WSTRING);
    s7cp_buf_vlq_u32(out, (uint32_t)length);
    s7cp_buf_append(out, text, length);
}

static void start_of_object(s7cp_buf *out, uint32_t relation, uint32_t class_id) {
    s7cp_buf_u8(out, S7CP_ELEMENT_START_OF_OBJECT);
    s7cp_buf_u32(out, relation);
    s7cp_buf_vlq_u32(out, class_id);
    s7cp_buf_vlq_u32(out, 0); /* class flags */
    s7cp_buf_vlq_u32(out, 0); /* attribute id */
}

/* The NullServerSession CreateObject of _session_core._encode_create_object, with the same
 * TIA-Portal-style client identification. */
void s7cp_encode_create_object(s7cp_buf *out, uint16_t sequence, uint32_t session_role) {
    static const char client_id[] = "s7commplus";
    s7cp_encode_request_header(out, S7CP_FN_CREATE_OBJECT, sequence, S7CP_ID_OBJECT_NULL_SERVER_SESSION, 0x36);
    s7cp_buf_u32(out, S7CP_ID_OBJECT_SERVER_SESSION_CONTAINER);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_u32(out, 0);
    start_of_object(out, S7CP_ID_GET_NEW_RID_ON_SERVER, S7CP_ID_CLASS_SERVER_SESSION);
    wstring_attribute(out, 233, client_id);
    wstring_attribute(out, 289, "1:::6.0::s7commplus");
    wstring_attribute(out, 296, client_id);
    wstring_attribute(out, 297, "");
    wstring_attribute(out, 298, client_id);
    if (session_role != 0) {
        s7cp_buf_u8(out, S7CP_ELEMENT_ATTRIBUTE);
        s7cp_buf_vlq_u32(out, S7CP_ID_SERVER_SESSION_ROLE);
        s7cp_buf_u8(out, 0x00);
        s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
        s7cp_buf_vlq_u32(out, session_role);
    }
    s7cp_buf_u8(out, S7CP_ELEMENT_ATTRIBUTE);
    s7cp_buf_vlq_u32(out, S7CP_ID_SERVER_SESSION_CLIENT_RID);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_RID);
    s7cp_buf_u32(out, 0x80c3c901u);
    wstring_attribute(out, 301, "");
    start_of_object(out, S7CP_ID_GET_NEW_RID_ON_SERVER, S7CP_ID_CLASS_SUBSCRIPTIONS);
    wstring_attribute(out, 233, "SubscriptionContainer");
    s7cp_buf_u8(out, S7CP_ELEMENT_TERMINATING_OBJECT);
    s7cp_buf_u8(out, S7CP_ELEMENT_TERMINATING_OBJECT);
    s7cp_buf_u32(out, 0);
}

void s7cp_encode_object_qualifier(s7cp_buf *out, uint8_t protocol_version) {
    s7cp_buf_u32(out, S7CP_ID_OBJECT_QUALIFIER);
    s7cp_buf_vlq_u32(out, S7CP_ID_PARENT_RID);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_RID);
    s7cp_buf_u32(out, 0);
    s7cp_buf_vlq_u32(out, S7CP_ID_COMPOSITION_AID);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_AID);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_vlq_u32(out, S7CP_ID_KEY_QUALIFIER);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    if (protocol_version == S7CP_V1) {
        s7cp_buf_u32(out, 0);
    } else {
        s7cp_buf_vlq_u32(out, 0);
        s7cp_buf_u8(out, 0x00);
    }
}

/* Replace the value of element 319 (the device string) by an empty WSTRING, as
 * _strip_paom_string_in_session_version does: PLCs refuse the echo with it. */
void s7cp_append_session_version_without_device(s7cp_buf *out, const uint8_t *raw, size_t size) {
    static const uint8_t needle[4] = {0x82, 0x3f, 0x00, S7COMMPLUS_DT_WSTRING};
    for (size_t index = 0; index + sizeof needle <= size; index++) {
        if (memcmp(raw + index, needle, sizeof needle) != 0) continue;
        size_t after = index + sizeof needle;
        uint32_t length;
        size_t consumed;
        if (s7commplus_vlq_decode_u32(raw + after, size - after, &length, &consumed) != S7COMMPLUS_OK ||
            length > size - after - consumed) {
            break;
        }
        s7cp_buf_append(out, raw, after);
        s7cp_buf_u8(out, 0x00);
        s7cp_buf_append(out, raw + after + consumed + length, size - after - consumed - length);
        return;
    }
    s7cp_buf_append(out, raw, size);
}

void s7cp_encode_session_setup(s7cp_buf *out, uint32_t session, uint16_t sequence, const uint8_t *session_version,
                               size_t session_version_size, uint8_t protocol_version) {
    s7cp_encode_request_header(out, S7CP_FN_SET_MULTI_VARIABLES, sequence, session, 0x34);
    s7cp_buf_u32(out, session);
    s7cp_buf_vlq_u32(out, 1); /* item count */
    s7cp_buf_vlq_u32(out, 1); /* address count */
    s7cp_buf_vlq_u32(out, S7CP_ID_SERVER_SESSION_VERSION);
    s7cp_buf_vlq_u32(out, 1); /* item number */
    s7cp_append_session_version_without_device(out, session_version, session_version_size);
    s7cp_buf_u8(out, 0x00);
    s7cp_encode_object_qualifier(out, protocol_version);
    s7cp_buf_u32(out, 0);
}

void s7cp_encode_delete_session(s7cp_buf *out, uint32_t session, uint16_t sequence) {
    s7cp_encode_request_header(out, S7CP_FN_DELETE_OBJECT, sequence, session, 0x34);
    s7cp_buf_u32(out, 0);
}

/* Skip the value of an attribute after its id, leaving the reader where the scan of
 * parse_create_object_attributes goes on: past the value when it can be read, otherwise
 * at the end (a value this library cannot walk ends the scan). */
static void skip_attribute_value(s7cp_reader *reader) {
    if (s7cp_skip_value(reader) != S7COMMPLUS_OK) reader->offset = reader->size;
}

s7commplus_status s7cp_parse_create_object_reply(const uint8_t *body, size_t size, s7cp_create_object_reply *reply) {
    s7cp_reader reader = s7cp_reader_make(body, size);
    uint8_t object_count;
    memset(reply, 0, sizeof *reply);
    S7CP_TRY(s7cp_read_vlq_u64(&reader, &reply->return_value));
    S7CP_TRY(s7cp_read_u8(&reader, &object_count));
    for (uint8_t index = 0; index < object_count; index++) {
        uint32_t id;
        S7CP_TRY(s7cp_read_vlq_u32(&reader, &id));
        if (index == 0) reply->session_id = id;
        if (index == 1) reply->subscription_container_id = id;
    }
    if (object_count == 0) return S7COMMPLUS_ERR_PLC;
    {
        /* The objects must form a well-formed tree, as s7commplus-lean decodeCreateObjectReply
         * reads them; the scan below then picks the attributes out of it. */
        s7cp_reader tree_reader = reader;
        s7cp_tree tree;
        s7cp_tree_init(&tree);
        s7commplus_status tree_status = s7cp_decode_tree(&tree_reader, 0, &tree);
        s7cp_tree_free(&tree);
        if (tree_status != S7COMMPLUS_OK) return tree_status;
    }
    while (s7cp_reader_left(&reader) > 0) {
        uint8_t tag = reader.data[reader.offset++];
        if (tag == S7CP_ELEMENT_ATTRIBUTE) {
            uint32_t id;
            if (s7cp_read_vlq_u32(&reader, &id) != S7COMMPLUS_OK || s7cp_reader_left(&reader) < 2) break;
            uint8_t flags = reader.data[reader.offset];
            uint8_t datatype = reader.data[reader.offset + 1];
            size_t start = reader.offset;
            if (id == S7CP_ID_SERVER_SESSION_VERSION) {
                skip_attribute_value(&reader);
                if (reply->session_version == NULL) {
                    reply->session_version = body + start;
                    reply->session_version_size = reader.offset - start;
                }
            } else if (id == S7CP_ID_OBJECT_VARIABLE_TYPE_NAME && datatype == S7COMMPLUS_DT_WSTRING && flags == 0) {
                s7commplus_pvalue value;
                size_t consumed;
                if (s7commplus_pvalue_decode(body + start, size - start, &value, &consumed) != S7COMMPLUS_OK) break;
                reader.offset = start + consumed;
                /* "FF:HHHHHHHHHHHHHHHH", or only the family "FF" on some PLCs. */
                if ((value.size == 19 && value.data[2] == ':') || value.size == 2) {
                    memcpy(reply->public_key_fingerprint, value.data, value.size);
                    reply->public_key_fingerprint[value.size] = '\0';
                }
            } else if (id == S7CP_ID_SERVER_SESSION_REQUEST && reply->challenge == NULL && (flags & 0x70u) == 0x10u &&
                       datatype == S7COMMPLUS_DT_USINT) {
                uint32_t count;
                reader.offset += 2;
                if (s7cp_read_vlq_u32(&reader, &count) != S7COMMPLUS_OK ||
                    s7cp_read_bytes(&reader, count, &reply->challenge) != S7COMMPLUS_OK) {
                    reply->challenge = NULL;
                    break;
                }
                reply->challenge_size = count;
            } else if ((id == S7CP_ID_SERVER_SESSION_ROLE || id == S7CP_ID_SERVER_SESSION_ROLES) &&
                       datatype == S7COMMPLUS_DT_UDINT && !(flags & 0x10u)) {
                uint32_t value;
                reader.offset += 2;
                if (s7cp_read_vlq_u32(&reader, &value) != S7COMMPLUS_OK) break;
                if (id == S7CP_ID_SERVER_SESSION_ROLE) {
                    reply->has_role = 1;
                    reply->role = value;
                } else {
                    reply->has_roles = 1;
                    reply->roles = value;
                }
            } else {
                skip_attribute_value(&reader);
            }
        } else if (tag == S7CP_ELEMENT_START_OF_OBJECT) {
            uint32_t relation, ignored;
            if (s7cp_read_u32(&reader, &relation) != S7COMMPLUS_OK) break;
            for (int field = 0; field < 3; field++) {
                if (s7cp_read_vlq_u32(&reader, &ignored) != S7COMMPLUS_OK) {
                    reader.offset = reader.size;
                    break;
                }
            }
        }
        /* TerminatingObject, fill bytes and anything else: one byte. */
    }
    return S7COMMPLUS_OK;
}

uint32_t s7cp_encode_item_address(s7cp_buf *out, uint32_t area, uint32_t sub_area, const uint32_t *lids,
                                  size_t lid_count, uint32_t symbol_crc) {
    s7cp_buf_vlq_u32(out, symbol_crc);
    s7cp_buf_vlq_u32(out, area);
    s7cp_buf_vlq_u32(out, (uint32_t)(lid_count + 1));
    s7cp_buf_vlq_u32(out, sub_area);
    for (size_t index = 0; index < lid_count; index++) s7cp_buf_vlq_u32(out, lids[index]);
    return (uint32_t)(4 + lid_count);
}

static void encode_addresses(s7cp_buf *out, const s7cp_address *addresses, size_t count) {
    uint32_t fields = 0;
    for (size_t index = 0; index < count; index++) fields += (uint32_t)(4 + addresses[index].lid_count);
    s7cp_buf_u32(out, 0);
    s7cp_buf_vlq_u32(out, (uint32_t)count);
    s7cp_buf_vlq_u32(out, fields);
    for (size_t index = 0; index < count; index++) {
        const s7cp_address *address = &addresses[index];
        s7cp_encode_item_address(out, address->area, address->sub_area, address->lids, address->lid_count,
                                 address->symbol_crc);
    }
}

void s7cp_encode_read_request(s7cp_buf *out, const s7cp_address *addresses, size_t count, uint8_t protocol_version) {
    encode_addresses(out, addresses, count);
    s7cp_encode_object_qualifier(out, protocol_version);
    s7cp_buf_u32(out, 0);
}

void s7cp_encode_write_request(s7cp_buf *out, const s7cp_address *addresses, const uint8_t *const *values,
                               const size_t *value_sizes, size_t count, uint8_t protocol_version) {
    encode_addresses(out, addresses, count);
    for (size_t index = 0; index < count; index++) {
        s7cp_buf_vlq_u32(out, (uint32_t)(index + 1));
        s7cp_buf_append(out, values[index], value_sizes[index]);
    }
    s7cp_buf_u8(out, 0x00);
    s7cp_encode_object_qualifier(out, protocol_version);
    s7cp_buf_u32(out, 0);
}

void s7cp_encode_blob_pvalue(s7cp_buf *out, const uint8_t *data, size_t size) {
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_BLOB);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_vlq_u32(out, (uint32_t)size);
    s7cp_buf_append(out, data, size);
}

/* The value and error lists of a GetMultiVariables reply from `reader`. */
/* Read the value list and the error list. Item numbers outside 1..count, repeated or
 * missing are reported in *numbering (ERR_PROTOCOL) only after both lists are read, as
 * s7commplus-lean ReadReply checks a refusal before the numbering. */
static s7commplus_status parse_read_items(s7cp_reader *reader, size_t count, s7cp_read_result *results,
                                          size_t *error_count, s7commplus_status *numbering) {
    *error_count = 0;
    *numbering = S7COMMPLUS_OK;
    for (size_t index = 0; index < count; index++) {
        results[index].has_value = 0;
        results[index].is_null = 0;
        results[index].error = 0;
        s7cp_buf_clear(&results[index].value);
    }
    s7cp_buf scratch;
    s7cp_buf_init(&scratch);
    s7commplus_status status = S7COMMPLUS_OK;
    /* Both lists end with item number 0 (s7commplus-lean decodeValueList, decodeErrorList). */
    for (;;) {
        uint32_t item;
        status = s7cp_read_vlq_u32(reader, &item);
        if (status != S7COMMPLUS_OK || item == 0) break;
        int fits = item <= count && !results[item - 1].has_value;
        if (!fits) *numbering = S7COMMPLUS_ERR_PROTOCOL;
        s7cp_buf *target = fits ? &results[item - 1].value : &scratch;
        s7cp_buf_clear(target);
        /* A scalar (flags 0x00 or 0x80), an array (0x10 or 0x90) or a sparse array (0x40), as
         * s7commplus-lean Tree.decodeValue reads the values of a read reply. */
        s7cp_value value;
        status = s7cp_decode_value(reader, 0, &value);
        if (status != S7COMMPLUS_OK) break;
        s7cp_value_raw(&value, target);
        if (fits) {
            results[item - 1].has_value = 1;
            results[item - 1].is_null = value.kind == S7CP_VALUE_SCALAR && value.datatype == S7COMMPLUS_DT_NULL;
        }
    }
    s7cp_buf_free(&scratch);
    while (status == S7COMMPLUS_OK) {
        uint32_t item;
        uint64_t error;
        status = s7cp_read_vlq_u32(reader, &item);
        if (status != S7COMMPLUS_OK || item == 0) break;
        status = s7cp_read_vlq_u64(reader, &error);
        if (status != S7COMMPLUS_OK) break;
        (*error_count)++;
        if (item > count) {
            *numbering = S7COMMPLUS_ERR_PROTOCOL;
            continue;
        }
        s7cp_read_result *result = &results[item - 1];
        /* A NULL value next to an error is how a PLC answers a missing DB (#130). */
        if (result->error != 0 || (result->has_value && !result->is_null)) *numbering = S7COMMPLUS_ERR_PROTOCOL;
        result->error = error != 0 ? error : 1;
        result->has_value = 0;
    }
    if (status != S7COMMPLUS_OK) return status;
    for (size_t index = 0; index < count; index++) {
        if (!results[index].has_value && results[index].error == 0) *numbering = S7COMMPLUS_ERR_PROTOCOL;
    }
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_parse_read_reply(const uint8_t *payload, size_t size, size_t count, s7cp_read_result *results,
                                        uint64_t *return_value, int *refused) {
    static const uint8_t scalar_suffix[6] = {0x00, 0x04, 0x00, 0x00, 0x00, 0x00};
    *refused = 0;
    /* An S7-1200 answers a single BOOL or USINT as [value 00 | 00 04 00 00 00 00]. */
    if (count == 1 && size == 8 && memcmp(payload + 2, scalar_suffix, 6) == 0 && payload[1] == 0x00) {
        s7cp_buf_clear(&results[0].value);
        s7cp_buf_append(&results[0].value, payload, 1);
        results[0].has_value = 1;
        results[0].error = 0;
        *return_value = 0;
        return results[0].value.failed ? S7COMMPLUS_ERR_NO_MEMORY : S7COMMPLUS_OK;
    }
    s7cp_reader reader = s7cp_reader_make(payload, size);
    S7CP_TRY(s7cp_read_vlq_u64(&reader, return_value));
    size_t error_count;
    s7commplus_status numbering;
    S7CP_TRY(parse_read_items(&reader, count, results, &error_count, &numbering));
    if (*return_value != 0 && error_count == 0) {
        /* Refused as a whole. */
        *refused = 1;
        for (size_t index = 0; index < count; index++) {
            results[index].has_value = 0;
            results[index].error = *return_value;
            s7cp_buf_clear(&results[index].value);
        }
        return S7COMMPLUS_ERR_PLC;
    }
    if (numbering != S7COMMPLUS_OK) return numbering;
    return error_count > 0 ? S7COMMPLUS_ERR_PLC : S7COMMPLUS_OK;
}

/* ReturnValue code 19 (SERVICE_EXECUTED_WITH_PARTIAL_ERROR) with source 0 (bits 39..32),
 * as protocol.ReturnValue.from_int splits it. */
static int is_partial_error(uint64_t return_value) {
    return ((return_value >> 32) & 0xffu) == 0 && (return_value & 0xffffu) == 19;
}

s7commplus_status s7cp_parse_write_reply(const uint8_t *payload, size_t size, size_t count, uint64_t *errors,
                                         uint64_t *return_value, int *refused) {
    *refused = 0;
    s7cp_reader reader = s7cp_reader_make(payload, size);
    size_t error_count = 0;
    for (size_t index = 0; index < count; index++) errors[index] = 0;
    S7CP_TRY(s7cp_read_vlq_u64(&reader, return_value));
    s7commplus_status numbering = S7COMMPLUS_OK;
    for (;;) { /* the error list ends with item number 0 */
        uint32_t item;
        uint64_t error;
        S7CP_TRY(s7cp_read_vlq_u32(&reader, &item));
        if (item == 0) break;
        S7CP_TRY(s7cp_read_vlq_u64(&reader, &error));
        error_count++;
        if (item > count || errors[item - 1] != 0) {
            numbering = S7COMMPLUS_ERR_PROTOCOL;
            continue;
        }
        errors[item - 1] = error != 0 ? error : 1;
    }
    /* Per item when the request succeeded, or partly with errors listed; else refused as a
     * whole (s7commplus-lean WriteReply.perItem), decided before the item numbers are checked. */
    if (*return_value != 0 && !(is_partial_error(*return_value) && error_count > 0)) {
        *refused = 1;
        for (size_t index = 0; index < count; index++) errors[index] = *return_value;
        return S7COMMPLUS_ERR_PLC;
    }
    if (numbering != S7COMMPLUS_OK) return numbering;
    return error_count > 0 ? S7COMMPLUS_ERR_PLC : S7COMMPLUS_OK;
}

void s7cp_encode_get_var_substreamed(s7cp_buf *out, uint32_t object_id, uint32_t address) {
    s7cp_buf_u32(out, object_id);
    s7cp_buf_u8(out, 0x20); /* an address array of one element */
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, 1);
    s7cp_buf_vlq_u32(out, address);
    s7cp_encode_object_qualifier(out, S7CP_V2);
    s7cp_buf_u16(out, 1);
    s7cp_buf_u32(out, 0);
}

void s7cp_encode_set_variable(s7cp_buf *out, uint32_t object_id, uint32_t address, const uint8_t *value,
                              size_t value_size) {
    s7cp_buf_u32(out, object_id);
    s7cp_buf_vlq_u32(out, 1);
    s7cp_buf_vlq_u32(out, address);
    s7cp_buf_append(out, value, value_size);
    s7cp_encode_object_qualifier(out, S7CP_V2);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u32(out, 0);
}

void s7cp_encode_explore_request(s7cp_buf *out, uint32_t explore_id, const uint32_t *attributes, size_t count) {
    s7cp_buf_u32(out, explore_id);
    s7cp_buf_vlq_u32(out, 0); /* ExploreRequestId */
    s7cp_buf_u8(out, 1);      /* ExploreChildsRecursive */
    s7cp_buf_u8(out, 1);
    s7cp_buf_u8(out, 0); /* ExploreParents */
    s7cp_buf_u8(out, 0); /* filter objects */
    s7cp_buf_vlq_u32(out, (uint32_t)count);
    for (size_t index = 0; index < count; index++) s7cp_buf_vlq_u32(out, attributes[index]);
    s7cp_buf_u32(out, 0);
    s7cp_buf_u8(out, 0);
}

s7commplus_status s7cp_check_system_event(const uint8_t *payload, size_t size, int64_t *return_value) {
    *return_value = 0;
    if (size < 16) return S7COMMPLUS_ERR_PROTOCOL;
    if (size == 16) return S7COMMPLUS_OK;
    if (size < 20 || s7cp_get_u32(payload + 16) != S7COMMPLUS_DT_STRUCT) return S7COMMPLUS_OK;
    if (size < 24) return S7COMMPLUS_ERR_PROTOCOL;
    size_t offset = 24;
    while (offset + 4 <= size) {
        uint32_t member = s7cp_get_u32(payload + offset);
        offset += 4;
        if (member == 0) break;
        if (offset + 4 > size) return S7COMMPLUS_ERR_PROTOCOL;
        uint8_t flags = payload[offset + 1];
        uint8_t datatype = payload[offset + 3];
        offset += 4;
        if (flags != 0) return S7COMMPLUS_ERR_PROTOCOL;
        size_t width = s7commplus_datatype_width(datatype);
        if (width == 0 || offset + width > size) return S7COMMPLUS_ERR_PROTOCOL;
        if (member == 40305) {
            if (datatype != S7COMMPLUS_DT_LINT) return S7COMMPLUS_ERR_PROTOCOL;
            int64_t value = (int64_t)s7cp_get_u64(payload + offset);
            if (value < 0) {
                *return_value = value;
                return S7COMMPLUS_ERR_PROTOCOL;
            }
            return S7COMMPLUS_OK;
        }
        offset += width;
    }
    return S7COMMPLUS_ERR_PROTOCOL;
}

/* --- Subscriptions --- */

#define ID_CLASS_SUBSCRIPTION 1001u
#define ID_SUBSCRIPTION_MISSED_SENDINGS 1002u
#define ID_SUBSCRIPTION_SUBSYSTEM_ERROR 1003u
#define ID_SUBSCRIPTION_REFERENCE_TRIGGER_MODE 1005u
#define ID_SUBSCRIPTION_ROUTE_MODE 1040u
#define ID_SUBSCRIPTION_ACTIVE 1041u
#define ID_SUBSCRIPTION_REFERENCE_LIST 1048u
#define ID_SUBSCRIPTION_CYCLE_TIME 1049u
#define ID_SUBSCRIPTION_DELAY_TIME 1050u
#define ID_SUBSCRIPTION_DISABLED 1051u
#define ID_SUBSCRIPTION_COUNT 1052u
#define ID_SUBSCRIPTION_CREDIT_LIMIT 1053u
#define ID_SUBSCRIPTION_TICKS 1054u
#define ID_SUBSCRIPTION_FUNCTION_CLASS_ID 1082u
#define ID_ALARM_SUBSCRIPTION_REF_CLASS 2662u
#define ID_ALARM_SUBSCRIPTION_REF_ALARM_DOMAIN 2659u
#define ID_ALARM_SUBSCRIPTION_REF_ITS_ALARM_SUBSYSTEM 2660u
#define ID_ALARM_SUBSCRIPTION_REF_ALARM_DOMAIN_FILTER 7731u
#define ID_ALARM_SUBSCRIPTION_REF_SEND_TEXTS 8173u
#define ID_ALARM_SUBSCRIPTION_REF_TEXT_LANGUAGES 8181u
#define ID_ALARM_SUBSYSTEM_RID 8u
#define ID_ALARM_SUBSYSTEM_UPDATE_RELEVANT_DAI 2667u
#define ALARM_SUBSCRIPTION_RELATION_ID 0x7FFFC001u
#define ALARM_REFERENCE_RELATION_ID 0x51010001u

/* An attribute with a scalar: A3, its id, flags 0 and the datatype, then the value. */
static void put_attribute(s7cp_buf *out, uint32_t id, uint8_t datatype) {
    s7cp_buf_u8(out, 0xA3);
    s7cp_buf_vlq_u32(out, id);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, datatype);
}

static void put_wstring_attribute(s7cp_buf *out, uint32_t id, const char *text) {
    size_t length = strlen(text);
    put_attribute(out, id, S7COMMPLUS_DT_WSTRING);
    s7cp_buf_vlq_u32(out, (uint32_t)length);
    s7cp_buf_append(out, text, length);
}

/* The request set of a subscription CreateObject: the container, a UDINT 0 and a UInt32 0;
 * the IntegrityId follows it. */
static void put_request_set(s7cp_buf *out, uint32_t container) {
    s7cp_buf_u32(out, container);
    s7cp_buf_u8(out, 0x00);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_u32(out, 0);
}

static void put_object_start(s7cp_buf *out, uint32_t relation, uint32_t class_id) {
    s7cp_buf_u8(out, 0xA1);
    s7cp_buf_u32(out, relation);
    s7cp_buf_vlq_u32(out, class_id);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_vlq_u32(out, 0);
}

void s7cp_encode_subscription_request(s7cp_buf *out, uint32_t container, uint32_t relation, uint8_t change_counter,
                                      uint32_t cycle_ms, int credit_limit, const uint8_t *references,
                                      size_t references_size, size_t value_count, size_t item_count) {
    char name[32];
    snprintf(name, sizeof name, "Subscription_%lu", (unsigned long)relation);
    put_request_set(out, container);
    put_object_start(out, relation, ID_CLASS_SUBSCRIPTION);
    put_wstring_attribute(out, S7CP_ID_OBJECT_VARIABLE_TYPE_NAME, name);
    put_attribute(out, ID_SUBSCRIPTION_FUNCTION_CLASS_ID, S7COMMPLUS_DT_USINT);
    s7cp_buf_u8(out, 0);
    put_attribute(out, ID_SUBSCRIPTION_MISSED_SENDINGS, S7COMMPLUS_DT_UINT);
    s7cp_buf_u16(out, 0);
    put_attribute(out, ID_SUBSCRIPTION_SUBSYSTEM_ERROR, S7COMMPLUS_DT_LINT);
    s7cp_buf_vlq_i64(out, 0);
    put_attribute(out, ID_SUBSCRIPTION_ROUTE_MODE, S7COMMPLUS_DT_USINT);
    s7cp_buf_u8(out, 0x14);
    put_attribute(out, ID_SUBSCRIPTION_ACTIVE, S7COMMPLUS_DT_BOOL);
    s7cp_buf_u8(out, 1);
    s7cp_buf_u8(out, 0xA3);
    s7cp_buf_vlq_u32(out, ID_SUBSCRIPTION_REFERENCE_LIST);
    s7cp_buf_u8(out, 0x20);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, (uint32_t)value_count);
    s7cp_buf_vlq_u32(out, 0x80000000u | (uint32_t)change_counter << 16);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_vlq_u32(out, (uint32_t)item_count);
    s7cp_buf_append(out, references, references_size);
    put_attribute(out, ID_SUBSCRIPTION_CYCLE_TIME, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, cycle_ms);
    put_attribute(out, ID_SUBSCRIPTION_DISABLED, S7COMMPLUS_DT_USINT);
    s7cp_buf_u8(out, 0);
    put_attribute(out, ID_SUBSCRIPTION_COUNT, S7COMMPLUS_DT_USINT);
    s7cp_buf_u8(out, 0);
    put_attribute(out, ID_SUBSCRIPTION_CREDIT_LIMIT, S7COMMPLUS_DT_INT);
    s7cp_buf_u16(out, (uint16_t)(int16_t)credit_limit);
    put_attribute(out, ID_SUBSCRIPTION_TICKS, S7COMMPLUS_DT_UINT);
    s7cp_buf_u16(out, 0xFFFF);
    put_attribute(out, 1055, S7COMMPLUS_DT_USINT);
    s7cp_buf_u8(out, 0);
    s7cp_buf_u8(out, 0xA2);
    s7cp_buf_u32(out, 0);
}

void s7cp_encode_alarm_subscription_request(s7cp_buf *out, uint32_t container, int full, const uint32_t *language_ids,
                                            size_t language_count, const uint16_t *domains, size_t domain_count,
                                            int credit_limit) {
    put_request_set(out, container);
    put_object_start(out, ALARM_SUBSCRIPTION_RELATION_ID, ID_CLASS_SUBSCRIPTION);
    put_wstring_attribute(out, S7CP_ID_OBJECT_VARIABLE_TYPE_NAME, "Subscription_2147467265");
    put_attribute(out, ID_SUBSCRIPTION_FUNCTION_CLASS_ID, S7COMMPLUS_DT_USINT);
    s7cp_buf_u8(out, 2);
    put_attribute(out, ID_SUBSCRIPTION_MISSED_SENDINGS, S7COMMPLUS_DT_UINT);
    s7cp_buf_u16(out, 0);
    put_attribute(out, ID_SUBSCRIPTION_SUBSYSTEM_ERROR, S7COMMPLUS_DT_LINT);
    s7cp_buf_vlq_u32(out, 0);
    put_attribute(out, ID_SUBSCRIPTION_ROUTE_MODE, S7COMMPLUS_DT_USINT);
    s7cp_buf_u8(out, 2);
    put_attribute(out, ID_SUBSCRIPTION_ACTIVE, S7COMMPLUS_DT_BOOL);
    s7cp_buf_u8(out, 1);
    s7cp_buf_u8(out, 0xA3);
    s7cp_buf_vlq_u32(out, ID_SUBSCRIPTION_REFERENCE_LIST);
    s7cp_buf_u8(out, 0x20);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, 3);
    s7cp_buf_vlq_u32(out, 0x80010000u);
    s7cp_buf_vlq_u32(out, 0);
    s7cp_buf_vlq_u32(out, 0);
    put_attribute(out, ID_SUBSCRIPTION_CYCLE_TIME, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, 0);
    put_attribute(out, ID_SUBSCRIPTION_DELAY_TIME, S7COMMPLUS_DT_UDINT);
    s7cp_buf_vlq_u32(out, 0);
    put_attribute(out, ID_SUBSCRIPTION_DISABLED, S7COMMPLUS_DT_USINT);
    s7cp_buf_u8(out, 0);
    put_attribute(out, ID_SUBSCRIPTION_COUNT, S7COMMPLUS_DT_USINT);
    s7cp_buf_u8(out, 0);
    put_attribute(out, ID_SUBSCRIPTION_CREDIT_LIMIT, S7COMMPLUS_DT_INT);
    s7cp_buf_u16(out, (uint16_t)(int16_t)credit_limit);
    put_attribute(out, ID_SUBSCRIPTION_TICKS, S7COMMPLUS_DT_UINT);
    s7cp_buf_u16(out, 0xFFFF);
    put_object_start(out, ALARM_REFERENCE_RELATION_ID, ID_ALARM_SUBSCRIPTION_REF_CLASS);
    put_wstring_attribute(out, S7CP_ID_OBJECT_VARIABLE_TYPE_NAME, "S7pDriver_Alarming");
    put_attribute(out, ID_SUBSCRIPTION_REFERENCE_TRIGGER_MODE, S7COMMPLUS_DT_USINT);
    s7cp_buf_u8(out, 3);
    s7cp_buf_u8(out, 0xA3);
    s7cp_buf_vlq_u32(out, ID_ALARM_SUBSCRIPTION_REF_ALARM_DOMAIN);
    s7cp_buf_u8(out, 0x10);
    s7cp_buf_u8(out, S7COMMPLUS_DT_UINT);
    s7cp_buf_vlq_u32(out, 10);
    for (int zero = 0; zero < 10; zero++) s7cp_buf_u16(out, 0);
    if (full) {
        s7cp_buf_u8(out, 0xA3);
        s7cp_buf_vlq_u32(out, ID_ALARM_SUBSCRIPTION_REF_ALARM_DOMAIN_FILTER);
        s7cp_buf_u8(out, 0x20);
        s7cp_buf_u8(out, S7COMMPLUS_DT_UINT);
        if (domains == NULL) {
            s7cp_buf_vlq_u32(out, 1);
            s7cp_buf_u16(out, 0xFFFF);
        } else {
            s7cp_buf_vlq_u32(out, (uint32_t)domain_count);
            for (size_t index = 0; index < domain_count; index++) s7cp_buf_u16(out, domains[index]);
        }
        s7cp_buf_u8(out, 0xA3);
        s7cp_buf_vlq_u32(out, ID_ALARM_SUBSCRIPTION_REF_TEXT_LANGUAGES);
        s7cp_buf_u8(out, 0x20);
        s7cp_buf_u8(out, S7COMMPLUS_DT_UDINT);
        size_t languages = language_ids == NULL ? 0 : language_count;
        s7cp_buf_vlq_u32(out, (uint32_t)languages);
        for (size_t index = 0; index < languages; index++) s7cp_buf_vlq_u32(out, language_ids[index]);
        put_attribute(out, ID_ALARM_SUBSCRIPTION_REF_SEND_TEXTS, S7COMMPLUS_DT_BOOL);
        s7cp_buf_u8(out, 1);
    }
    s7cp_buf_u8(out, 0xA4);
    s7cp_buf_vlq_u32(out, ID_ALARM_SUBSCRIPTION_REF_ITS_ALARM_SUBSYSTEM);
    s7cp_buf_u32(out, ID_ALARM_SUBSYSTEM_RID);
    s7cp_buf_u8(out, 0xA2);
    s7cp_buf_u8(out, 0xA2);
    s7cp_buf_u32(out, 0);
}

void s7cp_encode_alarm_explore_request(s7cp_buf *out) {
    static const uint32_t attributes[] = {2670, 2671, 2672, 2673, 2677, 4079, 7813, 233, 7917, 2715};
    s7cp_buf_u32(out, ID_ALARM_SUBSYSTEM_RID);
    s7cp_buf_vlq_u32(out, ID_ALARM_SUBSYSTEM_UPDATE_RELEVANT_DAI);
    s7cp_buf_append(out, "\x01\x01\x00\x00", 4);
    s7cp_buf_vlq_u32(out, (uint32_t)(sizeof attributes / sizeof attributes[0]));
    for (size_t index = 0; index < sizeof attributes / sizeof attributes[0]; index++) {
        s7cp_buf_vlq_u32(out, attributes[index]);
    }
    s7cp_buf_u32(out, 0);
    s7cp_buf_u8(out, 0);
}

s7commplus_status s7cp_v3_envelope_size(const uint8_t *data, size_t size, size_t *envelope) {
    *envelope = 0;
    if (size == 0) return S7COMMPLUS_OK;
    if (size <= 1u + data[0]) return S7COMMPLUS_ERR_PROTOCOL;
    *envelope = 1u + data[0];
    return S7COMMPLUS_OK;
}

int s7cp_sort_incoming(const uint8_t *message, size_t size, uint16_t expected) {
    if (size < 10) return S7CP_INCOMING_REPLY; /* the reply check rejects it */
    if (message[0] == S7CP_OPCODE_NOTIFICATION) return S7CP_INCOMING_NOTIFICATION;
    if (message[0] != S7CP_OPCODE_RESPONSE && message[0] != S7CP_OPCODE_RESPONSE2) return S7CP_INCOMING_UNEXPECTED;
    uint16_t distance = (uint16_t)(expected - s7cp_get_u16(message + 7));
    return distance != 0 && distance < 0x8000u ? S7CP_INCOMING_STALE : S7CP_INCOMING_REPLY;
}

s7commplus_status s7cp_decode_reference_list(const uint8_t *data, size_t size, uint8_t *counter, uint32_t **values,
                                             s7cp_reference_item **items, size_t *item_count, size_t *consumed) {
    *values = NULL;
    *items = NULL;
    *item_count = 0;
    *consumed = 0;
    s7cp_reader reader = s7cp_reader_make(data, size);
    uint8_t flags, datatype;
    uint32_t count;
    S7CP_TRY(s7cp_read_u8(&reader, &flags));
    S7CP_TRY(s7cp_read_u8(&reader, &datatype));
    if (flags != 0x20 || datatype != S7COMMPLUS_DT_UDINT) return S7COMMPLUS_ERR_PROTOCOL;
    S7CP_TRY(s7cp_read_vlq_u32(&reader, &count));
    if (count < 3 || count > size) return S7COMMPLUS_ERR_PROTOCOL; /* each value takes a byte */
    uint32_t *list = malloc(count * sizeof *list);
    if (list == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    for (uint32_t index = 0; index < count; index++) {
        s7commplus_status status = s7cp_read_vlq_u32(&reader, &list[index]);
        if (status != S7COMMPLUS_OK) {
            free(list);
            return status;
        }
    }
    if ((list[0] & 0xffffu) != 0 || list[0] >> 24 != 0x80u || list[1] != 0 || list[2] > count) {
        free(list);
        return S7COMMPLUS_ERR_PROTOCOL;
    }
    size_t n = list[2];
    s7cp_reference_item *out = n ? calloc(n, sizeof *out) : NULL;
    if (n && out == NULL) {
        free(list);
        return S7COMMPLUS_ERR_NO_MEMORY;
    }
    size_t at = 3;
    for (size_t index = 0; index < n; index++) {
        size_t left = count - at;
        if (left < 6) goto malformed;
        uint32_t header = list[at];
        size_t ids = header & 0xffffu;
        if (header >> 16 != 0x8004u || ids < 2 || list[at + 2] != 0 || ids - 1 > left - 6) goto malformed;
        out[index].reference = list[at + 1];
        out[index].area = list[at + 3];
        out[index].crc = list[at + 4];
        out[index].sub_area = list[at + 5];
        out[index].lids = list + at + 6;
        out[index].lid_count = ids - 1;
        at += 6 + ids - 1;
    }
    if (at != count) goto malformed;
    *counter = (uint8_t)(list[0] >> 16);
    *values = list;
    *items = out;
    *item_count = n;
    *consumed = reader.offset;
    return S7COMMPLUS_OK;
malformed:
    free(list);
    free(out);
    return S7COMMPLUS_ERR_PROTOCOL;
}
