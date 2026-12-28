/* Internal: S7CommPlus frames, requests and replies, without I/O.
 *
 * The layouts follow the Python reference (gijzelaerr/s7commplus-python: _session_core.py,
 * _handshake.py, client.py, codec.py), which cites thomas-v2/S7CommPlusDriver and the
 * Wireshark dissector for them, and s7commplus-lean where it models the same bytes. */
#ifndef S7COMMPLUS_CODEC_H
#define S7COMMPLUS_CODEC_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"
#include "s7commplus/pvalue.h"
#include "s7commplus/vlq.h"
#include "s7commplus/status.h"

#define S7CP_PROTOCOL_ID 0x72u
#define S7CP_V1 0x01u
#define S7CP_V2 0x02u
#define S7CP_V3 0x03u
#define S7CP_SYSTEM_EVENT 0xfeu

#define S7CP_OPCODE_REQUEST 0x31u
#define S7CP_OPCODE_RESPONSE 0x32u
#define S7CP_OPCODE_NOTIFICATION 0x33u
#define S7CP_OPCODE_RESPONSE2 0x02u

#define S7CP_FN_ERROR 0x04b1u
#define S7CP_FN_EXPLORE 0x04bbu
#define S7CP_FN_CREATE_OBJECT 0x04cau
#define S7CP_FN_DELETE_OBJECT 0x04d4u
#define S7CP_FN_SET_VARIABLE 0x04f2u
#define S7CP_FN_GET_VARIABLE 0x04fcu
#define S7CP_FN_GET_LINK 0x0524u
#define S7CP_FN_SET_MULTI_VARIABLES 0x0542u
#define S7CP_FN_GET_MULTI_VARIABLES 0x054cu
#define S7CP_FN_SET_VAR_SUBSTREAMED 0x057cu
#define S7CP_FN_GET_VAR_SUBSTREAMED 0x0586u
#define S7CP_FN_GET_VARIABLES_ADDRESS 0x0590u
#define S7CP_FN_INIT_SSL 0x05b3u

#define S7CP_ELEMENT_START_OF_OBJECT 0xa1u
#define S7CP_ELEMENT_TERMINATING_OBJECT 0xa2u
#define S7CP_ELEMENT_ATTRIBUTE 0xa3u

#define S7CP_ID_GET_NEW_RID_ON_SERVER 211u
#define S7CP_ID_OBJECT_VARIABLE_TYPE_NAME 233u
#define S7CP_ID_TYPE_MODIFICATION_TIME 529u /* VARIABLE_TYPE_STRUCT_MODIFICATION_TIME */
#define S7CP_ID_CLASS_SUBSCRIPTIONS 255u
#define S7CP_ID_OBJECT_SERVER_SESSION_CONTAINER 285u
#define S7CP_ID_CLASS_SERVER_SESSION 287u
#define S7CP_ID_OBJECT_NULL_SERVER_SESSION 288u
#define S7CP_ID_SERVER_SESSION_CLIENT_RID 300u
#define S7CP_ID_SERVER_SESSION_REQUEST 303u
#define S7CP_ID_SERVER_SESSION_ROLE 299u /* s7commplus protocol.py SERVER_SESSION_ROLE */
#define S7CP_ID_SERVER_SESSION_ROLES 305u
#define S7CP_ID_SERVER_SESSION_VERSION 306u
#define S7CP_ID_PAOM_STRING 319u
#define S7CP_ID_SERVER_SESSION_RESPONSE 304u
#define S7CP_ID_EFFECTIVE_PROTECTION_LEVEL 1842u
#define S7CP_ID_LEGITIMATE 1846u
#define S7CP_ID_OBJECT_QUALIFIER 1256u
#define S7CP_ID_PARENT_RID 1257u
#define S7CP_ID_COMPOSITION_AID 1258u
#define S7CP_ID_KEY_QUALIFIER 1259u
#define S7CP_ID_DB_VALUE_ACTUAL 2550u
#define S7CP_ID_CONTROLLER_AREA_VALUE_ACTUAL 3736u
#define S7CP_ID_LID_CLASSIC_BLOB 3u
#define S7CP_ID_DB_ACCESS_AREA_BASE 0x8a0e0000u
#define S7CP_ID_PLC_PROGRAM_RID 3u

/* The 14-byte request header. */
void s7cp_encode_request_header(s7cp_buf *out, uint16_t function, uint16_t sequence, uint32_t session,
                                uint8_t transport_flags);
/* A complete frame: header, data and trailer. */
void s7cp_encode_frame(s7cp_buf *out, uint8_t version, const uint8_t *data, size_t size);

/* Whether requests of this function take the read IntegrityId counter. */
int s7cp_is_read_function(uint16_t function);
/* The transport flags the reference sends with a function on a session without a SessionKey. */
uint8_t s7cp_transport_flags(uint16_t function);

/* Request data (no frame) of InitSSL, CreateObject, the session setup and DeleteObject. */
void s7cp_encode_init_ssl(s7cp_buf *out, uint16_t sequence);
/* session_role is ServerSession.Role (299); 0 sends none. */
void s7cp_encode_create_object(s7cp_buf *out, uint16_t sequence, uint32_t session_role);
void s7cp_encode_session_setup(s7cp_buf *out, uint32_t session, uint16_t sequence, const uint8_t *session_version,
                               size_t session_version_size, uint8_t protocol_version);
void s7cp_encode_delete_session(s7cp_buf *out, uint32_t session, uint16_t sequence);

typedef struct s7cp_create_object_reply {
    uint64_t return_value;
    uint32_t session_id;
    uint32_t subscription_container_id;
    const uint8_t *session_version; /* the raw typed ServerSessionVersion, into the input */
    size_t session_version_size;
    char public_key_fingerprint[20]; /* "FF:HHHHHHHHHHHHHHHH", "FF" (the family only), or empty */
    const uint8_t *challenge;
    size_t challenge_size;
    int has_role;
    uint32_t role;
    int has_roles;
    uint32_t roles;
} s7cp_create_object_reply;

/* Parse a CreateObject reply after its 10-byte header. */
s7commplus_status s7cp_parse_create_object_reply(const uint8_t *body, size_t size, s7cp_create_object_reply *reply);

void s7cp_encode_object_qualifier(s7cp_buf *out, uint8_t protocol_version);
/* A raw ServerSessionVersion with the device string (319) emptied, as the setup echoes it. */
void s7cp_append_session_version_without_device(s7cp_buf *out, const uint8_t *raw, size_t size);
/* An ItemAddress; returns its field count. */
uint32_t s7cp_encode_item_address(s7cp_buf *out, uint32_t area, uint32_t sub_area, const uint32_t *lids,
                                  size_t lid_count, uint32_t symbol_crc);

/* One address of a GetMultiVariables or SetMultiVariables request. */
typedef struct s7cp_address {
    uint32_t area;
    uint32_t sub_area;
    uint32_t lids[16];
    size_t lid_count;
    uint32_t symbol_crc;
} s7cp_address;

void s7cp_encode_read_request(s7cp_buf *out, const s7cp_address *addresses, size_t count, uint8_t protocol_version);
/* The values are encoded PValues, back to back in `values` at `value_offsets`. */
void s7cp_encode_write_request(s7cp_buf *out, const s7cp_address *addresses, const uint8_t *const *values,
                               const size_t *value_sizes, size_t count, uint8_t protocol_version);
void s7cp_encode_blob_pvalue(s7cp_buf *out, const uint8_t *data, size_t size);

/* Per item of a GetMultiVariables reply: its value bytes, or its error. */
typedef struct s7cp_read_result {
    int has_value;
    int is_null;    /* the value is a NULL scalar */
    uint64_t error; /* non-zero: the PLC refused the item */
    s7cp_buf value;
} s7cp_read_result;

/* Parse a GetMultiVariables reply payload for `count` items. A reply refused as a whole
 * gives every item the return value as its error. */
s7commplus_status s7cp_parse_read_reply(const uint8_t *payload, size_t size, size_t count, s7cp_read_result *results,
                                        uint64_t *return_value, int *refused);
/* Parse a SetMultiVariables reply: errors[i] is the PLC error of item i + 1, 0 when written. */
s7commplus_status s7cp_parse_write_reply(const uint8_t *payload, size_t size, size_t count, uint64_t *errors,
                                         uint64_t *return_value, int *refused);

/* GetVarSubStreamed of one attribute of `object_id` (the session): the challenge (303)
 * or the effective protection level (1842). The IntegrityId goes before the last 4 bytes. */
void s7cp_encode_get_var_substreamed(s7cp_buf *out, uint32_t object_id, uint32_t address);
/* SetVariable of one attribute to an encoded PValue. The IntegrityId goes before the last 4 bytes. */
void s7cp_encode_set_variable(s7cp_buf *out, uint32_t object_id, uint32_t address, const uint8_t *value,
                              size_t value_size);

/* The PValue that writes a named tag's raw bytes, in the form its software datatype goes out
 * in (s7commplus catalog.py _WRITE_FORMS and _WIRE_TYPES). */
s7commplus_status s7cp_tag_write_pvalue(uint32_t softdatatype, const uint8_t *raw, size_t size, s7cp_buf *out);
void s7cp_encode_explore_request(s7cp_buf *out, uint32_t explore_id, const uint32_t *attributes, size_t count);

/* The return value of a fatal SystemEvent, as S7COMMPLUS_ERR_PROTOCOL with *return_value
 * set; OK for an event to skip. */
s7commplus_status s7cp_check_system_event(const uint8_t *payload, size_t size, int64_t *return_value);

/* Read a whole PValue (scalar, array, sparse array or struct) to the bytes
 * decode_pvalue_to_bytes returns, appending them to `out`. */
s7commplus_status s7cp_value_to_bytes(s7cp_reader *reader, s7cp_buf *out, unsigned depth);
s7commplus_status s7cp_skip_value(s7cp_reader *reader);
s7commplus_status s7cp_read_scalar_body(s7cp_reader *reader, uint8_t datatype, s7commplus_pvalue *value);
s7commplus_status s7cp_read_blob_body(s7cp_reader *reader, s7commplus_pvalue *value);

/* A data subscription CreateObject (subscription.build_subscription_request) around a
 * reference list body: `references` holds `value_count - 3` encoded values for
 * `item_count` items. The IntegrityId goes after the first 11 bytes. */
void s7cp_encode_subscription_request(s7cp_buf *out, uint32_t container, uint32_t relation, uint8_t change_counter,
                                      uint32_t cycle_ms, int credit_limit, const uint8_t *references,
                                      size_t references_size, size_t value_count, size_t item_count);
/* An alarm subscription CreateObject (alarm.build_alarm_subscription_request); `full` adds
 * the domain filter and the text attributes. */
void s7cp_encode_alarm_subscription_request(s7cp_buf *out, uint32_t container, int full, const uint32_t *language_ids,
                                            size_t language_count, const uint16_t *domains, size_t domain_count,
                                            int credit_limit);
/* The EXPLORE of the alarm subsystem's active alarms (alarm.build_alarm_explore_request). */
void s7cp_encode_alarm_explore_request(s7cp_buf *out);

/* The size of a V3 frame's integrity envelope (its digest length byte and digest), which
 * the data of an unkeyed V3 message follows; none for empty data. */
s7commplus_status s7cp_v3_envelope_size(const uint8_t *data, size_t size, size_t *envelope);

/* What a reply wait does with a message (from its opcode) while it waits for the reply
 * with sequence number `expected` (_session_core._sort_incoming). */
#define S7CP_INCOMING_REPLY 0
#define S7CP_INCOMING_STALE 1
#define S7CP_INCOMING_NOTIFICATION 2
#define S7CP_INCOMING_UNEXPECTED (-1)
int s7cp_sort_incoming(const uint8_t *message, size_t size, uint16_t expected);

/* One whole message read from `data` alone, as a reply wait reassembles it: SystemEvents
 * skipped, fragments joined, the V3 envelope kept; leftover bytes fail (client.c). */
s7commplus_status s7cp_reassemble_message(const uint8_t *data, size_t size, uint8_t *version, s7cp_buf *message);

/* One item of a subscription's reference list. */
typedef struct {
    uint32_t reference;
    uint32_t area;
    uint32_t crc;
    uint32_t sub_area;
    const uint32_t *lids; /* into the values s7cp_decode_reference_list returns */
    size_t lid_count;
} s7cp_reference_item;

/* A subscription's reference list attribute value (a UDInt array), as
 * s7commplus_client_create_subscription writes it. `values` and `items` are allocated;
 * free both. `consumed` is the bytes the array took. */
s7commplus_status s7cp_decode_reference_list(const uint8_t *data, size_t size, uint8_t *counter, uint32_t **values,
                                             s7cp_reference_item **items, size_t *item_count, size_t *consumed);

#endif
