/* Byte-exact checks of the request encoders against the Python reference's bytes
 * (gijzelaerr/s7commplus-python at 417562b: _session_core._encode_create_object,
 * client._build_read_payload, _build_write_payload, _build_explore_request,
 * _handshake._build_session_setup_frame, vlq.encode_*), and of the reply parsers against
 * malformed and truncated input. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "codec.h"
#include "s7commplus/pvalue.h"
#include "s7commplus/vlq.h"

static int failures = 0;

#define CHECK(condition)                                                     \
    do {                                                                     \
        if (!(condition)) {                                                  \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            failures++;                                                      \
        }                                                                    \
    } while (0)

static size_t from_hex(const char *hex, uint8_t *out) {
    size_t size = strlen(hex) / 2;
    for (size_t index = 0; index < size; index++) {
        unsigned value;
        sscanf(hex + 2 * index, "%2x", &value);
        out[index] = (uint8_t)value;
    }
    return size;
}

static void check_bytes(const char *name, const s7cp_buf *buf, const char *hex) {
    uint8_t expected[1024];
    size_t size = from_hex(hex, expected);
    if (buf->failed || buf->size != size || memcmp(buf->data, expected, size) != 0) {
        fprintf(stderr, "%s: got ", name);
        for (size_t index = 0; index < buf->size; index++) fprintf(stderr, "%02x", buf->data[index]);
        fprintf(stderr, "\n%s: expected %s\n", name, hex);
        failures++;
    }
}

static void test_vlq_encoders(void) {
    static const struct {
        uint64_t value;
        const char *hex;
    } unsigned_cases[] = {{0, "00"},
                          {1, "01"},
                          {127, "7f"},
                          {128, "8100"},
                          {16383, "ff7f"},
                          {16384, "818000"},
                          {4294967295u, "8fffffff7f"},
                          {72057594037927935u, "ffffffffffffff7f"},
                          {72057594037927936u, "80c080808080808000"},
                          {18446744073709551615u, "ffffffffffffffffff"}};
    static const struct {
        int64_t value;
        const char *hex;
    } signed_cases[] = {{0, "00"},
                        {-1, "7f"},
                        {63, "3f"},
                        {64, "8040"},
                        {-64, "40"},
                        {-65, "ff3f"},
                        {8191, "bf7f"},
                        {-8192, "c000"},
                        {2147483647, "87ffffff7f"},
                        {-2147483647 - 1, "f880808000"},
                        {36028797018963967, "bfffffffffffff7f"},
                        {-36028797018963968, "c080808080808000"},
                        {36028797018963968, "80a080808080808000"},
                        {-36028797018963969, "ffdfffffffffffffff"},
                        {9223372036854775807, "bfffffffffffffffff"},
                        {-9223372036854775807 - 1, "c08080808080808000"}};
    for (size_t index = 0; index < sizeof unsigned_cases / sizeof *unsigned_cases; index++) {
        s7cp_buf buf;
        s7cp_buf_init(&buf);
        s7cp_buf_vlq_u64(&buf, unsigned_cases[index].value);
        check_bytes("vlq u64", &buf, unsigned_cases[index].hex);
        uint64_t decoded;
        size_t consumed;
        CHECK(s7commplus_vlq_decode_u64(buf.data, buf.size, &decoded, &consumed) == S7COMMPLUS_OK &&
              decoded == unsigned_cases[index].value && consumed == buf.size);
        s7cp_buf_free(&buf);
    }
    for (size_t index = 0; index < sizeof signed_cases / sizeof *signed_cases; index++) {
        s7cp_buf buf;
        s7cp_buf_init(&buf);
        s7cp_buf_vlq_i64(&buf, signed_cases[index].value);
        check_bytes("vlq i64", &buf, signed_cases[index].hex);
        int64_t decoded;
        size_t consumed;
        CHECK(s7commplus_vlq_decode_i64(buf.data, buf.size, &decoded, &consumed) == S7COMMPLUS_OK &&
              decoded == signed_cases[index].value && consumed == buf.size);
        s7cp_buf_free(&buf);
    }
}

static void test_requests(void) {
    s7cp_buf data, frame;
    s7cp_buf_init(&data);
    s7cp_buf_init(&frame);
    s7cp_encode_create_object(&data, 1, 0);
    s7cp_encode_frame(&frame, S7CP_V1, data.data, data.size);
    check_bytes("CreateObject without a role", &frame,
                "720100aa31000004ca0000000100000120360000011d00040000000000a1000000d3821f0000a3816900150a7337636f6d6d706c"
                "7573a38221001513313a3a3a362e303a3a7337636f6d6d706c7573a3822800150a7337636f6d6d706c7573a38229001500a382"
                "2a00150a7337636f6d6d706c7573a3822c001280c3c901a3822d001500a1000000d3817f0000a3816900151553"
                "7562736372697074696f6e436f6e7461696e6572a2a20000000072010000");
    s7cp_buf_clear(&data);
    s7cp_buf_clear(&frame);
    s7cp_encode_create_object(&data, 1, 1);
    s7cp_encode_frame(&frame, S7CP_V1, data.data, data.size);
    check_bytes("CreateObject", &frame,
                "720100b031000004ca0000000100000120360000011d00040000000000a1000000d3821f0000a3816900150a7337636f6d6d706c"
                "7573a38221001513313a3a3a362e303a3a7337636f6d6d706c7573a3822800150a7337636f6d6d706c7573a38229001500a382"
                "2a00150a7337636f6d6d706c7573a3822b000401a3822c001280c3c901a3822d001500a1000000d3817f0000a3816900151553"
                "7562736372697074696f6e436f6e7461696e6572a2a20000000072010000");

    /* The session setup replaces the device string (element 319) with an empty WSTRING. */
    uint8_t session_version[64];
    size_t session_version_size = from_hex("00170000013a823b0004a1823f001503616263" "00", session_version);
    s7cp_buf_clear(&data);
    s7cp_buf_clear(&frame);
    s7cp_encode_session_setup(&data, 0x70000001u, 2, session_version, session_version_size, S7CP_V1);
    s7cp_encode_frame(&frame, S7CP_V2, data.data, data.size);
    check_bytes("session setup", &frame,
                "72020046310000054200000002700000013470000001010182320100170000013a823b0004a1823f0015000000000004e88969"
                "001200000000896a001300896b0004000000000000000072020000");

    s7cp_address addresses[2];
    memset(addresses, 0, sizeof addresses);
    uint32_t lids1[3] = {3, 0, 8}, lids2[3] = {3, 10, 4};
    addresses[0].area = 0x8a0e0001u;
    addresses[0].sub_area = 2550;
    memcpy(addresses[0].lids, lids1, sizeof lids1);
    addresses[0].lid_count = 3;
    addresses[1] = addresses[0];
    addresses[1].area = 0x8a0e0002u;
    memcpy(addresses[1].lids, lids2, sizeof lids2);
    s7cp_buf_clear(&data);
    s7cp_encode_read_request(&data, addresses, 1, S7CP_V1);
    check_bytes("read V1", &data,
                "0000000001070088d0b88001049376030008000004e88969001200000000896a001300896b00040000000000000000");
    s7cp_buf_clear(&data);
    s7cp_encode_read_request(&data, addresses, 2, S7CP_V2);
    check_bytes("read V2", &data,
                "00000000020e0088d0b880010493760300080088d0b88002049376030a04000004e88969001200000000896a001300896b0004"
                "000000000000");

    static const uint8_t dead[2] = {0xde, 0xad};
    s7cp_buf value;
    s7cp_buf_init(&value);
    s7cp_encode_blob_pvalue(&value, dead, 2);
    const uint8_t *values[1] = {value.data};
    size_t sizes[1] = {value.size};
    addresses[1].lids[2] = 2;
    s7cp_buf_clear(&data);
    s7cp_encode_write_request(&data, &addresses[1], values, sizes, 1, S7CP_V2);
    check_bytes("write V2", &data,
                "0000000001070088d0b88002049376030a020100140002dead00000004e88969001200000000896a001300896b000400000000"
                "0000");

    uint32_t attributes[2] = {233, 2521};
    s7cp_buf_clear(&data);
    s7cp_encode_explore_request(&data, 3, attributes, 2);
    check_bytes("explore", &data, "00000003000101000002816993590000000000");

    s7cp_buf_free(&value);
    s7cp_buf_free(&data);
    s7cp_buf_free(&frame);
}

static void test_read_reply(void) {
    uint8_t payload[256];
    s7cp_read_result results[2];
    uint64_t return_value;
    int refused;
    for (int index = 0; index < 2; index++) s7cp_buf_init(&results[index].value);

    /* Return value 0, item 1: BLOB 0102, item 2: BLOB aabbcc, no errors. */
    size_t size = from_hex("00010014000201020200140003aabbcc0000", payload);
    CHECK(s7cp_parse_read_reply(payload, size, 2, results, &return_value, &refused) == S7COMMPLUS_OK);
    CHECK(results[0].has_value && results[0].value.size == 2 && results[0].value.data[1] == 0x02);
    CHECK(results[1].has_value && results[1].value.size == 3 && results[1].value.data[2] == 0xcc);

    /* Item 2 failed; the first is still read. */
    size = from_hex("0001001400020102000281050000", payload);
    CHECK(s7cp_parse_read_reply(payload, size, 2, results, &return_value, &refused) == S7COMMPLUS_ERR_PLC);
    CHECK(results[0].has_value && results[1].error == 0x85);

    /* Every truncation of a valid reply is refused or leaves items unanswered, never read past. */
    size = from_hex("00010014000201020200140003aabbcc0000", payload);
    for (size_t cut = 0; cut < size - 2; cut++) {
        uint8_t *copy = malloc(cut ? cut : 1);
        memcpy(copy, payload, cut);
        s7commplus_status status = s7cp_parse_read_reply(copy, cut, 2, results, &return_value, &refused);
        CHECK(status != S7COMMPLUS_OK);
        free(copy);
    }

    /* An item number out of range, or one item twice, is a protocol error. */
    size = from_hex("000300140001010000", payload);
    CHECK(s7cp_parse_read_reply(payload, size, 2, results, &return_value, &refused) == S7COMMPLUS_ERR_PROTOCOL);
    size = from_hex("00010014000101010014000102020014000103" "00" "00", payload);
    CHECK(s7cp_parse_read_reply(payload, size, 2, results, &return_value, &refused) == S7COMMPLUS_ERR_PROTOCOL);

    /* A refusal as a whole gives every item the return value. */
    size = from_hex("8180808080808080800000", payload);
    CHECK(s7cp_parse_read_reply(payload, size, 2, results, &return_value, &refused) == S7COMMPLUS_ERR_PLC);
    CHECK(results[0].error == return_value && results[1].error == return_value && return_value != 0 && refused);

    /* A refusal is decided before the item numbers are (s7commplus-lean ReadReply.refused). */
    size = from_hex("81000300140001010000", payload);
    CHECK(s7cp_parse_read_reply(payload, size, 2, results, &return_value, &refused) == S7COMMPLUS_ERR_PLC && refused);

    for (int index = 0; index < 2; index++) s7cp_buf_free(&results[index].value);
}

static void test_write_reply(void) {
    uint8_t payload[64];
    uint64_t errors[2], return_value;
    int refused;
    size_t size = from_hex("0000", payload);
    CHECK(s7cp_parse_write_reply(payload, size, 2, errors, &return_value, &refused) == S7COMMPLUS_OK);
    CHECK(errors[0] == 0 && errors[1] == 0);
    size = from_hex("00028104" "00", payload);
    CHECK(s7cp_parse_write_reply(payload, size, 2, errors, &return_value, &refused) == S7COMMPLUS_ERR_PLC);
    CHECK(errors[0] == 0 && errors[1] == 0x84);
    size = from_hex("0003810400", payload);
    CHECK(s7cp_parse_write_reply(payload, size, 2, errors, &return_value, &refused) == S7COMMPLUS_ERR_PROTOCOL);
    CHECK(s7cp_parse_write_reply(payload, 0, 2, errors, &return_value, &refused) == S7COMMPLUS_ERR_TRUNCATED);
}

static void test_create_object_reply(void) {
    uint8_t body[256];
    s7cp_create_object_reply reply;
    /* Return value 0, two object ids, then an object with the ServerSessionVersion (a UDINT),
     * a fingerprint and a 4-byte challenge. */
    size_t size = from_hex("000287808080018780808002"
                           "a1000000d3821f0000"
                           "a38232000401"
                           "a38169001513" "30313a31413733303831463039364234324244"
                           "a3822f00040a" /* not an array: skipped */
                           "a3822f1002" "04" "0a0b0c0d"
                           "a2",
                           body);
    CHECK(s7cp_parse_create_object_reply(body, size, &reply) == S7COMMPLUS_OK);
    CHECK(reply.session_id == 0x70000001u && reply.subscription_container_id == 0x70000002u);
    CHECK(reply.session_version != NULL && reply.session_version_size == 3);
    CHECK(strcmp(reply.public_key_fingerprint, "01:1A73081F096B42BD") == 0);
    CHECK(reply.challenge != NULL && reply.challenge_size == 4 && reply.challenge[3] == 0x0d);
    CHECK(!reply.has_role && !reply.has_roles);
    /* ServerSession.Role (299) and Roles (305) as UDInts; 304 (SessionResponse) is no role. */
    size = from_hex("000287808080018780808002"
                    "a1000000d3821f0000"
                    "a38230000407"
                    "a3822b00048280808001"
                    "a38231000402"
                    "a2",
                    body);
    CHECK(s7cp_parse_create_object_reply(body, size, &reply) == S7COMMPLUS_OK);
    CHECK(reply.has_role && reply.role == 0x20000001u && reply.has_roles && reply.roles == 2);
    /* The objects must form a tree: a truncated attribute is refused (s7commplus-lean). */
    size = from_hex("000287808080018780808002" "a1000000d3821f0000" "a382320015", body);
    CHECK(s7cp_parse_create_object_reply(body, size, &reply) != S7COMMPLUS_OK);
    /* No object ids: the PLC created no session. */
    size = from_hex("00" "00", body);
    CHECK(s7cp_parse_create_object_reply(body, size, &reply) == S7COMMPLUS_ERR_PLC);
    /* Every truncation is handled without reading past the end. */
    size = from_hex("00028780808001878080800200a1000000d3821f0000a38232000401a2", body);
    for (size_t cut = 0; cut <= size; cut++) {
        uint8_t *copy = malloc(cut ? cut : 1);
        memcpy(copy, body, cut);
        (void)s7cp_parse_create_object_reply(copy, cut, &reply);
        free(copy);
    }
}

static void test_system_event(void) {
    uint8_t payload[64];
    int64_t return_value;
    size_t size = from_hex("00000000000000000000000000000000", payload);
    CHECK(s7cp_check_system_event(payload, size, &return_value) == S7COMMPLUS_OK);
    CHECK(s7cp_check_system_event(payload, 15, &return_value) == S7COMMPLUS_ERR_PROTOCOL);
    /* A Struct with ReturnValue (40305) as a negative LINT is fatal. */
    size = from_hex("00000000000000000000000000000000" "00000017" "00000000" "00009d71" "00000009"
                    "fffffffffffffffe",
                    payload);
    CHECK(s7cp_check_system_event(payload, size, &return_value) == S7COMMPLUS_ERR_PROTOCOL && return_value == -2);
}

static void test_values(void) {
    uint8_t data[64];
    s7cp_buf out;
    s7cp_buf_init(&out);
    /* A fixed array of three UINTs, a DINT VLQ, a struct of two members, a sparse WSTRING array. */
    size_t size = from_hex("1003030001000200030008ff3f"
                           "001700000100" "8101" "000201" "8102" "00030004" "00"
                           "4015" "01026869" "0201" "41" "00",
                           data);
    s7cp_reader reader = s7cp_reader_make(data, size);
    CHECK(s7cp_value_to_bytes(&reader, &out, 0) == S7COMMPLUS_OK && out.size == 6);
    s7cp_buf_clear(&out);
    CHECK(s7cp_value_to_bytes(&reader, &out, 0) == S7COMMPLUS_OK && out.size == 4 && out.data[3] == 0xbf);
    s7cp_buf_clear(&out);
    CHECK(s7cp_value_to_bytes(&reader, &out, 0) == S7COMMPLUS_OK && out.size == 3);
    s7cp_buf_clear(&out);
    CHECK(s7cp_value_to_bytes(&reader, &out, 0) == S7COMMPLUS_OK && out.size == 3 && out.data[2] == 0x41);
    CHECK(s7cp_reader_left(&reader) == 0);
    /* Truncated arrays are refused, and an array count cannot overflow the size. */
    size = from_hex("10038fffffff7f0001", data);
    reader = s7cp_reader_make(data, size);
    CHECK(s7cp_value_to_bytes(&reader, &out, 0) == S7COMMPLUS_ERR_TRUNCATED && reader.offset == 0);
    s7cp_buf_free(&out);

    uint8_t encoded[16];
    CHECK(s7commplus_pvalue_encode_number(S7COMMPLUS_DT_DINT, (uint64_t)(int64_t)-123456, encoded, sizeof encoded) == 5);
    CHECK(encoded[0] == 0x00 && encoded[1] == S7COMMPLUS_DT_DINT && encoded[2] == 0xf8);
    CHECK(s7commplus_pvalue_encode_number(S7COMMPLUS_DT_REAL, 0x3f800000u, encoded, sizeof encoded) == 6);
    CHECK(s7commplus_pvalue_encode_number(S7COMMPLUS_DT_BLOB, 0, encoded, sizeof encoded) == 0);
}

static void test_reassembly(void) {
    uint8_t data[64], version = 0;
    s7cp_buf message;
    /* A SystemEvent with its own trailer between two fragments (corpus reassemble-006). */
    size_t size = from_hex("72010002320072fe001000000000000004a8000000000000000072fe0000720100010572010000", data);
    CHECK(s7cp_reassemble_message(data, size, &version, &message) == S7COMMPLUS_OK && version == 1 && message.size == 3 &&
          memcmp(message.data, "\x32\x00\x05", 3) == 0);
    s7cp_buf_free(&message);
    /* Bytes after the message are not part of it. */
    size = from_hex("7201000132720100000000", data);
    CHECK(s7cp_reassemble_message(data, size, &version, &message) == S7COMMPLUS_ERR_PROTOCOL);
    s7cp_buf_free(&message);
    /* A short notification is a reply to the wait, which then rejects it as too short. */
    CHECK(s7cp_sort_incoming((const uint8_t *)"\x33\x00", 2, 1) == S7CP_INCOMING_REPLY);
    size = from_hex("32000000000000000100", data);
    CHECK(s7cp_sort_incoming(data, size, 2) == S7CP_INCOMING_STALE && s7cp_sort_incoming(data, size, 1) == S7CP_INCOMING_REPLY);
}

static void test_reference_list(void) {
    uint8_t data[64], counter = 0;
    uint32_t *values;
    s7cp_reference_item *items;
    size_t count, consumed;
    /* Counter 7, one item: reference 1, area 0x8a0e0001, CRC 0, sub-area 0x9f6, LID 2. */
    size_t size = from_hex("20040a88809c800000018880908002010088d0b8800100937602", data);
    CHECK(s7cp_decode_reference_list(data, size, &counter, &values, &items, &count, &consumed) == S7COMMPLUS_OK &&
          counter == 7 && count == 1 && consumed == size && items[0].reference == 1 && items[0].lid_count == 1 &&
          items[0].lids[0] == 2);
    free(values);
    free(items);
    data[1] = 0x07; /* not UDInt */
    CHECK(s7cp_decode_reference_list(data, size, &counter, &values, &items, &count, &consumed) == S7COMMPLUS_ERR_PROTOCOL);
}

/* A type-safe BLOB with flags 0 holds members up to the key 0, as in attribute 7921 of a PLC's
 * CPU object. */
static void test_blob_with_members(void) {
    uint8_t data[64];
    size_t size = from_hex("00148e380000000000000000008e39001400008e3a00140002aabb00", data), consumed = 0;
    s7commplus_pvalue value;
    CHECK(s7commplus_pvalue_decode(data, size, &value, &consumed) == S7COMMPLUS_OK && consumed == size);
    CHECK(value.blob_root == 1848 && value.data == data + 13 && value.size == size - 14);
    for (size_t part = 0; part < size; part++) {
        CHECK(s7commplus_pvalue_decode(data, part, &value, &consumed) != S7COMMPLUS_OK);
    }
}

int main(void) {
    test_blob_with_members();
    test_vlq_encoders();
    test_requests();
    test_read_reply();
    test_write_reply();
    test_create_object_reply();
    test_system_event();
    test_reassembly();
    test_reference_list();
    test_values();
    if (failures) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    puts("codec tests passed");
    return 0;
}
