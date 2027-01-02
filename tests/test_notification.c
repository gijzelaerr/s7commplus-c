/* Subscription and alarm request builders, the alarm view and the alarm text placeholders
 * against the Python reference (s7commplus subscription.py and alarm.py), and the
 * notification decoders against truncated and mutated input. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "codec.h"
#include "notification_internal.h"
#include "s7commplus/notification.h"

static int failures = 0;

#define CHECK(condition)                                                                  \
    do {                                                                                  \
        if (!(condition)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            failures++;                                                                   \
        }                                                                                 \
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

static int equals_hex(const s7cp_buf *buf, const char *hex) {
    static uint8_t expected[4096];
    size_t size = from_hex(hex, expected);
    if (buf->size != size || memcmp(buf->data, expected, size) != 0) {
        fprintf(stderr, "got      ");
        for (size_t i = 0; i < buf->size; i++) fprintf(stderr, "%02x", buf->data[i]);
        fprintf(stderr, "\nexpected %s\n", hex);
        return 0;
    }
    return 1;
}

/* build_subscription_request(0x70000002, [SubscriptionItem(0x8A0E0001, (2,), reference_id=7),
 * SubscriptionItem.from_access_sequence("8A0E0001.3.4.2"), SubscriptionItem(0x52, (0xA,),
 * symbol_crc=0x12345678)], cycle_ms=20, credit_limit=10, change_counter=1,
 * relation_id=0x7FFFC001); the IntegrityId goes after 11 bytes. */
static const char SUBSCRIPTION[] =
    "7000000200040000000000a17fffc00187690000a38169001517537562736372697074696f6e5f32313437343637323635a3883a00"
    "0200a3876a00030000a3876b000900a38810000214a38811000101a3881820041a888084800000038880908002070088d0b880010093"
    "76028880908004020088d0b8800100937603040288809080020300528191d1ac789d180aa38819000414a3881b000200a3881c000200"
    "a3881d0007000aa3881e0003ffffa3881f000200a200000000";
/* build_alarm_subscription_request(0x70000002, [1033, 1031], [1, 2], 10). */
static const char ALARM_FULL[] =
    "7000000200040000000000a17fffc00187690000a38169001517537562736372697074696f6e5f32313437343637323635a3883a00"
    "0202a3876a00030000a3876b000900a38810000202a38811000101a3881820040388808480000000a38819000400a3881a000400a388"
    "1b000200a3881c000200a3881d0007000aa3881e0003ffffa15101000194660000a381690015125337704472697665725f416c61726d"
    "696e67a3876d000203a3946310030a0000000000000000000000000000000000000000a3bc3320030200010002a3bf7520040288098807"
    "a3bf6d000101a4946400000008a2a200000000";
/* build_alarm_subscription_request(0x70000002, None, None, -1). */
static const char ALARM_DEFAULT[] =
    "7000000200040000000000a17fffc00187690000a38169001517537562736372697074696f6e5f32313437343637323635a3883a00"
    "0202a3876a00030000a3876b000900a38810000202a38811000101a3881820040388808480000000a38819000400a3881a000400a388"
    "1b000200a3881c000200a3881d0007ffffa3881e0003ffffa15101000194660000a381690015125337704472697665725f416c61726d"
    "696e67a3876d000203a3946310030a0000000000000000000000000000000000000000a3bc33200301ffffa3bf75200400a3bf6d000101"
    "a4946400000008a2a200000000";
/* build_alarm_subscription_request(0x70000002, None, None, 10, texts_and_domain_filter=False). */
static const char ALARM_1200[] =
    "7000000200040000000000a17fffc00187690000a38169001517537562736372697074696f6e5f32313437343637323635a3883a00"
    "0202a3876a00030000a3876b000900a38810000202a38811000101a3881820040388808480000000a38819000400a3881a000400a388"
    "1b000200a3881c000200a3881d0007000aa3881e0003ffffa15101000194660000a381690015125337704472697665725f416c61726d"
    "696e67a3876d000203a3946310030a0000000000000000000000000000000000000000a4946400000008a2a200000000";
/* build_alarm_explore_request(). */
static const char ALARM_EXPLORE[] = "00000008946b010100000a946e946f9470947194759f6fbd058169bd6d951b0000000000";

static void test_requests(void) {
    /* The reference list values after its header, as the client encodes them. */
    static const uint32_t values[] = {0x80040002u, 7, 0, 0x8a0e0001u, 0,           2550,       2,
                                      0x80040004u, 2, 0, 0x8a0e0001u, 0,           2550,       3,
                                      4,           2, 0x80040002u,   3, 0,         0x52u,      0x12345678u,
                                      3736,        0xa};
    s7cp_buf references, out;
    s7cp_buf_init(&references);
    s7cp_buf_init(&out);
    for (size_t i = 0; i < sizeof values / sizeof values[0]; i++) s7cp_buf_vlq_u32(&references, values[i]);
    s7cp_encode_subscription_request(&out, 0x70000002u, 0x7FFFC001u, 1, 20, 10, references.data, references.size,
                                     3 + sizeof values / sizeof values[0], 3);
    CHECK(equals_hex(&out, SUBSCRIPTION));
    static const uint32_t languages[] = {1033, 1031};
    static const uint16_t domains[] = {1, 2};
    s7cp_buf_clear(&out);
    s7cp_encode_alarm_subscription_request(&out, 0x70000002u, 1, languages, 2, domains, 2, 10);
    CHECK(equals_hex(&out, ALARM_FULL));
    s7cp_buf_clear(&out);
    s7cp_encode_alarm_subscription_request(&out, 0x70000002u, 1, NULL, 0, NULL, 0, -1);
    CHECK(equals_hex(&out, ALARM_DEFAULT));
    s7cp_buf_clear(&out);
    s7cp_encode_alarm_subscription_request(&out, 0x70000002u, 0, NULL, 0, NULL, 0, 10);
    CHECK(equals_hex(&out, ALARM_1200));
    s7cp_buf_clear(&out);
    s7cp_encode_alarm_explore_request(&out);
    CHECK(equals_hex(&out, ALARM_EXPLORE));
    s7cp_buf_free(&references);
    s7cp_buf_free(&out);
}

/* An alarm notification with the alarm object of s7commplus tests/test_s7_alarm.py (as
 * s7commplus-lean integration/fuzz.py has it), once with its texts and once without. */
static const char ALARMS[] =
    "3311223344000000000000050c010011223344000081a18a7e000194790000a3946e000d8a7e0001002a0000a3946f000203a3947000"
    "030100a39f6f000801a3bd6d000411a381690015064d6f746f7231a3bd0500140003686d69a39471001700000a719b13001000000000075b"
    "cd159b141014060109747970652d696e666f9080800500000000000000000302000401000100010090a8817e0000000000000000030bfe09"
    "3d46362b53322d473100a3951b4014a09c80010004496e666fa09c80020011416c61726d204031256440204035257340a0a480020005416c"
    "65727400a2a18a7e000194790000a3946e000d8a7e0001002a0000a3946f000203a3947000030100a39f6f000801a3bd6d000411a38169"
    "0015064d6f746f7231a3bd0500140003686d69a39471001700000a719b13001000000000075bcd159b141014060109747970652d696e666f"
    "9080800500000000000000000302000401000100010090a8817e0000000000000000030bfe093d46362b53322d473100a2";

static void check_alarm_common(const s7commplus_alarm *a) {
    CHECK(a->cpu_alarm_id == 9979413828597317632ull);
    CHECK(a->all_states_info == 3 && a->domain == 256 && a->message_type == 1 && a->sequence_counter == 17);
    CHECK(strcmp(a->name, "Motor1") == 0);
    CHECK(a->state == S7COMMPLUS_ALARM_COMING);
    CHECK(a->has_timestamp && a->timestamp == 123456789u);
    CHECK(!a->has_acknowledge_timestamp);
    CHECK(a->hmi_info_size == 3 && memcmp(a->hmi_info, "hmi", 3) == 0);
    CHECK(a->associated_value_count == 6);
    if (a->associated_value_count == 6) {
        CHECK(a->associated_values[0].size == 9 && memcmp(a->associated_values[0].data, "type-info", 9) == 0);
        CHECK(a->associated_values[1].size == 2 && memcmp(a->associated_values[1].data, "\x00\x04", 2) == 0);
        CHECK(a->associated_values[2].size == 0 && a->associated_values[4].size == 0);
        CHECK(a->associated_values[5].size == 11 && memcmp(a->associated_values[5].data, "\xfe\x09=F6+S2-G1", 11) == 0);
    }
}

static void test_alarms(void) {
    static uint8_t data[sizeof ALARMS / 2];
    size_t size = from_hex(ALARMS, data), consumed = 0;
    s7commplus_alarm_notification *n = NULL;
    CHECK(s7commplus_decode_alarm_notification(data, size, NULL, 0, &n, &consumed) == S7COMMPLUS_OK);
    if (n == NULL) return;
    CHECK(consumed == size);
    CHECK(n->subscription_id == 0x11223344u && n->credit_tick == 5 && n->sequence_number == 12 && n->change_counter == 1);
    CHECK(!n->has_timestamp);
    CHECK(n->alarm_count == 2);
    if (n->alarm_count == 2) {
        check_alarm_common(&n->alarms[0]);
        check_alarm_common(&n->alarms[1]);
        const s7commplus_alarm *a = &n->alarms[0];
        CHECK(a->text_count == 2);
        if (a->text_count == 2) {
            CHECK(a->texts[0].language_id == 1031);
            CHECK(strcmp(a->texts[0].info_text, "Info") == 0);
            CHECK(strcmp(a->texts[0].alarm_text, "Alarm 4 =F6+S2-G1") == 0);
            CHECK(strcmp(a->texts[0].additional_texts[8], "") == 0);
            CHECK(a->texts[1].language_id == 1033);
            CHECK(strcmp(a->texts[1].info_text, "") == 0);
            CHECK(strcmp(a->texts[1].alarm_text, "Alert") == 0);
        }
        CHECK(n->alarms[1].text_count == 0);
    }
    s7commplus_alarm_notification_free(n);
    static const uint32_t english[] = {1033};
    CHECK(s7commplus_decode_alarm_notification(data, size, english, 1, &n, &consumed) == S7COMMPLUS_OK);
    if (n != NULL) {
        CHECK(n->alarm_count == 2 && n->alarms[0].text_count == 1 && n->alarms[0].texts[0].language_id == 1033);
        s7commplus_alarm_notification_free(n);
    }
}

typedef struct placeholder_case {
    const char *text;
    const char *expected;
} placeholder_case;

/* alarm._interpolate_associated_values with the values of test_placeholders. */
static const placeholder_case PLACEHOLDERS[] = {
    {"T=@0%d@ S=@1%s@ R=@2%5.2f@ B=@3%s@ W=@4%s@", "T=-123 S=abc R= 1.50 B=True W=h\xc3\xa9"},
    {"@5%x@ @5%#x@ @5%08X@ @5%o@ @5%#o@ @0%+5d@ @0%-6d|@", "100 0x100 00000100 400 0o400  -123 -123  |"},
    {"@2%s@ @6%s@ @6%r@ @9%s@ @9%g@ @6%e@", "1.5 0.1 0.1 1.0000000200408773e+20 1e+20 1.000000e-01"},
    {"@7%d@ @12%d@ @1%d@ @3%d@ @1%10s|@ @1%-5s|@ @1%.2s@", "@7%d@ @12%d@ @1%d@ 1        abc| abc  | ab"},
    {"@8%c@ @5%c@ @0%5.3d@ x@ @@ @0%@ @0%d%d@ @0%%@ @0%d%%@ @2%d@ @2%x@ @1%r@ @1%a@ @4%a@",
     "Z \xc4\x80  -123 x@ @@ @0%@ @0%d%d@ @0%%@ -123% 1 @2%x@ 'abc' 'abc' 'h\\xe9'"},
    {"plain @ text @0 %d @ end@0%k@", "plain @ text @0 %d @ end@0%k@"},
};

static void test_placeholders(void) {
    /* INT -123, STRING "abc", REAL 1.5, BOOL true, WSTRING "hé", UDINT 256, LREAL 0.1,
     * SINT of two bytes (no value), CHAR 'Z', REAL 1e20. */
    static const s7commplus_alarm_value values[] = {
        {0x02000005u, (const uint8_t *)"\xff\x85", 2},
        {0x02000013u, (const uint8_t *)"\x0a\x03" "abc", 5},
        {0x02000008u, (const uint8_t *)"\x3f\xc0\x00\x00", 4},
        {0x02000001u, (const uint8_t *)"\x01", 1},
        {0x0200003Eu, (const uint8_t *)"\x00\x05\x00\x02\x00h\x00\xe9", 8},
        {0x02000036u, (const uint8_t *)"\x00\x00\x01\x00", 4},
        {0x02000030u, (const uint8_t *)"\x3f\xb9\x99\x99\x99\x99\x99\x9a", 8},
        {0x02000037u, (const uint8_t *)"\x01\x02", 2},
        {0x02000003u, (const uint8_t *)"Z", 1},
        {0x02000008u, (const uint8_t *)"\x60\xad\x78\xec", 4},
    };
    for (size_t i = 0; i < sizeof PLACEHOLDERS / sizeof PLACEHOLDERS[0]; i++) {
        s7cp_buf out;
        s7cp_buf_init(&out);
        s7cp_fill_alarm_text(&out, PLACEHOLDERS[i].text, strlen(PLACEHOLDERS[i].text), values,
                                    sizeof values / sizeof values[0], NULL, 0);
        int same = out.size == strlen(PLACEHOLDERS[i].expected) && memcmp(out.data, PLACEHOLDERS[i].expected, out.size) == 0;
        if (!same) fprintf(stderr, "placeholder case %zu: got '%.*s'\n", i, (int)out.size, (const char *)out.data);
        CHECK(same);
        s7cp_buf_free(&out);
    }
}

/* Every prefix and every single-byte change of the inputs decodes or fails cleanly. */
static void test_robustness(void) {
    static uint8_t data[sizeof ALARMS / 2];
    size_t size = from_hex(ALARMS, data);
    for (size_t cut = 0; cut <= size; cut++) {
        s7commplus_alarm_notification *n = NULL;
        size_t consumed;
        if (s7commplus_decode_alarm_notification(data, cut, NULL, 0, &n, &consumed) == S7COMMPLUS_OK) {
            CHECK(consumed <= cut);
            s7commplus_alarm_notification_free(n);
        }
        if (s7cp_decode_alarm_notification(data, cut, 1, NULL, 0, NULL, &n, &consumed) == S7COMMPLUS_OK) {
            s7commplus_alarm_notification_free(n);
        }
    }
    for (size_t at = 0; at < size; at++) {
        uint8_t saved = data[at];
        for (unsigned value = 0; value < 256; value += 7) {
            data[at] = (uint8_t)value;
            s7commplus_alarm_notification *n = NULL;
            size_t consumed;
            if (s7cp_decode_alarm_notification(data, size, 1, NULL, 0, NULL, &n, &consumed) == S7COMMPLUS_OK) {
                s7commplus_alarm_notification_free(n);
            }
            s7commplus_notification *d = NULL;
            data[0] = 0x33;
            if (s7cp_decode_notification(data, size, 1, &d, &consumed) == S7COMMPLUS_OK) s7commplus_notification_free(d);
        }
        data[at] = saved;
    }
}

int main(void) {
    test_requests();
    test_alarms();
    test_placeholders();
    test_robustness();
    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    puts("notification tests passed");
    return 0;
}
