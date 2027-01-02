// The C++ wrapper without a PLC: errors become exceptions, PValues decode and encode.
#include <cstdio>
#include <map>
#include <vector>

#include "s7commplus/s7commplus.hpp"

#define CHECK(condition)                                                                 \
    do {                                                                                 \
        if (!(condition)) {                                                              \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            return 1;                                                                    \
        }                                                                                \
    } while (0)

int main() {
    s7commplus::Client client;
    CHECK(!client.connected());
    try {
        client.db_read(1, 0, 4);
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }
    try {
        s7commplus::ConnectOptions options;
        client.connect(options);  // no host
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_ARGUMENT);
    }
    // Device strings, and the session attributes of an unconnected client.
    auto device = s7commplus::parse_device_string("1;6ES7 215-1AG40-0XB0 ;V4.2");
    CHECK(device && device->order_number == "6ES7 215-1AG40-0XB0" && device->firmware == "V4.2");
    CHECK(device && device->name == std::optional<std::string>("CPU 1215C DC/DC/DC") && device->family == std::optional<std::string>("s7-1200"));
    CHECK(!s7commplus::parse_device_string("no fields"));
    CHECK(!client.device_info() && !client.session_oms_version() && !client.server_session_role());
    CHECK(!client.server_session_roles() && !client.secured_session());
    // Reconnecting needs an earlier connect.
    try {
        client.reconnect();
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }
    try {
        client.resubscribe();
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }
    CHECK(client.connection_generation() == 0);
    CHECK(client.lost_subscriptions().empty());
    CHECK(!client.auto_reconnect());
    client.set_auto_reconnect(true);
    CHECK(client.auto_reconnect());
    try {
        client.db_read(1, 0, 4);  // never connected: nothing to reconnect to
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }
    client.set_auto_reconnect(false);

    // The program, CPU and job functions.
    try {
        client.read_text_lists();
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }
    try {
        client.create_trace({"Motor", {1}, {2}, {3}, 1000});
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }
    s7commplus::TextLists lists;
    CHECK(lists.set_name("Modes", 2) && lists.c().name_count == 1 && !lists.find("Modes", 1, 1031));
    s7commplus::TextLists moved_lists = std::move(lists);
    CHECK(moved_lists.c().name_count == 1);
    CHECK(!s7commplus::decode_alarm_hmi_info({1, 2}));
    s7commplus::BlockWatchResult report;
    report.data.assign(4, 0);
    CHECK(!report.point(100));

    const std::vector<std::uint8_t> encoded = s7commplus::encode_number(S7COMMPLUS_DT_DINT, static_cast<std::uint64_t>(-2));
    auto decoded = s7commplus::decode_pvalue(encoded.data(), encoded.size());
    CHECK(decoded.consumed == encoded.size());
    CHECK(decoded.value.raw() == (std::vector<std::uint8_t>{0xff, 0xff, 0xff, 0xfe}));
    try {
        const std::uint8_t array[] = {0x10, 0x02, 0x00};
        s7commplus::decode_pvalue(array, sizeof array);
        CHECK(false);
    } catch (const s7commplus::DecodeError& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_UNSUPPORTED);
    }
    CHECK(client.protection_level() == -1);
    try {
        client.authenticate("secret");
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }
    CHECK(s7commplus::decide_legitimation_mode("1;6ES7 512-1DK01-0AB0 ;V2.9") == s7commplus::LegitimationMode::Legacy);
    const std::vector<std::uint8_t> challenge(20, 0x01);
    CHECK(s7commplus::legacy_legitimation_response("secret", challenge).size() == 20);
    const std::uint8_t oms[32] = {};
    CHECK(s7commplus::new_legitimation_response("secret", "", challenge, oms).size() == 48);
    const std::uint8_t level_reply[] = {0x00, 0x00, 0x04, 0x02};
    CHECK(s7commplus::decode_protection_level(level_reply, sizeof level_reply) == 2);

    // Subscriptions: access sequences, and a notification with a value twice and an error.
    auto item = s7commplus::SubscriptionItem::from_access_sequence("8A0E0007.A.2", 5);
    CHECK(item.access_area == 0x8A0E0007u && item.lids == (std::vector<std::uint32_t>{0xA, 0x2}) && item.reference_id == 5);
    try {
        s7commplus::SubscriptionItem::from_access_sequence("8A0E0007");
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_ARGUMENT);
    }
    try {
        client.create_subscription({item});
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }
    const std::uint8_t frame[] = {0x33, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0x81, 0x02, 0x05,
                                  0x92, 0, 0, 0, 7, 0x00, 0x02, 0x01, 0x13, 0, 0, 0, 2,
                                  0x92, 0, 0, 0, 7, 0x00, 0x02, 0x02, 0x00};
    auto notification = s7commplus::decode_notification(frame, sizeof frame);
    CHECK(notification.consumed == sizeof frame);
    CHECK(notification.value.subscription_id == 1 && notification.value.sequence_number == 130);
    CHECK(notification.value.items.size() == 3);
    CHECK(notification.value.values() == (std::map<std::uint32_t, std::vector<std::uint8_t>>{{7, {0x02}}}));
    CHECK(notification.value.errors() == (std::map<std::uint32_t, std::uint8_t>{{2, 0x13}}));

    // Typed values own their text: copies and moves keep it.
    s7commplus::Value text = s7commplus::Value::text("h\xc3\xa9llo");
    s7commplus::Value copy = text;
    s7commplus::Value moved = std::move(text);
    CHECK(copy.as_text() == "h\xc3\xa9llo" && moved.as_text() == "h\xc3\xa9llo");
    copy = s7commplus::Value::integer(-5);
    CHECK(copy.kind() == S7COMMPLUS_VALUE_INT && copy.as_integer() == -5);
    std::uint8_t* raw = nullptr;
    std::size_t size = 0;
    CHECK(s7commplus_value_encode(S7COMMPLUS_SDT_STRING, &moved.c(), 6, &raw, &size) == S7COMMPLUS_OK && size == 8);
    s7commplus_free(raw);
    try {
        client.read_value("DB1.x");
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }

    // Blobs: a standard zlib stream needs no dictionary; a preset one needs its dictionary.
    std::vector<std::uint8_t> stream = {0x78, 0x01, 0x01, 0x03, 0x00, 0xfc, 0xff, 'a', 'b', 'c', 0x02, 0x4d, 0x01, 0x27};
    CHECK(s7commplus::blob::decompress_blob(stream) == "abc");
    std::vector<std::uint8_t> reply = {0x00, 0x78, 0x7d, 0x3c, 0x55, 0x43, 0x6a, 0x03, 0x00};
    CHECK(s7commplus::blob::presets().size() == 19);
    auto headers = s7commplus::blob::preset_headers(reply);
    CHECK(headers.size() == 1 && headers[0].first == 1 && headers[0].second.kind == "LineComm");
    CHECK(s7commplus::blob::find_preset_stream(reply, {"NWT", "LineComm"}) == std::optional<std::size_t>(1));
    CHECK(!s7commplus::blob::find_and_decompress(reply));
    try {
        s7commplus::blob::decompress_blob(reply, 1);
        CHECK(false);
    } catch (const s7commplus::DecodeError& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_UNSUPPORTED);
    }
    try {
        client.explore_xml();
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }

    // Block properties: a reply holding DB40 with a number, a title and a type-info RID.
    std::vector<std::uint8_t> block = {0x00, 0xa1, 0x8a, 0x0e, 0x00, 0x28, 0x94, 0x0e, 0x00, 0x00,
                                       0xa3, 0x93, 0x59, 0x00, 0x03, 0x00, 0x28,
                                       0xa3, 0xa1, 0x3f, 0x40, 0x15, 0x88, 0x0a, 0x01, 'T', 0x00,
                                       0xa3, 0xbd, 0x19, 0x00, 0x12, 0x92, 0x00, 0x00, 0x28, 0xa2};
    s7commplus_block_properties raw_properties;
    CHECK(s7commplus_parse_block_properties(block.data(), block.size(), 0x8a0e0028, &raw_properties) == S7COMMPLUS_OK);
    auto properties = s7commplus::BlockProperties::take(raw_properties);
    CHECK(properties.number == std::optional<std::uint64_t>(40) && properties.block_type == std::optional<std::string>("DB"));
    CHECK(properties.title.size() == 1 && properties.title[0].first == "en-US" && properties.title[0].second == "T");
    CHECK(properties.db_kind == S7COMMPLUS_DB_KIND_GLOBAL && properties.type_info_rid == std::optional<std::uint32_t>(0x92000028));
    CHECK(!properties.language_name() && !properties.author);
    try {
        client.block_properties("Recipe");
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }

    // Comments: a program reply without documents resolves to none; a cut one is malformed.
    std::vector<std::uint8_t> program = {0x00, 0xa1, 0x00, 0x00, 0x00, 0x03, 0x93, 0x58, 0x00, 0x00, 0xa2};
    s7commplus::Comments comments;
    CHECK(s7commplus::Comments::collect(program.data(), program.size(), comments) == S7COMMPLUS_OK);
    CHECK(comments.empty() && comments.languages_present().empty() && !comments.find("DB1.x") && !comments.get("DB1.x"));
    CHECK(comments.languages("DB1.x").empty() && comments.entries().empty());
    CHECK(s7commplus::Comments::collect(program.data(), 4, comments) == S7COMMPLUS_ERR_MALFORMED);
    s7commplus::Comments taken = std::move(comments);
    CHECK(taken.size() == 0 && comments.empty());
    try {
        client.get_comments();
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }

    // A callback for a subscription the client does not have is refused.
    try {
        client.add_subscription_callback(7, [](const s7commplus::Notification&) {});
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_ARGUMENT);
    }
    client.remove_subscription_callback(7, 1);  // an unknown token: nothing to do

    std::puts("client C++ tests passed");
    return 0;
}
