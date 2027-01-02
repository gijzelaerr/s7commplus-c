/// @file
/// C++17 wrapper over the notification decoders: value types that own their data.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "s7commplus/notification.h"
#include "s7commplus/vlq.hpp"

namespace s7commplus {

struct NotificationItem {
    std::uint8_t status = 0;  ///< S7COMMPLUS_ITEM_*
    std::uint32_t reference = 0;
    std::uint8_t datatype = 0;
    std::vector<std::uint8_t> value;  ///< decode_pvalue_to_bytes of the value
    bool is_value() const noexcept {
        return status == S7COMMPLUS_ITEM_VALUE || status == S7COMMPLUS_ITEM_VALUE_VLQ;
    }
};

struct Notification {
    std::uint32_t subscription_id = 0;
    std::uint8_t credit_tick = 0;
    std::uint32_t sequence_number = 0;
    std::optional<std::uint64_t> timestamp_us;
    std::uint8_t change_counter = 0;
    std::vector<NotificationItem> items;  ///< in the order of the notification

    /// Values and errors by reference, the last item of a reference winning, as the
    /// reference's SubscriptionNotification.values and .errors.
    std::map<std::uint32_t, std::vector<std::uint8_t>> values() const {
        std::map<std::uint32_t, std::vector<std::uint8_t>> out;
        for (const auto& item : items)
            if (item.is_value()) out[item.reference] = item.value;
        return out;
    }
    std::map<std::uint32_t, std::uint8_t> errors() const {
        std::map<std::uint32_t, std::uint8_t> out;
        for (const auto& item : items)
            if (!item.is_value()) out[item.reference] = item.status;
        return out;
    }

    static Notification from(const s7commplus_notification& n) {
        Notification out;
        out.subscription_id = n.subscription_id;
        out.credit_tick = n.credit_tick;
        out.sequence_number = n.sequence_number;
        if (n.has_timestamp) out.timestamp_us = n.timestamp_us;
        out.change_counter = n.change_counter;
        for (std::size_t i = 0; i < n.item_count; i++) {
            const auto& item = n.items[i];
            out.items.push_back({item.status, item.reference, item.datatype,
                                 std::vector<std::uint8_t>(item.value, item.value + item.value_size)});
        }
        return out;
    }
};

struct AlarmText {
    std::uint32_t language_id = 0;
    std::string info_text;
    std::string alarm_text;
    std::vector<std::string> additional_texts;  ///< text ids 3 to 11

    static AlarmText from(const s7commplus_alarm_text& t) {
        AlarmText out{t.language_id, t.info_text, t.alarm_text, {}};
        for (const char* extra : t.additional_texts) out.additional_texts.emplace_back(extra);
        return out;
    }
};

struct AlarmValue {
    std::uint32_t root_id = 0;
    std::vector<std::uint8_t> data;
};

struct Alarm {
    std::uint64_t cpu_alarm_id = 0;
    std::int64_t all_states_info = 0;
    std::int64_t domain = 0;
    std::int64_t message_type = 0;
    std::int64_t sequence_counter = 0;
    std::string name;
    s7commplus_alarm_state state = S7COMMPLUS_ALARM_UNKNOWN;
    std::optional<std::uint64_t> timestamp;
    std::optional<std::uint64_t> acknowledge_timestamp;
    std::vector<std::uint8_t> hmi_info;
    std::vector<AlarmValue> associated_values;
    std::vector<AlarmText> texts;  ///< in the order of the PLC's first text of each language

    static Alarm from(const s7commplus_alarm& a) {
        Alarm out;
        out.cpu_alarm_id = a.cpu_alarm_id;
        out.all_states_info = a.all_states_info;
        out.domain = a.domain;
        out.message_type = a.message_type;
        out.sequence_counter = a.sequence_counter;
        out.name = a.name;
        out.state = a.state;
        if (a.has_timestamp) out.timestamp = a.timestamp;
        if (a.has_acknowledge_timestamp) out.acknowledge_timestamp = a.acknowledge_timestamp;
        out.hmi_info.assign(a.hmi_info, a.hmi_info + a.hmi_info_size);
        for (std::size_t i = 0; i < a.associated_value_count; i++) {
            const auto& v = a.associated_values[i];
            out.associated_values.push_back({v.root_id, std::vector<std::uint8_t>(v.data, v.data + v.size)});
        }
        for (std::size_t i = 0; i < a.text_count; i++) out.texts.push_back(AlarmText::from(a.texts[i]));
        return out;
    }
};

struct AlarmNotification {
    std::uint32_t subscription_id = 0;
    std::uint8_t credit_tick = 0;
    std::uint32_t sequence_number = 0;
    std::uint8_t change_counter = 0;
    std::optional<std::uint64_t> timestamp_us;
    std::vector<Alarm> alarms;

    static AlarmNotification from(const s7commplus_alarm_notification& n) {
        AlarmNotification out;
        out.subscription_id = n.subscription_id;
        out.credit_tick = n.credit_tick;
        out.sequence_number = n.sequence_number;
        out.change_counter = n.change_counter;
        if (n.has_timestamp) out.timestamp_us = n.timestamp_us;
        for (std::size_t i = 0; i < n.alarm_count; i++) out.alarms.push_back(Alarm::from(n.alarms[i]));
        return out;
    }
};

inline Decoded<Notification> decode_notification(const std::uint8_t* data, std::size_t size) {
    s7commplus_notification* n = nullptr;
    std::size_t consumed = 0;
    s7commplus_status status = s7commplus_decode_notification(data, size, &n, &consumed);
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
    Notification out = Notification::from(*n);
    s7commplus_notification_free(n);
    return {std::move(out), consumed};
}

/// `language_ids` empty: every language.
inline Decoded<AlarmNotification> decode_alarm_notification(const std::uint8_t* data, std::size_t size,
                                                            const std::vector<std::uint32_t>& language_ids = {}) {
    s7commplus_alarm_notification* n = nullptr;
    std::size_t consumed = 0;
    s7commplus_status status = s7commplus_decode_alarm_notification(
        data, size, language_ids.empty() ? nullptr : language_ids.data(), language_ids.size(), &n, &consumed);
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
    AlarmNotification out = AlarmNotification::from(*n);
    s7commplus_alarm_notification_free(n);
    return {std::move(out), consumed};
}

}  // namespace s7commplus
