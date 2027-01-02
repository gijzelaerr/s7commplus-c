/// @file
/// C++17 view of s7commplus/program.h: text lists, alarm classes, the program in its folders,
/// the CPU's use and limits, snapshots, traces and block watches as value types. The
/// functions that read them are in s7commplus::Client.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "s7commplus/notification.hpp"
#include "s7commplus/program.h"

namespace s7commplus {

/// Conversions from the C structs.
namespace detail {
inline std::vector<std::uint8_t> bytes(const s7commplus_bytes& c) {
    return c.size == 0 ? std::vector<std::uint8_t>() : std::vector<std::uint8_t>(c.data, c.data + c.size);
}
/// A view for a call that only reads the bytes.
inline s7commplus_bytes view(const std::vector<std::uint8_t>& bytes) {
    return {const_cast<std::uint8_t*>(bytes.data()), bytes.size()};
}
inline std::optional<std::int64_t> number(const s7commplus_optional_i64& c) {
    return c.has_value ? std::optional<std::int64_t>(c.value) : std::nullopt;
}
inline std::optional<std::uint64_t> number(const s7commplus_optional_u64& c) {
    return c.has_value ? std::optional<std::uint64_t>(c.value) : std::nullopt;
}
inline std::optional<bool> flag(const s7commplus_optional_i64& c) {
    return c.has_value ? std::optional<bool>(c.value != 0) : std::nullopt;
}
inline std::vector<std::string> folder(const s7commplus_folder& c) {
    return c.count == 0 ? std::vector<std::string>() : std::vector<std::string>(c.names, c.names + c.count);
}
}  // namespace detail

/// The text lists of a PLC (s7commplus_text_lists), which fill in alarm texts.
class TextLists {
public:
    TextLists() : c_(new s7commplus_text_lists{}) {}
    /// Take over what a C call filled in.
    explicit TextLists(const s7commplus_text_lists& c) : TextLists() { *c_ = c; }

    /// The lists themselves: languages, entries and names.
    const s7commplus_text_lists& c() const noexcept { return *c_; }
    /// Name a list, so that alarm texts with this name are filled in; false when out of memory.
    bool set_name(const std::string& name, std::uint16_t number) {
        return s7commplus_text_lists_set_name(c_.get(), name.c_str(), number) == S7COMMPLUS_OK;
    }
    /// The text of `value` in a list, in the language or else of no language.
    std::optional<std::string> find(std::uint16_t number, std::uint16_t value, std::uint32_t language_id) const {
        return text(s7commplus_text_lists_find(c_.get(), number, value, language_id));
    }
    /// find() for a list with a name.
    std::optional<std::string> find(const std::string& name, std::uint16_t value, std::uint32_t language_id) const {
        return text(s7commplus_text_lists_find_named(c_.get(), name.c_str(), value, language_id));
    }

private:
    struct Deleter {
        void operator()(s7commplus_text_lists* lists) const noexcept {
            s7commplus_text_lists_clear(lists);
            delete lists;
        }
    };
    static std::optional<std::string> text(const char* found) {
        return found != nullptr ? std::optional<std::string>(found) : std::nullopt;
    }
    std::unique_ptr<s7commplus_text_lists, Deleter> c_;
};

/// An alarm the PLC can raise, with its texts in one language, whose tokens are not filled in.
struct ConfiguredAlarm {
    std::uint64_t cpu_alarm_id = 0;
    AlarmText texts;
};

/// A text in one language, by Windows LCID.
struct LocalizedText {
    std::uint32_t language_id = 0;
    std::string text;
};

/// An alarm class of the TIA project.
struct AlarmClass {
    std::int64_t id = 0;  ///< s7commplus_alarm_hmi_info.alarm_class
    std::string name;
    std::optional<std::int64_t> priority;
    std::optional<bool> acknowledge;  ///< whether its alarms must be acknowledged
    std::vector<LocalizedText> display_names;
    std::vector<LocalizedText> short_names;

    static AlarmClass from(const s7commplus_alarm_class& c) {
        AlarmClass out;
        out.id = c.id;
        out.name = c.name;
        out.priority = detail::number(c.priority);
        out.acknowledge = detail::flag(c.acknowledge);
        for (std::size_t i = 0; i < c.display_name_count; i++) {
            out.display_names.push_back({c.display_names[i].language_id, c.display_names[i].text});
        }
        for (std::size_t i = 0; i < c.short_name_count; i++) {
            out.short_names.push_back({c.short_names[i].language_id, c.short_names[i].text});
        }
        return out;
    }
};

/// What an alarm tells a display, from Alarm::hmi_info; nothing when it is cut short or has an
/// unknown layout.
inline std::optional<s7commplus_alarm_hmi_info> decode_alarm_hmi_info(const std::vector<std::uint8_t>& data) {
    s7commplus_alarm_hmi_info info;
    if (s7commplus_decode_alarm_hmi_info(data.data(), data.size(), &info) != S7COMMPLUS_OK) return std::nullopt;
    return info;
}

/// A block or PLC data type of the program with its TIA Portal folder, the outermost first.
struct StructureBlock {
    std::uint32_t rid = 0;
    std::string name;
    std::int64_t number = 0;
    std::string block_type;  ///< "OB", "FB", "FC", "DB" or "UDT", as the PLC sends it
    std::string subtype;     ///< e.g. "OB.ProgramCycle"
    std::string language;    ///< e.g. "SCL"; empty for a data type
    std::string modified;    ///< UTC, ISO 8601 with seven decimals
    std::vector<std::string> folder;
};

/// A tag table of the program.
struct StructureTagTable {
    std::string name;
    std::string modified;  ///< as StructureBlock::modified
    std::vector<std::string> folder;
};

/// The blocks, data types and tag tables of a program.
struct ProgramStructure {
    std::vector<StructureBlock> blocks;
    std::vector<StructureTagTable> tag_tables;  ///< an S7-1200 lists none
    std::string xml;                            ///< the document they were read from

    static ProgramStructure from(const s7commplus_program_structure& c) {
        ProgramStructure out;
        for (std::size_t i = 0; i < c.block_count; i++) {
            const auto& b = c.blocks[i];
            out.blocks.push_back({b.rid, b.name, b.number, b.block_type, b.subtype, b.language, b.modified,
                                  detail::folder(b.folder)});
        }
        for (std::size_t i = 0; i < c.tag_table_count; i++) {
            const auto& t = c.tag_tables[i];
            out.tag_tables.push_back({t.name, t.modified, detail::folder(t.folder)});
        }
        if (c.xml != nullptr) out.xml = c.xml;
        return out;
    }
};

/// The settings of a PLC's PROFINET interface X1 (s7commplus_network_parameters).
struct NetworkParameters {
    std::string address;
    std::string subnet_mask;
    std::string router;
    std::optional<std::string> device_name;
};

/// The CPU's cycle times in nanoseconds (s7commplus_cycle_time).
struct CycleTime {
    std::optional<std::int64_t> current_ns;
    std::optional<std::int64_t> shortest_ns;
    std::optional<std::int64_t> longest_ns;
    std::optional<std::int64_t> minimum_ns;
    std::optional<std::int64_t> monitoring_ns;
};

/// The size of a memory and how much of it is in use, in bytes.
struct MemoryArea {
    std::int64_t total = 0;
    std::int64_t used = 0;
};

/// How much of the CPU's memories is in use (s7commplus_memory_usage); empty when not reported.
struct MemoryUsage {
    std::optional<MemoryArea> load;
    std::optional<MemoryArea> work;
    std::optional<MemoryArea> code;
    std::optional<MemoryArea> data;
    std::optional<MemoryArea> retain;
};

/// What a CPU lets its clients ask for (s7commplus_communication_limits).
struct CommunicationLimits {
    std::optional<std::int64_t> tags_per_read;
    std::optional<std::int64_t> tags_per_write;
    std::optional<std::int64_t> subscriptions;
    std::optional<std::int64_t> subscriptions_free;
    std::optional<std::int64_t> subscribed_tags;
    std::optional<std::int64_t> subscribed_tags_free;
    std::optional<std::int64_t> subscription_memory;
    std::optional<std::int64_t> subscription_memory_free;
};

/// All values of a data block at one moment (s7commplus_snapshot).
struct Snapshot {
    std::uint16_t number = 0;
    std::uint32_t type_info_rid = 0;
    std::uint64_t layout_stamp = 0;
    std::vector<std::uint8_t> classic;
    std::vector<std::uint8_t> retain;
    std::vector<std::uint8_t> volatile_values;
};

/// A trace job in a PLC (s7commplus_trace).
struct Trace {
    std::uint32_t object_id = 0;
    std::string name;
    std::optional<bool> enabled;
    std::optional<bool> permanent;
    std::optional<std::uint64_t> created_ns;
    std::optional<std::uint64_t> buffer_size;
    std::vector<std::uint8_t> request;
    std::vector<std::uint8_t> trigger;
    std::vector<std::uint8_t> interpretation;
    std::vector<std::uint8_t> client_data;
    std::vector<std::uint8_t> result;
    std::vector<std::uint8_t> samples;
    bool completed = false;  ///< whether the trigger came and the recording ended

    static Trace from(const s7commplus_trace& c) {
        Trace out;
        out.object_id = c.object_id;
        out.name = c.name;
        out.enabled = detail::flag(c.enabled);
        out.permanent = detail::flag(c.permanent);
        out.created_ns = detail::number(c.created_ns);
        out.buffer_size = detail::number(c.buffer_size);
        out.request = detail::bytes(c.request);
        out.trigger = detail::bytes(c.trigger);
        out.interpretation = detail::bytes(c.interpretation);
        out.client_data = detail::bytes(c.client_data);
        out.result = detail::bytes(c.result);
        out.samples = detail::bytes(c.samples);
        out.completed = s7commplus_trace_completed(&c) != 0;
        return out;
    }
};

/// A trace measurement saved on the memory card of a PLC (s7commplus_stored_trace).
struct StoredTrace {
    std::uint32_t object_id = 0;
    std::string name;
    std::optional<std::uint64_t> activated_ns;
    std::optional<std::uint64_t> saved_ns;
    std::optional<std::uint64_t> sequence_number;
    std::optional<std::uint64_t> buffer_size;
    std::vector<std::uint8_t> request;
    std::vector<std::uint8_t> trigger;
    std::vector<std::uint8_t> interpretation;
    std::vector<std::uint8_t> result;
    std::vector<std::uint8_t> samples;

    static StoredTrace from(const s7commplus_stored_trace& c) {
        StoredTrace out;
        out.object_id = c.object_id;
        out.name = c.name;
        out.activated_ns = detail::number(c.activated_ns);
        out.saved_ns = detail::number(c.saved_ns);
        out.sequence_number = detail::number(c.sequence_number);
        out.buffer_size = detail::number(c.buffer_size);
        out.request = detail::bytes(c.request);
        out.trigger = detail::bytes(c.trigger);
        out.interpretation = detail::bytes(c.interpretation);
        out.result = detail::bytes(c.result);
        out.samples = detail::bytes(c.samples);
        return out;
    }
};

/// What Client::create_trace installs (s7commplus_trace_job).
struct TraceJob {
    std::string name;
    std::vector<std::uint8_t> request;
    std::vector<std::uint8_t> trigger;
    std::vector<std::uint8_t> interpretation;
    std::uint32_t buffer_size = 0;
    std::optional<std::vector<std::uint8_t>> client_data = std::nullopt;
    bool permanent = true;  ///< false: the PLC removes the job when this connection ends
    bool enabled = true;    ///< false: it waits for Client::set_trace_enabled
};

/// A watch point in a report: how often it was reached, and its result of logic operation.
struct BlockWatchPoint {
    std::uint32_t executions = 0;
    std::optional<bool> rlo;  ///< empty when it was not reached
};

/// One report of a block watch (s7commplus_block_watch_result).
struct BlockWatchResult {
    std::uint32_t watch_id = 0;
    std::uint32_t sequence_number = 0;
    std::optional<bool> enabled;
    std::vector<std::uint8_t> data;

    /// The watch point at an offset; nothing outside the report.
    std::optional<BlockWatchPoint> point(std::size_t offset) const {
        s7commplus_block_watch_result c{};
        c.data = detail::view(data);
        BlockWatchPoint out;
        int rlo = -1;
        if (s7commplus_block_watch_point(&c, offset, &out.executions, &rlo) != S7COMMPLUS_OK) return std::nullopt;
        if (rlo >= 0) out.rlo = rlo != 0;
        return out;
    }
};

}  // namespace s7commplus
