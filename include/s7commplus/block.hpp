/// @file
/// C++17 view of s7commplus/block.h: a block's properties as value types.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "s7commplus/block.h"

namespace s7commplus {

/// A block's properties; see s7commplus_block_properties. Titles and comments are
/// (language, text) pairs in the PLC's order.
struct BlockProperties {
    std::optional<std::string> name;
    std::optional<std::uint64_t> number;
    std::optional<std::uint64_t> language;
    std::optional<std::uint64_t> load_memory;
    std::optional<std::uint64_t> work_memory;
    std::optional<std::uint64_t> block_modified_ns;
    std::optional<std::uint64_t> interface_modified_ns;
    std::optional<std::uint64_t> data_modified_ns;
    std::optional<std::uint64_t> last_loaded_ns;
    std::vector<std::pair<std::string, std::string>> title;
    std::vector<std::pair<std::string, std::string>> comment;
    std::optional<std::string> author;
    std::optional<std::string> family;
    std::optional<std::string> user_defined_id;
    std::optional<std::string> version;
    std::optional<std::string> block_type;  ///< "DB", "FB", "FC", "OB", "SFB" or "SFC"
    s7commplus_db_kind db_kind = S7COMMPLUS_DB_KIND_NONE;
    std::optional<std::string> db_type_name;
    std::optional<std::int64_t> db_type_number;
    std::optional<std::string> datablock_type;
    std::optional<std::uint32_t> type_info_rid;
    bool is_failsafe = false;  ///< whether it is a block of the safety program

    /// The name of `language`, e.g. "DB"; nullopt when it is absent or unknown.
    std::optional<std::string> language_name() const {
        const char* name = language ? s7commplus_block_language_name(static_cast<std::uint32_t>(*language)) : nullptr;
        return name ? std::optional<std::string>(name) : std::nullopt;
    }

    /// Convert (and free) a C result.
    static BlockProperties take(s7commplus_block_properties& c) {
        BlockProperties p;
        auto text = [](const char* value) { return value ? std::optional<std::string>(value) : std::nullopt; };
        auto number = [](int has, std::uint64_t value) { return has ? std::optional<std::uint64_t>(value) : std::nullopt; };
        p.name = text(c.name);
        p.number = number(c.has_number, c.number);
        p.language = number(c.has_language, c.language);
        p.load_memory = number(c.has_load_memory, c.load_memory);
        p.work_memory = number(c.has_work_memory, c.work_memory);
        p.block_modified_ns = number(c.has_block_modified, c.block_modified_ns);
        p.interface_modified_ns = number(c.has_interface_modified, c.interface_modified_ns);
        p.data_modified_ns = number(c.has_data_modified, c.data_modified_ns);
        p.last_loaded_ns = number(c.has_last_loaded, c.last_loaded_ns);
        for (std::size_t i = 0; i < c.title_count; i++) p.title.emplace_back(c.titles[i].language, c.titles[i].text);
        for (std::size_t i = 0; i < c.comment_count; i++) p.comment.emplace_back(c.comments[i].language, c.comments[i].text);
        p.author = text(c.author);
        p.family = text(c.family);
        p.user_defined_id = text(c.user_defined_id);
        p.version = text(c.version);
        p.block_type = text(c.block_type);
        p.db_kind = c.db_kind;
        p.db_type_name = text(c.db_type_name);
        if (c.has_db_type_number) p.db_type_number = c.db_type_number;
        p.datablock_type = text(c.datablock_type);
        if (c.has_type_info_rid) p.type_info_rid = c.type_info_rid;
        p.is_failsafe = c.is_failsafe != 0;
        s7commplus_block_properties_free(&c);
        return p;
    }
};

}  // namespace s7commplus
