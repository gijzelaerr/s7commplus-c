/// @file
/// C++17 wrapper over s7commplus/blob.h: zlib streams with Siemens preset dictionaries.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "s7commplus/blob.h"
#include "s7commplus/client.h"
#include "s7commplus/vlq.hpp"

namespace s7commplus {
namespace blob {

/// A preset dictionary that PLCs use.
struct Preset {
    std::uint32_t adler;
    std::string kind;
    std::uint32_t version;
};

namespace detail {
inline Preset preset(const s7commplus_preset& p) { return Preset{p.adler, p.kind, p.version}; }
inline std::string take(char* text, std::size_t size) {
    std::string out(text, size);
    s7commplus_free(text);
    return out;
}
}  // namespace detail

/// Load the dictionary files found in `directory`; the number loaded.
inline std::size_t load_zlib_dictionaries(const std::string& directory) {
    std::size_t loaded = 0;
    s7commplus_status status = s7commplus_load_zlib_dictionaries(directory.c_str(), &loaded);
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
    return loaded;
}
inline void add_zlib_dictionary(const std::vector<std::uint8_t>& data) {
    s7commplus_status status = s7commplus_add_zlib_dictionary(data.data(), data.size());
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
}
inline bool has_zlib_dictionary(std::uint32_t adler) { return s7commplus_has_zlib_dictionary(adler) != 0; }
inline void clear_zlib_dictionaries() { s7commplus_clear_zlib_dictionaries(); }

/// Every known preset, sorted by Adler-32.
inline std::vector<Preset> presets() {
    std::vector<Preset> out;
    for (std::size_t i = 0; i < s7commplus_preset_count(); i++) out.push_back(detail::preset(*s7commplus_preset_at(i)));
    return out;
}

/// Decompress the stream at `offset`; throws DecodeError.
inline std::string decompress_blob(const std::vector<std::uint8_t>& data, std::size_t offset = 0) {
    char* text = nullptr;
    std::size_t size = 0;
    s7commplus_status status = s7commplus_decompress_blob(data.data(), data.size(), offset, &text, &size);
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
    return detail::take(text, size);
}

/// The first zlib stream of an EXPLORE reply that decompresses, if any.
inline std::optional<std::string> find_and_decompress(const std::vector<std::uint8_t>& data) {
    char* text = nullptr;
    std::size_t size = 0;
    s7commplus_status status = s7commplus_find_and_decompress(data.data(), data.size(), &text, &size);
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
    if (text == nullptr) return std::nullopt;
    return detail::take(text, size);
}

/// The offset and preset of every preset-dictionary header in `data`.
inline std::vector<std::pair<std::size_t, Preset>> preset_headers(const std::vector<std::uint8_t>& data) {
    std::vector<std::pair<std::size_t, Preset>> out;
    std::size_t position = 0;
    const s7commplus_preset* preset = nullptr;
    while (s7commplus_next_preset_header(data.data(), data.size(), &position, &preset)) {
        out.emplace_back(position, detail::preset(*preset));
        position++;
    }
    return out;
}

/// The offset of the first stream of the most preferred kind, if any.
inline std::optional<std::size_t> find_preset_stream(const std::vector<std::uint8_t>& data,
                                                     const std::vector<std::string>& kinds) {
    std::vector<const char*> names;
    for (const std::string& kind : kinds) names.push_back(kind.c_str());
    std::size_t offset = 0;
    if (!s7commplus_find_preset_stream(data.data(), data.size(), names.data(), names.size(), &offset)) {
        return std::nullopt;
    }
    return offset;
}

}  // namespace blob
}  // namespace s7commplus
