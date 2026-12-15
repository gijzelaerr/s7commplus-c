/// @file
/// C++17 wrapper over the type-information decoders.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "s7commplus/typeinfo.h"
#include "s7commplus/vlq.hpp"

namespace s7commplus {

/// A vartype entry; `offset_info` copies its POffsetInfoType bytes.
struct Vartype {
    std::uint32_t lid = 0;
    std::uint32_t symbol_crc = 0;
    std::uint8_t softdatatype = 0;
    std::uint16_t attribute_flags = 0;
    std::uint8_t bitoffset_flags = 0;
    std::vector<std::uint8_t> offset_info;
};

inline Decoded<std::vector<Vartype>> decode_vartype_list(const std::uint8_t* data, std::size_t size) {
    s7commplus_vartype* items = nullptr;
    std::size_t count = 0, consumed = 0;
    s7commplus_status status = s7commplus_decode_vartype_list(data, size, &items, &count, &consumed);
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
    std::vector<Vartype> out;
    out.reserve(count);
    for (std::size_t i = 0; i < count; i++) {
        const s7commplus_vartype& item = items[i];
        out.push_back({item.lid, item.symbol_crc, item.softdatatype, item.attribute_flags, item.bitoffset_flags,
                       std::vector<std::uint8_t>(item.offset_info, item.offset_info + item.offset_info_size)});
    }
    std::free(items);
    return {std::move(out), consumed};
}

/// The raw bytes of each name (the PLC does not promise UTF-8).
inline Decoded<std::vector<std::string>> decode_varname_list(const std::uint8_t* data, std::size_t size) {
    s7commplus_varname* names = nullptr;
    std::size_t count = 0, consumed = 0;
    s7commplus_status status = s7commplus_decode_varname_list(data, size, &names, &count, &consumed);
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
    std::vector<std::string> out;
    out.reserve(count);
    for (std::size_t i = 0; i < count; i++) {
        out.emplace_back(reinterpret_cast<const char*>(names[i].name), names[i].size);
    }
    std::free(names);
    return {std::move(out), consumed};
}

inline std::string softdatatype_name(std::uint32_t softdatatype) {
    const char* name = s7commplus_softdatatype_name(softdatatype);
    return name != nullptr ? name : std::to_string(softdatatype);
}

}  // namespace s7commplus
