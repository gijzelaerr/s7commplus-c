/// @file
/// C++17 wrapper over the C PValue decoder: the same rules, exceptions instead of status codes.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "s7commplus/pvalue.h"
#include "s7commplus/vlq.hpp"

namespace s7commplus {

/// A decoded scalar PValue. `bytes` of a BLOB or WSTRING point into the decoded input.
struct PValue {
    s7commplus_pvalue value;

    std::uint8_t datatype() const noexcept { return value.datatype; }
    std::uint64_t bits() const noexcept { return value.bits; }
    /// The bytes the Python reference's decode_pvalue_to_bytes returns for the value.
    std::vector<std::uint8_t> raw() const {
        std::vector<std::uint8_t> out(s7commplus_pvalue_raw(&value, nullptr, 0));
        if (!out.empty()) s7commplus_pvalue_raw(&value, out.data(), out.size());
        return out;
    }
};

inline Decoded<PValue> decode_pvalue(const std::uint8_t* data, std::size_t size) {
    PValue decoded{};
    std::size_t consumed = 0;
    s7commplus_status status = s7commplus_pvalue_decode(data, size, &decoded.value, &consumed);
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
    return {decoded, consumed};
}

/// A scalar of a fixed-width or VLQ datatype, encoded with flags 0x00.
inline std::vector<std::uint8_t> encode_number(std::uint8_t datatype, std::uint64_t bits) {
    std::uint8_t buffer[16];
    std::size_t size = s7commplus_pvalue_encode_number(datatype, bits, buffer, sizeof buffer);
    if (size == 0) throw DecodeError(S7COMMPLUS_ERR_UNSUPPORTED);
    return std::vector<std::uint8_t>(buffer, buffer + size);
}

}  // namespace s7commplus
