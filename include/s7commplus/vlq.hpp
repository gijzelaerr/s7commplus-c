/// @file
/// C++17 wrapper over the C VLQ decoders: the same rules, exceptions instead of status codes.
#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>

#include "s7commplus/vlq.h"

namespace s7commplus {

class DecodeError : public std::runtime_error {
public:
    explicit DecodeError(s7commplus_status status)
        : std::runtime_error(message(status)), status_(status) {}
    s7commplus_status status() const noexcept { return status_; }

private:
    static std::string message(s7commplus_status status) {
        switch (status) {
        case S7COMMPLUS_ERR_TRUNCATED: return "input ends inside the value";
        case S7COMMPLUS_ERR_TOO_LONG: return "VLQ has more groups than the type allows";
        case S7COMMPLUS_ERR_RANGE: return "value does not fit the type";
        default: return s7commplus_status_string(status);
        }
    }
    s7commplus_status status_;
};

template <typename T>
struct Decoded {
    T value;
    std::size_t consumed;
};

namespace vlq {

namespace detail {
template <typename T, typename F>
Decoded<T> decode(F function, const std::uint8_t* data, std::size_t size) {
    T value{};
    std::size_t consumed = 0;
    s7commplus_status status = function(data, size, &value, &consumed);
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
    return {value, consumed};
}
}  // namespace detail

inline Decoded<std::uint32_t> decode_u32(const std::uint8_t* data, std::size_t size) {
    return detail::decode<std::uint32_t>(s7commplus_vlq_decode_u32, data, size);
}
inline Decoded<std::uint64_t> decode_u64(const std::uint8_t* data, std::size_t size) {
    return detail::decode<std::uint64_t>(s7commplus_vlq_decode_u64, data, size);
}
inline Decoded<std::int32_t> decode_i32(const std::uint8_t* data, std::size_t size) {
    return detail::decode<std::int32_t>(s7commplus_vlq_decode_i32, data, size);
}
inline Decoded<std::int64_t> decode_i64(const std::uint8_t* data, std::size_t size) {
    return detail::decode<std::int64_t>(s7commplus_vlq_decode_i64, data, size);
}

}  // namespace vlq
}  // namespace s7commplus
