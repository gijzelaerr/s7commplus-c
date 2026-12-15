/// @file
/// C++17 wrapper of s7commplus/values.h: a typed tag value that owns its text and bytes.
#pragma once

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include "s7commplus/values.h"

namespace s7commplus {

/// The value of one tag (s7commplus_value), with value semantics.
class Value {
public:
    Value() noexcept : value_{} {}
    /// Takes ownership of a C value's text or bytes.
    static Value adopt(s7commplus_value& value) noexcept {
        Value out;
        out.value_ = value;
        value = s7commplus_value{};
        return out;
    }

    static Value boolean(bool b) {
        Value out;
        out.value_.kind = S7COMMPLUS_VALUE_BOOL;
        out.value_.as.boolean = b ? 1 : 0;
        return out;
    }
    static Value integer(std::int64_t i) {
        Value out;
        out.value_.kind = S7COMMPLUS_VALUE_INT;
        out.value_.as.integer = i;
        return out;
    }
    static Value unsigned_integer(std::uint64_t u) {
        Value out;
        out.value_.kind = S7COMMPLUS_VALUE_UINT;
        out.value_.as.unsigned_integer = u;
        return out;
    }
    static Value real(double d) {
        Value out;
        out.value_.kind = S7COMMPLUS_VALUE_FLOAT;
        out.value_.as.real = d;
        return out;
    }
    static Value character(char32_t c) {
        Value out;
        out.value_.kind = S7COMMPLUS_VALUE_CHAR;
        out.value_.as.character = static_cast<std::uint32_t>(c);
        return out;
    }
    /// UTF-8 text.
    static Value text(const std::string& utf8) {
        Value out;
        out.value_.kind = S7COMMPLUS_VALUE_STRING;
        out.value_.text = duplicate(utf8.c_str(), utf8.size() + 1);
        return out;
    }
    static Value date(std::int32_t year, std::uint8_t month, std::uint8_t day) {
        Value out;
        out.value_.kind = S7COMMPLUS_VALUE_DATE;
        out.value_.as.datetime = s7commplus_datetime{year, month, day, 0, 0, 0, 0};
        return out;
    }
    static Value duration(std::chrono::nanoseconds amount) {
        Value out;
        out.value_.kind = S7COMMPLUS_VALUE_DURATION;
        out.value_.as.nanoseconds = static_cast<std::int64_t>(amount.count());
        return out;
    }
    static Value time_of_day(std::chrono::nanoseconds since_midnight) {
        Value out;
        out.value_.kind = S7COMMPLUS_VALUE_TIME_OF_DAY;
        out.value_.as.nanoseconds = static_cast<std::int64_t>(since_midnight.count());
        return out;
    }
    static Value date_time(const s7commplus_datetime& when) {
        Value out;
        out.value_.kind = S7COMMPLUS_VALUE_DATE_TIME;
        out.value_.as.datetime = when;
        return out;
    }

    Value(const Value& other) : value_(other.value_) {
        value_.text = other.value_.text ? duplicate(other.value_.text, std::strlen(other.value_.text) + 1) : nullptr;
        value_.raw = other.value_.raw ? reinterpret_cast<std::uint8_t*>(duplicate(other.value_.raw, other.value_.raw_size))
                                      : nullptr;
    }
    Value(Value&& other) noexcept : value_(other.value_) { other.value_ = s7commplus_value{}; }
    Value& operator=(Value other) noexcept {
        std::swap(value_, other.value_);
        return *this;
    }
    ~Value() { s7commplus_value_clear(&value_); }

    s7commplus_value_kind kind() const noexcept { return value_.kind; }
    bool as_bool() const noexcept { return value_.as.boolean != 0; }
    std::int64_t as_integer() const noexcept { return value_.as.integer; }
    std::uint64_t as_unsigned() const noexcept { return value_.as.unsigned_integer; }
    double as_real() const noexcept { return value_.as.real; }
    char32_t as_character() const noexcept { return static_cast<char32_t>(value_.as.character); }
    std::string as_text() const { return value_.text ? std::string(value_.text) : std::string(); }
    std::chrono::nanoseconds as_nanoseconds() const noexcept { return std::chrono::nanoseconds(value_.as.nanoseconds); }
    const s7commplus_datetime& as_datetime() const noexcept { return value_.as.datetime; }
    /// The bytes of a RAW value.
    std::vector<std::uint8_t> as_raw() const {
        return value_.raw ? std::vector<std::uint8_t>(value_.raw, value_.raw + value_.raw_size) : std::vector<std::uint8_t>();
    }

    /// The C value, which stays owned by this object.
    const s7commplus_value& c() const noexcept { return value_; }

private:
    static char* duplicate(const void* data, std::size_t size) {
        char* copy = static_cast<char*>(std::malloc(size > 0 ? size : 1));
        if (copy == nullptr) throw std::bad_alloc();
        if (size > 0) std::memcpy(copy, data, size);
        return copy;
    }

    s7commplus_value value_;
};

}  // namespace s7commplus
