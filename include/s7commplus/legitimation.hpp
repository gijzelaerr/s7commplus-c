/// @file
/// C++17 wrapper over the legitimation decoders and responses.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "s7commplus/legitimation.h"
#include "s7commplus/vlq.hpp"

namespace s7commplus {

enum class LegitimationMode { None = S7COMMPLUS_LEGITIMATION_NONE, Legacy = S7COMMPLUS_LEGITIMATION_LEGACY, New = S7COMMPLUS_LEGITIMATION_NEW };

inline const char* legitimation_mode_name(LegitimationMode mode) noexcept {
    return s7commplus_legitimation_mode_name(static_cast<s7commplus_legitimation_mode>(mode));
}

inline LegitimationMode decide_legitimation_mode(const std::string& device) noexcept {
    return static_cast<LegitimationMode>(s7commplus_decide_legitimation_mode(device.data(), device.size()));
}

inline LegitimationMode session_version_legitimation_mode(const std::uint8_t* raw, std::size_t size) noexcept {
    return static_cast<LegitimationMode>(s7commplus_session_version_legitimation_mode(raw, size));
}

/// The challenge of a GetVarSubStreamed reply payload; throws DecodeError (S7COMMPLUS_ERR_PLC
/// when the return value is not 0).
inline std::vector<std::uint8_t> decode_legitimation_challenge(const std::uint8_t* payload, std::size_t size) {
    const std::uint8_t* challenge = nullptr;
    std::size_t challenge_size = 0;
    std::uint64_t return_value = 0;
    s7commplus_status status =
        s7commplus_decode_legitimation_challenge(payload, size, &challenge, &challenge_size, &return_value);
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
    return std::vector<std::uint8_t>(challenge, challenge + challenge_size);
}

inline std::uint32_t decode_protection_level(const std::uint8_t* payload, std::size_t size) {
    std::uint32_t level = 0;
    std::uint64_t return_value = 0;
    s7commplus_status status = s7commplus_decode_protection_level(payload, size, &level, &return_value);
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
    return level;
}

inline std::vector<std::uint8_t> legacy_legitimation_response(const std::string& password,
                                                               const std::vector<std::uint8_t>& challenge) {
    std::vector<std::uint8_t> out(20);
    s7commplus_status status =
        s7commplus_legacy_legitimation_response(password.c_str(), challenge.data(), challenge.size(), out.data());
    if (status != S7COMMPLUS_OK) throw DecodeError(status);
    return out;
}

inline std::vector<std::uint8_t> new_legitimation_response(const std::string& password, const std::string& username,
                                                            const std::vector<std::uint8_t>& challenge,
                                                            const std::uint8_t (&oms_secret)[32]) {
    std::size_t size = s7commplus_new_legitimation_response(password.c_str(), username.c_str(), challenge.data(),
                                                            challenge.size(), oms_secret, nullptr, 0);
    if (size == 0) throw DecodeError(S7COMMPLUS_ERR_ARGUMENT);
    std::vector<std::uint8_t> out(size);
    s7commplus_new_legitimation_response(password.c_str(), username.c_str(), challenge.data(), challenge.size(),
                                         oms_secret, out.data(), out.size());
    return out;
}

}  // namespace s7commplus
