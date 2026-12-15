/* The checks must run in release builds too. */
#undef NDEBUG
#include <cassert>
#include <cstdint>
#include <iostream>

#include "s7commplus/vlq.hpp"

int main() {
    const std::uint8_t minus_64[] = {0x40};
    auto decoded = s7commplus::vlq::decode_i32(minus_64, 1);
    assert(decoded.value == -64 && decoded.consumed == 1);
    const std::uint8_t truncated[] = {0x81};
    bool thrown = false;
    try {
        s7commplus::vlq::decode_u32(truncated, 1);
    } catch (const s7commplus::DecodeError& error) {
        thrown = error.status() == S7COMMPLUS_ERR_TRUNCATED;
    }
    assert(thrown);
    std::cout << "vlq tests passed\n";
    return 0;
}
