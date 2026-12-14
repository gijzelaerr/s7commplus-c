// The C++ wrapper without a PLC: errors become exceptions, PValues decode and encode.
#include <cstdio>
#include <vector>

#include "s7commplus/s7commplus.hpp"

#define CHECK(condition)                                                                 \
    do {                                                                                 \
        if (!(condition)) {                                                              \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            return 1;                                                                    \
        }                                                                                \
    } while (0)

int main() {
    s7commplus::Client client;
    CHECK(!client.connected());
    try {
        client.db_read(1, 0, 4);
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }
    try {
        s7commplus::ConnectOptions options;
        client.connect(options);  // no host
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_ARGUMENT);
    }

    const std::vector<std::uint8_t> encoded = s7commplus::encode_number(S7COMMPLUS_DT_DINT, static_cast<std::uint64_t>(-2));
    auto decoded = s7commplus::decode_pvalue(encoded.data(), encoded.size());
    CHECK(decoded.consumed == encoded.size());
    CHECK(decoded.value.raw() == (std::vector<std::uint8_t>{0xff, 0xff, 0xff, 0xfe}));
    try {
        const std::uint8_t array[] = {0x10, 0x02, 0x00};
        s7commplus::decode_pvalue(array, sizeof array);
        CHECK(false);
    } catch (const s7commplus::DecodeError& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_UNSUPPORTED);
    }
    std::puts("client C++ tests passed");
    return 0;
}
