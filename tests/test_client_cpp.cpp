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
    CHECK(client.protection_level() == -1);
    try {
        client.authenticate("secret");
        CHECK(false);
    } catch (const s7commplus::Error& error) {
        CHECK(error.status() == S7COMMPLUS_ERR_NOT_CONNECTED);
    }
    CHECK(s7commplus::decide_legitimation_mode("1;6ES7 512-1DK01-0AB0 ;V2.9") == s7commplus::LegitimationMode::Legacy);
    const std::vector<std::uint8_t> challenge(20, 0x01);
    CHECK(s7commplus::legacy_legitimation_response("secret", challenge).size() == 20);
    const std::uint8_t oms[32] = {};
    CHECK(s7commplus::new_legitimation_response("secret", "", challenge, oms).size() == 48);
    const std::uint8_t level_reply[] = {0x00, 0x00, 0x04, 0x02};
    CHECK(s7commplus::decode_protection_level(level_reply, sizeof level_reply) == 2);

    std::puts("client C++ tests passed");
    return 0;
}
