/* The checks must run in release builds too. */
#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "s7commplus/vlq.h"

int main(void) {
    uint32_t u32;
    int32_t i32;
    uint64_t u64;
    int64_t i64;
    size_t consumed;
    const uint8_t two_groups[] = {0x81, 0x00};
    assert(s7commplus_vlq_decode_u32(two_groups, 2, &u32, &consumed) == S7COMMPLUS_OK && u32 == 128 && consumed == 2);
    const uint8_t minus_64[] = {0x40};
    assert(s7commplus_vlq_decode_i32(minus_64, 1, &i32, &consumed) == S7COMMPLUS_OK && i32 == -64 && consumed == 1);
    const uint8_t six_continuing[] = {0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
    assert(s7commplus_vlq_decode_u32(six_continuing, 6, &u32, &consumed) == S7COMMPLUS_ERR_TOO_LONG);
    assert(s7commplus_vlq_decode_u32(two_groups, 1, &u32, &consumed) == S7COMMPLUS_ERR_TRUNCATED);
    const uint8_t nine[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    assert(s7commplus_vlq_decode_u64(nine, 9, &u64, &consumed) == S7COMMPLUS_OK && u64 == UINT64_MAX && consumed == 9);
    assert(s7commplus_vlq_decode_i64(nine, 9, &i64, &consumed) == S7COMMPLUS_OK && i64 == -1 && consumed == 9);
    puts("vlq tests passed");
    return 0;
}
