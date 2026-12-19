/* Known answers of the hashes and the cipher, and the legitimation helpers checked
 * against the Python reference (gijzelaerr/s7commplus-python at 417562b: legitimation.py
 * build_legacy_response, _build_legitimation_payload, build_new_response, and
 * _handshake.py _build_get_var_substreamed_payload, _build_set_variable_payload; hashlib,
 * hmac and cryptography for the primitives). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "codec.h"
#include "crypto.h"
#include "s7commplus/legitimation.h"

static int failures = 0;

#define CHECK(condition)                                                                  \
    do {                                                                                  \
        if (!(condition)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            failures++;                                                                   \
        }                                                                                 \
    } while (0)

static size_t from_hex(const char *hex, uint8_t *out) {
    size_t size = strlen(hex) / 2;
    for (size_t index = 0; index < size; index++) {
        unsigned value;
        sscanf(hex + 2 * index, "%2x", &value);
        out[index] = (uint8_t)value;
    }
    return size;
}

static void check_hex(const char *name, const uint8_t *data, size_t size, const char *hex) {
    uint8_t expected[2048];
    size_t expected_size = from_hex(hex, expected);
    if (size != expected_size || memcmp(data, expected, size) != 0) {
        fprintf(stderr, "%s: got ", name);
        for (size_t index = 0; index < size; index++) fprintf(stderr, "%02x", data[index]);
        fprintf(stderr, "\n%s: expected %s\n", name, hex);
        failures++;
    }
}

static void test_hashes(void) {
    static uint8_t long_input[1079];
    for (size_t i = 0; i < 1024; i++) long_input[i] = (uint8_t)i;
    memset(long_input + 1024, 'x', 55);
    uint8_t a119[119];
    memset(a119, 'a', sizeof a119);
    struct {
        const uint8_t *data;
        size_t size;
        const char *sha1, *sha256;
    } cases[] = {
        {(const uint8_t *)"", 0, "da39a3ee5e6b4b0d3255bfef95601890afd80709",
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {(const uint8_t *)"abc", 3, "a9993e364706816aba3e25717850c26c9cd0d89d",
         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
        {long_input, sizeof long_input, "16037365384870a8d05f068911caac81e0f31879",
         "415c3b5c395cb8896358cda2f03a8c43395029c22ed119c0e76617d75c9b65e9"},
        {a119, sizeof a119, "ee971065aaa017e0632a8ca6c77bb3bf8b1dfc56",
         "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t sha1[20], sha256[32];
        s7cp_sha1(cases[i].data, cases[i].size, sha1);
        s7cp_sha256(cases[i].data, cases[i].size, sha256);
        check_hex("sha1", sha1, sizeof sha1, cases[i].sha1);
        check_hex("sha256", sha256, sizeof sha256, cases[i].sha256);
    }
    uint8_t mac[32];
    const char *fox = "The quick brown fox jumps over the lazy dog";
    s7cp_hmac_sha256((const uint8_t *)"key", 3, (const uint8_t *)fox, strlen(fox), mac);
    check_hex("hmac", mac, sizeof mac, "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8");
    uint8_t long_key[131];
    memset(long_key, 0xaa, sizeof long_key);
    const char *rfc4231 = "Test Using Larger Than Block-Size Key - Hash Key First";
    s7cp_hmac_sha256(long_key, sizeof long_key, (const uint8_t *)rfc4231, strlen(rfc4231), mac);
    check_hex("hmac long key", mac, sizeof mac, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    uint8_t block_key[64], x200[200];
    for (size_t i = 0; i < 64; i++) block_key[i] = (uint8_t)i;
    memset(x200, 'x', sizeof x200);
    s7cp_hmac_sha256(block_key, sizeof block_key, x200, sizeof x200, mac);
    check_hex("hmac block key", mac, sizeof mac, "52fd44b1fdd78b34d0f057a61b148eaed55fa024e2a0422e5182887b367f7727");
}

static void test_aes(void) {
    uint8_t key[32], iv[16], block[16], out[16];
    for (size_t i = 0; i < 32; i++) key[i] = (uint8_t)i;
    for (size_t i = 0; i < 16; i++) iv[i] = (uint8_t)(16 + i), block[i] = (uint8_t)(0x11 * i);
    /* FIPS 197, appendix C.3. */
    s7cp_aes256_encrypt_block(key, block, out);
    check_hex("aes-256 block", out, sizeof out, "8ea2b7ca516745bfeafc49904b496089");
    struct {
        const char *plain, *cipher;
    } cases[] = {
        {"", "5a6e045708fb7196f02e553d02c3a692"},
        {"0123456789abcdef", "879adb94b99e35f6f6d9680548bb71d1a509dfb8c1d49c21bd828cbaa86365eb"},
        {"hello world", "eddf7dbf09859850e23890f192a44f93"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        s7cp_buf cipher;
        s7cp_buf_init(&cipher);
        s7cp_aes256_cbc_encrypt(key, iv, (const uint8_t *)cases[i].plain, strlen(cases[i].plain), &cipher);
        check_hex("aes-256-cbc", cipher.data, cipher.size, cases[i].cipher);
        s7cp_buf_free(&cipher);
    }
}

static void test_responses(void) {
    uint8_t challenge[20], oms[32], out[256];
    for (size_t i = 0; i < 20; i++) challenge[i] = (uint8_t)(i + 1);
    for (size_t i = 0; i < 32; i++) oms[i] = (uint8_t)(100 + i);
    CHECK(s7commplus_legacy_legitimation_response("secret", challenge, 20, out) == S7COMMPLUS_OK);
    check_hex("legacy", out, 20, "e4ebf91fa618ca12e1457ec6a749402a772d16e0");
    CHECK(s7commplus_legacy_legitimation_response("secret", challenge, 19, out) == S7COMMPLUS_ERR_MALFORMED);

    size_t size = s7commplus_legitimation_payload("secret", NULL, out, sizeof out);
    check_hex("payload", out, size,
              "001700009dd082bb5100040182bb520014000082bb5300140014e5e9fa1ba31ecd1ae84f75caaa474f3a663f05f400");
    CHECK(s7commplus_legitimation_payload("secret", "", NULL, 0) == size);
    size = s7commplus_legitimation_payload("p\xc3\xa4ssword", "admin", out, sizeof out);
    check_hex("payload with user", out, size,
              "001700009dd082bb5100040282bb520014000561646d696e82bb530014000970c3a47373776f726400");

    size = s7commplus_new_legitimation_response("secret", NULL, challenge, 20, oms, out, sizeof out);
    check_hex("new", out, size,
              "c63d08d1c37e95c0365db3fdcb9e21ee3b541d96bc085a10518431d695472b652a86dc795ba8d7ad6cb6c6361191ef07");
    size = s7commplus_new_legitimation_response("p\xc3\xa4ssword", "admin", challenge, 20, oms, out, sizeof out);
    check_hex("new with user", out, size,
              "54cb10f64fd41b0049a535022c87e4fe1bcd11fcc99eb970fbaa8b54e99756601b5a6ad1e965d57ef4530c24c32df71c");
    CHECK(s7commplus_new_legitimation_response("secret", NULL, challenge, 15, oms, out, sizeof out) == 0);
}

static void test_requests(void) {
    s7cp_buf buf;
    s7cp_buf_init(&buf);
    s7cp_encode_get_var_substreamed(&buf, 0x70000123u, 1842);
    check_hex("protection level request", buf.data, buf.size,
              "700001232004018e32000004e88969001200000000896a001300896b00040000000100000000");
    s7cp_buf_clear(&buf);
    s7cp_encode_get_var_substreamed(&buf, 0x70000123u, 303);
    check_hex("challenge request", buf.data, buf.size,
              "70000123200401822f000004e88969001200000000896a001300896b00040000000100000000");
    s7cp_buf_clear(&buf);
    uint8_t value[23] = {0x10, 0x02, 20};
    for (size_t i = 0; i < 20; i++) value[3 + i] = (uint8_t)i;
    s7cp_encode_set_variable(&buf, 0x70000123u, 304, value, sizeof value);
    check_hex("legacy response request", buf.data, buf.size,
              "70000123018230100214000102030405060708090a0b0c0d0e0f10111213000004e88969001200000000896a001300896b000400000000"
              "000000");
    s7cp_buf_free(&buf);
}

static void test_decoders(void) {
    uint8_t data[64];
    const uint8_t *challenge;
    size_t challenge_size;
    uint64_t return_value;
    uint32_t level;
    /* The emulator's reply: return value 0, a zero marker, a USINT array. */
    size_t size = from_hex("00001002140102030405060708090a0b0c0d0e0f1011121314", data);
    CHECK(s7commplus_decode_legitimation_challenge(data, size, &challenge, &challenge_size, &return_value) ==
          S7COMMPLUS_OK);
    CHECK(challenge_size == 20 && challenge[0] == 1 && challenge[19] == 20);
    for (size_t cut = 0; cut < size; cut++) {
        CHECK(s7commplus_decode_legitimation_challenge(data, cut, &challenge, &challenge_size, &return_value) !=
              S7COMMPLUS_OK);
    }
    size = from_hex("8180808080808000", data); /* a refusal */
    CHECK(s7commplus_decode_legitimation_challenge(data, size, &challenge, &challenge_size, &return_value) ==
          S7COMMPLUS_ERR_PLC);
    size = from_hex("00000004030000", data);
    CHECK(s7commplus_decode_protection_level(data, size, &level, &return_value) == S7COMMPLUS_OK && level == 3);
    size = from_hex("0000100214", data);
    CHECK(s7commplus_decode_protection_level(data, size, &level, &return_value) == S7COMMPLUS_ERR_MALFORMED);

    CHECK(s7commplus_legitimation_credentials_refused(22));
    CHECK(s7commplus_legitimation_credentials_refused(0xff8a));
    CHECK(s7commplus_legitimation_credentials_refused(0x2605990006990016ull));
    CHECK(s7commplus_legitimation_credentials_refused(0x80008318ffffff9cull));
    CHECK(!s7commplus_legitimation_credentials_refused(0));
    CHECK(!s7commplus_legitimation_credentials_refused(0x8000000000000013ull));
}

static void test_modes(void) {
    struct {
        const char *device;
        s7commplus_legitimation_mode mode;
    } cases[] = {
        {"1;6ES7 512-1DK01-0AB0 ;V2.9", S7COMMPLUS_LEGITIMATION_LEGACY},
        {"1;6ES7 512-1DK01-0AB0 ;V3.1", S7COMMPLUS_LEGITIMATION_NEW},
        {"1;6ES7 512-1DK01-0AB0 ;V2.8", S7COMMPLUS_LEGITIMATION_NONE},
        {"1;6ES7 215-1AG40-0XB0 ;V4.7", S7COMMPLUS_LEGITIMATION_NEW},
        {"1;6ES7 215-1AG40-0XB0 ;V4.3", S7COMMPLUS_LEGITIMATION_LEGACY},
        {"1;6ES7 215-1AG40-0XB0 ;V4.2", S7COMMPLUS_LEGITIMATION_NONE},
        {"1;6ES7 212-1AE50-0XB0 ;V1.0", S7COMMPLUS_LEGITIMATION_NEW},
        {"1;6ES7 672-7FC01-0YA0;V21.9", S7COMMPLUS_LEGITIMATION_LEGACY},
        {"1;6ES7 672-7FC01-0YA0;V21.8", S7COMMPLUS_LEGITIMATION_NONE},
        {"1;6ES7 SIM-01500-APLC;S4.1", S7COMMPLUS_LEGITIMATION_NEW},
        {"1;6FC5 518-4FP00-5AB1;V3.1", S7COMMPLUS_LEGITIMATION_NEW},
        {"1;6FC5 317-4AA01-0AB0;V2.9", S7COMMPLUS_LEGITIMATION_LEGACY},
        {"1;6FC5 371-0AA30-0AA0;V3.1", S7COMMPLUS_LEGITIMATION_NONE},
        {"1;6ES7 512-1DK01-0AB0 ;V3.12345", S7COMMPLUS_LEGITIMATION_NONE},
        {"1;6ES7 512-1DK01-0AB0 ;V3.1\n", S7COMMPLUS_LEGITIMATION_NONE},
        {"6ES7 512-1DK01-0AB0 ;V3.1", S7COMMPLUS_LEGITIMATION_NONE},
        /* S7-1200 G2 numbers without "50-0XB0", and SIPLUS RAIL (TIA Portal V21.1 catalog). */
        {"1;6ES7 216-1AL51-0XB0;V4.2", S7COMMPLUS_LEGITIMATION_NEW},
        {"1;6ES7 217-1AM51-0XB0 ;V4.2", S7COMMPLUS_LEGITIMATION_NEW},
        {"1;6AG1 214-1AH50-7XB0;V4.2", S7COMMPLUS_LEGITIMATION_NEW},
        {"1;6AG1 214-1AF50-2XB0;V4.2", S7COMMPLUS_LEGITIMATION_NEW},
        {"1;6AG2 214-1HH50-4XB0;V4.1", S7COMMPLUS_LEGITIMATION_NEW},
        {"1; 6ag1 214-1ah50-7xb0;V4.2", S7COMMPLUS_LEGITIMATION_NEW},
        {"1;6AG2 212-1AE40-1XB0;V4.2", S7COMMPLUS_LEGITIMATION_NONE},
        {"1;6AG2 214-1AG40-1XB0;V4.7", S7COMMPLUS_LEGITIMATION_NEW},
        {"1;6AG2 516-3FP03-4AB0;V3.0", S7COMMPLUS_LEGITIMATION_LEGACY},
        {"1;6AG2 516-3FP03-4AB0;V4.2", S7COMMPLUS_LEGITIMATION_NEW},
        {"1;6AG1 214-1AG40-2XB0;V4.2", S7COMMPLUS_LEGITIMATION_NONE},
        {"1;60S7 212-1AE50-0XB0 ;V1.0", S7COMMPLUS_LEGITIMATION_NONE},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        s7commplus_legitimation_mode mode =
            s7commplus_decide_legitimation_mode(cases[i].device, strlen(cases[i].device));
        if (mode != cases[i].mode) {
            fprintf(stderr, "mode of %s: got %d, expected %d\n", cases[i].device, mode, cases[i].mode);
            failures++;
        }
    }
}

int main(void) {
    test_hashes();
    test_aes();
    test_responses();
    test_requests();
    test_decoders();
    test_modes();
    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    puts("legitimation: ok");
    return 0;
}
