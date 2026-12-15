/* zlib decompression without the (LGPL, not shipped) preset dictionaries: the deflate
 * decoder with a made-up dictionary, standard zlib streams and the header scans. Vectors
 * from CPython's zlib; integration/blob_test.py checks the preset streams against the
 * Python client with the real dictionaries. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "inflate.h"
#include "s7commplus/blob.h"
#include "s7commplus/client.h"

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

static const char DICTIONARY[] = "<Root><Member Name=\"\" Type=\"\"/></Root>";
static const char TEXT[] = "<Root><Member Name=\"Speed\" Type=\"Int\"/><Member Name=\"Temp\" Type=\"Real\"/></Root>";
/* zlib.compressobj(wbits=-15, zdict=DICTIONARY) of TEXT */
static const char RAW_WITH_DICTIONARY[] = "b3c1a22ab820353505a6d433af04a41a4541486a6e014c3e28353107611c00";

static void test_inflate_with_dictionary(void) {
    uint8_t in[64];
    size_t size = from_hex(RAW_WITH_DICTIONARY, in);
    s7cp_buf out;
    s7cp_buf_init(&out);
    s7cp_buf_append(&out, "kept", 4);
    size_t consumed = 0;
    CHECK(s7cp_inflate(in, size, (const uint8_t *)DICTIONARY, strlen(DICTIONARY), 1 << 20, &out, &consumed) ==
          S7CP_INFLATE_DONE);
    CHECK(consumed == size);
    CHECK(out.size == 4 + strlen(TEXT) && memcmp(out.data, "kept", 4) == 0 &&
          memcmp(out.data + 4, TEXT, strlen(TEXT)) == 0);

    /* Without the dictionary the first match reaches before the window. */
    s7cp_buf_clear(&out);
    CHECK(s7cp_inflate(in, size, NULL, 0, 1 << 20, &out, NULL) == S7CP_INFLATE_CORRUPT);
    /* Cut short: what was decoded stays. */
    s7cp_buf_clear(&out);
    CHECK(s7cp_inflate(in, size - 3, (const uint8_t *)DICTIONARY, strlen(DICTIONARY), 1 << 20, &out, NULL) ==
          S7CP_INFLATE_TRUNCATED);
    CHECK(out.size > 0 && out.size < strlen(TEXT) && memcmp(out.data, TEXT, out.size) == 0);
    /* The output limit. */
    s7cp_buf_clear(&out);
    CHECK(s7cp_inflate(in, size, (const uint8_t *)DICTIONARY, strlen(DICTIONARY), 10, &out, NULL) ==
          S7CP_INFLATE_TOO_LARGE);
    /* Block type 3 does not exist. */
    const uint8_t reserved[] = {0x07};
    s7cp_buf_clear(&out);
    CHECK(s7cp_inflate(reserved, 1, NULL, 0, 100, &out, NULL) == S7CP_INFLATE_CORRUPT);
    /* A stored block whose length and complement disagree. */
    const uint8_t stored[] = {0x01, 0x03, 0x00, 0xfc, 0xfe, 'a', 'b', 'c'};
    s7cp_buf_clear(&out);
    CHECK(s7cp_inflate(stored, sizeof stored, NULL, 0, 100, &out, NULL) == S7CP_INFLATE_CORRUPT);
    s7cp_buf_free(&out);
}

static void check_text(const char *hex, size_t offset, s7commplus_status want, const char *want_text) {
    uint8_t in[128];
    size_t size = from_hex(hex, in);
    char *text = NULL;
    size_t text_size = 0;
    s7commplus_status status = s7commplus_decompress_blob(in, size, offset, &text, &text_size);
    if (status != want) {
        fprintf(stderr, "decompress %s: status %d, expected %d\n", hex, (int)status, (int)want);
        failures++;
    } else if (want_text != NULL) {
        CHECK(text != NULL && text_size == strlen(want_text) && strcmp(text, want_text) == 0);
    } else {
        CHECK(text == NULL);
    }
    s7commplus_free(text);
}

static void test_standard_streams(void) {
    check_text("78da732f3abce7f0fc54000f4f0400", 0, S7COMMPLUS_OK, "Gr\xc3\xbc\xc3\x9f" "e");
    check_text("00ff78da732f3abce7f0fc54000f4f0400ffff", 2, S7COMMPLUS_OK, "Gr\xc3\xbc\xc3\x9f" "e");
    check_text("7801010300fcff616263024d0127", 0, S7COMMPLUS_OK, "abc");    /* stored */
    check_text("7801010300fcff616263024d0128", 0, S7COMMPLUS_ERR_MALFORMED, NULL); /* Adler-32 */
    check_text("7801010300fcff616263024d01", 0, S7COMMPLUS_ERR_TRUNCATED, NULL);
    check_text("7801010300fcff6162", 0, S7COMMPLUS_ERR_TRUNCATED, NULL);
    check_text("78dafb0f0001000100", 0, S7COMMPLUS_ERR_MALFORMED, NULL); /* "\xff" is not UTF-8 */
    check_text("7802010300fcff616263024d0127", 0, S7COMMPLUS_ERR_MALFORMED, NULL); /* FCHECK */
    check_text("88", 0, S7COMMPLUS_ERR_TRUNCATED, NULL);
    check_text("", 0, S7COMMPLUS_ERR_TRUNCATED, NULL);
    /* A preset header whose dictionary is not loaded, and one that is not known. */
    check_text("787d3c55436a0300", 0, S7COMMPLUS_ERR_UNSUPPORTED, NULL);
    check_text("787d123456780300", 0, S7COMMPLUS_ERR_UNSUPPORTED, NULL);
}

static void test_find(void) {
    uint8_t in[128];
    /* The preset stream fails (no dictionary), then 78 01 is tried. */
    size_t size = from_hex("00787d3c55436a03007801010300fcff616263024d0127", in);
    char *text = NULL;
    CHECK(s7commplus_find_and_decompress(in, size, &text, NULL) == S7COMMPLUS_OK && text != NULL &&
          strcmp(text, "abc") == 0);
    s7commplus_free(text);
    size = from_hex("0001020378", in);
    CHECK(s7commplus_find_and_decompress(in, size, &text, NULL) == S7COMMPLUS_OK && text == NULL);
}

static void test_presets(void) {
    CHECK(s7commplus_preset_count() == 19);
    CHECK(s7commplus_preset_at(19) == NULL);
    for (size_t i = 1; i < s7commplus_preset_count(); i++) {
        CHECK(s7commplus_preset_at(i - 1)->adler < s7commplus_preset_at(i)->adler);
    }
    const s7commplus_preset *preset = s7commplus_preset_lookup(0x66052b13u);
    CHECK(preset != NULL && strcmp(preset->kind, "DebugInfo IntfDesc") == 0 && preset->version == 0x98000001u);
    CHECK(s7commplus_preset_lookup(0x12345678u) == NULL);
    CHECK(!s7commplus_has_zlib_dictionary(0x3c55436au));
    /* Only a known dictionary can be added. */
    CHECK(s7commplus_add_zlib_dictionary((const uint8_t *)"Wikipedia", 9) == S7COMMPLUS_ERR_ARGUMENT);
    size_t loaded = 99;
    CHECK(s7commplus_load_zlib_dictionaries("no/such/directory", &loaded) == S7COMMPLUS_OK && loaded == 0);

    /* Preset headers at 1, 15 and 21 (78 7d and 78 bb have FDICT and a valid FCHECK); the
     * one at 8 names no known dictionary. */
    uint8_t in[64];
    size_t size = from_hex("78787d3c55436a00787d1234567800787dce9b821b78bbfd69ac7478", in);
    size_t position = 0;
    const s7commplus_preset *found = NULL;
    CHECK(s7commplus_next_preset_header(in, size, &position, &found) && position == 1 && found->adler == 0x3c55436au);
    position++;
    CHECK(s7commplus_next_preset_header(in, size, &position, &found) && position == 15 && found->adler == 0xce9b821bu);
    position++;
    CHECK(s7commplus_next_preset_header(in, size, &position, &found) && position == 21 && found->adler == 0xfd69ac74u);
    position++;
    CHECK(!s7commplus_next_preset_header(in, size, &position, &found));

    const char *kinds[] = {"NWT", "LineComm"};
    size_t offset = 0;
    CHECK(s7commplus_find_preset_stream(in, size, kinds, 2, &offset) && offset == 21);
    CHECK(s7commplus_find_preset_stream(in, size, kinds + 1, 1, &offset) && offset == 1);
    const char *none[] = {"BodyDesc"};
    CHECK(!s7commplus_find_preset_stream(in, size, none, 1, &offset));
}

int main(void) {
    test_inflate_with_dictionary();
    test_standard_streams();
    test_find();
    test_presets();
    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    puts("blob: ok");
    return 0;
}
