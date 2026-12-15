/* Blob oracle for integration/blob_test.py: loads the preset dictionaries from argv[1], then
 * reads `OP HEX` lines and answers each with one line:
 *   blob OFFSET HEX -> `ok TEXTHEX` or `err STATUS`  (s7commplus_decompress_blob)
 *   find HEX        -> `ok TEXTHEX`, `none` or `err STATUS` (s7commplus_find_and_decompress)
 *   headers HEX     -> `OFFSET:ADLER ...` (s7commplus_next_preset_header)
 *   stream KINDS HEX -> `OFFSET` or `none`, KINDS comma separated with `_` for spaces
 *                       (s7commplus_find_preset_stream) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "s7commplus/blob.h"
#include "s7commplus/client.h"

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t unhex(const char *hex, uint8_t *out) {
    size_t size = 0;
    while (hex_value(hex[0]) >= 0 && hex_value(hex[1]) >= 0) {
        out[size++] = (uint8_t)(hex_value(hex[0]) << 4 | hex_value(hex[1]));
        hex += 2;
    }
    return size;
}

static void print_text(const char *text, size_t size) {
    fputs("ok ", stdout);
    for (size_t i = 0; i < size; i++) printf("%02x", (unsigned char)text[i]);
    putchar('\n');
}

static char *next_word(char **cursor) {
    char *word = *cursor;
    while (*word == ' ') word++;
    char *end = word;
    while (*end != '\0' && *end != ' ' && *end != '\n' && *end != '\r') end++;
    *cursor = *end != '\0' ? end + 1 : end;
    *end = '\0';
    return word;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s ZLIB_DICTS_DIRECTORY < cases\n", argv[0]);
        return 2;
    }
    size_t loaded = 0;
    s7commplus_status status = s7commplus_load_zlib_dictionaries(argv[1], &loaded);
    if (status != S7COMMPLUS_OK || loaded != s7commplus_preset_count()) {
        fprintf(stderr, "loaded %zu dictionaries: %s\n", loaded, s7commplus_status_string(status));
        return 1;
    }
    size_t capacity = 1 << 16;
    char *line = malloc(capacity);
    uint8_t *data = NULL;
    if (line == NULL) return 1;
    size_t length = 0;
    int c;
    for (;;) {
        length = 0;
        while ((c = getchar()) != EOF && c != '\n') {
            if (length + 2 > capacity) {
                capacity *= 2;
                char *bigger = realloc(line, capacity);
                if (bigger == NULL) return 1;
                line = bigger;
            }
            line[length++] = (char)c;
        }
        if (length == 0 && c == EOF) break;
        line[length] = '\0';
        free(data);
        data = malloc(length / 2 + 1);
        if (data == NULL) return 1;
        char *cursor = line;
        const char *op = next_word(&cursor);
        if (strcmp(op, "blob") == 0) {
            size_t offset = strtoul(next_word(&cursor), NULL, 10);
            size_t size = unhex(next_word(&cursor), data);
            char *text = NULL;
            size_t text_size = 0;
            status = s7commplus_decompress_blob(data, size, offset, &text, &text_size);
            if (status == S7COMMPLUS_OK) print_text(text, text_size);
            else printf("err %d\n", (int)status);
            s7commplus_free(text);
        } else if (strcmp(op, "find") == 0) {
            size_t size = unhex(next_word(&cursor), data);
            char *text = NULL;
            size_t text_size = 0;
            status = s7commplus_find_and_decompress(data, size, &text, &text_size);
            if (status != S7COMMPLUS_OK) printf("err %d\n", (int)status);
            else if (text == NULL) puts("none");
            else print_text(text, text_size);
            s7commplus_free(text);
        } else if (strcmp(op, "headers") == 0) {
            size_t size = unhex(next_word(&cursor), data);
            size_t position = 0;
            const s7commplus_preset *preset;
            const char *separator = "";
            while (s7commplus_next_preset_header(data, size, &position, &preset)) {
                printf("%s%zu:%08x", separator, position, (unsigned)preset->adler);
                separator = " ";
                position++;
            }
            putchar('\n');
        } else if (strcmp(op, "stream") == 0) {
            char *kinds_text = next_word(&cursor);
            const char *kinds[32];
            size_t kind_count = 0;
            for (char *k = strtok(kinds_text, ","); k != NULL && kind_count < 32; k = strtok(NULL, ",")) {
                for (char *p = k; *p != '\0'; p++) {
                    if (*p == '_') *p = ' ';
                }
                kinds[kind_count++] = k;
            }
            size_t size = unhex(next_word(&cursor), data);
            size_t offset;
            if (s7commplus_find_preset_stream(data, size, kinds, kind_count, &offset)) printf("%zu\n", offset);
            else puts("none");
        } else {
            puts("err unknown");
        }
        fflush(stdout);
    }
    free(data);
    free(line);
    s7commplus_clear_zlib_dictionaries();
    return 0;
}
