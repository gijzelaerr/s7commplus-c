/* Blob oracle for integration/blob_test.py: loads the preset dictionaries from argv[1], then
 * reads `OP HEX` lines and answers each with one line:
 *   blob OFFSET HEX -> `ok TEXTHEX` or `err STATUS`  (s7commplus_decompress_blob)
 *   find HEX        -> `ok TEXTHEX`, `none` or `err STATUS` (s7commplus_find_and_decompress)
 *   headers HEX     -> `OFFSET:ADLER ...` (s7commplus_next_preset_header)
 *   stream KINDS HEX -> `OFFSET` or `none`, KINDS comma separated with `_` for spaces
 *                       (s7commplus_find_preset_stream)
 *   props RID HEX   -> the block properties as integration/block_test.py prints them, or `err`
 *   xml HEX         -> the element tree of UTF-8 text, or `err` (the internal XML reader)
 *   comments MAXC MAXD HEX [NAMEHEX...] -> `ok LANGS | ENTRIES | QUERIES` or `err STATUS`
 *                       (s7commplus_collect_comments): LANGS the languages present, each
 *                       entry NAME@LANG:TEXT,..., and for each query FIND@LANG:TEXT,...
 *                       (s7commplus_comments_find and s7commplus_comments_languages)
 * Text goes out as hex; an absent value as `-`. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/xml.h"
#include "s7commplus/blob.h"
#include "s7commplus/block.h"
#include "s7commplus/client.h"
#include "s7commplus/comments.h"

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

static void hex_text(const char *text) {
    if (text == NULL) {
        putchar('-');
        return;
    }
    if (*text == '\0') putchar('=');
    for (; *text != '\0'; text++) printf("%02x", (unsigned char)*text);
}

static void number_field(int has, unsigned long long value) {
    if (has) printf("%llu", value);
    else putchar('-');
}

static void texts_field(const s7commplus_block_text *texts, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (i > 0) putchar(',');
        hex_text(texts[i].language);
        putchar(':');
        hex_text(texts[i].text);
    }
}

static void print_properties(const s7commplus_block_properties *p) {
    hex_text(p->name);
    putchar('|');
    number_field(p->has_number, p->number);
    putchar('|');
    number_field(p->has_language, p->language);
    putchar('|');
    number_field(p->has_load_memory, p->load_memory);
    putchar('|');
    number_field(p->has_work_memory, p->work_memory);
    putchar('|');
    number_field(p->has_block_modified, p->block_modified_ns);
    putchar('|');
    number_field(p->has_interface_modified, p->interface_modified_ns);
    putchar('|');
    number_field(p->has_data_modified, p->data_modified_ns);
    putchar('|');
    number_field(p->has_last_loaded, p->last_loaded_ns);
    putchar('|');
    texts_field(p->titles, p->title_count);
    putchar('|');
    texts_field(p->comments, p->comment_count);
    putchar('|');
    hex_text(p->author);
    putchar('|');
    hex_text(p->family);
    putchar('|');
    hex_text(p->user_defined_id);
    putchar('|');
    hex_text(p->version);
    putchar('|');
    fputs(p->block_type != NULL ? p->block_type : "-", stdout);
    putchar('|');
    const char *kind = s7commplus_db_kind_name(p->db_kind);
    fputs(kind != NULL ? kind : "-", stdout);
    putchar('|');
    hex_text(p->db_type_name);
    putchar('|');
    if (p->has_db_type_number) printf("%lld", (long long)p->db_type_number);
    else putchar('-');
    putchar('|');
    hex_text(p->datablock_type);
    putchar('|');
    number_field(p->has_type_info_rid, p->type_info_rid);
    printf("|%d\n", p->is_failsafe != 0);
}

static void print_node(const s7cp_xml_node *node) {
    putchar('(');
    if (node->qualified) putchar('*');
    else hex_text(node->name);
    for (size_t i = 0; i < node->attr_count; i++) {
        putchar(' ');
        if (strchr(node->attrs[i].name, ':') != NULL) putchar('*');
        else hex_text(node->attrs[i].name);
        putchar('=');
        hex_text(node->attrs[i].value);
    }
    putchar(' ');
    hex_text(node->text);
    for (size_t i = 0; i < node->child_count; i++) print_node(&node->children[i]);
    putchar(')');
    hex_text(node->tail);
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
        } else if (strcmp(op, "props") == 0) {
            uint32_t rid = (uint32_t)strtoul(next_word(&cursor), NULL, 0);
            size_t size = unhex(next_word(&cursor), data);
            s7commplus_block_properties properties;
            status = s7commplus_parse_block_properties(data, size, rid, &properties);
            if (status != S7COMMPLUS_OK) {
                printf("err %d\n", (int)status);
            } else {
                print_properties(&properties);
                s7commplus_block_properties_free(&properties);
            }
        } else if (strcmp(op, "comments") == 0) {
            size_t max_comments = strtoul(next_word(&cursor), NULL, 10);
            size_t max_depth = strtoul(next_word(&cursor), NULL, 10);
            size_t size = unhex(next_word(&cursor), data);
            s7commplus_comments comments;
            status = s7commplus_collect_comments(data, size, max_comments, max_depth, &comments);
            if (status != S7COMMPLUS_OK) {
                printf("err %d\n", (int)status);
            } else {
                fputs("ok", stdout);
                for (size_t i = 0; i < comments.language_count; i++) {
                    putchar(' ');
                    hex_text(comments.languages[i]);
                }
                fputs(" |", stdout);
                for (size_t i = 0; i < comments.count; i++) {
                    putchar(' ');
                    hex_text(comments.entries[i].name);
                    for (size_t k = 0; k < comments.entries[i].text_count; k++) {
                        putchar(k == 0 ? '@' : ',');
                        hex_text(comments.entries[i].texts[k].language);
                        putchar(':');
                        hex_text(comments.entries[i].texts[k].text);
                    }
                }
                fputs(" |", stdout);
                s7commplus_comment_text *found = calloc(comments.language_count + 1, sizeof *found);
                for (;;) {
                    char *query_hex = next_word(&cursor);
                    if (*query_hex == '\0' || found == NULL) break;
                    uint8_t *query = malloc(strlen(query_hex) / 2 + 1);
                    if (query == NULL) break;
                    query[unhex(query_hex, query)] = 0;
                    putchar(' ');
                    hex_text(s7commplus_comments_find(&comments, (const char *)query, NULL));
                    size_t count = s7commplus_comments_languages(&comments, (const char *)query, found,
                                                                 comments.language_count);
                    for (size_t k = 0; k < count; k++) {
                        putchar(k == 0 ? '@' : ',');
                        hex_text(found[k].language);
                        putchar(':');
                        hex_text(found[k].text);
                    }
                    free(query);
                }
                free(found);
                putchar('\n');
                s7commplus_comments_free(&comments);
            }
        } else if (strcmp(op, "xml") == 0) {
            size_t size = unhex(next_word(&cursor), data);
            s7cp_xml_node *root = NULL;
            status = s7cp_xml_parse((const char *)data, size, &root);
            if (status != S7COMMPLUS_OK) {
                printf("err %d\n", (int)status);
            } else {
                print_node(root);
                putchar('\n');
                s7cp_xml_free(root);
            }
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
