/* Decoder oracle for the s7commplus-lean conformance corpus: reads `KIND HEX` lines and
 * answers `ok RESULT CONSUMED` or `err`, as DecodeMain.lean does. Kinds this library
 * does not decode yet answer `err`. */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/buffer.h"
#include "../src/notification_internal.h"
#include "oracle_kinds.h"
#include "s7commplus/legitimation.h"
#include "s7commplus/notification.h"
#include "s7commplus/pvalue.h"
#include "s7commplus/typeinfo.h"
#include "s7commplus/vlq.h"

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

typedef struct entry {
    uint32_t reference;
    size_t index; /* of the item that set it last */
} entry;

/* Set `reference` to item `index`, as a Python dictionary assignment keeps the last. */
static void assign(entry *entries, size_t *count, uint32_t reference, size_t index) {
    for (size_t at = 0; at < *count; at++) {
        if (entries[at].reference == reference) {
            entries[at].index = index;
            return;
        }
    }
    entries[*count].reference = reference;
    entries[*count].index = index;
    (*count)++;
}

static int by_reference(const void *a, const void *b) {
    uint32_t left = ((const entry *)a)->reference, right = ((const entry *)b)->reference;
    return left < right ? -1 : left > right;
}

static int print_notification(const uint8_t *buffer, size_t size) {
    s7commplus_notification *n;
    size_t consumed;
    if (s7commplus_decode_notification(buffer, size, &n, &consumed) != S7COMMPLUS_OK) return 0;
    entry *values = calloc(n->item_count + 1, sizeof *values), *errors = calloc(n->item_count + 1, sizeof *errors);
    size_t value_count = 0, error_count = 0;
    if (values == NULL || errors == NULL) exit(1);
    for (size_t i = 0; i < n->item_count; i++) {
        uint8_t status = n->items[i].status;
        if (status == S7COMMPLUS_ITEM_VALUE || status == S7COMMPLUS_ITEM_VALUE_VLQ) {
            assign(values, &value_count, n->items[i].reference, i);
        } else {
            assign(errors, &error_count, n->items[i].reference, i);
        }
    }
    qsort(values, value_count, sizeof *values, by_reference);
    qsort(errors, error_count, sizeof *errors, by_reference);
    printf("ok %" PRIu32 ":%u:%" PRIu32 ":", n->subscription_id, n->credit_tick, n->sequence_number);
    if (n->has_timestamp) printf("%" PRIu64, n->timestamp_us);
    else putchar('-');
    printf(":%u:", n->change_counter);
    for (size_t i = 0; i < value_count; i++) {
        const s7commplus_notification_item *item = &n->items[values[i].index];
        printf("%s%" PRIu32 "=", i ? "," : "", item->reference);
        for (size_t j = 0; j < item->value_size; j++) printf("%02x", item->value[j]);
    }
    putchar(':');
    for (size_t i = 0; i < error_count; i++) {
        const s7commplus_notification_item *item = &n->items[errors[i].index];
        printf("%s%" PRIu32 "=%u", i ? "," : "", item->reference, item->status);
    }
    printf(" %zu\n", consumed);
    free(values);
    free(errors);
    s7commplus_notification_free(n);
    return 1;
}

static void answer(char *line, uint8_t *buffer) {
    size_t length = strlen(line);
    while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == '\r' || line[length - 1] == ' ')) {
        line[--length] = '\0';
    }
    char *hex = strchr(line, ' ');
    size_t size = 0;
    if (hex != NULL) {
        *hex++ = '\0';
        if (strchr(hex, ' ') != NULL || strlen(hex) % 2 != 0) {
            puts("err");
            return;
        }
        for (size_t index = 0; hex[2 * index] != '\0'; index++) {
            int high = hex_value(hex[2 * index]), low = hex_value(hex[2 * index + 1]);
            if (high < 0 || low < 0) {
                puts("err");
                return;
            }
            buffer[size++] = (uint8_t)(high * 16 + low);
        }
    }
    size_t consumed;
    s7cp_buf result;
    s7cp_buf_init(&result);
    int handled = s7cp_oracle_kind(line, buffer, size, &result, &consumed);
    if (handled >= 0) {
        if (handled == 1 && !result.failed) printf("ok %.*s %zu\n", (int)result.size, (const char *)result.data, consumed);
        else puts("err");
        s7cp_buf_free(&result);
        return;
    }
    s7cp_buf_free(&result);
    if (strcmp(line, "u32") == 0) {
        uint32_t value;
        if (s7commplus_vlq_decode_u32(buffer, size, &value, &consumed) == S7COMMPLUS_OK) {
            printf("ok %" PRIu32 " %zu\n", value, consumed);
            return;
        }
    } else if (strcmp(line, "u64") == 0) {
        uint64_t value;
        if (s7commplus_vlq_decode_u64(buffer, size, &value, &consumed) == S7COMMPLUS_OK) {
            printf("ok %" PRIu64 " %zu\n", value, consumed);
            return;
        }
    } else if (strcmp(line, "i32") == 0) {
        int32_t value;
        if (s7commplus_vlq_decode_i32(buffer, size, &value, &consumed) == S7COMMPLUS_OK) {
            printf("ok %" PRId32 " %zu\n", value, consumed);
            return;
        }
    } else if (strcmp(line, "pvalue") == 0) {
        s7commplus_pvalue value;
        if (s7commplus_pvalue_decode(buffer, size, &value, &consumed) == S7COMMPLUS_OK) {
            size_t length = s7commplus_pvalue_raw(&value, NULL, 0);
            fputs("ok ", stdout);
            if (value.data != NULL) {
                for (size_t index = 0; index < length; index++) printf("%02x", value.data[index]);
            } else {
                uint8_t raw[8];
                s7commplus_pvalue_raw(&value, raw, sizeof raw);
                for (size_t index = 0; index < length; index++) printf("%02x", raw[index]);
            }
            printf(" %zu\n", consumed);
            return;
        }
    } else if (strcmp(line, "challenge") == 0) {
        const uint8_t *challenge;
        size_t challenge_size;
        uint64_t return_value;
        if (s7commplus_decode_legitimation_challenge(buffer, size, &challenge, &challenge_size, &return_value) ==
            S7COMMPLUS_OK) {
            fputs("ok ", stdout);
            for (size_t index = 0; index < challenge_size; index++) printf("%02x", challenge[index]);
            puts(" 0");
            return;
        }
    } else if (strcmp(line, "level") == 0) {
        uint32_t level;
        uint64_t return_value;
        if (s7commplus_decode_protection_level(buffer, size, &level, &return_value) == S7COMMPLUS_OK) {
            printf("ok %" PRIu32 " 0\n", level);
            return;
        }
    } else if (strcmp(line, "mode") == 0) {
        printf("ok %s 0\n", s7commplus_legitimation_mode_name(s7commplus_session_version_legitimation_mode(buffer, size)));
        return;
    } else if (strcmp(line, "vartypes") == 0) {
        s7commplus_vartype *items;
        size_t count;
        if (s7commplus_decode_vartype_list(buffer, size, &items, &count, &consumed) == S7COMMPLUS_OK) {
            fputs("ok ", stdout);
            for (size_t i = 0; i < count; i++) {
                printf("%s%" PRIu32 ":%" PRIu32 ":%u:%u:%u", i ? ";" : "", items[i].lid, items[i].symbol_crc,
                       items[i].softdatatype, items[i].attribute_flags, items[i].bitoffset_flags);
            }
            printf(" %zu\n", consumed);
            free(items);
            return;
        }
    } else if (strcmp(line, "varnames") == 0) {
        s7commplus_varname *names;
        size_t count;
        if (s7commplus_decode_varname_list(buffer, size, &names, &count, &consumed) == S7COMMPLUS_OK) {
            fputs("ok ", stdout);
            for (size_t i = 0; i < count; i++) {
                if (i) putchar(',');
                for (size_t j = 0; j < names[i].size; j++) printf("%02x", names[i].name[j]);
            }
            printf(" %zu\n", consumed);
            free(names);
            return;
        }
    } else if (strcmp(line, "notification") == 0) {
        if (print_notification(buffer, size)) return;
    } else if (strcmp(line, "alarm") == 0) {
        s7cp_buf text;
        s7cp_buf_init(&text);
        if (s7cp_alarm_oracle_text(buffer, size, &text) == S7COMMPLUS_OK && !text.failed) {
            printf("ok %.*s %zu\n", (int)text.size, (const char *)text.data, size);
            s7cp_buf_free(&text);
            return;
        }
        s7cp_buf_free(&text);
    } else if (strcmp(line, "i64") == 0) {
        int64_t value;
        if (s7commplus_vlq_decode_i64(buffer, size, &value, &consumed) == S7COMMPLUS_OK) {
            printf("ok %" PRId64 " %zu\n", value, consumed);
            return;
        }
    }
    puts("err");
}

int main(void) {
    size_t capacity = 1 << 16;
    char *line = malloc(capacity);
    uint8_t *buffer = malloc(capacity / 2 + 1);
    if (line == NULL || buffer == NULL) return 1;
    for (;;) {
        size_t length = 0;
        int c;
        while ((c = getchar()) != EOF && c != '\n') {
            if (length + 2 >= capacity) {
                capacity *= 2;
                char *grown_line = realloc(line, capacity);
                uint8_t *grown_buffer = realloc(buffer, capacity / 2 + 1);
                if (grown_line == NULL || grown_buffer == NULL) return 1;
                line = grown_line;
                buffer = grown_buffer;
            }
            line[length++] = (char)c;
        }
        if (c == EOF && length == 0) break;
        line[length] = '\0';
        answer(line, buffer);
        if (c == EOF) break;
    }
    fflush(stdout);
    free(line);
    free(buffer);
    return 0;
}
