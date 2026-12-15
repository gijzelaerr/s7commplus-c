/* A command-line client over the C API, also used by the emulator tests.
 *
 *   s7commplus-cli [OPTIONS] HOST PORT COMMAND [ARGS...]
 *
 * Options: --tls, --ca FILE, --cert FILE, --key FILE, --pin SHA256HEX, --timeout MS,
 *          --tsap NAME, --max-items N, --max-bytes N, --user NAME
 * The password to legitimate with after connecting (TLS only) comes from the
 * S7COMMPLUS_PASSWORD environment variable, so that it stays out of the process list.
 * Commands:
 *   info                                   protocol version, session id, TLS, device,
 *                                          protection level
 *   authenticate [USER]                    legitimate with each line of standard input
 *                                          as a password, in order; one line per
 *                                          attempt: "ok LEVEL" or "refused"
 *   read DB START SIZE                     hex of the bytes
 *   write DB START HEX
 *   read-multi DB:START:SIZE...            one line per item: hex, or "error 0x..."
 *   write-multi DB:START:HEX...            one line per item: "ok" or "error 0x..."
 *   area-read AREA START SIZE              AREA: I, Q, M or a number
 *   area-write AREA START HEX
 *   read-symbolic AREA LID,LID,... [CRC]   AREA: a number (0x8A0E0001 for DB1)
 *   write-symbolic AREA LID,LID,... TYPE VALUE   TYPE: a datatype number; VALUE: an integer
 *                                          (bits for REAL and LREAL)
 *   explore ID [ATTR,ATTR,...]             hex of the reply payload
 *   objects                                one line per program object: RID, class id,
 *                                          block number (or -) and name, tab-separated
 *   datablocks                             the same for the data blocks
 *   browse                                 one line per tag, tab-separated: name, access
 *                                          sequence, datatype, optimized byte and bit,
 *                                          standard byte and bit, symbol CRC, string
 *                                          length, array dimensions (LOWER:COUNT,...)
 *
 * Exit status: 0 on success, 1 on a failure, 2 on a usage error. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "s7commplus/client.h"

static int usage(void) {
    fputs("usage: s7commplus-cli [--tls] [--ca FILE] [--cert FILE] [--key FILE] [--pin HEX] [--timeout MS]\n"
          "                      [--tsap NAME] [--max-items N] [--max-bytes N] [--user NAME]\n"
          "                      HOST PORT COMMAND [ARGS...]\n",
          stderr);
    return 2;
}

static unsigned long long number(const char *text, int *ok) {
    char *end;
    unsigned long long value = strtoull(text, &end, 0);
    if (*text == '\0' || *end != '\0') *ok = 0;
    return value;
}

static void print_hex(const uint8_t *data, size_t size) {
    for (size_t index = 0; index < size; index++) printf("%02x", data[index]);
    putchar('\n');
}

static int parse_hex(const char *text, uint8_t **out, size_t *size) {
    size_t length = strlen(text);
    if (length % 2 != 0) return 0;
    *size = length / 2;
    *out = malloc(*size + 1);
    if (*out == NULL) return 0;
    for (size_t index = 0; index < *size; index++) {
        unsigned value;
        if (sscanf(text + 2 * index, "%2x", &value) != 1) {
            free(*out);
            return 0;
        }
        (*out)[index] = (uint8_t)value;
    }
    return 1;
}

static int parse_area(const char *text, uint32_t *area) {
    int ok = 1;
    if (strcmp(text, "I") == 0) *area = S7COMMPLUS_AREA_I;
    else if (strcmp(text, "Q") == 0) *area = S7COMMPLUS_AREA_Q;
    else if (strcmp(text, "M") == 0) *area = S7COMMPLUS_AREA_M;
    else *area = (uint32_t)number(text, &ok);
    return ok;
}

static size_t parse_lids(const char *text, uint32_t *lids, size_t capacity, int *ok) {
    size_t count = 0;
    char *copy = malloc(strlen(text) + 1);
    if (copy == NULL) {
        *ok = 0;
        return 0;
    }
    strcpy(copy, text);
    for (char *part = strtok(copy, ","); part != NULL; part = strtok(NULL, ",")) {
        if (count == capacity) {
            *ok = 0;
            break;
        }
        lids[count++] = (uint32_t)number(part, ok);
    }
    free(copy);
    return count;
}

static int failure(s7commplus_client *client, s7commplus_status status) {
    fprintf(stderr, "error: %s (%s)\n", s7commplus_client_last_error(client), s7commplus_status_string(status));
    return 1;
}

static int run(s7commplus_client *client, int argc, char **argv) {
    const char *command = argv[0];
    int ok = 1;
    s7commplus_status status;
    if (strcmp(command, "info") == 0 && argc == 1) {
        printf("protocol V%d\nsession 0x%08x\ntls %s\ndevice %s\nprotection %ld\n",
               s7commplus_client_protocol_version(client), s7commplus_client_session_id(client),
               s7commplus_client_tls_active(client) ? "yes" : "no", s7commplus_client_device_string(client),
               s7commplus_client_protection_level(client));
        return 0;
    }
    if ((strcmp(command, "objects") == 0 || strcmp(command, "datablocks") == 0) && argc == 1) {
        s7commplus_program_object *objects;
        size_t count;
        status = command[0] == 'o' ? s7commplus_program_objects(client, &objects, &count)
                                   : s7commplus_list_datablocks(client, &objects, &count);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        for (size_t i = 0; i < count; i++) {
            printf("%08x\t%u\t", objects[i].rid, objects[i].class_id);
            if (objects[i].has_block_number || s7commplus_program_object_is_datablock(&objects[i])) {
                printf("%u", s7commplus_program_object_number(&objects[i]));
            } else {
                putchar('-');
            }
            printf("\t%s\n", objects[i].name);
        }
        s7commplus_program_objects_free(objects, count);
        return 0;
    }
    if (strcmp(command, "browse") == 0 && argc == 1) {
        s7commplus_variable *variables;
        size_t count;
        status = s7commplus_browse(client, &variables, &count);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        for (size_t i = 0; i < count; i++) {
            const s7commplus_variable *v = &variables[i];
            const char *type = s7commplus_softdatatype_name(v->softdatatype);
            printf("%s\t%s\t", v->name, v->access_sequence);
            if (type != NULL) fputs(type, stdout);
            else printf("%u", v->softdatatype);
            printf("\t%llu\t%u\t%llu\t%u\t%u\t%u\t", (unsigned long long)v->opt_address, v->opt_bitoffset,
                   (unsigned long long)v->nonopt_address, v->nonopt_bitoffset, v->symbol_crc, v->string_length);
            for (size_t d = 0; d < v->dimension_count; d++) {
                printf("%s%d:%u", d ? "," : "", (int)v->dimensions[d].lower_bound, v->dimensions[d].count);
            }
            putchar('\n');
        }
        s7commplus_variables_free(variables, count);
        return 0;
    }
    if (strcmp(command, "authenticate") == 0 && argc <= 2) {
        char line[512];
        int code = 0;
        while (fgets(line, sizeof line, stdin) != NULL) {
            line[strcspn(line, "\r\n")] = '\0';
            status = s7commplus_client_authenticate(client, line, argc == 2 ? argv[1] : NULL);
            if (status == S7COMMPLUS_OK) {
                printf("ok %ld\n", s7commplus_client_protection_level(client));
            } else if (status == S7COMMPLUS_ERR_AUTH) {
                puts("refused");
            } else {
                code = failure(client, status);
                break;
            }
        }
        memset(line, 0, sizeof line);
        return code;
    }
    if (strcmp(command, "read") == 0 && argc == 4) {
        uint16_t db = (uint16_t)number(argv[1], &ok);
        uint32_t start = (uint32_t)number(argv[2], &ok);
        size_t size = (size_t)number(argv[3], &ok);
        if (!ok) return usage();
        uint8_t *data = malloc(size + 1);
        status = s7commplus_db_read(client, db, start, data, size);
        if (status == S7COMMPLUS_OK) print_hex(data, size);
        free(data);
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if (strcmp(command, "write") == 0 && argc == 4) {
        uint16_t db = (uint16_t)number(argv[1], &ok);
        uint32_t start = (uint32_t)number(argv[2], &ok);
        uint8_t *data;
        size_t size;
        if (!ok || !parse_hex(argv[3], &data, &size)) return usage();
        status = s7commplus_db_write(client, db, start, data, size);
        free(data);
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if ((strcmp(command, "read-multi") == 0 || strcmp(command, "write-multi") == 0) && argc >= 2) {
        int writing = command[0] == 'w';
        size_t count = (size_t)argc - 1;
        s7commplus_db_item *items = calloc(count, sizeof *items);
        for (size_t index = 0; index < count && ok; index++) {
            char *spec = argv[index + 1];
            char *first = strchr(spec, ':');
            char *second = first ? strchr(first + 1, ':') : NULL;
            if (second == NULL) {
                ok = 0;
                break;
            }
            *first = '\0';
            *second = '\0';
            items[index].db = (uint16_t)number(spec, &ok);
            items[index].start = (uint32_t)number(first + 1, &ok);
            if (writing) {
                if (!parse_hex(second + 1, &items[index].data, &items[index].size)) ok = 0;
            } else {
                items[index].size = (size_t)number(second + 1, &ok);
                items[index].data = malloc(items[index].size + 1);
            }
        }
        if (ok) {
            status = writing ? s7commplus_db_write_multi(client, items, count) : s7commplus_db_read_multi(client, items, count);
            if (status == S7COMMPLUS_OK || status == S7COMMPLUS_ERR_PLC) {
                for (size_t index = 0; index < count; index++) {
                    if (items[index].error != 0) printf("error 0x%016llx\n", (unsigned long long)items[index].error);
                    else if (writing) puts("ok");
                    else print_hex(items[index].data, items[index].length);
                }
                status = S7COMMPLUS_OK;
            }
        }
        for (size_t index = 0; index < count; index++) free(items[index].data);
        free(items);
        if (!ok) return usage();
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if (strcmp(command, "area-read") == 0 && argc == 4) {
        uint32_t area;
        if (!parse_area(argv[1], &area)) return usage();
        uint32_t start = (uint32_t)number(argv[2], &ok);
        size_t size = (size_t)number(argv[3], &ok);
        if (!ok) return usage();
        uint8_t *data = malloc(size + 1);
        status = s7commplus_area_read(client, area, start, data, size);
        if (status == S7COMMPLUS_OK) print_hex(data, size);
        free(data);
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if (strcmp(command, "area-write") == 0 && argc == 4) {
        uint32_t area;
        uint8_t *data;
        size_t size;
        if (!parse_area(argv[1], &area)) return usage();
        uint32_t start = (uint32_t)number(argv[2], &ok);
        if (!ok || !parse_hex(argv[3], &data, &size)) return usage();
        status = s7commplus_area_write(client, area, start, data, size);
        free(data);
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if (strcmp(command, "read-symbolic") == 0 && (argc == 3 || argc == 4)) {
        uint32_t lids[16];
        s7commplus_symbol_address address;
        address.access_area = (uint32_t)number(argv[1], &ok);
        address.lid_count = parse_lids(argv[2], lids, 16, &ok);
        address.lids = lids;
        address.symbol_crc = argc == 4 ? (uint32_t)number(argv[3], &ok) : 0;
        if (!ok) return usage();
        uint8_t *value;
        size_t size;
        status = s7commplus_read_symbolic(client, &address, &value, &size);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        print_hex(value, size);
        s7commplus_free(value);
        return 0;
    }
    if (strcmp(command, "write-symbolic") == 0 && argc == 5) {
        uint32_t lids[16];
        s7commplus_symbol_address address;
        address.access_area = (uint32_t)number(argv[1], &ok);
        address.lid_count = parse_lids(argv[2], lids, 16, &ok);
        address.lids = lids;
        address.symbol_crc = 0;
        uint8_t datatype = (uint8_t)number(argv[3], &ok);
        uint64_t bits = (uint64_t)strtoll(argv[4], NULL, 0);
        if (argv[4][0] != '-') bits = number(argv[4], &ok);
        if (!ok) return usage();
        uint8_t pvalue[16];
        size_t size = s7commplus_pvalue_encode_number(datatype, bits, pvalue, sizeof pvalue);
        if (size == 0) return usage();
        status = s7commplus_write_symbolic(client, &address, pvalue, size);
        return status == S7COMMPLUS_OK ? 0 : failure(client, status);
    }
    if (strcmp(command, "explore") == 0 && (argc == 2 || argc == 3)) {
        uint32_t attributes[64];
        size_t count = argc == 3 ? parse_lids(argv[2], attributes, 64, &ok) : 0;
        uint32_t id = (uint32_t)number(argv[1], &ok);
        if (!ok) return usage();
        uint8_t *reply;
        size_t size;
        status = s7commplus_explore(client, id, attributes, count, &reply, &size);
        if (status != S7COMMPLUS_OK) return failure(client, status);
        print_hex(reply, size);
        s7commplus_free(reply);
        return 0;
    }
    return usage();
}

int main(int argc, char **argv) {
    s7commplus_connect_options options;
    s7commplus_connect_options_init(&options);
    size_t max_items = 50, max_bytes = 900;
    int index = 1, ok = 1;
    for (; index < argc && strncmp(argv[index], "--", 2) == 0; index++) {
        const char *option = argv[index];
        if (strcmp(option, "--tls") == 0) {
            options.use_tls = 1;
            continue;
        }
        if (index + 1 >= argc) return usage();
        const char *value = argv[++index];
        if (strcmp(option, "--ca") == 0) options.tls_ca_file = value;
        else if (strcmp(option, "--cert") == 0) options.tls_cert_file = value;
        else if (strcmp(option, "--key") == 0) options.tls_key_file = value;
        else if (strcmp(option, "--pin") == 0) options.tls_cert_fingerprint = value;
        else if (strcmp(option, "--tsap") == 0) options.remote_tsap = value;
        else if (strcmp(option, "--timeout") == 0) options.timeout_ms = (int)number(value, &ok);
        else if (strcmp(option, "--max-items") == 0) max_items = (size_t)number(value, &ok);
        else if (strcmp(option, "--max-bytes") == 0) max_bytes = (size_t)number(value, &ok);
        else if (strcmp(option, "--user") == 0) options.username = value;
        else return usage();
    }
    if (!ok || argc - index < 3) return usage();
    options.host = argv[index];
    options.port = (uint16_t)number(argv[index + 1], &ok);
    if (!ok) return usage();
    options.password = getenv("S7COMMPLUS_PASSWORD");
    s7commplus_client *client = s7commplus_client_new();
    if (client == NULL) return 1;
    s7commplus_client_set_batch_limits(client, max_items, max_bytes);
    s7commplus_status status = s7commplus_client_connect(client, &options);
    if (status != S7COMMPLUS_OK) {
        int code = failure(client, status);
        s7commplus_client_free(client);
        return code;
    }
    int code = run(client, argc - index - 2, argv + index + 2);
    s7commplus_client_free(client);
    return code;
}
