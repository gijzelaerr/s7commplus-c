/* The client side of s7commplus/program.h: one or a few requests each, whose replies
 * src/program.c decodes. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client_internal.h"
#include "codec.h"
#include "device.h"
#include "notification_internal.h"
#include "program_internal.h"
#include "s7commplus/vlq.h"

#define ID_MEMORY_CARD 51u /* NativeObjects.theCardReaderWriter */
#define SERVICE_OBJECT_NOT_FOUND (-12)
#define SERVICE_NOT_ALLOWED (-107)

/* Whether the last refusal was this service result, of no subsystem. */
static int refused_with(const s7commplus_client *client, int result) {
    uint64_t code = s7commplus_client_last_return_value(client);
    return ((code >> 32) & 0xffu) == 0 && (code & 0xffffu) == ((unsigned)result & 0xffffu);
}

/* An EXPLORE reply with its objects, which point into it. */
typedef struct explored {
    uint8_t *reply;
    s7cp_tree tree;
    int found;
} explored;

static void explored_free(explored *objects) {
    s7cp_tree_free(&objects->tree);
    s7commplus_free(objects->reply);
}

/* Explore an object; `found` is 0 when the PLC has none and it is optional. */
static s7commplus_status explore(s7commplus_client *client, uint32_t object, const uint32_t *attributes, size_t count,
                                 int optional, explored *out) {
    size_t size = 0;
    memset(out, 0, sizeof *out);
    s7cp_tree_init(&out->tree);
    s7commplus_status status = s7commplus_explore(client, object, attributes, count, &out->reply, &size);
    if (status == S7COMMPLUS_ERR_PLC && optional && refused_with(client, SERVICE_OBJECT_NOT_FOUND)) return S7COMMPLUS_OK;
    if (status != S7COMMPLUS_OK) return status;
    out->found = 1;
    status = s7cp_read_explore_reply(out->reply, size, &out->tree);
    if (status == S7COMMPLUS_OK) return S7COMMPLUS_OK;
    explored_free(out);
    return s7cp_client_fail(client, status, "malformed EXPLORE reply for object 0x%08x", (unsigned)object);
}

static s7commplus_status parsed(s7commplus_client *client, s7commplus_status status, const char *what) {
    if (status == S7COMMPLUS_OK) return status;
    return s7cp_client_fail(client, status, "cannot read the %s: %s", what, s7commplus_status_string(status));
}

/* --- Text lists and alarm texts --- */

s7commplus_status s7commplus_read_languages(s7commplus_client *client, uint32_t **languages, size_t *count) {
    static const uint32_t ATTRIBUTES[] = {S7CP_ID_TEXT_CONTAINER_LANGUAGES};
    if (languages == NULL || count == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no result pointers");
    *languages = NULL;
    *count = 0;
    RETRY_READ(client, s7commplus_read_languages(client, languages, count));
    explored objects;
    S7CP_TRY(explore(client, S7CP_ID_TEXT_CONTAINER, ATTRIBUTES, 1, 0, &objects));
    s7commplus_status status = s7cp_parse_languages(&objects.tree, languages, count);
    explored_free(&objects);
    return parsed(client, status, "project languages");
}

/* A copy of the languages asked for, or the project languages without any. */
static s7commplus_status choose_languages(s7commplus_client *client, const uint32_t *asked, size_t asked_count,
                                          uint32_t **languages, size_t *count) {
    if (asked == NULL) return s7commplus_read_languages(client, languages, count);
    *languages = malloc((asked_count > 0 ? asked_count : 1) * sizeof **languages);
    if (*languages == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    if (asked_count > 0) memcpy(*languages, asked, asked_count * sizeof **languages);
    *count = asked_count;
    return S7COMMPLUS_OK;
}

static s7commplus_status read_lists_of(s7commplus_client *client, uint32_t language, int optional,
                                       s7commplus_text_lists *lists) {
    explored objects;
    S7CP_TRY(explore(client, S7CP_ID_TEXT_LISTS_BASE + language, NULL, 0, optional, &objects));
    s7commplus_status status = objects.found ? s7cp_parse_text_lists(&objects.tree, language, lists) : S7COMMPLUS_OK;
    explored_free(&objects);
    return parsed(client, status, "text lists");
}

static s7commplus_status read_list_names(s7commplus_client *client, s7commplus_text_lists *lists) {
    static const uint32_t ATTRIBUTES[] = {S7CP_ID_TEXT_LIST_NAMES};
    explored objects;
    S7CP_TRY(explore(client, S7CP_ID_SYSTEM_DIAGNOSTICS, ATTRIBUTES, 1, 1, &objects));
    s7commplus_status status = objects.found ? s7cp_parse_text_list_names(&objects.tree, lists) : S7COMMPLUS_OK;
    explored_free(&objects);
    return parsed(client, status, "names of the text lists");
}

s7commplus_status s7commplus_read_text_lists(s7commplus_client *client, const uint32_t *language_ids,
                                             size_t language_count, s7commplus_text_lists *lists) {
    if (lists == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the text lists");
    memset(lists, 0, sizeof *lists);
    RETRY_READ(client, s7commplus_read_text_lists(client, language_ids, language_count, lists));
    s7commplus_status status =
        choose_languages(client, language_ids, language_count, &lists->languages, &lists->language_count);
    if (status == S7COMMPLUS_OK) status = parsed(client, s7cp_add_prodiag_names(lists), "text lists");
    if (status == S7COMMPLUS_OK) status = read_lists_of(client, 0, 1, lists);
    for (size_t at = 0; at < lists->language_count && status == S7COMMPLUS_OK; at++) {
        uint32_t language = lists->languages[at];
        int done = language == 0;
        for (size_t before = 0; before < at; before++) done = done || lists->languages[before] == language;
        if (!done) status = read_lists_of(client, language, language_ids == NULL, lists);
    }
    if (status == S7COMMPLUS_OK) status = read_list_names(client, lists);
    if (status != S7COMMPLUS_OK) s7commplus_text_lists_clear(lists);
    return status;
}

static s7commplus_status read_alarm_texts_of(s7commplus_client *client, uint32_t language, int optional,
                                             s7commplus_configured_alarm **alarms, size_t *count) {
    explored objects;
    s7commplus_configured_alarm *more = NULL;
    size_t more_count = 0;
    S7CP_TRY(explore(client, S7CP_ID_ALARM_TEXTS_BASE + language, NULL, 0, optional, &objects));
    s7commplus_status status =
        objects.found ? s7cp_parse_alarm_texts(&objects.tree, language, &more, &more_count) : S7COMMPLUS_OK;
    explored_free(&objects);
    if (status == S7COMMPLUS_OK && more_count > 0) {
        s7commplus_configured_alarm *grown = realloc(*alarms, (*count + more_count) * sizeof *grown);
        if (grown == NULL) {
            s7commplus_configured_alarms_free(more, more_count);
            return s7cp_client_fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
        }
        memcpy(grown + *count, more, more_count * sizeof *grown);
        *alarms = grown;
        *count += more_count;
    }
    free(more);
    return parsed(client, status, "alarm texts");
}

s7commplus_status s7commplus_read_alarm_texts(s7commplus_client *client, const uint32_t *language_ids,
                                              size_t language_count, s7commplus_configured_alarm **alarms, size_t *count) {
    if (alarms == NULL || count == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no result pointers");
    *alarms = NULL;
    *count = 0;
    RETRY_READ(client, s7commplus_read_alarm_texts(client, language_ids, language_count, alarms, count));
    uint32_t *languages = NULL;
    size_t chosen = 0;
    s7commplus_status status = choose_languages(client, language_ids, language_count, &languages, &chosen);
    for (size_t at = 0; at < chosen && status == S7COMMPLUS_OK; at++) {
        status = read_alarm_texts_of(client, languages[at], language_ids == NULL, alarms, count);
    }
    free(languages);
    if (status != S7COMMPLUS_OK) {
        s7commplus_configured_alarms_free(*alarms, *count);
        *alarms = NULL;
        *count = 0;
    }
    return status;
}

s7commplus_status s7commplus_read_alarm_classes(s7commplus_client *client, s7commplus_alarm_class **classes, size_t *count) {
    static const uint32_t ATTRIBUTES[] = {S7CP_ID_BLOCK_ALARM_DESCRIPTION};
    if (classes == NULL || count == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no result pointers");
    *classes = NULL;
    *count = 0;
    RETRY_READ(client, s7commplus_read_alarm_classes(client, classes, count));
    explored objects;
    S7CP_TRY(explore(client, S7CP_ID_PLC_PROGRAM_RID, ATTRIBUTES, 1, 0, &objects));
    s7commplus_status status = s7cp_parse_alarm_classes(&objects.tree, classes, count);
    explored_free(&objects);
    return parsed(client, status, "alarm classes");
}

s7commplus_status s7commplus_read_program_structure(s7commplus_client *client, s7commplus_program_structure *structure) {
    static const uint32_t ATTRIBUTES[] = {S7CP_ID_CONSTANTS_GLOBAL_SYMBOLICS};
    if (structure == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the program structure");
    memset(structure, 0, sizeof *structure);
    RETRY_READ(client, s7commplus_read_program_structure(client, structure));
    explored objects;
    S7CP_TRY(explore(client, S7CP_ID_ES_INFO, ATTRIBUTES, 1, 0, &objects));
    s7commplus_status status = s7cp_parse_program_structure(&objects.tree, structure);
    explored_free(&objects);
    return parsed(client, status, "program structure");
}

/* --- The CPU's name and interface --- */

s7commplus_status s7commplus_read_station_name(s7commplus_client *client, char **name) {
    static const uint32_t ATTRIBUTES[] = {S7CP_ID_STATION_NAME};
    if (name == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the station name");
    *name = NULL;
    RETRY_READ(client, s7commplus_read_station_name(client, name));
    explored objects;
    S7CP_TRY(explore(client, S7CP_ID_STATION, ATTRIBUTES, 1, 0, &objects));
    s7commplus_status status = s7cp_parse_station_name(&objects.tree, name);
    explored_free(&objects);
    return parsed(client, status, "station name");
}

s7commplus_status s7commplus_read_network_parameters(s7commplus_client *client, s7commplus_network_parameters *parameters) {
    static const uint32_t ATTRIBUTES[] = {S7CP_ID_NETWORK_PARAMETER_RECORDS};
    if (parameters == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the network parameters");
    memset(parameters, 0, sizeof *parameters);
    RETRY_READ(client, s7commplus_read_network_parameters(client, parameters));
    explored objects;
    S7CP_TRY(explore(client, S7CP_ID_NETWORK_PARAMETERS, ATTRIBUTES, 1, 0, &objects));
    s7commplus_status status = s7cp_parse_network_parameters(&objects.tree, parameters);
    explored_free(&objects);
    return parsed(client, status, "network parameters");
}

/* --- The CPU's variables --- */

/* Read variables of `object`, or the communication limits when `variables` is NULL. */
static s7commplus_status read_variables(s7commplus_client *client, uint32_t object, const uint32_t *variables,
                                        size_t count, int may_refuse, const char *what, s7cp_cpu_value *values) {
    s7cp_buf payload, reply;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&reply);
    uint8_t version = s7cp_client_qualifier_version(client);
    if (variables != NULL) s7cp_encode_variables_read(&payload, object, variables, count, version);
    else s7cp_encode_limits_read(&payload, version);
    uint64_t return_value = 0;
    s7commplus_status status = s7cp_client_request(client, S7CP_FN_GET_MULTI_VARIABLES, &payload, 4, &reply);
    if (status == S7COMMPLUS_OK) {
        status = s7cp_parse_cpu_variables(reply.data, reply.size, count, values, &return_value);
        if (status != S7COMMPLUS_OK && s7cp_client_error_reply(client)) status = S7COMMPLUS_ERR_PLC;
        if (status == S7COMMPLUS_ERR_PLC) {
            if (may_refuse) status = S7COMMPLUS_OK;
            else s7cp_client_refused(client, return_value, what);
        } else {
            status = parsed(client, status, what);
        }
    }
    s7cp_buf_free(&payload);
    s7cp_buf_free(&reply);
    return status;
}

s7commplus_status s7commplus_read_cycle_time(s7commplus_client *client, s7commplus_cycle_time *cycle_time) {
    if (cycle_time == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the cycle time");
    memset(cycle_time, 0, sizeof *cycle_time);
    RETRY_READ(client, s7commplus_read_cycle_time(client, cycle_time));
    s7cp_cpu_value values[S7CP_CYCLE_TIME_VARIABLES];
    S7CP_TRY(read_variables(client, S7CP_ID_CPU_EXEC_UNIT_RID, s7cp_cycle_time_variables, S7CP_CYCLE_TIME_VARIABLES, 0,
                            "read of the cycle time", values));
    s7cp_cycle_time_of(values, cycle_time);
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_read_memory_usage(s7commplus_client *client, s7commplus_memory_usage *usage) {
    if (usage == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the memory usage");
    memset(usage, 0, sizeof *usage);
    RETRY_READ(client, s7commplus_read_memory_usage(client, usage));
    s7cp_cpu_value values[S7CP_MEMORY_VARIABLES], card[S7CP_MEMORY_CARD_VARIABLES];
    S7CP_TRY(read_variables(client, S7CP_ID_CPU_COMMON_RID, s7cp_memory_variables, S7CP_MEMORY_VARIABLES, 0,
                            "read of the memory usage", values));
    S7CP_TRY(read_variables(client, ID_MEMORY_CARD, s7cp_memory_card_variables, S7CP_MEMORY_CARD_VARIABLES, 1,
                            "read of the memory card's usage", card));
    s7cp_memory_usage_of(values, card, usage);
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_read_communication_limits(s7commplus_client *client, s7commplus_communication_limits *limits) {
    if (limits == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the limits");
    memset(limits, 0, sizeof *limits);
    RETRY_READ(client, s7commplus_read_communication_limits(client, limits));
    s7cp_cpu_value values[S7CP_LIMIT_VARIABLES];
    S7CP_TRY(read_variables(client, 0, NULL, S7CP_LIMIT_VARIABLES, 0, "read of the communication limits", values));
    s7cp_limits_of(values, limits);
    return S7COMMPLUS_OK;
}

/* --- Writes whose reply is a return value --- */

static s7commplus_status check_return_value(s7commplus_client *client, const s7cp_buf *reply, const char *what) {
    uint64_t return_value = 0;
    size_t consumed;
    s7commplus_status status = s7commplus_vlq_decode_u64(reply->data, reply->size, &return_value, &consumed);
    if (s7cp_client_error_reply(client) || (status == S7COMMPLUS_OK && return_value != 0)) {
        return s7cp_client_refused(client, return_value, what);
    }
    if (status != S7COMMPLUS_OK) return s7cp_client_fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed reply to the %s", what);
    return S7COMMPLUS_OK;
}

/* Send a request that changes something and check its return value; takes the payload. */
static s7commplus_status send_write(s7commplus_client *client, uint16_t function, s7cp_buf *payload, const char *what) {
    s7cp_buf reply;
    s7cp_buf_init(&reply);
    s7commplus_status status = s7cp_client_request(client, function, payload, 4, &reply);
    if (status == S7COMMPLUS_OK) status = check_return_value(client, &reply, what);
    s7cp_buf_free(payload);
    s7cp_buf_free(&reply);
    return status;
}

/* Write an encoded value to one attribute of an object. */
static s7commplus_status set_variable(s7commplus_client *client, uint32_t object, uint32_t attribute,
                                      const uint8_t *value, size_t size, const char *what) {
    s7cp_buf payload;
    s7cp_buf_init(&payload);
    s7cp_encode_set_variable(&payload, object, attribute, value, size);
    return send_write(client, S7CP_FN_SET_VARIABLE, &payload, what);
}

/* --- Snapshots --- */

#define ID_DB_VALUE_INITIAL 2548u
#define ID_SESSION_COLLABORATION_TOKEN 1845u
#define SNAPSHOT_TYPE_INFO 1u
#define SNAPSHOT_LAYOUT_STAMP 6u
#define SNAPSHOT_SIZE 0xFFFFFFF9u
#define SNAPSHOT_PARTS 3

static const struct {
    uint32_t id;
    const char *name;
} PARTS[SNAPSHOT_PARTS] = {{3, "classic"}, {4, "retain"}, {5, "volatile"}};

static void part_bytes(const s7commplus_snapshot *snapshot, const s7commplus_bytes *parts[SNAPSHOT_PARTS]) {
    parts[0] = &snapshot->classic;
    parts[1] = &snapshot->retain;
    parts[2] = &snapshot->volatile_;
}

/* One value of a data block; a BLOB points into `reply`. */
static s7commplus_status read_block_value(s7commplus_client *client, uint16_t db, const uint32_t *path, size_t count,
                                          uint8_t datatype, const char *name, const char *kind, s7cp_buf *reply,
                                          s7commplus_pvalue *value) {
    char what[80];
    snprintf(what, sizeof what, "read of the %s%s of DB%u", name, kind, (unsigned)db);
    s7cp_buf payload;
    s7cp_buf_init(&payload);
    s7cp_encode_get_substreamed_path(&payload, S7CP_ID_DB_ACCESS_AREA_BASE | db, path, count);
    s7commplus_status status = s7cp_client_request(client, S7CP_FN_GET_VAR_SUBSTREAMED, &payload, 4, reply);
    s7cp_buf_free(&payload);
    if (status != S7COMMPLUS_OK) return status;
    uint64_t return_value = 0;
    status = s7cp_parse_substreamed_value(reply->data, reply->size, datatype, value, &return_value);
    if (status == S7COMMPLUS_ERR_PLC || s7cp_client_error_reply(client)) return s7cp_client_refused(client, return_value, what);
    if (status != S7COMMPLUS_OK) return s7cp_client_fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed reply to the %s", what);
    return S7COMMPLUS_OK;
}

static s7commplus_status read_layout(s7commplus_client *client, uint16_t db, uint32_t *type_info, uint64_t *stamp) {
    static const uint32_t TYPE_INFO[] = {S7CP_ID_DB_VALUE_ACTUAL, SNAPSHOT_TYPE_INFO},
                          STAMP[] = {S7CP_ID_DB_VALUE_ACTUAL, SNAPSHOT_LAYOUT_STAMP};
    s7cp_buf reply;
    s7commplus_pvalue value;
    s7cp_buf_init(&reply);
    s7commplus_status status =
        read_block_value(client, db, TYPE_INFO, 2, S7COMMPLUS_DT_RID, "type info", "", &reply, &value);
    if (status == S7COMMPLUS_OK) {
        *type_info = (uint32_t)value.bits;
        status = read_block_value(client, db, STAMP, 2, S7COMMPLUS_DT_ULINT, "layout stamp", "", &reply, &value);
    }
    if (status == S7COMMPLUS_OK) *stamp = value.bits;
    s7cp_buf_free(&reply);
    return status;
}

static s7commplus_status check_number(s7commplus_client *client, unsigned db) {
    if (db != 0) return S7COMMPLUS_OK;
    return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "data block number 0 is not 1 to 65535");
}

static s7commplus_status read_block_values(s7commplus_client *client, uint16_t db, uint32_t values,
                                           s7commplus_snapshot *snapshot) {
    if (snapshot == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the snapshot");
    memset(snapshot, 0, sizeof *snapshot);
    S7CP_TRY(check_number(client, db));
    RETRY_READ(client, read_block_values(client, db, values, snapshot));
    s7commplus_bytes *parts[SNAPSHOT_PARTS] = {&snapshot->classic, &snapshot->retain, &snapshot->volatile_};
    snapshot->number = db;
    s7commplus_status status = read_layout(client, db, &snapshot->type_info_rid, &snapshot->layout_stamp);
    for (size_t at = 0; at < SNAPSHOT_PARTS && status == S7COMMPLUS_OK; at++) {
        const uint32_t path[] = {values, PARTS[at].id};
        s7cp_buf reply;
        s7commplus_pvalue value;
        s7cp_buf_init(&reply);
        status = read_block_value(client, db, path, 2, S7COMMPLUS_DT_BLOB, PARTS[at].name, " values", &reply, &value);
        if (status == S7COMMPLUS_OK) {
            parts[at]->data = malloc(value.size > 0 ? value.size : 1);
            if (parts[at]->data == NULL) {
                status = s7cp_client_fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
            } else {
                if (value.size > 0) memcpy(parts[at]->data, value.data, value.size);
                parts[at]->size = value.size;
            }
        }
        s7cp_buf_free(&reply);
    }
    if (status != S7COMMPLUS_OK) s7commplus_snapshot_clear(snapshot);
    return status;
}

s7commplus_status s7commplus_take_snapshot(s7commplus_client *client, uint16_t db, s7commplus_snapshot *snapshot) {
    return read_block_values(client, db, S7CP_ID_DB_VALUE_ACTUAL, snapshot);
}

s7commplus_status s7commplus_reset_to_start_values(s7commplus_client *client, uint16_t db) {
    s7commplus_snapshot start;
    S7CP_TRY(read_block_values(client, db, ID_DB_VALUE_INITIAL, &start));
    s7commplus_status status = s7commplus_load_snapshot(client, &start);
    s7commplus_snapshot_clear(&start);
    return status;
}

/* Check that the block still has the snapshot's layout and sizes. */
static s7commplus_status check_layout(s7commplus_client *client, const s7commplus_snapshot *snapshot,
                                      const s7commplus_bytes *const parts[SNAPSHOT_PARTS]) {
    uint32_t type_info = 0;
    uint64_t stamp = 0;
    S7CP_TRY(read_layout(client, snapshot->number, &type_info, &stamp));
    int same = type_info == snapshot->type_info_rid && stamp == snapshot->layout_stamp;
    for (size_t at = 0; at < SNAPSHOT_PARTS; at++) {
        const uint32_t path[] = {S7CP_ID_DB_VALUE_ACTUAL, PARTS[at].id, SNAPSHOT_SIZE};
        s7cp_buf reply;
        s7commplus_pvalue value;
        s7cp_buf_init(&reply);
        s7commplus_status status = read_block_value(client, snapshot->number, path, 3, S7COMMPLUS_DT_UDINT, PARTS[at].name,
                                                    " values' size", &reply, &value);
        s7cp_buf_free(&reply);
        S7CP_TRY(status);
        same = same && value.bits == parts[at]->size;
    }
    if (same) return S7COMMPLUS_OK;
    return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT,
                            "DB%u in the PLC no longer has the layout of the snapshot; nothing was written",
                            (unsigned)snapshot->number);
}

static void encode_part_write(s7cp_buf *payload, uint16_t db, size_t part, const s7commplus_bytes *bytes) {
    const uint32_t path[] = {S7CP_ID_DB_VALUE_ACTUAL, PARTS[part].id};
    s7cp_buf value;
    s7cp_buf_init(&value);
    s7cp_buf_u8(&value, 0x00);
    s7cp_buf_u8(&value, S7COMMPLUS_DT_BLOB);
    s7cp_buf_vlq_u32(&value, 0);
    s7cp_buf_vlq_u32(&value, (uint32_t)bytes->size);
    s7cp_buf_append(&value, bytes->data, bytes->size);
    s7cp_encode_set_substreamed_path(payload, S7CP_ID_DB_ACCESS_AREA_BASE | db, path, 2, value.data, value.size);
    if (value.failed) payload->failed = 1;
    s7cp_buf_free(&value);
}

static s7commplus_status check_part_sizes(s7commplus_client *client, const s7commplus_snapshot *snapshot,
                                          const s7commplus_bytes *const parts[SNAPSHOT_PARTS]) {
    size_t limit = s7cp_client_request_limit(client);
    for (size_t at = 0; at < SNAPSHOT_PARTS; at++) {
        if (parts[at]->size > 0xffffu) {
            return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "the %zu bytes of %s values of DB%u do not fit in a request",
                                    parts[at]->size, PARTS[at].name, (unsigned)snapshot->number);
        }
        s7cp_buf payload;
        s7cp_buf_init(&payload);
        encode_part_write(&payload, snapshot->number, at, parts[at]);
        size_t size = s7cp_client_request_size(client, payload.size);
        s7cp_buf_free(&payload);
        if (limit > 0 && size > limit) {
            return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT,
                                    "the %zu bytes of %s values of DB%u need a %zu-byte request, over the limit of %zu; "
                                    "loading a block this large is not supported",
                                    parts[at]->size, PARTS[at].name, (unsigned)snapshot->number, size, limit);
        }
    }
    return S7COMMPLUS_OK;
}

/* Write the parts; `*attempted` counts those that may have been written. */
static s7commplus_status load_parts(s7commplus_client *client, const s7commplus_snapshot *snapshot,
                                    const s7commplus_bytes *const parts[SNAPSHOT_PARTS], size_t *attempted) {
    S7CP_TRY(check_layout(client, snapshot, parts));
    while (*attempted < SNAPSHOT_PARTS) {
        size_t at = (*attempted)++;
        char what[80];
        snprintf(what, sizeof what, "write of the %s values of DB%u", PARTS[at].name, (unsigned)snapshot->number);
        s7cp_buf payload;
        s7cp_buf_init(&payload);
        encode_part_write(&payload, snapshot->number, at, parts[at]);
        S7CP_TRY(send_write(client, S7CP_FN_SET_VAR_SUBSTREAMED, &payload, what));
    }
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_load_snapshot(s7commplus_client *client, const s7commplus_snapshot *snapshot) {
    /* TIA Portal brackets the writes with two writes of a variable of its session: false
     * before the first and Null after the last. */
    static const uint8_t START[] = {0x00, S7COMMPLUS_DT_BOOL, 0x00}, END[] = {0x00, S7COMMPLUS_DT_NULL};
    static const char *const WRITTEN[] = {"", "classic", "classic and retain", "classic and retain and volatile"};
    if (snapshot == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no snapshot");
    S7CP_TRY(check_number(client, snapshot->number));
    if (!s7commplus_client_connected(client)) return s7cp_client_fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    const s7commplus_bytes *parts[SNAPSHOT_PARTS];
    part_bytes(snapshot, parts);
    S7CP_TRY(check_part_sizes(client, snapshot, parts));
    uint32_t session = s7commplus_client_session_id(client);
    s7commplus_status status = set_variable(client, session, ID_SESSION_COLLABORATION_TOKEN, START, sizeof START,
                                            "start of loading data block values");
    if (status == S7COMMPLUS_ERR_PLC && refused_with(client, SERVICE_NOT_ALLOWED)) {
        return s7cp_client_fail(client, status,
                                "the PLC refused to start loading data block values (return value 0x%016llx): nothing was "
                                "written; loading needs a connection with session role 1, and a CPU 1211C FW V4.7 refuses "
                                "it with that role too",
                                (unsigned long long)s7commplus_client_last_return_value(client));
    }
    S7CP_TRY(status);
    size_t attempted = 0;
    status = load_parts(client, snapshot, parts, &attempted);
    if (status == S7COMMPLUS_OK) {
        return set_variable(client, session, ID_SESSION_COLLABORATION_TOKEN, END, sizeof END,
                            "end of loading data block values, which were written");
    }
    /* the first error is the one that matters */
    char error[256];
    uint64_t return_value = s7commplus_client_last_return_value(client);
    snprintf(error, sizeof error, "%s", s7commplus_client_last_error(client));
    if (s7commplus_client_connected(client)) {
        (void)set_variable(client, session, ID_SESSION_COLLABORATION_TOKEN, END, sizeof END, "end of loading");
    }
    if (status == S7COMMPLUS_ERR_PLC) s7cp_client_refused(client, return_value, "write");
    if (attempted == 0) return s7cp_client_fail(client, status, "%s", error);
    return s7cp_client_fail(client, status, "%.170s (the %s values of DB%u may have been written)", error,
                            WRITTEN[attempted], (unsigned)snapshot->number);
}

/* --- Jobs --- */

#define JOB_ATTRIBUTES(array, with_results) (sizeof(array) / sizeof(array)[0] - ((with_results) ? 0 : 2))

s7commplus_status s7commplus_read_traces(s7commplus_client *client, int with_results, s7commplus_trace **traces,
                                         size_t *count) {
    static const uint32_t ATTRIBUTES[] = {S7CP_ID_OBJECT_VARIABLE_TYPE_NAME, 2687, 2688, 2689, 2690, 2693, 2694, 7647,
                                          7648, 8140, 2695, 8142 /* the last two: the recording */};
    if (traces == NULL || count == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no result pointers");
    *traces = NULL;
    *count = 0;
    RETRY_READ(client, s7commplus_read_traces(client, with_results, traces, count));
    explored objects;
    S7CP_TRY(explore(client, S7CP_ID_JOB_CONTAINER, ATTRIBUTES, JOB_ATTRIBUTES(ATTRIBUTES, with_results), 0, &objects));
    s7commplus_status status = s7cp_parse_traces(&objects.tree, traces, count);
    explored_free(&objects);
    return parsed(client, status, "trace jobs");
}

s7commplus_status s7commplus_read_stored_traces(s7commplus_client *client, int with_results,
                                                s7commplus_stored_trace **traces, size_t *count) {
    static const uint32_t ATTRIBUTES[] = {S7CP_ID_OBJECT_VARIABLE_TYPE_NAME, 8145, 8147, 8149, 8150, 8151, 8153, 8154,
                                          8152, 8148 /* the last two: the recording */};
    if (traces == NULL || count == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no result pointers");
    *traces = NULL;
    *count = 0;
    RETRY_READ(client, s7commplus_read_stored_traces(client, with_results, traces, count));
    explored objects;
    S7CP_TRY(explore(client, S7CP_ID_MEASUREMENTS, ATTRIBUTES, JOB_ATTRIBUTES(ATTRIBUTES, with_results), 1, &objects));
    s7commplus_status status = objects.found ? s7cp_parse_stored_traces(&objects.tree, traces, count) : S7COMMPLUS_OK;
    explored_free(&objects);
    return parsed(client, status, "trace measurements");
}

/* Send a CreateObject, take the payload, and give the first `count` ids of the new objects. */
static s7commplus_status create_objects(s7commplus_client *client, s7cp_buf *payload, uint32_t *ids, size_t count,
                                        const char *what) {
    s7cp_buf reply;
    s7cp_buf_init(&reply);
    s7commplus_status status = s7cp_client_request(client, S7CP_FN_CREATE_OBJECT, payload, payload->size - 11, &reply);
    if (status == S7COMMPLUS_OK) status = check_return_value(client, &reply, what);
    if (status == S7COMMPLUS_OK) {
        s7cp_reader reader = s7cp_reader_make(reply.data, reply.size);
        uint64_t return_value;
        uint8_t returned = 0;
        status = s7cp_read_vlq_u64(&reader, &return_value);
        if (status == S7COMMPLUS_OK) status = s7cp_read_u8(&reader, &returned);
        for (size_t at = 0; at < count && status == S7COMMPLUS_OK; at++) {
            status = at < returned ? s7cp_read_vlq_u32(&reader, &ids[at]) : S7COMMPLUS_ERR_MALFORMED;
        }
        if (status != S7COMMPLUS_OK) {
            status = s7cp_client_fail(client, S7COMMPLUS_ERR_PROTOCOL, "the PLC returned %u of %zu object ids for the %s",
                                      (unsigned)returned, count, what);
        }
    }
    s7cp_buf_free(payload);
    s7cp_buf_free(&reply);
    return status;
}

static s7commplus_status delete_job_object(s7commplus_client *client, uint32_t id, const char *what) {
    s7cp_buf payload;
    s7cp_buf_init(&payload);
    s7cp_buf_u32(&payload, id);
    s7cp_buf_u8(&payload, 0x00);
    s7cp_encode_object_qualifier(&payload, s7cp_client_qualifier_version(client));
    s7cp_buf_u32(&payload, 0);
    return send_write(client, S7CP_FN_DELETE_OBJECT, &payload, what);
}

static s7commplus_status enable_job(s7commplus_client *client, uint32_t id, int enabled, const char *what) {
    const uint8_t value[] = {0x00, S7COMMPLUS_DT_BOOL, enabled != 0};
    return set_variable(client, id, S7CP_ID_JOB_ENABLED_CONFIGURED, value, sizeof value, what);
}

s7commplus_status s7commplus_create_trace(s7commplus_client *client, const s7commplus_trace_job *job, uint32_t *object_id) {
    if (object_id == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the object id");
    *object_id = 0;
    s7cp_buf payload;
    s7cp_buf_init(&payload);
    s7commplus_status status = s7cp_encode_trace_job(&payload, job);
    if (status != S7COMMPLUS_OK) {
        s7cp_buf_free(&payload);
        return s7cp_client_fail(client, status, "a trace needs a name, a request, a trigger and an interpretation");
    }
    S7CP_TRY(create_objects(client, &payload, object_id, 1, "creation of the trace"));
    if (job->disabled) return S7COMMPLUS_OK;
    status = s7commplus_set_trace_enabled(client, *object_id, 1);
    if (status == S7COMMPLUS_OK) return S7COMMPLUS_OK;
    char error[256];
    snprintf(error, sizeof error, "%s", s7commplus_client_last_error(client));
    return s7cp_client_fail(client, status, "%.170s (the trace job 0x%x is in the PLC, and was not enabled)", error,
                            (unsigned)*object_id);
}

s7commplus_status s7commplus_set_trace_enabled(s7commplus_client *client, uint32_t object_id, int enabled) {
    return enable_job(client, object_id, enabled, enabled ? "start of the trace" : "stop of the trace");
}

s7commplus_status s7commplus_delete_trace(s7commplus_client *client, uint32_t object_id) {
    s7commplus_trace *traces;
    size_t count;
    int found = 0;
    S7CP_TRY(s7commplus_read_traces(client, 0, &traces, &count));
    for (size_t at = 0; at < count; at++) found = found || traces[at].object_id == object_id;
    s7commplus_traces_free(traces, count);
    if (found) return delete_job_object(client, object_id, "deletion of the trace");
    return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "the PLC has no trace 0x%x", (unsigned)object_id);
}

s7commplus_status s7commplus_delete_stored_trace(s7commplus_client *client, uint32_t object_id) {
    s7commplus_stored_trace *traces;
    size_t count;
    int found = 0;
    S7CP_TRY(s7commplus_read_stored_traces(client, 0, &traces, &count));
    for (size_t at = 0; at < count; at++) found = found || traces[at].object_id == object_id;
    s7commplus_stored_traces_free(traces, count);
    if (found) return delete_job_object(client, object_id, "deletion of the trace measurement");
    return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "the PLC has no trace measurement 0x%x", (unsigned)object_id);
}

/* --- Block watches --- */

static s7commplus_status add_credit(s7commplus_client *client, uint32_t reference) {
    static const uint8_t ONE[] = {0x00, S7COMMPLUS_DT_USINT, 0x01};
    return set_variable(client, reference, S7CP_ID_WATCH_REF_ADD_CREDIT, ONE, sizeof ONE, "request of a block watch report");
}

static s7commplus_status start_watch(s7commplus_client *client, const char *name, s7cp_block_watch *watch) {
    s7cp_buf payload;
    uint32_t ids[2] = {0, 0};
    s7cp_buf_init(&payload);
    s7cp_encode_watch_subscription(&payload, s7cp_client_subscription_container(client), s7commplus_client_session_id(client),
                                   watch->job, name);
    s7commplus_status status = create_objects(client, &payload, ids, 2, "subscription to the block watch");
    watch->id = ids[0];
    watch->reference = ids[1];
    S7CP_TRY(status);
    S7CP_TRY(s7cp_client_add_watch(client, *watch));
    S7CP_TRY(enable_job(client, watch->job, 1, "start of the block watch"));
    return add_credit(client, watch->reference);
}

s7commplus_status s7commplus_create_block_watch(s7commplus_client *client, const char *name,
                                                const s7commplus_bytes *request, const s7commplus_bytes *trigger,
                                                uint32_t *watch_id) {
    if (watch_id == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the watch id");
    *watch_id = 0;
    if (!s7commplus_client_connected(client)) return s7cp_client_fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    if (s7cp_client_subscription_container(client) == 0) {
        return s7cp_client_fail(client, S7COMMPLUS_ERR_PROTOCOL, "the PLC did not provide a subscription container object");
    }
    s7cp_buf payload;
    s7cp_block_watch watch = {0, 0, 0};
    s7cp_buf_init(&payload);
    s7commplus_status status =
        s7cp_encode_watch_job(&payload, s7commplus_client_session_id(client), name, request, trigger);
    if (status != S7COMMPLUS_OK) {
        s7cp_buf_free(&payload);
        return s7cp_client_fail(client, status, "a block watch needs a name, a request and a trigger");
    }
    S7CP_TRY(create_objects(client, &payload, &watch.job, 1, "creation of the block watch"));
    status = start_watch(client, name, &watch);
    if (status == S7COMMPLUS_OK) {
        *watch_id = watch.id;
        return S7COMMPLUS_OK;
    }
    /* Remove what was made; the first error is the one that matters. */
    char error[256];
    uint64_t return_value = s7commplus_client_last_return_value(client);
    snprintf(error, sizeof error, "%s", s7commplus_client_last_error(client));
    s7cp_client_forget_watch(client, watch.id);
    if (watch.id != 0 && s7commplus_client_connected(client)) (void)delete_job_object(client, watch.id, "removal");
    if (s7commplus_client_connected(client)) (void)delete_job_object(client, watch.job, "removal");
    if (status == S7COMMPLUS_ERR_PLC) s7cp_client_refused(client, return_value, "block watch");
    return s7cp_client_fail(client, status, "%s", error);
}

static s7commplus_status unknown_watch(s7commplus_client *client, uint32_t watch_id) {
    return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "unknown block watch 0x%x", (unsigned)watch_id);
}

s7commplus_status s7commplus_receive_block_watch_result(s7commplus_client *client, uint32_t watch_id, int timeout_ms,
                                                        s7commplus_block_watch_result *result) {
    if (result == NULL) return s7cp_client_fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the result");
    memset(result, 0, sizeof *result);
    if (!s7commplus_client_connected(client)) return s7cp_client_fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    s7cp_block_watch watch;
    if (!s7cp_client_find_watch(client, watch_id, &watch)) return unknown_watch(client, watch_id);
    s7cp_buf frame;
    S7CP_TRY(s7cp_client_next_watch_frame(client, watch_id, timeout_ms, &frame));
    s7commplus_notification *notification = NULL;
    s7commplus_status status = s7cp_decode_notification(frame.data, frame.size, 1, &notification, NULL);
    s7cp_buf_free(&frame);
    if (status == S7COMMPLUS_OK) status = s7cp_watch_result(notification, result);
    s7commplus_notification_free(notification);
    S7CP_TRY(parsed(client, status, "report of the block watch"));
    status = add_credit(client, watch.reference);
    if (status != S7COMMPLUS_OK) s7commplus_block_watch_result_clear(result);
    return status;
}

s7commplus_status s7commplus_delete_block_watch(s7commplus_client *client, uint32_t watch_id) {
    if (!s7commplus_client_connected(client)) return s7cp_client_fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    s7cp_block_watch watch;
    if (!s7cp_client_find_watch(client, watch_id, &watch)) return unknown_watch(client, watch_id);
    s7cp_client_forget_watch(client, watch_id);
    s7commplus_status status = delete_job_object(client, watch_id, "deletion of the subscription to the block watch");
    if (!s7commplus_client_connected(client)) return status;
    s7commplus_status job = delete_job_object(client, watch.job, "deletion of the block watch");
    return status != S7COMMPLUS_OK ? status : job;
}
