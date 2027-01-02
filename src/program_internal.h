/* Internal: the decoders and request builders behind s7commplus/program.h, without I/O, for the
 * client and the decoder oracles. */
#ifndef S7COMMPLUS_PROGRAM_INTERNAL_H
#define S7COMMPLUS_PROGRAM_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"
#include "s7commplus/program.h"
#include "tree.h"

#define S7CP_ID_TEXT_CONTAINER 114u             /* NativeObjects.theTextContainer */
#define S7CP_ID_TEXT_CONTAINER_LANGUAGES 2717u
#define S7CP_ID_ALARM_TEXTS_BASE 0x8A360000u    /* plus the LCID */
#define S7CP_ID_TEXT_LISTS_BASE 0x8A370000u     /* plus the LCID, or 0 for the texts of no language */
#define S7CP_ID_SYSTEM_DIAGNOSTICS 0x8A7E0000u
#define S7CP_ID_TEXT_LIST_NAMES 3613u
#define S7CP_ID_BLOCK_ALARM_DESCRIPTION 7853u
#define S7CP_ID_ES_INFO 0x8A11FFFFu
#define S7CP_ID_CONSTANTS_GLOBAL_SYMBOLICS 4275u
#define S7CP_ID_STATION 0x30u /* the CPU object, whose name is the station name */
#define S7CP_ID_STATION_NAME 233u
#define S7CP_ID_NETWORK_PARAMETERS 0x4Du /* the PROFINET interface X1 */
#define S7CP_ID_NETWORK_PARAMETER_RECORDS 3586u
#define S7CP_ID_JOB_CONTAINER 7u
#define S7CP_ID_MEASUREMENTS 116u
#define S7CP_ID_JOB_ENABLED_CONFIGURED 2687u
#define S7CP_ID_WATCH_REF_ADD_CREDIT 2711u

/* --- Objects of an EXPLORE reply --- */

/* The items of an EXPLORE reply as a PLC or the emulator sends it, read leniently. The tree
 * points into the payload. */
s7commplus_status s7cp_read_explore_reply(const uint8_t *payload, size_t size, s7cp_tree *tree);
/* The item that starts the object, or tree->count without one. */
size_t s7cp_find_object(const s7cp_tree *tree, uint32_t relation_id);
/* The object's own attribute, of a repeated one the last; NULL without one. */
const s7cp_item *s7cp_object_attribute(const s7cp_tree *tree, size_t object, uint32_t id);
/* Its value, NULL for a struct too. */
const s7cp_value *s7cp_object_value(const s7cp_tree *tree, size_t object, uint32_t id);

/* --- Decoders: S7COMMPLUS_ERR_MALFORMED when the object or its content is not there --- */

s7commplus_status s7cp_parse_text_lists(const s7cp_tree *tree, uint32_t language_id, s7commplus_text_lists *lists);
s7commplus_status s7cp_parse_alarm_texts(const s7cp_tree *tree, uint32_t language_id,
                                         s7commplus_configured_alarm **alarms, size_t *count);
s7commplus_status s7cp_parse_languages(const s7cp_tree *tree, uint32_t **languages, size_t *count);
/* Adds the names of the system diagnostics lists. */
s7commplus_status s7cp_parse_text_list_names(const s7cp_tree *tree, s7commplus_text_lists *lists);
/* Adds the numbers TIA Portal gives the text lists of ProDiag supervisions. */
s7commplus_status s7cp_add_prodiag_names(s7commplus_text_lists *lists);
s7commplus_status s7cp_parse_alarm_classes(const s7cp_tree *tree, s7commplus_alarm_class **classes, size_t *count);
s7commplus_status s7cp_parse_program_structure(const s7cp_tree *tree, s7commplus_program_structure *structure);
/* `name` is a string to free, or NULL when the object does not carry it. */
s7commplus_status s7cp_parse_station_name(const s7cp_tree *tree, char **name);
s7commplus_status s7cp_parse_network_parameters(const s7cp_tree *tree, s7commplus_network_parameters *parameters);
s7commplus_status s7cp_parse_traces(const s7cp_tree *tree, s7commplus_trace **traces, size_t *count);
s7commplus_status s7cp_parse_stored_traces(const s7cp_tree *tree, s7commplus_stored_trace **traces, size_t *count);
s7commplus_status s7cp_watch_result(const s7commplus_notification *notification, s7commplus_block_watch_result *result);

/* --- The CPU's variables --- */

typedef struct s7cp_cpu_value {
    int known, negative;
    uint64_t magnitude;
} s7cp_cpu_value;

#define S7CP_CYCLE_TIME_VARIABLES 5u
#define S7CP_MEMORY_VARIABLES 10u
#define S7CP_MEMORY_CARD_VARIABLES 2u
#define S7CP_LIMIT_VARIABLES 8u
#define S7CP_MAX_CPU_VARIABLES 10u
extern const uint32_t s7cp_cycle_time_variables[S7CP_CYCLE_TIME_VARIABLES];
extern const uint32_t s7cp_memory_variables[S7CP_MEMORY_VARIABLES];
extern const uint32_t s7cp_memory_card_variables[S7CP_MEMORY_CARD_VARIABLES];

/* The integers of a reply by the index of their variable; a variable the PLC refused is not
 * known. S7COMMPLUS_ERR_PLC with the return value when it sent none and refused the read. */
s7commplus_status s7cp_parse_cpu_variables(const uint8_t *payload, size_t size, size_t count, s7cp_cpu_value *values,
                                           uint64_t *return_value);
void s7cp_cycle_time_of(const s7cp_cpu_value *values, s7commplus_cycle_time *out);
void s7cp_memory_usage_of(const s7cp_cpu_value *values, const s7cp_cpu_value *card, s7commplus_memory_usage *out);
void s7cp_limits_of(const s7cp_cpu_value *values, s7commplus_communication_limits *out);
void s7cp_encode_variables_read(s7cp_buf *out, uint32_t object, const uint32_t *variables, size_t count,
                                uint8_t protocol_version);
void s7cp_encode_limits_read(s7cp_buf *out, uint8_t protocol_version);

/* --- Snapshots --- */

/* The scalar of a GetVarSubStreamed reply, which must have `datatype`; S7COMMPLUS_ERR_PLC with
 * the return value when the PLC refused it. */
s7commplus_status s7cp_parse_substreamed_value(const uint8_t *payload, size_t size, uint8_t datatype,
                                               s7commplus_pvalue *value, uint64_t *return_value);
/* GetVarSubStreamed and SetVarSubStreamed of an address path of an object. */
void s7cp_encode_get_substreamed_path(s7cp_buf *out, uint32_t object, const uint32_t *path, size_t count);
void s7cp_encode_set_substreamed_path(s7cp_buf *out, uint32_t object, const uint32_t *path, size_t count,
                                      const uint8_t *value, size_t value_size);

/* --- Jobs: CreateObject payloads, whose IntegrityId tail is their size - 11 --- */

/* S7COMMPLUS_ERR_ARGUMENT without a request, trigger or interpretation. */
s7commplus_status s7cp_encode_trace_job(s7cp_buf *out, const s7commplus_trace_job *job);
s7commplus_status s7cp_encode_watch_job(s7cp_buf *out, uint32_t session, const char *name,
                                        const s7commplus_bytes *request, const s7commplus_bytes *trigger);
void s7cp_encode_watch_subscription(s7cp_buf *out, uint32_t container, uint32_t session, uint32_t job, const char *name);

#endif
