/**
 * @file
 * What a PLC holds about its program and its own use: text lists, project languages, the
 * texts of every alarm it can raise, alarm classes, the blocks in their TIA Portal folders,
 * the CPU's cycle time, memory usage and communication limits, snapshots of data blocks,
 * trace jobs with their recordings, and the values inside a running block.
 *
 * Experimental, as in the Python client (gijzelaerr/s7commplus-python text_library.py,
 * program_structure.py, cpu_usage.py, cpu_limits.py, snapshot.py and trace.py, which say on
 * which CPUs each layout was seen). Texts are UTF-8 and never NULL unless it says so.
 */
#ifndef S7COMMPLUS_PROGRAM_H
#define S7COMMPLUS_PROGRAM_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/client.h"
#include "s7commplus/notification.h"
#include "s7commplus/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/** A number the PLC may not have sent. */
typedef struct s7commplus_optional_i64 {
    int has_value; /**< 0 when the PLC did not send it */
    int64_t value; /**< 0 without one */
} s7commplus_optional_i64;

/** An unsigned number the PLC may not have sent. */
typedef struct s7commplus_optional_u64 {
    int has_value;  /**< 0 when the PLC did not send it */
    uint64_t value; /**< 0 without one */
} s7commplus_optional_u64;

/** A byte string; `data` may be NULL when `size` is 0. */
typedef struct s7commplus_bytes {
    uint8_t *data; /**< the bytes */
    size_t size;   /**< how many */
} s7commplus_bytes;

/** A text in one language. */
typedef struct s7commplus_localized_text {
    uint32_t language_id; /**< the Windows LCID */
    char *text;           /**< UTF-8 */
} s7commplus_localized_text;

/* --- Text lists --- */

/** The text a text list has for a value. */
typedef struct s7commplus_text_list_entry {
    uint16_t value; /**< the value */
    char *text;     /**< its text */
} s7commplus_text_list_entry;

/** A text list in one language. */
typedef struct s7commplus_text_list {
    uint16_t number;                     /**< the number alarm texts use, as in "@1%t#280K@" */
    uint32_t language_id;                /**< the Windows LCID of the texts, 0 for texts of no language */
    s7commplus_text_list_entry *entries; /**< the texts, in the PLC's order */
    size_t entry_count;                  /**< how many */
} s7commplus_text_list;

/** The number of a text list that has a known name. */
typedef struct s7commplus_text_list_name {
    char *name;      /**< the name, as in "@1%t#Name@" */
    uint16_t number; /**< the number of the list */
} s7commplus_text_list_name;

/** The text lists of a PLC. Free with s7commplus_text_lists_clear. */
typedef struct s7commplus_text_lists {
    uint32_t *languages;    /**< the LCIDs of the languages that were read */
    size_t language_count;  /**< how many */
    s7commplus_text_list *lists; /**< one entry per list and language */
    size_t list_count;      /**< how many */
    /** The lists with a known name. The PLC names only its system diagnostics lists; add the
     * names of your own with s7commplus_text_lists_set_name. */
    s7commplus_text_list_name *names;
    size_t name_count;      /**< how many */
} s7commplus_text_lists;

/** Free what the lists hold, leaving them empty. */
void s7commplus_text_lists_clear(s7commplus_text_lists *lists);
/** Name a list, so that alarm texts with this name are filled in. */
s7commplus_status s7commplus_text_lists_set_name(s7commplus_text_lists *lists, const char *name, uint16_t number);
/** The text of `value` in the list with a number, or NULL. A text missing in the language is
 * looked up in the list of no language. It stays valid until the lists are freed. */
const char *s7commplus_text_lists_find(const s7commplus_text_lists *lists, uint16_t number, uint16_t value,
                                       uint32_t language_id);
/** s7commplus_text_lists_find for a list with a name. */
const char *s7commplus_text_lists_find_named(const s7commplus_text_lists *lists, const char *name, uint16_t value,
                                             uint32_t language_id);

/** The Windows LCIDs of the project languages; `languages` is allocated, free with
 * s7commplus_free. */
s7commplus_status s7commplus_read_languages(s7commplus_client *client, uint32_t **languages, size_t *count);
/** The text lists of the program and of the system diagnostics in the given languages (NULL:
 * every project language), and those of no language. */
s7commplus_status s7commplus_read_text_lists(s7commplus_client *client, const uint32_t *language_ids,
                                             size_t language_count, s7commplus_text_lists *lists);

/* --- Alarms --- */

/** An alarm the PLC can raise, with its texts in one language. */
typedef struct s7commplus_configured_alarm {
    uint64_t cpu_alarm_id;       /**< as s7commplus_alarm.cpu_alarm_id */
    s7commplus_alarm_text texts; /**< the texts, whose tokens are not filled in */
} s7commplus_configured_alarm;

/** The texts of every alarm the PLC can raise, active or not, in the given languages (NULL:
 * every project language), one language after the other. Free with
 * s7commplus_configured_alarms_free. */
s7commplus_status s7commplus_read_alarm_texts(s7commplus_client *client, const uint32_t *language_ids,
                                              size_t language_count, s7commplus_configured_alarm **alarms, size_t *count);
/** Free what s7commplus_read_alarm_texts allocated. */
void s7commplus_configured_alarms_free(s7commplus_configured_alarm *alarms, size_t count);

/** An alarm class of the TIA project. */
typedef struct s7commplus_alarm_class {
    int64_t id;                               /**< the id alarms use (s7commplus_alarm_hmi_info.alarm_class) */
    char *name;                               /**< the name */
    s7commplus_optional_i64 priority;         /**< its priority */
    s7commplus_optional_i64 acknowledge;      /**< 1 when its alarms must be acknowledged, else 0 */
    s7commplus_localized_text *display_names; /**< the display names, one per language */
    size_t display_name_count;                /**< how many */
    s7commplus_localized_text *short_names;   /**< the short names, one per language */
    size_t short_name_count;                  /**< how many */
} s7commplus_alarm_class;

/** The alarm classes of the project by id: the two every project has and those the blocks of
 * the PLC use. Free with s7commplus_alarm_classes_free. */
s7commplus_status s7commplus_read_alarm_classes(s7commplus_client *client, s7commplus_alarm_class **classes, size_t *count);
/** Free what s7commplus_read_alarm_classes allocated. */
void s7commplus_alarm_classes_free(s7commplus_alarm_class *classes, size_t count);

/** What an alarm tells a display, decoded from s7commplus_alarm.hmi_info. */
typedef struct s7commplus_alarm_hmi_info {
    uint16_t syntax_id;       /**< the layout: 256 up to the priority, 258 and more with every field */
    uint16_t version;         /**< the version of the layout */
    uint32_t client_alarm_id; /**< the number TIA Portal gives the alarm */
    uint8_t priority;         /**< the priority */
    int has_class;            /**< 0 in an older layout without the fields below */
    uint16_t alarm_class;     /**< the id of its class, e.g. 34 for "No Acknowledgement" */
    uint8_t producer;         /**< the kind of producer, e.g. 5 for a motion control alarm */
    uint8_t group_id;         /**< its acknowledgement group */
    uint8_t flags;            /**< of unknown meaning */
} s7commplus_alarm_hmi_info;

/** Decode an alarm's hmi_info; S7COMMPLUS_ERR_MALFORMED when it is cut short or has an
 * unknown layout. */
s7commplus_status s7commplus_decode_alarm_hmi_info(const uint8_t *data, size_t size, s7commplus_alarm_hmi_info *info);

/** s7commplus_client_read_alarms that also fills in the texts of text lists, which
 * s7commplus_read_text_lists reads; without them such a token stays in the text. An alarm
 * whose texts hold for every language then has them in each language of `lists`. */
s7commplus_status s7commplus_client_read_alarms_with(s7commplus_client *client, const uint32_t *language_ids,
                                                     size_t language_count, const s7commplus_text_lists *lists,
                                                     s7commplus_alarms **alarms);
/** s7commplus_client_receive_alarm_notification that also fills in the texts of text lists, as
 * s7commplus_client_read_alarms_with does. */
s7commplus_status s7commplus_client_receive_alarm_notification_with(s7commplus_client *client,
                                                                    const uint32_t *language_ids, size_t language_count,
                                                                    const s7commplus_text_lists *lists, int timeout_ms,
                                                                    s7commplus_alarm_notification **notification);

/* --- The program in its folders --- */

/** The names of the folders something is in, the outermost first. */
typedef struct s7commplus_folder {
    char **names; /**< the names */
    size_t count; /**< how many; 0 outside any folder */
} s7commplus_folder;

/** A block or PLC data type of the program. */
typedef struct s7commplus_structure_block {
    uint32_t rid;             /**< RelationId, as s7commplus_program_object.rid */
    char *name;               /**< the name */
    int64_t number;           /**< the number */
    char *block_type;         /**< "OB", "FB", "FC", "DB" or "UDT", as the PLC sends it */
    char *subtype;            /**< a finer type, e.g. "OB.ProgramCycle" or "DB.Safety" */
    char *language;           /**< its programming language, e.g. "SCL"; "" for a data type */
    char *modified;           /**< when it was last changed, in UTC: ISO 8601 with seven decimals */
    s7commplus_folder folder; /**< the folder it is in */
} s7commplus_structure_block;

/** A tag table of the program. */
typedef struct s7commplus_structure_tag_table {
    char *name;               /**< the name */
    char *modified;           /**< as s7commplus_structure_block.modified */
    s7commplus_folder folder; /**< the folder it is in */
} s7commplus_structure_tag_table;

/** The blocks, data types and tag tables of a program with the folders they are in in TIA
 * Portal. */
typedef struct s7commplus_program_structure {
    s7commplus_structure_block *blocks;         /**< in the order the PLC lists them */
    size_t block_count;                         /**< how many */
    s7commplus_structure_tag_table *tag_tables; /**< an S7-1200 lists none */
    size_t tag_table_count;                     /**< how many */
    char *xml; /**< the document they were read from, which also has fingerprints of each block */
} s7commplus_program_structure;

/** Read the program's blocks with their folders. Free with s7commplus_program_structure_clear. */
s7commplus_status s7commplus_read_program_structure(s7commplus_client *client, s7commplus_program_structure *structure);
/** Free what the structure holds, leaving it empty. */
void s7commplus_program_structure_clear(s7commplus_program_structure *structure);

/* --- The CPU's name and interface --- */

/** Read the CPU's name in the TIA project, such as "PLC_1": a string to free with
 * s7commplus_free, or NULL when the PLC does not send one. */
s7commplus_status s7commplus_read_station_name(s7commplus_client *client, char **name);

/** The settings of a PLC's PROFINET interface X1. */
typedef struct s7commplus_network_parameters {
    char address[16];     /**< the IPv4 address, such as "192.168.0.1" */
    char subnet_mask[16]; /**< the subnet mask */
    char router[16];      /**< the default gateway, "0.0.0.0" when none is set */
    char *device_name;    /**< the PROFINET device name, or NULL when the PLC did not send one */
} s7commplus_network_parameters;

/** Read the settings of the interface X1. Free with s7commplus_network_parameters_clear. */
s7commplus_status s7commplus_read_network_parameters(s7commplus_client *client, s7commplus_network_parameters *parameters);
/** Free what the parameters hold, leaving them empty. */
void s7commplus_network_parameters_clear(s7commplus_network_parameters *parameters);

/* --- The CPU's use and limits --- */

/** The cycle times that TIA Portal's "Online & diagnostics" shows, in nanoseconds. */
typedef struct s7commplus_cycle_time {
    s7commplus_optional_i64 current_ns;    /**< the current or last cycle */
    s7commplus_optional_i64 shortest_ns;   /**< the shortest cycle measured */
    s7commplus_optional_i64 longest_ns;    /**< the longest cycle measured */
    s7commplus_optional_i64 minimum_ns;    /**< the configured minimum cycle time, 0 when none is set */
    s7commplus_optional_i64 monitoring_ns; /**< the configured cycle monitoring time */
} s7commplus_cycle_time;

/** Read the CPU's cycle times. */
s7commplus_status s7commplus_read_cycle_time(s7commplus_client *client, s7commplus_cycle_time *cycle_time);

/** The size of one of the CPU's memories and how much of it is in use, in bytes. */
typedef struct s7commplus_memory_area {
    int known;     /**< 0 for a memory the PLC does not report */
    int64_t total; /**< its size */
    int64_t used;  /**< the bytes in use */
} s7commplus_memory_area;

/** How much of the CPU's memories is in use. */
typedef struct s7commplus_memory_usage {
    s7commplus_memory_area load;   /**< the memory card of an S7-1500 */
    s7commplus_memory_area work;   /**< on an S7-1500 code and data together */
    s7commplus_memory_area code;   /**< the code part of an S7-1500's work memory */
    s7commplus_memory_area data;   /**< the data part of an S7-1500's work memory */
    s7commplus_memory_area retain; /**< the retentive memory */
} s7commplus_memory_usage;

/** Read the memory usage that TIA Portal's "Online & diagnostics" shows. */
s7commplus_status s7commplus_read_memory_usage(s7commplus_client *client, s7commplus_memory_usage *usage);

/** What a CPU lets its clients ask for. The subscriptions are those of all clients together. */
typedef struct s7commplus_communication_limits {
    s7commplus_optional_i64 tags_per_read;            /**< the most tags in one read */
    s7commplus_optional_i64 tags_per_write;           /**< the most tags in one write */
    s7commplus_optional_i64 subscriptions;            /**< the most subscriptions */
    s7commplus_optional_i64 subscriptions_free;       /**< how many more there may be */
    s7commplus_optional_i64 subscribed_tags;          /**< the most tags in subscriptions */
    s7commplus_optional_i64 subscribed_tags_free;     /**< how many more there may be */
    s7commplus_optional_i64 subscription_memory;      /**< the bytes of memory for subscriptions */
    s7commplus_optional_i64 subscription_memory_free; /**< the bytes of it not in use */
} s7commplus_communication_limits;

/** Read what the CPU lets its clients ask for. */
s7commplus_status s7commplus_read_communication_limits(s7commplus_client *client, s7commplus_communication_limits *limits);

/* --- Snapshots of data blocks --- */

/** All values of a data block at one moment. They are the PLC's own bytes, which only fit a
 * data block with the same number and layout. Free with s7commplus_snapshot_clear. */
typedef struct s7commplus_snapshot {
    uint16_t number;            /**< the data block */
    uint32_t type_info_rid;     /**< with layout_stamp: the layout the values are in */
    uint64_t layout_stamp;      /**< see type_info_rid */
    s7commplus_bytes classic;   /**< the values with a fixed place: all of a block with standard access */
    s7commplus_bytes retain;    /**< the retentive values of a block with optimized access */
    s7commplus_bytes volatile_; /**< the other values of a block with optimized access */
} s7commplus_snapshot;

/** Read every value of a data block at once. */
s7commplus_status s7commplus_take_snapshot(s7commplus_client *client, uint16_t db, s7commplus_snapshot *snapshot);
/** Free what the snapshot holds, leaving it empty. */
void s7commplus_snapshot_clear(s7commplus_snapshot *snapshot);
/** Write a snapshot back to its data block, over every value the block holds.
 *
 * It needs a session with session_role 1. A CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW
 * V4.1.6 accept it so; a CPU 1211C FW V4.7 refuses it with that role too. Nothing is written
 * when the block no longer has the layout of the snapshot, or when a part does not fit in one
 * request (s7commplus_client_set_batch_limits): loading such a block has not been captured.
 * The parts are written one after another, so a failure can leave some of them written; the
 * error says which. */
s7commplus_status s7commplus_load_snapshot(s7commplus_client *client, const s7commplus_snapshot *snapshot);
/** Write the start values the PLC holds for a data block to its actual values: it overwrites
 * every value, as s7commplus_load_snapshot does, and needs the same session. */
s7commplus_status s7commplus_reset_to_start_values(s7commplus_client *client, uint16_t db);

/* --- Trace jobs ---
 *
 * A trace job records tags in the PLC when its trigger comes; TIA Portal's trace editor shows
 * it. What a job records, and when, is in byte strings of an unpublished format, which are
 * sent and returned as they are: take them from a trace that TIA Portal made. Only the reads
 * of a PLC without trace jobs were tested on PLCs. */

/** A trace job in a PLC. */
typedef struct s7commplus_trace {
    uint32_t object_id; /**< what s7commplus_set_trace_enabled and s7commplus_delete_trace take */
    char *name;         /**< the name */
    s7commplus_optional_i64 enabled;     /**< 1 while it waits for its trigger or records */
    s7commplus_optional_i64 permanent;   /**< 1 when it stays after the connection that made it ends */
    s7commplus_optional_u64 created_ns;  /**< nanoseconds since 1970-01-01 UTC */
    s7commplus_optional_u64 buffer_size; /**< the bytes reserved for its samples */
    s7commplus_bytes request;            /**< what it records */
    s7commplus_bytes trigger;            /**< when it records */
    s7commplus_bytes interpretation;     /**< how to read its samples */
    s7commplus_bytes client_data;        /**< what the program that made it stored with it */
    s7commplus_bytes result;             /**< the state of the recording; empty unless it was read */
    s7commplus_bytes samples;            /**< what it recorded; empty unless it was read */
} s7commplus_trace;

/** Whether the trigger came and the recording ended, by the first bytes of its result. */
int s7commplus_trace_completed(const s7commplus_trace *trace);
/** The trace jobs in the PLC, those of TIA Portal too; `with_results` reads their recordings as
 * well. Free with s7commplus_traces_free. */
s7commplus_status s7commplus_read_traces(s7commplus_client *client, int with_results, s7commplus_trace **traces,
                                         size_t *count);
/** Free what s7commplus_read_traces allocated. */
void s7commplus_traces_free(s7commplus_trace *traces, size_t count);

/** A trace measurement saved on the memory card of a PLC. */
typedef struct s7commplus_stored_trace {
    uint32_t object_id; /**< what s7commplus_delete_stored_trace takes */
    char *name;         /**< the name */
    s7commplus_optional_u64 activated_ns;    /**< when its trace job was enabled */
    s7commplus_optional_u64 saved_ns;        /**< when it was saved */
    s7commplus_optional_u64 sequence_number; /**< its number among those of the same trace */
    s7commplus_optional_u64 buffer_size;     /**< the bytes reserved for its samples */
    s7commplus_bytes request;                /**< as in s7commplus_trace, like those below */
    s7commplus_bytes trigger;                /**< when it recorded */
    s7commplus_bytes interpretation;         /**< how to read its samples */
    s7commplus_bytes result;                 /**< the state of the recording */
    s7commplus_bytes samples;                /**< what it recorded */
} s7commplus_stored_trace;

/** The trace measurements on the PLC's memory card; none on a PLC that saves none. Free with
 * s7commplus_stored_traces_free. */
s7commplus_status s7commplus_read_stored_traces(s7commplus_client *client, int with_results,
                                                s7commplus_stored_trace **traces, size_t *count);
/** Free what s7commplus_read_stored_traces allocated. */
void s7commplus_stored_traces_free(s7commplus_stored_trace *traces, size_t count);

/** What s7commplus_create_trace installs; zeroed fields are the defaults. */
typedef struct s7commplus_trace_job {
    const char *name;                /**< the name */
    s7commplus_bytes request;        /**< what to record: that of a trace TIA Portal made */
    s7commplus_bytes trigger;        /**< when to record */
    s7commplus_bytes interpretation; /**< how to read the samples */
    uint32_t buffer_size;            /**< the bytes to reserve for the samples */
    int has_client_data;             /**< whether to store client_data with the job */
    s7commplus_bytes client_data;    /**< anything */
    int temporary;                   /**< remove the job when this connection ends */
    int disabled;                    /**< do not wait for the trigger until s7commplus_set_trace_enabled */
} s7commplus_trace_job;

/** Install a trace job in the PLC. It was never run on a PLC. It changes the PLC: the job uses
 * its memory and cycle time until s7commplus_delete_trace. When enabling the job fails,
 * `object_id` is set too, for the job is in the PLC; otherwise it is 0 after a failure. */
s7commplus_status s7commplus_create_trace(s7commplus_client *client, const s7commplus_trace_job *job, uint32_t *object_id);
/** Have a trace job wait for its trigger, again if it already recorded, or stop it. It was
 * never run on a PLC. */
s7commplus_status s7commplus_set_trace_enabled(s7commplus_client *client, uint32_t object_id, int enabled);
/** Remove a trace job and its recording from the PLC; S7COMMPLUS_ERR_ARGUMENT when the PLC has
 * no trace with that id. It was never run on a PLC. */
s7commplus_status s7commplus_delete_trace(s7commplus_client *client, uint32_t object_id);
/** Delete a trace measurement from the PLC's memory card, as s7commplus_delete_trace does a
 * trace job. */
s7commplus_status s7commplus_delete_stored_trace(s7commplus_client *client, uint32_t object_id);

/* --- The values inside a running block --- */

/** One report of a block watch. */
typedef struct s7commplus_block_watch_result {
    uint32_t watch_id;               /**< the watch that s7commplus_create_block_watch returned */
    uint32_t sequence_number;        /**< the number of the report */
    s7commplus_optional_i64 enabled; /**< 1 when the job is enabled */
    s7commplus_bytes data;           /**< the values, at the offsets the request gave them */
} s7commplus_block_watch_result;

/** Free what the result holds, leaving it empty. */
void s7commplus_block_watch_result_clear(s7commplus_block_watch_result *result);
/** Read the watch point at an offset of a report: how often it was reached, and its result of
 * logic operation, which is -1 when it was not reached. S7COMMPLUS_ERR_RANGE outside the
 * report. */
s7commplus_status s7commplus_block_watch_point(const s7commplus_block_watch_result *result, size_t offset,
                                               uint32_t *executions, int *rlo);

/** Have the PLC report the values inside a running block, as TIA Portal's block editor shows
 * them online. `request` and `trigger` are those of a recording of TIA Portal. It was never run
 * on a PLC. It changes the PLC: watching takes cycle time until s7commplus_delete_block_watch
 * or the end of the connection. When the PLC refuses it, what was made before is removed
 * again. */
s7commplus_status s7commplus_create_block_watch(s7commplus_client *client, const char *name,
                                                const s7commplus_bytes *request, const s7commplus_bytes *trigger,
                                                uint32_t *watch_id);
/** The next report of a block watch, waiting at most `timeout_ms` (negative: the connect
 * timeout), and a request for the one after. S7COMMPLUS_ERR_TIMEOUT leaves the session usable.
 * Free with s7commplus_block_watch_result_clear. */
s7commplus_status s7commplus_receive_block_watch_result(s7commplus_client *client, uint32_t watch_id, int timeout_ms,
                                                        s7commplus_block_watch_result *result);
/** Stop a block watch and remove it from the PLC. */
s7commplus_status s7commplus_delete_block_watch(s7commplus_client *client, uint32_t watch_id);

#ifdef __cplusplus
}
#endif

#endif
