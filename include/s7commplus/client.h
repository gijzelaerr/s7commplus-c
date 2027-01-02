/**
 * @file
 * The S7CommPlus client.
 *
 * One client holds one session with one PLC. It is not thread-safe: use it from one thread
 * at a time. Every function returns a status; after a failure,
 * s7commplus_client_last_error() describes it and, for S7COMMPLUS_ERR_PLC,
 * s7commplus_client_last_return_value() holds the PLC's return value.
 *
 * This is an unofficial implementation. Test only against an isolated,
 * non-safety-critical controller.
 */
#ifndef S7COMMPLUS_CLIENT_H
#define S7COMMPLUS_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/legitimation.h"
#include "s7commplus/notification.h"
#include "s7commplus/pvalue.h"
#include "s7commplus/status.h"
#include "s7commplus/typeinfo.h"
#include "s7commplus/values.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct s7commplus_client s7commplus_client;

typedef struct s7commplus_connect_options {
    const char *host;
    uint16_t port;               /**< 0: 102 */
    int timeout_ms;              /**< TCP connect and the whole handshake; 0: 5000 */
    int request_timeout_ms;      /**< each request after the handshake; 0: timeout_ms */
    const char *remote_tsap;     /**< called TSAP; NULL: "SIMATIC-ROOT-HMI" */
    int use_tls;                 /**< InitSSL, then TLS inside COTP (V2 and V3 PLCs). Needs tls_ca_file,
                                      tls_cert_fingerprint or tls_allow_untrusted */
    const char *tls_ca_file;     /**< PEM; verifies the PLC certificate and host name when set */
    const char *tls_cert_file;   /**< PEM client certificate, with tls_key_file */
    const char *tls_key_file;
    const char *tls_cert_fingerprint; /**< expected SHA-256 of the PLC certificate, hex (":", "-", " " allowed) */
    int tls_allow_untrusted;     /**< accept any certificate when there is no CA file and no fingerprint; someone on the
                                      network can then pose as the PLC and read the password */
    const char *password;        /**< legitimate with it after connecting: over TLS, or with a V1 SessionKey */
    const char *username;        /**< with password: a UMAC user of the new exchange; NULL or "" for the access-level password */
    /** V1 SessionKey (S7-1200/1500 without TLS): the public key "FF:HHHHHHHHHHHHHHHH" to use
     * when the PLC names only its key family; NULL tries the family's bundled keys. */
    const char *session_key_fingerprint;
    long session_key_renewal_ms; /**< renew the SessionKey this often; 0: every 25 minutes, < 0: never */
    const uint8_t *test_key2;    /**< 24 bytes; emulator tests only: a fixed key2 (key1 on PLCSIM) instead of a random one */
    int auto_reconnect;          /**< retry reads once on a new session after a lost connection, see
                                      s7commplus_client_set_auto_reconnect */
    uint32_t session_role;       /**< ServerSession.Role to ask for: 0 sends none, 2 is what an HMI sends, 1 what TIA
                                      Portal sends: with 1 an S7-1200 was reported to refuse one of the two */
} s7commplus_connect_options;

/** Fill `options` with the defaults; set at least `host`. */
void s7commplus_connect_options_init(s7commplus_connect_options *options);

s7commplus_client *s7commplus_client_new(void);
/** Disconnect and free. NULL is allowed. */
void s7commplus_client_free(s7commplus_client *client);

/** COTP connection, InitSSL and TLS when asked for, CreateObject and the session setup. */
s7commplus_status s7commplus_client_connect(s7commplus_client *client, const s7commplus_connect_options *options);
/** The public key of the V1 SessionKey in use ("FF:HHHHHHHHHHHHHHHH"), or NULL without one. */
const char *s7commplus_client_session_key_fingerprint(const s7commplus_client *client);
/** Renew the V1 SessionKey now (the client also does it by itself, see session_key_renewal_ms). */
s7commplus_status s7commplus_client_renew_session_key(s7commplus_client *client);
/** DeleteObject (best effort) and close. Safe to call when not connected. It also forgets
 * the connect options (so reconnect and auto-reconnect stop), the lost subscriptions and the
 * tag catalog. */
void s7commplus_client_disconnect(s7commplus_client *client);

/** Close this session and open a new one with the options of the last successful connect
 * (legitimating with its password again). The data subscriptions that were live are kept
 * for s7commplus_client_resubscribe; alarm subscriptions must be created again, and
 * notifications from the gap are lost. The tag catalog and batch limits carry over. A
 * failed attempt leaves the client disconnected and can be repeated once the PLC is back.
 * S7COMMPLUS_ERR_NOT_CONNECTED before connect and after disconnect. */
s7commplus_status s7commplus_client_reconnect(s7commplus_client *client);
/** How many times the client has reconnected; a change means a new session. */
uint64_t s7commplus_client_connection_generation(const s7commplus_client *client);

/** Turn auto-reconnect on or off (connect's `auto_reconnect` sets it; a change outlasts
 * reconnects). It retries the reads only (s7commplus_db_read, db_read_multi, area_read,
 * read_symbolic, read_tag, read_tags, read_value, get_cpu_state, get_plc_time,
 * read_identification, browse), once, after a lost connection (S7COMMPLUS_ERR_IO,
 * S7COMMPLUS_ERR_CLOSED, or S7COMMPLUS_ERR_NOT_CONNECTED after a timeout closed the
 * session). A write is never retried: it may have been applied. It stands down while data or
 * alarm subscriptions depend on the session, does not reconnect within a second of its last
 * attempt, and not after s7commplus_client_disconnect. */
void s7commplus_client_set_auto_reconnect(s7commplus_client *client, int enabled);
int s7commplus_client_auto_reconnect(const s7commplus_client *client);

int s7commplus_client_connected(const s7commplus_client *client);
/** The protocol version data requests use (1, 2 or 3), 0 when not connected. */
int s7commplus_client_protocol_version(const s7commplus_client *client);
uint32_t s7commplus_client_session_id(const s7commplus_client *client);
int s7commplus_client_tls_active(const s7commplus_client *client);
/** The device string of the PLC's ServerSessionVersion ("1;6ES7 512-1DK01-0AB0 ;V2.9"),
 * or "" when it sent none. Valid until the next connect or disconnect. */
const char *s7commplus_client_device_string(const s7commplus_client *client);
/** What a PLC's device string says about it (s7commplus DeviceInfo). */
typedef struct s7commplus_device_info {
    char order_number[64]; /**< the article number, e.g. "6ES7 512-1SK01-0AB0" */
    char firmware[64];     /**< the firmware version as sent, e.g. "V1.8" */
    const char *name;      /**< the module name from the device table, NULL when unknown */
    const char *family;    /**< "s7-1200", "s7-1500", "s7-1500-sp", "plcsim" or "et200"; NULL when unknown */
} s7commplus_device_info;

/** Split a PAOM device string "<series>;<order number>;<firmware>" (fields may be padded with
 * spaces). S7COMMPLUS_ERR_MALFORMED without three fields or an order number,
 * S7COMMPLUS_ERR_RANGE when a field does not fit. */
s7commplus_status s7commplus_parse_device_string(const char *device_string, s7commplus_device_info *info);
/** The module name of an order number (or of the middle field of a PAOM string), NULL when
 * the table does not list it. The table is s7commplus's, transcribed from TIA Portal's device
 * catalog and not verified against live PLCs. */
const char *s7commplus_device_name(const char *order_number);
/** The controller family of an order number, as for s7commplus_device_info.family. */
const char *s7commplus_device_family(const char *order_number);
/** The device information of the session's device string; no request is sent.
 * S7COMMPLUS_ERR_NOT_CONNECTED, or S7COMMPLUS_ERR_MALFORMED when the PLC sent none. */
s7commplus_status s7commplus_client_device_info(const s7commplus_client *client, s7commplus_device_info *info);

/** (SystemOMS, ProjectOMS) of the session's ServerSessionVersion: SystemOMS is the OMS session
 * version (64..448, V1..V7), ProjectOMS that of the loaded project, where 0 means none is
 * loaded. Returns 0 when not connected or without a SystemOMS; *has_project_oms is 0 when the
 * PLC did not say. */
int s7commplus_client_session_oms_version(const s7commplus_client *client, uint32_t *system_oms, uint32_t *project_oms,
                                          int *has_project_oms);
/** ServerSession.Role (attribute 299) of the CreateObject reply; returns 0 when not sent. */
int s7commplus_client_server_session_role(const s7commplus_client *client, uint32_t *role);
/** ServerSession.Roles (attribute 305): the mask of every role the session may take, its bits
 * not decoded; returns 0 when not sent. */
int s7commplus_client_server_session_roles(const s7commplus_client *client, uint32_t *roles);
/** Whether the PLC advertised a secured session: Role bit 0x20000000, seen on SessionKey PLCs
 * in TIA Portal captures (s7commplus SERVER_SESSION_ROLE_SECURED_BIT); not verified on a live PLC. */
int s7commplus_client_secured_session(const s7commplus_client *client);

/** The SHA-256 of the PLC's TLS certificate; S7COMMPLUS_ERR_TLS without TLS. */
s7commplus_status s7commplus_client_peer_certificate_fingerprint(s7commplus_client *client, uint8_t out[32]);
/** The TLS OMS exporter secret (RFC 8446 exporter "EXPERIMENTAL_OMS", 32 bytes). */
s7commplus_status s7commplus_client_oms_secret(s7commplus_client *client, uint8_t out[32]);

/** The session's effective protection level (S7COMMPLUS_ACCESS_*, lower is more
 * privileged), read after connecting and after a legitimation; -1 when the PLC reports
 * none or the client is not connected. */
long s7commplus_client_protection_level(const s7commplus_client *client);

/** Password legitimation of a TLS session. The firmware in the device string picks the
 * legacy (SHA-1 XOR) or the new (AES-256-CBC with the OMS secret) exchange; `username`
 * (NULL or "" for the access-level password) needs the new one. Nothing is sent when the
 * session already has full access or `password` is empty. The protection level read
 * afterwards must have dropped: S7COMMPLUS_ERR_AUTH when the PLC refused the password.
 * connect() calls this when its options carry a password and TLS is active.
 * In a V1 SessionKey session it runs the V1 legitimation (HarpoS7's LegitimateScheme:
 * a second blob with the password's SHA-1) and S7COMMPLUS_ERR_AUTH means the PLC
 * refused the password; connect() does that itself when its options carry a password. */
s7commplus_status s7commplus_client_authenticate(s7commplus_client *client, const char *password,
                                                 const char *username);

const char *s7commplus_client_last_error(const s7commplus_client *client);
uint64_t s7commplus_client_last_return_value(const s7commplus_client *client);

/** Most items per request and most bytes per request frame of the multi-item operations,
 * which split larger batches; defaults 50 and 900, as the Python reference. 0: no limit. */
void s7commplus_client_set_batch_limits(s7commplus_client *client, size_t max_items, size_t max_request_bytes);

/** How many of the requests a large multi-item read is split into may be on their way at once, 1 to
 * 64; default 8. 1 waits for each reply before the next request, as writes always do. */
void s7commplus_client_set_max_parallel(s7commplus_client *client, size_t requests);

/** Raw bytes of a data block, by byte offset. */
s7commplus_status s7commplus_db_read(s7commplus_client *client, uint16_t db, uint32_t start, uint8_t *out, size_t size);
s7commplus_status s7commplus_db_write(s7commplus_client *client, uint16_t db, uint32_t start, const uint8_t *data,
                                      size_t size);

/** One region of a multi-item read or write. For a read, `data` receives `size` bytes and
 * `length` the number the PLC returned; for a write, `data` holds `size` bytes. `error` is
 * the PLC's error for the item, 0 when it succeeded. */
typedef struct s7commplus_db_item {
    uint16_t db;
    uint32_t start;
    uint8_t *data;
    size_t size;
    size_t length;
    uint64_t error;
} s7commplus_db_item;

/** S7COMMPLUS_ERR_PLC when any item failed; the others are read or written. A read whose answer
 * is not `size` bytes fails with S7COMMPLUS_ERR_PROTOCOL. A batch over the limits is split over
 * several requests, so it is not atomic. */
s7commplus_status s7commplus_db_read_multi(s7commplus_client *client, s7commplus_db_item *items, size_t count);
s7commplus_status s7commplus_db_write_multi(s7commplus_client *client, s7commplus_db_item *items, size_t count);

/** Controller memory areas by their native RID. */
#define S7COMMPLUS_AREA_I 80u
#define S7COMMPLUS_AREA_Q 81u
#define S7COMMPLUS_AREA_M 82u
#define S7COMMPLUS_AREA_COUNTERS 83u
#define S7COMMPLUS_AREA_TIMERS 84u
s7commplus_status s7commplus_area_read(s7commplus_client *client, uint32_t area, uint32_t start, uint8_t *out,
                                       size_t size);
s7commplus_status s7commplus_area_write(s7commplus_client *client, uint32_t area, uint32_t start, const uint8_t *data,
                                        size_t size);

/** A symbolic address: an access area (a DB's is 0x8A0E0000 + number), the LIDs from the
 * type information, and the symbol CRC (0: unchecked). */
typedef struct s7commplus_symbol_address {
    uint32_t access_area;
    const uint32_t *lids;
    size_t lid_count;
    uint32_t symbol_crc;
} s7commplus_symbol_address;

/** The value of a symbolic address, as raw big-endian bytes: allocated, free with
 * s7commplus_free. */
s7commplus_status s7commplus_read_symbolic(s7commplus_client *client, const s7commplus_symbol_address *address,
                                           uint8_t **value, size_t *size);
/** Write an encoded PValue (see s7commplus_pvalue_encode_number) to a symbolic address. */
s7commplus_status s7commplus_write_symbolic(s7commplus_client *client, const s7commplus_symbol_address *address,
                                            const uint8_t *pvalue, size_t pvalue_size);

/** EXPLORE an object (0: the PLC program) and return the raw reply payload, allocated: free
 * with s7commplus_free. `attributes` may be NULL for every attribute. */
s7commplus_status s7commplus_explore(s7commplus_client *client, uint32_t explore_id, const uint32_t *attributes,
                                     size_t attribute_count, uint8_t **reply, size_t *reply_size);

/** EXPLORE an object (0: the PLC program) and decompress the first zlib stream of the reply
 * (see s7commplus_find_and_decompress), as the Python client's explore_xml (experimental).
 * `xml` gets UTF-8 text (free with s7commplus_free), or NULL when the reply has no stream
 * that decompresses. Streams with a preset dictionary need the dictionaries loaded first
 * (s7commplus_load_zlib_dictionaries in s7commplus/blob.h). */
s7commplus_status s7commplus_explore_xml(s7commplus_client *client, uint32_t explore_id, const uint32_t *attributes,
                                         size_t attribute_count, char **xml);

void s7commplus_free(void *memory);

/** An object of the PLC program: a block, a UDT or an object that holds them. */
typedef struct s7commplus_program_object {
    uint32_t rid;      /**< RelationId, e.g. 0x8A0E0001 for DB 1 */
    uint32_t class_id; /**< 2574 for a data block, 4600 for a technology object's data block */
    uint32_t class_flags; /**< see s7commplus_program_object_is_failsafe */
    char *name;        /**< UTF-8, "" when the PLC sent none */
    int has_block_number;
    uint32_t block_number;
    int has_language;       /**< whether the reply carried Block.BlockLanguage (2523) */
    uint32_t language;      /**< its number (s7commplus BlockLanguage) */
    int knowhow_protected;  /**< Block.KnowhowProtected (0x9DC): a nonzero integer, or any other value */
    int unlinked;           /**< Block.Unlinked (0x9DF); 0 when the reply does not carry it */
} s7commplus_program_object;

/** Every object of the PLC program (an EXPLORE of the program asking for names and block
 * numbers), children before their parent. Free with s7commplus_program_objects_free. */
s7commplus_status s7commplus_program_objects(s7commplus_client *client, s7commplus_program_object **objects,
                                             size_t *count);
/** The data blocks among the program objects. */
s7commplus_status s7commplus_list_datablocks(s7commplus_client *client, s7commplus_program_object **blocks,
                                             size_t *count);
void s7commplus_program_objects_free(s7commplus_program_object *objects, size_t count);
int s7commplus_program_object_is_datablock(const s7commplus_program_object *object);
/** "DB", "FB", "FC", "OB", "SFB" or "SFC", or NULL for an object that is no block. */
const char *s7commplus_program_object_block_type(const s7commplus_program_object *object);
/** Whether the object is a block of the safety program of a failsafe CPU. */
int s7commplus_program_object_is_failsafe(const s7commplus_program_object *object);
/** The block number: the one the PLC sent, else for a data block the low 16 bits of its
 * RID; 0 for an object that is not a block. */
uint32_t s7commplus_program_object_number(const s7commplus_program_object *object);

/** Every readable tag of the data blocks and process areas, from the PLC's type
 * information, as the reference's browse(): names, access sequences for symbolic reads,
 * datatypes and offsets. Free with s7commplus_variables_free. */
s7commplus_status s7commplus_browse(s7commplus_client *client, s7commplus_variable **variables, size_t *count);

/* --- Data subscriptions (experimental, as in the reference) ---
 *
 * The PLC pushes the subscribed items' values: an initial notification, then one per
 * cycle in which a value changed. Notifications are read with
 * s7commplus_client_receive_notification; those that arrive while a request waits for its
 * reply are queued. */

typedef struct s7commplus_subscription_item {
    uint32_t access_area;   /**< e.g. 0x8A0E0001 for DB 1, 0x52 for the M area */
    const uint32_t *lids;   /**< the LID path, at least one */
    size_t lid_count;
    int has_access_sub_area;
    uint32_t access_sub_area; /**< default: 2550 (DB value actual) for a DB, else 3736 */
    uint32_t symbol_crc;      /**< 0, as the reference sends for named reads */
    uint32_t reference_id;    /**< 0: the item's 1-based position */
} s7commplus_subscription_item;

/** Parse a browse access sequence ("8A0E0007.A.2": hex area, then hex LIDs) into `area` and
 * at most `capacity` LIDs. */
s7commplus_status s7commplus_parse_access_sequence(const char *text, uint32_t *area, uint32_t *lids, size_t capacity,
                                                   size_t *lid_count);

typedef struct s7commplus_subscription_options {
    uint32_t cycle_ms;  /**< sampling cycle, default 100 */
    int credit_limit;   /**< notifications the PLC may send before more credit, -1 unlimited, default 10 */
    unsigned credit_step; /**< credits granted before a finite limit runs out, default 5 */
    size_t queue_size;  /**< notifications kept per subscription, default 100 */
} s7commplus_subscription_options;

void s7commplus_subscription_options_init(s7commplus_subscription_options *options);

/** Create a data subscription in the session's subscription container; NULL options take
 * the defaults. */
s7commplus_status s7commplus_client_create_subscription(s7commplus_client *client,
                                                        const s7commplus_subscription_item *items, size_t count,
                                                        const s7commplus_subscription_options *options,
                                                        uint32_t *subscription_id);
/** Delete one data subscription; the session's others keep running. */
s7commplus_status s7commplus_client_delete_subscription(s7commplus_client *client, uint32_t subscription_id);

/** The next notification of `subscription_id` (0: of any data subscription), waiting at most
 * `timeout_ms` (negative: the connect timeout). S7COMMPLUS_ERR_TIMEOUT when none came; the
 * session stays usable unless a frame was cut off part-way. Free the result with
 * s7commplus_notification_free. Notifications whose change counter is not the
 * subscription's are dropped, and credit is granted as the reference does. */
s7commplus_status s7commplus_client_receive_notification(s7commplus_client *client, uint32_t subscription_id,
                                                         int timeout_ms, s7commplus_notification **notification);

/** Called with each notification of a subscription as the client dispatches it (while
 * receiving notifications), after it is queued for s7commplus_client_receive_notification.
 * The notification is only valid during the call; do not call the client from a callback. */
typedef void (*s7commplus_subscription_callback)(void *user_data, const s7commplus_notification *notification);

/** A callback and its user data. */
typedef struct s7commplus_subscription_callback_entry {
    s7commplus_subscription_callback callback;
    void *user_data;
} s7commplus_subscription_callback_entry;

/** Call `callback` with every notification of `subscription_id`, after the ones added before.
 * Callbacks stay with a lost subscription that s7commplus_client_resubscribe creates again,
 * as the Python client's add_subscription_callback. */
s7commplus_status s7commplus_client_add_subscription_callback(s7commplus_client *client, uint32_t subscription_id,
                                                              s7commplus_subscription_callback callback,
                                                              void *user_data);
/** Remove the first callback added with this function and user data; nothing when none was. */
s7commplus_status s7commplus_client_remove_subscription_callback(s7commplus_client *client, uint32_t subscription_id,
                                                                 s7commplus_subscription_callback callback,
                                                                 void *user_data);

typedef struct s7commplus_subscription_diagnostics {
    size_t queued_notifications;
    size_t dropped_notifications;  /**< queue overflows and stale change counters */
    uint64_t missed_sequence_updates; /**< gaps in the sequence numbers */
} s7commplus_subscription_diagnostics;

s7commplus_status s7commplus_client_subscription_diagnostics(s7commplus_client *client, uint32_t subscription_id,
                                                             s7commplus_subscription_diagnostics *diagnostics);

/** The ids of the data subscriptions that ended with an earlier session and are not yet
 * restored: writes at most `capacity` into `ids` (NULL to count) and returns how many there are. */
size_t s7commplus_client_lost_subscriptions(const s7commplus_client *client, uint32_t *ids, size_t capacity);
/** Stop remembering the subscriptions lost with an earlier session. */
void s7commplus_client_forget_lost_subscriptions(s7commplus_client *client);

/** One lost subscription that s7commplus_client_resubscribe tried to create again. */
typedef struct s7commplus_restored_subscription {
    uint32_t old_id;
    uint32_t new_id;           /**< the PLC's id for it now, when status is S7COMMPLUS_OK */
    s7commplus_status status;  /**< the creation's outcome; a failed one stays lost for another try */
} s7commplus_restored_subscription;

/** Create the lost data subscriptions again, with their items and options, after a
 * reconnect. `results` (free with free()) gets one entry per lost subscription; the return
 * value is S7COMMPLUS_OK when all were restored, else the first failure (its message in
 * s7commplus_client_last_error). Notifications from the gap are not replayed. */
s7commplus_status s7commplus_client_resubscribe(s7commplus_client *client, s7commplus_restored_subscription **results,
                                                size_t *count);

/* --- Alarms --- */

/** Subscribe to alarm events. `language_ids` (Windows LCIDs; NULL for every language) asks
 * for texts and `domains` (NULL for all) filters alarm domains. An S7-1200 refuses both: the
 * request then leaves them out, and they must be NULL. credit_limit: -1 unlimited, or 0..255. */
s7commplus_status s7commplus_client_create_alarm_subscription(s7commplus_client *client, const uint32_t *language_ids,
                                                              size_t language_count, const uint16_t *domains,
                                                              size_t domain_count, int credit_limit,
                                                              uint32_t *subscription_id);
s7commplus_status s7commplus_client_delete_alarm_subscription(s7commplus_client *client, uint32_t subscription_id);
/** The next alarm notification, with texts filtered to `language_ids` (NULL for all). Free
 * with s7commplus_alarm_notification_free. */
s7commplus_status s7commplus_client_receive_alarm_notification(s7commplus_client *client, const uint32_t *language_ids,
                                                               size_t language_count, int timeout_ms,
                                                               s7commplus_alarm_notification **notification);
/** The PLC's active alarms (an EXPLORE of the alarm subsystem); no subscription needed. Free
 * with s7commplus_alarms_free. */
s7commplus_status s7commplus_client_read_alarms(s7commplus_client *client, const uint32_t *language_ids,
                                                size_t language_count, s7commplus_alarms **alarms);

/* --- The CPU: operating state, clock and identification --- */

/** The CPU's operating state, as s7commplus_get_cpu_state() reads it. */
typedef enum s7commplus_cpu_state {
    S7COMMPLUS_CPU_UNKNOWN = 0, /**< startup, hold, or a PLC that does not report it */
    S7COMMPLUS_CPU_RUN = 1,
    S7COMMPLUS_CPU_STOP = 2
} s7commplus_cpu_state;

/** Values of an operating-state request (CPUexecUnit.OperatingStateREQ). */
#define S7COMMPLUS_OPERATING_STATE_STOP 1
#define S7COMMPLUS_OPERATING_STATE_RESET_RETENTIVE 2 /**< untested; s7commplus_set_operating_state refuses it */
#define S7COMMPLUS_OPERATING_STATE_RUN 3
#define S7COMMPLUS_OPERATING_STATE_RUN_REDUNDANT 4   /**< untested; s7commplus_set_operating_state refuses it */

/** Read the CPU's operating state from an EXPLORE of its execution unit (experimental, as in
 * the reference). */
s7commplus_status s7commplus_get_cpu_state(s7commplus_client *client, s7commplus_cpu_state *state);

/** Send an operating-state request and report the PLC's return value without judging it.
 * Nothing confirms that the state changed: read it back with s7commplus_get_cpu_state().
 * This stops or starts the PLC program: use it only where that is safe. */
s7commplus_status s7commplus_request_operating_state(s7commplus_client *client, int32_t state,
                                                     uint64_t *return_value);

/** Put the CPU in STOP or RUN (S7COMMPLUS_OPERATING_STATE_STOP or _RUN) and wait up to
 * `timeout_ms` (< 0: do not wait) until it reports that state. S7COMMPLUS_ERR_PLC when the PLC
 * refuses, S7COMMPLUS_ERR_TIMEOUT when it does not get there (the session stays open), S7COMMPLUS_ERR_UNSUPPORTED for the
 * untested states (nothing is sent). A PLC that reported no state before the request is not
 * waited for. Confirmed by the reference on five S7-1200/1500 CPUs; this stops or starts the
 * PLC program: use it only where that is safe. */
s7commplus_status s7commplus_set_operating_state(s7commplus_client *client, int32_t state, int timeout_ms);

/** Read the PLC's clock: nanoseconds since 1970-01-01 UTC. */
s7commplus_status s7commplus_get_plc_time(s7commplus_client *client, uint64_t *nanoseconds);
/** Set the PLC's clock, as TIA Portal's "Set time" does: nanoseconds since 1970-01-01 UTC. */
s7commplus_status s7commplus_set_plc_time(s7commplus_client *client, uint64_t nanoseconds);

/** What a CPU reports about itself: its PROFINET I&M0 to I&M3 records and its module name.
 * A `has_` flag is 0 when the PLC refused that read (a protected PLC may refuse I&M1 to I&M3
 * and the module name before a login) or answered with an empty record (a CPU with no project
 * loaded does so for I&M1 to I&M3). Texts have their padding removed. */
typedef struct s7commplus_identification {
    int has_im0;
    char order_number[21];         /**< e.g. "6ES7 211-1AE40-0XB0" */
    char serial_number[17];
    uint16_t hardware_revision;
    char firmware[16];             /**< with its prefix, e.g. "V4.5.2" */
    int has_im1;
    char plant_designation[33];
    char location[23];
    int has_im2;
    char installation_date[17];    /**< as TIA wrote it, e.g. "2026-11-26 11:28" */
    int has_im3;
    char additional_information[55];
    char *module_name;             /**< UTF-8, the CPU's name in the TIA project; NULL when refused */
} s7commplus_identification;

/** Read the CPU's identification with one request per record, as TIA's "Online &
 * diagnostics" does. Release with s7commplus_identification_clear. */
s7commplus_status s7commplus_read_identification(s7commplus_client *client, s7commplus_identification *identification);
/** Free what s7commplus_read_identification allocated. */
void s7commplus_identification_clear(s7commplus_identification *identification);

/* --- Named tags ---
 *
 * Reads and writes by the names browse() gives ("DB5.motor.speed"). The client browses once
 * on first use and keeps the result as its tag catalog until s7commplus_refresh_tag_catalog().
 * Requests carry symbol CRC 0 (no layout check), so refresh the catalog after a program
 * download before writing, or check with s7commplus_refresh_caches_if_program_changed(). */

/** Browse again and replace the tag catalog. */
s7commplus_status s7commplus_refresh_tag_catalog(s7commplus_client *client);
/** Forget the tag catalog; the next name lookup browses again. */
void s7commplus_invalidate_tag_catalog(s7commplus_client *client);
/** Browse again when the PLC program changed since the catalog was browsed; `*changed` says
 * whether it did. It compares the data-block list and, when that is unchanged, the type-info
 * modification time of every browsed data block (one small EXPLORE each); a time that no
 * longer answers counts as a change. Without a catalog it browses one.
 *
 * It narrows the window in which a stale address is used, it does not close it: a change
 * confined to a nested UDT may not show in the block's own time, and a block whose time the
 * PLC does not report is checked by the block list only. Refresh after a known download, and
 * call this before writing after a possible one. */
s7commplus_status s7commplus_refresh_caches_if_program_changed(s7commplus_client *client, int *changed);
/** The catalog's tags, in browse order (browsed now if there is none). Valid until the next
 * refresh or invalidation. Use s7commplus_tag_is_member() to find a struct's or array's leaves. */
s7commplus_status s7commplus_tag_catalog(s7commplus_client *client, const s7commplus_variable **tags, size_t *count);
/** The catalog's tag named `name`; S7COMMPLUS_ERR_ARGUMENT for an unknown name. */
s7commplus_status s7commplus_resolve_tag(s7commplus_client *client, const char *name, const s7commplus_variable **tag);

/** The result of one tag read: its raw bytes (allocated), or the PLC's error. */
typedef struct s7commplus_tag_result {
    uint8_t *data;  /**< big-endian bytes, as s7commplus_value_decode() takes them; NULL on an error */
    size_t size;
    uint64_t error; /**< non-zero: the PLC refused the item */
} s7commplus_tag_result;

/** Read tags by name, one result per name, split over several requests by the batch limits.
 * S7COMMPLUS_ERR_PLC when the PLC refused one or more (the others are still filled in). Free
 * the results with s7commplus_tag_results_clear. */
s7commplus_status s7commplus_read_tags(s7commplus_client *client, const char *const *names, size_t count,
                                       s7commplus_tag_result *results);
void s7commplus_tag_results_clear(s7commplus_tag_result *results, size_t count);
/** Write tags by name. Each value is the tag's raw bytes in the layout s7commplus_read_tags
 * returns (s7commplus_value_encode() builds them). Every value is encoded before anything is
 * sent; a batch over the limits is split and is not atomic. Writes are never retried.
 * S7COMMPLUS_ERR_PLC when the PLC refused one or more (`errors` says which). */
s7commplus_status s7commplus_write_tags(s7commplus_client *client, const char *const *names,
                                        const uint8_t *const *data, const size_t *sizes, size_t count,
                                        uint64_t *errors);
/** Read one tag's raw bytes, allocated: free with s7commplus_free. */
s7commplus_status s7commplus_read_tag(s7commplus_client *client, const char *name, uint8_t **data, size_t *size);
/** Write one tag's raw bytes. */
s7commplus_status s7commplus_write_tag(s7commplus_client *client, const char *name, const uint8_t *data, size_t size);
/** Read one tag as a typed value (see s7commplus/values.h); release it with
 * s7commplus_value_clear. A DTL, which the tag list holds as its eight members (YEAR to
 * NANOSECOND), reads as a DATE_TIME from one batch of those members. Other structs and arrays:
 * read their leaves (s7commplus_tag_is_member). */
s7commplus_status s7commplus_read_value(s7commplus_client *client, const char *name, s7commplus_value *value);
/** Write a typed value to one tag: S7COMMPLUS_ERR_ARGUMENT or _RANGE, with nothing sent, for
 * a value that does not fit the tag. A DTL takes a DATE_TIME from 1970-01-01 to
 * 2262-04-11 23:47:16.854775807, written to its members (WEEKDAY computed) in one batch. */
s7commplus_status s7commplus_write_value(s7commplus_client *client, const char *name, const s7commplus_value *value);

#ifdef __cplusplus
}
#endif

#endif
