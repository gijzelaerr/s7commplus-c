/**
 * @file
 * Subscription and alarm notifications (opcode 0x33).
 *
 * s7commplus_decode_notification follows lean-s7commplus (LeanS7CommPlus/Notification.lean):
 * the opcode, the subscription object id, three reserved words, the credit tick, the
 * sequence number (VLQ), a change counter or an eight-byte timestamp whose first byte is 0
 * followed by the change counter, then items up to the status 0x00: 0x92 (a UInt32
 * reference and a value), 0x9B (a VLQ reference and a value), 0x03 or 0x13 (a UInt32
 * reference whose read failed).
 *
 * s7commplus_decode_alarm_notification follows LeanS7CommPlus/Alarm.lean: a notification
 * head without items, then, unless the input ends or its next byte is 0, the alarm
 * subscription id, a reserved word, the return value 0x81 and the alarm objects. Each
 * object of the alarm class (2681) becomes an s7commplus_alarm as the Python reference's
 * parse_alarm_notification reports it.
 */
#ifndef S7COMMPLUS_NOTIFICATION_H
#define S7COMMPLUS_NOTIFICATION_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define S7COMMPLUS_ITEM_VALUE 0x92u
#define S7COMMPLUS_ITEM_VALUE_VLQ 0x9bu
#define S7COMMPLUS_ITEM_ERROR 0x03u
#define S7COMMPLUS_ITEM_REFUSED 0x13u

typedef struct s7commplus_notification_item {
    uint8_t status;     /**< one of S7COMMPLUS_ITEM_* */
    uint32_t reference; /**< the item's reference id */
    uint8_t datatype;   /**< of a value */
    /** The bytes s7commplus decode_pvalue_to_bytes returns for the value: fixed-width values
     * big-endian in their width, VLQ integers widened to 4 or 8 bytes, the data of a BLOB or
     * WSTRING, the elements of an array joined. */
    const uint8_t *value;
    size_t value_size;
} s7commplus_notification_item;

typedef struct s7commplus_notification {
    uint32_t subscription_id;
    uint16_t reserved[3];
    uint8_t credit_tick;
    uint32_t sequence_number;
    int has_timestamp;
    uint64_t timestamp_us; /**< microseconds, when has_timestamp */
    uint8_t change_counter;
    size_t item_count; /**< in the order of the notification */
    s7commplus_notification_item *items;
} s7commplus_notification;

/** Decode a notification from its opcode to the end of its item list. */
s7commplus_status s7commplus_decode_notification(const uint8_t *data, size_t size, s7commplus_notification **notification,
                                                 size_t *consumed);
void s7commplus_notification_free(s7commplus_notification *notification);

/** The subscription object id of any notification (the four bytes after the opcode). */
s7commplus_status s7commplus_notification_subscription_id(const uint8_t *data, size_t size, uint32_t *subscription_id);

typedef enum s7commplus_alarm_state {
    S7COMMPLUS_ALARM_UNKNOWN = 0,
    S7COMMPLUS_ALARM_COMING = 1,
    S7COMMPLUS_ALARM_GOING = 2
} s7commplus_alarm_state;

/** The texts of an alarm in one language, UTF-8, with its associated values filled in
 * where the PLC text has an "@N%fmt@" placeholder the reference can fill. */
typedef struct s7commplus_alarm_text {
    uint32_t language_id; /**< a Windows LCID, 1033 = English (US) */
    char *info_text;      /**< text id 1 */
    char *alarm_text;     /**< text id 2 */
    char *additional_texts[9]; /**< text ids 3 to 11 */
} s7commplus_alarm_text;

typedef struct s7commplus_alarm_value {
    uint32_t root_id; /**< the software datatype of the value */
    const uint8_t *data;
    size_t size;
} s7commplus_alarm_value;

typedef struct s7commplus_alarm {
    /** int() of the attributes, 0 when absent; a negative value as its 64-bit pattern. */
    uint64_t cpu_alarm_id;
    int64_t all_states_info;
    int64_t domain;
    int64_t message_type;
    int64_t sequence_counter;
    char *name; /**< UTF-8, never NULL */
    s7commplus_alarm_state state;
    int has_timestamp;
    uint64_t timestamp; /**< of the coming or going state */
    int has_acknowledge_timestamp;
    uint64_t acknowledge_timestamp;
    const uint8_t *hmi_info;
    size_t hmi_info_size;
    size_t associated_value_count;
    s7commplus_alarm_value *associated_values;
    size_t text_count;
    s7commplus_alarm_text *texts;
} s7commplus_alarm;

typedef struct s7commplus_alarm_notification {
    uint32_t subscription_id; /**< the alarm subscription id when the head's is 0 */
    uint8_t credit_tick;
    uint32_t sequence_number;
    uint8_t change_counter;
    int has_timestamp;
    uint64_t timestamp_us;
    size_t alarm_count;
    s7commplus_alarm *alarms;
} s7commplus_alarm_notification;

/** `language_ids` (NULL for every language) filters the texts. */
s7commplus_status s7commplus_decode_alarm_notification(const uint8_t *data, size_t size, const uint32_t *language_ids,
                                                       size_t language_count,
                                                       s7commplus_alarm_notification **notification, size_t *consumed);
void s7commplus_alarm_notification_free(s7commplus_alarm_notification *notification);

/** A list of alarms, as read_alarms returns it. */
typedef struct s7commplus_alarms {
    size_t count;
    s7commplus_alarm *alarms;
} s7commplus_alarms;
void s7commplus_alarms_free(s7commplus_alarms *alarms);

#ifdef __cplusplus
}
#endif

#endif
