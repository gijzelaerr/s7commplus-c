/* Internal: notification and alarm decoding shared by the public decoders, the client and
 * the conformance oracle. */
#ifndef S7COMMPLUS_NOTIFICATION_INTERNAL_H
#define S7COMMPLUS_NOTIFICATION_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"
#include "s7commplus/notification.h"
#include "s7commplus/program.h"
#include "tree.h"

/* A data notification, with `lenient` as in tree.h. */
s7commplus_status s7cp_decode_notification(const uint8_t *data, size_t size, int lenient,
                                          s7commplus_notification **notification, size_t *consumed);

/* An alarm notification, with `lenient` as in tree.h. */
s7commplus_status s7cp_decode_alarm_notification(const uint8_t *data, size_t size, int lenient,
                                                 const uint32_t *language_ids, size_t language_count,
                                                 const s7commplus_text_lists *lists,
                                                 s7commplus_alarm_notification **notification, size_t *consumed);

/* The alarms of the alarm-class objects among `count` object trees; the alarms copy what
 * they keep. */
s7commplus_status s7cp_alarms_from_trees(const s7cp_tree *trees, size_t count, const uint32_t *language_ids,
                                         size_t language_count, const s7commplus_text_lists *lists,
                                         s7commplus_alarm **alarms, size_t *alarm_count);
void s7cp_alarm_list_free(s7commplus_alarm *alarms, size_t count);

/* The oracle's `alarm` answer (DecodeMain.lean alarmText) for an input that must decode
 * whole: `ID:TICK:SEQUENCE:TIMESTAMP:COUNTER:ALARMS`. */
s7commplus_status s7cp_alarm_oracle_text(const uint8_t *data, size_t size, s7cp_buf *out);

/* The oracle's `alarmrecords` answer for the objects at the start of `data` (DecodeMain.lean
 * alarmRecordText); `consumed` is the offset after them. */
s7commplus_status s7cp_alarm_records_oracle_text(const uint8_t *data, size_t size, s7cp_buf *out, size_t *consumed);

/* Fill the tokens of an alarm text, such as "@1%d@", from the associated values as the Python
 * reference's _interpolate_associated_values does, and with `lists` (or NULL) those that name
 * a text list, in `language`. `text` is UTF-8; a token that cannot be filled in stays. */
void s7cp_fill_alarm_text(s7cp_buf *out, const char *text, size_t size, const s7commplus_alarm_value *values,
                          size_t value_count, const s7commplus_text_lists *lists, uint32_t language);

#endif
