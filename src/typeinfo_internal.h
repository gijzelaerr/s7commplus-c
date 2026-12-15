/* Internal: the PObject walk of an EXPLORE of the PLC program (s7commplus
 * _parse_program_objects). */
#ifndef S7COMMPLUS_TYPEINFO_INTERNAL_H
#define S7COMMPLUS_TYPEINFO_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"
#include "s7commplus/client.h"
#include "s7commplus/typeinfo.h"

/* Every object of the reply payload (from its return value), each listed when it closes,
 * children before their parent. The walk stops at the first attribute value it cannot
 * decode, as the reference does. */
s7commplus_status s7cp_parse_program_objects(const uint8_t *payload, size_t size, s7commplus_program_object **objects,
                                             size_t *count);

/* A type-info object's modification time (attribute 529, its value bytes). */
typedef struct s7cp_type_time {
    uint32_t rid;
    uint8_t *time;
    size_t size;
} s7cp_type_time;

void s7cp_type_times_free(s7cp_type_time *times, size_t count);

/* s7commplus_build_variables, also giving each root's type-info modification time where the
 * container reports one (times may be NULL). */
s7commplus_status s7cp_build_variables_timed(const uint8_t *explore_reply, size_t size, const s7commplus_type_root *roots,
                                             size_t root_count, s7commplus_variable **variables, size_t *count,
                                             s7cp_type_time **times, size_t *time_count);

/* The modification time of object `relation_id` in an EXPLORE reply payload (from its
 * return value), as s7commplus find_object_attribute: 0 when the PLC reported an error, the
 * object or attribute is absent, or the reply does not parse. */
int s7cp_find_type_info_time(const uint8_t *payload, size_t size, uint32_t relation_id, s7cp_buf *time);

/* Read one PObject from its 0xA1 to its 0xA2 (or the end of the input), as s7commplus
 * typeinfo.parse_object does, and drop it. */
s7commplus_status s7cp_skip_object(s7cp_reader *reader);

/* Most tree nodes a tag-list walk visits before it fails with S7COMMPLUS_ERR_TOO_LONG
 * (4 million; arrays expand to one node per element). Tests lower it. */
extern size_t s7cp_typeinfo_node_limit;

#endif
