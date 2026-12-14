/* Internal: the PObject walk of an EXPLORE of the PLC program (s7commplus
 * _parse_program_objects). */
#ifndef S7COMMPLUS_TYPEINFO_INTERNAL_H
#define S7COMMPLUS_TYPEINFO_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/client.h"

/* Every object of the reply payload (from its return value), each listed when it closes,
 * children before their parent. The walk stops at the first attribute value it cannot
 * decode, as the reference does. */
s7commplus_status s7cp_parse_program_objects(const uint8_t *payload, size_t size, s7commplus_program_object **objects,
                                             size_t *count);

/* Most tree nodes a tag-list walk visits before it fails with S7COMMPLUS_ERR_TOO_LONG
 * (4 million; arrays expand to one node per element). Tests lower it. */
extern size_t s7cp_typeinfo_node_limit;

#endif
