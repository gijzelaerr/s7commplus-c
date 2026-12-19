/* Internal: the IdentES step of s7commplus_parse_block_properties, for the decoder oracle. */
#ifndef S7COMMPLUS_BLOCK_INTERNAL_H
#define S7COMMPLUS_BLOCK_INTERNAL_H

#include <stddef.h>

#include "s7commplus/block.h"

/* Fill the IdentES fields of `p` (author, family, user-defined id, version and, when
 * p->block_type is "DB", the data block kind and type) from an IdentES document; a
 * document that is empty or not well formed counts as none. */
s7commplus_status s7cp_block_ident_details(const char *xml, size_t size, s7commplus_block_properties *p);

#endif
