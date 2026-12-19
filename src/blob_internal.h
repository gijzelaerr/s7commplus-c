/* Internal: blob decompression with a given dictionary, for the decoder oracle. */
#ifndef S7COMMPLUS_BLOB_INTERNAL_H
#define S7COMMPLUS_BLOB_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/status.h"

/* s7commplus_find_and_decompress with `dictionary` (NULL for none) as the only preset
 * dictionary, whatever its Adler-32, instead of the loaded ones; a preset stream cut short
 * is an S7COMMPLUS_ERR_TRUNCATED (s7commplus-lean ExploreXml.findAndDecompress refuses it). */
s7commplus_status s7cp_find_and_decompress_with(const uint8_t *data, size_t size, const uint8_t *dictionary,
                                                size_t dictionary_size, char **text, size_t *text_size);

#endif
