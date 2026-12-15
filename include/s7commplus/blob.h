/**
 * @file
 * Decompression of the zlib streams in which S7-1200/1500 PLCs send XML metadata (tag
 * definitions, interface descriptions, comments).
 *
 * Most of these streams are compressed against one of 19 Siemens preset dictionaries,
 * named by the Adler-32 in the stream's zlib header. The dictionaries are LGPL-3.0 data
 * from S7CommPlusDriver, so this MIT library does not ship them: load them at runtime with
 * s7commplus_load_zlib_dictionaries, for example from the `s7commplus/zlib_dicts`
 * directory of the Python s7commplus package. Without them, a stream that needs one fails
 * with S7COMMPLUS_ERR_UNSUPPORTED.
 *
 * The loaded dictionaries are global to the process: load them before other threads
 * decompress, and do not load or clear them while another thread decompresses.
 */
#ifndef S7COMMPLUS_BLOB_H
#define S7COMMPLUS_BLOB_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/** A preset dictionary that PLCs use. */
typedef struct s7commplus_preset {
    uint32_t adler;   /**< Adler-32 of the dictionary, the DICTID of the zlib header */
    const char *kind; /**< the dictionary family without its version, e.g. "LineComm" or "DebugInfo IntfDesc" */
    uint32_t version; /**< e.g. 0x98000001 */
} s7commplus_preset;

/** The number of known preset dictionaries (19). */
size_t s7commplus_preset_count(void);
/** The known preset at `index` (sorted by Adler-32), or NULL past the end. */
const s7commplus_preset *s7commplus_preset_at(size_t index);
/** The known preset with this Adler-32, or NULL. */
const s7commplus_preset *s7commplus_preset_lookup(uint32_t adler);

/** Load every known dictionary file `{adler}_{kind}_{version}.xml` (kind with `_` for
 * spaces, as the Python package names them) found in `directory`. A file whose content
 * (without trailing newlines) does not have the Adler-32 of its name is an
 * S7COMMPLUS_ERR_MALFORMED; a missing file is skipped. `loaded` (may be NULL) gets the
 * number of dictionaries loaded now. */
s7commplus_status s7commplus_load_zlib_dictionaries(const char *directory, size_t *loaded);
/** Add one dictionary from memory (copied). Its Adler-32 must be that of a known preset,
 * else S7COMMPLUS_ERR_ARGUMENT. */
s7commplus_status s7commplus_add_zlib_dictionary(const uint8_t *data, size_t size);
/** Whether the dictionary with this Adler-32 is loaded. */
int s7commplus_has_zlib_dictionary(uint32_t adler);
/** Forget every loaded dictionary. */
void s7commplus_clear_zlib_dictionaries(void);

/** Decompress the zlib stream at `offset` in `data` into UTF-8 text (allocated and NUL
 * terminated; free with s7commplus_free; `text_size` may be NULL), as the Python
 * client's decompress_blob does:
 *
 * - A header 0x78 with the FDICT flag names a preset dictionary; the deflate data after
 *   the 6-byte header is decoded with it, a truncated stream giving what was decoded and
 *   the trailing Adler-32 not checked. S7COMMPLUS_ERR_UNSUPPORTED when the dictionary is
 *   unknown or not loaded.
 * - Any other stream must be a complete zlib stream with a correct Adler-32
 *   (S7COMMPLUS_ERR_TRUNCATED when it is cut short).
 *
 * Bytes after the stream are ignored. S7COMMPLUS_ERR_MALFORMED for corrupt deflate data
 * or text that is not UTF-8, S7COMMPLUS_ERR_RANGE for more than 64 MiB of text. */
s7commplus_status s7commplus_decompress_blob(const uint8_t *data, size_t size, size_t offset, char **text,
                                             size_t *text_size);

/** Find a zlib stream in an EXPLORE reply and decompress it, as the Python client's
 * find_and_decompress: the first occurrence of each magic 78 7D, 78 01, 78 5E, 78 9C and
 * 78 DA in turn, until one decompresses. `text` is NULL when none does. */
s7commplus_status s7commplus_find_and_decompress(const uint8_t *data, size_t size, char **text, size_t *text_size);

/** Find the next preset-dictionary zlib header at or after `*position`: 0x78, the FDICT
 * flag, a valid FCHECK and the Adler-32 of a known preset. Returns 1 and sets `*position`
 * and `preset` (may be NULL), or 0 when there is none. A match can be a coincidence
 * inside compressed data, which only shows when decompressing from it fails. */
int s7commplus_next_preset_header(const uint8_t *data, size_t size, size_t *position,
                                  const s7commplus_preset **preset);

/** The offset of the first preset stream of the most preferred kind in `kinds` (most
 * preferred first), as the Python client's find_preset_stream. Returns 1 and sets
 * `offset`, or 0 when there is no stream of any of the kinds. */
int s7commplus_find_preset_stream(const uint8_t *data, size_t size, const char *const *kinds, size_t kind_count,
                                  size_t *offset);

#ifdef __cplusplus
}
#endif

#endif
