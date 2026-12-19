/* zlib streams with Siemens preset dictionaries; see s7commplus/blob.h. */
#include "s7commplus/blob.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "blob_internal.h"
#include "inflate.h"

#define MAX_TEXT ((size_t)64 << 20)
#define MAX_DICTIONARY ((size_t)1 << 20)

/* The dictionaries of thomas-v2/S7CommPlusDriver's BlobDecompressor.cs, named as the
 * Python package's s7commplus/zlib_dicts files. */
static const s7commplus_preset PRESETS[] = {
    {0x1398a37fu, "CompilerSettings", 0x90000001u}, {0x1bac39f0u, "DebugInfo", 0x90000001u},
    {0x3c55436au, "LineComm", 0x98000001u},         {0x4b8416f0u, "IntfDesc", 0x90000001u},
    {0x5814b03bu, "IdentES", 0x98000001u},          {0x66052b13u, "DebugInfo IntfDesc", 0x98000001u},
    {0x79b2bda3u, "LineComm", 0x90000001u},         {0x81d8db20u, "IdentES", 0x90000002u},
    {0x845fc605u, "NWT", 0x98000001u},              {0x9b6a3a92u, "ExtRefData", 0x90000001u},
    {0xab6fa31eu, "NWC", 0x90000001u},              {0xb0155ff8u, "IntRefData", 0x98000001u},
    {0xc5d26ac3u, "NWC", 0x98000001u},              {0xce9b821bu, "IntfDescTag", 0x90000001u},
    {0xda4a88f4u, "IntRefData", 0x90000001u},       {0xdf91b6bbu, "IdentES", 0x90000001u},
    {0xe2729ea1u, "TagLineComm", 0x90000001u},      {0xefaeae49u, "BodyDesc", 0x90000001u},
    {0xfd69ac74u, "NWT", 0x90000001u},
};
#define PRESET_COUNT (sizeof PRESETS / sizeof PRESETS[0])

static struct {
    uint8_t *data;
    size_t size;
} dictionaries[PRESET_COUNT];

static uint32_t adler32(const uint8_t *data, size_t size) {
    uint32_t a = 1, b = 0;
    while (size > 0) {
        size_t chunk = size < 5552 ? size : 5552; /* no overflow before the modulo */
        size -= chunk;
        while (chunk--) {
            a += *data++;
            b += a;
        }
        a %= 65521u;
        b %= 65521u;
    }
    return b << 16 | a;
}

size_t s7commplus_preset_count(void) { return PRESET_COUNT; }

const s7commplus_preset *s7commplus_preset_at(size_t index) { return index < PRESET_COUNT ? &PRESETS[index] : NULL; }

static int preset_index(uint32_t adler) {
    for (size_t i = 0; i < PRESET_COUNT; i++) {
        if (PRESETS[i].adler == adler) return (int)i;
    }
    return -1;
}

const s7commplus_preset *s7commplus_preset_lookup(uint32_t adler) {
    int index = preset_index(adler);
    return index < 0 ? NULL : &PRESETS[index];
}

s7commplus_status s7commplus_add_zlib_dictionary(const uint8_t *data, size_t size) {
    if (data == NULL && size > 0) return S7COMMPLUS_ERR_ARGUMENT;
    int index = preset_index(adler32(data, size));
    if (index < 0) return S7COMMPLUS_ERR_ARGUMENT;
    uint8_t *copy = malloc(size > 0 ? size : 1);
    if (copy == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    if (size > 0) memcpy(copy, data, size);
    free(dictionaries[index].data);
    dictionaries[index].data = copy;
    dictionaries[index].size = size;
    return S7COMMPLUS_OK;
}

int s7commplus_has_zlib_dictionary(uint32_t adler) {
    int index = preset_index(adler);
    return index >= 0 && dictionaries[index].data != NULL;
}

void s7commplus_clear_zlib_dictionaries(void) {
    for (size_t i = 0; i < PRESET_COUNT; i++) {
        free(dictionaries[i].data);
        dictionaries[i].data = NULL;
        dictionaries[i].size = 0;
    }
}

/* Read a whole file; S7COMMPLUS_ERR_IO when it cannot be opened. */
static s7commplus_status read_file(const char *path, s7cp_buf *out) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) return S7COMMPLUS_ERR_IO;
    uint8_t chunk[4096];
    size_t got;
    s7commplus_status status = S7COMMPLUS_OK;
    while ((got = fread(chunk, 1, sizeof chunk, file)) > 0) {
        if (out->size + got > MAX_DICTIONARY) {
            status = S7COMMPLUS_ERR_RANGE;
            break;
        }
        s7cp_buf_append(out, chunk, got);
    }
    if (status == S7COMMPLUS_OK && ferror(file)) status = S7COMMPLUS_ERR_IO;
    fclose(file);
    if (status == S7COMMPLUS_OK && out->failed) status = S7COMMPLUS_ERR_NO_MEMORY;
    return status;
}

s7commplus_status s7commplus_load_zlib_dictionaries(const char *directory, size_t *loaded) {
    if (loaded != NULL) *loaded = 0;
    if (directory == NULL) return S7COMMPLUS_ERR_ARGUMENT;
    size_t length = strlen(directory);
    char *path = malloc(length + 64);
    if (path == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    s7commplus_status status = S7COMMPLUS_OK;
    s7cp_buf content;
    s7cp_buf_init(&content);
    for (size_t i = 0; i < PRESET_COUNT && status == S7COMMPLUS_OK; i++) {
        const s7commplus_preset *preset = &PRESETS[i];
        int written = snprintf(path, length + 64, "%s%s%08x_", directory,
                               length > 0 && directory[length - 1] != '/' && directory[length - 1] != '\\' ? "/" : "",
                               (unsigned)preset->adler);
        char *name = path + written;
        for (const char *k = preset->kind; *k != '\0'; k++) *name++ = *k == ' ' ? '_' : *k;
        snprintf(name, 16, "_%08x.xml", (unsigned)preset->version);
        s7cp_buf_clear(&content);
        s7commplus_status read = read_file(path, &content);
        if (read == S7COMMPLUS_ERR_IO) continue; /* not there */
        if (read != S7COMMPLUS_OK) {
            status = read;
            break;
        }
        size_t size = content.size;
        while (size > 0 && content.data[size - 1] == '\n') size--;
        if (adler32(content.data, size) != preset->adler) {
            status = S7COMMPLUS_ERR_MALFORMED;
            break;
        }
        status = s7commplus_add_zlib_dictionary(content.data, size);
        if (status == S7COMMPLUS_OK && loaded != NULL) (*loaded)++;
    }
    s7cp_buf_free(&content);
    free(path);
    return status;
}

/* Strict UTF-8, as Python's bytes.decode("utf-8"): no overlong forms, surrogates or code
 * points past U+10FFFF. */
static int valid_utf8(const uint8_t *text, size_t size) {
    size_t i = 0;
    while (i < size) {
        uint8_t c = text[i];
        if (c < 0x80) {
            i++;
            continue;
        }
        size_t extra;
        uint8_t low = 0x80, high = 0xbf; /* the range of the second byte */
        if (c >= 0xc2 && c <= 0xdf) extra = 1;
        else if (c >= 0xe0 && c <= 0xef) {
            extra = 2;
            if (c == 0xe0) low = 0xa0;
            if (c == 0xed) high = 0x9f;
        } else if (c >= 0xf0 && c <= 0xf4) {
            extra = 3;
            if (c == 0xf0) low = 0x90;
            if (c == 0xf4) high = 0x8f;
        } else return 0;
        if (size - i <= extra) return 0;
        if (text[i + 1] < low || text[i + 1] > high) return 0;
        for (size_t k = 2; k <= extra; k++) {
            if ((text[i + k] & 0xc0) != 0x80) return 0;
        }
        i += extra + 1;
    }
    return 1;
}

static s7commplus_status inflate_status(s7cp_inflate_result result) {
    switch (result) {
    case S7CP_INFLATE_DONE: return S7COMMPLUS_OK;
    case S7CP_INFLATE_TRUNCATED: return S7COMMPLUS_ERR_TRUNCATED;
    case S7CP_INFLATE_TOO_LARGE: return S7COMMPLUS_ERR_RANGE;
    case S7CP_INFLATE_NO_MEMORY: return S7COMMPLUS_ERR_NO_MEMORY;
    case S7CP_INFLATE_CORRUPT: break;
    }
    return S7COMMPLUS_ERR_MALFORMED;
}

/* A dictionary to use instead of the loaded ones (the decoder oracle's). */
typedef struct given_dictionary {
    int present; /* 0: no dictionary at all */
    const uint8_t *data;
    size_t size;
} given_dictionary;

/* decompress_blob, with `given` (when not NULL) as the only dictionary, and *truncated set
 * when a preset-dictionary stream ends before its final block. */
static s7commplus_status decompress_at(const uint8_t *data, size_t size, size_t offset, const given_dictionary *given,
                                       char **text, size_t *text_size, int *truncated) {
    *truncated = 0;
    *text = NULL;
    if (text_size != NULL) *text_size = 0;
    if (offset > size) offset = size; /* as a Python slice */
    const uint8_t *stream = data != NULL ? data + offset : NULL;
    size_t length = size - offset;
    s7cp_buf out;
    s7cp_buf_init(&out);
    s7commplus_status status;
    if (length >= 6 && stream[0] == 0x78 && (stream[1] & 0x20) != 0) {
        const uint8_t *dictionary;
        size_t dictionary_size;
        if (given != NULL) {
            if (!given->present || adler32(given->data, given->size) != s7cp_get_u32(stream + 2)) {
                return S7COMMPLUS_ERR_UNSUPPORTED;
            }
            dictionary = given->data;
            dictionary_size = given->size;
        } else {
            int index = preset_index(s7cp_get_u32(stream + 2));
            if (index < 0 || dictionaries[index].data == NULL) return S7COMMPLUS_ERR_UNSUPPORTED;
            dictionary = dictionaries[index].data;
            dictionary_size = dictionaries[index].size;
        }
        /* zlib's streaming inflate: a stream cut short gives what was decoded. */
        s7cp_inflate_result result = s7cp_inflate(stream + 6, length - 6, dictionary, dictionary_size, MAX_TEXT, &out, NULL);
        *truncated = result == S7CP_INFLATE_TRUNCATED;
        status = result == S7CP_INFLATE_TRUNCATED ? S7COMMPLUS_OK : inflate_status(result);
    } else {
        /* zlib.decompress: a complete stream with a valid header and Adler-32. */
        if (length < 2) {
            status = S7COMMPLUS_ERR_TRUNCATED;
        } else if ((stream[0] & 0x0f) != 8 || (stream[0] >> 4) > 7 || s7cp_get_u16(stream) % 31 != 0 ||
                   (stream[1] & 0x20) != 0) {
            status = S7COMMPLUS_ERR_MALFORMED; /* not deflate, or it needs a dictionary */
        } else {
            size_t consumed = 0;
            status = inflate_status(s7cp_inflate(stream + 2, length - 2, NULL, 0, MAX_TEXT, &out, &consumed));
            if (status == S7COMMPLUS_OK) {
                const uint8_t *trailer = stream + 2 + consumed;
                if (length - 2 - consumed < 4) status = S7COMMPLUS_ERR_TRUNCATED;
                else if (s7cp_get_u32(trailer) != adler32(out.data, out.size)) status = S7COMMPLUS_ERR_MALFORMED;
            }
        }
    }
    if (status == S7COMMPLUS_OK && !valid_utf8(out.data, out.size)) status = S7COMMPLUS_ERR_MALFORMED;
    if (status == S7COMMPLUS_OK) {
        s7cp_buf_u8(&out, 0);
        if (out.failed) status = S7COMMPLUS_ERR_NO_MEMORY;
    }
    if (status != S7COMMPLUS_OK) {
        s7cp_buf_free(&out);
        return status;
    }
    if (text_size != NULL) *text_size = out.size - 1;
    *text = (char *)out.data; /* the caller frees it with s7commplus_free */
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_decompress_blob(const uint8_t *data, size_t size, size_t offset, char **text,
                                             size_t *text_size) {
    if (text == NULL || (data == NULL && size > 0)) return S7COMMPLUS_ERR_ARGUMENT;
    int truncated;
    return decompress_at(data, size, offset, NULL, text, text_size, &truncated);
}

static const uint8_t *find_pair(const uint8_t *data, size_t size, uint8_t first, uint8_t second) {
    for (size_t i = 0; i + 1 < size; i++) {
        if (data[i] == first && data[i + 1] == second) return data + i;
    }
    return NULL;
}

/* find_and_decompress; `refuse_truncated` makes a preset stream cut short an
 * S7COMMPLUS_ERR_TRUNCATED, where Python's answer is whatever it decoded. */
static s7commplus_status find_and_decompress(const uint8_t *data, size_t size, const given_dictionary *given,
                                             int refuse_truncated, char **text, size_t *text_size) {
    static const uint8_t MAGICS[] = {0x7d, 0x01, 0x5e, 0x9c, 0xda};
    if (text == NULL || (data == NULL && size > 0)) return S7COMMPLUS_ERR_ARGUMENT;
    *text = NULL;
    if (text_size != NULL) *text_size = 0;
    for (size_t m = 0; m < sizeof MAGICS; m++) {
        const uint8_t *found = data != NULL ? find_pair(data, size, 0x78, MAGICS[m]) : NULL;
        if (found == NULL) continue;
        int truncated;
        s7commplus_status status = decompress_at(data, size, (size_t)(found - data), given, text, text_size, &truncated);
        if (truncated && refuse_truncated) { /* whether or not the part decoded is UTF-8 */
            free(*text);
            *text = NULL;
            if (text_size != NULL) *text_size = 0;
            return S7COMMPLUS_ERR_TRUNCATED;
        }
        if (status == S7COMMPLUS_OK) return S7COMMPLUS_OK;
        if (status == S7COMMPLUS_ERR_NO_MEMORY) return status;
        /* Python moves on after a ValueError or zlib.error. */
    }
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_find_and_decompress(const uint8_t *data, size_t size, char **text, size_t *text_size) {
    return find_and_decompress(data, size, NULL, 0, text, text_size);
}

s7commplus_status s7cp_find_and_decompress_with(const uint8_t *data, size_t size, const uint8_t *dictionary,
                                                size_t dictionary_size, char **text, size_t *text_size) {
    given_dictionary given = {dictionary != NULL, dictionary, dictionary_size};
    return find_and_decompress(data, size, &given, 1, text, text_size);
}

int s7commplus_next_preset_header(const uint8_t *data, size_t size, size_t *position,
                                  const s7commplus_preset **preset) {
    if (data == NULL || position == NULL) return 0;
    for (size_t i = *position; i < size && size - i >= 6; i++) {
        if (data[i] != 0x78 || (data[i + 1] & 0x20) == 0 || s7cp_get_u16(data + i) % 31 != 0) continue;
        const s7commplus_preset *match = s7commplus_preset_lookup(s7cp_get_u32(data + i + 2));
        if (match == NULL) continue;
        *position = i;
        if (preset != NULL) *preset = match;
        return 1;
    }
    return 0;
}

int s7commplus_find_preset_stream(const uint8_t *data, size_t size, const char *const *kinds, size_t kind_count,
                                  size_t *offset) {
    if (kinds == NULL || offset == NULL) return 0;
    size_t best_rank = kind_count, best_offset = 0;
    size_t position = 0;
    const s7commplus_preset *preset;
    while (best_rank > 0 && s7commplus_next_preset_header(data, size, &position, &preset)) {
        for (size_t rank = 0; rank < best_rank; rank++) {
            if (kinds[rank] != NULL && strcmp(kinds[rank], preset->kind) == 0) {
                best_rank = rank;
                best_offset = position;
                break;
            }
        }
        position++;
    }
    if (best_rank == kind_count) return 0;
    *offset = best_offset;
    return 1;
}
