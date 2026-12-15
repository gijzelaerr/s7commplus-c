/* A DEFLATE (RFC 1951) decoder with a preset dictionary, for the zlib streams in which
 * S7-1200/1500 PLCs send XML metadata. It decodes bit by bit with canonical Huffman tables,
 * as Mark Adler's puff does; the streams are small enough that speed does not matter. */
#include "inflate.h"

#include <string.h>

#define MAX_BITS 15
#define MAX_LITERAL_CODES 286
#define MAX_DISTANCE_CODES 30
#define FIXED_LITERAL_CODES 288

typedef struct huffman {
    uint16_t count[MAX_BITS + 1]; /* codes of each length */
    uint16_t symbol[FIXED_LITERAL_CODES];
    int incomplete; /* one code of one bit, or none: the other prefixes are invalid */
} huffman;

typedef struct state {
    const uint8_t *in;
    size_t in_size;
    size_t in_pos;
    uint32_t bits;
    unsigned bit_count;
    s7cp_buf *out;
    size_t window_start; /* the dictionary's start in `out` */
    size_t output_start; /* the decompressed text's start in `out` */
    size_t max_output;
} state;

static s7cp_inflate_result need(state *s, unsigned count, uint32_t *value) {
    uint32_t bits = s->bits;
    while (s->bit_count < count) {
        if (s->in_pos == s->in_size) return S7CP_INFLATE_TRUNCATED;
        bits |= (uint32_t)s->in[s->in_pos++] << s->bit_count;
        s->bit_count += 8;
    }
    s->bits = bits >> count;
    s->bit_count -= count;
    *value = bits & ((1u << count) - 1u);
    return S7CP_INFLATE_DONE;
}

#define NEED(s, count, value)                                       \
    do {                                                            \
        s7cp_inflate_result need_result_ = need((s), (count), (value)); \
        if (need_result_ != S7CP_INFLATE_DONE) return need_result_; \
    } while (0)

static s7cp_inflate_result put(state *s, uint8_t byte) {
    if (s->out->size - s->output_start >= s->max_output) return S7CP_INFLATE_TOO_LARGE;
    s7cp_buf_u8(s->out, byte);
    return s->out->failed ? S7CP_INFLATE_NO_MEMORY : S7CP_INFLATE_DONE;
}

/* A stored block: the bytes that are there are copied even when the block is cut off, as
 * zlib's streaming inflate does. */
static s7cp_inflate_result stored(state *s) {
    s->bits = 0;
    s->bit_count = 0; /* to the byte boundary */
    if (s->in_size - s->in_pos < 4) return S7CP_INFLATE_TRUNCATED;
    unsigned length = s->in[s->in_pos] | (unsigned)s->in[s->in_pos + 1] << 8;
    unsigned complement = s->in[s->in_pos + 2] | (unsigned)s->in[s->in_pos + 3] << 8;
    s->in_pos += 4;
    if (length != (~complement & 0xffffu)) return S7CP_INFLATE_CORRUPT;
    size_t available = s->in_size - s->in_pos;
    size_t take = length < available ? length : available;
    if (s->out->size - s->output_start + take > s->max_output) return S7CP_INFLATE_TOO_LARGE;
    s7cp_buf_append(s->out, s->in + s->in_pos, take);
    if (s->out->failed) return S7CP_INFLATE_NO_MEMORY;
    s->in_pos += take;
    return take < length ? S7CP_INFLATE_TRUNCATED : S7CP_INFLATE_DONE;
}

/* Build a canonical code from code lengths; 0 when it is over-subscribed, 1 when complete,
 * 2 when incomplete (allowed only for a single-code distance or literal set). */
static int construct(huffman *h, const uint8_t *lengths, unsigned n) {
    memset(h->count, 0, sizeof h->count);
    h->incomplete = 1;
    for (unsigned symbol = 0; symbol < n; symbol++) h->count[lengths[symbol]]++;
    if (h->count[0] == n) return 2; /* no codes */
    int left = 1;
    for (unsigned length = 1; length <= MAX_BITS; length++) {
        left <<= 1;
        left -= h->count[length];
        if (left < 0) return 0;
    }
    uint16_t offsets[MAX_BITS + 1];
    offsets[1] = 0;
    for (unsigned length = 1; length < MAX_BITS; length++) offsets[length + 1] = offsets[length] + h->count[length];
    for (unsigned symbol = 0; symbol < n; symbol++) {
        if (lengths[symbol] != 0) h->symbol[offsets[lengths[symbol]]++] = (uint16_t)symbol;
    }
    h->incomplete = left > 0;
    return left > 0 ? 2 : 1;
}

static s7cp_inflate_result decode(state *s, const huffman *h, unsigned *symbol) {
    int code = 0, first = 0, index = 0;
    for (unsigned length = 1; length <= MAX_BITS; length++) {
        uint32_t bit;
        NEED(s, 1, &bit);
        code |= (int)bit;
        int count = h->count[length];
        /* zlib's tables reject the prefix the missing code would have after one bit. */
        if (h->incomplete && length == 1 && code >= count) return S7CP_INFLATE_CORRUPT;
        if (code - count < first) {
            *symbol = h->symbol[index + (code - first)];
            return S7CP_INFLATE_DONE;
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return S7CP_INFLATE_CORRUPT; /* ran out of codes */
}

static const uint16_t LENGTH_BASE[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                         31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const uint8_t LENGTH_EXTRA[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                         2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const uint16_t DISTANCE_BASE[30] = {1,   2,   3,   4,   5,   7,    9,    13,   17,   25,   33,   49,   65,    97,    129,
                                           193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
static const uint8_t DISTANCE_EXTRA[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6,
                                           6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

static s7cp_inflate_result codes(state *s, const huffman *literals, const huffman *distances) {
    for (;;) {
        unsigned symbol;
        s7cp_inflate_result result = decode(s, literals, &symbol);
        if (result != S7CP_INFLATE_DONE) return result;
        if (symbol < 256) {
            result = put(s, (uint8_t)symbol);
            if (result != S7CP_INFLATE_DONE) return result;
            continue;
        }
        if (symbol == 256) return S7CP_INFLATE_DONE;
        symbol -= 257;
        if (symbol >= 29) return S7CP_INFLATE_CORRUPT;
        uint32_t extra;
        NEED(s, LENGTH_EXTRA[symbol], &extra);
        size_t length = LENGTH_BASE[symbol] + extra;
        result = decode(s, distances, &symbol);
        if (result != S7CP_INFLATE_DONE) return result;
        if (symbol >= 30) return S7CP_INFLATE_CORRUPT;
        NEED(s, DISTANCE_EXTRA[symbol], &extra);
        size_t distance = DISTANCE_BASE[symbol] + extra;
        if (distance > s->out->size - s->window_start) return S7CP_INFLATE_CORRUPT; /* before the window */
        if (s->out->size - s->output_start + length > s->max_output) return S7CP_INFLATE_TOO_LARGE;
        for (size_t i = 0; i < length; i++) {
            s7cp_buf_u8(s->out, s->out->data[s->out->size - distance]);
            if (s->out->failed) return S7CP_INFLATE_NO_MEMORY;
        }
    }
}

static s7cp_inflate_result fixed(state *s) {
    /* Built per block (cheap) so that concurrent decoders share no state. */
    huffman literals, distances;
    uint8_t lengths[FIXED_LITERAL_CODES];
    unsigned symbol = 0;
    for (; symbol < 144; symbol++) lengths[symbol] = 8;
    for (; symbol < 256; symbol++) lengths[symbol] = 9;
    for (; symbol < 280; symbol++) lengths[symbol] = 7;
    for (; symbol < FIXED_LITERAL_CODES; symbol++) lengths[symbol] = 8;
    construct(&literals, lengths, FIXED_LITERAL_CODES);
    /* All 32 codes, as zlib's fixed table: 30 and 31 are invalid once read. */
    for (symbol = 0; symbol < 32; symbol++) lengths[symbol] = 5;
    construct(&distances, lengths, 32);
    return codes(s, &literals, &distances);
}

static s7cp_inflate_result dynamic(state *s) {
    static const uint8_t ORDER[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    uint32_t value;
    NEED(s, 5, &value);
    unsigned literal_count = value + 257;
    NEED(s, 5, &value);
    unsigned distance_count = value + 1;
    NEED(s, 4, &value);
    unsigned code_count = value + 4;
    if (literal_count > MAX_LITERAL_CODES || distance_count > MAX_DISTANCE_CODES) return S7CP_INFLATE_CORRUPT;
    uint8_t lengths[MAX_LITERAL_CODES + MAX_DISTANCE_CODES];
    memset(lengths, 0, 19);
    for (unsigned i = 0; i < code_count; i++) {
        NEED(s, 3, &value);
        lengths[ORDER[i]] = (uint8_t)value;
    }
    huffman length_code, literals, distances;
    int built = construct(&length_code, lengths, 19);
    if (built == 2 && length_code.count[0] == 19) {
        /* No code at all: zlib reads every length as one bit of an invalid code that it
         * takes as 0, then finds no end-of-block code. */
        for (unsigned i = 0; i < literal_count + distance_count; i++) NEED(s, 1, &value);
        return S7CP_INFLATE_CORRUPT;
    }
    if (built != 1) return S7CP_INFLATE_CORRUPT;
    unsigned at = 0;
    while (at < literal_count + distance_count) {
        unsigned symbol;
        s7cp_inflate_result result = decode(s, &length_code, &symbol);
        if (result != S7CP_INFLATE_DONE) return result;
        if (symbol < 16) {
            lengths[at++] = (uint8_t)symbol;
            continue;
        }
        uint8_t repeated = 0;
        unsigned times;
        if (symbol == 16) {
            NEED(s, 2, &value); /* zlib reads the count before it checks */
            if (at == 0) return S7CP_INFLATE_CORRUPT; /* nothing to repeat */
            repeated = lengths[at - 1];
            times = 3 + value;
        } else if (symbol == 17) {
            NEED(s, 3, &value);
            times = 3 + value;
        } else {
            NEED(s, 7, &value);
            times = 11 + value;
        }
        if (at + times > literal_count + distance_count) return S7CP_INFLATE_CORRUPT;
        while (times--) lengths[at++] = repeated;
    }
    if (lengths[256] == 0) return S7CP_INFLATE_CORRUPT; /* no end-of-block code */
    /* As zlib: an incomplete code is allowed only when it is one code of one bit, or (for
     * distances) no code at all. */
    built = construct(&literals, lengths, literal_count);
    if (built == 0 || (built == 2 && literals.count[1] != literal_count - literals.count[0])) return S7CP_INFLATE_CORRUPT;
    built = construct(&distances, lengths + literal_count, distance_count);
    if (built == 0 || (built == 2 && distances.count[1] != distance_count - distances.count[0])) return S7CP_INFLATE_CORRUPT;
    return codes(s, &literals, &distances);
}

s7cp_inflate_result s7cp_inflate(const uint8_t *in, size_t in_size, const uint8_t *dictionary, size_t dictionary_size,
                                 size_t max_output, s7cp_buf *out, size_t *consumed) {
    state s;
    memset(&s, 0, sizeof s);
    s.in = in;
    s.in_size = in_size;
    s.out = out;
    s.max_output = max_output;
    /* The window holds at most the last 32 KiB of the dictionary. */
    if (dictionary_size > 32768) {
        dictionary += dictionary_size - 32768;
        dictionary_size = 32768;
    }
    s.window_start = out->size;
    s7cp_buf_append(out, dictionary, dictionary_size);
    if (out->failed) return S7CP_INFLATE_NO_MEMORY;
    s.output_start = out->size;
    s7cp_inflate_result result = S7CP_INFLATE_DONE;
    uint32_t last = 0;
    while (result == S7CP_INFLATE_DONE && !last) {
        uint32_t type;
        result = need(&s, 1, &last);
        if (result == S7CP_INFLATE_DONE) result = need(&s, 2, &type);
        if (result != S7CP_INFLATE_DONE) break;
        if (type == 0) result = stored(&s);
        else if (type == 1) result = fixed(&s);
        else if (type == 2) result = dynamic(&s);
        else result = S7CP_INFLATE_CORRUPT;
    }
    /* Drop the dictionary, keeping what came before it. */
    if (s.output_start > s.window_start) {
        memmove(out->data + s.window_start, out->data + s.output_start, out->size - s.output_start);
        out->size -= s.output_start - s.window_start;
    }
    if (consumed != NULL) *consumed = s.in_pos; /* the end of the last byte read */
    return result;
}
