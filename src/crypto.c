#include "crypto.h"

#include <string.h>

void s7cp_wipe(void *memory, size_t size) {
    volatile uint8_t *bytes = (volatile uint8_t *)memory;
    while (size-- > 0) *bytes++ = 0;
}

static uint32_t rotl32(uint32_t value, unsigned bits) { return (value << bits) | (value >> (32u - bits)); }
static uint32_t rotr32(uint32_t value, unsigned bits) { return (value >> bits) | (value << (32u - bits)); }

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static void store_be32(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

/* Feed `data` through `block` in 64-byte blocks with the MD padding both hashes share. */
typedef void (*block_fn)(uint32_t *state, const uint8_t *block);

static void md_hash(block_fn block, uint32_t *state, const uint8_t *data, size_t size) {
    size_t whole = size / 64;
    for (size_t index = 0; index < whole; index++) block(state, data + 64 * index);
    uint8_t tail[128];
    size_t rest = size - 64 * whole;
    memcpy(tail, data + 64 * whole, rest);
    tail[rest] = 0x80;
    size_t padded = rest + 1 + 8 <= 64 ? 64 : 128;
    memset(tail + rest + 1, 0, padded - rest - 1);
    uint64_t bits = (uint64_t)size * 8u;
    for (int byte = 0; byte < 8; byte++) tail[padded - 1 - (size_t)byte] = (uint8_t)(bits >> (8 * byte));
    block(state, tail);
    if (padded == 128) block(state, tail + 64);
    s7cp_wipe(tail, sizeof tail);
}

static void sha1_block(uint32_t *state, const uint8_t *block) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) w[i] = load_be32(block + 4 * i);
    for (int i = 16; i < 80; i++) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) f = (b & c) | (~b & d), k = 0x5a827999u;
        else if (i < 40) f = b ^ c ^ d, k = 0x6ed9eba1u;
        else if (i < 60) f = (b & c) | (b & d) | (c & d), k = 0x8f1bbcdcu;
        else f = b ^ c ^ d, k = 0xca62c1d6u;
        uint32_t t = rotl32(a, 5) + f + e + k + w[i];
        e = d, d = c, c = rotl32(b, 30), b = a, a = t;
    }
    state[0] += a, state[1] += b, state[2] += c, state[3] += d, state[4] += e;
}

void s7cp_sha1(const uint8_t *data, size_t size, uint8_t out[20]) {
    uint32_t state[5] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u};
    md_hash(sha1_block, state, data, size);
    for (int i = 0; i < 5; i++) store_be32(out + 4 * i, state[i]);
}

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static void sha256_block(uint32_t *state, const uint8_t *block) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = load_be32(block + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + ch + SHA256_K[i] + w[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        h = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
    }
    state[0] += a, state[1] += b, state[2] += c, state[3] += d;
    state[4] += e, state[5] += f, state[6] += g, state[7] += h;
}

static void sha256_init(uint32_t state[8]) {
    static const uint32_t initial[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    memcpy(state, initial, sizeof initial);
}

void s7cp_sha256(const uint8_t *data, size_t size, uint8_t out[32]) {
    uint32_t state[8];
    sha256_init(state);
    md_hash(sha256_block, state, data, size);
    for (int i = 0; i < 8; i++) store_be32(out + 4 * i, state[i]);
}

void s7cp_sha256_resume(const uint8_t digest[32], const uint8_t *data, size_t size, uint64_t total, uint8_t out[32]) {
    uint32_t state[8];
    for (int i = 0; i < 8; i++) state[i] = load_be32(digest + 4 * i);
    size_t whole = size / 64;
    for (size_t index = 0; index < whole; index++) sha256_block(state, data + 64 * index);
    uint8_t tail[128];
    size_t rest = size - 64 * whole;
    memcpy(tail, data + 64 * whole, rest);
    tail[rest] = 0x80;
    size_t padded = rest + 1 + 8 <= 64 ? 64 : 128;
    memset(tail + rest + 1, 0, padded - rest - 1);
    uint64_t bits = total * 8u;
    for (int byte = 0; byte < 8; byte++) tail[padded - 1 - (size_t)byte] = (uint8_t)(bits >> (8 * byte));
    sha256_block(state, tail);
    if (padded == 128) sha256_block(state, tail + 64);
    for (int i = 0; i < 8; i++) store_be32(out + 4 * i, state[i]);
}

void s7cp_hmac_sha256(const uint8_t *key, size_t key_size, const uint8_t *data, size_t size, uint8_t out[32]) {
    uint8_t block[64] = {0};
    if (key_size > 64) s7cp_sha256(key, key_size, block);
    else if (key_size > 0) memcpy(block, key, key_size);
    /* SHA-256(K ^ ipad || data): the first block is the padded key, then the message. */
    uint32_t state[8];
    uint8_t pad[64];
    for (int i = 0; i < 64; i++) pad[i] = block[i] ^ 0x36u;
    sha256_init(state);
    sha256_block(state, pad);
    /* Hash the message with the 64 key bytes counted in the length. */
    size_t whole = size / 64;
    for (size_t index = 0; index < whole; index++) sha256_block(state, data + 64 * index);
    uint8_t tail[128];
    size_t rest = size - 64 * whole;
    memcpy(tail, data + 64 * whole, rest);
    tail[rest] = 0x80;
    size_t padded = rest + 1 + 8 <= 64 ? 64 : 128;
    memset(tail + rest + 1, 0, padded - rest - 1);
    uint64_t bits = ((uint64_t)size + 64u) * 8u;
    for (int byte = 0; byte < 8; byte++) tail[padded - 1 - (size_t)byte] = (uint8_t)(bits >> (8 * byte));
    sha256_block(state, tail);
    if (padded == 128) sha256_block(state, tail + 64);
    uint8_t inner[96];
    for (int i = 0; i < 64; i++) inner[i] = block[i] ^ 0x5cu;
    for (int i = 0; i < 8; i++) store_be32(inner + 64 + 4 * i, state[i]);
    s7cp_sha256(inner, sizeof inner, out);
    s7cp_wipe(block, sizeof block);
    s7cp_wipe(pad, sizeof pad);
    s7cp_wipe(tail, sizeof tail);
    s7cp_wipe(inner, sizeof inner);
}

/* --- AES-128 and AES-256 (FIPS 197), encryption only --- */

static const uint8_t SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9,
    0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f,
    0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07,
    0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3,
    0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58,
    0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3,
    0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f,
    0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac,
    0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a,
    0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
    0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
    0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

static uint8_t xtime(uint8_t value) { return (uint8_t)(((unsigned)value << 1) ^ (((unsigned)value >> 7) * 0x1bu)); }

/* The round keys of AES with an `nk`-word key (4 or 8): 4 * (nk + 7) words. */
static void aes_expand(const uint8_t *key, int nk, uint8_t round_keys[240]) {
    memcpy(round_keys, key, (size_t)(4 * nk));
    uint8_t rcon = 0x01;
    for (int word = nk; word < 4 * (nk + 7); word++) {
        uint8_t t[4];
        memcpy(t, round_keys + 4 * (word - 1), 4);
        if (word % nk == 0) {
            uint8_t first = t[0];
            t[0] = (uint8_t)(SBOX[t[1]] ^ rcon);
            t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]];
            t[3] = SBOX[first];
            rcon = xtime(rcon);
        } else if (nk > 6 && word % nk == 4) {
            for (int i = 0; i < 4; i++) t[i] = SBOX[t[i]];
        }
        for (int i = 0; i < 4; i++) round_keys[4 * word + i] = (uint8_t)(round_keys[4 * (word - nk) + i] ^ t[i]);
    }
}

static void aes_block(const uint8_t *round_keys, int rounds, uint8_t state[16]) {
    for (int i = 0; i < 16; i++) state[i] ^= round_keys[i];
    for (int round = 1; round <= rounds; round++) {
        uint8_t s[16];
        /* SubBytes and ShiftRows: column c of row r comes from column (c + r) % 4. */
        for (int c = 0; c < 4; c++) {
            for (int r = 0; r < 4; r++) s[4 * c + r] = SBOX[state[4 * ((c + r) % 4) + r]];
        }
        if (round < rounds) {
            for (int c = 0; c < 4; c++) {
                uint8_t *col = s + 4 * c;
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                col[0] = (uint8_t)(a0 ^ all ^ xtime((uint8_t)(a0 ^ a1)));
                col[1] = (uint8_t)(a1 ^ all ^ xtime((uint8_t)(a1 ^ a2)));
                col[2] = (uint8_t)(a2 ^ all ^ xtime((uint8_t)(a2 ^ a3)));
                col[3] = (uint8_t)(a3 ^ all ^ xtime((uint8_t)(a3 ^ a0)));
            }
        }
        for (int i = 0; i < 16; i++) state[i] = (uint8_t)(s[i] ^ round_keys[16 * round + i]);
    }
}

static void aes256_expand(const uint8_t key[32], uint8_t round_keys[240]) { aes_expand(key, 8, round_keys); }
static void aes256_block(const uint8_t round_keys[240], uint8_t state[16]) { aes_block(round_keys, 14, state); }

void s7cp_aes256_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    uint8_t round_keys[240];
    aes256_expand(key, round_keys);
    memcpy(out, in, 16);
    aes256_block(round_keys, out);
    s7cp_wipe(round_keys, sizeof round_keys);
}

void s7cp_aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t round_keys[240];
    aes_expand(key, 4, round_keys);
    memcpy(out, in, 16);
    aes_block(round_keys, 10, out);
    s7cp_wipe(round_keys, sizeof round_keys);
}

void s7cp_aes256_cbc_encrypt(const uint8_t key[32], const uint8_t iv[16], const uint8_t *data, size_t size,
                             s7cp_buf *out) {
    uint8_t round_keys[240];
    uint8_t chain[16];
    aes256_expand(key, round_keys);
    memcpy(chain, iv, 16);
    size_t padded = (size / 16 + 1) * 16;
    for (size_t offset = 0; offset < padded; offset += 16) {
        for (size_t i = 0; i < 16; i++) {
            size_t at = offset + i;
            uint8_t byte = at < size ? data[at] : (uint8_t)(padded - size);
            chain[i] ^= byte;
        }
        aes256_block(round_keys, chain);
        s7cp_buf_append(out, chain, 16);
    }
    s7cp_wipe(round_keys, sizeof round_keys);
}
