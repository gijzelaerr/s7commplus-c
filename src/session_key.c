/* The V1 SessionKey handshake cryptography for real S7-1200/1500 controllers. Ported from
 * s7commplus v1_session_key/ (a port of bonk-dev/HarpoS7, MIT, Copyright (c) 2024 bonk;
 * see LICENSE-HarpoS7). The tables below are s7commplus's, which vendors the public keys
 * from HarpoS7.PublicKeys/Keys/{family}/{key id}.bin and recovered the fingerprint
 * constants from HarpoS7's gate network. */
#include "session_key.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#endif

#include "crypto.h"

#include "session_key_tables.inc"

/* --- Randomness --- */

s7commplus_status s7cp_random(uint8_t *out, size_t size) {
#ifdef _WIN32
    if (size > 0xffffffffu) return S7COMMPLUS_ERR_ARGUMENT;
    return BCryptGenRandom(NULL, out, (ULONG)size, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? S7COMMPLUS_OK
                                                                                         : S7COMMPLUS_ERR_IO;
#else
    FILE *file = fopen("/dev/urandom", "rb");
    if (file == NULL) return S7COMMPLUS_ERR_IO;
    size_t got = fread(out, 1, size, file);
    fclose(file);
    return got == size ? S7COMMPLUS_OK : S7COMMPLUS_ERR_IO;
#endif
}

/* --- Public keys --- */

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int s7cp_parse_key_fingerprint(const char *text, int *family, char canonical[20]) {
    if (text == NULL || strlen(text) != 19 || text[2] != ':') return 0;
    for (size_t i = 0; i < 19; i++) {
        if (i == 2) continue;
        if (hex_value(text[i]) < 0) return 0;
        canonical[i] = (char)(text[i] >= 'a' && text[i] <= 'f' ? text[i] - 'a' + 'A' : text[i]);
    }
    canonical[2] = ':';
    canonical[19] = '\0';
    *family = hex_value(text[0]) * 16 + hex_value(text[1]);
    return 1;
}

const uint8_t *s7cp_public_key(const char *fingerprint) {
    int family;
    char canonical[20];
    if (!s7cp_parse_key_fingerprint(fingerprint, &family, canonical)) return NULL;
    for (size_t i = 0; i < sizeof PUBLIC_KEYS / sizeof PUBLIC_KEYS[0]; i++) {
        if (strcmp(PUBLIC_KEYS[i].fingerprint, canonical) == 0) return PUBLIC_KEYS[i].key;
    }
    return NULL;
}

size_t s7cp_public_key_size(int family) {
    return family == S7CP_KEY_FAMILY_PLCSIM ? S7CP_PLCSIM_PUBLIC_KEY_SIZE : S7CP_PUBLIC_KEY_SIZE;
}

size_t s7cp_family_fingerprints(int family, const char **out, size_t capacity) {
    size_t count = 0;
    for (size_t i = 0; i < sizeof PUBLIC_KEYS / sizeof PUBLIC_KEYS[0]; i++) {
        const char *name = PUBLIC_KEYS[i].fingerprint;
        if (hex_value(name[0]) * 16 + hex_value(name[1]) != family) continue;
        if (count < capacity) out[count] = name;
        count++;
    }
    return count;
}

/* --- Key derivation (key_derivation.py, utils.py) --- */

void s7cp_key_id(const uint8_t key[24], uint8_t out[8]) {
    uint8_t data[30], digest[32];
    memcpy(data, key, 24);
    memcpy(data + 24, "DERIVE", 6);
    s7cp_sha256(data, sizeof data, digest);
    memcpy(out, digest, 8);
}

void s7cp_derive_session_key(const uint8_t key2[24], const uint8_t challenge[18], uint8_t out[24]) {
    uint8_t source[24], digest[32];
    s7cp_fingerprint_challenge(challenge, source);
    memcpy(source + 8, challenge + 2, 16);
    s7cp_hmac_sha256(key2, 24, source, sizeof source, digest);
    memcpy(out, digest, 24);
    s7cp_wipe(digest, sizeof digest);
}

void s7cp_legitimation_challenge_key(const uint8_t session_key[24], uint8_t out[24]) {
    uint8_t data[32], digest[32];
    memcpy(data, session_key, 24);
    memcpy(data + 24, "MISTRUST", 8);
    s7cp_sha256(data, sizeof data, digest);
    memcpy(out, digest + 4, 24);
    s7cp_wipe(data, sizeof data);
    s7cp_wipe(digest, sizeof digest);
}

/* --- The challenge fingerprint (real_plc/fingerprint.py) --- */

static unsigned crumb(unsigned value, unsigned j) { return ((value >> j) & 1u) | (((value >> (j + 4u)) & 1u) << 1); }

void s7cp_fingerprint_challenge(const uint8_t challenge[18], uint8_t out[8]) {
    uint8_t y[16], state[8];
    for (int i = 0; i < 16; i++) y[i] = INV_SBOX[challenge[2 + i] ^ INPUT_KEY[i]];
    for (int i = 0; i < 8; i++) state[i] = (uint8_t)(y[i] ^ y[i + 8]);
    for (int round = 0; round < 13; round++) {
        uint8_t next[8];
        for (int s = 0; s < 8; s++) {
            const uint8_t *w = ROUND_WIRING[round][s];
            unsigned j = w[0];
            unsigned value = crumb(state[w[1]], j) | crumb(state[w[2]], j) << 2 | crumb(state[w[3]], j) << 4 |
                             crumb(state[w[4]], j) << 6;
            next[s] = INV_SBOX[value ^ ROUND_KEYS[round][s]];
        }
        memcpy(state, next, sizeof state);
    }
    for (int index = 0; index < 8; index++) {
        uint8_t nibbles[2];
        for (int half = 0; half < 2; half++) {
            const uint8_t *c = OUTPUT_CRUMBS[2 * index + half];
            nibbles[half] = OUTPUT_ENCODING[2 * index + half][crumb(state[c[1]], c[0]) | crumb(state[c[2]], c[0]) << 2];
        }
        out[index] = (uint8_t)(nibbles[0] << 4 | nibbles[1]);
    }
}

/* --- PRESENT-80 (real_plc/present.py) --- */

static const uint8_t PRESENT_SBOX[16] = {0xc, 0x5, 0x6, 0xb, 0x9, 0x0, 0xa, 0xd, 0x3, 0xe, 0xf, 0x8, 0x4, 0x7, 0x1, 0x2};

/* An 80-bit key register: the top 16 bits and the low 64. */
typedef struct key80 {
    uint64_t high; /* only the low 16 bits are used */
    uint64_t low;
} key80;

static key80 key80_update(key80 r, unsigned counter) {
    /* Rotate left by 61 (right by 19) within 80 bits. */
    key80 rotated;
    rotated.low = (r.low >> 19) | (r.high << 45) | (r.low << 61);
    rotated.high = (r.low >> 3) & 0xffffu;
    /* The S-box on the top nibble, then the round counter at bit 15. */
    rotated.high = (rotated.high & 0x0fffu) | ((uint64_t)PRESENT_SBOX[(rotated.high >> 12) & 0xfu] << 12);
    rotated.low ^= (uint64_t)counter << 15;
    return rotated;
}

static uint64_t key80_round_key(key80 r) { return (r.high << 48) | (r.low >> 16); }

static uint64_t sp_layer(uint64_t state) {
    uint64_t substituted = 0, out = 0;
    for (unsigned k = 0; k < 16; k++) substituted |= (uint64_t)PRESENT_SBOX[(state >> (4 * k)) & 0xfu] << (4 * k);
    for (unsigned bit = 0; bit < 64; bit++) {
        unsigned target = bit == 63 ? 63 : 16 * bit % 63;
        out |= ((substituted >> bit) & 1u) << target;
    }
    return out;
}

static uint64_t swap64(uint64_t value) {
    uint64_t out = 0;
    for (int i = 0; i < 8; i++) out = (out << 8) | ((value >> (8 * i)) & 0xffu);
    return out;
}

uint64_t s7cp_present_encrypt(uint64_t block, uint16_t key_high, uint64_t key_low) {
    uint64_t keys[32];
    key80 key = {key_high, key_low};
    keys[0] = key80_round_key(key) ^ 0x0000081000000000ull;
    key80 r = {key_high ^ 0x87caull, key_low ^ 0x995217ba31853dceull};
    r = key80_update(r, 1);
    for (unsigned counter = 1; counter < 32; counter++) {
        keys[counter] = key80_round_key(r);
        r = key80_update(r, counter + 1);
        if (counter == 1) r.low ^= 0x40u;
    }
    uint64_t state = swap64(block);
    for (int round = 0; round < 31; round++) state = sp_layer(state ^ keys[round]);
    return swap64(state ^ keys[31]);
}

/* An 80-bit little-endian value (10 bytes) as the big-endian key register. */
static key80 key_register(const uint8_t half[10]) {
    key80 r;
    r.high = (uint64_t)half[0] << 8 | half[1];
    r.low = 0;
    for (int i = 2; i < 10; i++) r.low = r.low << 8 | half[i];
    return r;
}

static uint64_t load_le64(const uint8_t *p) {
    uint64_t value = 0;
    for (int i = 7; i >= 0; i--) value = value << 8 | p[i];
    return value;
}

static void store_le64(uint8_t *p, uint64_t value) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(value >> (8 * i));
}

/* Three blocks under three keys, as one 160-bit little-endian value. */
static void encrypt_blocks(const uint64_t blocks[3], const key80 keys[3], uint8_t out[20]) {
    uint8_t all[24];
    for (int i = 0; i < 3; i++) store_le64(all + 8 * i, s7cp_present_encrypt(blocks[i], (uint16_t)keys[i].high, keys[i].low));
    memcpy(out, all, 20);
}

/* --- GF(2^160 - 47) and the curve (real_plc/curve.py) --- */

typedef struct fe {
    uint32_t limb[5]; /* little endian, always below p */
} fe;

static fe fe_from_bytes(const uint8_t bytes[20]) {
    fe out;
    for (int i = 0; i < 5; i++) {
        out.limb[i] = (uint32_t)bytes[4 * i] | (uint32_t)bytes[4 * i + 1] << 8 | (uint32_t)bytes[4 * i + 2] << 16 |
                      (uint32_t)bytes[4 * i + 3] << 24;
    }
    return out;
}

static void fe_to_bytes(const fe *a, uint8_t out[20]) {
    for (int i = 0; i < 5; i++) {
        for (int b = 0; b < 4; b++) out[4 * i + b] = (uint8_t)(a->limb[i] >> (8 * b));
    }
}

/* Reduce a value below 2^160 to below p: subtract p when value + 47 carries out. */
static void fe_canonical(fe *a) {
    uint32_t sum[5];
    uint64_t carry = 47;
    for (int i = 0; i < 5; i++) {
        uint64_t v = (uint64_t)a->limb[i] + carry;
        sum[i] = (uint32_t)v;
        carry = v >> 32;
    }
    if (carry) memcpy(a->limb, sum, sizeof sum);
}

/* Fold `carry` * 2^160 back in as carry * 47, until nothing carries out. */
static void fe_fold(uint32_t limb[5], uint64_t carry) {
    while (carry) {
        uint64_t c = carry * 47u;
        carry = 0;
        for (int i = 0; i < 5; i++) {
            uint64_t v = (uint64_t)limb[i] + c;
            limb[i] = (uint32_t)v;
            c = v >> 32;
        }
        carry = c;
    }
}

static fe fe_add(const fe *a, const fe *b) {
    fe out;
    uint64_t carry = 0;
    for (int i = 0; i < 5; i++) {
        uint64_t v = (uint64_t)a->limb[i] + b->limb[i] + carry;
        out.limb[i] = (uint32_t)v;
        carry = v >> 32;
    }
    fe_fold(out.limb, carry);
    fe_canonical(&out);
    return out;
}

static fe fe_sub(const fe *a, const fe *b) {
    fe out;
    int64_t borrow = 0;
    for (int i = 0; i < 5; i++) {
        int64_t v = (int64_t)a->limb[i] - (int64_t)b->limb[i] + borrow;
        out.limb[i] = (uint32_t)v;
        borrow = v < 0 ? -1 : 0;
    }
    if (borrow) {
        /* a - b + 2^160 is at least 48 here, so adding p (subtracting 47) cannot wrap. */
        int64_t c = -47;
        for (int i = 0; i < 5; i++) {
            int64_t v = (int64_t)out.limb[i] + c;
            out.limb[i] = (uint32_t)v;
            c = v < 0 ? -1 : 0;
        }
    }
    return out;
}

static fe fe_mul(const fe *a, const fe *b) {
    uint64_t t[10] = {0};
    for (int i = 0; i < 5; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < 5; j++) {
            uint64_t v = t[i + j] + (uint64_t)a->limb[i] * b->limb[j] + carry;
            t[i + j] = (uint32_t)v;
            carry = v >> 32;
        }
        t[i + 5] = carry;
    }
    fe out;
    uint64_t carry = 0;
    for (int i = 0; i < 5; i++) {
        uint64_t v = t[i] + 47u * t[i + 5] + carry;
        out.limb[i] = (uint32_t)v;
        carry = v >> 32;
    }
    fe_fold(out.limb, carry);
    fe_canonical(&out);
    return out;
}

static fe fe_small(uint32_t value) {
    fe out = {{value, 0, 0, 0, 0}};
    return out;
}

/* Bit `bit` of a 20-byte little-endian value. */
static unsigned bit_of(const uint8_t bytes[20], int bit) { return (unsigned)(bytes[bit / 8] >> (bit % 8)) & 1u; }

static int fe_is_zero(const fe *a) { return (a->limb[0] | a->limb[1] | a->limb[2] | a->limb[3] | a->limb[4]) == 0; }

static fe fe_invert(const fe *a) {
    fe result = fe_small(1);
    for (int bit = 159; bit >= 0; bit--) {
        result = fe_mul(&result, &result);
        if (bit_of(P_MINUS_2, bit)) result = fe_mul(&result, a);
    }
    return result;
}

typedef struct point {
    fe x, z;
} point;

/* x-only doubling on y^2 = x^3 - x + B: X = (xx + zz)^2 - 8B x z zz, Z = 4z(x xx - x zz + B z zz). */
static point curve_double(const point *p, const fe *b) {
    fe xx = fe_mul(&p->x, &p->x), zz = fe_mul(&p->z, &p->z);
    fe s = fe_add(&xx, &zz);
    fe s2 = fe_mul(&s, &s);
    fe eight = fe_small(8);
    fe t = fe_mul(&eight, b);
    t = fe_mul(&t, &p->x);
    t = fe_mul(&t, &p->z);
    t = fe_mul(&t, &zz);
    point out;
    out.x = fe_sub(&s2, &t);
    fe a1 = fe_mul(&p->x, &xx), a2 = fe_mul(&p->x, &zz), a3 = fe_mul(b, &p->z);
    a3 = fe_mul(&a3, &zz);
    fe inner = fe_sub(&a1, &a2);
    inner = fe_add(&inner, &a3);
    fe four = fe_small(4);
    out.z = fe_mul(&four, &p->z);
    out.z = fe_mul(&out.z, &inner);
    return out;
}

/* x(P1 + P2) from x(P1), x(P2) and the affine x(P1 - P2):
 * X = 2(x1 z2 + x2 z1)(x1 x2 - z1 z2) + 4B (z1 z2)^2 - d cross^2, Z = cross^2. */
static point curve_add(const point *p1, const point *p2, const fe *difference, const fe *b) {
    fe x1z2 = fe_mul(&p1->x, &p2->z), x2z1 = fe_mul(&p2->x, &p1->z);
    fe cross = fe_sub(&x1z2, &x2z1);
    fe cross2 = fe_mul(&cross, &cross);
    fe zz = fe_mul(&p1->z, &p2->z);
    fe sum = fe_add(&x1z2, &x2z1);
    fe xx = fe_mul(&p1->x, &p2->x);
    fe diff = fe_sub(&xx, &zz);
    fe two = fe_small(2), four = fe_small(4);
    fe first = fe_mul(&two, &sum);
    first = fe_mul(&first, &diff);
    fe second = fe_mul(&four, b);
    fe zz2 = fe_mul(&zz, &zz);
    second = fe_mul(&second, &zz2);
    fe third = fe_mul(difference, &cross2);
    point out;
    out.x = fe_add(&first, &second);
    out.x = fe_sub(&out.x, &third);
    out.z = cross2;
    return out;
}

void s7cp_curve_x_multiply(const uint8_t scalar[20], const uint8_t x_bytes[20], uint8_t out[20]) {
    fe b = fe_from_bytes(CURVE_B);
    fe x = fe_from_bytes(x_bytes);
    fe_canonical(&x);
    point low = {fe_small(1), fe_small(0)}, high = {x, fe_small(1)};
    int top = -1;
    for (int bit = 159; bit >= 0; bit--) {
        if (bit_of(scalar, bit)) {
            top = bit;
            break;
        }
    }
    for (int bit = top; bit >= 0; bit--) {
        point total = curve_add(&low, &high, &x, &b);
        if (bit_of(scalar, bit)) {
            low = total;
            high = curve_double(&high, &b);
        } else {
            high = total;
            low = curve_double(&low, &b);
        }
    }
    fe result = fe_small(0);
    if (!fe_is_zero(&low.z)) {
        fe inverse = fe_invert(&low.z);
        result = fe_mul(&low.x, &inverse);
    }
    fe_to_bytes(&result, out);
}

/* --- The blob checksum (real_plc/checksum.py) --- */

typedef struct u128 {
    uint64_t low, high;
} u128;

static u128 u128_load(const uint8_t bytes[16]) {
    u128 out = {load_le64(bytes), load_le64(bytes + 8)};
    return out;
}

static void u128_store(u128 value, uint8_t out[16]) {
    store_le64(out, value.low);
    store_le64(out + 8, value.high);
}

static u128 gf_multiply(u128 a, u128 b) {
    u128 product = {0, 0};
    while (b.low | b.high) {
        if (b.low & 1u) {
            product.low ^= a.low;
            product.high ^= a.high;
        }
        b.low = b.low >> 1 | b.high << 63;
        b.high >>= 1;
        uint64_t overflow = a.high >> 63;
        a.high = a.high << 1 | a.low >> 63;
        a.low <<= 1;
        if (overflow) a.low ^= (1ull << 32) | (1ull << 15) | (1ull << 2) | 1u;
    }
    return product;
}

void s7cp_checksum_multiply(const uint8_t a[16], const uint8_t b[16], uint8_t out[16]) {
    u128_store(gf_multiply(u128_load(a), u128_load(b)), out);
}

/* --- The blob (real_plc/seed.py, real_plc/authenticator.py, blob_metadata.py) --- */

static const uint64_t KEY_PLAINTEXTS[6] = {0xeffcb975bc8864fdull, 0x20b6407af0433f14ull, 0x610806efe0358644ull,
                                           0xff78c6d5c660cedcull, 0xc5e88fdb01af4ae1ull, 0x2ae2ba517c0d93f6ull};
static const uint64_t SEED_MASK_PLAINTEXTS[3] = {0xf5ea1e69cbdf8ef1ull, 0xf4c52febc1c01d1aull, 0xadf3602156a724deull};
#define SEED_LENGTH 60

typedef struct blob_keys {
    uint8_t challenge_key[16];
    uint8_t checksum_key[16];
    u128 hash_key;
} blob_keys;

static void pre_seed(const uint8_t key1[24], uint8_t out[20]) {
    const key80 key = {0xa98du, 0xe7c5164ad032538full};
    const uint64_t blocks[3] = {load_le64(key1), load_le64(key1 + 8), load_le64(key1 + 16)};
    const key80 keys[3] = {key, key, key};
    encrypt_blocks(blocks, keys, out);
}

/* The 60-byte seed field; 0 when the ladder gives the point at infinity. */
static int write_seed(const uint8_t public_key[40], const uint8_t pre[20], const uint8_t blinding[20],
                      const uint8_t prng2[20], uint8_t seed[SEED_LENGTH]) {
    uint8_t scalar[20], ephemeral[20], shared[20], mask[20];
    static const uint8_t zero[20] = {0};
    for (int i = 0; i < 20; i++) scalar[i] = (uint8_t)(prng2[i] ^ SCALAR_MASK[i]);
    s7cp_curve_x_multiply(scalar, GENERATOR_X, ephemeral);
    if (memcmp(ephemeral, zero, 20) == 0) return 0;
    s7cp_curve_x_multiply(scalar, public_key, shared);
    key80 low = key_register(shared), high = key_register(shared + 10);
    const key80 keys[3] = {low, low, high};
    encrypt_blocks(SEED_MASK_PLAINTEXTS, keys, mask);
    for (int i = 0; i < 20; i++) seed[i] = (uint8_t)(pre[i] ^ mask[i]);
    memcpy(seed + 20, ephemeral, 20);
    memcpy(seed + 40, blinding, 20);
    s7cp_wipe(scalar, sizeof scalar);
    s7cp_wipe(shared, sizeof shared);
    return 1;
}

static void derive_keys(const uint8_t pre[20], blob_keys *keys) {
    key80 low = key_register(pre), high = key_register(pre + 10);
    uint8_t derived[48];
    for (int i = 0; i < 6; i++) {
        key80 key = i < 3 ? low : high;
        store_le64(derived + 8 * i, s7cp_present_encrypt(KEY_PLAINTEXTS[i], (uint16_t)key.high, key.low));
    }
    memcpy(keys->challenge_key, derived, 16);
    memcpy(keys->checksum_key, derived + 16, 16);
    keys->hash_key = u128_load(derived + 32);
    s7cp_wipe(derived, sizeof derived);
}

static u128 advance_counter(u128 counter) {
    u128 out;
    uint64_t odd = counter.low & 1u;
    out.low = counter.low >> 1 | counter.high << 63;
    out.high = counter.high >> 1;
    if (odd) out.high ^= 0xe1ull << 56;
    return out;
}

static u128 fold(u128 checksum, const uint8_t block[16], u128 hash_key) {
    u128 value = u128_load(block);
    checksum.low ^= value.low;
    checksum.high ^= value.high;
    return gf_multiply(checksum, hash_key);
}

/* The GCM-like part: `full` receives the IV, the encrypted challenge bytes 2..17 and key2's
 * whole 16-byte blocks (16 + 16 + 16 * (key2_size / 16) bytes), `tail` key2's leftover
 * bytes and the encrypted checksum (key2_size % 16 + 16 bytes). */
static void encrypt_challenge_and_key2(const blob_keys *keys, const uint8_t iv[16], const uint8_t challenge[18],
                                       const uint8_t *key2, size_t key2_size, uint8_t *full, uint8_t *tail) {
    uint8_t stream[16], block[16];
    u128 counter = u128_load(iv);
    u128 checksum = gf_multiply(counter, keys->hash_key);
    memcpy(full, iv, 16);
    size_t offset = 16;
    u128_store(counter, block);
    s7cp_aes128_encrypt_block(keys->challenge_key, block, stream);
    for (int i = 0; i < 16; i++) full[offset + (size_t)i] = (uint8_t)(stream[i] ^ challenge[2 + i]);
    checksum = fold(checksum, full + offset, keys->hash_key);
    counter = advance_counter(counter);
    offset += 16;
    for (size_t chunk = 0; chunk + 16 <= key2_size; chunk += 16) {
        u128_store(counter, block);
        s7cp_aes128_encrypt_block(keys->challenge_key, block, stream);
        for (int i = 0; i < 16; i++) full[offset + (size_t)i] = (uint8_t)(stream[i] ^ key2[chunk + (size_t)i]);
        checksum = fold(checksum, full + offset, keys->hash_key);
        counter = advance_counter(counter);
        offset += 16;
    }
    size_t leftover = key2_size % 16;
    u128_store(counter, block);
    s7cp_aes128_encrypt_block(keys->challenge_key, block, stream);
    uint8_t padded[16] = {0};
    for (size_t i = 0; i < leftover; i++) {
        tail[i] = (uint8_t)(stream[i] ^ key2[key2_size - leftover + i]);
        padded[i] = tail[i];
    }
    checksum = fold(checksum, padded, keys->hash_key);
    checksum.high ^= (uint64_t)(16u + key2_size) << 32;
    checksum = gf_multiply(checksum, keys->hash_key);
    u128_store(checksum, block);
    s7cp_aes128_encrypt_block(keys->checksum_key, block, tail + leftover);
    s7cp_wipe(stream, sizeof stream);
}

static void put_le32(uint8_t *p, uint32_t value) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i));
}

static uint32_t symmetric_key_flags(int family) { return family == S7CP_KEY_FAMILY_S7_1200 ? 0x101u : 0x001u; }
static uint32_t public_key_flags(int family) { return family == S7CP_KEY_FAMILY_S7_1200 ? 0x110u : 0x010u; }

s7commplus_status s7cp_build_security_key_blob(int family, const uint8_t public_key[40], const uint8_t *challenge,
                                               size_t challenge_size, const s7cp_blob_draws *draws,
                                               uint8_t blob[S7CP_SECURITY_KEY_BLOB_SIZE],
                                               uint8_t session_key[S7CP_SESSION_KEY_SIZE]) {
    if (family != S7CP_KEY_FAMILY_S7_1500 && family != S7CP_KEY_FAMILY_S7_1200) return S7COMMPLUS_ERR_ARGUMENT;
    if (challenge_size < 18) return S7COMMPLUS_ERR_ARGUMENT;
    uint8_t pre[20];
    blob_keys keys;
    memset(blob, 0, S7CP_SECURITY_KEY_BLOB_SIZE);
    put_le32(blob, 0xfee1deadu);
    put_le32(blob + 4, S7CP_SECURITY_KEY_BLOB_SIZE);
    put_le32(blob + 8, 1);
    put_le32(blob + 12, 1);
    s7cp_key_id(draws->key2, blob + 16);
    put_le32(blob + 24, symmetric_key_flags(family));
    s7cp_key_id(public_key, blob + 32);
    put_le32(blob + 40, public_key_flags(family));
    pre_seed(draws->key1, pre);
    if (!write_seed(public_key, pre, draws->blinding, draws->prng2, blob + 48)) return S7COMMPLUS_ERR_PROTOCOL;
    derive_keys(pre, &keys);
    /* 48 + 60 = 108: 48 bytes of IV, challenge and key2's whole block, then 8 + 16. */
    encrypt_challenge_and_key2(&keys, draws->iv, challenge, draws->key2, 24, blob + 108, blob + 108 + 48);
    s7cp_derive_session_key(draws->key2, challenge, session_key);
    s7cp_wipe(pre, sizeof pre);
    s7cp_wipe(&keys, sizeof keys);
    return S7COMMPLUS_OK;
}

static void fragment_metadata(uint8_t *p, uint32_t index, uint32_t length) {
    put_le32(p, 0xdeadbeefu);
    put_le32(p + 4, index);
    put_le32(p + 8, length);
}

s7commplus_status s7cp_build_legitimation_blob(int family, const uint8_t public_key[40], const uint8_t *challenge,
                                               size_t challenge_size, const uint8_t session_key[24],
                                               const char *password, const s7cp_legitimation_draws *draws,
                                               uint8_t blob[S7CP_LEGITIMATION_BLOB_SIZE]) {
    if (family != S7CP_KEY_FAMILY_S7_1500 && family != S7CP_KEY_FAMILY_S7_1200) return S7COMMPLUS_ERR_ARGUMENT;
    if (challenge_size < 20) return S7COMMPLUS_ERR_ARGUMENT;
    uint8_t challenge_key[24], key2[40], pre[20];
    static const uint8_t zero_challenge[20] = {0};
    blob_keys keys;
    s7cp_legitimation_challenge_key(session_key, challenge_key);
    const char *text = password != NULL ? password : "";
    s7cp_sha1((const uint8_t *)text, strlen(text), key2);
    memcpy(key2 + 20, challenge, 20);

    memset(blob, 0, S7CP_LEGITIMATION_BLOB_SIZE);
    put_le32(blob, 0xdeadbeefu);
    put_le32(blob + 4, 0x40u + SEED_LENGTH);
    put_le32(blob + 8, 1);
    put_le32(blob + 12, 2);
    blob[0x15] = 0x04;
    s7cp_key_id(public_key, blob + 0x1c);
    put_le32(blob + 0x24, public_key_flags(family));
    s7cp_key_id(challenge_key, blob + 0x2c);
    put_le32(blob + 0x34, 1);
    put_le32(blob + 0x3c, SEED_LENGTH);
    pre_seed(challenge_key, pre);
    s7cp_wipe(challenge_key, sizeof challenge_key);
    if (!write_seed(public_key, pre, draws->blinding, draws->prng2, blob + 0x40)) {
        s7cp_wipe(key2, sizeof key2);
        return S7COMMPLUS_ERR_PROTOCOL;
    }
    derive_keys(pre, &keys);
    /* Seed 0x40..0x7c, fragment 0 (64 bytes), fragment 1 (8 + 16 bytes), fragment 2. */
    size_t offset = 0x40 + SEED_LENGTH;
    fragment_metadata(blob + offset, 0, 64);
    uint8_t *full = blob + offset + 12;
    uint8_t *tail = full + 64 + 12;
    fragment_metadata(full + 64, 1, 24);
    encrypt_challenge_and_key2(&keys, draws->iv, zero_challenge, key2, sizeof key2, full, tail);
    fragment_metadata(tail + 24, 2, 0);
    s7cp_wipe(key2, sizeof key2);
    s7cp_wipe(pre, sizeof pre);
    s7cp_wipe(&keys, sizeof keys);
    return S7COMMPLUS_OK;
}
