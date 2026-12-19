/* The V1 SessionKey handshake for S7-PLCSIM (key family 03): the 216-byte SecurityKey blob,
 * its session key and the 284-byte answer to the password legitimation challenge.
 *
 * PLCSIM's keys are NIST P-256 points. The blob carries an ECIES seed (an ephemeral point
 * and a challenge key sealed under the ECDH secret) and the challenge and key1 sealed with
 * HarpoS7's AES-GCM variant, whose counter wraps in its last three bytes.
 *
 * Ported from s7commplus v1_session_key/plcsim/ (seed.py, authenticator.py), aes_gcm.py,
 * ghash.py and legitimation.solve_legitimate_challenge_plcsim, which port bonk-dev/HarpoS7
 * (MIT, Copyright (c) 2024 bonk; see LICENSE-HarpoS7). The tests check every part against
 * known answers recorded from s7commplus (tests/data/session_key_vectors.txt).
 *
 * The P-256 arithmetic is Montgomery multiplication over 32-bit limbs with the complete
 * addition formulas of Renes, Costello and Batina (2016, algorithm 4 for a = -3), and a
 * double-and-always-add ladder with a masked select, so the scalar takes no branch. */
#include <string.h>

#include "crypto.h"
#include "session_key.h"

/* --- The field of P-256 --- */

typedef struct fe {
    uint32_t v[8]; /* little-endian limbs, in Montgomery form unless said otherwise */
} fe;

/* p = 2^256 - 2^224 + 2^192 + 2^96 - 1. */
static const uint32_t P[8] = {0xffffffffu, 0xffffffffu, 0xffffffffu, 0, 0, 0, 1, 0xffffffffu};

/* r = a - p if that does not borrow or `carry` is set, else a. */
static void fe_reduce_once(uint32_t r[8], const uint32_t a[8], uint32_t carry) {
    uint32_t s[8];
    uint64_t borrow = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t d = (uint64_t)a[i] - P[i] - borrow;
        s[i] = (uint32_t)d;
        borrow = (d >> 63) & 1u;
    }
    /* Keep the difference when it did not borrow, or when a had a 257th bit. */
    uint32_t keep = (uint32_t)0 - (uint32_t)((borrow ^ 1u) | carry);
    for (int i = 0; i < 8; i++) r[i] = (s[i] & keep) | (a[i] & ~keep);
}

static fe fe_add(const fe *a, const fe *b) {
    uint32_t sum[8];
    uint64_t carry = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t t = (uint64_t)a->v[i] + b->v[i] + carry;
        sum[i] = (uint32_t)t;
        carry = t >> 32;
    }
    fe r;
    fe_reduce_once(r.v, sum, (uint32_t)carry);
    return r;
}

static fe fe_sub(const fe *a, const fe *b) {
    fe r;
    uint64_t borrow = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t d = (uint64_t)a->v[i] - b->v[i] - borrow;
        r.v[i] = (uint32_t)d;
        borrow = (d >> 63) & 1u;
    }
    uint32_t mask = (uint32_t)0 - (uint32_t)borrow;
    uint64_t carry = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t t = (uint64_t)r.v[i] + (P[i] & mask) + carry;
        r.v[i] = (uint32_t)t;
        carry = t >> 32;
    }
    return r;
}

/* a * b / 2^256 mod p (CIOS; -p^-1 mod 2^32 is 1 because p ends in 32 one bits). */
static fe fe_mul(const fe *a, const fe *b) {
    uint32_t t[10] = {0};
    for (int i = 0; i < 8; i++) {
        uint64_t c = 0;
        for (int j = 0; j < 8; j++) {
            uint64_t x = (uint64_t)t[j] + (uint64_t)a->v[j] * b->v[i] + c;
            t[j] = (uint32_t)x;
            c = x >> 32;
        }
        uint64_t x = (uint64_t)t[8] + c;
        t[8] = (uint32_t)x;
        t[9] = (uint32_t)(x >> 32);
        uint32_t m = t[0];
        x = (uint64_t)t[0] + (uint64_t)m * P[0];
        c = x >> 32;
        for (int j = 1; j < 8; j++) {
            x = (uint64_t)t[j] + (uint64_t)m * P[j] + c;
            t[j - 1] = (uint32_t)x;
            c = x >> 32;
        }
        x = (uint64_t)t[8] + c;
        t[7] = (uint32_t)x;
        t[8] = t[9] + (uint32_t)(x >> 32);
    }
    fe r;
    fe_reduce_once(r.v, t, t[8]);
    return r;
}

/* 1, big-endian. */
static const uint8_t ONE[32] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

/* 2^512 mod p, by doubling: the factor that brings a value into Montgomery form. */
static fe fe_r2(void) {
    fe r = {{1, 0, 0, 0, 0, 0, 0, 0}};
    for (int i = 0; i < 512; i++) r = fe_add(&r, &r);
    return r;
}

/* Big-endian bytes, which must be below p, into Montgomery form. */
static fe fe_from_bytes(const uint8_t bytes[32], const fe *r2) {
    fe a;
    for (int i = 0; i < 8; i++) {
        const uint8_t *p = bytes + 28 - 4 * i;
        a.v[i] = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
    }
    return fe_mul(&a, r2);
}

static void fe_to_bytes(const fe *a, uint8_t out[32]) {
    static const fe one = {{1, 0, 0, 0, 0, 0, 0, 0}};
    fe plain = fe_mul(a, &one);
    for (int i = 0; i < 8; i++) {
        uint8_t *p = out + 28 - 4 * i;
        p[0] = (uint8_t)(plain.v[i] >> 24);
        p[1] = (uint8_t)(plain.v[i] >> 16);
        p[2] = (uint8_t)(plain.v[i] >> 8);
        p[3] = (uint8_t)plain.v[i];
    }
}

static int fe_is_zero(const fe *a) {
    uint32_t any = 0;
    for (int i = 0; i < 8; i++) any |= a->v[i];
    return any == 0;
}

static int fe_equal(const fe *a, const fe *b) {
    uint32_t diff = 0;
    for (int i = 0; i < 8; i++) diff |= a->v[i] ^ b->v[i];
    return diff == 0;
}

/* a^(p-2): the inverse of a non-zero a (the exponent is public). */
static fe fe_invert(const fe *a, const fe *r2) {
    static const uint32_t E[8] = {0xfffffffdu, 0xffffffffu, 0xffffffffu, 0, 0, 0, 1, 0xffffffffu};
    fe result = fe_from_bytes(ONE, r2);
    for (int bit = 255; bit >= 0; bit--) {
        result = fe_mul(&result, &result);
        if ((E[bit / 32] >> (bit % 32)) & 1u) result = fe_mul(&result, a);
    }
    return result;
}

/* Whether 32 big-endian bytes are below the big-endian `limit`. */
static int below(const uint8_t value[32], const uint8_t limit[32]) {
    for (int i = 0; i < 32; i++) {
        if (value[i] != limit[i]) return value[i] < limit[i];
    }
    return 0;
}

static const uint8_t P_BYTES[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
                                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
static const uint8_t ORDER[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
                                  0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
                                  0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};
static const uint8_t CURVE_B[32] = {0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd,
                                    0x55, 0x76, 0x98, 0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53,
                                    0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b};
static const uint8_t GENERATOR[64] = {
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5};

/* --- Points, in projective coordinates (X:Y:Z); (0:1:0) is the point at infinity --- */

typedef struct point {
    fe x, y, z;
} point;

/* P + Q for any P and Q (doubling and infinity included): RCB16 algorithm 4. */
static point point_add(const point *p, const point *q, const fe *b) {
    fe t0, t1, t2, t3, t4, x3, y3, z3;
    t0 = fe_mul(&p->x, &q->x);
    t1 = fe_mul(&p->y, &q->y);
    t2 = fe_mul(&p->z, &q->z);
    t3 = fe_add(&p->x, &p->y);
    t4 = fe_add(&q->x, &q->y);
    t3 = fe_mul(&t3, &t4);
    t4 = fe_add(&t0, &t1);
    t3 = fe_sub(&t3, &t4);
    t4 = fe_add(&p->y, &p->z);
    x3 = fe_add(&q->y, &q->z);
    t4 = fe_mul(&t4, &x3);
    x3 = fe_add(&t1, &t2);
    t4 = fe_sub(&t4, &x3);
    x3 = fe_add(&p->x, &p->z);
    y3 = fe_add(&q->x, &q->z);
    x3 = fe_mul(&x3, &y3);
    y3 = fe_add(&t0, &t2);
    y3 = fe_sub(&x3, &y3);
    z3 = fe_mul(b, &t2);
    x3 = fe_sub(&y3, &z3);
    z3 = fe_add(&x3, &x3);
    x3 = fe_add(&x3, &z3);
    z3 = fe_sub(&t1, &x3);
    x3 = fe_add(&t1, &x3);
    y3 = fe_mul(b, &y3);
    t1 = fe_add(&t2, &t2);
    t2 = fe_add(&t1, &t2);
    y3 = fe_sub(&y3, &t2);
    y3 = fe_sub(&y3, &t0);
    t1 = fe_add(&y3, &y3);
    y3 = fe_add(&t1, &y3);
    t1 = fe_add(&t0, &t0);
    t0 = fe_add(&t1, &t0);
    t0 = fe_sub(&t0, &t2);
    t1 = fe_mul(&t4, &y3);
    t2 = fe_mul(&t0, &y3);
    y3 = fe_mul(&x3, &z3);
    y3 = fe_add(&y3, &t2);
    x3 = fe_mul(&x3, &t3);
    x3 = fe_sub(&x3, &t1);
    z3 = fe_mul(&t4, &z3);
    t1 = fe_mul(&t3, &t0);
    z3 = fe_add(&z3, &t1);
    point r = {x3, y3, z3};
    return r;
}

/* r = take ? a : r, without a branch on `take`. */
static void point_select(point *r, const point *a, uint32_t take) {
    uint32_t mask = (uint32_t)0 - (take & 1u);
    for (int i = 0; i < 8; i++) {
        r->x.v[i] = (a->x.v[i] & mask) | (r->x.v[i] & ~mask);
        r->y.v[i] = (a->y.v[i] & mask) | (r->y.v[i] & ~mask);
        r->z.v[i] = (a->z.v[i] & mask) | (r->z.v[i] & ~mask);
    }
}

/* Affine big-endian x || y of a point, which must be on the curve, into projective form;
 * 0 if it is not on the curve. */
static int point_from_bytes(const uint8_t bytes[64], const fe *r2, const fe *b, point *out) {
    if (!below(bytes, P_BYTES) || !below(bytes + 32, P_BYTES)) return 0;
    fe x = fe_from_bytes(bytes, r2), y = fe_from_bytes(bytes + 32, r2);
    /* y^2 = x^3 - 3x + b */
    fe lhs = fe_mul(&y, &y);
    fe rhs = fe_mul(&x, &x);
    rhs = fe_mul(&rhs, &x);
    fe three_x = fe_add(&x, &x);
    three_x = fe_add(&three_x, &x);
    rhs = fe_sub(&rhs, &three_x);
    rhs = fe_add(&rhs, b);
    if (!fe_equal(&lhs, &rhs)) return 0;
    out->x = x;
    out->y = y;
    out->z = fe_from_bytes(ONE, r2);
    return 1;
}

/* scalar * P, affine big-endian x || y; 0 for the point at infinity. */
static int point_multiply(const uint8_t scalar[32], const point *p, const fe *r2, const fe *b, uint8_t out[64]) {
    point r = {{{0}}, fe_from_bytes(ONE, r2), {{0}}};
    for (int bit = 255; bit >= 0; bit--) {
        r = point_add(&r, &r, b);
        point sum = point_add(&r, p, b);
        point_select(&r, &sum, (uint32_t)(scalar[31 - bit / 8] >> (bit % 8)));
    }
    int finite = !fe_is_zero(&r.z);
    if (finite) {
        fe inverse = fe_invert(&r.z, r2);
        fe x = fe_mul(&r.x, &inverse), y = fe_mul(&r.y, &inverse);
        fe_to_bytes(&x, out);
        fe_to_bytes(&y, out + 32);
    }
    s7cp_wipe(&r, sizeof r);
    return finite;
}

int s7cp_p256_valid_scalar(const uint8_t scalar[32]) {
    static const uint8_t zero[32] = {0};
    return below(scalar, ORDER) && memcmp(scalar, zero, 32) != 0;
}

s7commplus_status s7cp_p256_multiply(const uint8_t scalar[32], const uint8_t *point_bytes, uint8_t out[64]) {
    fe r2 = fe_r2();
    fe b = fe_from_bytes(CURVE_B, &r2);
    point p;
    if (!point_from_bytes(point_bytes != NULL ? point_bytes : GENERATOR, &r2, &b, &p)) return S7COMMPLUS_ERR_ARGUMENT;
    return point_multiply(scalar, &p, &r2, &b, out) ? S7COMMPLUS_OK : S7COMMPLUS_ERR_PROTOCOL;
}

/* --- HarpoS7's AES-GCM: GHASH over the IV for the pre-counter block, a counter that
 * increments only its last three bytes, no associated data (aes_gcm.py, ghash.py) --- */

typedef struct gcm24 {
    uint8_t key[16];
    uint64_t h_high, h_low;
    uint8_t j0[16], counter[16], keystream[16], ghash[16];
    size_t length;
} gcm24;

static uint64_t load_be64(const uint8_t *p) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) value = value << 8 | p[i];
    return value;
}

static void store_be64(uint8_t *p, uint64_t value) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)value;
        value >>= 8;
    }
}

/* ghash = ghash * H in GF(2^128), GCM's bit order. */
static void gcm_multiply(gcm24 *g) {
    uint64_t a_high = load_be64(g->ghash), a_low = load_be64(g->ghash + 8);
    uint64_t z_high = 0, z_low = 0, v_high = g->h_high, v_low = g->h_low;
    for (int bit = 0; bit < 128; bit++) {
        uint64_t word = bit < 64 ? a_high : a_low;
        uint64_t mask = (uint64_t)0 - ((word >> (63 - bit % 64)) & 1u);
        z_high ^= v_high & mask;
        z_low ^= v_low & mask;
        uint64_t reduce = (uint64_t)0 - (v_low & 1u);
        v_low = (v_low >> 1) | (v_high << 63);
        v_high = (v_high >> 1) ^ (0xe100000000000000ull & reduce);
    }
    store_be64(g->ghash, z_high);
    store_be64(g->ghash + 8, z_low);
}

static void gcm_fold(gcm24 *g, const uint8_t block[16]) {
    for (int i = 0; i < 16; i++) g->ghash[i] ^= block[i];
    gcm_multiply(g);
}

static void gcm_length_block(uint64_t bits, uint8_t out[16]) {
    memset(out, 0, 8);
    store_be64(out + 8, bits);
}

static void gcm_start(gcm24 *g, const uint8_t key[16], const uint8_t iv[16]) {
    static const uint8_t zero[16] = {0};
    uint8_t h[16], length[16];
    memset(g, 0, sizeof *g);
    memcpy(g->key, key, 16);
    s7cp_aes128_encrypt_block(key, zero, h);
    g->h_high = load_be64(h);
    g->h_low = load_be64(h + 8);
    gcm_fold(g, iv);
    gcm_length_block(8u * 16u, length);
    gcm_fold(g, length);
    memcpy(g->j0, g->ghash, 16);
    memcpy(g->counter, g->ghash, 16);
    memset(g->ghash, 0, 16);
    s7cp_wipe(h, sizeof h);
}

static void gcm_encrypt(gcm24 *g, const uint8_t *in, size_t size, uint8_t *out) {
    for (size_t i = 0; i < size; i++) {
        size_t position = g->length % 16;
        if (position == 0) {
            uint32_t value = ((uint32_t)g->counter[13] << 16 | (uint32_t)g->counter[14] << 8 | g->counter[15]) + 1u;
            g->counter[13] = (uint8_t)(value >> 16);
            g->counter[14] = (uint8_t)(value >> 8);
            g->counter[15] = (uint8_t)value;
            s7cp_aes128_encrypt_block(g->key, g->counter, g->keystream);
        }
        uint8_t sealed = (uint8_t)(in[i] ^ g->keystream[position]);
        out[i] = sealed;
        g->ghash[position] ^= sealed;
        g->length++;
        if (position == 15) gcm_multiply(g);
    }
}

static void gcm_tag(gcm24 *g, uint8_t tag[16]) {
    uint8_t length[16], mask[16];
    if (g->length % 16 != 0) gcm_multiply(g);
    gcm_length_block(8u * (uint64_t)g->length, length);
    gcm_fold(g, length);
    s7cp_aes128_encrypt_block(g->key, g->j0, mask);
    for (int i = 0; i < 16; i++) tag[i] = (uint8_t)(g->ghash[i] ^ mask[i]);
    s7cp_wipe(g, sizeof *g);
    s7cp_wipe(mask, sizeof mask);
}

void s7cp_gcm24_encrypt(const uint8_t key[16], const uint8_t iv[16], const uint8_t *in, size_t size, uint8_t *out,
                        uint8_t tag[16]) {
    gcm24 g;
    gcm_start(&g, key, iv);
    gcm_encrypt(&g, in, size, out);
    gcm_tag(&g, tag);
}

/* --- Key derivation and the seed --- */

void s7cp_plcsim_challenge_key(const uint8_t key[24], uint8_t out[16]) {
    uint8_t data[40], digest[32];
    memcpy(data, key, 24);
    for (int i = 0; i < 15; i++) data[24 + i] = (uint8_t)(i + 1);
    data[39] = 0;
    s7cp_sha256(data, sizeof data, digest);
    memcpy(out, digest, 16);
    s7cp_wipe(data, sizeof data);
    s7cp_wipe(digest, sizeof digest);
}

/* The 96-byte ECIES seed that carries `challenge_key` to the holder of `public_key`: the
 * ephemeral point, the sealed key and its tag. The seed's AES key and IV are SHA-256 of the
 * shared x (big-endian), the ephemeral point and a counter byte 0 and 32. */
static s7commplus_status encrypt_seed(const uint8_t public_key[64], const uint8_t challenge_key[16],
                                      const uint8_t scalar[32], uint8_t seed[S7CP_PLCSIM_SEED_SIZE]) {
    if (!s7cp_p256_valid_scalar(scalar)) return S7COMMPLUS_ERR_ARGUMENT;
    fe r2 = fe_r2();
    fe b = fe_from_bytes(CURVE_B, &r2);
    point peer, generator;
    if (!point_from_bytes(public_key, &r2, &b, &peer)) return S7COMMPLUS_ERR_ARGUMENT;
    point_from_bytes(GENERATOR, &r2, &b, &generator);
    uint8_t shared[64], data[97], digest[32], key[16], iv[16];
    if (!point_multiply(scalar, &generator, &r2, &b, seed) || !point_multiply(scalar, &peer, &r2, &b, shared)) {
        return S7COMMPLUS_ERR_PROTOCOL;
    }
    memcpy(data, shared, 32);
    memcpy(data + 32, seed, 64);
    data[96] = 0;
    s7cp_sha256(data, sizeof data, digest);
    memcpy(key, digest, 16);
    data[96] = 32;
    s7cp_sha256(data, sizeof data, digest);
    memcpy(iv, digest, 16);
    gcm24 gcm;
    gcm_start(&gcm, key, iv);
    gcm_encrypt(&gcm, challenge_key, 16, seed + 64);
    gcm_tag(&gcm, seed + 80);
    s7cp_wipe(shared, sizeof shared);
    s7cp_wipe(data, sizeof data);
    s7cp_wipe(digest, sizeof digest);
    s7cp_wipe(key, sizeof key);
    return S7COMMPLUS_OK;
}

static void put_le32(uint8_t *p, uint32_t value) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i));
}

static void fragment_metadata(uint8_t *p, uint32_t index, uint32_t length) {
    put_le32(p, 0xdeadbeefu);
    put_le32(p + 4, index);
    put_le32(p + 8, length);
}

#define SYMMETRIC_FLAGS 0x301u
#define PUBLIC_FLAGS 0x310u

s7commplus_status s7cp_build_plcsim_blob(const uint8_t public_key[64], const uint8_t *challenge, size_t challenge_size,
                                         const s7cp_plcsim_draws *draws, uint8_t blob[S7CP_PLCSIM_BLOB_SIZE],
                                         uint8_t session_key[S7CP_SESSION_KEY_SIZE]) {
    if (challenge_size < 18) return S7COMMPLUS_ERR_ARGUMENT;
    uint8_t challenge_key[16];
    s7cp_plcsim_challenge_key(draws->key2, challenge_key);
    memset(blob, 0, S7CP_PLCSIM_BLOB_SIZE);
    put_le32(blob, 0xfee1deadu);
    put_le32(blob + 4, S7CP_PLCSIM_BLOB_SIZE);
    put_le32(blob + 8, 1);
    put_le32(blob + 12, 1);
    s7cp_key_id(draws->key1, blob + 16);
    put_le32(blob + 24, SYMMETRIC_FLAGS);
    s7cp_key_id(public_key, blob + 32);
    put_le32(blob + 40, PUBLIC_FLAGS);
    s7commplus_status status = encrypt_seed(public_key, challenge_key, draws->scalar, blob + 48);
    if (status == S7COMMPLUS_OK) {
        /* 48 + 96 = 144: the IV, the sealed challenge[2..18] and key1, the tag. */
        memcpy(blob + 144, draws->iv, 16);
        gcm24 gcm;
        gcm_start(&gcm, challenge_key, draws->iv);
        gcm_encrypt(&gcm, challenge + 2, 16, blob + 160);
        gcm_encrypt(&gcm, draws->key1, 24, blob + 176);
        gcm_tag(&gcm, blob + 200);
        s7cp_derive_session_key(draws->key1, challenge, session_key);
    }
    s7cp_wipe(challenge_key, sizeof challenge_key);
    return status;
}

s7commplus_status s7cp_build_plcsim_legitimation_blob(const uint8_t public_key[64], const uint8_t *challenge,
                                                      size_t challenge_size, const uint8_t session_key[24],
                                                      const char *password, size_t password_size, const s7cp_plcsim_legitimation_draws *draws,
                                                      uint8_t blob[S7CP_PLCSIM_LEGITIMATION_BLOB_SIZE]) {
    if (challenge_size < 20) return S7COMMPLUS_ERR_ARGUMENT;
    static const uint8_t zero[16] = {0};
    uint8_t symmetric_key[24], challenge_key[16], secret[32];
    s7cp_legitimation_challenge_key(session_key, symmetric_key);
    s7cp_plcsim_challenge_key(symmetric_key, challenge_key);

    memset(blob, 0, S7CP_PLCSIM_LEGITIMATION_BLOB_SIZE);
    put_le32(blob, 0xdeadbeefu);
    put_le32(blob + 4, 0x40u + S7CP_PLCSIM_SEED_SIZE);
    put_le32(blob + 8, 1);
    put_le32(blob + 12, 2);
    blob[0x15] = 0x04;
    s7cp_key_id(public_key, blob + 0x1c);
    put_le32(blob + 0x24, PUBLIC_FLAGS);
    s7cp_key_id(symmetric_key, blob + 0x2c);
    put_le32(blob + 0x34, SYMMETRIC_FLAGS);
    put_le32(blob + 0x3c, S7CP_PLCSIM_SEED_SIZE);
    s7commplus_status status = encrypt_seed(public_key, challenge_key, draws->scalar, blob + 0x40);
    if (status == S7COMMPLUS_OK) {
        /* Seed 0x40..0xa0; fragment 0: the IV, a sealed zero block, SHA-1 of the password
         * and challenge[0..12]; fragment 1: challenge[12..20] and the tag; fragment 2. */
        uint8_t *p = blob + 0x40 + S7CP_PLCSIM_SEED_SIZE;
        fragment_metadata(p, 0, 0x40);
        p += 12;
        memcpy(p, draws->iv, 16);
        p += 16;
        gcm24 gcm;
        gcm_start(&gcm, challenge_key, draws->iv);
        gcm_encrypt(&gcm, zero, 16, p);
        p += 16;
        s7cp_sha1((const uint8_t *)(password != NULL ? password : ""), password != NULL ? password_size : 0, secret);
        memcpy(secret + 20, challenge, 12);
        gcm_encrypt(&gcm, secret, 32, p);
        p += 32;
        fragment_metadata(p, 1, 0x18);
        p += 12;
        gcm_encrypt(&gcm, challenge + 12, 8, p);
        p += 8;
        gcm_tag(&gcm, p);
        p += 16;
        fragment_metadata(p, 2, 0);
    }
    s7cp_wipe(symmetric_key, sizeof symmetric_key);
    s7cp_wipe(challenge_key, sizeof challenge_key);
    s7cp_wipe(secret, sizeof secret);
    return status;
}
