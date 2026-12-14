/* Internal: the cryptography of the V1 SessionKey handshake with real S7-1200 and S7-1500
 * controllers (key families 01 and 00): the 180-byte SecurityKey blob, the session key
 * and the 248-byte answer to the V1 password legitimation challenge.
 *
 * Ported from s7commplus v1_session_key/ (handshake.py, key_derivation.py, utils.py,
 * blob_metadata.py, legitimation.py, keys.py and real_plc/), which port bonk-dev/HarpoS7
 * (MIT, Copyright (c) 2024 bonk; see LICENSE-HarpoS7). The tests check every part against
 * known answers recorded from s7commplus (tests/data/session_key_vectors.txt). */
#ifndef S7COMMPLUS_SESSION_KEY_H
#define S7COMMPLUS_SESSION_KEY_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/status.h"

#define S7CP_KEY_FAMILY_S7_1500 0x00
#define S7CP_KEY_FAMILY_S7_1200 0x01
#define S7CP_KEY_FAMILY_PLCSIM 0x03

#define S7CP_SESSION_KEY_SIZE 24
#define S7CP_PUBLIC_KEY_SIZE 40
#define S7CP_SECURITY_KEY_BLOB_SIZE 180
#define S7CP_LEGITIMATION_BLOB_SIZE 248

/* The random draws of one blob, in s7commplus's draw order: key2, key1, iv, blinding, prng2. */
typedef struct s7cp_blob_draws {
    uint8_t key2[24]; /* the client's half of the session key */
    uint8_t key1[24]; /* encrypted into the seed; derives the blob's keys */
    uint8_t iv[16];   /* the counter's start */
    uint8_t blinding[20];
    uint8_t prng2[20]; /* the ladder input of the ephemeral key */
} s7cp_blob_draws;

typedef struct s7cp_legitimation_draws {
    uint8_t iv[16];
    uint8_t blinding[20];
    uint8_t prng2[20];
} s7cp_legitimation_draws;

/* Fill `out` from the operating system's random number generator. */
s7commplus_status s7cp_random(uint8_t *out, size_t size);

/* Parse "FF:HHHHHHHHHHHHHHHH": the family and the canonical upper-case form (20 bytes). */
int s7cp_parse_key_fingerprint(const char *text, int *family, char canonical[20]);
/* The bundled 40-byte public key of a fingerprint, or NULL. */
const uint8_t *s7cp_public_key(const char *fingerprint);
/* The bundled fingerprints of a family, in a fixed order; returns how many there are. */
size_t s7cp_family_fingerprints(int family, const char **out, size_t capacity);

void s7cp_key_id(const uint8_t key[24], uint8_t out[8]);
void s7cp_fingerprint_challenge(const uint8_t challenge[18], uint8_t out[8]);
void s7cp_derive_session_key(const uint8_t key2[24], const uint8_t challenge[18], uint8_t out[24]);
void s7cp_legitimation_challenge_key(const uint8_t session_key[24], uint8_t out[24]);

/* PRESENT-80 as HarpoS7 uses it, on a little-endian block, with the 80-bit key register
 * `key_high` (top 16 bits) and `key_low`. */
uint64_t s7cp_present_encrypt(uint64_t block, uint16_t key_high, uint64_t key_low);
/* x(scalar * Q) on the SessionKey curve for the point with x-coordinate `x`, all 20-byte
 * little endian; 0 for the point at infinity. */
void s7cp_curve_x_multiply(const uint8_t scalar[20], const uint8_t x[20], uint8_t out[20]);
/* The checksum's product in GF(2)[x] / (x^128 + x^32 + x^15 + x^2 + 1), 16-byte little endian. */
void s7cp_checksum_multiply(const uint8_t a[16], const uint8_t b[16], uint8_t out[16]);

/* The SecurityKey blob and the session key. S7COMMPLUS_ERR_ARGUMENT for an unsupported
 * family; S7COMMPLUS_ERR_PROTOCOL when the draws give the point at infinity (draw again). */
s7commplus_status s7cp_build_security_key_blob(int family, const uint8_t public_key[40], const uint8_t *challenge,
                                               size_t challenge_size, const s7cp_blob_draws *draws,
                                               uint8_t blob[S7CP_SECURITY_KEY_BLOB_SIZE],
                                               uint8_t session_key[S7CP_SESSION_KEY_SIZE]);
/* The answer to a V1 password legitimation challenge (at least 20 bytes). */
s7commplus_status s7cp_build_legitimation_blob(int family, const uint8_t public_key[40], const uint8_t *challenge,
                                               size_t challenge_size, const uint8_t session_key[24],
                                               const char *password, const s7cp_legitimation_draws *draws,
                                               uint8_t blob[S7CP_LEGITIMATION_BLOB_SIZE]);

#endif
