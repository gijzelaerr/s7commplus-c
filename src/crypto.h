/* Internal: the hashes and the cipher S7CommPlus legitimation uses, without OpenSSL, so
 * that builds without TLS have them too. Not constant-time beyond what the algorithms
 * give; the inputs are passwords and per-session challenges, not long-lived keys. */
#ifndef S7COMMPLUS_CRYPTO_H
#define S7COMMPLUS_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"

void s7cp_sha1(const uint8_t *data, size_t size, uint8_t out[20]);
void s7cp_sha256(const uint8_t *data, size_t size, uint8_t out[32]);
void s7cp_hmac_sha256(const uint8_t *key, size_t key_size, const uint8_t *data, size_t size, uint8_t out[32]);
/* AES-256-CBC of `data` with PKCS#7 padding, appended to `out`. */
void s7cp_aes256_cbc_encrypt(const uint8_t key[32], const uint8_t iv[16], const uint8_t *data, size_t size,
                             s7cp_buf *out);
/* SHA-256 padding and compression of `data` from the state `digest` (a finished digest
 * read as a chaining state), with `total` bytes in the length field: the "state resume"
 * a PLC uses for the HMAC of a split V1 SessionKey reply. */
void s7cp_sha256_resume(const uint8_t digest[32], const uint8_t *data, size_t size, uint64_t total, uint8_t out[32]);
/* One AES-128 block. */
void s7cp_aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
/* One AES-256 block. */
void s7cp_aes256_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);
/* Overwrite `size` bytes so that the compiler keeps the stores. */
void s7cp_wipe(void *memory, size_t size);

#endif
