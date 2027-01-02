/* Internal: the wire side of a V1 SessionKey session (S7-1200/1500 without TLS): the
 * SecurityKey in the session setup, V3 frames sealed with HMAC-SHA256 under the session
 * key, the HMAC chain of a split reply, the session activation, the V1 password
 * legitimation and where replies carry their IntegrityId. Follows s7commplus
 * (_handshake.py, _session_core.py, _fragment_hmac.py) and s7commplus-lean
 * (SessionKey.lean, Integrity.lean, KeyedSession.lean), which cite the captures and
 * hardware runs behind each rule. */
#ifndef S7COMMPLUS_KEYED_H
#define S7COMMPLUS_KEYED_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"
#include "s7commplus/status.h"

#define S7CP_ID_SESSION_SETUP_SECURITY_KEY 1830u
#define S7CP_ID_SESSION_ACTIVATION 323u

/* The typed SecurityKey struct (1800) that carries the blob; the public key is 40 bytes,
 * 64 for PLCSIM (only its first 24 enter the key id). */
void s7cp_encode_security_key(s7cp_buf *out, int family, const uint8_t *public_key, const uint8_t session_key[24],
                              const uint8_t *blob, size_t blob_size);
/* Append the ServerSessionVersion a PLCSIM session echoes in its setup: elements 315-318
 * rewritten to the values an S7-1500 sends (s7commplus _patch_plcsim_server_session_version).
 * Only whole elements found by walking the struct are rewritten; the bytes from the first
 * element the walk cannot size are copied as they are. */
void s7cp_append_plcsim_session_version(s7cp_buf *out, const uint8_t *raw, size_t size);

/* Append the ServerSessionVersion a SessionKey session with a password echoes: a SystemOMS
 * (element 315) above 704 lowered to it, every other byte kept (s7commplus
 * _downgrade_system_oms_in_session_version). A CPU 1214C on FW V4.7 reports 897 and refuses
 * the password of a session that echoes it (gijzelaerr/s7commplus-python#353, seen on that
 * CPU only). */
void s7cp_append_legacy_oms_session_version(s7cp_buf *out, const uint8_t *raw, size_t size);
/* The session setup payload that writes the SecurityKey (1830) and echoes the
 * ServerSessionVersion (306). `v2_qualifier` ends it with the V2 ObjectQualifier, as TIA
 * Portal does for a CPU 1215C on FW V4.0. */
void s7cp_encode_keyed_session_setup(s7cp_buf *out, uint32_t session_id, const uint8_t *session_version,
                                     size_t session_version_size, const uint8_t *security_key,
                                     size_t security_key_size, int v2_qualifier);
/* The SetVariable of address 323 that activates the session (S7-1500). */
void s7cp_encode_session_activation(s7cp_buf *out, uint32_t session_id, uint16_t sequence);
/* The GetVarSubStreamed of the legitimation challenge (303) and its IntegrityId tail. */
void s7cp_encode_keyed_challenge_read(s7cp_buf *out, int family, uint32_t session_id, uint16_t sequence);
size_t s7cp_keyed_challenge_read_tail(int family);
/* The SetVarSubStreamed of the legitimation answer (1846). */
void s7cp_encode_keyed_legitimation(s7cp_buf *out, uint32_t session_id, const uint8_t *blob, size_t blob_size);

/* A V3 frame: 0x20, HMAC-SHA256(key, message), the message; then the trailer. */
void s7cp_seal_v3(s7cp_buf *out, const uint8_t key[24], const uint8_t *message, size_t size);

/* Opens the fragments of one sealed reply in order: the first fragment's HMAC covers it
 * alone; later ones follow one of three chains, fixed by the first continuation. An
 * HMAC of its own on each fragment (independent) is accepted from an S7-1200 only: an
 * S7-1500 resumes the HMAC state, and PLCSIM feeds the last HMAC forward. */
typedef struct s7cp_fragment_verifier {
    uint8_t key[24];
    int started;
    int accept_independent;
    int chain; /* 0 unknown, 1 independent, 2 state resume, 3 feed forward */
    uint8_t inner[32];
    uint8_t outer[32];
    uint64_t inner_count;
    uint64_t outer_count;
    uint8_t last[32];
} s7cp_fragment_verifier;

void s7cp_fragment_verifier_init(s7cp_fragment_verifier *verifier, const uint8_t key[24], int family);
/* Check one fragment's data (with its HMAC prefix); on success *data and *size give the
 * application data after the prefix. */
s7commplus_status s7cp_fragment_verifier_open(s7cp_fragment_verifier *verifier, const uint8_t *fragment,
                                              size_t fragment_size, const uint8_t **data, size_t *size);

/* Whether a reply to `function` carries its IntegrityId after the body (so nothing leads it). */
int s7cp_keyed_id_follows_body(int family, uint16_t function);
/* How many leading bytes of a reply payload are the IntegrityId. */
size_t s7cp_keyed_reply_id_size(int family, uint16_t function, const uint8_t *payload, size_t size);

typedef enum s7cp_keyed_legitimation_outcome {
    S7CP_KEYED_LEGITIMATION_ACCEPTED,
    S7CP_KEYED_LEGITIMATION_WRONG_PASSWORD,
    S7CP_KEYED_LEGITIMATION_REFUSED
} s7cp_keyed_legitimation_outcome;

/* The outcome of a V1 legitimation from its reply, read both with and without a leading
 * IntegrityId; `value` receives the return value it rests on. */
s7cp_keyed_legitimation_outcome s7cp_keyed_legitimation_outcome_of(const uint8_t *raw, size_t raw_size,
                                                                   const uint8_t *stripped, size_t stripped_size,
                                                                   uint64_t *value);

#endif
