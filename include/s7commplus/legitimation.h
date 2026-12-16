/**
 * @file
 * Password legitimation of TLS sessions (V2 and V3), without I/O.
 *
 * The PLC's firmware decides the exchange: the legacy one answers a 20-byte challenge
 * with SHA-1(password) XOR challenge; the new one sends a struct with the user name and
 * the password, AES-256-CBC encrypted under SHA-256 of the TLS OMS exporter secret with
 * the first 16 challenge bytes as IV. These follow the Python reference
 * (gijzelaerr/s7commplus-python legitimation.py and _handshake.py) and s7commplus-lean
 * (Legitimation.lean, TlsLegitimation.lean), whose answers the conformance corpus holds.
 */
#ifndef S7COMMPLUS_LEGITIMATION_H
#define S7COMMPLUS_LEGITIMATION_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum s7commplus_legitimation_mode {
    S7COMMPLUS_LEGITIMATION_NONE = 0,   /**< the firmware supports no legitimation, or it is unknown */
    S7COMMPLUS_LEGITIMATION_LEGACY = 1, /**< SHA-1 XOR challenge */
    S7COMMPLUS_LEGITIMATION_NEW = 2     /**< AES-256-CBC with the OMS secret */
} s7commplus_legitimation_mode;

/** Protection levels of the session (EffectiveProtectionLevel); lower is more privileged. */
enum {
    S7COMMPLUS_ACCESS_NONE = 0, /**< no protection configured */
    S7COMMPLUS_ACCESS_FULL = 1,
    S7COMMPLUS_ACCESS_READ = 2,
    S7COMMPLUS_ACCESS_HMI = 3,
    S7COMMPLUS_ACCESS_NO_ACCESS = 4
};

/** "none", "legacy" or "new". */
const char *s7commplus_legitimation_mode_name(s7commplus_legitimation_mode mode);

/** The exchange a device string ("1;6ES7 512-1DK01-0AB0 ;V2.9") asks for: S7-1500 from
 * V2.9 legacy and from V3.1 new, S7-1200 from V4.3 legacy and from V4.7 new, the S7-1200
 * G2 ("50-0XB0") new, a software controller (series 6) from V21.9 legacy, and a SINUMERIK
 * ONE ("6FC5 5xx" or "6FC5 317") as an S7-1500. */
s7commplus_legitimation_mode s7commplus_decide_legitimation_mode(const char *device, size_t size);

/** The device string (element 319, a UTF-8 WString) of a raw typed ServerSessionVersion:
 * the first place one can be read. Returns 1 and sets *text and *size, or returns 0. */
int s7commplus_session_version_string(const uint8_t *raw, size_t size, const uint8_t **text, size_t *text_size);

/** (SystemOMS, ProjectOMS) of a raw typed ServerSessionVersion, read by walking its struct
 * elements (elements 315 and 316, UDInts). SystemOMS is the OMS session version (64..448,
 * V1..V7); ProjectOMS that of the loaded project, where 0 means none is loaded. Returns 0 when
 * there is no SystemOMS (as in the bare UDInt older PLCs send); *has_project_oms is 0 when
 * element 316 is absent. */
int s7commplus_session_oms_version(const uint8_t *raw, size_t size, uint32_t *system_oms, uint32_t *project_oms,
                                   int *has_project_oms);

/** s7commplus_decide_legitimation_mode of the device string of a ServerSessionVersion. */
s7commplus_legitimation_mode s7commplus_session_version_legitimation_mode(const uint8_t *raw, size_t size);

/** The challenge in a GetVarSubStreamed reply payload (after the 10-byte reply header): a
 * return value, an optional zero marker, then a BLOB or a USINT array. *challenge points
 * into `payload`. S7COMMPLUS_ERR_PLC when the return value is not 0 (*return_value has it). */
s7commplus_status s7commplus_decode_legitimation_challenge(const uint8_t *payload, size_t size,
                                                          const uint8_t **challenge, size_t *challenge_size,
                                                          uint64_t *return_value);

/** The protection level in a GetVarSubStreamed reply payload: a return value, an optional
 * zero marker, then a scalar UDInt. */
s7commplus_status s7commplus_decode_protection_level(const uint8_t *payload, size_t size, uint32_t *level,
                                                     uint64_t *return_value);

/** Whether a legitimation return value means the PLC refused the credentials:
 * SessionDelegitimated (22, or -118 in the legacy numbering) or an access denied from the
 * security subsystem. */
int s7commplus_legitimation_credentials_refused(uint64_t return_value);

/** The legacy response: SHA-1(password) XOR the first 20 challenge bytes. The challenge
 * must be 20 bytes long (S7COMMPLUS_ERR_MALFORMED otherwise). */
s7commplus_status s7commplus_legacy_legitimation_response(const char *password, const uint8_t *challenge,
                                                          size_t challenge_size, uint8_t out[20]);

/** The plaintext of the new exchange for `password` and `username` (NULL or "": the
 * access-level password, sent as its SHA-1). Returns the length; writes at most
 * `capacity` bytes to `out` (NULL with capacity 0 to measure). */
size_t s7commplus_legitimation_payload(const char *password, const char *username, uint8_t *out, size_t capacity);

/** The new response: the payload, PKCS#7-padded, under AES-256-CBC with key
 * SHA-256(oms_secret) and IV challenge[0..16). The challenge must be at least 16 bytes.
 * Returns the length (a multiple of 16) like s7commplus_legitimation_payload. */
size_t s7commplus_new_legitimation_response(const char *password, const char *username, const uint8_t *challenge,
                                            size_t challenge_size, const uint8_t oms_secret[32], uint8_t *out,
                                            size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
