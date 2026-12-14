/* The S7CommPlus client.
 *
 * One client holds one session with one PLC. It is not thread-safe: use it from one thread
 * at a time. Every function returns a status; after a failure,
 * s7commplus_client_last_error() describes it and, for S7COMMPLUS_ERR_PLC,
 * s7commplus_client_last_return_value() holds the PLC's return value.
 *
 * This is an unofficial implementation. Test only against an isolated,
 * non-safety-critical controller.
 */
#ifndef S7COMMPLUS_CLIENT_H
#define S7COMMPLUS_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/legitimation.h"
#include "s7commplus/pvalue.h"
#include "s7commplus/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct s7commplus_client s7commplus_client;

typedef struct s7commplus_connect_options {
    const char *host;
    uint16_t port;               /* 0: 102 */
    int timeout_ms;              /* TCP connect and the whole handshake; 0: 5000 */
    int request_timeout_ms;      /* each request after the handshake; 0: timeout_ms */
    const char *remote_tsap;     /* called TSAP; NULL: "SIMATIC-ROOT-HMI" */
    int use_tls;                 /* InitSSL, then TLS inside COTP (V2 and V3 PLCs) */
    const char *tls_ca_file;     /* PEM; verifies the PLC certificate and host name when set */
    const char *tls_cert_file;   /* PEM client certificate, with tls_key_file */
    const char *tls_key_file;
    const char *tls_cert_fingerprint; /* expected SHA-256 of the PLC certificate, hex (":", "-", " " allowed) */
    const char *password;        /* over TLS: legitimate with it after connecting (s7commplus_client_authenticate) */
    const char *username;        /* with password: a UMAC user of the new exchange; NULL or "" for the access-level password */
} s7commplus_connect_options;

/* Fill `options` with the defaults; set at least `host`. */
void s7commplus_connect_options_init(s7commplus_connect_options *options);

s7commplus_client *s7commplus_client_new(void);
/* Disconnect and free. NULL is allowed. */
void s7commplus_client_free(s7commplus_client *client);

/* COTP connection, InitSSL and TLS when asked for, CreateObject and the session setup. */
s7commplus_status s7commplus_client_connect(s7commplus_client *client, const s7commplus_connect_options *options);
/* DeleteObject (best effort) and close. Safe to call when not connected. */
void s7commplus_client_disconnect(s7commplus_client *client);

int s7commplus_client_connected(const s7commplus_client *client);
/* The protocol version data requests use (1, 2 or 3), 0 when not connected. */
int s7commplus_client_protocol_version(const s7commplus_client *client);
uint32_t s7commplus_client_session_id(const s7commplus_client *client);
int s7commplus_client_tls_active(const s7commplus_client *client);
/* The device string of the PLC's ServerSessionVersion ("1;6ES7 512-1DK01-0AB0 ;V2.9"),
 * or "" when it sent none. Valid until the next connect or disconnect. */
const char *s7commplus_client_device_string(const s7commplus_client *client);
/* The SHA-256 of the PLC's TLS certificate; S7COMMPLUS_ERR_TLS without TLS. */
s7commplus_status s7commplus_client_peer_certificate_fingerprint(s7commplus_client *client, uint8_t out[32]);
/* The TLS OMS exporter secret (RFC 8446 exporter "EXPERIMENTAL_OMS", 32 bytes). */
s7commplus_status s7commplus_client_oms_secret(s7commplus_client *client, uint8_t out[32]);

/* The session's effective protection level (S7COMMPLUS_ACCESS_*, lower is more
 * privileged), read after connecting and after a legitimation; -1 when the PLC reports
 * none or the client is not connected. */
long s7commplus_client_protection_level(const s7commplus_client *client);

/* Password legitimation of a TLS session. The firmware in the device string picks the
 * legacy (SHA-1 XOR) or the new (AES-256-CBC with the OMS secret) exchange; `username`
 * (NULL or "" for the access-level password) needs the new one. Nothing is sent when the
 * session already has full access or `password` is empty. The protection level read
 * afterwards must have dropped: S7COMMPLUS_ERR_AUTH when the PLC refused the password.
 * connect() calls this when its options carry a password and TLS is active. */
s7commplus_status s7commplus_client_authenticate(s7commplus_client *client, const char *password,
                                                 const char *username);

const char *s7commplus_client_last_error(const s7commplus_client *client);
uint64_t s7commplus_client_last_return_value(const s7commplus_client *client);

/* Most items per request and most bytes per request frame of the multi-item operations,
 * which split larger batches; defaults 50 and 900, as the Python reference. 0: no limit. */
void s7commplus_client_set_batch_limits(s7commplus_client *client, size_t max_items, size_t max_request_bytes);

/* Raw bytes of a data block, by byte offset. */
s7commplus_status s7commplus_db_read(s7commplus_client *client, uint16_t db, uint32_t start, uint8_t *out, size_t size);
s7commplus_status s7commplus_db_write(s7commplus_client *client, uint16_t db, uint32_t start, const uint8_t *data,
                                      size_t size);

/* One region of a multi-item read or write. For a read, `data` receives `size` bytes and
 * `length` the number the PLC returned; for a write, `data` holds `size` bytes. `error` is
 * the PLC's error for the item, 0 when it succeeded. */
typedef struct s7commplus_db_item {
    uint16_t db;
    uint32_t start;
    uint8_t *data;
    size_t size;
    size_t length;
    uint64_t error;
} s7commplus_db_item;

/* S7COMMPLUS_ERR_PLC when any item failed; the others are read or written. A batch over the
 * limits is split over several requests, so it is not atomic. */
s7commplus_status s7commplus_db_read_multi(s7commplus_client *client, s7commplus_db_item *items, size_t count);
s7commplus_status s7commplus_db_write_multi(s7commplus_client *client, s7commplus_db_item *items, size_t count);

/* Controller memory areas by their native RID. */
#define S7COMMPLUS_AREA_I 80u
#define S7COMMPLUS_AREA_Q 81u
#define S7COMMPLUS_AREA_M 82u
#define S7COMMPLUS_AREA_COUNTERS 83u
#define S7COMMPLUS_AREA_TIMERS 84u
s7commplus_status s7commplus_area_read(s7commplus_client *client, uint32_t area, uint32_t start, uint8_t *out,
                                       size_t size);
s7commplus_status s7commplus_area_write(s7commplus_client *client, uint32_t area, uint32_t start, const uint8_t *data,
                                        size_t size);

/* A symbolic address: an access area (a DB's is 0x8A0E0000 + number), the LIDs from the
 * type information, and the symbol CRC (0: unchecked). */
typedef struct s7commplus_symbol_address {
    uint32_t access_area;
    const uint32_t *lids;
    size_t lid_count;
    uint32_t symbol_crc;
} s7commplus_symbol_address;

/* The value of a symbolic address, as raw big-endian bytes: allocated, free with
 * s7commplus_free. */
s7commplus_status s7commplus_read_symbolic(s7commplus_client *client, const s7commplus_symbol_address *address,
                                           uint8_t **value, size_t *size);
/* Write an encoded PValue (see s7commplus_pvalue_encode_number) to a symbolic address. */
s7commplus_status s7commplus_write_symbolic(s7commplus_client *client, const s7commplus_symbol_address *address,
                                            const uint8_t *pvalue, size_t pvalue_size);

/* EXPLORE an object (0: the PLC program) and return the raw reply payload, allocated: free
 * with s7commplus_free. `attributes` may be NULL for every attribute. */
s7commplus_status s7commplus_explore(s7commplus_client *client, uint32_t explore_id, const uint32_t *attributes,
                                     size_t attribute_count, uint8_t **reply, size_t *reply_size);

void s7commplus_free(void *memory);

#ifdef __cplusplus
}
#endif

#endif
