/* Internal: TLS carried inside COTP data TPDUs, over OpenSSL memory BIOs. Without
 * S7COMMPLUS_HAVE_OPENSSL every function returns S7COMMPLUS_ERR_TLS. */
#ifndef S7COMMPLUS_TLS_H
#define S7COMMPLUS_TLS_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"
#include "transport.h"

typedef struct s7cp_tls s7cp_tls;

typedef struct s7cp_tls_config {
    const char *ca_file;
    const char *cert_file;
    const char *key_file;
    const uint8_t *pin; /* SHA-256 of the peer certificate, or NULL */
    const char *host;   /* checked against the certificate when ca_file is set */
} s7cp_tls_config;

s7commplus_status s7cp_tls_new(s7cp_tls **tls, const s7cp_tls_config *config, char *error, size_t error_size);
void s7cp_tls_free(s7cp_tls *tls);
s7commplus_status s7cp_tls_handshake(s7cp_tls *tls, s7cp_transport *transport, int64_t deadline_ms, char *error,
                                     size_t error_size);
s7commplus_status s7cp_tls_write(s7cp_tls *tls, s7cp_transport *transport, const uint8_t *data, size_t size,
                                 int64_t deadline_ms);
/* Read what plaintext the next records give and append it to `out`; at least one byte. */
s7commplus_status s7cp_tls_read(s7cp_tls *tls, s7cp_transport *transport, s7cp_buf *out, int64_t deadline_ms);
/* Whether decrypted or undecrypted bytes from the PLC wait inside the TLS layer. */
int s7cp_tls_pending(s7cp_tls *tls);
/* The OMS secret: the RFC 8446 exporter with label EXPERIMENTAL_OMS, empty context, 32 bytes. */
s7commplus_status s7cp_tls_oms_secret(s7cp_tls *tls, uint8_t out[32]);
/* The SHA-256 of the peer certificate. */
s7commplus_status s7cp_tls_peer_fingerprint(s7cp_tls *tls, uint8_t out[32]);
int s7cp_tls_available(void);

#endif
