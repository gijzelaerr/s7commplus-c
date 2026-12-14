#include "tls.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef S7COMMPLUS_HAVE_OPENSSL

int s7cp_tls_available(void) { return 0; }
s7commplus_status s7cp_tls_new(s7cp_tls **tls, const s7cp_tls_config *config, char *error, size_t error_size) {
    (void)config;
    *tls = NULL;
    if (error != NULL && error_size > 0) snprintf(error, error_size, "this build of s7commplus-c has no TLS");
    return S7COMMPLUS_ERR_TLS;
}
void s7cp_tls_free(s7cp_tls *tls) { (void)tls; }
s7commplus_status s7cp_tls_handshake(s7cp_tls *tls, s7cp_transport *transport, int64_t deadline_ms, char *error,
                                     size_t error_size) {
    (void)tls, (void)transport, (void)deadline_ms, (void)error, (void)error_size;
    return S7COMMPLUS_ERR_TLS;
}
s7commplus_status s7cp_tls_write(s7cp_tls *tls, s7cp_transport *transport, const uint8_t *data, size_t size,
                                 int64_t deadline_ms) {
    (void)tls, (void)transport, (void)data, (void)size, (void)deadline_ms;
    return S7COMMPLUS_ERR_TLS;
}
s7commplus_status s7cp_tls_read(s7cp_tls *tls, s7cp_transport *transport, s7cp_buf *out, int64_t deadline_ms) {
    (void)tls, (void)transport, (void)out, (void)deadline_ms;
    return S7COMMPLUS_ERR_TLS;
}
int s7cp_tls_pending(s7cp_tls *tls) {
    (void)tls;
    return 0;
}
s7commplus_status s7cp_tls_oms_secret(s7cp_tls *tls, uint8_t out[32]) {
    (void)tls, (void)out;
    return S7COMMPLUS_ERR_TLS;
}
s7commplus_status s7cp_tls_peer_fingerprint(s7cp_tls *tls, uint8_t out[32]) {
    (void)tls, (void)out;
    return S7COMMPLUS_ERR_TLS;
}

#else

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#define SSL_get1_peer_certificate SSL_get_peer_certificate
#endif

/* The cipher list and group of the Python reference (s7commplus/_tls.py). */
static const char s7_ciphers[] =
    "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA256:"
    "AES256-SHA256";

struct s7cp_tls {
    SSL_CTX *context;
    SSL *ssl;
    BIO *incoming; /* records from the PLC, for OpenSSL to read */
    BIO *outgoing; /* records OpenSSL wrote, for the PLC */
    uint8_t pin[32];
    int pinned;
};

int s7cp_tls_available(void) { return 1; }

static s7commplus_status tls_error(char *error, size_t error_size, const char *what) {
    if (error != NULL && error_size > 0) {
        unsigned long code = ERR_get_error();
        char detail[256] = "";
        if (code != 0) ERR_error_string_n(code, detail, sizeof detail);
        snprintf(error, error_size, "%s%s%s", what, detail[0] ? ": " : "", detail);
    }
    ERR_clear_error();
    return S7COMMPLUS_ERR_TLS;
}

s7commplus_status s7cp_tls_new(s7cp_tls **out, const s7cp_tls_config *config, char *error, size_t error_size) {
    *out = NULL;
    s7cp_tls *tls = calloc(1, sizeof *tls);
    if (tls == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    tls->context = SSL_CTX_new(TLS_client_method());
    if (tls->context == NULL) {
        free(tls);
        return tls_error(error, error_size, "cannot create a TLS context");
    }
    SSL_CTX_set_min_proto_version(tls->context, TLS1_2_VERSION);
    SSL_CTX_set_options(tls->context, SSL_OP_NO_TICKET);
#ifdef SSL_OP_NO_ENCRYPT_THEN_MAC
    SSL_CTX_set_options(tls->context, SSL_OP_NO_ENCRYPT_THEN_MAC);
#endif
#ifdef SSL_OP_NO_EXTENDED_MASTER_SECRET
    SSL_CTX_set_options(tls->context, SSL_OP_NO_EXTENDED_MASTER_SECRET);
#endif
    if (SSL_CTX_set_cipher_list(tls->context, s7_ciphers) != 1) {
        s7cp_tls_free(tls);
        return tls_error(error, error_size, "cannot set the TLS cipher list");
    }
    /* X25519 when the build has it; otherwise OpenSSL's default groups, which offer it. */
    if (SSL_CTX_set1_groups_list(tls->context, "X25519") != 1) ERR_clear_error();
    if (config->cert_file != NULL && config->key_file != NULL) {
        if (SSL_CTX_use_certificate_chain_file(tls->context, config->cert_file) != 1 ||
            SSL_CTX_use_PrivateKey_file(tls->context, config->key_file, SSL_FILETYPE_PEM) != 1) {
            s7cp_tls_free(tls);
            return tls_error(error, error_size, "cannot load the client certificate or key");
        }
    }
    if (config->ca_file != NULL) {
        if (SSL_CTX_load_verify_locations(tls->context, config->ca_file, NULL) != 1) {
            s7cp_tls_free(tls);
            return tls_error(error, error_size, "cannot load the CA certificate");
        }
        SSL_CTX_set_verify(tls->context, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_CTX_set_verify(tls->context, SSL_VERIFY_NONE, NULL);
    }
    tls->ssl = SSL_new(tls->context);
    tls->incoming = BIO_new(BIO_s_mem());
    tls->outgoing = BIO_new(BIO_s_mem());
    if (tls->ssl == NULL || tls->incoming == NULL || tls->outgoing == NULL) {
        BIO_free(tls->incoming);
        BIO_free(tls->outgoing);
        tls->incoming = tls->outgoing = NULL;
        s7cp_tls_free(tls);
        return tls_error(error, error_size, "cannot create a TLS session");
    }
    SSL_set_bio(tls->ssl, tls->incoming, tls->outgoing);
    SSL_set_connect_state(tls->ssl);
    if (config->ca_file != NULL && config->host != NULL) {
        SSL_set_tlsext_host_name(tls->ssl, config->host);
        if (SSL_set1_host(tls->ssl, config->host) != 1) {
            s7cp_tls_free(tls);
            return tls_error(error, error_size, "cannot set the expected host name");
        }
    }
    if (config->pin != NULL) {
        memcpy(tls->pin, config->pin, 32);
        tls->pinned = 1;
    }
    *out = tls;
    return S7COMMPLUS_OK;
}

void s7cp_tls_free(s7cp_tls *tls) {
    if (tls == NULL) return;
    if (tls->ssl != NULL) SSL_free(tls->ssl); /* frees both BIOs */
    if (tls->context != NULL) SSL_CTX_free(tls->context);
    free(tls);
}

/* Send what OpenSSL wrote, one COTP data TPDU per chunk. */
static s7commplus_status flush(s7cp_tls *tls, s7cp_transport *transport, int64_t deadline_ms) {
    uint8_t chunk[16384];
    for (;;) {
        int pending = BIO_read(tls->outgoing, chunk, (int)sizeof chunk);
        if (pending <= 0) return S7COMMPLUS_OK;
        S7CP_TRY(s7cp_transport_send(transport, chunk, (size_t)pending, deadline_ms));
    }
}

static s7commplus_status feed(s7cp_tls *tls, s7cp_transport *transport, int64_t deadline_ms) {
    s7cp_buf records;
    s7cp_buf_init(&records);
    s7commplus_status status = s7cp_transport_recv(transport, &records, deadline_ms);
    if (status == S7COMMPLUS_OK && records.size > 0 &&
        BIO_write(tls->incoming, records.data, (int)records.size) != (int)records.size) {
        status = S7COMMPLUS_ERR_NO_MEMORY;
    }
    s7cp_buf_free(&records);
    return status;
}

s7commplus_status s7cp_tls_peer_fingerprint(s7cp_tls *tls, uint8_t out[32]) {
    X509 *certificate = SSL_get1_peer_certificate(tls->ssl);
    if (certificate == NULL) return S7COMMPLUS_ERR_TLS;
    unsigned int length = 0;
    int ok = X509_digest(certificate, EVP_sha256(), out, &length);
    X509_free(certificate);
    return ok == 1 && length == 32 ? S7COMMPLUS_OK : S7COMMPLUS_ERR_TLS;
}

s7commplus_status s7cp_tls_handshake(s7cp_tls *tls, s7cp_transport *transport, int64_t deadline_ms, char *error,
                                     size_t error_size) {
    for (;;) {
        int result = SSL_do_handshake(tls->ssl);
        S7CP_TRY(flush(tls, transport, deadline_ms));
        if (result == 1) break;
        int reason = SSL_get_error(tls->ssl, result);
        if (reason != SSL_ERROR_WANT_READ) return tls_error(error, error_size, "TLS handshake failed");
        s7commplus_status status = feed(tls, transport, deadline_ms);
        if (status != S7COMMPLUS_OK) {
            if (error != NULL && error_size > 0) snprintf(error, error_size, "TLS handshake: %s", s7commplus_status_string(status));
            return status;
        }
    }
    if (tls->pinned) {
        uint8_t fingerprint[32];
        if (s7cp_tls_peer_fingerprint(tls, fingerprint) != S7COMMPLUS_OK || memcmp(fingerprint, tls->pin, 32) != 0) {
            if (error != NULL && error_size > 0) snprintf(error, error_size, "the PLC certificate does not match the pinned fingerprint");
            return S7COMMPLUS_ERR_TLS;
        }
    }
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_tls_write(s7cp_tls *tls, s7cp_transport *transport, const uint8_t *data, size_t size,
                                 int64_t deadline_ms) {
    if (size > 0x7fffffff) return S7COMMPLUS_ERR_ARGUMENT;
    int written = SSL_write(tls->ssl, data, (int)size);
    if (written != (int)size) {
        ERR_clear_error();
        return S7COMMPLUS_ERR_TLS;
    }
    return flush(tls, transport, deadline_ms);
}

int s7cp_tls_pending(s7cp_tls *tls) { return SSL_pending(tls->ssl) > 0 || BIO_ctrl_pending(tls->incoming) > 0; }

s7commplus_status s7cp_tls_read(s7cp_tls *tls, s7cp_transport *transport, s7cp_buf *out, int64_t deadline_ms) {
    uint8_t chunk[16384];
    for (;;) {
        int result = SSL_read(tls->ssl, chunk, (int)sizeof chunk);
        if (result > 0) {
            s7cp_buf_append(out, chunk, (size_t)result);
            return out->failed ? S7COMMPLUS_ERR_NO_MEMORY : S7COMMPLUS_OK;
        }
        int reason = SSL_get_error(tls->ssl, result);
        S7CP_TRY(flush(tls, transport, deadline_ms)); /* post-handshake messages, alerts */
        if (reason == SSL_ERROR_ZERO_RETURN) return S7COMMPLUS_ERR_CLOSED;
        if (reason != SSL_ERROR_WANT_READ) {
            ERR_clear_error();
            return S7COMMPLUS_ERR_TLS;
        }
        S7CP_TRY(feed(tls, transport, deadline_ms));
    }
}

s7commplus_status s7cp_tls_oms_secret(s7cp_tls *tls, uint8_t out[32]) {
    static const char label[] = "EXPERIMENTAL_OMS";
    if (SSL_export_keying_material(tls->ssl, out, 32, label, sizeof label - 1, NULL, 0, 0) != 1) {
        ERR_clear_error();
        return S7COMMPLUS_ERR_TLS;
    }
    return S7COMMPLUS_OK;
}

#endif
