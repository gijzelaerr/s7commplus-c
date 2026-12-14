#include "s7commplus/client.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "crypto.h"
#include "s7commplus/legitimation.h"
#include "codec.h"
#include "tls.h"
#include "transport.h"
#include "typeinfo_internal.h"

#define LOCAL_TSAP 0x0600u
#define MAX_REASSEMBLED_BYTES (16u * 1024u * 1024u)
#define MAX_FRAGMENTS 4096u
#define MAX_SYSTEM_EVENTS 16u
#define MAX_STALE_REPLIES 16u
#define MAX_NOTIFICATIONS 64u

struct s7commplus_client {
    s7cp_transport transport;
    s7cp_tls *tls;
    int tls_active;
    int session_ready;
    s7cp_buf rx; /* received S7CommPlus bytes not yet consumed */
    uint16_t sequence;
    uint32_t session_id;
    uint32_t subscription_container_id;
    uint8_t protocol_version;
    uint8_t last_frame_version; /* of the last reply */
    int with_integrity_id;
    uint32_t integrity_id_read;
    uint32_t integrity_id_write;
    int timeout_ms;
    int request_timeout_ms;
    int64_t deadline_ms; /* of the handshake while it runs, else 0 */
    uint8_t *session_version;
    size_t session_version_size;
    char device[256];
    size_t max_items;
    size_t max_request_bytes;
    uint64_t last_return_value;
    uint16_t last_reply_function;
    int has_protection_level;
    uint32_t protection_level;
    int has_oms_secret; /* the OMS secret as the new legitimation rolls it */
    uint8_t oms_secret[32];
    char error[256];
};

static s7commplus_status fail(s7commplus_client *client, s7commplus_status status, const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(client->error, sizeof client->error, format, arguments);
    va_end(arguments);
    return status;
}

/* Record a failure without a message of its own. */
static s7commplus_status failed(s7commplus_client *client, s7commplus_status status, const char *what) {
    return fail(client, status, "%s: %s", what, s7commplus_status_string(status));
}

void s7commplus_connect_options_init(s7commplus_connect_options *options) {
    memset(options, 0, sizeof *options);
    options->port = 102;
    options->timeout_ms = 5000;
}

s7commplus_client *s7commplus_client_new(void) {
    s7commplus_client *client = calloc(1, sizeof *client);
    if (client == NULL) return NULL;
    s7cp_transport_init(&client->transport);
    s7cp_buf_init(&client->rx);
    client->max_items = 50;
    client->max_request_bytes = 900;
    client->timeout_ms = 5000;
    client->request_timeout_ms = 5000;
    return client;
}

static void reset_session(s7commplus_client *client) {
    s7cp_tls_free(client->tls);
    client->tls = NULL;
    client->tls_active = 0;
    client->session_ready = 0;
    s7cp_buf_clear(&client->rx);
    client->sequence = 0;
    client->session_id = 0;
    client->subscription_container_id = 0;
    client->protocol_version = 0;
    client->with_integrity_id = 0;
    client->integrity_id_read = 0;
    client->integrity_id_write = 0;
    client->deadline_ms = 0;
    free(client->session_version);
    client->session_version = NULL;
    client->session_version_size = 0;
    client->device[0] = '\0';
    client->has_protection_level = 0;
    client->protection_level = 0;
    s7cp_wipe(client->oms_secret, sizeof client->oms_secret);
    client->has_oms_secret = 0;
}

/* Close without a DeleteObject: after a timeout or an integrity failure the stream can no
 * longer be used. */
static void abandon(s7commplus_client *client) {
    s7cp_transport_close(&client->transport);
    reset_session(client);
}

void s7commplus_client_free(s7commplus_client *client) {
    if (client == NULL) return;
    s7commplus_client_disconnect(client);
    s7cp_buf_free(&client->rx);
    free(client);
}

int s7commplus_client_connected(const s7commplus_client *client) {
    return client->session_ready && client->transport.connected;
}
int s7commplus_client_protocol_version(const s7commplus_client *client) {
    return s7commplus_client_connected(client) ? client->protocol_version : 0;
}
uint32_t s7commplus_client_session_id(const s7commplus_client *client) { return client->session_id; }
int s7commplus_client_tls_active(const s7commplus_client *client) { return client->tls_active; }
const char *s7commplus_client_device_string(const s7commplus_client *client) { return client->device; }
const char *s7commplus_client_last_error(const s7commplus_client *client) { return client->error; }
uint64_t s7commplus_client_last_return_value(const s7commplus_client *client) { return client->last_return_value; }
long s7commplus_client_protection_level(const s7commplus_client *client) {
    return s7commplus_client_connected(client) && client->has_protection_level ? (long)client->protection_level : -1;
}
void s7commplus_free(void *memory) { free(memory); }

void s7commplus_client_set_batch_limits(s7commplus_client *client, size_t max_items, size_t max_request_bytes) {
    client->max_items = max_items;
    client->max_request_bytes = max_request_bytes;
}

s7commplus_status s7commplus_client_peer_certificate_fingerprint(s7commplus_client *client, uint8_t out[32]) {
    if (!client->tls_active) return fail(client, S7COMMPLUS_ERR_TLS, "the session does not use TLS");
    return s7cp_tls_peer_fingerprint(client->tls, out);
}

s7commplus_status s7commplus_client_oms_secret(s7commplus_client *client, uint8_t out[32]) {
    if (!client->tls_active) return fail(client, S7COMMPLUS_ERR_TLS, "the session does not use TLS");
    return s7cp_tls_oms_secret(client->tls, out);
}

static int64_t receive_deadline(const s7commplus_client *client) {
    if (client->deadline_ms != 0) return client->deadline_ms;
    return s7cp_now_ms() + client->request_timeout_ms;
}

/* --- Frames over COTP or TLS --- */

static s7commplus_status send_frame(s7commplus_client *client, const s7cp_buf *frame) {
    if (frame->failed) return S7COMMPLUS_ERR_NO_MEMORY;
    int64_t deadline = receive_deadline(client);
    if (client->tls_active) return s7cp_tls_write(client->tls, &client->transport, frame->data, frame->size, deadline);
    return s7cp_transport_send(&client->transport, frame->data, frame->size, deadline);
}

/* Make sure `rx` holds at least `needed` bytes. */
static s7commplus_status fill(s7commplus_client *client, size_t needed, int64_t deadline) {
    while (client->rx.size < needed) {
        s7commplus_status status;
        if (client->tls_active) {
            status = s7cp_tls_read(client->tls, &client->transport, &client->rx, deadline);
        } else {
            status = s7cp_transport_recv(&client->transport, &client->rx, deadline);
        }
        if (status != S7COMMPLUS_OK) return status;
    }
    return S7COMMPLUS_OK;
}

/* One message: SystemEvents are checked and skipped, and the fragments of a split message
 * are joined until the trailer (_session_core._reassemble). `message` receives the data of
 * every fragment; `version` the frame version. */
static s7commplus_status receive_message(s7commplus_client *client, s7cp_buf *message, uint8_t *version,
                                         int64_t deadline) {
    unsigned system_events = 0, fragments = 0;
    int have_version = 0;
    s7cp_buf_clear(message);
    for (;;) {
        S7CP_TRY(fill(client, 4, deadline));
        const uint8_t *header = client->rx.data;
        if (header[0] != S7CP_PROTOCOL_ID) {
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "expected an S7CommPlus frame header (0x72), got 0x%02x", header[0]);
        }
        uint8_t frame_version = header[1];
        size_t length = s7cp_get_u16(header + 2);
        if (frame_version == S7CP_SYSTEM_EVENT) {
            int64_t return_value;
            S7CP_TRY(fill(client, 4 + length, deadline));
            if (s7cp_check_system_event(client->rx.data + 4, length, &return_value) != S7COMMPLUS_OK) {
                return fail(client, S7COMMPLUS_ERR_PROTOCOL, "the PLC sent a fatal or malformed SystemEvent (return value %lld)",
                            (long long)return_value);
            }
            s7cp_buf_consume(&client->rx, 4 + length);
            if (++system_events > MAX_SYSTEM_EVENTS) return fail(client, S7COMMPLUS_ERR_PROTOCOL, "too many SystemEvents");
            continue;
        }
        if (!have_version) {
            *version = frame_version;
            have_version = 1;
        } else if (frame_version != *version) {
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "a reply changed its fragment version from %u to %u", *version,
                        frame_version);
        }
        s7cp_buf_consume(&client->rx, 4);
        if (length == 0) {
            if (fragments == 0) continue; /* a stray trailer */
            break;
        }
        S7CP_TRY(fill(client, length, deadline));
        s7cp_buf_append(message, client->rx.data, length);
        s7cp_buf_consume(&client->rx, length);
        if (message->failed) return S7COMMPLUS_ERR_NO_MEMORY;
        if (++fragments > MAX_FRAGMENTS || message->size > MAX_REASSEMBLED_BYTES) {
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "a reply exceeds %u bytes or %u fragments", MAX_REASSEMBLED_BYTES,
                        MAX_FRAGMENTS);
        }
        /* Then either the trailer or the header of the next fragment. */
        S7CP_TRY(fill(client, 4, deadline));
        const uint8_t *next = client->rx.data;
        if (next[0] == S7CP_PROTOCOL_ID && next[1] == *version && next[2] == 0 && next[3] == 0) {
            s7cp_buf_consume(&client->rx, 4);
            break;
        }
    }
    if (*version == S7CP_V3) {
        /* Without a SessionKey nothing checks the integrity envelope; the data follows it. */
        if (message->size < 1 || message->size <= 1u + message->data[0]) {
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "truncated S7CommPlus V3 integrity envelope");
        }
        s7cp_buf_consume(message, 1u + message->data[0]);
    }
    return S7COMMPLUS_OK;
}

/* Wait for the reply to (function, sequence): notifications and stale replies are skipped.
 * `reply` receives the reply's data from its opcode. */
static s7commplus_status receive_reply(s7commplus_client *client, uint16_t function, uint16_t sequence, s7cp_buf *reply) {
    unsigned stale = 0, notifications = 0;
    int64_t deadline = receive_deadline(client);
    for (;;) {
        uint8_t version = 0;
        s7commplus_status status = receive_message(client, reply, &version, deadline);
        if (status != S7COMMPLUS_OK) {
            if (client->error[0] == '\0' || status != S7COMMPLUS_ERR_PROTOCOL) failed(client, status, "receiving a reply");
            abandon(client);
            return status;
        }
        client->last_frame_version = version;
        if (reply->size < 10) {
            abandon(client);
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "reply too short (%zu bytes)", reply->size);
        }
        uint8_t opcode = reply->data[0];
        if (opcode == S7CP_OPCODE_NOTIFICATION) {
            /* Subscriptions are not supported yet: drop unsolicited notifications. */
            if (++notifications > MAX_NOTIFICATIONS) {
                abandon(client);
                return fail(client, S7COMMPLUS_ERR_PROTOCOL, "too many notifications while waiting for a reply");
            }
            continue;
        }
        if (opcode != S7CP_OPCODE_RESPONSE && opcode != S7CP_OPCODE_RESPONSE2) {
            abandon(client);
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "unexpected opcode 0x%02x while waiting for a reply", opcode);
        }
        uint16_t got_function = s7cp_get_u16(reply->data + 3);
        uint16_t got_sequence = s7cp_get_u16(reply->data + 7);
        uint16_t distance = (uint16_t)(sequence - got_sequence);
        if (distance != 0 && distance < 0x8000u) {
            if (++stale > MAX_STALE_REPLIES) {
                abandon(client);
                return fail(client, S7COMMPLUS_ERR_PROTOCOL, "too many stale replies");
            }
            continue;
        }
        if (got_sequence != sequence) {
            abandon(client);
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "reply sequence %u, expected %u", got_sequence, sequence);
        }
        if (got_function != function && got_function != S7CP_FN_ERROR) {
            abandon(client);
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "reply function 0x%04x, expected 0x%04x", got_function, function);
        }
        client->last_reply_function = got_function;
        return S7COMMPLUS_OK;
    }
}

/* Number, frame and send one request, and return the reply payload after its 10-byte
 * header. `integrity_tail` is how many trailing payload bytes the IntegrityId goes before. */
static s7commplus_status request(s7commplus_client *client, uint16_t function, const s7cp_buf *payload,
                                 size_t integrity_tail, s7cp_buf *reply_payload) {
    if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    if (payload->failed) return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    uint16_t sequence = client->sequence++;
    s7cp_buf data, frame;
    s7cp_buf_init(&data);
    s7cp_buf_init(&frame);
    s7cp_encode_request_header(&data, function, sequence, client->session_id, s7cp_transport_flags(function));
    int reads = s7cp_is_read_function(function);
    if (client->with_integrity_id) {
        uint32_t integrity_id = reads ? client->integrity_id_read : client->integrity_id_write;
        size_t tail = payload->size >= integrity_tail ? integrity_tail : payload->size;
        s7cp_buf_append(&data, payload->data, payload->size - tail);
        s7cp_buf_vlq_u32(&data, integrity_id);
        s7cp_buf_append(&data, payload->data + payload->size - tail, tail);
    } else {
        s7cp_buf_append(&data, payload->data, payload->size);
    }
    s7commplus_status status = S7COMMPLUS_OK;
    if (data.size > 0xffff) status = fail(client, S7COMMPLUS_ERR_ARGUMENT, "request too large (%zu bytes)", data.size);
    if (status == S7COMMPLUS_OK) {
        s7cp_encode_frame(&frame, client->protocol_version, data.data, data.size);
        status = send_frame(client, &frame);
        if (status != S7COMMPLUS_OK) {
            failed(client, status, "sending a request");
            abandon(client);
        }
    }
    s7cp_buf_free(&data);
    s7cp_buf_free(&frame);
    if (status != S7COMMPLUS_OK) return status;
    if (client->with_integrity_id) {
        if (reads) client->integrity_id_read++;
        else client->integrity_id_write++;
    }
    s7cp_buf reply;
    s7cp_buf_init(&reply);
    client->error[0] = '\0';
    status = receive_reply(client, function, sequence, &reply);
    if (status == S7COMMPLUS_OK) {
        s7cp_buf_clear(reply_payload);
        s7cp_buf_append(reply_payload, reply.data + 10, reply.size - 10);
        if (reply_payload->failed) status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    s7cp_buf_free(&reply);
    return status;
}

/* --- Connecting --- */

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_fingerprint(const char *text, uint8_t out[32]) {
    size_t count = 0;
    int high = -1;
    for (; *text != '\0'; text++) {
        if (*text == ':' || *text == '-' || *text == ' ') continue;
        int digit = hex_digit(*text);
        if (digit < 0 || count >= 32) return 0;
        if (high < 0) {
            high = digit;
        } else {
            out[count++] = (uint8_t)(high * 16 + digit);
            high = -1;
        }
    }
    return count == 32 && high < 0;
}

/* Send a handshake frame and wait for its reply's data from its opcode. */
static s7commplus_status handshake_exchange(s7commplus_client *client, uint8_t version, const s7cp_buf *data,
                                            uint16_t function, uint16_t sequence, s7cp_buf *reply, const char *what) {
    s7cp_buf frame;
    s7cp_buf_init(&frame);
    s7cp_encode_frame(&frame, version, data->data, data->size);
    s7commplus_status status = data->failed ? S7COMMPLUS_ERR_NO_MEMORY : send_frame(client, &frame);
    s7cp_buf_free(&frame);
    if (status != S7COMMPLUS_OK) return failed(client, status, what);
    client->error[0] = '\0';
    status = receive_reply(client, function, sequence, reply);
    if (status != S7COMMPLUS_OK && client->error[0] == '\0') failed(client, status, what);
    return status;
}

static s7commplus_status connect_session(s7commplus_client *client, const s7commplus_connect_options *options) {
    s7cp_buf data, reply;
    s7commplus_status status;
    s7cp_buf_init(&data);
    s7cp_buf_init(&reply);
    const char *tsap = options->remote_tsap != NULL ? options->remote_tsap : "SIMATIC-ROOT-HMI";
    uint8_t pin[32];
    if (options->use_tls && !s7cp_tls_available()) {
        return fail(client, S7COMMPLUS_ERR_TLS, "this build of s7commplus-c has no TLS");
    }
    if (options->tls_cert_fingerprint != NULL) {
        if (!options->use_tls) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "a certificate fingerprint needs use_tls");
        if (!parse_fingerprint(options->tls_cert_fingerprint, pin)) {
            return fail(client, S7COMMPLUS_ERR_ARGUMENT, "the certificate fingerprint is not 32 bytes of hex");
        }
    }
    status = s7cp_transport_connect(&client->transport, options->host, options->port ? options->port : 102, LOCAL_TSAP,
                                    (const uint8_t *)tsap, strlen(tsap), client->deadline_ms, client->error,
                                    sizeof client->error);
    if (status != S7COMMPLUS_OK) return status;

    if (options->use_tls) {
        /* InitSSL announces TLS; it is sent only when TLS follows (s7commplus#34). */
        uint16_t sequence = client->sequence++;
        s7cp_encode_init_ssl(&data, sequence);
        status = handshake_exchange(client, S7CP_V1, &data, S7CP_FN_INIT_SSL, sequence, &reply, "InitSSL");
        if (status != S7COMMPLUS_OK) goto done;
        s7cp_tls_config config;
        config.ca_file = options->tls_ca_file;
        config.cert_file = options->tls_cert_file;
        config.key_file = options->tls_key_file;
        config.pin = options->tls_cert_fingerprint != NULL ? pin : NULL;
        config.host = options->host;
        status = s7cp_tls_new(&client->tls, &config, client->error, sizeof client->error);
        if (status != S7COMMPLUS_OK) goto done;
        status = s7cp_tls_handshake(client->tls, &client->transport, client->deadline_ms, client->error,
                                    sizeof client->error);
        if (status != S7COMMPLUS_OK) goto done;
        client->tls_active = 1;
    }

    /* CreateObject, always in a V1 frame. */
    {
        uint16_t sequence = client->sequence++;
        s7cp_buf_clear(&data);
        s7cp_encode_create_object(&data, sequence);
        status = handshake_exchange(client, S7CP_V1, &data, S7CP_FN_CREATE_OBJECT, sequence, &reply, "CreateObject");
        if (status != S7COMMPLUS_OK) goto done;
        s7cp_create_object_reply created;
        status = s7cp_parse_create_object_reply(reply.data + 10, reply.size - 10, &created);
        client->last_return_value = created.return_value;
        if (status == S7COMMPLUS_ERR_PLC) {
            status = fail(client, S7COMMPLUS_ERR_PLC, "the PLC created no session (return value 0x%016llx)",
                          (unsigned long long)created.return_value);
            goto done;
        }
        if (status != S7COMMPLUS_OK) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed CreateObject reply");
            goto done;
        }
        client->session_id = created.session_id;
        client->subscription_container_id = created.subscription_container_id;
        /* The reply's frame version is the protocol version the PLC negotiated. */
        client->protocol_version = client->last_frame_version;
        if (created.session_version == NULL) {
            status = fail(client, S7COMMPLUS_ERR_PLC,
                          (created.return_value >> 63) ? "the PLC refused the session (return value 0x%016llx)"
                                                       : "the PLC sent no ServerSessionVersion (return value 0x%016llx)",
                          (unsigned long long)created.return_value);
            goto done;
        }
        if (created.challenge != NULL && !client->tls_active) {
            status = fail(client, S7COMMPLUS_ERR_UNSUPPORTED,
                          "the PLC requires the V1 SessionKey handshake, which this version does not implement yet");
            goto done;
        }
        client->session_version = malloc(created.session_version_size);
        if (client->session_version == NULL) {
            status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
            goto done;
        }
        memcpy(client->session_version, created.session_version, created.session_version_size);
        client->session_version_size = created.session_version_size;
        const uint8_t *device = NULL;
        size_t device_size = 0;
        s7commplus_session_version_string(client->session_version, client->session_version_size, &device, &device_size);
        if (device_size >= sizeof client->device) device_size = sizeof client->device - 1;
        memcpy(client->device, device_size ? (const char *)device : "", device_size);
        client->device[device_size] = '\0';
    }
    /* Over TLS data requests use V2 frames, as the reference and the C# driver do. */
    if (client->tls_active) client->protocol_version = S7CP_V2;

    /* The session setup echoes the ServerSessionVersion in a V2 frame. */
    {
        uint16_t sequence = client->sequence++;
        s7cp_buf_clear(&data);
        s7cp_encode_session_setup(&data, client->session_id, sequence, client->session_version,
                                  client->session_version_size, client->protocol_version);
        status = handshake_exchange(client, S7CP_V2, &data, S7CP_FN_SET_MULTI_VARIABLES, sequence, &reply,
                                    "session setup");
        if (status != S7COMMPLUS_OK) goto done;
        uint64_t return_value = 1;
        size_t consumed;
        if (reply.size <= 10 ||
            s7commplus_vlq_decode_u64(reply.data + 10, reply.size - 10, &return_value, &consumed) != S7COMMPLUS_OK ||
            return_value != 0) {
            client->last_return_value = return_value;
            status = fail(client, S7COMMPLUS_ERR_PLC, "the PLC rejected the session setup (return value 0x%016llx)",
                          (unsigned long long)return_value);
            goto done;
        }
    }
    if (client->protocol_version == S7CP_V2) {
        if (!client->tls_active) {
            status = fail(client, S7COMMPLUS_ERR_TLS, "the PLC uses protocol V2, which needs TLS: connect with use_tls");
            goto done;
        }
        client->with_integrity_id = 1;
    }
    client->session_ready = 1;
done:
    s7cp_buf_free(&data);
    s7cp_buf_free(&reply);
    return status;
}

/* --- The protection level and legitimation --- */

/* Read the session's effective protection level. A PLC that does not report one leaves it
 * unknown; only a lost connection fails. */
static s7commplus_status read_protection_level(s7commplus_client *client) {
    s7cp_buf payload, reply;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&reply);
    client->has_protection_level = 0;
    s7cp_encode_get_var_substreamed(&payload, client->session_id, S7CP_ID_EFFECTIVE_PROTECTION_LEVEL);
    s7commplus_status status = request(client, S7CP_FN_GET_VAR_SUBSTREAMED, &payload, 4, &reply);
    if (status == S7COMMPLUS_OK) {
        uint64_t return_value = 0;
        if (client->last_reply_function == S7CP_FN_GET_VAR_SUBSTREAMED &&
            s7commplus_decode_protection_level(reply.data, reply.size, &client->protection_level, &return_value) ==
                S7COMMPLUS_OK) {
            client->has_protection_level = 1;
        }
    } else if (s7commplus_client_connected(client)) {
        status = S7COMMPLUS_OK;
    }
    s7cp_buf_free(&payload);
    s7cp_buf_free(&reply);
    return status;
}

/* Check the reply to a legitimation SetVariable (s7commplus _check_legitimation_response). */
static s7commplus_status check_legitimation_reply(s7commplus_client *client, const s7cp_buf *reply) {
    if (client->last_reply_function == S7CP_FN_ERROR) {
        return fail(client, S7COMMPLUS_ERR_PLC, "the PLC answered the legitimation with the generic error function");
    }
    uint64_t return_value;
    size_t consumed;
    if (s7commplus_vlq_decode_u64(reply->data, reply->size, &return_value, &consumed) != S7COMMPLUS_OK) {
        return fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed legitimation reply");
    }
    client->last_return_value = return_value;
    if (s7commplus_legitimation_credentials_refused(return_value)) {
        return fail(client, S7COMMPLUS_ERR_AUTH, "the PLC refused the password (return value 0x%016llx)",
                    (unsigned long long)return_value);
    }
    if (return_value & 0x8000u) {
        return fail(client, S7COMMPLUS_ERR_PLC, "the PLC refused the legitimation (return value 0x%016llx)",
                    (unsigned long long)return_value);
    }
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_client_authenticate(s7commplus_client *client, const char *password,
                                                 const char *username) {
    if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    if (!client->tls_active) return fail(client, S7COMMPLUS_ERR_TLS, "legitimation needs TLS: connect with use_tls");
    if (!client->has_protection_level) {
        return fail(client, S7COMMPLUS_ERR_UNSUPPORTED,
                    "the PLC reports no protection level, so a legitimation cannot be verified");
    }
    uint32_t level_before = client->protection_level;
    if (level_before <= S7COMMPLUS_ACCESS_FULL) return S7COMMPLUS_OK;
    if (password == NULL || password[0] == '\0') return S7COMMPLUS_OK;
    const char *user = username != NULL ? username : "";
    s7commplus_legitimation_mode mode =
        s7commplus_session_version_legitimation_mode(client->session_version, client->session_version_size);
    if (mode == S7COMMPLUS_LEGITIMATION_NONE) {
        return fail(client, S7COMMPLUS_ERR_UNSUPPORTED, "the PLC firmware does not support legitimation");
    }
    if (mode == S7COMMPLUS_LEGITIMATION_LEGACY && user[0] != '\0') {
        /* The legacy answer has no place for a user name. */
        return fail(client, S7COMMPLUS_ERR_ARGUMENT,
                    "the PLC firmware supports only the legacy legitimation, which has no user name");
    }
    if (mode == S7COMMPLUS_LEGITIMATION_NEW && !client->has_oms_secret) {
        if (s7cp_tls_oms_secret(client->tls, client->oms_secret) != S7COMMPLUS_OK) {
            return fail(client, S7COMMPLUS_ERR_TLS, "the TLS session gives no OMS exporter secret");
        }
        client->has_oms_secret = 1;
    }

    s7cp_buf payload, reply, value;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&reply);
    s7cp_buf_init(&value);
    uint8_t *response = NULL;
    size_t response_size = 0;
    uint8_t legacy[20];
    s7cp_encode_get_var_substreamed(&payload, client->session_id, S7CP_ID_SERVER_SESSION_REQUEST);
    s7commplus_status status = request(client, S7CP_FN_GET_VAR_SUBSTREAMED, &payload, 4, &reply);
    if (status != S7COMMPLUS_OK) goto done;
    const uint8_t *challenge;
    size_t challenge_size;
    uint64_t return_value = 0;
    status = s7commplus_decode_legitimation_challenge(reply.data, reply.size, &challenge, &challenge_size,
                                                      &return_value);
    if (status == S7COMMPLUS_ERR_PLC) {
        client->last_return_value = return_value;
        status = fail(client, S7COMMPLUS_ERR_PLC, "the PLC gave no legitimation challenge (return value 0x%016llx)",
                      (unsigned long long)return_value);
        goto done;
    }
    if (status != S7COMMPLUS_OK || client->last_reply_function != S7CP_FN_GET_VAR_SUBSTREAMED) {
        status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed legitimation challenge reply");
        goto done;
    }
    uint32_t address;
    if (mode == S7COMMPLUS_LEGITIMATION_LEGACY) {
        if (s7commplus_legacy_legitimation_response(password, challenge, challenge_size, legacy) != S7COMMPLUS_OK) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "unexpected legacy challenge length %zu", challenge_size);
            goto done;
        }
        s7cp_buf_u8(&value, 0x10);
        s7cp_buf_u8(&value, S7COMMPLUS_DT_USINT);
        s7cp_buf_vlq_u32(&value, sizeof legacy);
        s7cp_buf_append(&value, legacy, sizeof legacy);
        address = S7CP_ID_SERVER_SESSION_RESPONSE;
    } else {
        if (challenge_size < 16) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "unexpected new-mode challenge length %zu", challenge_size);
            goto done;
        }
        response_size = s7commplus_new_legitimation_response(password, user, challenge, challenge_size,
                                                             client->oms_secret, NULL, 0);
        response = response_size ? malloc(response_size) : NULL;
        if (response == NULL) {
            status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
            goto done;
        }
        s7commplus_new_legitimation_response(password, user, challenge, challenge_size, client->oms_secret, response,
                                             response_size);
        s7cp_buf_u8(&value, 0x00);
        s7cp_buf_u8(&value, S7COMMPLUS_DT_BLOB);
        s7cp_buf_u8(&value, 0x00);
        s7cp_buf_vlq_u32(&value, (uint32_t)response_size);
        s7cp_buf_append(&value, response, response_size);
        address = S7CP_ID_LEGITIMATE;
    }
    if (value.failed) {
        status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
        goto done;
    }
    s7cp_buf_clear(&payload);
    s7cp_encode_set_variable(&payload, client->session_id, address, value.data, value.size);
    status = request(client, S7CP_FN_SET_VARIABLE, &payload, 4, &reply);
    if (status != S7COMMPLUS_OK) goto done;
    if (mode == S7COMMPLUS_LEGITIMATION_NEW) {
        /* The PLC rolls the key with every attempt; follow it so that another attempt on
         * this session encrypts with the same key. */
        uint8_t rolled[32];
        s7cp_sha256(client->oms_secret, sizeof client->oms_secret, rolled);
        memcpy(client->oms_secret, rolled, sizeof rolled);
        s7cp_wipe(rolled, sizeof rolled);
    }
    status = check_legitimation_reply(client, &reply);
    if (status != S7COMMPLUS_OK) goto done;
    /* The protection level read afterwards is what verifies the outcome. */
    status = read_protection_level(client);
    if (status != S7COMMPLUS_OK) goto done;
    if (!client->has_protection_level) {
        status = fail(client, S7COMMPLUS_ERR_PROTOCOL,
                      "the legitimation outcome is unverifiable: the PLC stopped reporting its protection level");
    } else if (client->protection_level >= level_before) {
        status = fail(client, S7COMMPLUS_ERR_AUTH, "the PLC refused the password: protection level stays %u",
                      (unsigned)client->protection_level);
    }
done:
    s7cp_wipe(legacy, sizeof legacy);
    if (response != NULL) {
        s7cp_wipe(response, response_size);
        free(response);
    }
    if (value.data != NULL) s7cp_wipe(value.data, value.size);
    if (payload.data != NULL) s7cp_wipe(payload.data, payload.size);
    s7cp_buf_free(&payload);
    s7cp_buf_free(&reply);
    s7cp_buf_free(&value);
    return status;
}

s7commplus_status s7commplus_client_connect(s7commplus_client *client, const s7commplus_connect_options *options) {
    if (options == NULL || options->host == NULL || options->host[0] == '\0') return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no host given");
    s7commplus_client_disconnect(client);
    client->error[0] = '\0';
    client->last_return_value = 0;
    client->timeout_ms = options->timeout_ms > 0 ? options->timeout_ms : 5000;
    client->request_timeout_ms = options->request_timeout_ms > 0 ? options->request_timeout_ms : client->timeout_ms;
    client->deadline_ms = s7cp_now_ms() + client->timeout_ms;
    s7commplus_status status = connect_session(client, options);
    client->deadline_ms = 0;
    if (status == S7COMMPLUS_OK) status = read_protection_level(client);
    if (status == S7COMMPLUS_OK && options->password != NULL && client->tls_active) {
        status = s7commplus_client_authenticate(client, options->password, options->username);
    }
    if (status != S7COMMPLUS_OK) {
        char error[sizeof client->error];
        memcpy(error, client->error, sizeof error);
        abandon(client);
        memcpy(client->error, error, sizeof error);
        if (client->error[0] == '\0') failed(client, status, "connect");
        return status;
    }
    return S7COMMPLUS_OK;
}

void s7commplus_client_disconnect(s7commplus_client *client) {
    if (client->session_ready && client->transport.connected) {
        s7cp_buf data, frame;
        s7cp_buf_init(&data);
        s7cp_buf_init(&frame);
        s7cp_encode_delete_session(&data, client->session_id, client->sequence++);
        s7cp_encode_frame(&frame, client->protocol_version, data.data, data.size);
        int64_t saved = client->request_timeout_ms;
        client->request_timeout_ms = saved < 1000 ? (int)saved : 1000;
        if (send_frame(client, &frame) == S7COMMPLUS_OK) {
            /* Best effort: one frame of the reply. */
            s7cp_buf ignored;
            s7cp_buf_init(&ignored);
            if (client->tls_active) {
                s7cp_tls_read(client->tls, &client->transport, &ignored, receive_deadline(client));
            } else {
                s7cp_transport_recv(&client->transport, &ignored, receive_deadline(client));
            }
            s7cp_buf_free(&ignored);
        }
        client->request_timeout_ms = (int)saved;
        s7cp_buf_free(&data);
        s7cp_buf_free(&frame);
    }
    abandon(client);
}

/* --- Reads and writes --- */

static size_t request_overhead(const s7commplus_client *client) {
    /* Frame header and trailer, the 14-byte request header and the IntegrityId. */
    return 4 + 14 + (client->with_integrity_id ? 5 : 0) + 4;
}

/* How many of `count` items, from `first`, the next request takes, by the batch limits:
 * `encoded_size` gives the payload of a request for items [first, first + n). */
typedef size_t (*payload_size_fn)(void *context, size_t first, size_t count);

static size_t next_chunk(const s7commplus_client *client, size_t first, size_t count, payload_size_fn size_of,
                         void *context) {
    size_t limit = count - first;
    if (client->max_items > 0 && limit > client->max_items) limit = client->max_items;
    if (client->max_request_bytes == 0) return limit;
    size_t taken = 1;
    while (taken < limit && size_of(context, first, taken + 1) + request_overhead(client) <= client->max_request_bytes) {
        taken++;
    }
    return taken;
}

static void db_address(s7cp_address *address, uint16_t db, uint32_t start, size_t size) {
    address->area = S7CP_ID_DB_ACCESS_AREA_BASE + db;
    address->sub_area = S7CP_ID_DB_VALUE_ACTUAL;
    address->lids[0] = S7CP_ID_LID_CLASSIC_BLOB;
    address->lids[1] = start;
    address->lids[2] = (uint32_t)size;
    address->lid_count = 3;
    address->symbol_crc = 0;
}

static s7commplus_status read_addresses(s7commplus_client *client, const s7cp_address *addresses, size_t count,
                                        s7cp_read_result *results) {
    s7cp_buf payload, reply;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&reply);
    s7cp_encode_read_request(&payload, addresses, count, client->protocol_version);
    s7commplus_status status = request(client, S7CP_FN_GET_MULTI_VARIABLES, &payload, 4, &reply);
    if (status == S7COMMPLUS_OK) {
        uint64_t return_value = 0;
        status = s7cp_parse_read_reply(reply.data, reply.size, count, results, &return_value);
        client->last_return_value = return_value;
        if (status == S7COMMPLUS_ERR_PROTOCOL || status == S7COMMPLUS_ERR_TRUNCATED || status == S7COMMPLUS_ERR_TOO_LONG ||
            status == S7COMMPLUS_ERR_RANGE || status == S7COMMPLUS_ERR_MALFORMED || status == S7COMMPLUS_ERR_UNSUPPORTED) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed GetMultiVariables reply");
        }
    }
    s7cp_buf_free(&payload);
    s7cp_buf_free(&reply);
    return status;
}

static size_t read_payload_size(void *context, size_t first, size_t count) {
    const s7cp_address *addresses = context;
    s7cp_buf payload;
    s7cp_buf_init(&payload);
    s7cp_encode_read_request(&payload, addresses + first, count, S7CP_V2);
    size_t size = payload.size;
    s7cp_buf_free(&payload);
    return size;
}

s7commplus_status s7commplus_db_read_multi(s7commplus_client *client, s7commplus_db_item *items, size_t count) {
    if (count == 0) return S7COMMPLUS_OK;
    if (items == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no items");
    s7cp_address *addresses = calloc(count, sizeof *addresses);
    s7cp_read_result *results = calloc(count, sizeof *results);
    s7commplus_status status = S7COMMPLUS_OK, overall = S7COMMPLUS_OK;
    if (addresses == NULL || results == NULL) {
        free(addresses);
        free(results);
        return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    for (size_t index = 0; index < count; index++) {
        db_address(&addresses[index], items[index].db, items[index].start, items[index].size);
        s7cp_buf_init(&results[index].value);
    }
    size_t first = 0;
    while (first < count && status == S7COMMPLUS_OK) {
        size_t chunk = next_chunk(client, first, count, read_payload_size, addresses);
        status = read_addresses(client, addresses + first, chunk, results + first);
        if (status == S7COMMPLUS_ERR_PLC) {
            overall = S7COMMPLUS_ERR_PLC;
            status = S7COMMPLUS_OK;
        }
        first += chunk;
    }
    for (size_t index = 0; index < count && status == S7COMMPLUS_OK; index++) {
        s7commplus_db_item *item = &items[index];
        item->error = results[index].error;
        item->length = 0;
        if (results[index].has_value) {
            size_t length = results[index].value.size;
            item->length = length;
            memcpy(item->data, results[index].value.data, length < item->size ? length : item->size);
        }
    }
    for (size_t index = 0; index < count; index++) s7cp_buf_free(&results[index].value);
    free(addresses);
    free(results);
    if (status != S7COMMPLUS_OK) return status;
    if (overall != S7COMMPLUS_OK) return fail(client, overall, "the PLC refused one or more items");
    return S7COMMPLUS_OK;
}

typedef struct write_batch {
    const s7cp_address *addresses;
    const uint8_t *const *values;
    const size_t *sizes;
} write_batch;

static size_t write_payload_size(void *context, size_t first, size_t count) {
    const write_batch *batch = context;
    s7cp_buf payload;
    s7cp_buf_init(&payload);
    s7cp_encode_write_request(&payload, batch->addresses + first, batch->values + first, batch->sizes + first, count,
                              S7CP_V2);
    size_t size = payload.size;
    s7cp_buf_free(&payload);
    return size;
}

static s7commplus_status write_addresses(s7commplus_client *client, const s7cp_address *addresses,
                                         const uint8_t *const *values, const size_t *sizes, size_t count, uint64_t *errors) {
    s7cp_buf payload, reply;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&reply);
    s7cp_encode_write_request(&payload, addresses, values, sizes, count, client->protocol_version);
    s7commplus_status status = request(client, S7CP_FN_SET_MULTI_VARIABLES, &payload, 4, &reply);
    if (status == S7COMMPLUS_OK) {
        uint64_t return_value = 0;
        status = s7cp_parse_write_reply(reply.data, reply.size, count, errors, &return_value);
        client->last_return_value = return_value;
        if (status != S7COMMPLUS_OK && status != S7COMMPLUS_ERR_PLC) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed SetMultiVariables reply");
        }
    }
    s7cp_buf_free(&payload);
    s7cp_buf_free(&reply);
    return status;
}

/* Write encoded values to addresses, split by the batch limits. */
static s7commplus_status write_batch_run(s7commplus_client *client, const write_batch *batch, size_t count,
                                         uint64_t *errors) {
    s7commplus_status status = S7COMMPLUS_OK, overall = S7COMMPLUS_OK;
    size_t first = 0;
    while (first < count && status == S7COMMPLUS_OK) {
        size_t chunk = next_chunk(client, first, count, write_payload_size, (void *)batch);
        status = write_addresses(client, batch->addresses + first, batch->values + first, batch->sizes + first, chunk,
                                 errors + first);
        if (status == S7COMMPLUS_ERR_PLC) {
            overall = S7COMMPLUS_ERR_PLC;
            status = S7COMMPLUS_OK;
        }
        first += chunk;
    }
    if (status != S7COMMPLUS_OK) return status;
    if (overall != S7COMMPLUS_OK) return fail(client, overall, "the PLC refused one or more items");
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_db_write_multi(s7commplus_client *client, s7commplus_db_item *items, size_t count) {
    if (count == 0) return S7COMMPLUS_OK;
    if (items == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no items");
    s7cp_address *addresses = calloc(count, sizeof *addresses);
    s7cp_buf *encoded = calloc(count, sizeof *encoded);
    const uint8_t **values = calloc(count, sizeof *values);
    size_t *sizes = calloc(count, sizeof *sizes);
    uint64_t *errors = calloc(count, sizeof *errors);
    s7commplus_status status = S7COMMPLUS_OK;
    if (addresses == NULL || encoded == NULL || values == NULL || sizes == NULL || errors == NULL) {
        status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    for (size_t index = 0; index < count && status == S7COMMPLUS_OK; index++) {
        db_address(&addresses[index], items[index].db, items[index].start, items[index].size);
        s7cp_buf_init(&encoded[index]);
        s7cp_encode_blob_pvalue(&encoded[index], items[index].data, items[index].size);
        if (encoded[index].failed) status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
        values[index] = encoded[index].data;
        sizes[index] = encoded[index].size;
    }
    if (status == S7COMMPLUS_OK) {
        write_batch batch = {addresses, values, sizes};
        status = write_batch_run(client, &batch, count, errors);
        if (status == S7COMMPLUS_OK || status == S7COMMPLUS_ERR_PLC) {
            for (size_t index = 0; index < count; index++) items[index].error = errors[index];
        }
    }
    if (encoded != NULL) {
        for (size_t index = 0; index < count; index++) s7cp_buf_free(&encoded[index]);
    }
    free(addresses);
    free(encoded);
    free(values);
    free(sizes);
    free(errors);
    return status;
}

s7commplus_status s7commplus_db_read(s7commplus_client *client, uint16_t db, uint32_t start, uint8_t *out, size_t size) {
    s7commplus_db_item item = {db, start, out, size, 0, 0};
    s7commplus_status status = s7commplus_db_read_multi(client, &item, 1);
    if (status == S7COMMPLUS_ERR_PLC) {
        client->last_return_value = item.error;
        return fail(client, status, "the PLC refused the read of DB%u (error 0x%016llx)", db, (unsigned long long)item.error);
    }
    if (status == S7COMMPLUS_OK && item.length != size) {
        return fail(client, S7COMMPLUS_ERR_PROTOCOL, "the PLC returned %zu bytes for a read of %zu", item.length, size);
    }
    return status;
}

s7commplus_status s7commplus_db_write(s7commplus_client *client, uint16_t db, uint32_t start, const uint8_t *data,
                                      size_t size) {
    s7commplus_db_item item = {db, start, (uint8_t *)data, size, 0, 0};
    s7commplus_status status = s7commplus_db_write_multi(client, &item, 1);
    if (status == S7COMMPLUS_ERR_PLC) {
        client->last_return_value = item.error;
        return fail(client, status, "the PLC refused the write to DB%u (error 0x%016llx)", db, (unsigned long long)item.error);
    }
    return status;
}

static s7commplus_status read_one(s7commplus_client *client, const s7cp_address *address, s7cp_buf *value) {
    s7cp_read_result result;
    s7cp_buf_init(&result.value);
    s7commplus_status status = read_addresses(client, address, 1, &result);
    if (status == S7COMMPLUS_OK) {
        s7cp_buf tmp = *value;
        *value = result.value;
        result.value = tmp;
    } else if (status == S7COMMPLUS_ERR_PLC) {
        client->last_return_value = result.error;
        fail(client, status, "the PLC refused the read (error 0x%016llx)", (unsigned long long)result.error);
    }
    s7cp_buf_free(&result.value);
    return status;
}

static s7commplus_status write_one(s7commplus_client *client, const s7cp_address *address, const uint8_t *pvalue,
                                   size_t size) {
    uint64_t error = 0;
    write_batch batch = {address, &pvalue, &size};
    s7commplus_status status = write_batch_run(client, &batch, 1, &error);
    if (status == S7COMMPLUS_ERR_PLC) {
        client->last_return_value = error;
        fail(client, status, "the PLC refused the write (error 0x%016llx)", (unsigned long long)error);
    }
    return status;
}

static void area_address(s7cp_address *address, uint32_t area, uint32_t start, size_t size) {
    address->area = area;
    address->sub_area = S7CP_ID_CONTROLLER_AREA_VALUE_ACTUAL;
    address->lids[0] = S7CP_ID_LID_CLASSIC_BLOB;
    address->lids[1] = start;
    address->lids[2] = (uint32_t)size;
    address->lid_count = 3;
    address->symbol_crc = 0;
}

s7commplus_status s7commplus_area_read(s7commplus_client *client, uint32_t area, uint32_t start, uint8_t *out,
                                       size_t size) {
    s7cp_address address;
    s7cp_buf value;
    area_address(&address, area, start, size);
    s7cp_buf_init(&value);
    s7commplus_status status = read_one(client, &address, &value);
    if (status == S7COMMPLUS_OK && value.size != size) {
        status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "the PLC returned %zu bytes for a read of %zu", value.size, size);
    }
    if (status == S7COMMPLUS_OK && size > 0) memcpy(out, value.data, size);
    s7cp_buf_free(&value);
    return status;
}

s7commplus_status s7commplus_area_write(s7commplus_client *client, uint32_t area, uint32_t start, const uint8_t *data,
                                        size_t size) {
    s7cp_address address;
    s7cp_buf value;
    area_address(&address, area, start, size);
    s7cp_buf_init(&value);
    s7cp_encode_blob_pvalue(&value, data, size);
    s7commplus_status status = value.failed ? fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory")
                                            : write_one(client, &address, value.data, value.size);
    s7cp_buf_free(&value);
    return status;
}

static s7commplus_status symbol_address(s7commplus_client *client, const s7commplus_symbol_address *symbol,
                                        s7cp_address *address) {
    if (symbol == NULL || symbol->lid_count > 16 || (symbol->lid_count > 0 && symbol->lids == NULL)) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "a symbolic address takes 0 to 16 LIDs");
    }
    address->area = symbol->access_area;
    address->sub_area = symbol->access_area >= S7CP_ID_DB_ACCESS_AREA_BASE ? S7CP_ID_DB_VALUE_ACTUAL
                                                                           : S7CP_ID_CONTROLLER_AREA_VALUE_ACTUAL;
    if (symbol->lid_count > 0) memcpy(address->lids, symbol->lids, symbol->lid_count * sizeof *symbol->lids);
    address->lid_count = symbol->lid_count;
    address->symbol_crc = symbol->symbol_crc;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_read_symbolic(s7commplus_client *client, const s7commplus_symbol_address *symbol,
                                           uint8_t **value, size_t *size) {
    s7cp_address address;
    S7CP_TRY(symbol_address(client, symbol, &address));
    s7cp_buf result;
    s7cp_buf_init(&result);
    s7commplus_status status = read_one(client, &address, &result);
    if (status == S7COMMPLUS_OK) {
        *size = result.size;
        *value = result.data != NULL ? result.data : malloc(1);
        if (*value == NULL) return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
        return S7COMMPLUS_OK;
    }
    s7cp_buf_free(&result);
    return status;
}

s7commplus_status s7commplus_write_symbolic(s7commplus_client *client, const s7commplus_symbol_address *symbol,
                                            const uint8_t *pvalue, size_t pvalue_size) {
    s7cp_address address;
    S7CP_TRY(symbol_address(client, symbol, &address));
    if (pvalue == NULL || pvalue_size < 2) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no PValue to write");
    return write_one(client, &address, pvalue, pvalue_size);
}

s7commplus_status s7commplus_explore(s7commplus_client *client, uint32_t explore_id, const uint32_t *attributes,
                                     size_t attribute_count, uint8_t **reply, size_t *reply_size) {
    if (attribute_count > 0 && attributes == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no attributes");
    s7cp_buf payload, answer;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&answer);
    s7cp_encode_explore_request(&payload, explore_id ? explore_id : S7CP_ID_PLC_PROGRAM_RID, attributes,
                                attribute_count);
    s7commplus_status status = request(client, S7CP_FN_EXPLORE, &payload, 5, &answer);
    s7cp_buf_free(&payload);
    if (status == S7COMMPLUS_OK) {
        uint64_t return_value;
        size_t consumed;
        if (s7commplus_vlq_decode_u64(answer.data, answer.size, &return_value, &consumed) != S7COMMPLUS_OK) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed EXPLORE reply");
        } else if (return_value != 0) {
            client->last_return_value = return_value;
            status = fail(client, S7COMMPLUS_ERR_PLC, "the PLC refused the EXPLORE of 0x%08x (return value 0x%016llx)",
                          explore_id, (unsigned long long)return_value);
        }
    }
    if (status != S7COMMPLUS_OK) {
        s7cp_buf_free(&answer);
        return status;
    }
    *reply = answer.data;
    *reply_size = answer.size;
    return S7COMMPLUS_OK;
}

/* --- The program and its tags --- */

#define ID_DB_CLASS 2574u
#define ID_BLOCK_BLOCK_NUMBER 2521u
#define ID_OMS_TYPE_INFO_CONTAINER 537u

int s7commplus_program_object_is_datablock(const s7commplus_program_object *object) {
    return object->class_id == ID_DB_CLASS && (object->rid >> 16) == 0x8a0eu;
}

uint32_t s7commplus_program_object_number(const s7commplus_program_object *object) {
    if (object->has_block_number) return object->block_number;
    return s7commplus_program_object_is_datablock(object) ? (object->rid & 0xffffu) : 0;
}

s7commplus_status s7commplus_program_objects(s7commplus_client *client, s7commplus_program_object **objects,
                                             size_t *count) {
    static const uint32_t attributes[2] = {S7CP_ID_OBJECT_VARIABLE_TYPE_NAME, ID_BLOCK_BLOCK_NUMBER};
    uint8_t *reply;
    size_t reply_size;
    S7CP_TRY(s7commplus_explore(client, S7CP_ID_PLC_PROGRAM_RID, attributes, 2, &reply, &reply_size));
    s7commplus_status status = s7cp_parse_program_objects(reply, reply_size, objects, count);
    free(reply);
    if (status != S7COMMPLUS_OK) return failed(client, status, "reading the program objects");
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_list_datablocks(s7commplus_client *client, s7commplus_program_object **blocks,
                                             size_t *count) {
    s7commplus_program_object *objects;
    size_t total;
    S7CP_TRY(s7commplus_program_objects(client, &objects, &total));
    size_t kept = 0;
    for (size_t i = 0; i < total; i++) {
        if (s7commplus_program_object_is_datablock(&objects[i])) {
            objects[kept++] = objects[i];
        } else {
            free(objects[i].name);
        }
    }
    *blocks = objects;
    *count = kept;
    return S7COMMPLUS_OK;
}

/* The type-info RID of a data block: the first 4 bytes of its LID 1, 0 when it has none. */
static s7commplus_status type_info_rid(s7commplus_client *client, uint32_t rid, uint32_t *out) {
    static const uint32_t lid = 1;
    s7commplus_symbol_address address = {rid, &lid, 1, 0};
    uint8_t *value = NULL;
    size_t size = 0;
    *out = 0;
    s7commplus_status status = s7commplus_read_symbolic(client, &address, &value, &size);
    if (status == S7COMMPLUS_OK) {
        if (size >= 4) *out = s7cp_get_u32(value);
        free(value);
        return S7COMMPLUS_OK;
    }
    /* An item the PLC refuses, such as a DB only in load memory, is skipped. */
    return status == S7COMMPLUS_ERR_PLC ? S7COMMPLUS_OK : status;
}

s7commplus_status s7commplus_browse(s7commplus_client *client, s7commplus_variable **variables, size_t *count) {
    static const struct {
        const char *name;
        uint32_t access_rid, type_info_rid;
    } areas[] = {
        {"IArea", 0x50, 0x90010000u}, {"QArea", 0x51, 0x90020000u},      {"MArea", 0x52, 0x90030000u},
        {"S7Timers", 0x54, 0x90050000u}, {"S7Counters", 0x53, 0x90060000u},
    };
    *variables = NULL;
    *count = 0;
    s7commplus_program_object *blocks;
    size_t block_count;
    S7CP_TRY(s7commplus_list_datablocks(client, &blocks, &block_count));
    size_t area_count = sizeof areas / sizeof areas[0];
    s7commplus_type_root *roots = malloc((block_count + area_count) * sizeof *roots);
    if (roots == NULL) {
        s7commplus_program_objects_free(blocks, block_count);
        return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    size_t root_count = 0;
    s7commplus_status status = S7COMMPLUS_OK;
    for (size_t i = 0; i < block_count && status == S7COMMPLUS_OK; i++) {
        if (s7commplus_program_object_number(&blocks[i]) == 0 || blocks[i].rid == 0) continue;
        uint32_t rid;
        status = type_info_rid(client, blocks[i].rid, &rid);
        if (status != S7COMMPLUS_OK || rid == 0) continue;
        roots[root_count].name = blocks[i].name;
        roots[root_count].access_rid = blocks[i].rid;
        roots[root_count].type_info_rid = rid;
        root_count++;
    }
    for (size_t i = 0; i < area_count; i++) {
        roots[root_count].name = areas[i].name;
        roots[root_count].access_rid = areas[i].access_rid;
        roots[root_count].type_info_rid = areas[i].type_info_rid;
        root_count++;
    }
    uint8_t *reply = NULL;
    size_t reply_size = 0;
    if (status == S7COMMPLUS_OK) {
        status = s7commplus_explore(client, ID_OMS_TYPE_INFO_CONTAINER, NULL, 0, &reply, &reply_size);
    }
    if (status == S7COMMPLUS_OK) {
        status = s7commplus_build_variables(reply, reply_size, roots, root_count, variables, count);
        if (status != S7COMMPLUS_OK) failed(client, status, "reading the type information");
    }
    free(reply);
    free(roots);
    s7commplus_program_objects_free(blocks, block_count);
    return status;
}
