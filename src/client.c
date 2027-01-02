#include "s7commplus/client.h"
#include "s7commplus/comments.h"
#include "s7commplus/blob.h"
#include "s7commplus/block.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "block_internal.h"
#include "buffer.h"
#include "client_internal.h"
#include "crypto.h"
#include "device.h"
#include "s7commplus/program.h"
#include "s7commplus/values.h"
#include "keyed.h"
#include "s7commplus/legitimation.h"
#include "codec.h"
#include "tree.h"
#include "notification_internal.h"
#include "session_key.h"
#include "tls.h"
#include "transport.h"
#include "typeinfo_internal.h"

#define LOCAL_TSAP 0x0600u
#define MAX_REASSEMBLED_BYTES (16u * 1024u * 1024u)
#define MAX_FRAGMENTS 4096u
#define MAX_SYSTEM_EVENTS 16u
#define MAX_STALE_REPLIES 16u
#define MAX_PARALLEL 64u
#define MAX_QUEUED_FRAMES 1024u
#define DEFAULT_SESSION_KEY_RENEWAL_MS (25 * 60 * 1000)
#define MAX_BLOB_DRAWS 8
#define AUTO_RECONNECT_MIN_INTERVAL_MS 1000

/* Frames (from the opcode) kept for later. */
typedef struct frame_queue {
    s7cp_buf *frames;
    size_t count;
    size_t capacity;
    size_t overflows;
} frame_queue;

/* A data block's identity in the block list, for detecting a program change. */
typedef struct block_key {
    char *name;
    uint32_t number;
    uint32_t rid;
} block_key;

/* What a data subscription was created with, to create it again after a reconnect. */
typedef struct subscription_spec {
    uint32_t id;
    s7commplus_subscription_item *items;
    size_t count;
    uint32_t *lids; /* every item's LIDs; items[i].lids point into it */
    s7commplus_subscription_options options;
    s7commplus_subscription_callback_entry *callbacks; /* kept for the subscription created again */
    size_t callback_count;
} subscription_spec;

typedef struct data_subscription {
    uint32_t id;
    subscription_spec spec;
    uint8_t change_counter;
    int credit_limit;
    unsigned credit_step;
    int next_credit_limit;
    size_t queue_size;
    s7commplus_notification **queue;
    size_t queued;
    size_t dropped;
    uint64_t missed;
    int has_last_sequence;
    uint32_t last_sequence;
} data_subscription;

struct s7commplus_client {
    /* The tag catalog: a browse, and its entries sorted by name. */
    s7commplus_variable *catalog;
    const s7commplus_variable **catalog_index;
    size_t catalog_count;
    /* What the catalog was browsed from, for refresh_caches_if_program_changed. */
    int has_catalog_layout;
    block_key *catalog_blocks; /* sorted */
    size_t catalog_block_count;
    s7cp_type_time *type_times;
    size_t type_time_count;
    uint32_t *unanswered_times; /* type-info RIDs whose filtered EXPLORE gives no time */
    size_t unanswered_count;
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
    int has_session_role;
    uint32_t session_role;   /* ServerSession.Role (299) */
    int has_session_roles;
    uint32_t session_roles;  /* ServerSession.Roles (305) */
    size_t max_items;
    size_t max_request_bytes;
    size_t max_parallel;
    uint64_t last_return_value;
    uint16_t last_reply_function;
    int has_protection_level;
    uint32_t protection_level;
    int has_oms_secret; /* the OMS secret as the new legitimation rolls it */
    uint8_t oms_secret[32];
    char error[256];
    /* Subscriptions of the session. */
    frame_queue notifications;       /* notifications met while waiting for a reply */
    frame_queue alarm_notifications; /* alarm notifications met while waiting for other ones */
    frame_queue watch_notifications; /* block watch reports met while waiting for other ones */
    s7cp_block_watch *watches;
    size_t watch_count;
    data_subscription *subscriptions;
    size_t subscription_count;
    uint8_t subscription_change_counter;
    uint32_t subscription_relation_id;
    uint32_t *alarm_ids;
    size_t alarm_count;
    uint32_t *retired_alarm_ids;
    size_t retired_alarm_count;
    /* The V1 SessionKey of the session, when it has one. */
    int session_key_active;
    uint8_t session_key[S7CP_SESSION_KEY_SIZE];
    int key_family;
    /* The key inside the SecurityKey blob signs the V3 frames, not the one derived from it: on an
     * S7-1200 that names no public key. A CPU 1215C (6ES7 215-1HG40-0XB0) on FW V4.0 resets the
     * connection on the derived key (gijzelaerr/s7commplus-python#335); the only CPU seen to do so. */
    int blob_key_signs;
    uint8_t public_key[S7CP_PUBLIC_KEY_MAX_SIZE];
    char key_fingerprint[20];
    int64_t session_key_since_ms;
    int64_t session_key_renewal_ms; /* 0: never */
    int renewing;
    int has_test_key2;
    uint8_t test_key2[24];
    int pre_legitimized;
    int probe_family;       /* the family a PLC named without a key id, else -1 */
    int awaiting_key_setup; /* the session setup with a SecurityKey is under way */
    int key_setup_sent;     /* this connect sent a SecurityKey (kept when the connection is lost) */
    s7cp_buf last_raw_reply; /* the last reply payload before its IntegrityId was removed */
    /* Reconnecting: the options of the last successful connect (strings owned). */
    int has_saved_options;
    s7commplus_connect_options saved_options;
    uint8_t saved_test_key2[24];
    int auto_reconnect;
    int retrying; /* an auto-reconnecting read is running */
    int has_last_auto_reconnect;
    int64_t last_auto_reconnect_ms;
    uint64_t generation;
    subscription_spec *lost; /* data subscriptions of an ended session, for resubscribe */
    size_t lost_count;
    int alarms_lost; /* an ended session had alarm subscriptions or block watches */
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
    client->max_parallel = 8;
    client->max_request_bytes = 900;
    client->timeout_ms = 5000;
    client->request_timeout_ms = 5000;
    client->subscription_change_counter = 1;
    client->subscription_relation_id = 0x7FFFC001u;
    client->probe_family = -1;
    s7cp_buf_init(&client->last_raw_reply);
    return client;
}

static void frame_queue_clear(frame_queue *queue) {
    for (size_t index = 0; index < queue->count; index++) s7cp_buf_free(&queue->frames[index]);
    free(queue->frames);
    memset(queue, 0, sizeof *queue);
}

/* Keep a copy of a frame, dropping the oldest when the queue is full. */
static s7commplus_status frame_queue_push(frame_queue *queue, const uint8_t *data, size_t size) {
    if (queue->count == MAX_QUEUED_FRAMES) {
        s7cp_buf_free(&queue->frames[0]);
        memmove(queue->frames, queue->frames + 1, (queue->count - 1) * sizeof *queue->frames);
        queue->count--;
        queue->overflows++;
    }
    if (queue->count == queue->capacity) {
        size_t capacity = queue->capacity ? queue->capacity * 2 : 16;
        s7cp_buf *grown = realloc(queue->frames, capacity * sizeof *grown);
        if (grown == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
        queue->frames = grown;
        queue->capacity = capacity;
    }
    s7cp_buf *frame = &queue->frames[queue->count];
    s7cp_buf_init(frame);
    s7cp_buf_append(frame, data, size);
    if (frame->failed) {
        s7cp_buf_free(frame);
        return S7COMMPLUS_ERR_NO_MEMORY;
    }
    queue->count++;
    return S7COMMPLUS_OK;
}

/* Take the oldest frame; 0 when the queue is empty. */
static int frame_queue_pop(frame_queue *queue, s7cp_buf *frame) {
    if (queue->count == 0) return 0;
    *frame = queue->frames[0];
    memmove(queue->frames, queue->frames + 1, (queue->count - 1) * sizeof *queue->frames);
    queue->count--;
    return 1;
}

static void spec_free(subscription_spec *spec) {
    free(spec->items);
    free(spec->lids);
    free(spec->callbacks);
    memset(spec, 0, sizeof *spec);
}

static int spec_copy(subscription_spec *spec, const s7commplus_subscription_item *items, size_t count,
                     const s7commplus_subscription_options *options) {
    memset(spec, 0, sizeof *spec);
    size_t lid_total = 0;
    for (size_t index = 0; index < count; index++) lid_total += items[index].lid_count;
    spec->items = malloc(count * sizeof *spec->items);
    spec->lids = malloc((lid_total > 0 ? lid_total : 1) * sizeof *spec->lids);
    if (spec->items == NULL || spec->lids == NULL) {
        spec_free(spec);
        return 0;
    }
    size_t at = 0;
    for (size_t index = 0; index < count; index++) {
        spec->items[index] = items[index];
        memcpy(spec->lids + at, items[index].lids, items[index].lid_count * sizeof *spec->lids);
        spec->items[index].lids = spec->lids + at;
        at += items[index].lid_count;
    }
    spec->count = count;
    spec->options = *options;
    return 1;
}

static data_subscription *find_subscription(s7commplus_client *client, uint32_t id);

static void forget_lost(s7commplus_client *client) {
    for (size_t index = 0; index < client->lost_count; index++) spec_free(&client->lost[index]);
    free(client->lost);
    client->lost = NULL;
    client->lost_count = 0;
}

/* Remember a subscription of an ended session, taking its spec. Ids are per session: one still waiting
 * from an earlier session can have the same id, so the list is not keyed by it. */
static void keep_lost(s7commplus_client *client, subscription_spec *spec) {
    subscription_spec *grown = realloc(client->lost, (client->lost_count + 1) * sizeof *grown);
    if (grown == NULL) {
        spec_free(spec);
        return;
    }
    client->lost = grown;
    client->lost[client->lost_count++] = *spec;
    memset(spec, 0, sizeof *spec);
}

static void free_subscription(data_subscription *subscription) {
    for (size_t index = 0; index < subscription->queued; index++) s7commplus_notification_free(subscription->queue[index]);
    free(subscription->queue);
    spec_free(&subscription->spec);
}

static void clear_subscriptions(s7commplus_client *client) {
    frame_queue_clear(&client->notifications);
    frame_queue_clear(&client->alarm_notifications);
    frame_queue_clear(&client->watch_notifications);
    for (size_t index = 0; index < client->subscription_count; index++) {
        data_subscription *subscription = &client->subscriptions[index];
        if (subscription->spec.items != NULL) keep_lost(client, &subscription->spec);
        free_subscription(subscription);
    }
    if (client->alarm_count > 0 || client->watch_count > 0) client->alarms_lost = 1;
    free(client->watches);
    client->watches = NULL;
    client->watch_count = 0;
    free(client->subscriptions);
    client->subscriptions = NULL;
    client->subscription_count = 0;
    free(client->alarm_ids);
    client->alarm_ids = NULL;
    client->alarm_count = 0;
    free(client->retired_alarm_ids);
    client->retired_alarm_ids = NULL;
    client->retired_alarm_count = 0;
    client->subscription_change_counter = 1;
    client->subscription_relation_id = 0x7FFFC001u;
}

static void reset_session(s7commplus_client *client) {
    clear_subscriptions(client);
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
    client->has_session_role = 0;
    client->has_session_roles = 0;
    client->has_protection_level = 0;
    client->protection_level = 0;
    s7cp_wipe(client->oms_secret, sizeof client->oms_secret);
    client->has_oms_secret = 0;
    s7cp_wipe(client->session_key, sizeof client->session_key);
    client->session_key_active = 0;
    client->key_family = 0;
    client->blob_key_signs = 0;
    client->key_fingerprint[0] = '\0';
    client->renewing = 0;
    client->pre_legitimized = 0;
    client->awaiting_key_setup = 0;
    if (client->last_raw_reply.data != NULL) s7cp_wipe(client->last_raw_reply.data, client->last_raw_reply.size);
    s7cp_buf_clear(&client->last_raw_reply);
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
    s7commplus_invalidate_tag_catalog(client);
    s7cp_buf_free(&client->rx);
    s7cp_buf_free(&client->last_raw_reply);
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
s7commplus_status s7commplus_client_device_info(const s7commplus_client *client, s7commplus_device_info *info) {
    if (info == NULL) return S7COMMPLUS_ERR_ARGUMENT;
    memset(info, 0, sizeof *info);
    if (!s7commplus_client_connected(client)) return S7COMMPLUS_ERR_NOT_CONNECTED;
    return s7commplus_parse_device_string(client->device, info);
}

int s7commplus_client_session_oms_version(const s7commplus_client *client, uint32_t *system_oms, uint32_t *project_oms,
                                          int *has_project_oms) {
    if (!s7commplus_client_connected(client)) {
        *system_oms = *project_oms = 0;
        *has_project_oms = 0;
        return 0;
    }
    return s7commplus_session_oms_version(client->session_version, client->session_version_size, system_oms, project_oms,
                                          has_project_oms);
}

int s7commplus_client_server_session_role(const s7commplus_client *client, uint32_t *role) {
    *role = client->session_role;
    return s7commplus_client_connected(client) && client->has_session_role;
}

int s7commplus_client_server_session_roles(const s7commplus_client *client, uint32_t *roles) {
    *roles = client->session_roles;
    return s7commplus_client_connected(client) && client->has_session_roles;
}

int s7commplus_client_secured_session(const s7commplus_client *client) {
    uint32_t role;
    return s7commplus_client_server_session_role(client, &role) && (role & 0x20000000u) != 0;
}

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

void s7commplus_client_set_max_parallel(s7commplus_client *client, size_t requests) {
    client->max_parallel = requests < 1 ? 1 : requests > MAX_PARALLEL ? MAX_PARALLEL : requests;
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

/* Frame a request of this session: sealed with the SessionKey when it has one. */
static void encode_request_frame(const s7commplus_client *client, s7cp_buf *frame, const s7cp_buf *data) {
    if (client->session_key_active) s7cp_seal_v3(frame, client->session_key, data->data, data->size);
    else s7cp_encode_frame(frame, client->protocol_version, data->data, data->size);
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
static s7commplus_status receive_fragments(s7commplus_client *client, s7cp_buf *message, uint8_t *version,
                                           int64_t deadline) {
    unsigned system_events = 0, fragments = 0;
    int have_version = 0, after_event = 0;
    s7cp_fragment_verifier verifier;
    if (client->session_key_active) s7cp_fragment_verifier_init(&verifier, client->session_key, client->key_family);
    s7cp_buf_clear(message);
    for (;;) {
        S7CP_TRY(fill(client, 4, deadline));
        const uint8_t *header = client->rx.data;
        if (header[0] != S7CP_PROTOCOL_ID) {
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "expected an S7CommPlus frame header (0x72), got 0x%02x", header[0]);
        }
        uint8_t frame_version = header[1];
        size_t length = s7cp_get_u16(header + 2);
        if (frame_version == S7CP_SYSTEM_EVENT && length == 0 && after_event) {
            /* The SystemEvent's own trailer, which some PLCs send. */
            s7cp_buf_consume(&client->rx, 4);
            after_event = 0;
            continue;
        }
        after_event = frame_version == S7CP_SYSTEM_EVENT;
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
        if (client->session_key_active && frame_version != S7CP_V3) {
            return fail(client, S7COMMPLUS_ERR_INTEGRITY, "a SessionKey session received an unsealed V%u frame",
                        frame_version);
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
        if (client->session_key_active) {
            const uint8_t *opened;
            size_t opened_size;
            if (s7cp_fragment_verifier_open(&verifier, client->rx.data, length, &opened, &opened_size) != S7COMMPLUS_OK) {
                return fail(client, S7COMMPLUS_ERR_INTEGRITY, "a reply failed its SessionKey HMAC check");
            }
            s7cp_buf_append(message, opened, opened_size);
        } else {
            s7cp_buf_append(message, client->rx.data, length);
        }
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
    return S7COMMPLUS_OK;
}

static s7commplus_status receive_message(s7commplus_client *client, s7cp_buf *message, uint8_t *version,
                                         int64_t deadline) {
    S7CP_TRY(receive_fragments(client, message, version, deadline));
    if (*version == S7CP_V3 && !client->session_key_active) {
        /* Without a SessionKey nothing checks the integrity envelope; the data follows it. */
        size_t envelope;
        if (s7cp_v3_envelope_size(message->data, message->size, &envelope) != S7COMMPLUS_OK) {
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "truncated S7CommPlus V3 integrity envelope");
        }
        s7cp_buf_consume(message, envelope);
    }
    return S7COMMPLUS_OK;
}

/* Wait for the reply to (function, sequence): notifications and stale replies are skipped.
 * `reply` receives the reply's data from its opcode. */
static s7commplus_status receive_reply(s7commplus_client *client, uint16_t function, uint16_t sequence, s7cp_buf *reply) {
    unsigned stale = 0;
    int64_t deadline = receive_deadline(client);
    for (;;) {
        uint8_t version = 0;
        s7commplus_status status = receive_message(client, reply, &version, deadline);
        if (status != S7COMMPLUS_OK) {
            if (client->error[0] == '\0' || (status != S7COMMPLUS_ERR_PROTOCOL && status != S7COMMPLUS_ERR_INTEGRITY)) {
                failed(client, status, "receiving a reply");
            }
            abandon(client);
            return status;
        }
        client->last_frame_version = version;
        int sort = s7cp_sort_incoming(reply->data, reply->size, sequence);
        if (sort == S7CP_INCOMING_NOTIFICATION) {
            /* Kept for s7commplus_client_receive_notification. */
            if (frame_queue_push(&client->notifications, reply->data, reply->size) != S7COMMPLUS_OK) {
                abandon(client);
                return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
            }
            continue;
        }
        if (sort == S7CP_INCOMING_UNEXPECTED) {
            abandon(client);
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "unexpected opcode 0x%02x while waiting for a reply", reply->data[0]);
        }
        if (sort == S7CP_INCOMING_STALE) {
            if (++stale > MAX_STALE_REPLIES) {
                abandon(client);
                return fail(client, S7COMMPLUS_ERR_PROTOCOL, "too many stale replies");
            }
            continue;
        }
        if (reply->size < 10) {
            abandon(client);
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "reply too short (%zu bytes)", reply->size);
        }
        uint16_t got_function = s7cp_get_u16(reply->data + 3);
        uint16_t got_sequence = s7cp_get_u16(reply->data + 7);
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
static s7commplus_status renew_session_key(s7commplus_client *client);

/* Send a request and give its sequence number; `may_renew` is 0 while other replies are on their
 * way, which a SessionKey renewal would take for stale ones. */
static s7commplus_status send_request(s7commplus_client *client, uint16_t function, const s7cp_buf *payload,
                                      size_t integrity_tail, int may_renew, uint16_t *sent_sequence) {
    if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    if (payload->failed) return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    if (may_renew && client->session_key_active && !client->renewing && client->session_key_renewal_ms > 0 &&
        client->key_family != S7CP_KEY_FAMILY_PLCSIM &&
        s7cp_now_ms() - client->session_key_since_ms >= client->session_key_renewal_ms) {
        S7CP_TRY(renew_session_key(client));
    }
    uint16_t sequence = client->sequence++;
    s7cp_buf data, frame;
    s7cp_buf_init(&data);
    s7cp_buf_init(&frame);
    /* Transport flags 0x34 after the SessionKey setup, as TIA Portal sends them. */
    s7cp_encode_request_header(&data, function, sequence, client->session_id,
                               client->session_key_active ? 0x34 : s7cp_transport_flags(function));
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
        encode_request_frame(client, &frame, &data);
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
    *sent_sequence = sequence;
    return S7COMMPLUS_OK;
}

/* Receive the reply to the request with this sequence number. */
static s7commplus_status receive_payload(s7commplus_client *client, uint16_t function, uint16_t sequence,
                                         s7cp_buf *reply_payload) {
    s7cp_buf reply;
    s7cp_buf_init(&reply);
    client->error[0] = '\0';
    s7commplus_status status = receive_reply(client, function, sequence, &reply);
    if (status == S7COMMPLUS_OK) {
        const uint8_t *body = reply.data + 10;
        size_t body_size = reply.size - 10;
        if (client->session_key_active) {
            /* Keep the raw payload: the V1 legitimation reads its reply both ways. */
            s7cp_buf_clear(&client->last_raw_reply);
            s7cp_buf_append(&client->last_raw_reply, body, body_size);
            size_t id = s7cp_keyed_reply_id_size(client->key_family, function, body, body_size);
            body += id;
            body_size -= id;
        }
        s7cp_buf_clear(reply_payload);
        s7cp_buf_append(reply_payload, body, body_size);
        if (reply_payload->failed) status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    s7cp_buf_free(&reply);
    return status;
}

static s7commplus_status request(s7commplus_client *client, uint16_t function, const s7cp_buf *payload,
                                 size_t integrity_tail, s7cp_buf *reply_payload) {
    uint16_t sequence;
    S7CP_TRY(send_request(client, function, payload, integrity_tail, 1, &sequence));
    return receive_payload(client, function, sequence, reply_payload);
}

/* --- Connecting (the transport) --- */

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

/* --- The V1 SessionKey --- */

/* Whether a device string has an order number 6ES7 or 6AG1 that starts with `series` (two
 * digits), a digit and a dash. */
static int names_series(const char *device, const char *series) {
    static const char *const prefixes[2] = {"6ES7 ", "6AG1 "};
    for (int p = 0; p < 2; p++) {
        for (const char *at = strstr(device, prefixes[p]); at != NULL; at = strstr(at + 1, prefixes[p])) {
            if (strncmp(at + 5, series, 2) == 0 && at[7] >= '0' && at[7] <= '9' && at[8] == '-') return 1;
        }
    }
    return 0;
}

static int names_s7_1500(const char *device) { return names_series(device, "51"); }
static int names_s7_1200(const char *device) { return names_series(device, "21"); }

/* A random P-256 scalar in 1..order-1 (redrawn while out of range; P(out) < 2^-32). */
static int random_p256_scalar(uint8_t scalar[32]) {
    for (int attempt = 0; attempt < MAX_BLOB_DRAWS; attempt++) {
        if (s7cp_p256_valid_scalar(scalar)) return 1;
        if (s7cp_random(scalar, 32) != S7COMMPLUS_OK) return 0;
    }
    return s7cp_p256_valid_scalar(scalar);
}

/* The SecurityKey struct and session key for a challenge, with fresh random draws. */
static s7commplus_status build_security_key(s7commplus_client *client, const uint8_t *challenge,
                                            size_t challenge_size, s7cp_buf *security_key,
                                            uint8_t session_key[S7CP_SESSION_KEY_SIZE]) {
    uint8_t blob[S7CP_PLCSIM_BLOB_SIZE];
    size_t blob_size;
    s7commplus_status status = S7COMMPLUS_ERR_PROTOCOL;
    if (client->key_family == S7CP_KEY_FAMILY_PLCSIM) {
        /* The test key fixes key1 here: PLCSIM's session key derives from key1. */
        s7cp_plcsim_draws draws;
        blob_size = S7CP_PLCSIM_BLOB_SIZE;
        if (s7cp_random((uint8_t *)&draws, sizeof draws) != S7COMMPLUS_OK ||
            !random_p256_scalar(draws.scalar)) {
            s7cp_wipe(&draws, sizeof draws);
            return fail(client, S7COMMPLUS_ERR_IO, "the operating system gave no random bytes");
        }
        if (client->has_test_key2) memcpy(draws.key1, client->test_key2, sizeof draws.key1);
        status = s7cp_build_plcsim_blob(client->public_key, challenge, challenge_size, &draws, blob, session_key);
        s7cp_wipe(&draws, sizeof draws);
    } else {
        s7cp_blob_draws draws;
        blob_size = S7CP_SECURITY_KEY_BLOB_SIZE;
        for (int attempt = 0; attempt < MAX_BLOB_DRAWS && status == S7COMMPLUS_ERR_PROTOCOL; attempt++) {
            if (s7cp_random((uint8_t *)&draws, sizeof draws) != S7COMMPLUS_OK) {
                s7cp_wipe(&draws, sizeof draws);
                return fail(client, S7COMMPLUS_ERR_IO, "the operating system gave no random bytes");
            }
            if (client->has_test_key2) memcpy(draws.key2, client->test_key2, sizeof draws.key2);
            status = s7cp_build_security_key_blob(client->key_family, client->public_key, challenge, challenge_size,
                                                  &draws, blob, session_key);
        }
        if (status == S7COMMPLUS_OK && client->blob_key_signs) memcpy(session_key, draws.key2, S7CP_SESSION_KEY_SIZE);
        s7cp_wipe(&draws, sizeof draws);
    }
    if (status != S7COMMPLUS_OK) return fail(client, S7COMMPLUS_ERR_PROTOCOL, "cannot build the SessionKey blob");
    s7cp_buf_clear(security_key);
    s7cp_encode_security_key(security_key, client->key_family, client->public_key, session_key, blob, blob_size);
    s7cp_wipe(blob, sizeof blob);
    return security_key->failed ? fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory") : S7COMMPLUS_OK;
}

/* Choose the public key: the one the PLC names, else the configured one (which must be of
 * the family the PLC names, if it names one). A PLC that names only its family without a
 * configured key sets probe_family, so that connect tries the family's bundled keys. */
static s7commplus_status choose_public_key(s7commplus_client *client, const char *advertised, const char *configured) {
    const char *fingerprint;
    int family;
    char canonical[20];
    if (advertised[0] != '\0' && strlen(advertised) == 19) {
        fingerprint = advertised;
    } else if (advertised[0] != '\0' && configured != NULL) {
        int wanted = (int)strtol(advertised, NULL, 16);
        if (!s7cp_parse_key_fingerprint(configured, &family, canonical) || family != wanted) {
            return fail(client, S7COMMPLUS_ERR_ARGUMENT,
                        "the SessionKey fingerprint %s does not belong to the PLC's key family %s", configured,
                        advertised);
        }
        fingerprint = configured;
    } else if (configured != NULL) {
        fingerprint = configured;
    } else if (advertised[0] != '\0') {
        client->probe_family = (int)strtol(advertised, NULL, 16);
        return fail(client, S7COMMPLUS_ERR_ARGUMENT,
                    "the PLC names only its key family %s; pass one of its public keys as the SessionKey fingerprint",
                    advertised);
    } else {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT,
                    "the PLC asks for a V1 SessionKey handshake but names no public key; pass one as the SessionKey "
                    "fingerprint");
    }
    if (!s7cp_parse_key_fingerprint(fingerprint, &family, canonical)) {
        return fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed public key fingerprint \"%s\"", fingerprint);
    }
    const uint8_t *public_key = s7cp_public_key(canonical);
    if (public_key == NULL) return fail(client, S7COMMPLUS_ERR_UNSUPPORTED, "no bundled public key for %s", canonical);
    memcpy(client->public_key, public_key, s7cp_public_key_size(family));
    memcpy(client->key_fingerprint, canonical, sizeof canonical);
    client->key_family = family;
    return S7COMMPLUS_OK;
}

static s7commplus_status legitimate_v1(s7commplus_client *client, const char *password) {
    s7cp_buf payload, reply;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&reply);
    uint8_t blob[S7CP_PLCSIM_LEGITIMATION_BLOB_SIZE];
    size_t blob_size = client->key_family == S7CP_KEY_FAMILY_PLCSIM ? S7CP_PLCSIM_LEGITIMATION_BLOB_SIZE
                                                                    : S7CP_LEGITIMATION_BLOB_SIZE;
    s7cp_legitimation_draws draws;
    s7cp_plcsim_legitimation_draws plcsim_draws;
    memset(&draws, 0, sizeof draws);
    memset(&plcsim_draws, 0, sizeof plcsim_draws);
    s7cp_encode_keyed_challenge_read(&payload, client->key_family, client->session_id, client->sequence);
    s7commplus_status status = request(client, S7CP_FN_GET_VAR_SUBSTREAMED, &payload,
                                       s7cp_keyed_challenge_read_tail(client->key_family), &reply);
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
    if (status != S7COMMPLUS_OK || challenge_size != 20) {
        status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "expected a 20-byte legitimation challenge");
        goto done;
    }
    status = S7COMMPLUS_ERR_PROTOCOL;
    if (client->key_family == S7CP_KEY_FAMILY_PLCSIM) {
        if (s7cp_random((uint8_t *)&plcsim_draws, sizeof plcsim_draws) != S7COMMPLUS_OK ||
            !random_p256_scalar(plcsim_draws.scalar)) {
            status = fail(client, S7COMMPLUS_ERR_IO, "the operating system gave no random bytes");
            goto done;
        }
        status = s7cp_build_plcsim_legitimation_blob(client->public_key, challenge, challenge_size, client->session_key,
                                                     password, password != NULL ? strlen(password) : 0, &plcsim_draws,
                                                     blob);
    }
    for (int attempt = 0; client->key_family != S7CP_KEY_FAMILY_PLCSIM && attempt < MAX_BLOB_DRAWS &&
                          status == S7COMMPLUS_ERR_PROTOCOL;
         attempt++) {
        if (s7cp_random((uint8_t *)&draws, sizeof draws) != S7COMMPLUS_OK) {
            status = fail(client, S7COMMPLUS_ERR_IO, "the operating system gave no random bytes");
            goto done;
        }
        status = s7cp_build_legitimation_blob(client->key_family, client->public_key, challenge, challenge_size,
                                              client->session_key, password, &draws, blob);
    }
    if (status != S7COMMPLUS_OK) {
        status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "cannot build the legitimation answer");
        goto done;
    }
    s7cp_buf_clear(&payload);
    s7cp_encode_keyed_legitimation(&payload, client->session_id, blob, blob_size);
    status = request(client, S7CP_FN_SET_VAR_SUBSTREAMED, &payload, 4, &reply);
    if (status != S7COMMPLUS_OK) goto done;
    uint64_t value;
    switch (s7cp_keyed_legitimation_outcome_of(client->last_raw_reply.data, client->last_raw_reply.size, reply.data,
                                               reply.size, &value)) {
    case S7CP_KEYED_LEGITIMATION_ACCEPTED:
        break;
    case S7CP_KEYED_LEGITIMATION_WRONG_PASSWORD:
        client->last_return_value = value;
        status = fail(client, S7COMMPLUS_ERR_AUTH, "the PLC refused the password (return value 0x%016llx)",
                      (unsigned long long)value);
        break;
    case S7CP_KEYED_LEGITIMATION_REFUSED:
        client->last_return_value = value;
        status = fail(client, S7COMMPLUS_ERR_PLC, "the PLC refused the legitimation (return value 0x%016llx)",
                      (unsigned long long)value);
        break;
    }
done:
    s7cp_wipe(blob, sizeof blob);
    s7cp_wipe(&draws, sizeof draws);
    s7cp_wipe(&plcsim_draws, sizeof plcsim_draws);
    if (payload.data != NULL) s7cp_wipe(payload.data, payload.size);
    s7cp_buf_free(&payload);
    s7cp_buf_free(&reply);
    return status;
}

/* After the SessionKey setup: the activation (S7-1500), the V1 legitimation and the
 * IntegrityId steps each family expects (s7commplus _session_core, s7commplus-lean
 * KeyedSession.lean). */
static s7commplus_status after_session_key(s7commplus_client *client, const char *password) {
    s7cp_buf payload, reply;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&reply);
    s7commplus_status status = S7COMMPLUS_OK;
    if (client->key_family == S7CP_KEY_FAMILY_S7_1500) {
        uint16_t sequence = client->sequence;
        s7cp_encode_session_activation(&payload, client->session_id, sequence);
        /* A refusal is fine: the emulator has no SetVariable and no PLC is known to need it. */
        status = request(client, S7CP_FN_SET_VARIABLE, &payload, 3, &reply);
        /* The next write IntegrityId follows the activation's key qualifier, its sequence number. */
        client->integrity_id_write = (uint32_t)sequence + 1u;
    }
    int legitimate = password != NULL && password[0] != '\0' && !client->pre_legitimized;
    if (status == S7COMMPLUS_OK && legitimate) status = legitimate_v1(client, password);
    if (status == S7COMMPLUS_OK && client->key_family == S7CP_KEY_FAMILY_S7_1200) {
        client->integrity_id_read++;
        if (!legitimate) client->integrity_id_write++;
    }
    s7cp_buf_free(&payload);
    s7cp_buf_free(&reply);
    return status;
}

static s7commplus_status renew_session_key(s7commplus_client *client) {
    s7cp_buf payload, reply, security_key;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&reply);
    s7cp_buf_init(&security_key);
    uint8_t key[S7CP_SESSION_KEY_SIZE];
    client->renewing = 1;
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
        status = fail(client, S7COMMPLUS_ERR_PLC, "the PLC gave no SessionKey renewal challenge (return value 0x%016llx)",
                      (unsigned long long)return_value);
        goto done;
    }
    if (status != S7COMMPLUS_OK || challenge_size != 20) {
        status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "expected a 20-byte SessionKey renewal challenge");
        goto done;
    }
    status = build_security_key(client, challenge, challenge_size, &security_key, key);
    if (status != S7COMMPLUS_OK) goto done;
    s7cp_buf_clear(&payload);
    s7cp_encode_set_variable(&payload, client->session_id, S7CP_ID_SESSION_SETUP_SECURITY_KEY, security_key.data,
                             security_key.size);
    status = request(client, S7CP_FN_SET_VARIABLE, &payload, 4, &reply);
    if (status != S7COMMPLUS_OK) goto done;
    uint64_t value = 1;
    size_t consumed;
    if (client->last_reply_function == S7CP_FN_ERROR ||
        s7commplus_vlq_decode_u64(reply.data, reply.size, &value, &consumed) != S7COMMPLUS_OK || (value & 0x8000u)) {
        client->last_return_value = value;
        status = fail(client, S7COMMPLUS_ERR_PLC,
                      "SessionKey renewal (the PLC refused the new key, return value 0x%016llx)",
                      (unsigned long long)value);
        goto done;
    }
    memcpy(client->session_key, key, sizeof key);
    client->session_key_since_ms = s7cp_now_ms();
done:
    /* A refused renewal is not retried: the PLC ends the session when the key expires. */
    if (status != S7COMMPLUS_OK) client->session_key_renewal_ms = 0;
    client->renewing = 0;
    s7cp_wipe(key, sizeof key);
    if (security_key.data != NULL) s7cp_wipe(security_key.data, security_key.size);
    s7cp_buf_free(&payload);
    s7cp_buf_free(&reply);
    s7cp_buf_free(&security_key);
    return status;
}

s7commplus_status s7commplus_client_renew_session_key(s7commplus_client *client) {
    if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    if (!client->session_key_active) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "not a V1 SessionKey session");
    if (client->key_family == S7CP_KEY_FAMILY_PLCSIM) {
        /* PLCSIM Advanced resets the connection on a new key (s7commplus #83). */
        return fail(client, S7COMMPLUS_ERR_UNSUPPORTED,
                    "S7-PLCSIM (key family 03) does not accept a session key renewal");
    }
    int64_t renewal = client->session_key_renewal_ms;
    s7commplus_status status = renew_session_key(client);
    if (status == S7COMMPLUS_OK) client->session_key_renewal_ms = renewal;
    return status;
}

const char *s7commplus_client_session_key_fingerprint(const s7commplus_client *client) {
    return client->session_key_active ? client->key_fingerprint : NULL;
}

/* --- Connecting --- */

static s7commplus_status connect_session(s7commplus_client *client, const s7commplus_connect_options *options) {
    s7cp_buf data, reply, security_key;
    s7commplus_status status;
    s7cp_buf_init(&data);
    s7cp_buf_init(&reply);
    s7cp_buf_init(&security_key);
    uint8_t challenge[64];
    size_t challenge_size = 0;
    char advertised[20] = "";
    uint8_t pending_key[S7CP_SESSION_KEY_SIZE];
    int keyed = 0;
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
    if (options->use_tls && options->tls_ca_file == NULL && options->tls_cert_fingerprint == NULL &&
        !options->tls_allow_untrusted) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT,
                    "TLS needs a CA file or a certificate fingerprint to check the PLC's certificate, or "
                    "tls_allow_untrusted to accept any");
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
        s7cp_encode_create_object(&data, sequence, options->session_role);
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
        client->has_session_role = created.has_role;
        client->session_role = created.role;
        client->has_session_roles = created.has_roles;
        client->session_roles = created.roles;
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
            if (created.challenge_size < 18 || created.challenge_size > sizeof challenge) {
                status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "unexpected SessionKey challenge length %zu",
                              created.challenge_size);
                goto done;
            }
            memcpy(challenge, created.challenge, created.challenge_size);
            challenge_size = created.challenge_size;
            memcpy(advertised, created.public_key_fingerprint, sizeof advertised);
        }
        /* Return value 17: the session is legitimated already. */
        client->pre_legitimized = created.return_value != 0 && (int16_t)(uint16_t)created.return_value == 17;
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

    /* A V1 PLC without TLS that sends a challenge wants the SessionKey handshake. */
    if (challenge_size > 0) {
        client->blob_key_signs = 0;
        if (advertised[0] == '\0' && names_s7_1500(client->device)) memcpy(advertised, "00", 3);
        if (advertised[0] == '\0' && names_s7_1200(client->device)) {
            memcpy(advertised, "01", 3);
            client->blob_key_signs = 1;
        }
        status = choose_public_key(client, advertised, options->session_key_fingerprint);
        if (status != S7COMMPLUS_OK) goto done;
        status = build_security_key(client, challenge, challenge_size, &security_key, pending_key);
        if (status != S7COMMPLUS_OK) goto done;
        keyed = 1;
    }

    /* The session setup echoes the ServerSessionVersion in a V2 frame. */
    {
        uint16_t sequence = client->sequence++;
        s7cp_buf_clear(&data);
        if (keyed) {
            s7cp_encode_request_header(&data, S7CP_FN_SET_MULTI_VARIABLES, sequence, client->session_id, 0x34);
            int plcsim = client->key_family == S7CP_KEY_FAMILY_PLCSIM;
            if (plcsim || (options->password != NULL && options->password[0] != '\0')) {
                /* PLCSIM refuses the later legitimation unless the echo carries the S7-1500
                 * values of elements 315-318, newer firmware unless it carries a legacy SystemOMS. */
                s7cp_buf echo;
                s7cp_buf_init(&echo);
                if (plcsim) {
                    s7cp_append_plcsim_session_version(&echo, client->session_version, client->session_version_size);
                } else {
                    s7cp_append_legacy_oms_session_version(&echo, client->session_version,
                                                           client->session_version_size);
                }
                s7cp_encode_keyed_session_setup(&data, client->session_id, echo.data, echo.size, security_key.data,
                                                security_key.size, plcsim ? 0 : client->blob_key_signs);
                if (echo.failed) data.failed = 1;
                s7cp_buf_free(&echo);
            } else {
                s7cp_encode_keyed_session_setup(&data, client->session_id, client->session_version,
                                                client->session_version_size, security_key.data, security_key.size,
                                                client->blob_key_signs);
            }
            client->awaiting_key_setup = 1;
            client->key_setup_sent = 1;
        } else {
            s7cp_encode_session_setup(&data, client->session_id, sequence, client->session_version,
                                      client->session_version_size, client->protocol_version);
        }
        status = handshake_exchange(client, S7CP_V2, &data, S7CP_FN_SET_MULTI_VARIABLES, sequence, &reply,
                                    "session setup");
        if (status != S7COMMPLUS_OK) goto done;
        uint64_t return_value = 1;
        size_t consumed;
        if (reply.size <= 10 ||
            s7commplus_vlq_decode_u64(reply.data + 10, reply.size - 10, &return_value, &consumed) != S7COMMPLUS_OK ||
            return_value != 0) {
            client->last_return_value = return_value;
            status = fail(client, S7COMMPLUS_ERR_PLC,
                          keyed ? "the PLC refused the SecurityKey in the session setup (return value 0x%016llx)"
                                : "the PLC rejected the session setup (return value 0x%016llx)",
                          (unsigned long long)return_value);
            goto done;
        }
        client->awaiting_key_setup = 0;
    }
    if (keyed) {
        memcpy(client->session_key, pending_key, sizeof pending_key);
        client->session_key_active = 1;
        client->session_key_since_ms = s7cp_now_ms();
        client->with_integrity_id = 1;
        client->integrity_id_read = 0;
        client->integrity_id_write = 0;
        client->session_ready = 1;
        status = after_session_key(client, options->password);
        goto done;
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
    s7cp_wipe(pending_key, sizeof pending_key);
    if (security_key.data != NULL) s7cp_wipe(security_key.data, security_key.size);
    s7cp_buf_free(&data);
    s7cp_buf_free(&reply);
    s7cp_buf_free(&security_key);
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
    if (client->session_key_active) {
        if (username != NULL && username[0] != '\0') {
            return fail(client, S7COMMPLUS_ERR_ARGUMENT, "a V1 SessionKey session has no user names");
        }
        S7CP_TRY(legitimate_v1(client, password != NULL ? password : ""));
        return read_protection_level(client);
    }
    if (!client->tls_active) {
        return fail(client, S7COMMPLUS_ERR_TLS, "legitimation needs TLS or a V1 SessionKey session: connect with use_tls");
    }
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

static void close_session(s7commplus_client *client);

static s7commplus_status connect_once(s7commplus_client *client, const s7commplus_connect_options *options) {
    close_session(client);
    client->error[0] = '\0';
    client->last_return_value = 0;
    client->probe_family = -1;
    client->key_setup_sent = 0;
    client->timeout_ms = options->timeout_ms > 0 ? options->timeout_ms : 5000;
    client->request_timeout_ms = options->request_timeout_ms > 0 ? options->request_timeout_ms : client->timeout_ms;
    client->session_key_renewal_ms = options->session_key_renewal_ms == 0   ? DEFAULT_SESSION_KEY_RENEWAL_MS
                                     : options->session_key_renewal_ms < 0 ? 0
                                                                           : options->session_key_renewal_ms;
    client->has_test_key2 = options->test_key2 != NULL;
    if (client->has_test_key2) memcpy(client->test_key2, options->test_key2, sizeof client->test_key2);
    client->deadline_ms = s7cp_now_ms() + client->timeout_ms;
    s7commplus_status status = connect_session(client, options);
    client->deadline_ms = 0;
    if (status == S7COMMPLUS_OK) status = read_protection_level(client);
    if (status == S7COMMPLUS_OK && options->password != NULL && client->tls_active) {
        status = s7commplus_client_authenticate(client, options->password, options->username);
    }
    if (status != S7COMMPLUS_OK) {
        char error[sizeof client->error];
        int probe_family = client->probe_family, refused = client->awaiting_key_setup;
        memcpy(error, client->error, sizeof error);
        abandon(client);
        memcpy(client->error, error, sizeof error);
        client->probe_family = probe_family;
        client->awaiting_key_setup = refused; /* kept: the PLC refused this SecurityKey */
        if (client->error[0] == '\0') failed(client, status, "connect");
        return status;
    }
    return S7COMMPLUS_OK;
}

static s7commplus_status connect_with(s7commplus_client *client, const s7commplus_connect_options *options) {
    if (options == NULL || options->host == NULL || options->host[0] == '\0') return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no host given");
    if (options->session_key_fingerprint != NULL) {
        int family;
        char canonical[20];
        if (!s7cp_parse_key_fingerprint(options->session_key_fingerprint, &family, canonical)) {
            return fail(client, S7COMMPLUS_ERR_ARGUMENT, "the SessionKey fingerprint is not FF:HHHHHHHHHHHHHHHH");
        }
    }
    s7commplus_status status = connect_once(client, options);
    if (status == S7COMMPLUS_OK || client->probe_family < 0 || options->session_key_fingerprint != NULL) return status;
    /* The PLC named only its key family: try the family's bundled keys, one session each,
     * until it accepts one. */
    const char *candidates[32];
    int family = client->probe_family;
    size_t count = s7cp_family_fingerprints(family, candidates, 32);
    if (count > 32) count = 32;
    for (size_t index = 0; index < count; index++) {
        s7commplus_connect_options attempt = *options;
        attempt.session_key_fingerprint = candidates[index];
        status = connect_once(client, &attempt);
        if (status == S7COMMPLUS_OK) return status;
        /* A wrong key is refused with a return value, or with a reset of the connection (a CPU
         * 1512SP F-1 PN FW V1.8.4 does that): either way, the next key gets a new session. */
        int refused = status == S7COMMPLUS_ERR_PLC || status == S7COMMPLUS_ERR_IO || status == S7COMMPLUS_ERR_CLOSED;
        /* awaiting_key_setup is cleared when the connection is lost; key_setup_sent is not. */
        if (!client->key_setup_sent || !refused) return status;
    }
    if (count > 0) {
        return fail(client, S7COMMPLUS_ERR_PLC, "the PLC refused every bundled public key of its key family %02X",
                    (unsigned)family);
    }
    return status;
}

static char *copy_string(const char *text, int *failed) {
    if (text == NULL) return NULL;
    size_t size = strlen(text) + 1;
    char *copy = malloc(size);
    if (copy == NULL) *failed = 1;
    else memcpy(copy, text, size);
    return copy;
}

static void free_string(const char *text) {
    if (text == NULL) return;
    char *owned = (char *)(uintptr_t)text;
    s7cp_wipe(owned, strlen(owned));
    free(owned);
}

static void free_options(s7commplus_connect_options *options) {
    free_string(options->host);
    free_string(options->remote_tsap);
    free_string(options->tls_ca_file);
    free_string(options->tls_cert_file);
    free_string(options->tls_key_file);
    free_string(options->tls_cert_fingerprint);
    free_string(options->password);
    free_string(options->username);
    free_string(options->session_key_fingerprint);
    memset(options, 0, sizeof *options);
}

static void forget_options(s7commplus_client *client) {
    free_options(&client->saved_options);
    s7cp_wipe(client->saved_test_key2, sizeof client->saved_test_key2);
    client->has_saved_options = 0;
}

/* Keep a copy of `options` for reconnect(); 0 when out of memory. */
static int save_options(s7commplus_client *client, const s7commplus_connect_options *options) {
    s7commplus_connect_options copy = *options;
    int failed = 0;
    copy.host = copy_string(options->host, &failed);
    copy.remote_tsap = copy_string(options->remote_tsap, &failed);
    copy.tls_ca_file = copy_string(options->tls_ca_file, &failed);
    copy.tls_cert_file = copy_string(options->tls_cert_file, &failed);
    copy.tls_key_file = copy_string(options->tls_key_file, &failed);
    copy.tls_cert_fingerprint = copy_string(options->tls_cert_fingerprint, &failed);
    copy.password = copy_string(options->password, &failed);
    copy.username = copy_string(options->username, &failed);
    copy.session_key_fingerprint = copy_string(options->session_key_fingerprint, &failed);
    if (failed) {
        free_options(&copy);
        return 0;
    }
    uint8_t key2[sizeof client->saved_test_key2];
    if (options->test_key2 != NULL) memcpy(key2, options->test_key2, sizeof key2);
    forget_options(client);
    client->saved_options = copy;
    if (options->test_key2 != NULL) {
        memcpy(client->saved_test_key2, key2, sizeof key2);
        client->saved_options.test_key2 = client->saved_test_key2;
    }
    s7cp_wipe(key2, sizeof key2);
    client->has_saved_options = 1;
    return 1;
}

s7commplus_status s7commplus_client_connect(s7commplus_client *client, const s7commplus_connect_options *options) {
    s7commplus_status status = connect_with(client, options);
    if (status != S7COMMPLUS_OK) return status;
    if (!save_options(client, options)) {
        close_session(client);
        return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    client->auto_reconnect = options->auto_reconnect != 0;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_client_reconnect(s7commplus_client *client) {
    if (!client->has_saved_options) {
        return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected: connect() was never called, or disconnect() ended it");
    }
    s7commplus_status status = connect_with(client, &client->saved_options);
    if (status != S7COMMPLUS_OK) return status;
    client->alarms_lost = 0;
    client->generation++;
    return S7COMMPLUS_OK;
}

/* Reconnect for the retry of an auto-reconnecting read that ended with `*status`; 1 to retry. */
int s7cp_client_recover(s7commplus_client *client, s7commplus_status *status) {
    if (*status != S7COMMPLUS_ERR_IO && *status != S7COMMPLUS_ERR_CLOSED && *status != S7COMMPLUS_ERR_NOT_CONNECTED) {
        return 0;
    }
    if (!client->has_saved_options) return 0;
    if (client->subscription_count > 0 || client->lost_count > 0 || client->alarm_count > 0 ||
        client->watch_count > 0 || client->alarms_lost) {
        fail(client, *status,
             "connection lost while subscriptions or block watches depend on the session; auto-reconnect does not "
             "rebuild it silently: call reconnect(), then resubscribe() (or forget_lost_subscriptions()) and "
             "create alarm subscriptions again");
        return 0;
    }
    int64_t now = s7cp_now_ms();
    if (client->has_last_auto_reconnect && now - client->last_auto_reconnect_ms < AUTO_RECONNECT_MIN_INTERVAL_MS) return 0;
    *status = s7commplus_client_reconnect(client);
    client->has_last_auto_reconnect = 1;
    client->last_auto_reconnect_ms = s7cp_now_ms();
    return *status == S7COMMPLUS_OK;
}

int s7cp_client_retry_begin(s7commplus_client *client) {
    if (!client->auto_reconnect || client->retrying) return 0;
    client->retrying = 1;
    return 1;
}

void s7cp_client_retry_end(s7commplus_client *client) { client->retrying = 0; }

void s7commplus_client_set_auto_reconnect(s7commplus_client *client, int enabled) {
    client->auto_reconnect = enabled != 0;
}

int s7commplus_client_auto_reconnect(const s7commplus_client *client) {
    return client->auto_reconnect;
}

uint64_t s7commplus_client_connection_generation(const s7commplus_client *client) {
    return client->generation;
}

size_t s7commplus_client_lost_subscriptions(const s7commplus_client *client, uint32_t *ids, size_t capacity) {
    for (size_t index = 0; ids != NULL && index < client->lost_count && index < capacity; index++) {
        ids[index] = client->lost[index].id;
    }
    return client->lost_count;
}

void s7commplus_client_forget_lost_subscriptions(s7commplus_client *client) {
    forget_lost(client);
}

s7commplus_status s7commplus_client_resubscribe(s7commplus_client *client, s7commplus_restored_subscription **results,
                                                size_t *count) {
    if (results == NULL || count == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no result pointers given");
    *results = NULL;
    *count = 0;
    if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    size_t lost_count = client->lost_count;
    if (lost_count == 0) return S7COMMPLUS_OK;
    s7commplus_restored_subscription *outcome = calloc(lost_count, sizeof *outcome);
    if (outcome == NULL) return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    subscription_spec *lost = client->lost;
    client->lost = NULL;
    client->lost_count = 0;
    s7commplus_status first_failure = S7COMMPLUS_OK;
    char first_error[sizeof client->error] = "";
    for (size_t index = 0; index < lost_count; index++) {
        subscription_spec *spec = &lost[index];
        outcome[index].old_id = spec->id;
        outcome[index].status = s7commplus_client_create_subscription(client, spec->items, spec->count, &spec->options,
                                                                      &outcome[index].new_id);
        if (outcome[index].status == S7COMMPLUS_OK) {
            /* the callbacks go with it, as SubscriptionSpec.callbacks do */
            data_subscription *created = find_subscription(client, outcome[index].new_id);
            if (created != NULL && created->spec.callbacks == NULL) {
                created->spec.callbacks = spec->callbacks;
                created->spec.callback_count = spec->callback_count;
                spec->callbacks = NULL;
                spec->callback_count = 0;
            }
            spec_free(spec);
            continue;
        }
        if (first_failure == S7COMMPLUS_OK) {
            first_failure = outcome[index].status;
            memcpy(first_error, client->error, sizeof first_error);
        }
        keep_lost(client, spec); /* stays pending for another try */
    }
    free(lost);
    *results = outcome;
    *count = lost_count;
    if (first_failure != S7COMMPLUS_OK) memcpy(client->error, first_error, sizeof client->error);
    return first_failure;
}

void s7commplus_client_disconnect(s7commplus_client *client) {
    close_session(client);
    forget_options(client);
    forget_lost(client);
    client->alarms_lost = 0;
    client->has_last_auto_reconnect = 0;
    s7commplus_invalidate_tag_catalog(client);
}

static void close_session(s7commplus_client *client) {
    if (client->session_ready && client->transport.connected) {
        s7cp_buf data, frame;
        s7cp_buf_init(&data);
        s7cp_buf_init(&frame);
        s7cp_encode_delete_session(&data, client->session_id, client->sequence++);
        encode_request_frame(client, &frame, &data);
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

/* The ObjectQualifier layout of data requests: the V2 one on a V1 SessionKey session (s7commplus
 * object_qualifier_version and _write_delete_qualifier_version). A CPU 1512SP F-1 PN FW V1.8.4 resets
 * the connection on a GetMultiVariables with the V1 layout and accepts the V2 one, as a CPU 1512SP F-1
 * PN FW V2.6 and a CPU 1214C FW V4.2 did for writes and deletes (s7commplus #136). */
static uint8_t data_qualifier_version(const s7commplus_client *client) {
    return client->session_key_active && client->protocol_version == S7CP_V1 ? S7CP_V2 : client->protocol_version;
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

static s7commplus_status send_read(s7commplus_client *client, const s7cp_address *addresses, size_t count, int may_renew,
                                   uint16_t *sequence) {
    s7cp_buf payload;
    s7cp_buf_init(&payload);
    s7cp_encode_read_request(&payload, addresses, count, data_qualifier_version(client));
    s7commplus_status status = send_request(client, S7CP_FN_GET_MULTI_VARIABLES, &payload, 4, may_renew, sequence);
    s7cp_buf_free(&payload);
    return status;
}

static s7commplus_status receive_read(s7commplus_client *client, uint16_t sequence, size_t count, s7cp_read_result *results) {
    s7cp_buf reply;
    s7cp_buf_init(&reply);
    s7commplus_status status = receive_payload(client, S7CP_FN_GET_MULTI_VARIABLES, sequence, &reply);
    if (status == S7COMMPLUS_OK) {
        uint64_t return_value = 0;
        int refused;
        status = s7cp_parse_read_reply(reply.data, reply.size, count, results, &return_value, &refused);
        client->last_return_value = return_value;
        if (status == S7COMMPLUS_ERR_PROTOCOL || status == S7COMMPLUS_ERR_TRUNCATED || status == S7COMMPLUS_ERR_TOO_LONG ||
            status == S7COMMPLUS_ERR_RANGE || status == S7COMMPLUS_ERR_MALFORMED || status == S7COMMPLUS_ERR_UNSUPPORTED) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed GetMultiVariables reply");
        }
    }
    s7cp_buf_free(&reply);
    return status;
}

static s7commplus_status read_addresses(s7commplus_client *client, const s7cp_address *addresses, size_t count,
                                        s7cp_read_result *results) {
    uint16_t sequence;
    S7CP_TRY(send_read(client, addresses, count, 1, &sequence));
    return receive_read(client, sequence, count, results);
}

/* Read any number of addresses in as many requests as the batch limits need, up to max_parallel of
 * them before the first reply. A PLC answers requests in the order it got them. Every batch is read
 * also after the PLC refused one, which gives S7COMMPLUS_ERR_PLC; after another failure no more are
 * sent, but the replies on their way are read, so that the session stays usable. */
static s7commplus_status read_in_batches(s7commplus_client *client, s7cp_address *addresses, size_t count,
                                         s7cp_read_result *results) {
    struct {
        uint16_t sequence;
        size_t first, count;
    } waiting[MAX_PARALLEL];
    size_t head = 0, in_flight = 0, next = 0;
    uint64_t refusal = 0;
    s7commplus_status failure = S7COMMPLUS_OK, overall = S7COMMPLUS_OK;
    char error[sizeof client->error] = "";
    for (;;) {
        while (failure == S7COMMPLUS_OK && next < count && in_flight < client->max_parallel) {
            size_t slot = (head + in_flight) % MAX_PARALLEL;
            size_t chunk = next_chunk(client, next, count, read_payload_size, addresses);
            failure = send_read(client, addresses + next, chunk, in_flight == 0, &waiting[slot].sequence);
            if (failure != S7COMMPLUS_OK) {
                memcpy(error, client->error, sizeof error);
                break;
            }
            waiting[slot].first = next;
            waiting[slot].count = chunk;
            next += chunk;
            in_flight++;
        }
        if (in_flight == 0 || !s7commplus_client_connected(client)) break;
        size_t first = waiting[head].first;
        s7commplus_status status = receive_read(client, waiting[head].sequence, waiting[head].count, results + first);
        head = (head + 1) % MAX_PARALLEL;
        in_flight--;
        if (status == S7COMMPLUS_ERR_PLC) {
            overall = status;
            refusal = client->last_return_value;
        } else if (status != S7COMMPLUS_OK && failure == S7COMMPLUS_OK) {
            failure = status;
            memcpy(error, client->error, sizeof error);
        }
    }
    if (failure != S7COMMPLUS_OK) {
        memcpy(client->error, error, sizeof error);
        return failure;
    }
    if (overall != S7COMMPLUS_OK) client->last_return_value = refusal;
    return overall;
}

s7commplus_status s7commplus_db_read_multi(s7commplus_client *client, s7commplus_db_item *items, size_t count) {
    RETRY_READ(client, s7commplus_db_read_multi(client, items, count));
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
    status = read_in_batches(client, addresses, count, results);
    if (status == S7COMMPLUS_ERR_PLC) {
        overall = S7COMMPLUS_ERR_PLC;
        status = S7COMMPLUS_OK;
    }
    for (size_t index = 0; index < count && status == S7COMMPLUS_OK; index++) {
        s7commplus_db_item *item = &items[index];
        item->error = results[index].error;
        item->length = 0;
        if (results[index].has_value) {
            size_t length = results[index].value.size;
            item->length = length;
            if (length != item->size) {
                status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "the PLC returned %zu bytes for a read of %zu", length,
                              item->size);
                break;
            }
            memcpy(item->data, results[index].value.data, length);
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
    s7cp_encode_write_request(&payload, addresses, values, sizes, count, data_qualifier_version(client));
    s7commplus_status status = request(client, S7CP_FN_SET_MULTI_VARIABLES, &payload, 4, &reply);
    if (status == S7COMMPLUS_OK) {
        uint64_t return_value = 0;
        int refused;
        status = s7cp_parse_write_reply(reply.data, reply.size, count, errors, &return_value, &refused);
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
    RETRY_READ(client, s7commplus_db_read(client, db, start, out, size));
    s7commplus_db_item item = {db, start, out, size, 0, 0};
    s7commplus_status status = s7commplus_db_read_multi(client, &item, 1);
    if (status == S7COMMPLUS_ERR_PLC) {
        client->last_return_value = item.error;
        return fail(client, status, "the PLC refused the read of DB%u (error 0x%016llx)", db, (unsigned long long)item.error);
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
    RETRY_READ(client, s7commplus_area_read(client, area, start, out, size));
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
    RETRY_READ(client, s7commplus_read_symbolic(client, symbol, value, size));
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

s7commplus_status s7commplus_explore_xml(s7commplus_client *client, uint32_t explore_id, const uint32_t *attributes,
                                         size_t attribute_count, char **xml) {
    if (xml == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the XML");
    *xml = NULL;
    uint8_t *reply = NULL;
    size_t reply_size = 0;
    S7CP_TRY(s7commplus_explore(client, explore_id, attributes, attribute_count, &reply, &reply_size));
    s7commplus_status status = s7commplus_find_and_decompress(reply, reply_size, xml, NULL);
    free(reply);
    if (status != S7COMMPLUS_OK) return fail(client, status, "cannot decompress the EXPLORE reply");
    return S7COMMPLUS_OK;
}

/* --- Block properties (s7commplus block_properties) --- */

static s7commplus_status explore_block(s7commplus_client *client, uint32_t rid, s7commplus_block_properties *properties) {
    uint8_t *reply = NULL;
    size_t size = 0;
    S7CP_TRY(s7commplus_explore(client, rid, s7commplus_block_property_attributes,
                                s7commplus_block_property_attribute_count, &reply, &size));
    s7commplus_status status = s7commplus_parse_block_properties(reply, size, rid, properties);
    free(reply);
    if (status != S7COMMPLUS_OK) return fail(client, status, "malformed properties of block 0x%08x", rid);
    return S7COMMPLUS_OK;
}

static const char *const BLOCK_TYPES[] = {"DB", "FB", "FC", "OB", "SFB", "SFC"};
#define BLOCK_TYPE_COUNT (sizeof BLOCK_TYPES / sizeof BLOCK_TYPES[0])

int s7cp_find_block(const s7commplus_program_object *objects, size_t count, s7commplus_block_type type, const char *name,
                    uint32_t number, uint32_t *rid) {
    if (type == S7COMMPLUS_BLOCK_DB && name == NULL) {
        *rid = S7CP_ID_DB_ACCESS_AREA_BASE | number;
        return 1;
    }
    for (int system = 0; system < 2; system++) {
        for (size_t i = 0; i < count; i++) {
            const s7commplus_program_object *object = &objects[i];
            int match;
            if (type == S7COMMPLUS_BLOCK_DB) {
                match = s7commplus_program_object_is_datablock(object);
            } else {
                const char *found = s7cp_block_type_name(object->class_id, object->rid);
                if (found != NULL && system) found = *found == 'S' ? found + 1 : "";
                match = found != NULL && strcmp(found, BLOCK_TYPES[type]) == 0;
            }
            if (!match) continue;
            if (name != NULL ? strcmp(object->name, name) == 0 : object->has_block_number && object->block_number == number) {
                *rid = object->rid;
                return 1;
            }
        }
    }
    return 0;
}

/* Find a block of the program by name or, when `name` is NULL, by number. */
static s7commplus_status find_block(s7commplus_client *client, s7commplus_block_type type, const char *name,
                                    uint32_t number, uint32_t *rid) {
    s7commplus_program_object *objects = NULL;
    size_t count = 0;
    if (type != S7COMMPLUS_BLOCK_DB || name != NULL) S7CP_TRY(s7commplus_program_objects(client, &objects, &count));
    int found = s7cp_find_block(objects, count, type, name, number, rid);
    s7commplus_program_objects_free(objects, count);
    if (found) return S7COMMPLUS_OK;
    if (name != NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no %s named %s", BLOCK_TYPES[type], name);
    return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no %s numbered %u", BLOCK_TYPES[type], (unsigned)number);
}

s7commplus_status s7commplus_block_properties_by_number(s7commplus_client *client, s7commplus_block_type type,
                                                        uint32_t number, s7commplus_block_properties *properties) {
    if (properties == NULL || (unsigned)type >= BLOCK_TYPE_COUNT) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no block type or no place for the properties");
    }
    memset(properties, 0, sizeof *properties);
    if (number == 0 || number > 0xffffu) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "%s number %u is not 1 to 65535", BLOCK_TYPES[type],
                    (unsigned)number);
    }
    uint32_t rid;
    S7CP_TRY(find_block(client, type, NULL, number, &rid));
    return explore_block(client, rid, properties);
}

s7commplus_status s7commplus_block_properties_by_name(s7commplus_client *client, s7commplus_block_type type,
                                                      const char *name, s7commplus_block_properties *properties) {
    if (properties == NULL || name == NULL || (unsigned)type >= BLOCK_TYPE_COUNT) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no block type, name or place for the properties");
    }
    memset(properties, 0, sizeof *properties);
    uint32_t rid;
    S7CP_TRY(find_block(client, type, name, 0, &rid));
    return explore_block(client, rid, properties);
}

/* --- TIA comments (s7commplus get_comments) --- */

s7commplus_status s7commplus_get_comments(s7commplus_client *client, size_t max_comments, size_t max_depth,
                                          s7commplus_comments *comments) {
    if (comments == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no place for the comments");
    memset(comments, 0, sizeof *comments);
    uint8_t *reply = NULL;
    size_t size = 0;
    /* names and documents from one snapshot of the program */
    S7CP_TRY(s7commplus_explore(client, S7CP_ID_PLC_PROGRAM_RID, s7commplus_comment_attributes, 3, &reply, &size));
    s7commplus_status status = s7commplus_collect_comments(reply, size, max_comments, max_depth, comments);
    free(reply);
    if (status == S7COMMPLUS_ERR_RANGE) {
        return fail(client, status, "the comments exceed %zu names or %zu levels of blocks typed with blocks",
                    max_comments, max_depth);
    }
    if (status != S7COMMPLUS_OK) return fail(client, status, "malformed EXPLORE reply of the program");
    return S7COMMPLUS_OK;
}

/* --- The program and its tags --- */

#define ID_DB_CLASS 2574u
/* A technology object's data block, such as a SpeedAxis (DB 333 of a CPU 1512SP F-1 PN FW V4.1.6;
   s7commplus Ids.TECHNOLOGY_OBJECT_CLASS_RID). */
#define ID_TECHNOLOGY_OBJECT_CLASS 4600u
#define ID_BLOCK_BLOCK_NUMBER 2521u
#define ID_OMS_TYPE_INFO_CONTAINER 537u

int s7commplus_program_object_is_datablock(const s7commplus_program_object *object) {
    return (object->class_id == ID_DB_CLASS || object->class_id == ID_TECHNOLOGY_OBJECT_CLASS) && (object->rid >> 16) == 0x8a0eu;
}

const char *s7commplus_program_object_block_type(const s7commplus_program_object *object) {
    return s7cp_block_type_name(object->class_id, object->rid);
}

int s7commplus_program_object_is_failsafe(const s7commplus_program_object *object) {
    return (object->class_flags & S7CP_CLASS_FLAG_FAILSAFE) != 0;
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

/* The type-info RID of each of `count` data blocks: the first 4 bytes of its LID 1, 0 when it has
 * none. Sets `answered` when the PLC gave a value for one of them. */
static s7commplus_status read_type_info_rids(s7commplus_client *client, const uint32_t *rids, size_t count, uint32_t *out,
                                             int *answered) {
    static const uint32_t lid = 1;
    s7cp_address *addresses = calloc(count, sizeof *addresses);
    s7cp_read_result *results = calloc(count, sizeof *results);
    s7commplus_status status = S7COMMPLUS_OK;
    *answered = 0;
    if (addresses == NULL || results == NULL) {
        free(addresses);
        free(results);
        return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    for (size_t i = 0; i < count; i++) {
        s7commplus_symbol_address symbol = {rids[i], &lid, 1, 0};
        s7cp_buf_init(&results[i].value);
        if (status == S7COMMPLUS_OK) status = symbol_address(client, &symbol, &addresses[i]);
    }
    if (status == S7COMMPLUS_OK) status = read_in_batches(client, addresses, count, results);
    /* An item the PLC refuses, such as a DB only in load memory, is skipped. */
    if (status == S7COMMPLUS_ERR_PLC) status = S7COMMPLUS_OK;
    for (size_t i = 0; i < count; i++) {
        out[i] = 0;
        if (results[i].has_value) {
            *answered = 1;
            if (results[i].value.size >= 4) out[i] = s7cp_get_u32(results[i].value.data);
        }
        s7cp_buf_free(&results[i].value);
    }
    free(addresses);
    free(results);
    return status;
}

static s7commplus_status type_info_rids(s7commplus_client *client, const uint32_t *rids, size_t count, uint32_t *out) {
    int answered;
    S7CP_TRY(read_type_info_rids(client, rids, count, out, &answered));
    /* The PLC may have refused the request as a whole: ask for each data block alone. */
    for (size_t i = 0; count > 1 && !answered && i < count; i++) {
        int one;
        S7CP_TRY(read_type_info_rids(client, rids + i, 1, out + i, &one));
    }
    return S7COMMPLUS_OK;
}

/* A step of a multi-request flow (browse) that lost the connection: some firmware (S7-1200
 * V4.1) resets it after the first symbolic read of a session, so reconnect and retry the step,
 * once, as the reference's _with_reconnect does; 1 to retry. */
static int reconnect_for_next_step(s7commplus_client *client, s7commplus_status *status) {
    if (*status != S7COMMPLUS_ERR_IO && *status != S7COMMPLUS_ERR_CLOSED && *status != S7COMMPLUS_ERR_NOT_CONNECTED) {
        return 0;
    }
    if (!client->has_saved_options) return 0;
    *status = s7commplus_client_reconnect(client);
    /* Counts as an automatic attempt, so an auto-reconnecting browse does not try again at once. */
    client->has_last_auto_reconnect = 1;
    client->last_auto_reconnect_ms = s7cp_now_ms();
    return *status == S7COMMPLUS_OK;
}

static void block_keys_free(block_key *keys, size_t count) {
    for (size_t i = 0; i < count; i++) free(keys[i].name);
    free(keys);
}

static int compare_block_keys(const void *a, const void *b) {
    const block_key *left = a, *right = b;
    int names = strcmp(left->name, right->name);
    if (names != 0) return names;
    if (left->number != right->number) return left->number < right->number ? -1 : 1;
    if (left->rid != right->rid) return left->rid < right->rid ? -1 : 1;
    return 0;
}

/* The sorted identity of a data-block list (s7commplus _block_signature). */
static s7commplus_status block_signature(const s7commplus_program_object *blocks, size_t count, block_key **keys) {
    *keys = calloc(count > 0 ? count : 1, sizeof **keys);
    if (*keys == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    for (size_t i = 0; i < count; i++) {
        size_t size = strlen(blocks[i].name) + 1;
        (*keys)[i].name = malloc(size);
        if ((*keys)[i].name == NULL) {
            block_keys_free(*keys, i);
            *keys = NULL;
            return S7COMMPLUS_ERR_NO_MEMORY;
        }
        memcpy((*keys)[i].name, blocks[i].name, size);
        (*keys)[i].number = s7commplus_program_object_number(&blocks[i]);
        (*keys)[i].rid = blocks[i].rid;
    }
    qsort(*keys, count, sizeof **keys, compare_block_keys);
    return S7COMMPLUS_OK;
}

static int same_blocks(const block_key *a, size_t a_count, const block_key *b, size_t b_count) {
    if (a_count != b_count) return 0;
    for (size_t i = 0; i < a_count; i++) {
        if (compare_block_keys(&a[i], &b[i]) != 0) return 0;
    }
    return 1;
}

static s7commplus_status browse_layout(s7commplus_client *client, s7commplus_variable **variables, size_t *count,
                                       block_key **keys, size_t *key_count, s7cp_type_time **times,
                                       size_t *time_count);

s7commplus_status s7commplus_browse(s7commplus_client *client, s7commplus_variable **variables, size_t *count) {
    RETRY_READ(client, s7commplus_browse(client, variables, count));
    return browse_layout(client, variables, count, NULL, NULL, NULL, NULL);
}

/* browse, also giving the block-list signature and the type-info modification times when
 * `keys` is not NULL. */
static s7commplus_status browse_layout(s7commplus_client *client, s7commplus_variable **variables, size_t *count,
                                       block_key **keys, size_t *key_count, s7cp_type_time **times,
                                       size_t *time_count) {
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
    /* The access and type-info RIDs of the blocks with a number, which `roots` has in its first entries. */
    uint32_t *rids = malloc((block_count > 0 ? block_count : 1) * 2 * sizeof *rids);
    if (rids == NULL) {
        free(roots);
        s7commplus_program_objects_free(blocks, block_count);
        return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    uint32_t *type_rids = rids + block_count;
    size_t numbered = 0, root_count = 0;
    for (size_t i = 0; i < block_count; i++) {
        if (s7commplus_program_object_number(&blocks[i]) == 0 || blocks[i].rid == 0) continue;
        roots[numbered].name = blocks[i].name;
        rids[numbered++] = blocks[i].rid;
    }
    s7commplus_status status = S7COMMPLUS_OK;
    for (size_t first = 0, part; first < numbered && status == S7COMMPLUS_OK; first += part) {
        part = numbered - first;
        if (client->max_items > 0 && part > client->max_items) part = client->max_items;
        status = type_info_rids(client, rids + first, part, type_rids + first);
        if (reconnect_for_next_step(client, &status)) status = type_info_rids(client, rids + first, part, type_rids + first);
    }
    for (size_t i = 0; i < numbered && status == S7COMMPLUS_OK; i++) {
        if (type_rids[i] == 0) continue; /* a data block in load memory only */
        roots[root_count].name = roots[i].name;
        roots[root_count].access_rid = rids[i];
        roots[root_count].type_info_rid = type_rids[i];
        root_count++;
    }
    free(rids);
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
        if (reconnect_for_next_step(client, &status)) {
            status = s7commplus_explore(client, ID_OMS_TYPE_INFO_CONTAINER, NULL, 0, &reply, &reply_size);
        }
    }
    if (status == S7COMMPLUS_OK) {
        status = s7cp_build_variables_timed(reply, reply_size, roots, root_count, variables, count, times, time_count);
        if (status != S7COMMPLUS_OK) failed(client, status, "reading the type information");
    }
    if (status == S7COMMPLUS_OK && keys != NULL) {
        status = block_signature(blocks, block_count, keys);
        if (status == S7COMMPLUS_OK) {
            *key_count = block_count;
        } else {
            s7commplus_variables_free(*variables, *count);
            *variables = NULL;
            *count = 0;
            s7cp_type_times_free(*times, *time_count);
            fail(client, status, "out of memory");
        }
    }
    free(reply);
    free(roots);
    s7commplus_program_objects_free(blocks, block_count);
    return status;
}

/* --- Subscriptions --- */

#define ID_DB_ACCESS_AREA_BASE 0x8A0E0000u
#define ID_CONTROLLER_AREA_VALUE_ACTUAL 3736u
#define ID_SUBSCRIPTION_CREDIT_LIMIT 1053u
#define MAX_STRAY_FRAMES 16u

void s7commplus_subscription_options_init(s7commplus_subscription_options *options) {
    options->cycle_ms = 100;
    options->credit_limit = 10;
    options->credit_step = 5;
    options->queue_size = 100;
}

s7commplus_status s7commplus_parse_access_sequence(const char *text, uint32_t *area, uint32_t *lids, size_t capacity,
                                                   size_t *lid_count) {
    if (text == NULL || area == NULL || lid_count == NULL) return S7COMMPLUS_ERR_ARGUMENT;
    size_t parts = 0;
    const char *at = text;
    for (;;) {
        uint64_t value = 0;
        size_t digits = 0;
        for (; *at != '\0' && *at != '.'; at++, digits++) {
            int digit = hex_digit(*at);
            if (digit < 0) return S7COMMPLUS_ERR_ARGUMENT;
            value = value << 4 | (unsigned)digit;
            if (value > 0xFFFFFFFFu) return S7COMMPLUS_ERR_RANGE;
        }
        if (digits == 0) return S7COMMPLUS_ERR_ARGUMENT;
        if (parts == 0) {
            *area = (uint32_t)value;
        } else {
            if (parts - 1 >= capacity) return S7COMMPLUS_ERR_TOO_LONG;
            lids[parts - 1] = (uint32_t)value;
        }
        parts++;
        if (*at == '\0') break;
        at++;
    }
    if (parts < 2) return S7COMMPLUS_ERR_ARGUMENT;
    *lid_count = parts - 1;
    return S7COMMPLUS_OK;
}

static data_subscription *find_subscription(s7commplus_client *client, uint32_t id) {
    for (size_t index = 0; index < client->subscription_count; index++) {
        if (client->subscriptions[index].id == id) return &client->subscriptions[index];
    }
    return NULL;
}

static int find_id(const uint32_t *ids, size_t count, uint32_t id) {
    for (size_t index = 0; index < count; index++) {
        if (ids[index] == id) return (int)index;
    }
    return -1;
}

static s7commplus_status add_id(uint32_t **ids, size_t *count, uint32_t id) {
    if (find_id(*ids, *count, id) >= 0) return S7COMMPLUS_OK;
    uint32_t *grown = realloc(*ids, (*count + 1) * sizeof *grown);
    if (grown == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    grown[(*count)++] = id;
    *ids = grown;
    return S7COMMPLUS_OK;
}

static void remove_id(uint32_t *ids, size_t *count, uint32_t id) {
    int at = find_id(ids, *count, id);
    if (at < 0) return;
    memmove(ids + at, ids + at + 1, (*count - (size_t)at - 1) * sizeof *ids);
    (*count)--;
}

/* Send a subscription CreateObject and return the new object's id. */
static s7commplus_status create_subscription_object(s7commplus_client *client, const s7cp_buf *payload,
                                                    uint32_t *subscription_id, const char *what) {
    s7cp_buf answer;
    s7cp_buf_init(&answer);
    s7commplus_status status = request(client, S7CP_FN_CREATE_OBJECT, payload, payload->size - 11, &answer);
    if (status == S7COMMPLUS_OK) {
        /* parse_create_object_session_id: a return value, an id count and the ids. */
        s7cp_reader reader = s7cp_reader_make(answer.data, answer.size);
        uint64_t return_value = 0;
        uint8_t count = 0;
        uint32_t id = 0;
        if (s7cp_read_vlq_u64(&reader, &return_value) != S7COMMPLUS_OK) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed %s reply", what);
        } else if (return_value != 0 || s7cp_read_u8(&reader, &count) != S7COMMPLUS_OK || count == 0 ||
                   s7cp_read_vlq_u32(&reader, &id) != S7COMMPLUS_OK) {
            client->last_return_value = return_value;
            status = fail(client, S7COMMPLUS_ERR_PLC, "%s failed: the PLC returned 0x%llx", what,
                          (unsigned long long)return_value);
        } else {
            *subscription_id = id;
        }
    }
    s7cp_buf_free(&answer);
    return status;
}

s7commplus_status s7commplus_client_create_subscription(s7commplus_client *client,
                                                        const s7commplus_subscription_item *items, size_t count,
                                                        const s7commplus_subscription_options *options,
                                                        uint32_t *subscription_id) {
    s7commplus_subscription_options defaults;
    if (options == NULL) {
        s7commplus_subscription_options_init(&defaults);
        options = &defaults;
    }
    if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    if (subscription_id == NULL || items == NULL || count == 0) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "a subscription needs at least one item");
    }
    if (client->subscription_container_id == 0) {
        return fail(client, S7COMMPLUS_ERR_PROTOCOL, "the PLC did not provide a subscription container object");
    }
    if (options->credit_limit < -1 || options->credit_limit > 0x7FFF || options->credit_step > 255 ||
        options->queue_size == 0) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "invalid subscription options");
    }
    /* The reference list (subscription._reference_list). */
    s7cp_buf values;
    s7cp_buf_init(&values);
    size_t value_count = 3;
    for (size_t index = 0; index < count; index++) {
        const s7commplus_subscription_item *item = &items[index];
        if (item->lid_count == 0 || item->lids == NULL || item->lid_count > 0xFFFE) {
            s7cp_buf_free(&values);
            return fail(client, S7COMMPLUS_ERR_ARGUMENT, "subscription item %zu has no LIDs", index + 1);
        }
        uint32_t reference = item->reference_id ? item->reference_id : (uint32_t)(index + 1);
        for (size_t other = 0; other < index; other++) {
            uint32_t seen = items[other].reference_id ? items[other].reference_id : (uint32_t)(other + 1);
            if (seen == reference) {
                s7cp_buf_free(&values);
                return fail(client, S7COMMPLUS_ERR_ARGUMENT, "duplicate subscription reference_id %lu", (unsigned long)reference);
            }
        }
        uint32_t sub_area = item->has_access_sub_area                                  ? item->access_sub_area
                            : (item->access_area & 0xFFFF0000u) == ID_DB_ACCESS_AREA_BASE ? S7CP_ID_DB_VALUE_ACTUAL
                                                                                         : ID_CONTROLLER_AREA_VALUE_ACTUAL;
        s7cp_buf_vlq_u32(&values, 0x80040000u | (uint32_t)(1 + item->lid_count));
        s7cp_buf_vlq_u32(&values, reference);
        s7cp_buf_vlq_u32(&values, 0);
        s7cp_buf_vlq_u32(&values, item->access_area);
        s7cp_buf_vlq_u32(&values, item->symbol_crc);
        s7cp_buf_vlq_u32(&values, sub_area);
        for (size_t lid = 0; lid < item->lid_count; lid++) s7cp_buf_vlq_u32(&values, item->lids[lid]);
        value_count += 6 + item->lid_count;
    }
    uint8_t change_counter = client->subscription_change_counter;
    uint32_t relation = client->subscription_relation_id;
    s7cp_buf payload;
    s7cp_buf_init(&payload);
    s7cp_encode_subscription_request(&payload, client->subscription_container_id, relation, change_counter,
                                     options->cycle_ms, options->credit_limit, values.data, values.size, value_count,
                                     count);
    s7cp_buf_free(&values);
    subscription_spec spec;
    if (!spec_copy(&spec, items, count, options)) {
        s7cp_buf_free(&payload);
        return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    uint32_t id = 0;
    s7commplus_status status = create_subscription_object(client, &payload, &id, "Subscription creation");
    s7cp_buf_free(&payload);
    if (status != S7COMMPLUS_OK) {
        spec_free(&spec);
        return status;
    }

    client->subscription_change_counter = (uint8_t)(client->subscription_change_counter % 0xFF + 1);
    client->subscription_relation_id++;
    data_subscription *grown = realloc(client->subscriptions, (client->subscription_count + 1) * sizeof *grown);
    if (grown == NULL) {
        spec_free(&spec);
        return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    client->subscriptions = grown;
    data_subscription *subscription = &grown[client->subscription_count];
    memset(subscription, 0, sizeof *subscription);
    subscription->queue = calloc(options->queue_size, sizeof *subscription->queue);
    if (subscription->queue == NULL) {
        spec_free(&spec);
        return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    spec.id = id;
    subscription->spec = spec;
    subscription->id = id;
    subscription->change_counter = change_counter;
    subscription->credit_limit = options->credit_limit;
    subscription->credit_step = options->credit_step;
    subscription->next_credit_limit = options->credit_limit;
    subscription->queue_size = options->queue_size;
    client->subscription_count++;
    /* The PLC reuses freed ids: a data subscription is no retired alarm subscription. */
    remove_id(client->retired_alarm_ids, &client->retired_alarm_count, id);
    *subscription_id = id;
    return S7COMMPLUS_OK;
}

static s7commplus_status delete_object(s7commplus_client *client, uint32_t id) {
    s7cp_buf payload, answer;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&answer);
    s7cp_buf_u32(&payload, id);
    s7cp_buf_u8(&payload, 0x00);
    s7cp_encode_object_qualifier(&payload, data_qualifier_version(client));
    s7cp_buf_u32(&payload, 0);
    s7commplus_status status = request(client, S7CP_FN_DELETE_OBJECT, &payload, 4, &answer);
    s7cp_buf_free(&payload);
    s7cp_buf_free(&answer);
    return status;
}

s7commplus_status s7commplus_client_delete_subscription(s7commplus_client *client, uint32_t subscription_id) {
    if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    data_subscription *subscription = find_subscription(client, subscription_id);
    if (subscription == NULL) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "unknown subscription 0x%lx", (unsigned long)subscription_id);
    }
    /* The subscription object itself, not the container: new subscriptions go there. */
    s7commplus_status status = delete_object(client, subscription_id);
    if (status != S7COMMPLUS_OK) return status;
    subscription = find_subscription(client, subscription_id);
    if (subscription != NULL) {
        free_subscription(subscription);
        size_t at = (size_t)(subscription - client->subscriptions);
        memmove(subscription, subscription + 1, (client->subscription_count - at - 1) * sizeof *subscription);
        client->subscription_count--;
    }
    return S7COMMPLUS_OK;
}

/* Grant `credit_limit` credits without waiting for a reply (send_subscription_credit). */
static s7commplus_status send_credit(s7commplus_client *client, uint32_t subscription_id, int credit_limit) {
    uint8_t value[4] = {0x00, S7COMMPLUS_DT_INT, (uint8_t)((unsigned)credit_limit >> 8), (uint8_t)credit_limit};
    s7cp_buf payload, data, frame;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&data);
    s7cp_buf_init(&frame);
    s7cp_encode_set_variable(&payload, subscription_id, ID_SUBSCRIPTION_CREDIT_LIMIT, value, sizeof value);
    s7cp_encode_request_header(&data, S7CP_FN_SET_VARIABLE, client->sequence++, client->session_id, 0x74);
    if (client->with_integrity_id) {
        s7cp_buf_append(&data, payload.data, payload.size - 4);
        s7cp_buf_vlq_u32(&data, client->integrity_id_write);
        s7cp_buf_append(&data, payload.data + payload.size - 4, 4);
    } else {
        s7cp_buf_append(&data, payload.data, payload.size);
    }
    encode_request_frame(client, &frame, &data);
    s7commplus_status status = data.failed || payload.failed ? S7COMMPLUS_ERR_NO_MEMORY : send_frame(client, &frame);
    s7cp_buf_free(&payload);
    s7cp_buf_free(&data);
    s7cp_buf_free(&frame);
    if (status != S7COMMPLUS_OK) {
        failed(client, status, "granting subscription credit");
        abandon(client);
        return status;
    }
    if (client->with_integrity_id) client->integrity_id_write++;
    return S7COMMPLUS_OK;
}

/* Route a data notification (SubscriptionRegistry.route): 1 when it was queued. */
static s7commplus_status route(s7commplus_client *client, data_subscription *subscription,
                               s7commplus_notification *notification) {
    if (notification->change_counter != subscription->change_counter) {
        subscription->dropped++;
        s7commplus_notification_free(notification);
        return S7COMMPLUS_OK;
    }
    if (subscription->has_last_sequence && notification->sequence_number > subscription->last_sequence + 1u) {
        subscription->missed += notification->sequence_number - subscription->last_sequence - 1u;
    }
    subscription->has_last_sequence = 1;
    subscription->last_sequence = notification->sequence_number;
    if (subscription->queued == subscription->queue_size) {
        s7commplus_notification_free(subscription->queue[0]);
        memmove(subscription->queue, subscription->queue + 1, (subscription->queued - 1) * sizeof *subscription->queue);
        subscription->queued--;
        subscription->dropped++;
    }
    subscription->queue[subscription->queued++] = notification;
    int credit = 0;
    if (subscription->credit_limit > 0 && subscription->credit_step > 0 &&
        (int)notification->credit_tick >= subscription->next_credit_limit - 1) {
        int next = (subscription->next_credit_limit + (int)subscription->credit_step) % 255;
        subscription->next_credit_limit = next != 0 ? next : (int)subscription->credit_step;
        credit = subscription->next_credit_limit;
    }
    uint32_t id = subscription->id;
    /* the callbacks as they are now: one may remove itself or another */
    size_t callback_count = subscription->spec.callback_count;
    if (callback_count > 0) {
        s7commplus_subscription_callback_entry *callbacks = malloc(callback_count * sizeof *callbacks);
        if (callbacks == NULL) return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
        memcpy(callbacks, subscription->spec.callbacks, callback_count * sizeof *callbacks);
        for (size_t index = 0; index < callback_count; index++) callbacks[index].callback(callbacks[index].user_data, notification);
        free(callbacks);
    }
    return credit != 0 ? send_credit(client, id, credit) : S7COMMPLUS_OK;
}

s7commplus_status s7commplus_client_add_subscription_callback(s7commplus_client *client, uint32_t subscription_id,
                                                              s7commplus_subscription_callback callback,
                                                              void *user_data) {
    if (callback == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no callback");
    data_subscription *subscription = find_subscription(client, subscription_id);
    if (subscription == NULL) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "unknown subscription 0x%lx", (unsigned long)subscription_id);
    }
    subscription_spec *spec = &subscription->spec;
    s7commplus_subscription_callback_entry *grown =
        realloc(spec->callbacks, (spec->callback_count + 1) * sizeof *grown);
    if (grown == NULL) return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    spec->callbacks = grown;
    spec->callbacks[spec->callback_count].callback = callback;
    spec->callbacks[spec->callback_count].user_data = user_data;
    spec->callback_count++;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_client_remove_subscription_callback(s7commplus_client *client, uint32_t subscription_id,
                                                                 s7commplus_subscription_callback callback,
                                                                 void *user_data) {
    data_subscription *subscription = find_subscription(client, subscription_id);
    if (subscription == NULL) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "unknown subscription 0x%lx", (unsigned long)subscription_id);
    }
    subscription_spec *spec = &subscription->spec;
    for (size_t index = 0; index < spec->callback_count; index++) {
        if (spec->callbacks[index].callback == callback && spec->callbacks[index].user_data == user_data) {
            /* the first added, as list.remove takes */
            memmove(spec->callbacks + index, spec->callbacks + index + 1,
                    (spec->callback_count - index - 1) * sizeof *spec->callbacks);
            spec->callback_count--;
            break;
        }
    }
    return S7COMMPLUS_OK;
}

static s7commplus_notification *pop_queued(s7commplus_client *client, uint32_t subscription_id) {
    for (size_t index = 0; index < client->subscription_count; index++) {
        data_subscription *subscription = &client->subscriptions[index];
        if ((subscription_id == 0 || subscription->id == subscription_id) && subscription->queued > 0) {
            s7commplus_notification *notification = subscription->queue[0];
            memmove(subscription->queue, subscription->queue + 1, (subscription->queued - 1) * sizeof *subscription->queue);
            subscription->queued--;
            return notification;
        }
    }
    return NULL;
}

/* The next notification frame by `deadline`: a queued one, else one from the PLC. TIMEOUT
 * leaves the session usable when nothing of a frame had arrived. */
static s7commplus_status next_notification_frame(s7commplus_client *client, int64_t deadline, s7cp_buf *frame) {
    unsigned stray = 0;
    if (frame_queue_pop(&client->notifications, frame)) return S7COMMPLUS_OK;
    for (;;) {
        if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
        if (client->rx.size == 0 && !(client->tls_active && s7cp_tls_pending(client->tls))) {
            s7commplus_status ready = s7cp_transport_wait_readable(&client->transport, deadline);
            if (ready == S7COMMPLUS_ERR_TIMEOUT) return fail(client, ready, "no notification from the PLC in time");
            if (ready != S7COMMPLUS_OK) {
                abandon(client);
                return failed(client, ready, "waiting for a notification");
            }
        }
        uint8_t version = 0;
        s7cp_buf_init(frame);
        client->error[0] = '\0';
        s7commplus_status status = receive_message(client, frame, &version, deadline);
        if (status != S7COMMPLUS_OK) {
            s7cp_buf_free(frame);
            if (client->error[0] == '\0' || status != S7COMMPLUS_ERR_PROTOCOL) failed(client, status, "receiving a notification");
            abandon(client);
            return status;
        }
        if (frame->size >= 1 && frame->data[0] == S7CP_OPCODE_NOTIFICATION) return S7COMMPLUS_OK;
        /* A late reply to a request that gave up waiting. */
        s7cp_buf_free(frame);
        if (++stray > MAX_STRAY_FRAMES) {
            abandon(client);
            return fail(client, S7COMMPLUS_ERR_PROTOCOL, "expected an S7CommPlus notification");
        }
    }
}

/* Keep a notification that its receiver did not ask for: route one of a data subscription and
 * queue one of a block watch. `*kept` is 0 when it is of neither. */
static s7commplus_status keep_notification(s7commplus_client *client, const s7cp_buf *frame, uint32_t id, int *kept) {
    data_subscription *subscription = find_subscription(client, id);
    s7cp_block_watch watch;
    *kept = 1;
    if (subscription != NULL) {
        s7commplus_notification *decoded = NULL;
        s7commplus_status status = s7cp_decode_notification(frame->data, frame->size, 1, &decoded, NULL);
        if (status == S7COMMPLUS_OK) return route(client, subscription, decoded);
        return fail(client, status, "malformed notification of subscription 0x%lx", (unsigned long)id);
    }
    if (s7cp_client_find_watch(client, id, &watch)) {
        return frame_queue_push(&client->watch_notifications, frame->data, frame->size);
    }
    *kept = 0;
    return S7COMMPLUS_OK;
}

static int64_t notification_deadline(const s7commplus_client *client, int timeout_ms) {
    return s7cp_now_ms() + (timeout_ms >= 0 ? timeout_ms : client->timeout_ms);
}

s7commplus_status s7commplus_client_receive_notification(s7commplus_client *client, uint32_t subscription_id,
                                                         int timeout_ms, s7commplus_notification **notification) {
    if (notification == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no result pointer");
    *notification = NULL;
    if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    if (subscription_id != 0 && find_subscription(client, subscription_id) == NULL) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "unknown subscription 0x%lx", (unsigned long)subscription_id);
    }
    int64_t deadline = notification_deadline(client, timeout_ms);
    for (;;) {
        if ((*notification = pop_queued(client, subscription_id)) != NULL) return S7COMMPLUS_OK;
        s7cp_buf frame;
        S7CP_TRY(next_notification_frame(client, deadline, &frame));
        uint32_t id = 0;
        s7commplus_notification_subscription_id(frame.data, frame.size, &id);
        int kept;
        s7commplus_status status = keep_notification(client, &frame, id, &kept);
        if (!kept && find_id(client->alarm_ids, client->alarm_count, id) >= 0) {
            status = frame_queue_push(&client->alarm_notifications, frame.data, frame.size);
        } /* else: a notification of a deleted subscription */
        s7cp_buf_free(&frame);
        if (status != S7COMMPLUS_OK) return status;
    }
}

s7commplus_status s7commplus_client_subscription_diagnostics(s7commplus_client *client, uint32_t subscription_id,
                                                             s7commplus_subscription_diagnostics *diagnostics) {
    data_subscription *subscription = find_subscription(client, subscription_id);
    if (subscription == NULL || diagnostics == NULL) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "unknown subscription 0x%lx", (unsigned long)subscription_id);
    }
    diagnostics->queued_notifications = subscription->queued;
    diagnostics->dropped_notifications = subscription->dropped;
    diagnostics->missed_sequence_updates = subscription->missed;
    return S7COMMPLUS_OK;
}

/* --- Alarms --- */

/* An S7-1200 refuses the domain filter and the text attributes (_alarm_texts_and_domain_filter):
 * recognised by the order number in its device string, 6ES7 21x- or 6AG1 21x-. */
static int alarm_texts_and_domain_filter(const s7commplus_client *client) {
    const char *device = client->device;
    for (const char *at = device; *at != '\0'; at++) {
        if (at != device && at[-1] != ';') continue;
        const char *start = at;
        while (*start == ' ' || *start == '\t') start++;
        if ((strncmp(start, "6ES7 21", 7) == 0 || strncmp(start, "6AG1 21", 7) == 0) && start[7] >= '0' &&
            start[7] <= '9' && start[8] == '-') {
            return 0;
        }
    }
    return 1;
}

s7commplus_status s7commplus_client_create_alarm_subscription(s7commplus_client *client, const uint32_t *language_ids,
                                                              size_t language_count, const uint16_t *domains,
                                                              size_t domain_count, int credit_limit,
                                                              uint32_t *subscription_id) {
    if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    if (subscription_id == NULL || credit_limit < -1 || credit_limit > 255) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "credit_limit must be -1 (unlimited) or between 0 and 255");
    }
    if (client->subscription_container_id == 0) {
        return fail(client, S7COMMPLUS_ERR_PROTOCOL, "the PLC did not provide a subscription container object");
    }
    int full = alarm_texts_and_domain_filter(client);
    if (!full && (language_ids != NULL || domains != NULL)) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT,
                    "this PLC refuses the alarm domain filter and text languages in an alarm subscription; pass NULL");
    }
    s7cp_buf payload;
    s7cp_buf_init(&payload);
    s7cp_encode_alarm_subscription_request(&payload, client->subscription_container_id, full, language_ids, language_count,
                                           domains, domain_count, credit_limit);
    uint32_t id = 0;
    s7commplus_status status = create_subscription_object(client, &payload, &id, "Alarm subscription");
    s7cp_buf_free(&payload);
    if (status != S7COMMPLUS_OK) return status;
    if (add_id(&client->alarm_ids, &client->alarm_count, id) != S7COMMPLUS_OK) {
        return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    remove_id(client->retired_alarm_ids, &client->retired_alarm_count, id); /* the PLC reuses freed ids */
    *subscription_id = id;
    return S7COMMPLUS_OK;
}

static void drop_alarm_frames(frame_queue *queue, uint32_t id) {
    size_t kept = 0;
    for (size_t index = 0; index < queue->count; index++) {
        uint32_t frame_id = 0;
        s7commplus_notification_subscription_id(queue->frames[index].data, queue->frames[index].size, &frame_id);
        if (frame_id == id) s7cp_buf_free(&queue->frames[index]);
        else queue->frames[kept++] = queue->frames[index];
    }
    queue->count = kept;
}

s7commplus_status s7commplus_client_delete_alarm_subscription(s7commplus_client *client, uint32_t subscription_id) {
    if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    if (find_id(client->alarm_ids, client->alarm_count, subscription_id) < 0) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "unknown alarm subscription 0x%lx", (unsigned long)subscription_id);
    }
    S7CP_TRY(delete_object(client, subscription_id));
    remove_id(client->alarm_ids, &client->alarm_count, subscription_id);
    if (add_id(&client->retired_alarm_ids, &client->retired_alarm_count, subscription_id) != S7COMMPLUS_OK) {
        return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    drop_alarm_frames(&client->alarm_notifications, subscription_id);
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_client_receive_alarm_notification(s7commplus_client *client, const uint32_t *language_ids,
                                                               size_t language_count, int timeout_ms,
                                                               s7commplus_alarm_notification **notification) {
    return s7commplus_client_receive_alarm_notification_with(client, language_ids, language_count, NULL, timeout_ms,
                                                             notification);
}

s7commplus_status s7commplus_client_receive_alarm_notification_with(s7commplus_client *client,
                                                                    const uint32_t *language_ids, size_t language_count,
                                                                    const s7commplus_text_lists *lists, int timeout_ms,
                                                                    s7commplus_alarm_notification **notification) {
    if (notification == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no result pointer");
    *notification = NULL;
    if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    int64_t deadline = notification_deadline(client, timeout_ms);
    for (;;) {
        s7cp_buf frame;
        if (!frame_queue_pop(&client->alarm_notifications, &frame)) {
            S7CP_TRY(next_notification_frame(client, deadline, &frame));
        }
        uint32_t id = 0;
        s7commplus_notification_subscription_id(frame.data, frame.size, &id);
        int done = 0, kept;
        s7commplus_status status = keep_notification(client, &frame, id, &kept);
        if (!kept && find_id(client->retired_alarm_ids, client->retired_alarm_count, id) < 0) {
            status = s7cp_decode_alarm_notification(frame.data, frame.size, 1, language_ids, language_count, lists,
                                                    notification, NULL);
            if (status != S7COMMPLUS_OK) fail(client, status, "malformed alarm notification");
            done = 1;
        }
        s7cp_buf_free(&frame);
        if (status != S7COMMPLUS_OK || done) return status;
    }
}

s7commplus_status s7commplus_client_read_alarms(s7commplus_client *client, const uint32_t *language_ids,
                                                size_t language_count, s7commplus_alarms **alarms) {
    return s7commplus_client_read_alarms_with(client, language_ids, language_count, NULL, alarms);
}

s7commplus_status s7commplus_client_read_alarms_with(s7commplus_client *client, const uint32_t *language_ids,
                                                     size_t language_count, const s7commplus_text_lists *lists,
                                                     s7commplus_alarms **alarms) {
    if (alarms == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no result pointer");
    *alarms = NULL;
    s7cp_buf payload, answer;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&answer);
    s7cp_encode_alarm_explore_request(&payload);
    s7commplus_status status = request(client, S7CP_FN_EXPLORE, &payload, 5, &answer);
    s7cp_buf_free(&payload);
    s7cp_tree *trees = NULL;
    size_t tree_count = 0, capacity = 0;
    if (status == S7COMMPLUS_OK) {
        s7cp_reader reader = s7cp_reader_make(answer.data, answer.size);
        uint64_t return_value;
        uint32_t ignored;
        uint8_t next;
        if (s7cp_read_vlq_u64(&reader, &return_value) != S7COMMPLUS_OK) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed alarm EXPLORE reply");
        } else if (return_value != 0) {
            client->last_return_value = return_value;
            status = fail(client, S7COMMPLUS_ERR_PLC, "the PLC refused the alarm EXPLORE (return value 0x%016llx)",
                          (unsigned long long)return_value);
        } else if (s7cp_read_u32(&reader, &ignored) != S7COMMPLUS_OK) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "alarm EXPLORE reply is truncated");
        } else {
            /* The IntegrityId sits between the ExploreId and the objects on V2 and later. */
            while (reader.offset < reader.size && reader.data[reader.offset] != 0xA1) {
                if (s7cp_read_vlq_u32(&reader, &ignored) != S7COMMPLUS_OK) break;
            }
            while (status == S7COMMPLUS_OK && s7cp_reader_left(&reader) > 0) {
                s7cp_reader probe = reader;
                if (s7cp_read_u8(&probe, &next) != S7COMMPLUS_OK || next != 0xA1) break;
                if (tree_count == capacity) {
                    capacity = capacity ? capacity * 2 : 8;
                    s7cp_tree *grown = realloc(trees, capacity * sizeof *grown);
                    if (grown == NULL) {
                        status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
                        break;
                    }
                    trees = grown;
                }
                s7cp_tree_init(&trees[tree_count]);
                s7commplus_status decoded = s7cp_decode_tree(&reader, 1, &trees[tree_count]);
                if (decoded != S7COMMPLUS_OK) {
                    status = fail(client, decoded, "malformed alarm object in the EXPLORE reply");
                    break;
                }
                tree_count++;
            }
        }
    }
    if (status == S7COMMPLUS_OK) {
        s7commplus_alarms *result = calloc(1, sizeof *result);
        if (result == NULL) {
            status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
        } else {
            status = s7cp_alarms_from_trees(trees, tree_count, language_ids, language_count, lists, &result->alarms,
                                            &result->count);
            if (status == S7COMMPLUS_OK) *alarms = result;
            else {
                free(result);
                fail(client, status, "malformed alarm object in the EXPLORE reply");
            }
        }
    }
    for (size_t index = 0; index < tree_count; index++) s7cp_tree_free(&trees[index]);
    free(trees);
    s7cp_buf_free(&answer);
    return status;
}

/* --- Block watches --- */

s7commplus_status s7cp_client_add_watch(s7commplus_client *client, s7cp_block_watch watch) {
    s7cp_block_watch *grown = realloc(client->watches, (client->watch_count + 1) * sizeof *grown);
    if (grown == NULL) return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    client->watches = grown;
    grown[client->watch_count++] = watch;
    remove_id(client->retired_alarm_ids, &client->retired_alarm_count, watch.id); /* the PLC reuses freed ids */
    return S7COMMPLUS_OK;
}

int s7cp_client_find_watch(const s7commplus_client *client, uint32_t id, s7cp_block_watch *watch) {
    for (size_t index = 0; index < client->watch_count; index++) {
        if (client->watches[index].id == id) {
            *watch = client->watches[index];
            return 1;
        }
    }
    return 0;
}

void s7cp_client_forget_watch(s7commplus_client *client, uint32_t id) {
    for (size_t index = 0; index < client->watch_count; index++) {
        if (client->watches[index].id != id) continue;
        client->watches[index] = client->watches[--client->watch_count];
        drop_alarm_frames(&client->watch_notifications, id);
        /* Without memory for it, a late report only reaches the alarm receiver as malformed. */
        (void)add_id(&client->retired_alarm_ids, &client->retired_alarm_count, id);
        return;
    }
}

s7commplus_status s7cp_client_next_watch_frame(s7commplus_client *client, uint32_t id, int timeout_ms, s7cp_buf *frame) {
    for (size_t index = 0; index < client->watch_notifications.count; index++) {
        frame_queue *queue = &client->watch_notifications;
        uint32_t frame_id = 0;
        s7commplus_notification_subscription_id(queue->frames[index].data, queue->frames[index].size, &frame_id);
        if (frame_id != id) continue;
        *frame = queue->frames[index];
        memmove(queue->frames + index, queue->frames + index + 1, (queue->count - index - 1) * sizeof *queue->frames);
        queue->count--;
        return S7COMMPLUS_OK;
    }
    int64_t deadline = notification_deadline(client, timeout_ms);
    for (;;) {
        S7CP_TRY(next_notification_frame(client, deadline, frame));
        uint32_t frame_id = 0;
        s7commplus_notification_subscription_id(frame->data, frame->size, &frame_id);
        if (frame_id == id) return S7COMMPLUS_OK;
        int kept;
        s7commplus_status status = keep_notification(client, frame, frame_id, &kept);
        if (!kept && find_id(client->alarm_ids, client->alarm_count, frame_id) >= 0) {
            status = frame_queue_push(&client->alarm_notifications, frame->data, frame->size);
        }
        s7cp_buf_free(frame);
        if (status != S7COMMPLUS_OK) return status;
    }
}

/* --- What src/client_program.c needs --- */

s7commplus_status s7cp_client_fail(s7commplus_client *client, s7commplus_status status, const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(client->error, sizeof client->error, format, arguments);
    va_end(arguments);
    return status;
}

s7commplus_status s7cp_client_refused(s7commplus_client *client, uint64_t return_value, const char *what) {
    client->last_return_value = return_value;
    return fail(client, S7COMMPLUS_ERR_PLC, "the PLC refused the %s (return value 0x%016llx)", what,
                (unsigned long long)return_value);
}

s7commplus_status s7cp_client_request(s7commplus_client *client, uint16_t function, const s7cp_buf *payload,
                                      size_t integrity_tail, s7cp_buf *reply) {
    return request(client, function, payload, integrity_tail, reply);
}

int s7cp_client_error_reply(const s7commplus_client *client) { return client->last_reply_function == S7CP_FN_ERROR; }

uint8_t s7cp_client_qualifier_version(const s7commplus_client *client) { return data_qualifier_version(client); }

size_t s7cp_client_request_size(const s7commplus_client *client, size_t payload_size) {
    /* a SessionKey session puts a length and a digest before the request */
    return payload_size + request_overhead(client) + (client->session_key_active ? 33 : 0);
}

size_t s7cp_client_request_limit(const s7commplus_client *client) { return client->max_request_bytes; }

uint32_t s7cp_client_subscription_container(const s7commplus_client *client) { return client->subscription_container_id; }

/* --- The CPU: operating state, clock and identification --- */

s7commplus_status s7commplus_get_cpu_state(s7commplus_client *client, s7commplus_cpu_state *state) {
    RETRY_READ(client, s7commplus_get_cpu_state(client, state));
    uint8_t *reply;
    size_t reply_size;
    S7CP_TRY(s7commplus_explore(client, S7CP_ID_CPU_EXEC_UNIT_RID, NULL, 0, &reply, &reply_size));
    *state = s7cp_parse_cpu_state(reply, reply_size);
    s7commplus_free(reply);
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_request_operating_state(s7commplus_client *client, int32_t state,
                                                     uint64_t *return_value) {
    s7cp_buf payload, reply;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&reply);
    s7cp_encode_operating_state_request(&payload, state);
    s7commplus_status status = request(client, S7CP_FN_SET_VARIABLE, &payload, 4, &reply);
    if (status == S7COMMPLUS_OK) {
        size_t consumed;
        if (s7commplus_vlq_decode_u64(reply.data, reply.size, return_value, &consumed) != S7COMMPLUS_OK) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed operating-state reply");
        } else {
            client->last_return_value = *return_value;
            /* A generic ERROR frame is a refusal whatever its payload decodes to. */
            if (client->last_reply_function == S7CP_FN_ERROR && *return_value == 0) *return_value = UINT64_MAX;
        }
    }
    s7cp_buf_free(&payload);
    s7cp_buf_free(&reply);
    return status;
}

#define OPERATING_STATE_POLL_MS 250

s7commplus_status s7commplus_set_operating_state(s7commplus_client *client, int32_t state, int timeout_ms) {
    s7commplus_cpu_state target;
    if (state == S7COMMPLUS_OPERATING_STATE_STOP) target = S7COMMPLUS_CPU_STOP;
    else if (state == S7COMMPLUS_OPERATING_STATE_RUN) target = S7COMMPLUS_CPU_RUN;
    else if (state == S7COMMPLUS_OPERATING_STATE_RESET_RETENTIVE || state == S7COMMPLUS_OPERATING_STATE_RUN_REDUNDANT)
        return fail(client, S7COMMPLUS_ERR_UNSUPPORTED, "operating state %d is untested; nothing was sent", (int)state);
    else return fail(client, S7COMMPLUS_ERR_ARGUMENT, "unknown operating state %d", (int)state);
    /* A CPU in startup reports UNKNOWN for a moment, so UNKNOWN ends the wait only for a PLC
     * that did not report its state before the request either. */
    int reports_state = 0;
    if (timeout_ms >= 0) {
        s7commplus_cpu_state before;
        S7CP_TRY(s7commplus_get_cpu_state(client, &before));
        reports_state = before != S7COMMPLUS_CPU_UNKNOWN;
    }
    uint64_t return_value;
    S7CP_TRY(s7commplus_request_operating_state(client, state, &return_value));
    if (return_value != 0) {
        return fail(client, S7COMMPLUS_ERR_PLC, "the PLC refused operating state %d (return value 0x%016llx)", (int)state,
                    (unsigned long long)return_value);
    }
    if (timeout_ms < 0) return S7COMMPLUS_OK;
    int64_t deadline = s7cp_now_ms() + timeout_ms;
    for (;;) {
        s7commplus_cpu_state reached;
        S7CP_TRY(s7commplus_get_cpu_state(client, &reached));
        if (reached == target || (reached == S7COMMPLUS_CPU_UNKNOWN && !reports_state)) return S7COMMPLUS_OK;
        if (s7cp_now_ms() >= deadline) {
            return fail(client, S7COMMPLUS_ERR_TIMEOUT, "the CPU does not report the requested state %d ms after the request",
                        timeout_ms);
        }
        s7cp_sleep_ms(OPERATING_STATE_POLL_MS);
    }
}

/* GetVarSubStreamed of one variable; S7COMMPLUS_ERR_PLC when the PLC refuses it. `reply` keeps
 * the bytes `value` points into. */
static s7commplus_status read_variable(s7commplus_client *client, uint32_t object_id, uint32_t address,
                                       const char *what, s7cp_buf *reply, s7commplus_pvalue *value) {
    s7cp_buf payload;
    s7cp_buf_init(&payload);
    s7cp_encode_get_var_substreamed(&payload, object_id, address);
    s7commplus_status status = request(client, S7CP_FN_GET_VAR_SUBSTREAMED, &payload, 4, reply);
    s7cp_buf_free(&payload);
    if (status != S7COMMPLUS_OK) return status;
    uint64_t return_value = 0;
    status = s7cp_parse_variable_reply(reply->data, reply->size, &return_value, value);
    if (status == S7COMMPLUS_OK && client->last_reply_function == S7CP_FN_ERROR) status = S7COMMPLUS_ERR_PLC;
    if (status == S7COMMPLUS_ERR_PLC) {
        client->last_return_value = return_value;
        return fail(client, S7COMMPLUS_ERR_PLC, "the PLC refused the read of the %s (return value 0x%016llx)", what,
                    (unsigned long long)return_value);
    }
    if (status != S7COMMPLUS_OK) return fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed reply to the read of the %s", what);
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_get_plc_time(s7commplus_client *client, uint64_t *nanoseconds) {
    RETRY_READ(client, s7commplus_get_plc_time(client, nanoseconds));
    s7cp_buf reply;
    s7cp_buf_init(&reply);
    s7commplus_pvalue value;
    s7commplus_status status =
        read_variable(client, S7CP_ID_CPU_COMMON_RID, S7CP_ID_CPU_COMMON_TIME, "PLC time", &reply, &value);
    if (status == S7COMMPLUS_OK) {
        if (value.datatype != S7COMMPLUS_DT_TIMESTAMP) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "the PLC time is datatype 0x%02x, not a Timestamp", value.datatype);
        } else {
            *nanoseconds = value.bits;
        }
    }
    s7cp_buf_free(&reply);
    return status;
}

s7commplus_status s7commplus_set_plc_time(s7commplus_client *client, uint64_t nanoseconds) {
    s7cp_buf payload, reply;
    s7cp_buf_init(&payload);
    s7cp_buf_init(&reply);
    s7cp_encode_clock_write(&payload, nanoseconds);
    s7commplus_status status = request(client, S7CP_FN_SET_VARIABLE, &payload, 4, &reply);
    if (status == S7COMMPLUS_OK) {
        uint64_t return_value;
        size_t consumed;
        if (s7commplus_vlq_decode_u64(reply.data, reply.size, &return_value, &consumed) != S7COMMPLUS_OK) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed reply to the write of the PLC time");
        } else if (return_value != 0 || client->last_reply_function == S7CP_FN_ERROR) {
            client->last_return_value = return_value;
            status = fail(client, S7COMMPLUS_ERR_PLC, "the PLC refused the write of the PLC time (return value 0x%016llx)",
                          (unsigned long long)return_value);
        }
    }
    s7cp_buf_free(&payload);
    s7cp_buf_free(&reply);
    return status;
}

void s7commplus_identification_clear(s7commplus_identification *identification) {
    if (identification == NULL) return;
    free(identification->module_name);
    memset(identification, 0, sizeof *identification);
}

s7commplus_status s7commplus_read_identification(s7commplus_client *client, s7commplus_identification *identification) {
    RETRY_READ(client, s7commplus_read_identification(client, identification));
    static const uint32_t records[] = {S7CP_ID_IM0_DATA, S7CP_ID_IM1_DATA, S7CP_ID_IM2_DATA, S7CP_ID_IM3_DATA};
    memset(identification, 0, sizeof *identification);
    s7cp_buf reply;
    s7cp_buf_init(&reply);
    s7commplus_status status = S7COMMPLUS_OK;
    for (size_t index = 0; index <= 4 && status == S7COMMPLUS_OK; index++) {
        int module = index == 4;
        s7commplus_pvalue value;
        status = module ? read_variable(client, S7CP_ID_CPU_COMMON_RID, S7CP_ID_OBJECT_VARIABLE_TYPE_NAME, "module name",
                                        &reply, &value)
                        : read_variable(client, S7CP_ID_IM_DATA_RID, records[index], "I&M record", &reply, &value);
        if (status == S7COMMPLUS_ERR_PLC) {
            /* A protected PLC refuses some of these before a login: leave them unset. */
            status = S7COMMPLUS_OK;
            continue;
        }
        if (status != S7COMMPLUS_OK) break;
        if (module) {
            if (value.datatype != S7COMMPLUS_DT_WSTRING) {
                status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "the module name is datatype 0x%02x", value.datatype);
                break;
            }
            identification->module_name = malloc(value.size + 1);
            if (identification->module_name == NULL) {
                status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
                break;
            }
            if (value.size > 0) memcpy(identification->module_name, value.data, value.size);
            identification->module_name[value.size] = '\0';
        } else if (value.datatype != S7COMMPLUS_DT_BLOB ||
                   s7cp_parse_im_record(records[index], value.data, value.size, identification) != S7COMMPLUS_OK) {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "malformed I&M record %u", (unsigned)records[index]);
        }
    }
    s7cp_buf_free(&reply);
    if (status != S7COMMPLUS_OK) s7commplus_identification_clear(identification);
    if (status == S7COMMPLUS_OK) client->error[0] = '\0';
    return status;
}

/* --- Named tags: the tag catalog, raw and typed reads and writes --- */

/* The PValue datatype a read of a software datatype answers with (s7commplus catalog.py
 * _WIRE_TYPES), or 0. */
static uint8_t wire_type(uint32_t code) {
    switch (code) {
    case S7COMMPLUS_SDT_BOOL:
    case S7COMMPLUS_SDT_BBOOL: return S7COMMPLUS_DT_BOOL;
    case S7COMMPLUS_SDT_BYTE:
    case S7COMMPLUS_SDT_CHAR:
    case 200: return S7COMMPLUS_DT_BYTE;
    case S7COMMPLUS_SDT_WORD:
    case S7COMMPLUS_SDT_S5TIME: return S7COMMPLUS_DT_WORD;
    case S7COMMPLUS_SDT_INT:
    case 192:
    case 193: return S7COMMPLUS_DT_INT;
    case S7COMMPLUS_SDT_DWORD:
    case 134:
    case 171: return S7COMMPLUS_DT_DWORD;
    case S7COMMPLUS_SDT_DINT:
    case S7COMMPLUS_SDT_TIME: return S7COMMPLUS_DT_DINT;
    case S7COMMPLUS_SDT_REAL: return S7COMMPLUS_DT_REAL;
    case S7COMMPLUS_SDT_DATE:
    case S7COMMPLUS_SDT_UINT:
    case S7COMMPLUS_SDT_WCHAR: return S7COMMPLUS_DT_UINT;
    case S7COMMPLUS_SDT_TIME_OF_DAY:
    case S7COMMPLUS_SDT_UDINT:
    case 201: return S7COMMPLUS_DT_UDINT;
    case S7COMMPLUS_SDT_DATE_AND_TIME:
    case S7COMMPLUS_SDT_LDT: return S7COMMPLUS_DT_TIMESTAMP;
    case S7COMMPLUS_SDT_LREAL: return S7COMMPLUS_DT_LREAL;
    case S7COMMPLUS_SDT_ULINT:
    case S7COMMPLUS_SDT_LTOD: return S7COMMPLUS_DT_ULINT;
    case S7COMMPLUS_SDT_LINT: return S7COMMPLUS_DT_LINT;
    case S7COMMPLUS_SDT_LWORD: return S7COMMPLUS_DT_LWORD;
    case S7COMMPLUS_SDT_USINT: return S7COMMPLUS_DT_USINT;
    case S7COMMPLUS_SDT_SINT: return S7COMMPLUS_DT_SINT;
    case S7COMMPLUS_SDT_WSTRING: return S7COMMPLUS_DT_WSTRING;
    case S7COMMPLUS_SDT_LTIME: return S7COMMPLUS_DT_TIMESPAN;
    default: break;
    }
    if ((code >= 144 && code <= 156) || (code >= 168 && code <= 170)) return S7COMMPLUS_DT_WORD;
    if ((code >= 160 && code <= 164) || (code >= 195 && code <= 197)) return S7COMMPLUS_DT_INT;
    if (code >= 128 && code <= 130) return S7COMMPLUS_DT_DWORD;
    if ((code >= 173 && code <= 175) || (code >= 208 && code <= 210)) return S7COMMPLUS_DT_UINT;
    return 0;
}

s7commplus_status s7cp_tag_write_pvalue(uint32_t softdatatype, const uint8_t *raw, size_t size, s7cp_buf *out) {
    /* A CHAR goes out as a USINT, a STRING and a WSTRING as USINT and UINT arrays of [max
     * length, length, characters...] and a DATE_AND_TIME as an array of its eight BCD bytes:
     * an S7-1500 (CPU 1512SP-1 PN, FW V2.9) and PLCSIM Advanced V8 accept these and refuse the
     * scalar forms (s7commplus catalog.py _WRITE_FORMS; not checked on an S7-1200). */
    uint8_t array_type = 0;
    if (softdatatype == S7COMMPLUS_SDT_STRING || softdatatype == S7COMMPLUS_SDT_DATE_AND_TIME) {
        array_type = S7COMMPLUS_DT_USINT;
    } else if (softdatatype == S7COMMPLUS_SDT_WSTRING) {
        array_type = S7COMMPLUS_DT_UINT;
    }
    if (array_type != 0) {
        size_t element = array_type == S7COMMPLUS_DT_UINT ? 2 : 1;
        if (size % element != 0) return S7COMMPLUS_ERR_RANGE;
        s7cp_buf_u8(out, 0x10);
        s7cp_buf_u8(out, array_type);
        s7cp_buf_vlq_u32(out, (uint32_t)(size / element));
        s7cp_buf_append(out, raw, size);
        return out->failed ? S7COMMPLUS_ERR_NO_MEMORY : S7COMMPLUS_OK;
    }
    uint8_t datatype = softdatatype == S7COMMPLUS_SDT_CHAR ? S7COMMPLUS_DT_USINT : wire_type(softdatatype);
    if (datatype == 0) return S7COMMPLUS_ERR_UNSUPPORTED;
    size_t width = s7commplus_datatype_width(datatype);
    if (width == 0 || size != width) return S7COMMPLUS_ERR_RANGE;
    uint64_t bits = 0;
    for (size_t index = 0; index < size; index++) bits = bits << 8 | raw[index];
    if (datatype == S7COMMPLUS_DT_DINT) bits = (uint64_t)(int64_t)(int32_t)(uint32_t)bits;
    uint8_t encoded[16];
    size_t length = s7commplus_pvalue_encode_number(datatype, bits, encoded, sizeof encoded);
    if (length == 0 || length > sizeof encoded) return S7COMMPLUS_ERR_UNSUPPORTED;
    s7cp_buf_append(out, encoded, length);
    return out->failed ? S7COMMPLUS_ERR_NO_MEMORY : S7COMMPLUS_OK;
}

static int compare_tag_names(const void *a, const void *b) {
    const s7commplus_variable *const *x = a;
    const s7commplus_variable *const *y = b;
    return strcmp((*x)->name, (*y)->name);
}

static void forget_catalog(s7commplus_client *client) {
    s7commplus_variables_free(client->catalog, client->catalog_count);
    free(client->catalog_index);
    client->catalog = NULL;
    client->catalog_index = NULL;
    client->catalog_count = 0;
    block_keys_free(client->catalog_blocks, client->catalog_block_count);
    client->catalog_blocks = NULL;
    client->catalog_block_count = 0;
    s7cp_type_times_free(client->type_times, client->type_time_count);
    client->type_times = NULL;
    client->type_time_count = 0;
    client->has_catalog_layout = 0;
}

void s7commplus_invalidate_tag_catalog(s7commplus_client *client) {
    forget_catalog(client);
    free(client->unanswered_times);
    client->unanswered_times = NULL;
    client->unanswered_count = 0;
}

static int is_unanswered(const s7commplus_client *client, uint32_t rid) {
    for (size_t i = 0; i < client->unanswered_count; i++) {
        if (client->unanswered_times[i] == rid) return 1;
    }
    return 0;
}

s7commplus_status s7commplus_refresh_tag_catalog(s7commplus_client *client) {
    RETRY_READ(client, s7commplus_refresh_tag_catalog(client));
    s7commplus_variable *variables;
    size_t count;
    block_key *keys;
    size_t key_count;
    s7cp_type_time *times;
    size_t time_count;
    S7CP_TRY(browse_layout(client, &variables, &count, &keys, &key_count, &times, &time_count));
    const s7commplus_variable **index = malloc((count > 0 ? count : 1) * sizeof *index);
    if (index == NULL) {
        s7commplus_variables_free(variables, count);
        return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    for (size_t i = 0; i < count; i++) index[i] = &variables[i];
    qsort(index, count, sizeof *index, compare_tag_names);
    for (size_t i = 1; i < count; i++) {
        if (strcmp(index[i - 1]->name, index[i]->name) == 0) {
            s7commplus_status status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "duplicate tag name %s", index[i]->name);
            free(index);
            s7commplus_variables_free(variables, count);
            block_keys_free(keys, key_count);
            s7cp_type_times_free(times, time_count);
            return status;
        }
    }
    forget_catalog(client);
    client->catalog = variables;
    client->catalog_index = index;
    client->catalog_count = count;
    client->catalog_blocks = keys;
    client->catalog_block_count = key_count;
    /* A time the filtered EXPLORE never answered stays unchecked (the block list still is). */
    size_t kept = 0;
    for (size_t i = 0; i < time_count; i++) {
        if (is_unanswered(client, times[i].rid)) free(times[i].time);
        else times[kept++] = times[i];
    }
    client->type_times = times;
    client->type_time_count = kept;
    client->has_catalog_layout = 1;
    return S7COMMPLUS_OK;
}

/* The modification time of one type-info object: *found 0 when the PLC does not report it. */
static s7commplus_status type_info_time(s7commplus_client *client, uint32_t rid, s7cp_buf *time, int *found) {
    static const uint32_t attribute = S7CP_ID_TYPE_MODIFICATION_TIME;
    uint8_t *reply = NULL;
    size_t size = 0;
    *found = 0;
    s7commplus_status status = s7commplus_explore(client, rid, &attribute, 1, &reply, &size);
    if (status == S7COMMPLUS_OK) {
        *found = s7cp_find_type_info_time(reply, size, rid, time);
        free(reply);
        return S7COMMPLUS_OK;
    }
    /* A refusal or a reply that does not decode teaches nothing; a lost connection does. */
    if (status == S7COMMPLUS_ERR_PLC || status == S7COMMPLUS_ERR_TRUNCATED || status == S7COMMPLUS_ERR_TOO_LONG ||
        status == S7COMMPLUS_ERR_RANGE || status == S7COMMPLUS_ERR_MALFORMED || status == S7COMMPLUS_ERR_UNSUPPORTED) {
        return S7COMMPLUS_OK;
    }
    return status;
}

s7commplus_status s7commplus_refresh_caches_if_program_changed(s7commplus_client *client, int *changed) {
    if (changed == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no result pointer given");
    *changed = 0;
    if (!s7commplus_client_connected(client)) return fail(client, S7COMMPLUS_ERR_NOT_CONNECTED, "not connected");
    if (!client->has_catalog_layout) {
        S7CP_TRY(s7commplus_refresh_tag_catalog(client));
        *changed = 1;
        return S7COMMPLUS_OK;
    }
    s7commplus_program_object *blocks;
    size_t block_count;
    S7CP_TRY(s7commplus_list_datablocks(client, &blocks, &block_count));
    block_key *keys;
    s7commplus_status status = block_signature(blocks, block_count, &keys);
    s7commplus_program_objects_free(blocks, block_count);
    if (status != S7COMMPLUS_OK) return fail(client, status, "out of memory");
    int same = same_blocks(keys, block_count, client->catalog_blocks, client->catalog_block_count);
    block_keys_free(keys, block_count);
    if (!same) {
        S7CP_TRY(s7commplus_refresh_tag_catalog(client));
        *changed = 1;
        return S7COMMPLUS_OK;
    }
    s7cp_buf current;
    s7cp_buf_init(&current);
    for (size_t i = 0; i < client->type_time_count; i++) {
        uint32_t rid = client->type_times[i].rid;
        int found;
        status = type_info_time(client, rid, &current, &found);
        if (status != S7COMMPLUS_OK) break;
        if (found && current.size == client->type_times[i].size &&
            (current.size == 0 || memcmp(current.data, client->type_times[i].time, current.size) == 0)) {
            continue;
        }
        /* Changed, or no longer answers: a download may have replaced the type-info object. */
        s7cp_buf seen;
        s7cp_buf_init(&seen);
        s7cp_buf_append(&seen, client->type_times[i].time, client->type_times[i].size);
        if (seen.failed) {
            status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
            break;
        }
        status = s7commplus_refresh_tag_catalog(client);
        if (status == S7COMMPLUS_OK && !found) {
            /* Still there and unchanged after the browse: the PLC does not answer the filtered
             * EXPLORE for it. Check that block by its list entry only from now on, also after
             * later browses (s7commplus forgets this at the next refresh and then reports a
             * change on every check). */
            for (size_t k = 0; k < client->type_time_count; k++) {
                s7cp_type_time *entry = &client->type_times[k];
                if (entry->rid != rid || entry->size != seen.size ||
                    (seen.size > 0 && memcmp(entry->time, seen.data, seen.size) != 0)) {
                    continue;
                }
                uint32_t *grown = realloc(client->unanswered_times, (client->unanswered_count + 1) * sizeof *grown);
                if (grown != NULL) {
                    client->unanswered_times = grown;
                    client->unanswered_times[client->unanswered_count++] = rid;
                    free(entry->time);
                    memmove(entry, entry + 1, (client->type_time_count - k - 1) * sizeof *entry);
                    client->type_time_count--;
                }
                break;
            }
        }
        s7cp_buf_free(&seen);
        if (status == S7COMMPLUS_OK) *changed = 1;
        break;
    }
    s7cp_buf_free(&current);
    return status;
}

s7commplus_status s7commplus_tag_catalog(s7commplus_client *client, const s7commplus_variable **tags, size_t *count) {
    if (client->catalog_count == 0) S7CP_TRY(s7commplus_refresh_tag_catalog(client));
    *tags = client->catalog;
    *count = client->catalog_count;
    return S7COMMPLUS_OK;
}

/* The catalog's tag `name`, or NULL. */
static const s7commplus_variable *find_tag(const s7commplus_client *client, const char *name) {
    s7commplus_variable key;
    memset(&key, 0, sizeof key);
    key.name = (char *)(uintptr_t)name;
    const s7commplus_variable *key_pointer = &key;
    const s7commplus_variable **found =
        bsearch(&key_pointer, client->catalog_index, client->catalog_count, sizeof *client->catalog_index,
                compare_tag_names);
    return found != NULL ? *found : NULL;
}

s7commplus_status s7commplus_resolve_tag(s7commplus_client *client, const char *name, const s7commplus_variable **tag) {
    *tag = NULL;
    if (name == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no tag name");
    if (client->catalog_count == 0) S7CP_TRY(s7commplus_refresh_tag_catalog(client));
    const s7commplus_variable *found = find_tag(client, name);
    if (found == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "unknown tag %s", name);
    *tag = found;
    return S7COMMPLUS_OK;
}

/* The read and write address of a tag. Its symbol CRC is 0 (no layout check): the browsed
 * CRC is not the value real CPUs validate, and they reject it (s7commplus). */
static s7commplus_status tag_address(s7commplus_client *client, const s7commplus_variable *tag, s7cp_address *address) {
    uint32_t area;
    size_t lid_count;
    if (s7commplus_parse_access_sequence(tag->access_sequence, &area, address->lids, 16, &lid_count) != S7COMMPLUS_OK ||
        lid_count == 0) {
        return fail(client, S7COMMPLUS_ERR_PROTOCOL, "tag %s has an invalid access sequence", tag->name);
    }
    address->area = area;
    address->sub_area = area >= S7CP_ID_DB_ACCESS_AREA_BASE ? S7CP_ID_DB_VALUE_ACTUAL : S7CP_ID_CONTROLLER_AREA_VALUE_ACTUAL;
    address->lid_count = lid_count;
    address->symbol_crc = 0;
    return S7COMMPLUS_OK;
}

void s7commplus_tag_results_clear(s7commplus_tag_result *results, size_t count) {
    if (results == NULL) return;
    for (size_t i = 0; i < count; i++) {
        free(results[i].data);
        results[i].data = NULL;
        results[i].size = 0;
    }
}

s7commplus_status s7commplus_read_tags(s7commplus_client *client, const char *const *names, size_t count,
                                       s7commplus_tag_result *results) {
    RETRY_READ(client, s7commplus_read_tags(client, names, count, results));
    if (count == 0) return S7COMMPLUS_OK;
    if (names == NULL || results == NULL) return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no names");
    memset(results, 0, count * sizeof *results);
    s7cp_address *addresses = calloc(count, sizeof *addresses);
    s7cp_read_result *reads = calloc(count, sizeof *reads);
    if (addresses == NULL || reads == NULL) {
        free(addresses);
        free(reads);
        return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    s7commplus_status status = S7COMMPLUS_OK, overall = S7COMMPLUS_OK;
    for (size_t i = 0; i < count && status == S7COMMPLUS_OK; i++) {
        const s7commplus_variable *tag;
        status = s7commplus_resolve_tag(client, names[i], &tag);
        if (status == S7COMMPLUS_OK) status = tag_address(client, tag, &addresses[i]);
    }
    for (size_t i = 0; i < count; i++) s7cp_buf_init(&reads[i].value);
    if (status == S7COMMPLUS_OK) status = read_in_batches(client, addresses, count, reads);
    if (status == S7COMMPLUS_ERR_PLC) {
        overall = S7COMMPLUS_ERR_PLC;
        status = S7COMMPLUS_OK;
    }
    for (size_t i = 0; i < count && status == S7COMMPLUS_OK; i++) {
        results[i].error = reads[i].error;
        if (!reads[i].has_value) {
            if (results[i].error == 0) results[i].error = UINT64_MAX;
            overall = S7COMMPLUS_ERR_PLC;
            continue;
        }
        results[i].size = reads[i].value.size;
        results[i].data = reads[i].value.data != NULL ? reads[i].value.data : malloc(1);
        reads[i].value.data = NULL;
        if (results[i].data == NULL) status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    for (size_t i = 0; i < count; i++) s7cp_buf_free(&reads[i].value);
    free(addresses);
    free(reads);
    if (status != S7COMMPLUS_OK) {
        s7commplus_tag_results_clear(results, count);
        return status;
    }
    if (overall != S7COMMPLUS_OK) return fail(client, overall, "the PLC refused one or more tags");
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_write_tags(s7commplus_client *client, const char *const *names,
                                        const uint8_t *const *data, const size_t *sizes, size_t count,
                                        uint64_t *errors) {
    if (count == 0) return S7COMMPLUS_OK;
    if (names == NULL || data == NULL || sizes == NULL || errors == NULL) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "no names or values");
    }
    memset(errors, 0, count * sizeof *errors);
    s7cp_address *addresses = calloc(count, sizeof *addresses);
    s7cp_buf *values = calloc(count, sizeof *values);
    const uint8_t **value_data = calloc(count, sizeof *value_data);
    size_t *value_sizes = calloc(count, sizeof *value_sizes);
    s7commplus_status status = S7COMMPLUS_OK;
    if (addresses == NULL || values == NULL || value_data == NULL || value_sizes == NULL) {
        status = fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }
    /* Every value is encoded before anything is sent. */
    for (size_t i = 0; i < count && status == S7COMMPLUS_OK; i++) {
        const s7commplus_variable *tag;
        s7cp_buf_init(&values[i]);
        status = s7commplus_resolve_tag(client, names[i], &tag);
        if (status == S7COMMPLUS_OK) status = tag_address(client, tag, &addresses[i]);
        if (status != S7COMMPLUS_OK) break;
        if (data[i] == NULL && sizes[i] > 0) {
            status = fail(client, S7COMMPLUS_ERR_ARGUMENT, "no value for %s", names[i]);
            break;
        }
        status = s7cp_tag_write_pvalue(tag->softdatatype, data[i], sizes[i], &values[i]);
        if (status != S7COMMPLUS_OK) {
            status = fail(client, status == S7COMMPLUS_ERR_NO_MEMORY ? status : S7COMMPLUS_ERR_ARGUMENT,
                          status == S7COMMPLUS_ERR_UNSUPPORTED ? "tag %s has a datatype without a write encoding"
                                                               : "the value for %s does not fit its datatype",
                          names[i]);
            break;
        }
        value_data[i] = values[i].data;
        value_sizes[i] = values[i].size;
    }
    if (status == S7COMMPLUS_OK) {
        write_batch batch = {addresses, value_data, value_sizes};
        status = write_batch_run(client, &batch, count, errors);
    }
    if (values != NULL) {
        for (size_t i = 0; i < count; i++) s7cp_buf_free(&values[i]);
    }
    free(addresses);
    free(values);
    free(value_data);
    free(value_sizes);
    return status;
}

s7commplus_status s7commplus_read_tag(s7commplus_client *client, const char *name, uint8_t **data, size_t *size) {
    RETRY_READ(client, s7commplus_read_tag(client, name, data, size));
    s7commplus_tag_result result;
    s7commplus_status status = s7commplus_read_tags(client, &name, 1, &result);
    if (status == S7COMMPLUS_ERR_PLC) client->last_return_value = result.error;
    if (status != S7COMMPLUS_OK) return status;
    *data = result.data;
    *size = result.size;
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_write_tag(s7commplus_client *client, const char *name, const uint8_t *data, size_t size) {
    uint64_t error = 0;
    s7commplus_status status = s7commplus_write_tags(client, &name, &data, &size, 1, &error);
    if (status == S7COMMPLUS_ERR_PLC) client->last_return_value = error;
    return status;
}

/* A DTL: the catalog lists its members, not the DTL itself (s7commplus values._DTL_MEMBERS). */
enum { DTL_YEAR, DTL_MONTH, DTL_DAY, DTL_WEEKDAY, DTL_HOUR, DTL_MINUTE, DTL_SECOND, DTL_NANOSECOND, DTL_MEMBERS };
static const char *const DTL_MEMBER_NAMES[DTL_MEMBERS] = {"YEAR", "MONTH",  "DAY",    "WEEKDAY",
                                                          "HOUR", "MINUTE", "SECOND", "NANOSECOND"};

typedef struct dtl_tags {
    char *names[DTL_MEMBERS];
    const s7commplus_variable *tags[DTL_MEMBERS];
} dtl_tags;

static void dtl_tags_free(dtl_tags *dtl) {
    for (size_t i = 0; i < DTL_MEMBERS; i++) free(dtl->names[i]);
}

/* Whether `name` is a DTL whose eight members are all in the catalog. */
static s7commplus_status find_dtl(s7commplus_client *client, const char *name, dtl_tags *dtl, int *found) {
    memset(dtl, 0, sizeof *dtl);
    *found = 0;
    if (name == NULL || client->catalog_count == 0 || find_tag(client, name) != NULL) return S7COMMPLUS_OK;
    for (size_t i = 0; i < DTL_MEMBERS; i++) {
        size_t size = strlen(name) + strlen(DTL_MEMBER_NAMES[i]) + 2;
        dtl->names[i] = malloc(size);
        if (dtl->names[i] == NULL) {
            dtl_tags_free(dtl);
            return fail(client, S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
        }
        snprintf(dtl->names[i], size, "%s.%s", name, DTL_MEMBER_NAMES[i]);
        dtl->tags[i] = find_tag(client, dtl->names[i]);
        if (dtl->tags[i] == NULL) {
            dtl_tags_free(dtl);
            return S7COMMPLUS_OK;
        }
    }
    *found = 1;
    return S7COMMPLUS_OK;
}

static int is_leap_year(int64_t year) { return (year % 4 == 0 && year % 100 != 0) || year % 400 == 0; }

/* Whether a DTL's fields form a real date and time (the weekday is not checked). */
static int valid_dtl(int64_t year, uint64_t month, uint64_t day, uint64_t hour, uint64_t minute, uint64_t second,
                     uint64_t nanosecond) {
    static const uint8_t days[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (year < 1 || year > 9999 || month < 1 || month > 12 || day < 1) return 0;
    if (day > (uint64_t)(days[month - 1] + (month == 2 && is_leap_year(year)))) return 0;
    return hour < 24 && minute < 60 && second < 60 && nanosecond < 1000000000u;
}

/* A DTL's WEEKDAY: 1 is Sunday (Sakamoto's method). */
static unsigned dtl_weekday(int32_t year, unsigned month, unsigned day) {
    static const int offsets[12] = {0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4};
    if (month < 3) year--;
    return (unsigned)((year + year / 4 - year / 100 + year / 400 + offsets[month - 1] + (int)day) % 7) + 1;
}

/* Read a DTL by its members, in one batch, as a DATE_TIME with all nine fraction digits. */
static s7commplus_status read_dtl(s7commplus_client *client, const char *name, dtl_tags *dtl, s7commplus_value *value) {
    s7commplus_tag_result results[DTL_MEMBERS];
    S7CP_TRY(s7commplus_read_tags(client, (const char *const *)dtl->names, DTL_MEMBERS, results));
    uint64_t fields[DTL_MEMBERS];
    s7commplus_status status = S7COMMPLUS_OK;
    for (size_t i = 0; i < DTL_MEMBERS && status == S7COMMPLUS_OK; i++) {
        s7commplus_value member;
        status = s7commplus_value_decode(dtl->tags[i]->softdatatype, results[i].data, results[i].size, &member);
        if (status != S7COMMPLUS_OK) {
            status = fail(client, status, "out of memory");
        } else if (member.kind == S7COMMPLUS_VALUE_UINT) {
            fields[i] = member.as.unsigned_integer;
        } else if (member.kind == S7COMMPLUS_VALUE_INT && member.as.integer >= 0) {
            fields[i] = (uint64_t)member.as.integer;
        } else {
            status = fail(client, S7COMMPLUS_ERR_PROTOCOL, "%s is not a DTL member (softdatatype %u)", dtl->names[i],
                          (unsigned)dtl->tags[i]->softdatatype);
        }
        s7commplus_value_clear(&member);
    }
    s7commplus_tag_results_clear(results, DTL_MEMBERS);
    if (status != S7COMMPLUS_OK) return status;
    if (!valid_dtl((int64_t)fields[DTL_YEAR], fields[DTL_MONTH], fields[DTL_DAY], fields[DTL_HOUR], fields[DTL_MINUTE],
                   fields[DTL_SECOND], fields[DTL_NANOSECOND])) {
        return fail(client, S7COMMPLUS_ERR_PROTOCOL, "%s does not hold a valid date and time", name);
    }
    memset(value, 0, sizeof *value);
    value->kind = S7COMMPLUS_VALUE_DATE_TIME;
    value->as.datetime.year = (int32_t)fields[DTL_YEAR];
    value->as.datetime.month = (uint8_t)fields[DTL_MONTH];
    value->as.datetime.day = (uint8_t)fields[DTL_DAY];
    value->as.datetime.hour = (uint8_t)fields[DTL_HOUR];
    value->as.datetime.minute = (uint8_t)fields[DTL_MINUTE];
    value->as.datetime.second = (uint8_t)fields[DTL_SECOND];
    value->as.datetime.nanosecond = (uint32_t)fields[DTL_NANOSECOND];
    return S7COMMPLUS_OK;
}

/* Write a DATE_TIME to a DTL's members, WEEKDAY computed, in one batch. The range is the
 * Python client's: 1970-01-01 to 2262-04-11 23:47:16.854775807 (LDT's limit). */
static s7commplus_status write_dtl(s7commplus_client *client, const char *name, dtl_tags *dtl,
                                   const s7commplus_value *value) {
    const s7commplus_datetime *d = &value->as.datetime;
    if (value->kind != S7COMMPLUS_VALUE_DATE_TIME) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "the value for the DTL %s is not a date and time", name);
    }
    if (!valid_dtl(d->year, d->month, d->day, d->hour, d->minute, d->second, d->nanosecond)) {
        return fail(client, S7COMMPLUS_ERR_ARGUMENT, "the value for %s is not a valid date and time", name);
    }
    /* Compared as one number, YYYYMMDDhhmmss, then the nanoseconds. */
    uint64_t stamp = (((((uint64_t)d->year * 100 + d->month) * 100 + d->day) * 100 + d->hour) * 100 + d->minute) * 100 +
                     d->second;
    if (d->year < 1970 || stamp > 22620411234716ull || (stamp == 22620411234716ull && d->nanosecond > 854775807u)) {
        return fail(client, S7COMMPLUS_ERR_RANGE, "a DTL holds 1970-01-01 to 2262-04-11 23:47:16.854775807");
    }
    uint64_t fields[DTL_MEMBERS] = {(uint64_t)d->year, d->month,  d->day,    dtl_weekday(d->year, d->month, d->day),
                                    d->hour,           d->minute, d->second, d->nanosecond};
    uint8_t *data[DTL_MEMBERS] = {0};
    size_t sizes[DTL_MEMBERS];
    uint64_t errors[DTL_MEMBERS];
    s7commplus_status status = S7COMMPLUS_OK;
    for (size_t i = 0; i < DTL_MEMBERS && status == S7COMMPLUS_OK; i++) {
        s7commplus_value member;
        memset(&member, 0, sizeof member);
        member.kind = S7COMMPLUS_VALUE_UINT;
        member.as.unsigned_integer = fields[i];
        status = s7commplus_value_encode(dtl->tags[i]->softdatatype, &member, 0, &data[i], &sizes[i]);
        if (status != S7COMMPLUS_OK) {
            status = fail(client, status == S7COMMPLUS_ERR_NO_MEMORY ? status : S7COMMPLUS_ERR_ARGUMENT,
                          "%s does not take its DTL field (softdatatype %u)", dtl->names[i],
                          (unsigned)dtl->tags[i]->softdatatype);
        }
    }
    if (status == S7COMMPLUS_OK) {
        status = s7commplus_write_tags(client, (const char *const *)dtl->names, (const uint8_t *const *)data, sizes,
                                       DTL_MEMBERS, errors);
    }
    for (size_t i = 0; i < DTL_MEMBERS; i++) free(data[i]);
    return status;
}

s7commplus_status s7commplus_read_value(s7commplus_client *client, const char *name, s7commplus_value *value) {
    RETRY_READ(client, s7commplus_read_value(client, name, value));
    if (client->catalog_count == 0) S7CP_TRY(s7commplus_refresh_tag_catalog(client));
    dtl_tags dtl;
    int is_dtl;
    S7CP_TRY(find_dtl(client, name, &dtl, &is_dtl));
    if (is_dtl) {
        s7commplus_status dtl_status = read_dtl(client, name, &dtl, value);
        dtl_tags_free(&dtl);
        return dtl_status;
    }
    const s7commplus_variable *tag;
    S7CP_TRY(s7commplus_resolve_tag(client, name, &tag));
    uint32_t softdatatype = tag->softdatatype;
    uint8_t *data;
    size_t size;
    S7CP_TRY(s7commplus_read_tag(client, name, &data, &size));
    s7commplus_status status = s7commplus_value_decode(softdatatype, data, size, value);
    free(data);
    if (status != S7COMMPLUS_OK) return fail(client, status, "out of memory");
    return S7COMMPLUS_OK;
}

s7commplus_status s7commplus_write_value(s7commplus_client *client, const char *name, const s7commplus_value *value) {
    if (client->catalog_count == 0) S7CP_TRY(s7commplus_refresh_tag_catalog(client));
    dtl_tags dtl;
    int is_dtl;
    S7CP_TRY(find_dtl(client, name, &dtl, &is_dtl));
    if (is_dtl) {
        s7commplus_status dtl_status = write_dtl(client, name, &dtl, value);
        dtl_tags_free(&dtl);
        return dtl_status;
    }
    const s7commplus_variable *tag;
    S7CP_TRY(s7commplus_resolve_tag(client, name, &tag));
    uint8_t *data;
    size_t size;
    s7commplus_status status = s7commplus_value_encode(tag->softdatatype, value, tag->string_length, &data, &size);
    if (status != S7COMMPLUS_OK) {
        return fail(client, status, "the value does not fit %s (softdatatype %u%s)", name, (unsigned)tag->softdatatype,
                    status == S7COMMPLUS_ERR_RANGE ? ", out of range" : "");
    }
    status = s7commplus_write_tag(client, name, data, size);
    free(data);
    return status;
}

/* For the decoder oracle: one whole message read from `data` alone, as receive_reply's
 * reassembly reads it (SystemEvents skipped, fragments joined, no V3 envelope removed);
 * bytes left over are an error. */
s7commplus_status s7cp_reassemble_message(const uint8_t *data, size_t size, uint8_t *version, s7cp_buf *message) {
    s7commplus_client *client = calloc(1, sizeof *client);
    if (client == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    s7cp_buf_init(&client->rx);
    s7cp_buf_init(message);
    s7cp_buf_append(&client->rx, data, size);
    s7commplus_status status = client->rx.failed ? S7COMMPLUS_ERR_NO_MEMORY : receive_fragments(client, message, version, 0);
    if (status == S7COMMPLUS_OK && client->rx.size != 0) status = S7COMMPLUS_ERR_PROTOCOL;
    s7cp_buf_free(&client->rx);
    free(client);
    return status;
}
