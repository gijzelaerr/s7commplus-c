/* Internal: what src/client_program.c needs of the client in src/client.c. */
#ifndef S7COMMPLUS_CLIENT_INTERNAL_H
#define S7COMMPLUS_CLIENT_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"
#include "s7commplus/block.h"
#include "s7commplus/client.h"

/* Record an error message and return `status`. */
s7commplus_status s7cp_client_fail(s7commplus_client *client, s7commplus_status status, const char *format, ...);
/* Record a refusal's return value with the message; S7COMMPLUS_ERR_PLC. */
s7commplus_status s7cp_client_refused(s7commplus_client *client, uint64_t return_value, const char *what);
/* Send a request and receive its reply payload; `integrity_tail` is how many trailing payload
 * bytes the IntegrityId goes before. */
s7commplus_status s7cp_client_request(s7commplus_client *client, uint16_t function, const s7cp_buf *payload,
                                      size_t integrity_tail, s7cp_buf *reply);
/* Whether the last reply was a generic ERROR frame, a refusal whatever its payload decodes to. */
int s7cp_client_error_reply(const s7commplus_client *client);
/* The ObjectQualifier layout of data requests. */
uint8_t s7cp_client_qualifier_version(const s7commplus_client *client);
/* The size of the frames a request with a payload of this size takes, and its limit (0: none). */
size_t s7cp_client_request_size(const s7commplus_client *client, size_t payload_size);
size_t s7cp_client_request_limit(const s7commplus_client *client);
/* The object that subscriptions are created in, 0 when the PLC named none. */
uint32_t s7cp_client_subscription_container(const s7commplus_client *client);

/* An auto-reconnecting read: 1 when this call is the outermost one and must run the read
 * through RETRY_READ, 0 when the read just runs. */
int s7cp_client_retry_begin(s7commplus_client *client);
/* Reconnect for the retry of a read that ended with `*status`; 1 to retry. */
int s7cp_client_recover(s7commplus_client *client, s7commplus_status *status);
void s7cp_client_retry_end(s7commplus_client *client);

/* At the top of a read that auto-reconnect retries: runs `call` (the function itself, which
 * then runs its body), and once more on a new session when it lost the connection. */
#define RETRY_READ(client, call)                                                                                     \
    do {                                                                                                             \
        if (s7cp_client_retry_begin(client)) {                                                                       \
            s7commplus_status retry_status_ = (call);                                                                \
            if (s7cp_client_recover((client), &retry_status_)) retry_status_ = (call);                               \
            s7cp_client_retry_end(client);                                                                           \
            return retry_status_;                                                                                    \
        }                                                                                                            \
    } while (0)

/* A block watch: its subscription, its job and the reference that takes credit. */
typedef struct s7cp_block_watch {
    uint32_t id, job, reference;
} s7cp_block_watch;

s7commplus_status s7cp_client_add_watch(s7commplus_client *client, s7cp_block_watch watch);
/* 0 without such a watch. */
int s7cp_client_find_watch(const s7commplus_client *client, uint32_t id, s7cp_block_watch *watch);
/* Forget a watch and drop its reports, those still on their way too. */
void s7cp_client_forget_watch(s7commplus_client *client, uint32_t id);
/* The next report of a watch, from its opcode; free `frame` after S7COMMPLUS_OK. Notifications
 * of subscriptions are kept for their receivers. */
s7commplus_status s7cp_client_next_watch_frame(s7commplus_client *client, uint32_t id, int timeout_ms, s7cp_buf *frame);

/* Find a block among the program objects by name or, when `name` is NULL, by number; 0 when
 * there is none. An FB or FC that is not there may be a system block. */
int s7cp_find_block(const s7commplus_program_object *objects, size_t count, s7commplus_block_type type, const char *name,
                    uint32_t number, uint32_t *rid);

#endif
