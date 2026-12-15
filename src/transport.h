/* Internal: TCP, RFC 1006 TPKT and ISO 8073 class 0 COTP. */
#ifndef S7COMMPLUS_TRANSPORT_H
#define S7COMMPLUS_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"
#include "s7commplus/status.h"

#ifdef _WIN32
#include <winsock2.h>
typedef SOCKET s7cp_socket;
#define S7CP_INVALID_SOCKET INVALID_SOCKET
#else
typedef int s7cp_socket;
#define S7CP_INVALID_SOCKET (-1)
#endif

typedef struct s7cp_transport {
    s7cp_socket fd;
    int connected;
    uint16_t src_ref;
    uint16_t dst_ref;
    size_t pdu_size;
} s7cp_transport;

/* Milliseconds of a monotonic clock. */
int64_t s7cp_now_ms(void);
/* Wait this many milliseconds. */
void s7cp_sleep_ms(int milliseconds);

void s7cp_transport_init(s7cp_transport *transport);
/* TCP connect and the COTP connection request with the given TSAPs, by the deadline. */
s7commplus_status s7cp_transport_connect(s7cp_transport *transport, const char *host, uint16_t port,
                                         uint16_t local_tsap, const uint8_t *remote_tsap, size_t remote_tsap_size,
                                         int64_t deadline_ms, char *error, size_t error_size);
/* Send `size` bytes in one COTP data TPDU. */
s7commplus_status s7cp_transport_send(s7cp_transport *transport, const uint8_t *data, size_t size, int64_t deadline_ms);
/* Receive one COTP data TPDU and append its user data to `out`. */
s7commplus_status s7cp_transport_recv(s7cp_transport *transport, s7cp_buf *out, int64_t deadline_ms);
/* Wait until the socket has bytes to read: OK, or S7COMMPLUS_ERR_TIMEOUT at the deadline
 * (nothing is read either way). */
s7commplus_status s7cp_transport_wait_readable(s7cp_transport *transport, int64_t deadline_ms);
/* Send a COTP disconnect request (best effort) and close the socket. */
void s7cp_transport_close(s7cp_transport *transport);

#endif
