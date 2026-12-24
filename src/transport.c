#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include "transport.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#endif

#define COTP_CR 0xe0u
#define COTP_CC 0xd0u
#define COTP_DR 0x80u
#define COTP_DT 0xf0u

int64_t s7cp_now_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
#endif
}

void s7cp_sleep_ms(int milliseconds) {
    if (milliseconds <= 0) return;
#ifdef _WIN32
    Sleep((DWORD)milliseconds);
#else
    struct timespec delay;
    delay.tv_sec = milliseconds / 1000;
    delay.tv_nsec = (long)(milliseconds % 1000) * 1000000L;
    while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
    }
#endif
}

static int remaining_ms(int64_t deadline_ms) {
    int64_t left = deadline_ms - s7cp_now_ms();
    if (left < 0) return 0;
    if (left > 0x7fffffff) return 0x7fffffff;
    return (int)left;
}

static void close_socket(s7cp_socket fd) {
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
}

/* Wait until the socket is readable (or writable); 1 when ready, 0 on timeout, -1 on error. */
static int wait_socket(s7cp_socket fd, int for_write, int64_t deadline_ms) {
    for (;;) {
        int timeout = remaining_ms(deadline_ms);
#ifdef _WIN32
        WSAPOLLFD entry;
        entry.fd = fd;
        entry.events = for_write ? POLLWRNORM : POLLRDNORM;
        entry.revents = 0;
        int result = WSAPoll(&entry, 1, timeout);
        if (result < 0) return -1;
#else
        struct pollfd entry;
        entry.fd = fd;
        entry.events = for_write ? POLLOUT : POLLIN;
        entry.revents = 0;
        int result = poll(&entry, 1, timeout);
        if (result < 0 && errno == EINTR) continue;
        if (result < 0) return -1;
#endif
        if (result == 0) return 0;
        return 1;
    }
}

void s7cp_transport_init(s7cp_transport *transport) {
    transport->fd = S7CP_INVALID_SOCKET;
    transport->connected = 0;
    transport->src_ref = 0x0001;
    transport->dst_ref = 0x0000;
    transport->pdu_size = 1024;
}

static s7commplus_status send_all(s7cp_transport *transport, const uint8_t *data, size_t size, int64_t deadline_ms) {
    size_t sent = 0;
    while (sent < size) {
        int ready = wait_socket(transport->fd, 1, deadline_ms);
        if (ready == 0) return S7COMMPLUS_ERR_TIMEOUT;
        if (ready < 0) return S7COMMPLUS_ERR_IO;
#ifdef _WIN32
        int chunk = size - sent > 0x7fffffff ? 0x7fffffff : (int)(size - sent);
        int result = send(transport->fd, (const char *)data + sent, chunk, 0);
        if (result == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAEWOULDBLOCK) continue;
            return S7COMMPLUS_ERR_IO;
        }
#else
#ifdef MSG_NOSIGNAL
        ssize_t result = send(transport->fd, data + sent, size - sent, MSG_NOSIGNAL);
#else
        ssize_t result = send(transport->fd, data + sent, size - sent, 0);
#endif
        if (result < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return S7COMMPLUS_ERR_IO;
        }
#endif
        sent += (size_t)result;
    }
    return S7COMMPLUS_OK;
}

static s7commplus_status recv_exact(s7cp_transport *transport, uint8_t *data, size_t size, int64_t deadline_ms) {
    size_t received = 0;
    while (received < size) {
        int ready = wait_socket(transport->fd, 0, deadline_ms);
        if (ready == 0) return S7COMMPLUS_ERR_TIMEOUT;
        if (ready < 0) return S7COMMPLUS_ERR_IO;
#ifdef _WIN32
        int chunk = size - received > 0x7fffffff ? 0x7fffffff : (int)(size - received);
        int result = recv(transport->fd, (char *)data + received, chunk, 0);
        if (result == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAEWOULDBLOCK) continue;
            return S7COMMPLUS_ERR_IO;
        }
#else
        ssize_t result = recv(transport->fd, data + received, size - received, 0);
        if (result < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return S7COMMPLUS_ERR_IO;
        }
#endif
        if (result == 0) return S7COMMPLUS_ERR_CLOSED;
        received += (size_t)result;
    }
    return S7COMMPLUS_OK;
}

static s7commplus_status send_tpkt(s7cp_transport *transport, const uint8_t *header, size_t header_size,
                                   const uint8_t *data, size_t size, int64_t deadline_ms) {
    size_t length = 4 + header_size + size;
    if (length > 0xffff) return S7COMMPLUS_ERR_ARGUMENT;
    s7cp_buf frame;
    s7cp_buf_init(&frame);
    s7cp_buf_u8(&frame, 3);
    s7cp_buf_u8(&frame, 0);
    s7cp_buf_u16(&frame, (uint16_t)length);
    s7cp_buf_append(&frame, header, header_size);
    s7cp_buf_append(&frame, data, size);
    s7commplus_status status = frame.failed ? S7COMMPLUS_ERR_NO_MEMORY : send_all(transport, frame.data, frame.size, deadline_ms);
    s7cp_buf_free(&frame);
    return status;
}

/* One TPKT's payload into `out` (cleared first). */
static s7commplus_status recv_tpkt(s7cp_transport *transport, s7cp_buf *out, int64_t deadline_ms) {
    uint8_t header[4];
    S7CP_TRY(recv_exact(transport, header, 4, deadline_ms));
    if (header[0] != 3) return S7COMMPLUS_ERR_PROTOCOL;
    size_t length = s7cp_get_u16(header + 2);
    if (length < 7) return S7COMMPLUS_ERR_PROTOCOL;
    s7cp_buf_clear(out);
    if (!s7cp_buf_reserve(out, length - 4)) return S7COMMPLUS_ERR_NO_MEMORY;
    S7CP_TRY(recv_exact(transport, out->data, length - 4, deadline_ms));
    out->size = length - 4;
    return S7COMMPLUS_OK;
}

static s7commplus_status set_error(char *error, size_t error_size, s7commplus_status status, const char *text) {
    if (error != NULL && error_size > 0) snprintf(error, error_size, "%s", text);
    return status;
}

static void parse_cc_parameters(s7cp_transport *transport, const uint8_t *params, size_t size) {
    size_t offset = 0;
    while (offset + 2 <= size) {
        uint8_t code = params[offset];
        size_t length = params[offset + 1];
        if (offset + 2 + length > size) break;
        const uint8_t *value = params + offset + 2;
        if (code == 0xc0) {
            if (length == 1 && value[0] >= 7 && value[0] <= 13) {
                transport->pdu_size = (size_t)1 << value[0];
            } else if (length == 2) {
                size_t raw = s7cp_get_u16(value);
                if (raw >= 128 && raw <= 8192) transport->pdu_size = raw;
            }
        }
        offset += 2 + length;
    }
}

s7commplus_status s7cp_transport_connect(s7cp_transport *transport, const char *host, uint16_t port,
                                         uint16_t local_tsap, const uint8_t *remote_tsap, size_t remote_tsap_size,
                                         int64_t deadline_ms, char *error, size_t error_size) {
#ifdef _WIN32
    static int started = 0;
    if (!started) {
        WSADATA data;
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return set_error(error, error_size, S7COMMPLUS_ERR_IO, "WSAStartup failed");
        started = 1;
    }
#endif
    if (remote_tsap_size > 255) return S7COMMPLUS_ERR_ARGUMENT;
    char service[8];
    snprintf(service, sizeof service, "%u", (unsigned)port);
    struct addrinfo hints;
    struct addrinfo *addresses = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, service, &hints, &addresses) != 0 || addresses == NULL) {
        return set_error(error, error_size, S7COMMPLUS_ERR_IO, "cannot resolve the host name");
    }
    s7commplus_status status = S7COMMPLUS_ERR_IO;
    const char *message = "TCP connection failed";
    for (struct addrinfo *address = addresses; address != NULL; address = address->ai_next) {
        s7cp_socket fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
        if (fd == S7CP_INVALID_SOCKET) continue;
#ifdef _WIN32
        u_long nonblocking = 1;
        ioctlsocket(fd, FIONBIO, &nonblocking);
        int result = connect(fd, address->ai_addr, (int)address->ai_addrlen);
        int pending = result == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK;
#else
        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int result = connect(fd, address->ai_addr, address->ai_addrlen);
        int pending = result < 0 && errno == EINPROGRESS;
#endif
        if (result == 0 || pending) {
            int ready = result == 0 ? 1 : wait_socket(fd, 1, deadline_ms);
            int socket_error = 0;
            socklen_t length = sizeof socket_error;
            if (ready > 0 && getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&socket_error, &length) == 0 && socket_error == 0) {
                int one = 1;
                setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
#ifdef SO_NOSIGPIPE
                /* macOS: a write after the PLC reset the connection fails instead of raising SIGPIPE. */
                setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof one);
#endif
                transport->fd = fd;
                status = S7COMMPLUS_OK;
                break;
            }
            if (ready == 0) {
                status = S7COMMPLUS_ERR_TIMEOUT;
                message = "TCP connection timed out";
            }
        }
        close_socket(fd);
    }
    freeaddrinfo(addresses);
    if (status != S7COMMPLUS_OK) return set_error(error, error_size, status, message);

    /* COTP connection request: calling TSAP, called TSAP, TPDU size 1024. */
    uint8_t request[7 + 4 + 2 + 255 + 3];
    size_t length = 0;
    request[length++] = 0; /* length indicator, set below */
    request[length++] = COTP_CR;
    s7cp_put_u16(request + length, 0);
    length += 2;
    s7cp_put_u16(request + length, transport->src_ref);
    length += 2;
    request[length++] = 0x00;
    request[length++] = 0xc1;
    request[length++] = 2;
    s7cp_put_u16(request + length, local_tsap);
    length += 2;
    request[length++] = 0xc2;
    request[length++] = (uint8_t)remote_tsap_size;
    memcpy(request + length, remote_tsap, remote_tsap_size);
    length += remote_tsap_size;
    request[length++] = 0xc0;
    request[length++] = 1;
    request[length++] = 0x0a;
    request[0] = (uint8_t)(length - 1);
    status = send_tpkt(transport, request, length, NULL, 0, deadline_ms);
    s7cp_buf reply;
    s7cp_buf_init(&reply);
    if (status == S7COMMPLUS_OK) status = recv_tpkt(transport, &reply, deadline_ms);
    if (status == S7COMMPLUS_OK) {
        if (reply.size < 7 || reply.data[1] != COTP_CC) {
            status = S7COMMPLUS_ERR_PROTOCOL;
            message = "the peer refused the COTP connection";
        } else {
            transport->dst_ref = s7cp_get_u16(reply.data + 4);
            parse_cc_parameters(transport, reply.data + 7, reply.size - 7);
        }
    } else {
        message = status == S7COMMPLUS_ERR_TIMEOUT ? "COTP connection timed out" : "COTP connection failed";
    }
    s7cp_buf_free(&reply);
    if (status != S7COMMPLUS_OK) {
        close_socket(transport->fd);
        transport->fd = S7CP_INVALID_SOCKET;
        return set_error(error, error_size, status, message);
    }
    transport->connected = 1;
    return S7COMMPLUS_OK;
}

s7commplus_status s7cp_transport_send(s7cp_transport *transport, const uint8_t *data, size_t size, int64_t deadline_ms) {
    static const uint8_t header[3] = {2, COTP_DT, 0x80};
    if (!transport->connected) return S7COMMPLUS_ERR_NOT_CONNECTED;
    s7commplus_status status = send_tpkt(transport, header, 3, data, size, deadline_ms);
    if (status != S7COMMPLUS_OK && status != S7COMMPLUS_ERR_ARGUMENT) s7cp_transport_close(transport);
    return status;
}

s7commplus_status s7cp_transport_recv(s7cp_transport *transport, s7cp_buf *out, int64_t deadline_ms) {
    if (!transport->connected) return S7COMMPLUS_ERR_NOT_CONNECTED;
    s7cp_buf tpdu;
    s7cp_buf_init(&tpdu);
    s7commplus_status status = recv_tpkt(transport, &tpdu, deadline_ms);
    if (status == S7COMMPLUS_OK) {
        if (tpdu.size < 3 || tpdu.data[0] != 2 || tpdu.data[1] != COTP_DT || (tpdu.data[2] & 0x7fu) != 0) {
            status = S7COMMPLUS_ERR_PROTOCOL;
        } else {
            s7cp_buf_append(out, tpdu.data + 3, tpdu.size - 3);
            if (out->failed) status = S7COMMPLUS_ERR_NO_MEMORY;
        }
    }
    s7cp_buf_free(&tpdu);
    /* A frame cut off part-way leaves the stream position unknown. */
    if (status != S7COMMPLUS_OK) s7cp_transport_close(transport);
    return status;
}

s7commplus_status s7cp_transport_wait_readable(s7cp_transport *transport, int64_t deadline_ms) {
    if (!transport->connected) return S7COMMPLUS_ERR_NOT_CONNECTED;
    int ready = wait_socket(transport->fd, 0, deadline_ms);
    if (ready < 0) return S7COMMPLUS_ERR_IO;
    return ready ? S7COMMPLUS_OK : S7COMMPLUS_ERR_TIMEOUT;
}

void s7cp_transport_close(s7cp_transport *transport) {
    if (transport->fd == S7CP_INVALID_SOCKET) {
        transport->connected = 0;
        return;
    }
    if (transport->connected) {
        uint8_t request[7];
        request[0] = 6;
        request[1] = COTP_DR;
        s7cp_put_u16(request + 2, transport->dst_ref);
        s7cp_put_u16(request + 4, transport->src_ref);
        request[6] = 0;
        transport->connected = 0;
        send_tpkt(transport, request, 7, NULL, 0, s7cp_now_ms() + 100);
    }
    close_socket(transport->fd);
    transport->fd = S7CP_INVALID_SOCKET;
    transport->connected = 0;
}
