/* The stress client integration/stress.py runs: HOST PORT SECONDS SEED. It writes and reads back data, reads
 * several items at once and asks for CPU information until SECONDS have passed, connects again when the
 * connection is gone, and prints what happened as one line of JSON. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#include "s7commplus/client.h"

#define DB 2
#define DB_SIZE 65536u
#define LONGEST 700u

static double now_ms(void) {
#ifdef _WIN32
    return (double)GetTickCount64();
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
#endif
}

static void pause_ms(int ms) {
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec t = {0, ms * 1000000L};
    nanosleep(&t, NULL);
#endif
}

static uint32_t state = 1;

static uint32_t below(uint32_t bound) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state % bound;
}

/* What the last successful write left in the DB. */
static uint8_t written[LONGEST];
static uint32_t start_at, length;
static unsigned long mismatches, wrong_size;

static s7commplus_status write_and_read(s7commplus_client *client) {
    uint8_t back[LONGEST];
    length = 0;
    uint32_t n = 1 + below(LONGEST);
    start_at = below(DB_SIZE - n);
    for (uint32_t i = 0; i < n; i++) {
        written[i] = (uint8_t)below(256);
    }
    s7commplus_status status = s7commplus_db_write(client, DB, start_at, written, n);
    if (status != S7COMMPLUS_OK) {
        return status;
    }
    length = n;
    status = s7commplus_db_read(client, DB, start_at, back, n);
    if (status == S7COMMPLUS_OK && memcmp(back, written, n) != 0) {
        mismatches++;
    }
    return status;
}

static s7commplus_status read_items(s7commplus_client *client) {
    if (length < 8) {
        return write_and_read(client);
    }
    uint8_t back[5][200];
    uint32_t offsets[5];
    s7commplus_db_item items[5];
    for (int i = 0; i < 5; i++) {
        uint32_t size = 1 + below(length < 200 ? length : 200);
        offsets[i] = below(length - size + 1);
        items[i] = (s7commplus_db_item){DB, start_at + offsets[i], back[i], size, 0, 0};
    }
    s7commplus_status status = s7commplus_db_read_multi(client, items, 5);
    for (int i = 0; status == S7COMMPLUS_OK && i < 5; i++) {
        if (items[i].length != items[i].size) {
            wrong_size++;
        } else if (memcmp(back[i], written + offsets[i], items[i].size) != 0) {
            mismatches++;
            break;
        }
    }
    return status;
}

static s7commplus_status information(s7commplus_client *client) {
    s7commplus_cpu_state cpu;
    uint64_t nanoseconds;
    s7commplus_program_object *blocks = NULL;
    size_t count = 0;
    switch (below(3)) {
    case 0:
        return s7commplus_get_cpu_state(client, &cpu);
    case 1:
        return s7commplus_get_plc_time(client, &nanoseconds);
    default: {
        s7commplus_status status = s7commplus_list_datablocks(client, &blocks, &count);
        if (status == S7COMMPLUS_OK) s7commplus_program_objects_free(blocks, count);
        return status;
    }
    }
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s HOST PORT SECONDS SEED\n", argv[0]);
        return 2;
    }
    s7commplus_connect_options options;
    s7commplus_connect_options_init(&options);
    options.host = argv[1];
    options.port = (uint16_t)atoi(argv[2]);
    options.timeout_ms = 2000;
    options.request_timeout_ms = 500;
    /* The session STRESS_SESSION names: plain, sessionkey or tls:SHA256. */
    const char *session = getenv("STRESS_SESSION");
    uint8_t key2[24];
    for (int i = 0; i < 24; i++) key2[i] = (uint8_t)(100 + i);
    if (session && strncmp(session, "tls:", 4) == 0) {
        options.use_tls = 1;
        options.tls_cert_fingerprint = session + 4;
    } else if (session && strcmp(session, "sessionkey") == 0) {
        options.test_key2 = key2;
    }
    double end = now_ms() + atof(argv[3]) * 1e3;
    state = (uint32_t)atoi(argv[4]) * 2654435761u | 1u;
    unsigned long ok = 0, errors = 0, connects = 0;
    double slowest = 0;
    bool recovered = false;
    s7commplus_client *client = s7commplus_client_new();
    /* One item in each request, so that one read has several of them on their way at once. */
    if (client != NULL) s7commplus_client_set_batch_limits(client, 1, 900);
    while (client != NULL && now_ms() < end) {
        double began = now_ms();
        s7commplus_status status;
        if (!s7commplus_client_connected(client)) {
            connects++;
            status = s7commplus_client_connect(client, &options);
        } else {
            uint32_t choice = below(500);
            if (choice == 0) {
                s7commplus_client_disconnect(client);
                continue;
            }
            status = choice < 250 ? write_and_read(client) : choice < 400 ? read_items(client) : information(client);
        }
        double took = now_ms() - began;
        slowest = took > slowest ? took : slowest;
        recovered = status == S7COMMPLUS_OK;
        if (status == S7COMMPLUS_OK) {
            ok++;
        } else {
            errors++;
            fprintf(stderr, "%s\n", s7commplus_status_string(status));
            pause_ms(10);
        }
    }
    s7commplus_client_free(client);
    printf("{\"ok\": %lu, \"errors\": %lu, \"connects\": %lu, \"mismatches\": %lu, \"wrong_size\": %lu, \"unexpected\": [], "
           "\"slowest_ms\": %.0f, \"recovered\": %s}\n",
           ok, errors, connects, mismatches, wrong_size, slowest, recovered ? "true" : "false");
    return 0;
}
