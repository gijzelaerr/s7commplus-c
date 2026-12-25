/* The V1 SessionKey cryptography and request payloads against known answers recorded from
 * s7commplus (tests/data/session_key_vectors.txt, written by
 * integration/session_key_vectors.py), the split-reply HMAC chains, and where replies
 * carry their IntegrityId. usage: test_session_key VECTORS */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "codec.h"
#include "crypto.h"
#include "keyed.h"
#include "session_key.h"

static int failures = 0;
static int cases = 0;

#define CHECK(condition)                                                                  \
    do {                                                                                  \
        if (!(condition)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            failures++;                                                                   \
        }                                                                                 \
    } while (0)

#define MAX_FIELDS 12
#define MAX_FIELD 1024

typedef struct field {
    const char *text;
    uint8_t bytes[MAX_FIELD];
    size_t size;
} field;

static size_t from_hex(const char *hex, uint8_t *out, size_t capacity) {
    size_t size = strlen(hex) / 2;
    if (size > capacity) size = capacity;
    for (size_t index = 0; index < size; index++) {
        unsigned value = 0;
        sscanf(hex + 2 * index, "%2x", &value);
        out[index] = (uint8_t)value;
    }
    return size;
}

static int equal(const uint8_t *a, const field *expected, size_t size) {
    return expected->size == size && memcmp(a, expected->bytes, size) == 0;
}

static int buf_equal(const s7cp_buf *buf, const field *expected) {
    return !buf->failed && equal(buf->data, expected, buf->size);
}

static uint64_t le64(const uint8_t *p) {
    uint64_t value = 0;
    for (int i = 7; i >= 0; i--) value = value << 8 | p[i];
    return value;
}

static void check_line(const char *kind, field *f, size_t n) {
    cases++;
    if (strcmp(kind, "present") == 0 && n == 3) {
        uint64_t block = le64(f[0].bytes);
        uint16_t high = (uint16_t)(f[1].bytes[0] << 8 | f[1].bytes[1]);
        uint64_t low = 0;
        for (int i = 2; i < 10; i++) low = low << 8 | f[1].bytes[i];
        CHECK(s7cp_present_encrypt(block, high, low) == le64(f[2].bytes));
    } else if (strcmp(kind, "curve") == 0 && n == 3) {
        uint8_t out[20];
        s7cp_curve_x_multiply(f[0].bytes, f[1].bytes, out);
        CHECK(equal(out, &f[2], 20));
    } else if (strcmp(kind, "checksum") == 0 && n == 3) {
        uint8_t out[16];
        s7cp_checksum_multiply(f[0].bytes, f[1].bytes, out);
        CHECK(equal(out, &f[2], 16));
    } else if (strcmp(kind, "fingerprint") == 0 && n == 2) {
        uint8_t out[8];
        s7cp_fingerprint_challenge(f[0].bytes, out);
        CHECK(equal(out, &f[1], 8));
    } else if (strcmp(kind, "session_key") == 0 && n == 3) {
        uint8_t out[24];
        s7cp_derive_session_key(f[0].bytes, f[1].bytes, out);
        CHECK(equal(out, &f[2], 24));
    } else if (strcmp(kind, "key_id") == 0 && n == 2) {
        uint8_t out[8];
        s7cp_key_id(f[0].bytes, out);
        CHECK(equal(out, &f[1], 8));
    } else if (strcmp(kind, "legitimation_key") == 0 && n == 2) {
        uint8_t out[24];
        s7cp_legitimation_challenge_key(f[0].bytes, out);
        CHECK(equal(out, &f[1], 24));
    } else if (strcmp(kind, "blob") == 0 && n == 9) {
        int family;
        char canonical[20];
        CHECK(s7cp_parse_key_fingerprint(f[0].text, &family, canonical));
        const uint8_t *public_key = s7cp_public_key(f[0].text);
        CHECK(public_key != NULL);
        if (public_key == NULL) return;
        s7cp_blob_draws draws;
        memcpy(draws.key1, f[2].bytes, 24);
        memcpy(draws.key2, f[3].bytes, 24);
        memcpy(draws.iv, f[4].bytes, 16);
        memcpy(draws.blinding, f[5].bytes, 20);
        memcpy(draws.prng2, f[6].bytes, 20);
        uint8_t blob[S7CP_SECURITY_KEY_BLOB_SIZE], key[24];
        CHECK(s7cp_build_security_key_blob(family, public_key, f[1].bytes, f[1].size, &draws, blob, key) ==
              S7COMMPLUS_OK);
        CHECK(equal(blob, &f[7], sizeof blob));
        CHECK(equal(key, &f[8], sizeof key));
    } else if (strcmp(kind, "legitimation_blob") == 0 && n == 8) {
        int family;
        char canonical[20], password[256] = "";
        CHECK(s7cp_parse_key_fingerprint(f[0].text, &family, canonical));
        const uint8_t *public_key = s7cp_public_key(f[0].text);
        if (public_key == NULL) return;
        if (strcmp(f[3].text, "-") != 0) {
            size_t size = from_hex(f[3].text, (uint8_t *)password, sizeof password - 1);
            password[size] = '\0';
        }
        s7cp_legitimation_draws draws;
        memcpy(draws.iv, f[4].bytes, 16);
        memcpy(draws.blinding, f[5].bytes, 20);
        memcpy(draws.prng2, f[6].bytes, 20);
        uint8_t blob[S7CP_LEGITIMATION_BLOB_SIZE];
        CHECK(s7cp_build_legitimation_blob(family, public_key, f[1].bytes, f[1].size, f[2].bytes, password, &draws,
                                           blob) == S7COMMPLUS_OK);
        CHECK(equal(blob, &f[7], sizeof blob));
    } else if (strcmp(kind, "wire") == 0 && n == 11) {
        int family;
        char canonical[20];
        CHECK(s7cp_parse_key_fingerprint(f[0].text, &family, canonical));
        const uint8_t *public_key = s7cp_public_key(f[0].text);
        if (public_key == NULL) return;
        uint32_t session_id = (uint32_t)strtoul(f[1].text, NULL, 16);
        s7cp_buf security_key, out;
        s7cp_buf_init(&security_key);
        s7cp_buf_init(&out);
        s7cp_encode_security_key(&security_key, family, public_key, f[3].bytes, f[2].bytes, f[2].size);
        CHECK(buf_equal(&security_key, &f[5]));
        s7cp_encode_keyed_session_setup(&out, session_id, f[4].bytes, f[4].size, security_key.data, security_key.size,
                                        0);
        CHECK(buf_equal(&out, &f[6]));
        s7cp_buf_clear(&out);
        s7cp_encode_session_activation(&out, session_id, 3);
        CHECK(buf_equal(&out, &f[7]));
        s7cp_buf_clear(&out);
        s7cp_encode_keyed_challenge_read(&out, family, session_id, 4);
        CHECK(buf_equal(&out, &f[8]));
        s7cp_buf_clear(&out);
        uint8_t blob[248];
        for (int i = 0; i < 248; i++) blob[i] = (uint8_t)i;
        s7cp_encode_keyed_legitimation(&out, session_id, blob, sizeof blob);
        CHECK(buf_equal(&out, &f[9]));
        s7cp_buf_clear(&out);
        s7cp_encode_set_variable(&out, session_id, S7CP_ID_SESSION_SETUP_SECURITY_KEY, security_key.data,
                                 security_key.size);
        CHECK(buf_equal(&out, &f[10]));
        s7cp_buf_free(&security_key);
        s7cp_buf_free(&out);
    } else if ((strcmp(kind, "p256") == 0 || strcmp(kind, "p256_x") == 0) && n == 3) {
        uint8_t out[64];
        const uint8_t *point = strcmp(f[1].text, "-") == 0 ? NULL : f[1].bytes;
        CHECK(s7cp_p256_valid_scalar(f[0].bytes));
        CHECK(s7cp_p256_multiply(f[0].bytes, point, out) == S7COMMPLUS_OK);
        CHECK(equal(out, &f[2], f[2].size));
    } else if (strcmp(kind, "plcsim_blob") == 0 && n == 8) {
        const uint8_t *public_key = s7cp_public_key(f[0].text);
        CHECK(public_key != NULL);
        if (public_key == NULL) return;
        s7cp_plcsim_draws draws;
        memcpy(draws.key1, f[2].bytes, 24);
        memcpy(draws.key2, f[3].bytes, 24);
        memcpy(draws.iv, f[4].bytes, 16);
        memcpy(draws.scalar, f[5].bytes, 32);
        uint8_t blob[S7CP_PLCSIM_BLOB_SIZE], key[24];
        CHECK(s7cp_build_plcsim_blob(public_key, f[1].bytes, f[1].size, &draws, blob, key) == S7COMMPLUS_OK);
        CHECK(equal(blob, &f[6], sizeof blob));
        CHECK(equal(key, &f[7], sizeof key));
    } else if (strcmp(kind, "plcsim_legitimation_blob") == 0 && n == 7) {
        char password[256] = "";
        const uint8_t *public_key = s7cp_public_key(f[0].text);
        CHECK(public_key != NULL);
        if (public_key == NULL) return;
        if (strcmp(f[3].text, "-") != 0) {
            size_t size = from_hex(f[3].text, (uint8_t *)password, sizeof password - 1);
            password[size] = '\0';
        }
        s7cp_plcsim_legitimation_draws draws;
        memcpy(draws.iv, f[4].bytes, 16);
        memcpy(draws.scalar, f[5].bytes, 32);
        uint8_t blob[S7CP_PLCSIM_LEGITIMATION_BLOB_SIZE];
        CHECK(s7cp_build_plcsim_legitimation_blob(public_key, f[1].bytes, f[1].size, f[2].bytes, password,
                                                  strlen(password), &draws,
                                                  blob) == S7COMMPLUS_OK);
        CHECK(equal(blob, &f[6], sizeof blob));
    } else if (strcmp(kind, "plcsim_security_key") == 0 && n == 4) {
        const uint8_t *public_key = s7cp_public_key(f[0].text);
        if (public_key == NULL) return;
        s7cp_buf out;
        s7cp_buf_init(&out);
        s7cp_encode_security_key(&out, S7CP_KEY_FAMILY_PLCSIM, public_key, f[2].bytes, f[1].bytes, f[1].size);
        CHECK(buf_equal(&out, &f[3]));
        s7cp_buf_free(&out);
    } else if (strcmp(kind, "plcsim_version") == 0 && n == 2) {
        s7cp_buf out;
        s7cp_buf_init(&out);
        int empty = strcmp(f[0].text, "-") == 0;
        s7cp_append_plcsim_session_version(&out, empty ? NULL : f[0].bytes, empty ? 0 : f[0].size);
        CHECK(strcmp(f[1].text, "-") == 0 ? out.size == 0 : buf_equal(&out, &f[1]));
        s7cp_buf_free(&out);
    } else {
        fprintf(stderr, "unknown vector kind %s with %zu fields\n", kind, n);
        failures++;
    }
}

static void check_vectors(const char *path) {
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        failures++;
        return;
    }
    static char line[8192];
    static field fields[MAX_FIELDS];
    while (fgets(line, sizeof line, file) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        char *kind = strtok(line, " ");
        if (kind == NULL) continue;
        size_t n = 0;
        char *token;
        while ((token = strtok(NULL, " ")) != NULL && n < MAX_FIELDS) {
            fields[n].text = token;
            fields[n].size = from_hex(token, fields[n].bytes, MAX_FIELD);
            n++;
        }
        check_line(kind, fields, n);
    }
    fclose(file);
}

/* A reply split into fragments, sealed as a PLC does with one of the three chains. */
static void seal_fragments(const uint8_t key[24], const uint8_t *data, size_t size, size_t piece, int chain,
                           s7cp_buf *out, size_t *offsets, size_t *count) {
    uint8_t inner[32], outer[32], last[32];
    uint64_t inner_count = 64, outer_count = 64;
    *count = 0;
    for (size_t start = 0; start < size; start += piece) {
        size_t length = size - start < piece ? size - start : piece;
        const uint8_t *part = data + start;
        uint8_t mac[32];
        if (start == 0 || chain == 1) {
            s7cp_hmac_sha256(key, 24, part, length, mac);
            if (start == 0) {
                uint8_t block[64 + 64];
                for (int i = 0; i < 64; i++) block[i] = (uint8_t)((i < 24 ? key[i] : 0) ^ 0x36u);
                memcpy(block + 64, part, length);
                s7cp_sha256(block, 64 + length, inner);
                memcpy(outer, mac, 32);
                inner_count += length;
                outer_count += 32;
            }
        } else if (chain == 2) {
            inner_count += length;
            outer_count += 32;
            s7cp_sha256_resume(inner, part, length, inner_count, inner);
            s7cp_sha256_resume(outer, inner, 32, outer_count, outer);
            memcpy(mac, outer, 32);
        } else {
            uint8_t joined[32 + 64];
            memcpy(joined, last, 32);
            memcpy(joined + 32, part, length);
            s7cp_hmac_sha256(key, 24, joined, 32 + length, mac);
        }
        memcpy(last, mac, 32);
        offsets[(*count)++] = out->size;
        s7cp_buf_u8(out, 0x20);
        s7cp_buf_append(out, mac, 32);
        s7cp_buf_append(out, part, length);
    }
    offsets[*count] = out->size;
}

static void check_fragment_chains(void) {
    uint8_t key[24], data[200];
    for (int i = 0; i < 24; i++) key[i] = (uint8_t)(100 + i);
    for (int i = 0; i < 200; i++) data[i] = (uint8_t)(i * 7);
    for (int chain = 1; chain <= 3; chain++) {
        s7cp_buf sealed;
        s7cp_buf_init(&sealed);
        size_t offsets[64], count;
        seal_fragments(key, data, sizeof data, 8 + (size_t)chain * 5, chain, &sealed, offsets, &count);
        s7cp_fragment_verifier verifier;
        s7cp_fragment_verifier_init(&verifier, key, S7CP_KEY_FAMILY_S7_1200);
        uint8_t opened[200];
        size_t opened_size = 0;
        int ok = 1;
        for (size_t i = 0; i < count; i++) {
            const uint8_t *part;
            size_t size;
            if (s7cp_fragment_verifier_open(&verifier, sealed.data + offsets[i], offsets[i + 1] - offsets[i], &part,
                                            &size) != S7COMMPLUS_OK) {
                ok = 0;
                break;
            }
            memcpy(opened + opened_size, part, size);
            opened_size += size;
        }
        CHECK(ok && opened_size == sizeof data && memcmp(opened, data, sizeof data) == 0);
        /* A changed byte in the last fragment fails. */
        sealed.data[sealed.size - 1] ^= 1;
        s7cp_fragment_verifier_init(&verifier, key, S7CP_KEY_FAMILY_S7_1200);
        s7commplus_status last = S7COMMPLUS_OK;
        for (size_t i = 0; i < count; i++) {
            const uint8_t *part;
            size_t size;
            last = s7cp_fragment_verifier_open(&verifier, sealed.data + offsets[i], offsets[i + 1] - offsets[i], &part,
                                               &size);
            if (last != S7COMMPLUS_OK) break;
        }
        CHECK(last == S7COMMPLUS_ERR_INTEGRITY);
        sealed.data[sealed.size - 1] ^= 1;
        /* Only an S7-1200 may send independent fragments; the other two chains open for every family. */
        const int others[] = {S7CP_KEY_FAMILY_S7_1500, S7CP_KEY_FAMILY_PLCSIM};
        for (int f = 0; f < 2; f++) {
            s7cp_fragment_verifier_init(&verifier, key, others[f]);
            const uint8_t *part;
            size_t size;
            CHECK(s7cp_fragment_verifier_open(&verifier, sealed.data, offsets[1], &part, &size) == S7COMMPLUS_OK);
            CHECK(s7cp_fragment_verifier_open(&verifier, sealed.data + offsets[1], offsets[2] - offsets[1], &part,
                                              &size) == (chain == 1 ? S7COMMPLUS_ERR_INTEGRITY : S7COMMPLUS_OK));
        }
        s7cp_buf_free(&sealed);
    }
}

static void check_reply_ids(void) {
    /* GetVarSubStreamed, GetMultiVariables and Explore carry the id after the body. */
    CHECK(s7cp_keyed_id_follows_body(S7CP_KEY_FAMILY_S7_1200, S7CP_FN_GET_VAR_SUBSTREAMED));
    CHECK(s7cp_keyed_id_follows_body(S7CP_KEY_FAMILY_S7_1500, S7CP_FN_GET_MULTI_VARIABLES));
    CHECK(s7cp_keyed_id_follows_body(S7CP_KEY_FAMILY_S7_1500, S7CP_FN_DELETE_OBJECT));
    CHECK(!s7cp_keyed_id_follows_body(S7CP_KEY_FAMILY_S7_1200, S7CP_FN_DELETE_OBJECT));
    static const uint8_t reply[] = {0x85, 0x01, 0x00, 0x00};
    CHECK(s7cp_keyed_reply_id_size(S7CP_KEY_FAMILY_S7_1200, S7CP_FN_DELETE_OBJECT, reply, sizeof reply) == 2);
    CHECK(s7cp_keyed_reply_id_size(S7CP_KEY_FAMILY_S7_1500, S7CP_FN_DELETE_OBJECT, reply, sizeof reply) == 0);
}

static void check_legitimation_outcomes(void) {
    uint64_t value;
    /* IntegrityId 5, then return value 0: accepted. */
    static const uint8_t accepted[] = {0x05, 0x00};
    CHECK(s7cp_keyed_legitimation_outcome_of(accepted, 2, accepted + 1, 1, &value) == S7CP_KEYED_LEGITIMATION_ACCEPTED);
    /* A negative return value whose low word is -118: the wrong password. */
    s7cp_buf wrong;
    s7cp_buf_init(&wrong);
    s7cp_buf_vlq_u64(&wrong, 0x8000000000000000ull | 0xff8aull);
    CHECK(s7cp_keyed_legitimation_outcome_of(wrong.data, wrong.size, wrong.data, wrong.size, &value) ==
          S7CP_KEYED_LEGITIMATION_WRONG_PASSWORD);
    s7cp_buf_clear(&wrong);
    s7cp_buf_vlq_u64(&wrong, 0x8000000000000000ull | 0x0011ull);
    CHECK(s7cp_keyed_legitimation_outcome_of(wrong.data, wrong.size, wrong.data, wrong.size, &value) ==
          S7CP_KEYED_LEGITIMATION_REFUSED);
    s7cp_buf_free(&wrong);
}

static void check_p256(void) {
    uint8_t scalar[32] = {0}, out[64], point[64];
    CHECK(!s7cp_p256_valid_scalar(scalar));
    scalar[31] = 1;
    CHECK(s7cp_p256_valid_scalar(scalar));
    /* 1 * G is G; a point off the curve and coordinates of p or more are refused. */
    CHECK(s7cp_p256_multiply(scalar, NULL, out) == S7COMMPLUS_OK);
    CHECK(out[0] == 0x6b && out[31] == 0x96 && out[32] == 0x4f && out[63] == 0xf5);
    memcpy(point, out, 64);
    point[63] ^= 1;
    CHECK(s7cp_p256_multiply(scalar, point, out) == S7COMMPLUS_ERR_ARGUMENT);
    memset(point, 0xff, 64);
    CHECK(s7cp_p256_multiply(scalar, point, out) == S7COMMPLUS_ERR_ARGUMENT);
    memset(scalar, 0xff, 32);
    CHECK(!s7cp_p256_valid_scalar(scalar));
    /* The order itself is out of range; order - 1 is the last valid scalar. */
    static const uint8_t order[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
                                      0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
                                      0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};
    memcpy(scalar, order, 32);
    CHECK(!s7cp_p256_valid_scalar(scalar));
    scalar[31]--;
    CHECK(s7cp_p256_valid_scalar(scalar));
    /* A blob for a key off the curve, or with a short challenge, is refused. */
    s7cp_plcsim_draws draws;
    memset(&draws, 7, sizeof draws);
    uint8_t blob[S7CP_PLCSIM_BLOB_SIZE], key[24], challenge[20] = {0};
    CHECK(s7cp_build_plcsim_blob(point, challenge, sizeof challenge, &draws, blob, key) == S7COMMPLUS_ERR_ARGUMENT);
    const uint8_t *public_key = s7cp_public_key("03:09013727CCBFBF3C");
    CHECK(s7cp_build_plcsim_blob(public_key, challenge, 17, &draws, blob, key) == S7COMMPLUS_ERR_ARGUMENT);
    CHECK(s7cp_build_plcsim_blob(public_key, challenge, sizeof challenge, &draws, blob, key) == S7COMMPLUS_OK);
    memset(draws.scalar, 0, sizeof draws.scalar);
    CHECK(s7cp_build_plcsim_blob(public_key, challenge, sizeof challenge, &draws, blob, key) == S7COMMPLUS_ERR_ARGUMENT);
}

static void check_keys(void) {
    const char *names[32];
    CHECK(s7cp_family_fingerprints(S7CP_KEY_FAMILY_S7_1200, names, 32) == 3);
    CHECK(s7cp_family_fingerprints(S7CP_KEY_FAMILY_S7_1500, names, 32) == 13);
    CHECK(s7cp_public_key("01:bd426b091f08731a") != NULL);
    CHECK(s7cp_public_key("01:0000000000000000") == NULL);
    CHECK(s7cp_family_fingerprints(S7CP_KEY_FAMILY_PLCSIM, names, 32) == 9);
    CHECK(s7cp_public_key("03:09013727CCBFBF3C") != NULL);
    CHECK(s7cp_public_key_size(S7CP_KEY_FAMILY_PLCSIM) == 64 && s7cp_public_key_size(S7CP_KEY_FAMILY_S7_1200) == 40);
    int family;
    char canonical[20];
    CHECK(!s7cp_parse_key_fingerprint("01", &family, canonical));
    CHECK(!s7cp_parse_key_fingerprint("01-BD426B091F08731A", &family, canonical));
    uint8_t random[32] = {0}, zero[32] = {0};
    CHECK(s7cp_random(random, sizeof random) == S7COMMPLUS_OK && memcmp(random, zero, 32) != 0);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: test_session_key VECTORS\n");
        return 2;
    }
    check_vectors(argv[1]);
    check_fragment_chains();
    check_reply_ids();
    check_legitimation_outcomes();
    check_keys();
    check_p256();
    if (cases < 100) {
        fprintf(stderr, "only %d vectors\n", cases);
        failures++;
    }
    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("session key: %d vectors and all checks passed\n", cases);
    return 0;
}
