/* The comment resolver without the (LGPL, not shipped) preset dictionaries: object-tree
 * errors, empty results and the lookups' edge cases. integration/comments_test.py compares
 * resolved comments with the Python client's, with the real dictionaries. */
#include <stdio.h>
#include <string.h>

#include "s7commplus/comments.h"

static int failures;
#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            failures++;                                                     \
        }                                                                   \
    } while (0)

int main(void) {
    s7commplus_comments comments;
    /* The program object, holding DB1 with a name and a BLOB that is no zlib stream. */
    static const unsigned char reply[] = {
        0x00, 0xa1, 0x00, 0x00, 0x00, 0x03, 0x93, 0x58, 0x00, 0x00,                 /* PLCProgram */
        0xa1, 0x8a, 0x0e, 0x00, 0x01, 0x94, 0x0e, 0x00, 0x00,                       /* DB1 */
        0xa3, 0x69, 0x00, 0x15, 0x03, 'D', 'B', '1',                                /* its name */
        0xa3, 0x93, 0x70, 0x00, 0x14, 0x00, 0x03, 0x78, 0x7d, 0x00,                 /* a document */
        0xa2, 0xa2};
    CHECK(s7commplus_collect_comments(reply, sizeof reply, 10, 64, &comments) == S7COMMPLUS_OK);
    CHECK(comments.count == 0 && comments.language_count == 0);
    CHECK(s7commplus_comments_get(&comments, "DB1.x") == NULL);
    CHECK(s7commplus_comments_find(&comments, "DB1.x[1]", NULL) == NULL);
    CHECK(s7commplus_comments_find(&comments, "DB1.x", "en-US") == NULL);
    s7commplus_comment_text texts[1];
    CHECK(s7commplus_comments_languages(&comments, "DB1.x", texts, 1) == 0);
    s7commplus_comments_free(&comments);
    s7commplus_comments_free(&comments); /* freeing twice is harmless */

    /* Cut inside an object header or a value: malformed, as the reference raises. */
    for (size_t cut = 1; cut < sizeof reply; cut++) {
        s7commplus_status status = s7commplus_collect_comments(reply, cut, 10, 64, &comments);
        /* where the Python client raises; a string cut short is returned short */
        int inside_value = (cut >= 2 && cut <= 9) || (cut >= 11 && cut <= 18) || (cut >= 20 && cut <= 23) ||
                           (cut >= 28 && cut <= 36);
        if (inside_value) CHECK(status == S7COMMPLUS_ERR_MALFORMED);
        else CHECK(status == S7COMMPLUS_OK && comments.count == 0);
        s7commplus_comments_free(&comments);
    }
    /* No return value, no object, a NULL result. */
    CHECK(s7commplus_collect_comments(reply, 0, 10, 64, &comments) == S7COMMPLUS_ERR_MALFORMED);
    CHECK(s7commplus_collect_comments((const unsigned char *)"\x00", 1, 10, 64, &comments) == S7COMMPLUS_OK);
    CHECK(comments.count == 0);
    s7commplus_comments_free(&comments);
    CHECK(s7commplus_collect_comments(reply, sizeof reply, 10, 64, NULL) == S7COMMPLUS_ERR_ARGUMENT);
    CHECK(s7commplus_comments_find(NULL, "x", NULL) == NULL);
    CHECK(s7commplus_comment_attributes[0] == 233 && s7commplus_comment_attributes[2] == 2546);

    if (failures == 0) puts("comments tests passed");
    return failures != 0;
}
