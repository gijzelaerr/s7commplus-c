/**
 * @file comments.h
 * @brief The comments typed in TIA Portal, keyed by the names browsing returns.
 *
 * One EXPLORE of the program returns the name, interface and comments of every block and
 * process area, compressed against the Siemens preset dictionaries (load them first with
 * s7commplus_load_zlib_dictionaries(); without them no comment is found). Comments are
 * resolved onto variable names such as `"Motors.speed[1]"` or `"IArea.Start"`, as the
 * Python client's get_comments() does: a member typed with a UDT or an FB gets that
 * block's comments, and an instance DB those of its FB.
 *
 * Experimental, like the Python client's: verified on S7-1200 and S7-1500 V2 TLS sessions.
 */
#ifndef S7COMMPLUS_COMMENTS_H
#define S7COMMPLUS_COMMENTS_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/client.h"
#include "s7commplus/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/** One language's text of a comment. */
typedef struct s7commplus_comment_text {
    char *language; /**< e.g. "en-US"; empty when the PLC gave none */
    char *text;
} s7commplus_comment_text;

/** The comment of one variable, in every language it has. */
typedef struct s7commplus_comment {
    char *name;                     /**< the variable name, as browsing returns it */
    s7commplus_comment_text *texts; /**< in the order of s7commplus_comments::languages */
    size_t text_count;
} s7commplus_comment;

typedef struct s7commplus_comments_index s7commplus_comments_index;

/** Every comment, from s7commplus_get_comments() or s7commplus_collect_comments(). */
typedef struct s7commplus_comments {
    s7commplus_comment *entries;
    size_t count;
    /** Every language a comment has, in the order first seen; the first is the default. */
    char **languages;
    size_t language_count;
    s7commplus_comments_index *index; /**< private */
} s7commplus_comments;

/** The defaults of the Python client: at most a million names, 64 levels of blocks typed
 * with blocks. */
#define S7COMMPLUS_COMMENTS_MAX_COMMENTS 1000000u
#define S7COMMPLUS_COMMENTS_MAX_DEPTH 64u

/** The attributes to EXPLORE the program with: each object's name, interface and comments. */
extern const uint32_t s7commplus_comment_attributes[3];

/** Resolve the comments of an EXPLORE reply of the program (or of single blocks), as the
 * Python client's collect_comments.
 *
 * A block or process area whose interface or comment document is corrupt is skipped.
 * S7COMMPLUS_ERR_MALFORMED when the reply's object tree is truncated or malformed;
 * S7COMMPLUS_ERR_RANGE when the comments resolve to more than `max_comments` names or
 * blocks typed with blocks nest deeper than `max_depth`. Free the result with
 * s7commplus_comments_free(). */
s7commplus_status s7commplus_collect_comments(const uint8_t *reply, size_t size, size_t max_comments, size_t max_depth,
                                              s7commplus_comments *comments);
void s7commplus_comments_free(s7commplus_comments *comments);

/** EXPLORE the program with s7commplus_comment_attributes and resolve its comments
 * (s7commplus_collect_comments), as the Python client's get_comments(). */
s7commplus_status s7commplus_get_comments(s7commplus_client *client, size_t max_comments, size_t max_depth,
                                          s7commplus_comments *comments);

/** The comment stored for exactly this name, in the first of `languages` it has, or NULL. */
const char *s7commplus_comments_get(const s7commplus_comments *comments, const char *name);

/** The comment of a variable, of the array it is an element of, or of its field in every
 * element: `"DB.values[3]"` falls back to `"DB.values"`, and `"DB.motors[1].speed"` to
 * `"DB.motors.speed"`, the innermost indexes and the fewest dropped first. With `language`
 * NULL, the first of `languages` any of these names has a text in. NULL when none has. */
const char *s7commplus_comments_find(const s7commplus_comments *comments, const char *name, const char *language);

/** The text s7commplus_comments_find() returns for each language. Fills up to `capacity`
 * entries of `texts` (borrowed strings; `language_count` entries always suffice) and returns
 * how many there are. */
size_t s7commplus_comments_languages(const s7commplus_comments *comments, const char *name,
                                     s7commplus_comment_text *texts, size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
