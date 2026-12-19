/* Internal: the steps of get_comments() (comments.c) that the decoder oracle checks one by
 * one against s7commplus-lean. */
#ifndef S7COMMPLUS_COMMENTS_INTERNAL_H
#define S7COMMPLUS_COMMENTS_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "buffer.h"
#include "s7commplus/comments.h"
#include "s7commplus/status.h"

/* An object CommentCollector.add takes from an EXPLORE reply. */
typedef struct s7cp_comment_candidate {
    uint32_t rid;
    uint32_t class_id;
    const char *name; /* UTF-8 */
    int area;         /* a process area */
    int root;         /* a data block, which the resolution starts from */
    /* The bytes of attributes 233, the interface and the comments; NULL when absent. */
    const uint8_t *documents[3];
    size_t document_sizes[3];
} s7cp_comment_candidate;

typedef void (*s7cp_comment_candidate_fn)(void *context, const s7cp_comment_candidate *candidate);

/* Call `fn` for each object CommentCollector.add takes from the reply payload (from its
 * return value), in its order. */
s7commplus_status s7cp_comment_candidates(const uint8_t *reply, size_t size, s7cp_comment_candidate_fn fn,
                                          void *context);

/* _parse_comments for one document: for each comment keyed by attribute `key`, in order,
 * each of its texts (`index` 0 for the first of a comment). */
typedef void (*s7cp_line_comment_fn)(void *context, const char *value, size_t index, const char *language,
                                     const char *text);
s7commplus_status s7cp_line_comments(const char *xml, size_t size, const char *key, s7cp_line_comment_fn fn,
                                     void *context);

/* BlockInterface.from_xml (or from_tag_xml when `tag_xml`) of a document, as the decoder
 * oracle prints it: `[MEMBER...];SOURCE;KIND;REFERENCES`. */
s7commplus_status s7cp_describe_interface(const char *xml, size_t size, size_t max_members, size_t max_depth, int tag_xml,
                                          s7cp_buf *out);

/* A block or process area handed to CommentCollector with its documents (UTF-8, "" for
 * none): for a block its interface and LineComm documents, for an area its IntfDescTag and
 * TagLineComm documents. */
#define S7CP_COMMENT_DATA_BLOCK 0
#define S7CP_COMMENT_BLOCK 1
#define S7CP_COMMENT_AREA 2
typedef struct s7cp_comment_document {
    int kind;
    const char *name;     /* a block's */
    size_t area;          /* an area's index: IArea, QArea, MArea, S7Timers, S7Counters */
    const char *texts[2];
    size_t sizes[2];
} s7cp_comment_document;

/* The comments s7commplus_collect_comments() resolves from these documents. */
s7commplus_status s7cp_comments_from_documents(const s7cp_comment_document *documents, size_t count, size_t max_comments,
                                               size_t max_depth, s7commplus_comments *comments);

/* resolve_id_path on the members of a <BlockInterface> document, each type it references
 * having the members of `types_xml` (none when NULL). *name is NULL when the path names
 * no member; free it. */
s7commplus_status s7cp_resolve_id_path_of(const char *xml, size_t size, const char *types_xml, size_t types_size,
                                          const char *id_path, char **name);

#endif
