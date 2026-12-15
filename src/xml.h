/* Internal: a small, strict XML parser for the documents PLCs send in compressed blobs
 * (IdentES, LineComm, ...), giving the tree xml.etree.ElementTree.fromstring gives:
 * elements with attributes, text and tail. It rejects what expat rejects for such
 * documents: mismatched or unclosed tags, a repeated attribute, an unknown entity, a
 * forbidden character, "--" in a comment, "]]>" in text and content after the root. */
#ifndef S7COMMPLUS_XML_H
#define S7COMMPLUS_XML_H

#include <stddef.h>

#include "s7commplus/status.h"

typedef struct s7cp_xml_attr {
    char *name; /* as written; ElementTree would expand a prefix, so a prefixed name matches nothing */
    char *value;
} s7cp_xml_attr;

typedef struct s7cp_xml_node {
    char *name;
    int qualified; /* prefixed or in a default namespace: ElementTree's tag is "{uri}name" */
    s7cp_xml_attr *attrs;
    size_t attr_count;
    char *text; /* NULL when there is none, as ElementTree's None */
    char *tail;
    struct s7cp_xml_node *children;
    size_t child_count;
} s7cp_xml_node;

/* Parse UTF-8 text (no NUL needed); S7COMMPLUS_ERR_MALFORMED when it is not well formed. */
s7commplus_status s7cp_xml_parse(const char *text, size_t size, s7cp_xml_node **root);
void s7cp_xml_free(s7cp_xml_node *root);
/* The first element named `name` below `node` in document order (ElementTree's
 * find(".//name")), or NULL. */
const s7cp_xml_node *s7cp_xml_find(const s7cp_xml_node *node, const char *name);
/* An unprefixed attribute's value, or NULL. */
const char *s7cp_xml_attr_value(const s7cp_xml_node *node, const char *name);
/* Whether an element is named `name` without a namespace. */
int s7cp_xml_is(const s7cp_xml_node *node, const char *name);

#endif
