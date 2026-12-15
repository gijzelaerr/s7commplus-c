/* A small, strict XML parser; see xml.h. */
#include "xml.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"

#define MAX_DEPTH 256u
#define MAX_PREFIXES 64u

typedef struct parser {
    const unsigned char *p, *end;
    int failed; /* malformed */
    int no_memory;
    /* Namespace prefixes in scope (ElementTree parses with namespaces on). */
    struct {
        const unsigned char *name;
        size_t size;
        unsigned depth;
    } prefixes[MAX_PREFIXES];
    size_t prefix_count;
} parser;

static int at(const parser *x, const char *literal) {
    size_t length = strlen(literal);
    return (size_t)(x->end - x->p) >= length && memcmp(x->p, literal, length) == 0;
}

/* The code point at `p` (strict UTF-8), its length in `length`; -1 when invalid. */
static long code_point(const unsigned char *p, const unsigned char *end, size_t *length) {
    unsigned char c = p[0];
    if (c < 0x80) {
        *length = 1;
        return c;
    }
    size_t extra;
    long value;
    unsigned char low = 0x80, high = 0xbf;
    if (c >= 0xc2 && c <= 0xdf) extra = 1, value = c & 0x1f;
    else if (c >= 0xe0 && c <= 0xef) {
        extra = 2, value = c & 0x0f;
        if (c == 0xe0) low = 0xa0;
        if (c == 0xed) high = 0x9f;
    } else if (c >= 0xf0 && c <= 0xf4) {
        extra = 3, value = c & 0x07;
        if (c == 0xf0) low = 0x90;
        if (c == 0xf4) high = 0x8f;
    } else return -1;
    if ((size_t)(end - p) <= extra || p[1] < low || p[1] > high) return -1;
    for (size_t k = 1; k <= extra; k++) {
        if ((p[k] & 0xc0) != 0x80) return -1;
        value = value << 6 | (p[k] & 0x3f);
    }
    *length = extra + 1;
    return value;
}

static int is_char(long c) {
    return c == 0x9 || c == 0xa || c == 0xd || (c >= 0x20 && c <= 0xd7ff) || (c >= 0xe000 && c <= 0xfffd) ||
           (c >= 0x10000 && c <= 0x10ffff);
}

static int is_space(unsigned char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

static int is_name_start(long c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || c == ':' ||
           (c >= 0xc0 && c != 0xd7 && c != 0xf7 && !(c >= 0x300 && c <= 0x36f) && c != 0x37e &&
            !(c >= 0x2000 && c <= 0x206f && c != 0x200c && c != 0x200d) && !(c >= 0xd800 && c <= 0xf8ff) &&
            c <= 0xeffff);
}

static int is_name_char(long c) {
    return is_name_start(c) || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == 0xb7 ||
           (c >= 0x300 && c <= 0x36f) || c == 0x203f || c == 0x2040;
}

static void skip_space(parser *x) {
    while (x->p < x->end && is_space(*x->p)) x->p++;
}

/* A name; NULL (and failed) when there is none. */
static const unsigned char *read_name(parser *x, size_t *size) {
    const unsigned char *start = x->p;
    size_t length;
    long c = x->p < x->end ? code_point(x->p, x->end, &length) : -1;
    if (c < 0 || !is_name_start(c)) {
        x->failed = 1;
        return NULL;
    }
    x->p += length;
    while (x->p < x->end && (c = code_point(x->p, x->end, &length)) >= 0 && is_name_char(c)) x->p += length;
    *size = (size_t)(x->p - start);
    return start;
}

/* With namespaces on, a name with a colon must be PREFIX:LOCAL. */
static int qname(const unsigned char *name, size_t size) {
    const unsigned char *colon = memchr(name, ':', size);
    if (colon == NULL) return 1;
    size_t at = (size_t)(colon - name);
    if (at == 0 || at + 1 == size || memchr(colon + 1, ':', size - at - 1) != NULL) return 0;
    size_t length;
    long c = code_point(colon + 1, name + size, &length);
    return c >= 0 && is_name_start(c);
}

static void append_code_point(s7cp_buf *out, long c) {
    if (c < 0x80) s7cp_buf_u8(out, (uint8_t)c);
    else if (c < 0x800) {
        s7cp_buf_u8(out, (uint8_t)(0xc0 | c >> 6));
        s7cp_buf_u8(out, (uint8_t)(0x80 | (c & 0x3f)));
    } else if (c < 0x10000) {
        s7cp_buf_u8(out, (uint8_t)(0xe0 | c >> 12));
        s7cp_buf_u8(out, (uint8_t)(0x80 | ((c >> 6) & 0x3f)));
        s7cp_buf_u8(out, (uint8_t)(0x80 | (c & 0x3f)));
    } else {
        s7cp_buf_u8(out, (uint8_t)(0xf0 | c >> 18));
        s7cp_buf_u8(out, (uint8_t)(0x80 | ((c >> 12) & 0x3f)));
        s7cp_buf_u8(out, (uint8_t)(0x80 | ((c >> 6) & 0x3f)));
        s7cp_buf_u8(out, (uint8_t)(0x80 | (c & 0x3f)));
    }
}

/* After '&': a predefined entity or a character reference. */
static void read_reference(parser *x, s7cp_buf *out) {
    static const struct {
        const char *name;
        char value;
    } ENTITIES[] = {{"lt;", '<'}, {"gt;", '>'}, {"amp;", '&'}, {"quot;", '"'}, {"apos;", '\''}};
    if (x->p < x->end && *x->p == '#') {
        x->p++;
        int hex = x->p < x->end && *x->p == 'x';
        if (hex) x->p++;
        long value = 0;
        size_t digits = 0;
        for (; x->p < x->end && *x->p != ';'; x->p++, digits++) {
            unsigned char c = *x->p;
            int digit = c >= '0' && c <= '9' ? c - '0' : hex && c >= 'a' && c <= 'f' ? c - 'a' + 10
                                                   : hex && c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            if (digit < 0 || value > 0x10ffff) {
                x->failed = 1;
                return;
            }
            value = value * (hex ? 16 : 10) + digit;
        }
        if (x->p == x->end || digits == 0 || !is_char(value)) {
            x->failed = 1;
            return;
        }
        x->p++;
        append_code_point(out, value);
        return;
    }
    for (size_t i = 0; i < sizeof ENTITIES / sizeof ENTITIES[0]; i++) {
        if (at(x, ENTITIES[i].name)) {
            x->p += strlen(ENTITIES[i].name);
            s7cp_buf_u8(out, (uint8_t)ENTITIES[i].value);
            return;
        }
    }
    x->failed = 1; /* an undefined entity */
}

/* One character of text: checked, with \r\n and \r as \n. */
static void read_char(parser *x, s7cp_buf *out) {
    size_t length;
    long c = code_point(x->p, x->end, &length);
    if (c < 0 || !is_char(c)) {
        x->failed = 1;
        return;
    }
    if (c == '\r') {
        x->p++;
        if (x->p < x->end && *x->p == '\n') x->p++;
        s7cp_buf_u8(out, '\n');
        return;
    }
    s7cp_buf_append(out, x->p, length);
    x->p += length;
}

static int skip_comment(parser *x) {
    x->p += 4; /* <!-- */
    s7cp_buf scratch;
    s7cp_buf_init(&scratch);
    while (!x->failed) {
        if (x->p >= x->end) {
            x->failed = 1;
            break;
        }
        if (at(x, "--")) {
            if (!at(x, "-->")) x->failed = 1;
            x->p += 3;
            break;
        }
        read_char(x, &scratch);
        scratch.size = 0;
    }
    s7cp_buf_free(&scratch);
    return !x->failed;
}

static int skip_pi(parser *x) {
    x->p += 2; /* <? */
    size_t size;
    const unsigned char *name = read_name(x, &size);
    if (name == NULL) return 0;
    if (size == 3 && (name[0] | 0x20) == 'x' && (name[1] | 0x20) == 'm' && (name[2] | 0x20) == 'l') {
        x->failed = 1; /* the declaration is read only at the start */
        return 0;
    }
    if (!at(x, "?>") && (x->p >= x->end || !is_space(*x->p))) {
        x->failed = 1;
        return 0;
    }
    s7cp_buf scratch;
    s7cp_buf_init(&scratch);
    while (!x->failed && !at(x, "?>")) {
        if (x->p >= x->end) x->failed = 1;
        else read_char(x, &scratch);
        scratch.size = 0;
    }
    s7cp_buf_free(&scratch);
    if (!x->failed) x->p += 2;
    return !x->failed;
}

/* A DOCTYPE declaration, skipped with its internal subset. */
static int skip_doctype(parser *x) {
    x->p += 9; /* <!DOCTYPE */
    const unsigned char *start = x->p;
    skip_space(x);
    size_t size;
    if (x->p == start || read_name(x, &size) == NULL) {
        x->failed = 1;
        return 0;
    }
    int bracket = 0;
    unsigned char quote = 0;
    while (x->p < x->end) {
        unsigned char c = *x->p++;
        if (quote) {
            if (c == quote) quote = 0;
        } else if (c == '"' || c == '\'') quote = c;
        else if (c == '[') bracket++;
        else if (c == ']') bracket--;
        else if (c == '>' && bracket <= 0) return 1;
    }
    x->failed = 1;
    return 0;
}

static int prefix_declared(const parser *x, const unsigned char *name, size_t size) {
    if (size == 3 && memcmp(name, "xml", 3) == 0) return 1;
    for (size_t i = x->prefix_count; i-- > 0;) {
        if (x->prefixes[i].size == size && memcmp(x->prefixes[i].name, name, size) == 0) return 1;
    }
    return 0;
}

static char *copy_text(const void *data, size_t size, parser *x) {
    char *copy = malloc(size + 1);
    if (copy == NULL) {
        x->no_memory = 1;
        return NULL;
    }
    if (size > 0) memcpy(copy, data, size);
    copy[size] = '\0';
    return copy;
}

static void free_node(s7cp_xml_node *node) {
    free(node->name);
    for (size_t i = 0; i < node->attr_count; i++) {
        free(node->attrs[i].name);
        free(node->attrs[i].value);
    }
    free(node->attrs);
    free(node->text);
    free(node->tail);
    for (size_t i = 0; i < node->child_count; i++) free_node(&node->children[i]);
    free(node->children);
}

/* Set *slot to the text (NULL when empty), as ElementTree's text and tail. */
static void take_text(parser *x, s7cp_buf *text, char **slot) {
    if (text->failed) x->no_memory = 1;
    if (text->size == 0 || x->no_memory) return;
    *slot = copy_text(text->data, text->size, x);
    text->size = 0;
}

static void parse_element(parser *x, s7cp_xml_node *node, unsigned depth, int default_namespace);

/* Content up to the end tag of `node`. */
static void parse_content(parser *x, s7cp_xml_node *node, unsigned depth, int default_namespace) {
    s7cp_buf text;
    s7cp_buf_init(&text);
    size_t capacity = 0;
    char **slot = &node->text;
    while (!x->failed && !x->no_memory) {
        if (x->p >= x->end) {
            x->failed = 1;
            break;
        }
        unsigned char c = *x->p;
        if (c == '<') {
            if (at(x, "</")) break;
            if (at(x, "<!--")) {
                skip_comment(x);
            } else if (at(x, "<![CDATA[")) {
                x->p += 9;
                while (!x->failed && !at(x, "]]>")) {
                    if (x->p >= x->end) x->failed = 1;
                    else read_char(x, &text);
                }
                x->p += 3;
            } else if (at(x, "<?")) {
                skip_pi(x);
            } else {
                take_text(x, &text, slot);
                if (node->child_count == capacity) {
                    size_t grown = capacity ? 2 * capacity : 4;
                    s7cp_xml_node *bigger = realloc(node->children, grown * sizeof *bigger);
                    if (bigger == NULL) {
                        x->no_memory = 1;
                        break;
                    }
                    node->children = bigger, capacity = grown;
                }
                s7cp_xml_node *child = &node->children[node->child_count++];
                memset(child, 0, sizeof *child);
                parse_element(x, child, depth + 1, default_namespace);
                slot = &child->tail;
            }
        } else if (c == '&') {
            x->p++;
            read_reference(x, &text);
        } else if (c == ']' && at(x, "]]>")) {
            x->failed = 1;
        } else {
            read_char(x, &text);
        }
    }
    if (!x->failed) take_text(x, &text, slot);
    s7cp_buf_free(&text);
}

static void parse_element(parser *x, s7cp_xml_node *node, unsigned depth, int default_namespace) {
    if (depth > MAX_DEPTH) {
        x->failed = 1;
        return;
    }
    x->p++; /* < */
    size_t name_size;
    const unsigned char *name = read_name(x, &name_size);
    if (name == NULL) return;
    if (!qname(name, name_size)) {
        x->failed = 1;
        return;
    }
    size_t prefix_mark = x->prefix_count;
    size_t attr_capacity = 0;
    /* Attributes, read raw first: the namespace declarations apply to the element itself. */
    while (!x->failed && !x->no_memory) {
        int spaced = x->p < x->end && is_space(*x->p);
        skip_space(x);
        if (x->p >= x->end) {
            x->failed = 1;
            break;
        }
        if (*x->p == '>' || at(x, "/>")) break;
        if (!spaced) {
            x->failed = 1;
            break;
        }
        size_t attr_size;
        const unsigned char *attr = read_name(x, &attr_size);
        if (attr == NULL) break;
        if (!qname(attr, attr_size) || (attr_size == 11 && memcmp(attr, "xmlns:xmlns", 11) == 0)) {
            x->failed = 1;
            break;
        }
        skip_space(x);
        if (x->p >= x->end || *x->p != '=') {
            x->failed = 1;
            break;
        }
        x->p++;
        skip_space(x);
        if (x->p >= x->end || (*x->p != '"' && *x->p != '\'')) {
            x->failed = 1;
            break;
        }
        unsigned char quote = *x->p++;
        s7cp_buf value;
        s7cp_buf_init(&value);
        while (!x->failed && (x->p >= x->end || *x->p != quote)) {
            if (x->p >= x->end || *x->p == '<') {
                x->failed = 1;
            } else if (*x->p == '&') {
                x->p++;
                read_reference(x, &value);
            } else if (*x->p == '\t' || *x->p == '\n' || *x->p == '\r') {
                if (*x->p == '\r' && x->p + 1 < x->end && x->p[1] == '\n') x->p++;
                x->p++;
                s7cp_buf_u8(&value, ' ');
            } else {
                read_char(x, &value);
            }
        }
        if (x->failed) {
            s7cp_buf_free(&value);
            break;
        }
        x->p++;
        if (value.failed) x->no_memory = 1;
        if (attr_size == 5 && memcmp(attr, "xmlns", 5) == 0) {
            default_namespace = value.size > 0;
        } else if (attr_size > 6 && memcmp(attr, "xmlns:", 6) == 0) {
            if (value.size == 0 || x->prefix_count == MAX_PREFIXES) x->failed = 1;
            else {
                x->prefixes[x->prefix_count].name = attr + 6;
                x->prefixes[x->prefix_count].size = attr_size - 6;
                x->prefixes[x->prefix_count].depth = depth;
                x->prefix_count++;
            }
        } else {
            for (size_t i = 0; i < node->attr_count; i++) {
                if (strlen(node->attrs[i].name) == attr_size && memcmp(node->attrs[i].name, attr, attr_size) == 0) {
                    x->failed = 1; /* a repeated attribute */
                }
            }
            if (!x->failed && node->attr_count == attr_capacity) {
                size_t grown = attr_capacity ? 2 * attr_capacity : 4;
                s7cp_xml_attr *bigger = realloc(node->attrs, grown * sizeof *bigger);
                if (bigger == NULL) x->no_memory = 1;
                else node->attrs = bigger, attr_capacity = grown;
            }
            if (!x->failed && !x->no_memory) {
                s7cp_xml_attr *slot = &node->attrs[node->attr_count];
                slot->name = copy_text(attr, attr_size, x);
                slot->value = copy_text(value.data != NULL ? value.data : (const uint8_t *)"", value.size, x);
                node->attr_count++;
            }
        }
        s7cp_buf_free(&value);
    }
    if (!x->failed && !x->no_memory) {
        /* Prefixes must be declared, on this element or above it. */
        const unsigned char *colon = memchr(name, ':', name_size);
        if (colon != NULL && !prefix_declared(x, name, (size_t)(colon - name))) x->failed = 1;
        for (size_t i = 0; i < node->attr_count && !x->failed; i++) {
            const char *attr_colon = strchr(node->attrs[i].name, ':');
            if (attr_colon != NULL &&
                !prefix_declared(x, (const unsigned char *)node->attrs[i].name, (size_t)(attr_colon - node->attrs[i].name))) {
                x->failed = 1;
            }
        }
        node->qualified = colon != NULL || default_namespace;
        node->name = copy_text(name, name_size, x);
    }
    if (!x->failed && !x->no_memory) {
        if (at(x, "/>")) {
            x->p += 2;
        } else {
            x->p++; /* > */
            parse_content(x, node, depth, default_namespace);
            if (!x->failed && !x->no_memory) {
                x->p += 2; /* </ */
                size_t end_size;
                const unsigned char *end_name = read_name(x, &end_size);
                if (end_name != NULL && (end_size != name_size || memcmp(end_name, name, name_size) != 0)) x->failed = 1;
                skip_space(x);
                if (!x->failed && (x->p >= x->end || *x->p != '>')) x->failed = 1;
                if (!x->failed) x->p++;
            }
        }
    }
    x->prefix_count = prefix_mark;
}

/* Comments, PIs and white space outside the root; `prolog` also allows a DOCTYPE. */
static void skip_misc(parser *x, int prolog) {
    while (!x->failed) {
        skip_space(x);
        if (at(x, "<!--")) skip_comment(x);
        else if (at(x, "<?")) skip_pi(x);
        else if (prolog && at(x, "<!DOCTYPE")) {
            skip_doctype(x);
            prolog = 0;
        } else break;
    }
}

/* One pseudo-attribute of the XML declaration: S name Eq quoted value; 0 when absent. */
static int pseudo_attribute(parser *x, const char *name, const unsigned char **value, size_t *size) {
    const unsigned char *start = x->p;
    skip_space(x);
    if (x->p == start || !at(x, name)) {
        x->p = start;
        return 0;
    }
    x->p += strlen(name);
    skip_space(x);
    if (x->p >= x->end || *x->p != '=') return x->failed = 1, 0;
    x->p++;
    skip_space(x);
    if (x->p >= x->end || (*x->p != '"' && *x->p != '\'')) return x->failed = 1, 0;
    unsigned char quote = *x->p++;
    *value = x->p;
    while (x->p < x->end && *x->p != quote) x->p++;
    if (x->p >= x->end) return x->failed = 1, 0;
    *size = (size_t)(x->p - *value);
    x->p++;
    return 1;
}

/* <?xml version="1.N" (encoding="NAME")? (standalone="yes|no")? ?>, as expat checks it. */
static int declaration(parser *x) {
    x->p += 5;
    const unsigned char *value;
    size_t size;
    if (!pseudo_attribute(x, "version", &value, &size) || size < 3 || value[0] != '1' || value[1] != '.') return 0;
    for (size_t i = 2; i < size; i++) {
        if (value[i] < '0' || value[i] > '9') return 0;
    }
    if (pseudo_attribute(x, "encoding", &value, &size)) {
        if (size == 0 || !((value[0] | 0x20) >= 'a' && (value[0] | 0x20) <= 'z')) return 0;
        for (size_t i = 1; i < size; i++) {
            unsigned char c = value[i];
            if (!((c | 0x20) >= 'a' && (c | 0x20) <= 'z') && !(c >= '0' && c <= '9') && c != '.' && c != '_' && c != '-') {
                return 0;
            }
        }
    }
    if (x->failed) return 0;
    if (pseudo_attribute(x, "standalone", &value, &size)) {
        if (!(size == 3 && memcmp(value, "yes", 3) == 0) && !(size == 2 && memcmp(value, "no", 2) == 0)) return 0;
    }
    if (x->failed) return 0;
    skip_space(x);
    if (!at(x, "?>")) return 0;
    x->p += 2;
    return 1;
}

s7commplus_status s7cp_xml_parse(const char *text, size_t size, s7cp_xml_node **root) {
    *root = NULL;
    parser x;
    memset(&x, 0, sizeof x);
    x.p = (const unsigned char *)text;
    x.end = x.p + size;
    if (text == NULL) x.p = x.end = (const unsigned char *)"";
    /* A byte-order mark, then the XML declaration only at the very start. */
    if (at(&x, "\xef\xbb\xbf")) x.p += 3;
    if (at(&x, "<?xml") && x.end - x.p > 5 && is_space(x.p[5]) && !declaration(&x)) return S7COMMPLUS_ERR_MALFORMED;
    skip_misc(&x, 1);
    if (x.failed || x.p >= x.end || *x.p != '<') return S7COMMPLUS_ERR_MALFORMED;
    s7cp_xml_node *node = calloc(1, sizeof *node);
    if (node == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    parse_element(&x, node, 0, 0);
    if (!x.failed && !x.no_memory) skip_misc(&x, 0);
    if (!x.failed && x.p != x.end) x.failed = 1; /* content after the root */
    if (x.failed || x.no_memory) {
        free_node(node);
        free(node);
        return x.no_memory ? S7COMMPLUS_ERR_NO_MEMORY : S7COMMPLUS_ERR_MALFORMED;
    }
    *root = node;
    return S7COMMPLUS_OK;
}

void s7cp_xml_free(s7cp_xml_node *root) {
    if (root == NULL) return;
    free_node(root);
    free(root);
}

int s7cp_xml_is(const s7cp_xml_node *node, const char *name) {
    return !node->qualified && node->name != NULL && strcmp(node->name, name) == 0;
}

const s7cp_xml_node *s7cp_xml_find(const s7cp_xml_node *node, const char *name) {
    for (size_t i = 0; i < node->child_count; i++) {
        if (s7cp_xml_is(&node->children[i], name)) return &node->children[i];
        const s7cp_xml_node *found = s7cp_xml_find(&node->children[i], name);
        if (found != NULL) return found;
    }
    return NULL;
}

const char *s7cp_xml_attr_value(const s7cp_xml_node *node, const char *name) {
    if (node == NULL) return NULL;
    for (size_t i = 0; i < node->attr_count; i++) {
        if (strcmp(node->attrs[i].name, name) == 0) return node->attrs[i].value;
    }
    return NULL;
}
