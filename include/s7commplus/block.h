/**
 * @file
 * The properties TIA Portal shows for a block (sizes, times, title, comment, header and,
 * for a data block, its kind), from an EXPLORE of the block, as the Python client's
 * block_properties (experimental there too).
 *
 * The header fields and the data block kind come from the block's IdentES document, a
 * zlib stream compressed against a preset dictionary: without the dictionaries loaded
 * (s7commplus_load_zlib_dictionaries in s7commplus/blob.h) they stay empty, and a data
 * block's kind comes from its type-info RID alone.
 */
#ifndef S7COMMPLUS_BLOCK_H
#define S7COMMPLUS_BLOCK_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/client.h"
#include "s7commplus/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum s7commplus_block_type {
    S7COMMPLUS_BLOCK_DB = 0,
    S7COMMPLUS_BLOCK_FB = 1,
    S7COMMPLUS_BLOCK_FC = 2,
    S7COMMPLUS_BLOCK_OB = 3, /**< an organization block */
    S7COMMPLUS_BLOCK_SFB = 4, /**< a system function block; a lookup of an FB finds these too */
    S7COMMPLUS_BLOCK_SFC = 5  /**< a system function; a lookup of an FC finds these too */
} s7commplus_block_type;

/** What kind of data block a block is, as TIA Portal tells them apart. */
typedef enum s7commplus_db_kind {
    S7COMMPLUS_DB_KIND_NONE = 0, /**< not a data block */
    S7COMMPLUS_DB_KIND_GLOBAL,   /**< a global data block (TIA's "SharedDB") */
    S7COMMPLUS_DB_KIND_INSTANCE, /**< the instance data block of a function block */
    S7COMMPLUS_DB_KIND_UDT,      /**< typed with a PLC data type */
    S7COMMPLUS_DB_KIND_UNKNOWN,  /**< a kind not seen before, or the PLC did not say */
    S7COMMPLUS_DB_KIND_TECHNOLOGY_OBJECT /**< the data block of a technology object, such as a SpeedAxis */
} s7commplus_db_kind;

/** A text in one project language. */
typedef struct s7commplus_block_text {
    char *language; /**< e.g. "en-US"; an unknown LCID as its decimal number */
    char *text;     /**< UTF-8 */
    uint32_t lcid;  /**< the Windows language id the PLC sent */
    uint8_t *raw;   /**< the WString's bytes as sent (`text` replaces invalid UTF-8) */
    size_t raw_size; /**< the size of `raw` */
} s7commplus_block_text;

/** A block's properties. A pointer is NULL and a has_ flag 0 when the PLC did not send the
 * attribute, or sent it in a form not seen before. Times are nanoseconds since
 * 1970-01-01 UTC. */
typedef struct s7commplus_block_properties {
    char *name;
    int has_number;
    uint64_t number;
    int has_language;
    uint64_t language; /**< 5 for a DB, 4 for SCL; see s7commplus_block_language_name */
    int has_load_memory;
    uint64_t load_memory; /**< bytes */
    int has_work_memory;
    uint64_t work_memory;
    int has_block_modified;
    uint64_t block_modified_ns;
    int has_interface_modified;
    uint64_t interface_modified_ns;
    int has_data_modified;
    uint64_t data_modified_ns;
    int has_last_loaded;
    uint64_t last_loaded_ns;
    s7commplus_block_text *titles; /**< one per language, in the PLC's order */
    size_t title_count;
    s7commplus_block_text *comments;
    size_t comment_count;
    char *author; /**< from the IdentES header */
    char *family;
    char *user_defined_id;
    char *version;
    const char *block_type;  /**< "DB", "FB", "FC", "OB", "SFB" or "SFC"; NULL for another class (static) */
    int is_failsafe;         /**< whether it is a block of the safety program */
    s7commplus_db_kind db_kind;
    char *db_type_name;      /**< the FB of an instance DB, or the UDT of a typed DB */
    int has_db_type_number;
    int64_t db_type_number;
    char *datablock_type;    /**< the IdentES DatablockType "type" as sent, e.g. "SharedDB" */
    int has_type_info_rid;
    uint32_t type_info_rid;  /**< a data block's type info (attribute 7833) */
} s7commplus_block_properties;

/** The attributes the EXPLORE of a block asks for (13). */
extern const uint32_t s7commplus_block_property_attributes[];
extern const size_t s7commplus_block_property_attribute_count;

/** Decode the reply payload (from its return value) of an EXPLORE of block `relation_id`
 * asking for s7commplus_block_property_attributes. S7COMMPLUS_ERR_MALFORMED when the
 * reply holds no such object or is cut short inside it. Free with
 * s7commplus_block_properties_free. */
s7commplus_status s7commplus_parse_block_properties(const uint8_t *reply, size_t size, uint32_t relation_id,
                                                    s7commplus_block_properties *properties);
void s7commplus_block_properties_free(s7commplus_block_properties *properties);

/** A block's properties, by number: one EXPLORE for a data block (its RID is
 * 0x8A0E0000 | number), one more to find an FB, FC or OB among the program objects
 * (S7COMMPLUS_ERR_ARGUMENT when there is none, or the number is not 1 to 65535). */
s7commplus_status s7commplus_block_properties_by_number(s7commplus_client *client, s7commplus_block_type type,
                                                        uint32_t number, s7commplus_block_properties *properties);
/** A block's properties, by name, found among the program objects first. */
s7commplus_status s7commplus_block_properties_by_name(s7commplus_client *client, s7commplus_block_type type,
                                                      const char *name, s7commplus_block_properties *properties);

/** The language tag of a Windows LCID ("en-US" for 1033), or NULL when it is not known. */
const char *s7commplus_language_tag(uint32_t lcid);
/** The name of a block language code ("DB" for 5, "SCL" for 4), or NULL for an unknown code. */
const char *s7commplus_block_language_name(uint32_t code);
/** "global", "instance", "udt", "unknown", "technology_object" or NULL for S7COMMPLUS_DB_KIND_NONE. */
const char *s7commplus_db_kind_name(s7commplus_db_kind kind);

#ifdef __cplusplus
}
#endif

#endif
