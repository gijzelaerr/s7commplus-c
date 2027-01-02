/**
 * @file
 * Type information: the vartype and varname lists of the OMS type-info objects, the
 * software datatypes, and the flat list of tags browse() builds from them.
 *
 * Follows the Python reference (gijzelaerr/s7commplus-python typeinfo.py) and s7commplus-lean
 * (TypeInfo.lean), whose decoders the conformance corpus checks (kinds vartypes and
 * varnames). */
#ifndef S7COMMPLUS_TYPEINFO_H
#define S7COMMPLUS_TYPEINFO_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/** One vartype entry: the 12-byte header and the POffsetInfoType its attribute flags
 * select (bits 12-15). `offset_info` points into the decoded input. */
typedef struct s7commplus_vartype {
    uint32_t lid;
    uint32_t symbol_crc;
    uint8_t softdatatype;
    uint16_t attribute_flags;
    uint8_t bitoffset_flags;
    const uint8_t *offset_info;
    size_t offset_info_size;
} s7commplus_vartype;

/** A name of a varname list; `name` points into the decoded input (not terminated). */
typedef struct s7commplus_varname {
    const uint8_t *name;
    size_t size;
} s7commplus_varname;

/** Decode a vartype list (after its 0xAB tag): blocks with a big-endian 16-bit length,
 * the first starting with a 4-byte FirstId, up to a zero-length block. *items is
 * allocated (free with s7commplus_free; NULL when empty). */
s7commplus_status s7commplus_decode_vartype_list(const uint8_t *data, size_t size, s7commplus_vartype **items,
                                                 size_t *count, size_t *consumed);
/** Decode a varname list (after its 0xAC tag): blocks of names, each a length byte, the
 * name and a zero byte, up to a zero-length block. */
s7commplus_status s7commplus_decode_varname_list(const uint8_t *data, size_t size, s7commplus_varname **names,
                                                 size_t *count, size_t *consumed);

/** The name of a software datatype ("REAL", "DTL", ...), or NULL for an unknown one. */
const char *s7commplus_softdatatype_name(uint32_t softdatatype);

/** One array dimension: its lower bound and element count. */
typedef struct s7commplus_dimension {
    int32_t lower_bound;
    uint32_t count;
} s7commplus_dimension;

/** A readable tag, as browse() lists it. */
typedef struct s7commplus_variable {
    char *name;            /**< "DB5.motor.speed", "DB41.aBool[3]" (UTF-8) */
    char *access_sequence; /**< "8A0E0005.A": the access area, then the LIDs, in hex */
    uint32_t softdatatype;
    uint64_t opt_address; /**< byte offset in an optimized block */
    uint32_t opt_bitoffset;
    uint64_t nonopt_address; /**< byte offset in a standard-access block */
    uint32_t nonopt_bitoffset;
    uint32_t symbol_crc;
    uint32_t string_length;
    s7commplus_dimension *dimensions; /**< of every array on the path, outermost first */
    size_t dimension_count;
    /** The flags of the block's own member that holds the tag, which TIA Portal's interface
     * columns set; see s7commplus_variable_retain and the functions after it. */
    uint16_t attribute_flags;
    uint8_t bitoffset_flags; /**< see attribute_flags */
} s7commplus_variable;

/** Whether the tag keeps its value when the CPU restarts ("Retain"). */
int s7commplus_variable_retain(const s7commplus_variable *variable);
/** Whether HMIs and other clients may read the tag ("Accessible from HMI/OPC UA"). */
int s7commplus_variable_accessible(const s7commplus_variable *variable);
/** Whether HMIs and other clients may write the tag ("Writable from HMI/OPC UA"). */
int s7commplus_variable_writable(const s7commplus_variable *variable);
/** Whether the tag is shown in lists of an HMI ("Visible in HMI engineering"). */
int s7commplus_variable_visible(const s7commplus_variable *variable);

void s7commplus_variables_free(s7commplus_variable *variables, size_t count);

/** A root of the tag tree: a data block or a process area, with the RID that accesses it
 * and the RID of its type-info object. */
typedef struct s7commplus_type_root {
    const char *name;
    uint32_t access_rid;
    uint32_t type_info_rid;
} s7commplus_type_root;

/** Build the flat tag list from the payload of a reply to an EXPLORE of the OMS type-info
 * container (from its return value), for `roots`, as the reference's browse() does. */
s7commplus_status s7commplus_build_variables(const uint8_t *explore_reply, size_t size,
                                             const s7commplus_type_root *roots, size_t root_count,
                                             s7commplus_variable **variables, size_t *count);

#ifdef __cplusplus
}
#endif

#endif
