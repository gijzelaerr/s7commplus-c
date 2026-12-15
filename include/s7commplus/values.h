/**
 * @file
 * Typed values of PLC tags: the conversion of a tag's raw bytes (as s7commplus_read_tags
 * returns them) by its software datatype, as s7commplus `values.py` does.
 *
 * The layouts follow s7commplus, which read and wrote them on PLCSIM Advanced (CPU 1511,
 * FW V2.9) and an S7-1500 (CPU 1512C-1 PN, FW V2.9); no S7-1200 has been checked. The value
 * ranges are those of the TIA Portal data type documentation: DATE 1990-01-01 to
 * 2168-12-31, DATE_AND_TIME 1990 to 2089, LDT 1970-01-01 to 2262-04-11 23:47:16.854775807,
 * STRING up to 254 and WSTRING up to 16382 characters. Unlike s7commplus, which truncates to
 * microseconds, dates, times and durations keep the PLC's nanoseconds.
 */
#ifndef S7COMMPLUS_VALUES_H
#define S7COMMPLUS_VALUES_H

#include <stddef.h>
#include <stdint.h>

#include "s7commplus/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Software datatypes (the `softdatatype` of a browsed tag) that have a value conversion. */
enum {
    S7COMMPLUS_SDT_BOOL = 1,
    S7COMMPLUS_SDT_BYTE = 2,
    S7COMMPLUS_SDT_CHAR = 3,
    S7COMMPLUS_SDT_WORD = 4,
    S7COMMPLUS_SDT_INT = 5,
    S7COMMPLUS_SDT_DWORD = 6,
    S7COMMPLUS_SDT_DINT = 7,
    S7COMMPLUS_SDT_REAL = 8,
    S7COMMPLUS_SDT_DATE = 9,
    S7COMMPLUS_SDT_TIME_OF_DAY = 10,
    S7COMMPLUS_SDT_TIME = 11,
    S7COMMPLUS_SDT_S5TIME = 12,
    S7COMMPLUS_SDT_DATE_AND_TIME = 14,
    S7COMMPLUS_SDT_STRING = 19,
    S7COMMPLUS_SDT_BBOOL = 40,
    S7COMMPLUS_SDT_LREAL = 48,
    S7COMMPLUS_SDT_ULINT = 49,
    S7COMMPLUS_SDT_LINT = 50,
    S7COMMPLUS_SDT_LWORD = 51,
    S7COMMPLUS_SDT_USINT = 52,
    S7COMMPLUS_SDT_UINT = 53,
    S7COMMPLUS_SDT_UDINT = 54,
    S7COMMPLUS_SDT_SINT = 55,
    S7COMMPLUS_SDT_WCHAR = 61,
    S7COMMPLUS_SDT_WSTRING = 62,
    S7COMMPLUS_SDT_LTIME = 64,
    S7COMMPLUS_SDT_LTOD = 65,
    S7COMMPLUS_SDT_LDT = 66,
    S7COMMPLUS_SDT_DTL = 67
};

/** What an s7commplus_value holds. */
typedef enum s7commplus_value_kind {
    S7COMMPLUS_VALUE_RAW = 0,     /**< bytes that are not a valid value of the tag's type, or a type without a conversion */
    S7COMMPLUS_VALUE_BOOL,        /**< `boolean` */
    S7COMMPLUS_VALUE_INT,         /**< `integer`: signed integers (SINT to LINT) and the signed system types */
    S7COMMPLUS_VALUE_UINT,        /**< `unsigned_integer`: unsigned integers, bit strings (BYTE to LWORD), system types */
    S7COMMPLUS_VALUE_FLOAT,       /**< `real`: REAL and LREAL */
    S7COMMPLUS_VALUE_CHAR,        /**< `character`: a Unicode code point (CHAR is Latin-1, WCHAR one UTF-16 unit) */
    S7COMMPLUS_VALUE_STRING,      /**< `text`: UTF-8 (STRING is Latin-1 on the PLC, WSTRING UTF-16) */
    S7COMMPLUS_VALUE_DATE,        /**< `datetime` with the time fields 0: DATE */
    S7COMMPLUS_VALUE_DURATION,    /**< `nanoseconds`: TIME, LTIME and S5TIME */
    S7COMMPLUS_VALUE_TIME_OF_DAY, /**< `nanoseconds` since midnight: TIME_OF_DAY and LTOD */
    S7COMMPLUS_VALUE_DATE_TIME    /**< `datetime`: DATE_AND_TIME and LDT, without a time zone */
} s7commplus_value_kind;

/** A calendar date and time without a time zone (no PLC type stores one). */
typedef struct s7commplus_datetime {
    int32_t year;
    uint8_t month; /**< 1 to 12 */
    uint8_t day;   /**< 1 to 31 */
    uint8_t hour;
    uint8_t minute;
    uint8_t second;
    uint32_t nanosecond;
} s7commplus_datetime;

/** The value of one tag. `text` (STRING) and `raw` (RAW) are owned by the value: release
 * them with s7commplus_value_clear. */
typedef struct s7commplus_value {
    s7commplus_value_kind kind;
    union {
        int boolean;
        int64_t integer;
        uint64_t unsigned_integer;
        double real;
        uint32_t character;
        int64_t nanoseconds; /**< DURATION, and TIME_OF_DAY (never negative) */
        s7commplus_datetime datetime;
    } as;
    char *text;      /**< STRING: NUL-terminated UTF-8 */
    uint8_t *raw;    /**< RAW: the bytes as read */
    size_t raw_size;
} s7commplus_value;

/** Free the text or bytes of a value and set it to an empty RAW value. */
void s7commplus_value_clear(s7commplus_value *value);

/** The value of a tag's raw bytes; a RAW copy of them when they are not a valid value of
 * `softdatatype` (wrong length, out of range) or it has no conversion. Fails only for lack
 * of memory. */
s7commplus_status s7commplus_value_decode(uint32_t softdatatype, const uint8_t *raw, size_t size,
                                          s7commplus_value *value);

/** The raw bytes of `value` for a tag of `softdatatype`, allocated (free with s7commplus_free).
 * BOOL also takes the integers 0 and 1, REAL and LREAL an integer, the time types an integer in
 * their own unit (milliseconds for TIME, TIME_OF_DAY and S5TIME, nanoseconds for LTIME, LTOD
 * and LDT), and CHAR and WCHAR a one-character string. `string_length` is the declared length
 * of a STRING (1 to 254) or WSTRING (1 to 16382), as browse gives it; the header and the zero
 * padding are built from it, so 0 (unknown) is refused for these two. S7COMMPLUS_ERR_ARGUMENT
 * for a value of the wrong kind, S7COMMPLUS_ERR_RANGE for one that does not fit. */
s7commplus_status s7commplus_value_encode(uint32_t softdatatype, const s7commplus_value *value,
                                          uint32_t string_length, uint8_t **raw, size_t *size);

/** Whether the browse name `name` lies inside the struct or array `prefix`
 * ("DB1.s.a" and "DB1.s[0]" in "DB1.s", not "DB1.sx"). */
int s7commplus_tag_is_member(const char *prefix, const char *name);

#ifdef __cplusplus
}
#endif

#endif
