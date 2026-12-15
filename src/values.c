/* Typed values of PLC tags, as s7commplus values.py converts them (and the Rust port's
 * values.rs, which keeps nanoseconds). */
#include "s7commplus/values.h"

#include <stdlib.h>
#include <string.h>

#include "buffer.h"

#define STRING_MAX 254u
#define WSTRING_MAX 16382u
#define MS_PER_DAY 86400000ull
#define NS_PER_DAY 86400000000000ull
#define NS_PER_MS 1000000ll
#define DAYS_1990 7305 /* days from 1970-01-01 to 1990-01-01 */
#define DATE_MAX_DAYS 65378 /* D#2168-12-31, in days since 1990-01-01 */

static const int64_t s5_bases_ms[4] = {10, 100, 1000, 10000};

void s7commplus_value_clear(s7commplus_value *value) {
    if (value == NULL) return;
    free(value->text);
    free(value->raw);
    memset(value, 0, sizeof *value);
}

/* Byte size and signedness of the integer-like datatypes; 0 for the others. */
static size_t int_format(uint32_t code, int *is_signed) {
    *is_signed = 0;
    switch (code) {
    case S7COMMPLUS_SDT_BYTE:
    case S7COMMPLUS_SDT_USINT:
    case 200: return 1;
    case S7COMMPLUS_SDT_SINT: *is_signed = 1; return 1;
    case S7COMMPLUS_SDT_WORD:
    case S7COMMPLUS_SDT_UINT: return 2;
    case S7COMMPLUS_SDT_INT:
    case 192:
    case 193: *is_signed = 1; return 2;
    case S7COMMPLUS_SDT_DWORD:
    case S7COMMPLUS_SDT_UDINT:
    case 134:
    case 171:
    case 201: return 4;
    case S7COMMPLUS_SDT_DINT: *is_signed = 1; return 4;
    case S7COMMPLUS_SDT_LWORD:
    case S7COMMPLUS_SDT_ULINT: return 8;
    case S7COMMPLUS_SDT_LINT: *is_signed = 1; return 8;
    default: break;
    }
    if ((code >= 144 && code <= 156) || (code >= 168 && code <= 170) || (code >= 173 && code <= 175) ||
        (code >= 208 && code <= 210)) {
        return 2;
    }
    if ((code >= 160 && code <= 164) || (code >= 195 && code <= 197)) {
        *is_signed = 1;
        return 2;
    }
    if (code >= 128 && code <= 130) return 4;
    return 0;
}

static uint64_t be_unsigned(const uint8_t *raw, size_t size) {
    uint64_t value = 0;
    for (size_t index = 0; index < size; index++) value = value << 8 | raw[index];
    return value;
}

static int64_t be_signed(const uint8_t *raw, size_t size) {
    uint64_t value = be_unsigned(raw, size);
    unsigned shift = (unsigned)(64 - 8 * size);
    if (shift == 0) return (int64_t)value;
    uint64_t sign = 1ull << (8 * size - 1);
    return (int64_t)((value ^ sign) - sign);
}

static int bcd(uint8_t byte, uint8_t *out) {
    uint8_t high = byte >> 4, low = byte & 0x0f;
    if (high > 9 || low > 9) return 0;
    *out = (uint8_t)(high * 10 + low);
    return 1;
}

static uint8_t to_bcd(uint32_t value) { return (uint8_t)(((value / 10) << 4) | (value % 10)); }

static int64_t floor_div(int64_t a, int64_t b) { return a / b - ((a % b != 0) && ((a < 0) != (b < 0))); }
static int64_t floor_mod(int64_t a, int64_t b) { return a - floor_div(a, b) * b; }

/* Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's algorithm). */
static int64_t days_from_civil(int32_t year, unsigned month, unsigned day) {
    int64_t y = (int64_t)year - (month <= 2);
    int64_t era = floor_div(y, 400);
    int64_t yoe = y - era * 400;
    int64_t m = month;
    int64_t doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + (int64_t)day - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

static void civil_from_days(int64_t days, s7commplus_datetime *out) {
    int64_t z = days + 719468;
    int64_t era = floor_div(z, 146097);
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    out->day = (uint8_t)(doy - (153 * mp + 2) / 5 + 1);
    out->month = (uint8_t)(mp < 10 ? mp + 3 : mp - 9);
    out->year = (int32_t)(yoe + era * 400 + (out->month <= 2));
}

static int valid_date(int32_t year, unsigned month, unsigned day) {
    static const uint8_t lengths[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month < 1 || month > 12 || day == 0) return 0;
    int leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    return day <= (unsigned)lengths[month - 1] + (month == 2 && leap);
}

static int valid_datetime(const s7commplus_datetime *dt) {
    return valid_date(dt->year, dt->month, dt->day) && dt->hour < 24 && dt->minute < 60 && dt->second < 60 &&
           dt->nanosecond < 1000000000u;
}

static void datetime_from_unix_nanos(int64_t nanos, s7commplus_datetime *out) {
    int64_t seconds = floor_div(nanos, 1000000000);
    civil_from_days(floor_div(seconds, 86400), out);
    int64_t of_day = floor_mod(seconds, 86400);
    out->hour = (uint8_t)(of_day / 3600);
    out->minute = (uint8_t)(of_day / 60 % 60);
    out->second = (uint8_t)(of_day % 60);
    out->nanosecond = (uint32_t)floor_mod(nanos, 1000000000);
}

/* 1 = Sunday, as the PLC counts. */
static uint8_t weekday(const s7commplus_datetime *dt) {
    return (uint8_t)(floor_mod(days_from_civil(dt->year, dt->month, dt->day) + 4, 7) + 1);
}

/* --- UTF-8 --- */

static void put_utf8(s7cp_buf *out, uint32_t code) {
    if (code < 0x80) {
        s7cp_buf_u8(out, (uint8_t)code);
    } else if (code < 0x800) {
        s7cp_buf_u8(out, (uint8_t)(0xc0 | code >> 6));
        s7cp_buf_u8(out, (uint8_t)(0x80 | (code & 0x3f)));
    } else if (code < 0x10000) {
        s7cp_buf_u8(out, (uint8_t)(0xe0 | code >> 12));
        s7cp_buf_u8(out, (uint8_t)(0x80 | ((code >> 6) & 0x3f)));
        s7cp_buf_u8(out, (uint8_t)(0x80 | (code & 0x3f)));
    } else {
        s7cp_buf_u8(out, (uint8_t)(0xf0 | code >> 18));
        s7cp_buf_u8(out, (uint8_t)(0x80 | ((code >> 12) & 0x3f)));
        s7cp_buf_u8(out, (uint8_t)(0x80 | ((code >> 6) & 0x3f)));
        s7cp_buf_u8(out, (uint8_t)(0x80 | (code & 0x3f)));
    }
}

/* The next code point of NUL-terminated UTF-8 text, or -1 for invalid UTF-8. */
static int32_t next_utf8(const char **cursor) {
    const uint8_t *p = (const uint8_t *)*cursor;
    uint32_t code;
    size_t extra;
    if (p[0] < 0x80) {
        code = p[0];
        extra = 0;
    } else if ((p[0] & 0xe0) == 0xc0) {
        code = p[0] & 0x1fu;
        extra = 1;
    } else if ((p[0] & 0xf0) == 0xe0) {
        code = p[0] & 0x0fu;
        extra = 2;
    } else if ((p[0] & 0xf8) == 0xf0) {
        code = p[0] & 0x07u;
        extra = 3;
    } else {
        return -1;
    }
    for (size_t index = 1; index <= extra; index++) {
        if ((p[index] & 0xc0) != 0x80) return -1;
        code = code << 6 | (p[index] & 0x3fu);
    }
    static const uint32_t minimum[4] = {0, 0x80, 0x800, 0x10000};
    if (code < minimum[extra] || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return -1;
    *cursor += extra + 1;
    return (int32_t)code;
}

/* UTF-16 big-endian units to UTF-8; 0 for an unpaired surrogate. */
static int utf16_to_utf8(const uint8_t *raw, size_t units, s7cp_buf *out) {
    for (size_t index = 0; index < units; index++) {
        uint32_t unit = s7cp_get_u16(raw + 2 * index);
        if (unit >= 0xd800 && unit <= 0xdbff) {
            if (index + 1 >= units) return 0;
            uint32_t low = s7cp_get_u16(raw + 2 * (index + 1));
            if (low < 0xdc00 || low > 0xdfff) return 0;
            put_utf8(out, 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00));
            index++;
        } else if (unit >= 0xdc00 && unit <= 0xdfff) {
            return 0;
        } else {
            put_utf8(out, unit);
        }
    }
    return 1;
}

static s7commplus_status take_text(s7cp_buf *text, s7commplus_value *value) {
    s7cp_buf_u8(text, 0);
    if (text->failed) {
        s7cp_buf_free(text);
        return S7COMMPLUS_ERR_NO_MEMORY;
    }
    value->kind = S7COMMPLUS_VALUE_STRING;
    value->text = (char *)text->data;
    return S7COMMPLUS_OK;
}

/* --- Decoding --- */

/* 1 when `raw` is a valid value of `code` (stored in `value`), 0 when it is not, or a
 * negative status. */
static int decode_typed(uint32_t code, const uint8_t *raw, size_t n, s7commplus_value *value) {
    if (code == S7COMMPLUS_SDT_BOOL || code == S7COMMPLUS_SDT_BBOOL) {
        if (n != 1) return 0;
        value->kind = S7COMMPLUS_VALUE_BOOL;
        value->as.boolean = raw[0] != 0;
        return 1;
    }
    int is_signed;
    size_t size = int_format(code, &is_signed);
    if (size != 0) {
        if (n != size) return 0;
        if (is_signed) {
            value->kind = S7COMMPLUS_VALUE_INT;
            value->as.integer = be_signed(raw, n);
        } else {
            value->kind = S7COMMPLUS_VALUE_UINT;
            value->as.unsigned_integer = be_unsigned(raw, n);
        }
        return 1;
    }
    switch (code) {
    case S7COMMPLUS_SDT_REAL: {
        if (n != 4) return 0;
        uint32_t bits = (uint32_t)be_unsigned(raw, 4);
        float real;
        memcpy(&real, &bits, sizeof real);
        value->kind = S7COMMPLUS_VALUE_FLOAT;
        value->as.real = (double)real;
        return 1;
    }
    case S7COMMPLUS_SDT_LREAL: {
        if (n != 8) return 0;
        uint64_t bits = be_unsigned(raw, 8);
        memcpy(&value->as.real, &bits, sizeof value->as.real);
        value->kind = S7COMMPLUS_VALUE_FLOAT;
        return 1;
    }
    case S7COMMPLUS_SDT_CHAR:
        if (n != 1) return 0;
        value->kind = S7COMMPLUS_VALUE_CHAR;
        value->as.character = raw[0];
        return 1;
    case S7COMMPLUS_SDT_WCHAR: {
        if (n != 2) return 0;
        uint32_t unit = s7cp_get_u16(raw);
        if (unit >= 0xd800 && unit <= 0xdfff) return 0;
        value->kind = S7COMMPLUS_VALUE_CHAR;
        value->as.character = unit;
        return 1;
    }
    case S7COMMPLUS_SDT_STRING: {
        if (n < 2) return 0;
        uint8_t maximum = raw[0], length = raw[1];
        if (maximum > STRING_MAX || length > maximum || 2u + length > n) return 0;
        s7cp_buf text;
        s7cp_buf_init(&text);
        for (size_t index = 0; index < length; index++) put_utf8(&text, raw[2 + index]); /* Latin-1 */
        return take_text(&text, value) == S7COMMPLUS_OK ? 1 : S7COMMPLUS_ERR_NO_MEMORY;
    }
    case S7COMMPLUS_SDT_WSTRING: {
        if (n < 4) return 0;
        uint32_t maximum = s7cp_get_u16(raw), length = s7cp_get_u16(raw + 2);
        if (maximum > WSTRING_MAX || length > maximum || 4 + 2 * (size_t)length > n) return 0;
        s7cp_buf text;
        s7cp_buf_init(&text);
        if (!utf16_to_utf8(raw + 4, length, &text)) {
            s7cp_buf_free(&text);
            return 0;
        }
        return take_text(&text, value) == S7COMMPLUS_OK ? 1 : S7COMMPLUS_ERR_NO_MEMORY;
    }
    case S7COMMPLUS_SDT_DATE: {
        if (n != 2) return 0;
        int64_t days = (int64_t)be_unsigned(raw, 2);
        if (days > DATE_MAX_DAYS) return 0;
        value->kind = S7COMMPLUS_VALUE_DATE;
        civil_from_days(DAYS_1990 + days, &value->as.datetime);
        return 1;
    }
    case S7COMMPLUS_SDT_TIME:
        if (n != 4) return 0;
        value->kind = S7COMMPLUS_VALUE_DURATION;
        value->as.nanoseconds = be_signed(raw, 4) * NS_PER_MS;
        return 1;
    case S7COMMPLUS_SDT_LTIME:
        if (n != 8) return 0;
        value->kind = S7COMMPLUS_VALUE_DURATION;
        value->as.nanoseconds = be_signed(raw, 8);
        return 1;
    case S7COMMPLUS_SDT_TIME_OF_DAY: {
        if (n != 4) return 0;
        uint64_t ms = be_unsigned(raw, 4);
        if (ms >= MS_PER_DAY) return 0;
        value->kind = S7COMMPLUS_VALUE_TIME_OF_DAY;
        value->as.nanoseconds = (int64_t)(ms * 1000000u);
        return 1;
    }
    case S7COMMPLUS_SDT_LTOD: {
        if (n != 8) return 0;
        uint64_t ns = be_unsigned(raw, 8);
        if (ns >= NS_PER_DAY) return 0;
        value->kind = S7COMMPLUS_VALUE_TIME_OF_DAY;
        value->as.nanoseconds = (int64_t)ns;
        return 1;
    }
    case S7COMMPLUS_SDT_LDT: {
        if (n != 8) return 0;
        int64_t ns = be_signed(raw, 8);
        if (ns < 0) return 0;
        value->kind = S7COMMPLUS_VALUE_DATE_TIME;
        datetime_from_unix_nanos(ns, &value->as.datetime);
        return 1;
    }
    case S7COMMPLUS_SDT_DATE_AND_TIME: {
        /* BCD: year, month, day, hour, minute, second, two and a half bytes of
         * milliseconds, then the weekday nibble (1 = Sunday). */
        if (n != 8) return 0;
        uint8_t fields[7];
        for (size_t index = 0; index < 7; index++) {
            if (!bcd(raw[index], &fields[index])) return 0;
        }
        if (raw[7] >> 4 > 9) return 0;
        s7commplus_datetime dt;
        dt.year = fields[0] + (fields[0] >= 90 ? 1900 : 2000);
        dt.month = fields[1];
        dt.day = fields[2];
        dt.hour = fields[3];
        dt.minute = fields[4];
        dt.second = fields[5];
        dt.nanosecond = ((uint32_t)fields[6] * 10u + (uint32_t)(raw[7] >> 4)) * 1000000u;
        if (!valid_datetime(&dt)) return 0;
        value->kind = S7COMMPLUS_VALUE_DATE_TIME;
        value->as.datetime = dt;
        return 1;
    }
    case S7COMMPLUS_SDT_S5TIME: {
        if (n != 2) return 0;
        uint16_t word = (uint16_t)be_unsigned(raw, 2);
        uint8_t hundreds, rest;
        if (!bcd((uint8_t)((word >> 8) & 0x0f), &hundreds) || !bcd((uint8_t)(word & 0xff), &rest)) return 0;
        value->kind = S7COMMPLUS_VALUE_DURATION;
        value->as.nanoseconds = ((int64_t)hundreds * 100 + rest) * s5_bases_ms[(word >> 12) & 0x3] * NS_PER_MS;
        return 1;
    }
    default: return 0;
    }
}

s7commplus_status s7commplus_value_decode(uint32_t softdatatype, const uint8_t *raw, size_t size,
                                          s7commplus_value *value) {
    memset(value, 0, sizeof *value);
    int decoded = decode_typed(softdatatype, raw, size, value);
    if (decoded < 0) return (s7commplus_status)decoded;
    if (decoded) return S7COMMPLUS_OK;
    memset(value, 0, sizeof *value);
    value->kind = S7COMMPLUS_VALUE_RAW;
    value->raw = malloc(size > 0 ? size : 1);
    if (value->raw == NULL) return S7COMMPLUS_ERR_NO_MEMORY;
    if (size > 0) memcpy(value->raw, raw, size);
    value->raw_size = size;
    return S7COMMPLUS_OK;
}

/* --- Encoding --- */

/* An integer value as a 128-bit-free pair: negative ones in `negative`, others in `magnitude`. */
static int integer_of(const s7commplus_value *value, int *negative, uint64_t *magnitude) {
    if (value->kind == S7COMMPLUS_VALUE_INT) {
        *negative = value->as.integer < 0;
        *magnitude = *negative ? (uint64_t)0 - (uint64_t)value->as.integer : (uint64_t)value->as.integer;
        return 1;
    }
    if (value->kind == S7COMMPLUS_VALUE_UINT) {
        *negative = 0;
        *magnitude = value->as.unsigned_integer;
        return 1;
    }
    return 0;
}

static s7commplus_status pack_int(s7cp_buf *out, int negative, uint64_t magnitude, size_t size, int is_signed) {
    unsigned bits = (unsigned)(8 * size);
    uint64_t encoded;
    if (is_signed) {
        uint64_t limit = 1ull << (bits - 1); /* -limit .. limit - 1 */
        if (negative ? magnitude > limit : magnitude >= limit) return S7COMMPLUS_ERR_RANGE;
        encoded = negative ? (uint64_t)0 - magnitude : magnitude;
    } else {
        if (negative || (bits < 64 && magnitude >> bits != 0)) return S7COMMPLUS_ERR_RANGE;
        encoded = magnitude;
    }
    for (size_t index = 0; index < size; index++) s7cp_buf_u8(out, (uint8_t)(encoded >> (8 * (size - 1 - index))));
    return S7COMMPLUS_OK;
}

/* A signed amount from a value of `own` kind (taken as is) or an integer. */
static s7commplus_status amount_of(const s7commplus_value *value, s7commplus_value_kind own, int64_t *amount) {
    if (value->kind == own) {
        *amount = value->as.nanoseconds;
        return S7COMMPLUS_OK;
    }
    int negative;
    uint64_t magnitude;
    if (!integer_of(value, &negative, &magnitude)) return S7COMMPLUS_ERR_ARGUMENT;
    if (negative ? magnitude > (uint64_t)INT64_MAX + 1 : magnitude > (uint64_t)INT64_MAX) return S7COMMPLUS_ERR_RANGE;
    *amount = negative ? (int64_t)((uint64_t)0 - magnitude) : (int64_t)magnitude;
    return S7COMMPLUS_OK;
}

static s7commplus_status encode_string(s7cp_buf *out, int wide, const s7commplus_value *value, uint32_t declared) {
    if (value->kind != S7COMMPLUS_VALUE_STRING || value->text == NULL) return S7COMMPLUS_ERR_ARGUMENT;
    /* A guessed maximum would not match a shorter declaration: PLCSIM Advanced V8 (CPU 1511)
     * refused a STRING[10] written with a maximum length of 254. */
    if (declared == 0 || declared > (wide ? WSTRING_MAX : STRING_MAX)) return S7COMMPLUS_ERR_RANGE;
    s7cp_buf chars;
    s7cp_buf_init(&chars);
    const char *cursor = value->text;
    size_t length = 0;
    while (*cursor != '\0') {
        int32_t code = next_utf8(&cursor);
        if (code < 0) {
            s7cp_buf_free(&chars);
            return S7COMMPLUS_ERR_ARGUMENT;
        }
        if (wide) {
            if (code >= 0x10000) {
                uint32_t rest = (uint32_t)code - 0x10000;
                s7cp_buf_u16(&chars, (uint16_t)(0xd800 + (rest >> 10)));
                s7cp_buf_u16(&chars, (uint16_t)(0xdc00 + (rest & 0x3ff)));
                length += 2;
            } else {
                s7cp_buf_u16(&chars, (uint16_t)code);
                length++;
            }
        } else if (code <= 0xff) {
            s7cp_buf_u8(&chars, (uint8_t)code);
            length++;
        } else {
            s7cp_buf_free(&chars);
            return S7COMMPLUS_ERR_RANGE; /* not Latin-1 */
        }
    }
    if (length > declared) {
        s7cp_buf_free(&chars);
        return S7COMMPLUS_ERR_RANGE;
    }
    /* Padded to the declared length: an element of an Array of String is rejected
     * otherwise (PLCSIM Advanced, CPU 1511, FW V2.9). */
    if (wide) {
        s7cp_buf_u16(out, (uint16_t)declared);
        s7cp_buf_u16(out, (uint16_t)length);
    } else {
        s7cp_buf_u8(out, (uint8_t)declared);
        s7cp_buf_u8(out, (uint8_t)length);
    }
    s7cp_buf_append(out, chars.data, chars.size);
    for (size_t index = 0; index < (declared - length) * (wide ? 2u : 1u); index++) s7cp_buf_u8(out, 0);
    s7cp_buf_free(&chars);
    return S7COMMPLUS_OK;
}

static s7commplus_status encode_into(s7cp_buf *out, uint32_t code, const s7commplus_value *value, uint32_t declared) {
    int negative;
    uint64_t magnitude;
    if (code == S7COMMPLUS_SDT_BOOL || code == S7COMMPLUS_SDT_BBOOL) {
        if (value->kind == S7COMMPLUS_VALUE_BOOL) {
            s7cp_buf_u8(out, value->as.boolean ? 1 : 0);
            return S7COMMPLUS_OK;
        }
        if (!integer_of(value, &negative, &magnitude)) return S7COMMPLUS_ERR_ARGUMENT;
        if (negative || magnitude > 1) return S7COMMPLUS_ERR_RANGE;
        s7cp_buf_u8(out, (uint8_t)magnitude);
        return S7COMMPLUS_OK;
    }
    int is_signed;
    size_t size = int_format(code, &is_signed);
    if (size != 0) {
        if (!integer_of(value, &negative, &magnitude)) return S7COMMPLUS_ERR_ARGUMENT;
        return pack_int(out, negative, magnitude, size, is_signed);
    }
    switch (code) {
    case S7COMMPLUS_SDT_REAL:
    case S7COMMPLUS_SDT_LREAL: {
        double real;
        if (value->kind == S7COMMPLUS_VALUE_FLOAT) real = value->as.real;
        else if (value->kind == S7COMMPLUS_VALUE_INT) real = (double)value->as.integer;
        else if (value->kind == S7COMMPLUS_VALUE_UINT) real = (double)value->as.unsigned_integer;
        else return S7COMMPLUS_ERR_ARGUMENT;
        if (code == S7COMMPLUS_SDT_LREAL) {
            uint64_t bits;
            memcpy(&bits, &real, sizeof bits);
            s7cp_buf_u64(out, bits);
            return S7COMMPLUS_OK;
        }
        /* Finite values beyond FLT_MAX do not fit; infinities and NaN pass as they are. */
        if (real - real == 0.0 && (real > 3.4028234663852886e38 || real < -3.4028234663852886e38)) return S7COMMPLUS_ERR_RANGE;
        float single = (float)real;
        uint32_t bits;
        memcpy(&bits, &single, sizeof bits);
        s7cp_buf_u32(out, bits);
        return S7COMMPLUS_OK;
    }
    case S7COMMPLUS_SDT_CHAR:
    case S7COMMPLUS_SDT_WCHAR: {
        uint32_t character;
        if (value->kind == S7COMMPLUS_VALUE_CHAR) {
            character = value->as.character;
        } else if (value->kind == S7COMMPLUS_VALUE_STRING && value->text != NULL) {
            const char *cursor = value->text;
            int32_t first = next_utf8(&cursor);
            if (first < 0 || *cursor != '\0' || value->text[0] == '\0') return S7COMMPLUS_ERR_ARGUMENT;
            character = (uint32_t)first;
        } else {
            return S7COMMPLUS_ERR_ARGUMENT;
        }
        if (code == S7COMMPLUS_SDT_CHAR) {
            if (character > 0xff) return S7COMMPLUS_ERR_RANGE;
            s7cp_buf_u8(out, (uint8_t)character);
        } else {
            if (character > 0xffff || (character >= 0xd800 && character <= 0xdfff)) return S7COMMPLUS_ERR_RANGE;
            s7cp_buf_u16(out, (uint16_t)character);
        }
        return S7COMMPLUS_OK;
    }
    case S7COMMPLUS_SDT_STRING: return encode_string(out, 0, value, declared);
    case S7COMMPLUS_SDT_WSTRING: return encode_string(out, 1, value, declared);
    case S7COMMPLUS_SDT_DATE: {
        if (value->kind != S7COMMPLUS_VALUE_DATE) return S7COMMPLUS_ERR_ARGUMENT;
        const s7commplus_datetime *d = &value->as.datetime;
        if (!valid_date(d->year, d->month, d->day)) return S7COMMPLUS_ERR_RANGE;
        int64_t days = days_from_civil(d->year, d->month, d->day) - DAYS_1990;
        if (days < 0 || days > DATE_MAX_DAYS) return S7COMMPLUS_ERR_RANGE;
        s7cp_buf_u16(out, (uint16_t)days);
        return S7COMMPLUS_OK;
    }
    case S7COMMPLUS_SDT_TIME:
    case S7COMMPLUS_SDT_LTIME:
    case S7COMMPLUS_SDT_S5TIME: {
        int64_t amount;
        if (value->kind == S7COMMPLUS_VALUE_DURATION && code != S7COMMPLUS_SDT_LTIME) {
            if (value->as.nanoseconds % NS_PER_MS != 0) return S7COMMPLUS_ERR_RANGE;
            amount = value->as.nanoseconds / NS_PER_MS;
        } else {
            S7CP_TRY(amount_of(value, S7COMMPLUS_VALUE_DURATION, &amount));
        }
        int is_negative = amount < 0;
        uint64_t amount_magnitude = is_negative ? (uint64_t)0 - (uint64_t)amount : (uint64_t)amount;
        if (code == S7COMMPLUS_SDT_TIME) return pack_int(out, is_negative, amount_magnitude, 4, 1);
        if (code == S7COMMPLUS_SDT_LTIME) return pack_int(out, is_negative, amount_magnitude, 8, 1);
        for (unsigned index = 0; index < 4; index++) {
            int64_t base = s5_bases_ms[index];
            if (amount >= 0 && amount % base == 0 && amount / base <= 999) {
                uint32_t count = (uint32_t)(amount / base);
                s7cp_buf_u16(out, (uint16_t)(index << 12 | (count / 100) << 8 | to_bcd(count % 100)));
                return S7COMMPLUS_OK;
            }
        }
        return S7COMMPLUS_ERR_RANGE; /* 0 to 9990 s, in steps of its time base */
    }
    case S7COMMPLUS_SDT_TIME_OF_DAY:
    case S7COMMPLUS_SDT_LTOD: {
        int nanos = code == S7COMMPLUS_SDT_LTOD;
        int64_t amount;
        if (value->kind == S7COMMPLUS_VALUE_TIME_OF_DAY && !nanos) {
            if (value->as.nanoseconds % NS_PER_MS != 0) return S7COMMPLUS_ERR_RANGE;
            amount = value->as.nanoseconds / NS_PER_MS;
        } else {
            S7CP_TRY(amount_of(value, S7COMMPLUS_VALUE_TIME_OF_DAY, &amount));
        }
        if (amount < 0 || (uint64_t)amount >= (nanos ? NS_PER_DAY : MS_PER_DAY)) return S7COMMPLUS_ERR_RANGE;
        if (nanos) s7cp_buf_u64(out, (uint64_t)amount);
        else s7cp_buf_u32(out, (uint32_t)amount);
        return S7COMMPLUS_OK;
    }
    case S7COMMPLUS_SDT_LDT: {
        int64_t amount;
        if (value->kind == S7COMMPLUS_VALUE_DATE_TIME) {
            const s7commplus_datetime *dt = &value->as.datetime;
            if (!valid_datetime(dt)) return S7COMMPLUS_ERR_RANGE;
            int64_t days = days_from_civil(dt->year, dt->month, dt->day);
            /* 1970-01-01 to 2262-04-11 23:47:16.854775807 */
            if (days < 0 || days > 106751) return S7COMMPLUS_ERR_RANGE;
            int64_t seconds = days * 86400 + dt->hour * 3600 + dt->minute * 60 + dt->second;
            if (seconds > INT64_MAX / 1000000000 ||
                seconds * 1000000000 > INT64_MAX - (int64_t)dt->nanosecond) {
                return S7COMMPLUS_ERR_RANGE;
            }
            amount = seconds * 1000000000 + dt->nanosecond;
        } else {
            int negative_amount;
            uint64_t amount_magnitude;
            if (!integer_of(value, &negative_amount, &amount_magnitude)) return S7COMMPLUS_ERR_ARGUMENT;
            if (negative_amount || amount_magnitude > (uint64_t)INT64_MAX) return S7COMMPLUS_ERR_RANGE;
            amount = (int64_t)amount_magnitude;
        }
        s7cp_buf_u64(out, (uint64_t)amount);
        return S7COMMPLUS_OK;
    }
    case S7COMMPLUS_SDT_DATE_AND_TIME: {
        if (value->kind != S7COMMPLUS_VALUE_DATE_TIME) return S7COMMPLUS_ERR_ARGUMENT;
        const s7commplus_datetime *dt = &value->as.datetime;
        if (!valid_datetime(dt) || dt->year < 1990 || dt->year > 2089 || dt->nanosecond % 1000000u != 0) {
            return S7COMMPLUS_ERR_RANGE;
        }
        uint32_t ms = dt->nanosecond / 1000000u;
        s7cp_buf_u8(out, to_bcd((uint32_t)(dt->year % 100)));
        s7cp_buf_u8(out, to_bcd(dt->month));
        s7cp_buf_u8(out, to_bcd(dt->day));
        s7cp_buf_u8(out, to_bcd(dt->hour));
        s7cp_buf_u8(out, to_bcd(dt->minute));
        s7cp_buf_u8(out, to_bcd(dt->second));
        s7cp_buf_u8(out, to_bcd(ms / 10));
        s7cp_buf_u8(out, (uint8_t)((ms % 10) << 4 | weekday(dt)));
        return S7COMMPLUS_OK;
    }
    default: return S7COMMPLUS_ERR_UNSUPPORTED;
    }
}

s7commplus_status s7commplus_value_encode(uint32_t softdatatype, const s7commplus_value *value,
                                          uint32_t string_length, uint8_t **raw, size_t *size) {
    if (value == NULL || raw == NULL || size == NULL) return S7COMMPLUS_ERR_ARGUMENT;
    s7cp_buf out;
    s7cp_buf_init(&out);
    s7commplus_status status = encode_into(&out, softdatatype, value, string_length);
    if (status == S7COMMPLUS_OK && out.failed) status = S7COMMPLUS_ERR_NO_MEMORY;
    if (status != S7COMMPLUS_OK) {
        s7cp_buf_free(&out);
        return status;
    }
    *size = out.size;
    *raw = out.data != NULL ? out.data : malloc(1);
    return *raw != NULL ? S7COMMPLUS_OK : S7COMMPLUS_ERR_NO_MEMORY;
}

int s7commplus_tag_is_member(const char *prefix, const char *name) {
    size_t length = strlen(prefix);
    return strlen(name) > length && strncmp(name, prefix, length) == 0 && (name[length] == '.' || name[length] == '[');
}
