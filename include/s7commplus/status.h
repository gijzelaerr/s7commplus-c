/**
 * @file
 * Status codes of every s7commplus-c function.
 */
#ifndef S7COMMPLUS_STATUS_H
#define S7COMMPLUS_STATUS_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum s7commplus_status {
    S7COMMPLUS_OK = 0,
    S7COMMPLUS_ERR_TRUNCATED = -1,      /**< the input ends inside a value */
    S7COMMPLUS_ERR_TOO_LONG = -2,       /**< a VLQ has more groups than its type allows */
    S7COMMPLUS_ERR_RANGE = -3,          /**< a value does not fit its type */
    S7COMMPLUS_ERR_MALFORMED = -4,      /**< a field of the input is invalid */
    S7COMMPLUS_ERR_UNSUPPORTED = -5,    /**< a valid encoding this library does not handle */
    S7COMMPLUS_ERR_NO_MEMORY = -6,      /**< an allocation failed */
    S7COMMPLUS_ERR_ARGUMENT = -7,       /**< the caller passed an invalid argument */
    S7COMMPLUS_ERR_IO = -8,             /**< a socket operation failed */
    S7COMMPLUS_ERR_TIMEOUT = -9,        /**< the peer did not answer in time; the connection is closed */
    S7COMMPLUS_ERR_CLOSED = -10,        /**< the peer closed the connection */
    S7COMMPLUS_ERR_PROTOCOL = -11,      /**< the peer broke the protocol (wrong function, sequence, framing) */
    S7COMMPLUS_ERR_PLC = -12,           /**< the PLC refused the request; see the client's last return value */
    S7COMMPLUS_ERR_NOT_CONNECTED = -13, /**< the client has no session */
    S7COMMPLUS_ERR_TLS = -14,           /**< TLS failed, or this build has no TLS */
    S7COMMPLUS_ERR_INTEGRITY = -15,     /**< a reply failed its integrity check; the connection is closed */
    S7COMMPLUS_ERR_AUTH = -16           /**< authentication or legitimation failed */
} s7commplus_status;

/** A short English description of a status, never NULL. */
const char *s7commplus_status_string(s7commplus_status status);

/** The version of the library that is linked, "MAJOR.MINOR.PATCH"; compare it with
 * S7COMMPLUS_VERSION_STRING in s7commplus/version.h to catch a header/library mismatch. */
const char *s7commplus_version(void);

#ifdef __cplusplus
}
#endif

#endif
