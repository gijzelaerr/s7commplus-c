#include "s7commplus/status.h"
#include "s7commplus/version.h"

const char *s7commplus_version(void) { return S7COMMPLUS_VERSION_STRING; }

const char *s7commplus_status_string(s7commplus_status status) {
    switch (status) {
    case S7COMMPLUS_OK: return "success";
    case S7COMMPLUS_ERR_TRUNCATED: return "the input ends inside a value";
    case S7COMMPLUS_ERR_TOO_LONG: return "a VLQ has more groups than its type allows";
    case S7COMMPLUS_ERR_RANGE: return "a value does not fit its type";
    case S7COMMPLUS_ERR_MALFORMED: return "malformed input";
    case S7COMMPLUS_ERR_UNSUPPORTED: return "not supported";
    case S7COMMPLUS_ERR_NO_MEMORY: return "out of memory";
    case S7COMMPLUS_ERR_ARGUMENT: return "invalid argument";
    case S7COMMPLUS_ERR_IO: return "socket error";
    case S7COMMPLUS_ERR_TIMEOUT: return "timed out";
    case S7COMMPLUS_ERR_CLOSED: return "connection closed by the peer";
    case S7COMMPLUS_ERR_PROTOCOL: return "protocol error";
    case S7COMMPLUS_ERR_PLC: return "the PLC refused the request";
    case S7COMMPLUS_ERR_NOT_CONNECTED: return "not connected";
    case S7COMMPLUS_ERR_TLS: return "TLS error";
    case S7COMMPLUS_ERR_INTEGRITY: return "integrity check failed";
    case S7COMMPLUS_ERR_AUTH: return "authentication failed";
    }
    return "unknown status";
}
