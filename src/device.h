/* The CPU's operating state, clock and identification, without I/O (s7commplus
 * identification.py and client.py's _parse_cpu_state). */
#ifndef S7CP_DEVICE_H
#define S7CP_DEVICE_H

#include "buffer.h"
#include "s7commplus/client.h"

#define S7CP_ID_CPU_EXEC_UNIT_RID 52u
#define S7CP_ID_CPU_COMMON_RID 50u
#define S7CP_ID_IM_DATA_RID 49u
#define S7CP_ID_IM0_DATA 3753u
#define S7CP_ID_IM1_DATA 4063u
#define S7CP_ID_IM2_DATA 4064u
#define S7CP_ID_IM3_DATA 4065u
#define S7CP_ID_CPU_COMMON_TIME 2421u
#define S7CP_ID_OBJECT_VARIABLE_TYPE_NAME 233u
#define S7CP_ID_OPERATING_STATE_REQ 0x877u

/* The CPU state in an EXPLORE(theCPUexecUnit) reply payload (after its ReturnValue or not:
 * the reply is scanned for the attributes). */
s7commplus_cpu_state s7cp_parse_cpu_state(const uint8_t *payload, size_t size);

/* The SetVariable payload of an operating-state request: a DINT PValue. */
void s7cp_encode_operating_state_request(s7cp_buf *out, int32_t state);
/* The SetVariable payload that sets the clock. */
void s7cp_encode_clock_write(s7cp_buf *out, uint64_t nanoseconds);

/* A GetVarSubStreamed reply: *return_value (non-zero: refused, and S7COMMPLUS_ERR_PLC), then
 * one scalar BLOB, WSTRING or TIMESTAMP PValue, which `value` points into. */
s7commplus_status s7cp_parse_variable_reply(const uint8_t *payload, size_t size, uint64_t *return_value,
                                            s7commplus_pvalue *value);

/* Decode one I&M record (address S7CP_ID_IM0_DATA to _IM3_DATA) into `identification`. An empty
 * I&M1 to I&M3 record, which a CPU with no project loaded returns, leaves its `has_` flag 0. */
s7commplus_status s7cp_parse_im_record(uint32_t address, const uint8_t *record, size_t size,
                                       s7commplus_identification *identification);

#endif
