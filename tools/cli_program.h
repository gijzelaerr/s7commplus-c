/* The commands of s7commplus-cli on the program, its texts, the CPU and its jobs
 * (s7commplus/program.h). */
#ifndef S7CP_CLI_PROGRAM_H
#define S7CP_CLI_PROGRAM_H

#include "s7commplus/client.h"

/* What a command line is to this file, checked before connecting. */
typedef enum cli_program_verdict {
    CLI_NOT_MINE,
    CLI_RUN,
    CLI_USAGE,
    CLI_NOT_ALLOWED /* it changes the PLC and has no --allow-control */
} cli_program_verdict;

cli_program_verdict cli_program_check(int argc, char **argv);
/* Run a command that the check lets through. */
s7commplus_status cli_program_run(s7commplus_client *client, int argc, char **argv);

#endif
