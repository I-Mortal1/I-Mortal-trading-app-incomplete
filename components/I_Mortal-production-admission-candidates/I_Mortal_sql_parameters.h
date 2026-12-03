#ifndef I_MORTAL_SQL_PARAMETERS_H
#define I_MORTAL_SQL_PARAMETERS_H
#include <stdint.h>

enum { I_MORTAL_SQL_RESERVE = 1, I_MORTAL_SQL_READBACK = 2 };
typedef struct {
    unsigned char hashes[6][32]; /* namespace/account/scope/attempt/runtime/policy */
    uint64_t writer_generation;
} I_Mortal_sql_command;
typedef struct {
    unsigned char head[32];
    uint64_t sequence;
    uint64_t writer_generation;
} I_Mortal_sql_checkpoint;
typedef struct {
    unsigned char values[9][32];
    unsigned char lengths[9]; /* 32,32,32,32,32,32,8,8,32; all binary */
} I_Mortal_sql_binary_parameters;

/* Public-data encoding only, not SQL authority. Valid native pointers required.
 * Disjoint input/output storage; failures clear output only when nonoverlapping. */
int I_Mortal_sql_parameters_encode(unsigned int operation,
    const I_Mortal_sql_command *command, const I_Mortal_sql_checkpoint *checkpoint,
    I_Mortal_sql_binary_parameters *output);
/* Fixed $n SQL templates only; invalid operation returns NULL. Not a query API. */
const char *I_Mortal_sql_parameters_query(unsigned int operation);
#endif
