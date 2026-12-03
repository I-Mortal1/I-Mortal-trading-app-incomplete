#ifndef I_MORTAL_SQL_COMMIT_H
#define I_MORTAL_SQL_COMMIT_H
#include "I_Mortal_sql_parameters.h"

typedef struct {
    unsigned char decision[8]; /* Exactly reserved, no terminator/coercion. */
    I_Mortal_sql_checkpoint committed;
} I_Mortal_sql_reservation_result;

/* Public consistency only, NOT commit/source/currentness/permission evidence.
 * Five stable native buffers must be pairwise disjoint. Never wire pointers. */
int I_Mortal_sql_commit_validate(const I_Mortal_sql_checkpoint *expected,
    const I_Mortal_sql_command *command,
    const I_Mortal_sql_reservation_result *result,
    const I_Mortal_sql_command *reservation_readback,
    I_Mortal_sql_checkpoint *next);
#endif
