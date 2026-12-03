#include "I_Mortal_sql_parameters.h"
#include <stddef.h>
#include <string.h>

static int I_Mortal_sql_disjoint(const void *left, size_t left_size,
                                 const void *right, size_t right_size)
{
    uintptr_t a = (uintptr_t)left, b = (uintptr_t)right;
    return left != NULL && right != NULL && a <= UINTPTR_MAX - left_size &&
           b <= UINTPTR_MAX - right_size &&
           (a + left_size <= b || b + right_size <= a);
}

static int I_Mortal_sql_digest_nonzero(const unsigned char digest[32])
{
    unsigned int i, value = 0;
    for (i = 0; i < 32; ++i) value |= digest[i];
    return value != 0;
}

static void I_Mortal_sql_bigendian(uint64_t value, unsigned char output[32])
{
    unsigned int i;
    for (i = 0; i < 8; ++i) output[i] = (unsigned char)(value >> (56 - 8 * i));
}

int I_Mortal_sql_parameters_encode(unsigned int operation,
    const I_Mortal_sql_command *command, const I_Mortal_sql_checkpoint *checkpoint,
    I_Mortal_sql_binary_parameters *output)
{
    I_Mortal_sql_command action;
    I_Mortal_sql_checkpoint state;
    I_Mortal_sql_binary_parameters candidate = {0};
    uint64_t maximum_sequence;
    unsigned int i;
    if (output == NULL) return 0;
    if ((command != NULL && !I_Mortal_sql_disjoint(command, sizeof(*command), output, sizeof(*output))) ||
        (checkpoint != NULL && !I_Mortal_sql_disjoint(checkpoint, sizeof(*checkpoint), output, sizeof(*output))) ||
        (command != NULL && checkpoint != NULL &&
         !I_Mortal_sql_disjoint(command, sizeof(*command), checkpoint, sizeof(*checkpoint))))
        return 0; /* Never erase overlapping input/output. */
    memset(output, 0, sizeof(*output));
    if (command == NULL || checkpoint == NULL ||
        (operation != I_MORTAL_SQL_RESERVE && operation != I_MORTAL_SQL_READBACK))
        return 0;
    memcpy(&action, command, sizeof(action));
    memcpy(&state, checkpoint, sizeof(state));
    maximum_sequence = operation == I_MORTAL_SQL_RESERVE ?
        UINT64_C(9223372036854775805) : UINT64_C(9223372036854775806);
    if (action.writer_generation == 0 || action.writer_generation > INT64_MAX ||
        state.writer_generation != action.writer_generation ||
        state.sequence > maximum_sequence ||
        (operation == I_MORTAL_SQL_READBACK && state.sequence == 0) ||
        !I_Mortal_sql_digest_nonzero(state.head)) return 0;
    for (i = 0; i < 6; ++i) {
        if (!I_Mortal_sql_digest_nonzero(action.hashes[i])) return 0;
        memcpy(candidate.values[i], action.hashes[i], 32);
        candidate.lengths[i] = 32;
    }
    I_Mortal_sql_bigendian(action.writer_generation, candidate.values[6]);
    I_Mortal_sql_bigendian(state.sequence, candidate.values[7]);
    candidate.lengths[6] = candidate.lengths[7] = 8;
    memcpy(candidate.values[8], state.head, 32);
    candidate.lengths[8] = 32;
    memcpy(output, &candidate, sizeof(candidate));
    return 1;
}

const char *I_Mortal_sql_parameters_query(unsigned int operation)
{
    static const char reserve[] =
        "SELECT decision,checkpoint_sequence,checkpoint_head,generation FROM "
        "i_mortal_enrollment_reservation_v1.reserve_fenced("
        "CAST($1 AS bytea),CAST($2 AS bytea),CAST($3 AS bytea),"
        "CAST($4 AS bytea),CAST($5 AS bytea),CAST($6 AS bytea),"
        "CAST($7 AS bigint),CAST($8 AS bigint),CAST($9 AS bytea))";
    static const char readback[] =
        "SELECT authority_namespace,account_digest,scope_digest,attempt_digest,"
        "runtime_digest,policy_digest,writer_generation FROM "
        "i_mortal_enrollment_reservation_v1.read_reserved("
        "CAST($1 AS bytea),CAST($2 AS bytea),CAST($3 AS bytea),"
        "CAST($4 AS bytea),CAST($5 AS bytea),CAST($6 AS bytea),"
        "CAST($7 AS bigint),CAST($8 AS bigint),CAST($9 AS bytea))";
    if (operation == I_MORTAL_SQL_RESERVE) return reserve;
    if (operation == I_MORTAL_SQL_READBACK) return readback;
    return NULL;
}
