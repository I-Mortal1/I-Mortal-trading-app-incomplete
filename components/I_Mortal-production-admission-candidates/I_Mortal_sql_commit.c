#include "I_Mortal_sql_commit.h"
#include <stddef.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

static int I_Mortal_commit_disjoint(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t left = (uintptr_t)a, right = (uintptr_t)b;
    return a != NULL && b != NULL && left <= UINTPTR_MAX - an &&
           right <= UINTPTR_MAX - bn && (left + an <= right || right + bn <= left);
}

int I_Mortal_sql_commit_validate(const I_Mortal_sql_checkpoint *expected,
    const I_Mortal_sql_command *command,
    const I_Mortal_sql_reservation_result *result,
    const I_Mortal_sql_command *reservation_readback,
    I_Mortal_sql_checkpoint *next)
{
    static const unsigned char domain[] = "I_Mortal:ENROLLMENT-RESERVATION-CHECKPOINT:V1\n";
    const void *buffers[] = {expected, command, result, reservation_readback, next};
    const size_t sizes[] = {sizeof(*expected), sizeof(*command), sizeof(*result),
                           sizeof(*reservation_readback), sizeof(*next)};
    I_Mortal_sql_checkpoint before;
    I_Mortal_sql_command action, row;
    I_Mortal_sql_reservation_result outcome;
    I_Mortal_sql_binary_parameters prior_parameters, after_parameters;
    unsigned char frame[sizeof(domain)-1+32+8+8+6*32], computed[EVP_MAX_MD_SIZE];
    unsigned int computed_size = 0;
    size_t i, j, offset = 0;
    const EVP_MD *algorithm;

    if (next == NULL) return 0;
    for (i = 0; i < 5; ++i)
        for (j = i + 1; j < 5; ++j)
            if (buffers[i] != NULL && buffers[j] != NULL &&
                !I_Mortal_commit_disjoint(buffers[i], sizes[i], buffers[j], sizes[j]))
                return 0; /* No mutation of overlapping storage. */
    memset(next, 0, sizeof(*next));
    if (expected == NULL || command == NULL || result == NULL || reservation_readback == NULL)
        return 0;
    memcpy(&before, expected, sizeof(before));
    memcpy(&action, command, sizeof(action));
    memcpy(&outcome, result, sizeof(outcome));
    memcpy(&row, reservation_readback, sizeof(row));
    if (I_Mortal_sql_parameters_encode(I_MORTAL_SQL_RESERVE, &action, &before,
                                       &prior_parameters) != 1 ||
        memcmp(action.hashes, row.hashes, sizeof(action.hashes)) != 0 ||
        row.writer_generation != action.writer_generation ||
        memcmp(outcome.decision, "reserved", 8) != 0 ||
        outcome.committed.sequence != before.sequence + 1 ||
        outcome.committed.writer_generation != before.writer_generation ||
        I_Mortal_sql_parameters_encode(I_MORTAL_SQL_READBACK, &action,
                                       &outcome.committed, &after_parameters) != 1)
        return 0;

    memcpy(frame + offset, domain, sizeof(domain)-1); offset += sizeof(domain)-1;
    memcpy(frame + offset, before.head, 32); offset += 32;
    memcpy(frame + offset, after_parameters.values[7], 8); offset += 8;
    memcpy(frame + offset, after_parameters.values[6], 8); offset += 8;
    memcpy(frame + offset, action.hashes, sizeof(action.hashes)); offset += sizeof(action.hashes);
    if (offset != sizeof(frame)) return 0;
    algorithm = EVP_sha256();
    if (algorithm == NULL ||
        EVP_Digest(frame, sizeof(frame), computed, &computed_size, algorithm, NULL) != 1 ||
        computed_size != 32 ||
        CRYPTO_memcmp(computed, outcome.committed.head, 32) != 0 ||
        CRYPTO_memcmp(computed, before.head, 32) == 0)
        return 0;
    memcpy(next, &outcome.committed, sizeof(*next));
    return 1;
}
