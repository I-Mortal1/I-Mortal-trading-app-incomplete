#include "I_Mortal_sql_result.h"
#include <stddef.h>
#include <string.h>

static int I_Mortal_result_disjoint(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t left = (uintptr_t)a, right = (uintptr_t)b;
    return a != NULL && b != NULL && left <= UINTPTR_MAX - an &&
           right <= UINTPTR_MAX - bn && (left + an <= right || right + bn <= left);
}

static const unsigned char *I_Mortal_result_field(const PGresult *result, int index,
    const char *name, Oid type, int bytes, const void *output, size_t output_size)
{
    const char *actual_name, *value;
    if (PQftype(result, index) != type || PQfformat(result, index) != 1 ||
        PQfmod(result, index) != -1 || PQgetisnull(result, 0, index) != 0 ||
        PQgetlength(result, 0, index) != bytes) return NULL;
    actual_name = PQfname(result, index);
    if (actual_name == NULL || strcmp(actual_name, name) != 0) return NULL;
    value = PQgetvalue(result, 0, index);
    if (value == NULL ||
        !I_Mortal_result_disjoint(value, (size_t)bytes, output, output_size)) return NULL;
    return (const unsigned char *)value;
}

static uint64_t I_Mortal_result_bigint(const unsigned char *value)
{
    uint64_t decoded = 0;
    unsigned int i;
    for (i = 0; i < 8; ++i) decoded = (decoded << 8) | value[i];
    return decoded;
}

static int I_Mortal_result_digest(const unsigned char *value)
{
    unsigned int i, nonzero = 0;
    for (i = 0; i < 32; ++i) nonzero |= value[i];
    return nonzero != 0;
}

int I_Mortal_sql_result_reservation(const PGresult *result,
                                   I_Mortal_sql_reservation_result *output)
{
    I_Mortal_sql_reservation_result candidate = {0};
    const unsigned char *decision, *sequence, *head, *generation;
    if (result == NULL || output == NULL ||
        !I_Mortal_result_disjoint(result, 1, output, sizeof(*output)) ||
        PQresultStatus(result) != PGRES_TUPLES_OK ||
        PQntuples(result) != 1 || PQnfields(result) != 4) return 0;
    decision = I_Mortal_result_field(result, 0, "decision", 25, 8, output, sizeof(*output));
    sequence = I_Mortal_result_field(result, 1, "checkpoint_sequence", 20, 8, output, sizeof(*output));
    head = I_Mortal_result_field(result, 2, "checkpoint_head", 17, 32, output, sizeof(*output));
    generation = I_Mortal_result_field(result, 3, "generation", 20, 8, output, sizeof(*output));
    if (decision == NULL || sequence == NULL || head == NULL || generation == NULL ||
        memcmp(decision, "reserved", 8) != 0 || !I_Mortal_result_digest(head)) return 0;
    candidate.committed.sequence = I_Mortal_result_bigint(sequence);
    candidate.committed.writer_generation = I_Mortal_result_bigint(generation);
    if (candidate.committed.sequence == 0 ||
        candidate.committed.sequence > UINT64_C(9223372036854775806) ||
        candidate.committed.writer_generation == 0 ||
        candidate.committed.writer_generation > INT64_MAX) return 0;
    memcpy(candidate.decision, decision, 8);
    memcpy(candidate.committed.head, head, 32);
    memcpy(output, &candidate, sizeof(candidate));
    return 1;
}

int I_Mortal_sql_result_readback(const PGresult *result,
                                I_Mortal_sql_command *output)
{
    static const char *const names[] = {"authority_namespace", "account_digest", "scope_digest",
        "attempt_digest", "runtime_digest", "policy_digest"};
    I_Mortal_sql_command candidate = {0};
    const unsigned char *value;
    unsigned int i;
    if (result == NULL || output == NULL ||
        !I_Mortal_result_disjoint(result, 1, output, sizeof(*output)) ||
        PQresultStatus(result) != PGRES_TUPLES_OK ||
        PQntuples(result) != 1 || PQnfields(result) != 7) return 0;
    for (i = 0; i < 6; ++i) {
        value = I_Mortal_result_field(result, (int)i, names[i], 17, 32, output, sizeof(*output));
        if (value == NULL || !I_Mortal_result_digest(value)) return 0;
        memcpy(candidate.hashes[i], value, 32);
    }
    value = I_Mortal_result_field(result, 6, "writer_generation", 20, 8, output, sizeof(*output));
    if (value == NULL) return 0;
    candidate.writer_generation = I_Mortal_result_bigint(value);
    if (candidate.writer_generation == 0 || candidate.writer_generation > INT64_MAX) return 0;
    memcpy(output, &candidate, sizeof(candidate));
    return 1;
}
