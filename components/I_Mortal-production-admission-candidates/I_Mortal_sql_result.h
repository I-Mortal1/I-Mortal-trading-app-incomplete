#ifndef I_MORTAL_SQL_RESULT_H
#define I_MORTAL_SQL_RESULT_H
#include <libpq-fe.h>
#include "I_Mortal_sql_commit.h"

/* Public typed result consistency only. Exact accepted query/source required.
 * PGresult lifetime is exclusive; output is separate native-owned storage.
 * Failure leaves output unchanged. Caller must require exactly1 before use. */
int I_Mortal_sql_result_reservation(const PGresult *result,
                                   I_Mortal_sql_reservation_result *output);
int I_Mortal_sql_result_readback(const PGresult *result,
                                I_Mortal_sql_command *output);
#endif
