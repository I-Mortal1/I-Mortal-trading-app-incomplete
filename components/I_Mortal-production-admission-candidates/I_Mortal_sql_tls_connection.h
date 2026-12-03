#ifndef I_MORTAL_SQL_TLS_CONNECTION_H
#define I_MORTAL_SQL_TLS_CONNECTION_H
#include <stdint.h>
#include <libpq-fe.h>

/* Unselected POST-authentication consistency only; NOT credential admission.
 * Native factory exclusively owns connection and independently admits all pins.
 * No PGconn/SSL pointer may be supplied by IPC, model, UI or a public request. */
int I_Mortal_sql_tls_connection_check(PGconn *connection,
                                    const char *expected_login,
                                    const unsigned char expected_ca_sha256[32],
                                    uint64_t now_ms);
/* Pre-startup public consistency only. Called by exclusive native owner at
 * TLS-complete CONNECTION_MADE before any further PQconnectPoll invocation.
 * No server version/SQL/current_user exists yet; these are checked later. */
int I_Mortal_sql_tls_prestartup_check(PGconn *connection,
                                    const char *expected_login,
                                    const unsigned char expected_ca_sha256[32],
                                    uint64_t now_ms);
#endif
