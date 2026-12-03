#ifndef I_MORTAL_SQL_POLL_OWNER_H
#define I_MORTAL_SQL_POLL_OWNER_H
#include <stdint.h>
#include <libpq-fe.h>

typedef struct I_Mortal_sql_poll_owner I_Mortal_sql_poll_owner;
/* Independently admitted native ports only. Neither callback is model-supplied. */
typedef struct {
    void *context;
    uint64_t (*clock_ms)(void *context);
    int (*current)(void *context, const unsigned char connection_binding[32],
                   uint64_t now_ms);
} I_Mortal_sql_poll_ports;

/* Factory-only, fresh TLS-negotiation connection. No connection creation here.
 * Connection binding must originate from independently admitted native evidence,
 * never a caller claim. Callback receives a copy and must not mutate it.
 * On success ownership of PGconn transfers to this owner, with no caller close.
 * On failure caller retains PGconn and must close it. Protected inputs must stay
 * valid through construction; admitted callbacks/context through destruction. */
I_Mortal_sql_poll_owner *I_Mortal_sql_poll_owner_create(
    PGconn *connection, const char *login, const unsigned char ca_sha256[32],
    const unsigned char connection_binding[32],
    uint64_t deadline_ms, const I_Mortal_sql_poll_ports *ports);
/* Returns libpq polling status. FAILED is terminal; OK is not SQL authority.
 * No caller may separately poll/reset/reconnect/use the bound PGconn. */
PostgresPollingStatusType I_Mortal_sql_poll_owner_step(I_Mortal_sql_poll_owner *owner);
/* Exclusive owner only, after all calls finish. Closes any remaining PGconn. */
void I_Mortal_sql_poll_owner_destroy(I_Mortal_sql_poll_owner *owner);
#endif
