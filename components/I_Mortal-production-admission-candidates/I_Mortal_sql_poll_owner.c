#include "I_Mortal_sql_poll_owner.h"
#include "I_Mortal_sql_tls_connection.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "I_Mortal requires lock-free owner gates");

struct I_Mortal_sql_poll_owner {
    PGconn *connection;
    I_Mortal_sql_poll_ports ports;
    unsigned char ca[32];
    unsigned char connection_binding[32];
    char login[128];
    uint64_t last_ms, deadline_ms;
    int phase; /* 0 retired, 1 TLS negotiation, 2 gated startup/auth, 3 complete */
    atomic_int busy;
    atomic_int retired;
};

static void I_Mortal_poll_close(I_Mortal_sql_poll_owner *owner)
{
    PGconn *connection = owner->connection;
    owner->connection = NULL; /* Detach before native cleanup can reenter. */
    if (connection != NULL) PQfinish(connection);
}

static int I_Mortal_poll_time(I_Mortal_sql_poll_owner *owner, uint64_t *now)
{
    uint64_t value;
    if (atomic_load(&owner->retired) != 0) return 0;
    value = owner->ports.clock_ms(owner->ports.context);
    if (atomic_load(&owner->retired) != 0 || value < owner->last_ms || value >= owner->deadline_ms) return 0;
    owner->last_ms = value;
    *now = value;
    return 1;
}

static int I_Mortal_poll_current(I_Mortal_sql_poll_owner *owner, uint64_t *now)
{
    uint64_t start;
    unsigned char binding[32];
    memcpy(binding, owner->connection_binding, sizeof(binding));
    if (I_Mortal_poll_time(owner, &start) != 1 ||
        owner->ports.current(owner->ports.context, binding, start) != 1 ||
        memcmp(binding, owner->connection_binding, sizeof(binding)) != 0 ||
        I_Mortal_poll_time(owner, now) != 1 || *now - start > 5000) return 0;
    return 1;
}

I_Mortal_sql_poll_owner *I_Mortal_sql_poll_owner_create(
    PGconn *connection, const char *login, const unsigned char ca_sha256[32],
    const unsigned char connection_binding[32],
    uint64_t deadline_ms, const I_Mortal_sql_poll_ports *ports)
{
    I_Mortal_sql_poll_owner *owner;
    uint64_t now;
    unsigned int i, nonzero = 0, binding_nonzero = 0;
    size_t length;
    if (connection == NULL || login == NULL || ca_sha256 == NULL ||
        connection_binding == NULL || ports == NULL ||
        ports->clock_ms == NULL || ports->current == NULL ||
        PQstatus(connection) != CONNECTION_SSL_STARTUP) return NULL;
    for (length = 0; length < 128 && login[length] != 0; ++length) {
        const unsigned char c = (unsigned char)login[length];
        if (!((c >= 'a' && c <= 'z') || (length > 0 &&
              ((c >= '0' && c <= '9') || c == '_' || c == '@' || c == '.' || c == '-'))))
            return NULL;
    }
    if (length == 0 || length > 127 || strcmp(login, "i_mortal_enrollment_runtime") == 0)
        return NULL;
    for (i = 0; i < 32; ++i) {
        nonzero |= ca_sha256[i];
        binding_nonzero |= connection_binding[i];
    }
    if (nonzero == 0 || binding_nonzero == 0) return NULL;
    owner = calloc(1, sizeof(*owner));
    if (owner == NULL) return NULL;
    owner->connection = connection;
    owner->ports = *ports;
    memcpy(owner->ca, ca_sha256, 32);
    memcpy(owner->connection_binding, connection_binding, 32);
    memcpy(owner->login, login, length + 1);
    atomic_init(&owner->retired, 0);
    atomic_init(&owner->busy, 1); /* Not reentrant during construction. */
    now = owner->ports.clock_ms(owner->ports.context);
    if (now < 1000 || deadline_ms > UINT64_C(253402300799000) ||
        deadline_ms <= now || deadline_ms - now > 60000) goto fail;
    owner->last_ms = now;
    owner->deadline_ms = deadline_ms;
    if (I_Mortal_poll_current(owner, &now) != 1 ||
        PQstatus(connection) != CONNECTION_SSL_STARTUP) goto fail;
    owner->phase = 1;
    atomic_store(&owner->busy, 0);
    return owner;
fail:
    free(owner);
    return NULL;
}

PostgresPollingStatusType I_Mortal_sql_poll_owner_step(I_Mortal_sql_poll_owner *owner)
{
    PostgresPollingStatusType result = PGRES_POLLING_FAILED;
    ConnStatusType stage;
    uint64_t now, started;
    int expected = 0;
    if (owner == NULL) return PGRES_POLLING_FAILED;
    if (!atomic_compare_exchange_strong(&owner->busy, &expected, 1)) {
        atomic_store(&owner->retired, 1);
        return PGRES_POLLING_FAILED;
    }
    if (owner->phase != 1 && owner->phase != 2) goto fail;
    if (I_Mortal_poll_time(owner, &started) != 1 ||
        I_Mortal_poll_current(owner, &now) != 1 || now - started > 5000) goto fail;
    stage = PQstatus(owner->connection);
    if (owner->phase == 1 && stage != CONNECTION_SSL_STARTUP) goto fail;
    if (owner->phase == 2) {
        if (stage == CONNECTION_MADE) {
            if (I_Mortal_sql_tls_prestartup_check(owner->connection, owner->login,
                                                 owner->ca, now) != 1 ||
                I_Mortal_poll_current(owner, &now) != 1) goto fail;
        } else if (stage != CONNECTION_AWAITING_RESPONSE && stage != CONNECTION_AUTH_OK)
            goto fail;
    }
    /* An authority callback must not advance or replace connection state. */
    if (PQstatus(owner->connection) != stage) goto fail;
    if (I_Mortal_poll_time(owner, &now) != 1 || now - started > 5000) goto fail;
    result = PQconnectPoll(owner->connection);
    if (I_Mortal_poll_current(owner, &now) != 1 || now - started > 5000) goto fail;
    stage = PQstatus(owner->connection);
    if (result != PGRES_POLLING_READING && result != PGRES_POLLING_WRITING &&
        result != PGRES_POLLING_OK) goto fail;
    if (owner->phase == 1) {
        if (stage == CONNECTION_MADE && result == PGRES_POLLING_WRITING) {
            if (I_Mortal_sql_tls_prestartup_check(owner->connection, owner->login,
                                                 owner->ca, now) != 1 ||
                I_Mortal_poll_current(owner, &now) != 1) goto fail;
            owner->phase = 2;
        } else if (stage != CONNECTION_SSL_STARTUP || result == PGRES_POLLING_OK)
            goto fail;
    } else if (result == PGRES_POLLING_OK) {
        if (stage != CONNECTION_OK ||
            I_Mortal_sql_tls_connection_check(owner->connection, owner->login,
                                              owner->ca, now) != 1 ||
            I_Mortal_poll_current(owner, &now) != 1) goto fail;
        owner->phase = 3;
    } else if (stage != CONNECTION_AWAITING_RESPONSE && stage != CONNECTION_AUTH_OK)
        goto fail;
    if (I_Mortal_poll_time(owner, &now) != 1 || now - started > 5000) goto fail;
    atomic_store(&owner->busy, 0);
    return result;
fail:
    atomic_store(&owner->retired, 1);
    owner->phase = 0;
    I_Mortal_poll_close(owner);
    atomic_store(&owner->busy, 0);
    return PGRES_POLLING_FAILED;
}

void I_Mortal_sql_poll_owner_destroy(I_Mortal_sql_poll_owner *owner)
{
    /* Factory must never destroy during a concurrent call or retain this pointer. */
    if (owner == NULL) return;
    atomic_store(&owner->busy, 1);
    atomic_store(&owner->retired, 1);
    owner->phase = 0;
    I_Mortal_poll_close(owner);
    free(owner);
}
