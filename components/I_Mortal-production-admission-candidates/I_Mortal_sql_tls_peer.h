#ifndef I_MORTAL_SQL_TLS_PEER_H
#define I_MORTAL_SQL_TLS_PEER_H
#include <stdint.h>
#include <openssl/ssl.h>

/* Unselected public-certificate consistency check, NOT authority admission.
 * Trusted native owner must exclusively hold ssl throughout this call.
 * Pointers, CA pin and time must never originate from model/wire claims.
 * Returns exactly 0 or 1; no connection, credential or signing operations. */
int I_Mortal_sql_tls_peer_check(const SSL *ssl,
                              const unsigned char expected_ca_sha256[32],
                              uint64_t now_ms);
#endif
