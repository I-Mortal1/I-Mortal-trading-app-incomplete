#ifndef IMORTAL_PROVIDER_EXEC_H
#define IMORTAL_PROVIDER_EXEC_H
#include <stddef.h>
#include <stdint.h>
/* Trusted single-threaded native child only, before acquiring credentials.
 * The digest and role must come from independently approved measured policy,
 * never caller/model/environment data. This loader supplies NO such authority.
 * Requires an already sealed anonymous ELF fd and exact declared application
 * fd inventory. No paths, arguments, environment, shell or fallback are accepted.
 * Does not own/close caller fds on denial. Success replaces this process.
 * Dynamic loader/dependencies and post-exec sandbox still require acceptance.
 * Linux backend only; not a mobile/client executable or wallet signing API. */
int imortal_provider_exec(int executable, const uint8_t approved_sha256[32],
    unsigned role, const int *application_fds, size_t count);
#endif
