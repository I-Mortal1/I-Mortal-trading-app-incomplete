#ifndef IMORTAL_RECEIVER_EXEC_H
#define IMORTAL_RECEIVER_EXEC_H
#include <stdint.h>
/* Trusted single-threaded Linux child only, before credentials. No model API.
 * Independent measured policy must supply BOTH hashes; this loader creates no
 * approval. Fixed descriptors: 3 sealed ELF (CLOEXEC), 4 sealed public bootstrap
 * (inherited), 5 message socket, 6 authority socket (inherited, connected Unix
 * streams). Exact inventory and null stdio mandatory. No paths, arguments,
 * environment or descriptor selection accepted. Denial leaves FDs caller-owned.
 * The inherited bootstrap descriptor is read-only by seals, not a signing key.
 * Native peer/currentness, image/dependencies, root/proc mounts, OS sandbox,
 * supervisor, cgroups and all five clients still require separate acceptance.
 * Success replaces this process; never interprets clean exit as authorization.
 */
int imortal_receiver_exec(const uint8_t executable_sha256[32],
                          const uint8_t bootstrap_sha256[32]);
#endif
