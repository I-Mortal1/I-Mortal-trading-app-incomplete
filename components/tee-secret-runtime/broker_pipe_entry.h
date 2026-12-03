#ifndef I_MORTAL_BROKER_PIPE_ENTRY_H
#define I_MORTAL_BROKER_PIPE_ENTRY_H
#include "receiver_root_policy.h"

/* I_Mortal trusted single-threaded native broker-child pre-exec check only.
 * Fixed inventory: FD3 executable, FD4 public bootstrap, FD5 request input,
 * FD6 public result output, FD7 public outcome output. Null standard streams.
 * Pipes must be nonblocking anonymous pipefs endpoints, distinct, child-owned,
 * and survive exec. Parent endpoints remain exclusively native-supervisor-owned.
 * Caller supplies an independently approved current PRINCIPAL root identity;
 * neither discovery nor a successful metadata check supplies that approval.
 * No descriptor contents, credentials, policy files, network or signing access.
 * NO executable/bootstrap seal/hash verification, filter installation, exec,
 * protected input release, peer/epoch authentication or authority acceptance.
 * Those checks and a final action-boundary recheck are mandatory in the future
 * sealed broker factory. Sequential metadata checks are not an ownership lock.
 * Linux shared-backend source only; all five clients/browser need acceptance.
 * Denial leaves every descriptor caller-owned and unchanged.
 */
int imortal_broker_pipe_entry_check(const struct imortal_receiver_root_policy *);
#endif
