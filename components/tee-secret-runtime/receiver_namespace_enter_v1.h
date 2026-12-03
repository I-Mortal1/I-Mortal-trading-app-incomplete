#ifndef IMORTAL_RECEIVER_NAMESPACE_ENTER_V1_H
#define IMORTAL_RECEIVER_NAMESPACE_ENTER_V1_H
#include "receiver_root_policy.h"
/* I_Mortal trusted child bootstrap only, never app/model/browser/FFI.
 * One attempt/process. Uses only fixed bundles validated by namespace_bundle_v1.
 * Requires null stdio, closed known staging inventory plus exactly one private
 * read barrier and one parent-created readiness socket. No commands/path/FD
 * selectors, credentials, key input or approval interface. Known receiver source
 * FDs and control-only FD10 are preserved; root/namespace bundle FDs are consumed.
 * Enters only selected user/net/IPC/UTS/mount namespaces, changes root via its
 * fixed O_PATH descriptor, rearms parent-death protection and drops capabilities.
 * PID namespace/UID/GID remain unchanged. Returns 1 only after checking current
 * root/ns identities, readonly root, null stdio and zero active/ambient/bounding
 * capabilities. 0 is pre-entry denial and may consume staging handles. Any
 * failure AFTER user-namespace entry immediately _exit(126); never rolls back.
 * Caller must retire the whole group after denial. No retry/fallback.
 * This does not implement descriptor issuance, immutable backing verification,
 * complete root layout, sandbox, independent admission or signing authority.
 * Existing full root policy and sealed loader checks remain mandatory. */
int imortal_receiver_namespace_enter_v1(unsigned,const struct imortal_receiver_root_policy *);
#endif
