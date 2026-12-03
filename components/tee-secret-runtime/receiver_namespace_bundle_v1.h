#ifndef IMORTAL_RECEIVER_NAMESPACE_BUNDLE_V1_H
#define IMORTAL_RECEIVER_NAMESPACE_BUNDLE_V1_H
#include "receiver_root_policy.h"
/* I_Mortal trusted pre-stage metadata validator only, never app/model/FFI.
 * Role1 uses FD50..55, role2 FD60..65, role3 FD70..75: root O_PATH directory,
 * user/mount/net/IPC/UTS readonly nsfs descriptors, all CLOEXEC and distinct.
 * Expected public pins MUST come from independent enrolled descriptor issuance.
 * Target user namespace must be a direct child of current user namespace and
 * owned by this nonroot UID; other four namespaces must belong to that target.
 * PID namespace remains current/approved. No namespace entry, mount/chroot,
 * capabilities, release, key/credential/signing or descriptor transfer occurs.
 * 1 is metadata consistency only, not provenance, image integrity, immutable
 * backing, independent admission or production acceptance. Caller keeps FDs;
 * temporary readonly ioctl/proc descriptors close. No paths/FD selectors input. */
int imortal_receiver_namespace_bundle_v1_check(unsigned,const struct imortal_receiver_root_policy *);
#endif
