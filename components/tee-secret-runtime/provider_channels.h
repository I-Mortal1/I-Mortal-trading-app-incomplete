#ifndef IMORTAL_PROVIDER_CHANNELS_H
#define IMORTAL_PROVIDER_CHANNELS_H
#include <sys/types.h>
enum imortal_provider_role { IMORTAL_PROVIDER_REGISTRY=1,IMORTAL_PROVIDER_RECORD_RELEASE=2 };
struct imortal_provider_channel {
    unsigned role,timeout_ms;
    int descriptor;
    pid_t actor_pid,creator_pid;
    uid_t actor_uid,creator_uid;
    unsigned char role_binding[32];
};
struct imortal_provider_channels {
    unsigned version,count;
    unsigned char workload_binding[32];
    struct imortal_provider_channel channels[2];
};
/* Native factory preflight ONLY; never parses browser/JSON input, opens a path,
 * grants a descriptor or authenticates a service. Descriptors are borrowed;
 * their flags/options are not modified. Exactly two reviewed roles.
 * Optional store: owner-only 0700 directory, usable O_RDONLY descriptor with
 * FD_CLOEXEC; O_PATH and O_NONBLOCK are rejected.
 * Independent measured admission and signed per-message role/currentness proofs
 * remain mandatory. The existing worker still rejects these extra descriptors
 * until a separately reviewed factory entrypoint integrates this profile. */
int imortal_provider_channels_check(const struct imortal_provider_channels *,int control,int store);
#endif
