#ifndef IMORTAL_REGISTRY_IPC_H
#define IMORTAL_REGISTRY_IPC_H
#include "registry_adapter.h"
#include <sys/types.h>
struct imortal_registry_ipc {
    int descriptor;
    pid_t actor_pid;
    uid_t actor_uid;
    unsigned initialized,active,exchanges;
};
/* Zeroed context; ownership transfers only on successful init. Factory-supplied
 * creator and actual channel-worker identities must be independently admitted.
 * Both socket endpoints need SO_PASSCRED before either child can send. */
int imortal_registry_ipc_init(struct imortal_registry_ipc *,int,pid_t,uid_t,pid_t,uid_t);
int imortal_registry_ipc_exchange(const unsigned char *,size_t,unsigned char [1024],size_t *,void *);
int imortal_registry_ipc_close(struct imortal_registry_ipc *);
#endif
