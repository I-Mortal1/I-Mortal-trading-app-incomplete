#ifndef I_MORTAL_BROKER_WRITER_PIPE_H
#define I_MORTAL_BROKER_WRITER_PIPE_H
#include <stddef.h>
#include <sys/types.h>

/* I_Mortal trusted native supervisor metadata check ONLY, never authority.
 * Expected descriptor/inode/owner comes from the independently admitted factory,
 * not wire/model input or discovery of the descriptor being checked. The factory
 * exclusively owns this parent endpoint and prevents concurrent replacement.
 * Child pipe-entry checks are a different topology and cannot replace this check.
 * Requires already installed guard, fixed nonprivileged identity and immutable
 * validated frame. No content access, writes, reservation or proof verification.
 * A passing check is not a lock or reusable permission: full current authorization,
 * replay consumption, deadline, whole-frame binding and final endpoint recheck
 * are required at the actual action boundary. Writer/child/watchdog not implemented.
 * Linux shared backend only; all five clients/browser remain unaccepted.
 */
struct imortal_broker_writer_pipe {
    int descriptor;
    dev_t device;
    ino_t inode;
    uid_t owner;
    gid_t group;
};
int imortal_broker_writer_pipe_check(const struct imortal_broker_writer_pipe *,size_t);
#endif
