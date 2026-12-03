#ifndef IMORTAL_EXECUTION_REGISTRY_EXEC_H
#define IMORTAL_EXECUTION_REGISTRY_EXEC_H
#include <stddef.h>
#include <stdint.h>
/* Dedicated single-threaded nonroot Linux backend child, before credentials.
 * New ABI only: fd3 = unnamed credential IPC socket, fd4 = sealed PUBLIC
 * bootstrap. At most one extra: fd5, a root-owned, single-link, blocking RDWR
 * character device with safe permission/status/descriptor flags. No arbitrary
 * regular-file, socket, pipe, directory or second capability is accepted.
 * These shape checks are NOT TPM identity admission. The post-exec factory must
 * verify independently approved object/device pins before device I/O.
 * No automatic FD remapping, paths, commands or environment.
 * Both digests MUST come from independent approved policy, not local observation.
 * Source/library success is not enrollment or executable/image approval.
 * Caller retains descriptors on denial. Success replaces the process.
 * Bootstrap is read using pread offset0; its inherited offset is not authority.
 * Mandatory pre-exec Landlock ABI>=5 denies ambient content writes and path
 * mutation, inherited by Go threads. Reads, metadata changes, already-open
 * descriptors and network confinement are NOT accepted by this layer.
 * No policy parser, TPM admission, supervisor or complete sandbox is supplied.
 */
/* Public expected pins MUST come from independent approval for this exact
 * handoff, not a local fstat observation. NULL is required when count is zero.
 * Device launches require the approved fd4 object's prefix: ASCII IMRTDEV1,
 * then these three uint64 big-endian pins (32 bytes total), followed by canonical
 * bootstrap JSON. The approved full-object hash covers the pins and JSON.
 * This struct supplies no signatures, attestation or root authorization. */
struct imortal_registry_tpm_identity {uint64_t object_device,inode,device_number;};
int imortal_execution_registry_exec_v2(int executable,const uint8_t approved_executable[32],
 const uint8_t approved_public_bootstrap[32],const int *additional,size_t count,
 const struct imortal_registry_tpm_identity *approved_device);
/* Legacy five-argument entry: zero extras only. Device handoff requires v2. */
int imortal_execution_registry_exec(int executable,const uint8_t approved_executable[32],
 const uint8_t approved_public_bootstrap[32],const int *additional,size_t count);
#endif
