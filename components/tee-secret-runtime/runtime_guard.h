#ifndef IMORTAL_RUNTIME_GUARD_H
#define IMORTAL_RUNTIME_GUARD_H
#include <stddef.h>

/* Dedicated Linux worker only, before any key/credential acquisition. Not a
 * Python extension, enrollment authority, private-key API or TEE verifier. */
int imortal_runtime_guard_init(void);
int imortal_runtime_guard_check(void);
int imortal_runtime_guard_owner(void);
/* Startup-only inventory, not a filesystem/network sandbox. Stdio must be open
 * and separately blackholed by the measured launcher. No path/handle values
 * are logged and unexpected handles are rejected, never silently closed. */
int imortal_runtime_guard_inherited_descriptors(const int *allowed,size_t count);
/* Linux startup check only: metadata inspection, no redirection or output.
 * Caller must enforce before acquiring secrets; not implied by guard_init. */
int imortal_runtime_guard_null_standard_streams(void);
void *imortal_guarded_alloc(size_t length);
int imortal_guarded_free(void *address, size_t length);
#endif
