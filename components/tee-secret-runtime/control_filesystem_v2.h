#ifndef IMORTAL_CONTROL_FILESYSTEM_V2_H
#define IMORTAL_CONTROL_FILESYSTEM_V2_H
/* Trusted future V2 process after runtime_guard_init. Exactly two fixed procfs
 * directories may be enumerated: self/task for thread checks, self/fd for
 * descriptor inventory. NO file-content, storage, create/edit/remove or execute
 * rights granted. No caller path/FD/store/endpoint/callback and no fallback.
 * Once per process; any failure means terminate. 0 success,-1 denial.
 * Landlock is NOT retroactive for open descriptors: independently verify the
 * complete fixed socket/null-stdio inventory before acquiring protected input.
 * This does not admit FD10 to legacy factories, authenticate peers, install a
 * full V2 host or accept production. Existing filesystem_guard remains unchanged.
 */
int imortal_control_filesystem_v2(void);
#endif
