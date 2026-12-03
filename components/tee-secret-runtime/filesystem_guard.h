#ifndef IMORTAL_FILESYSTEM_GUARD_H
#define IMORTAL_FILESYSTEM_GUARD_H
/* Dedicated single-threaded Linux process after runtime_guard_init, before
 * secret acquisition. -1 means terminate; no fallback or policy removal.
 * storage_directory is borrowed, private 0700/read-only directory, or -1.
 * This does not constrain already-open descriptors or implement authorization. */
int imortal_filesystem_guard(int storage_directory);
#endif
