#ifndef IMORTAL_CONTROL_EXECUTABLE_MEASUREMENT_H
#define IMORTAL_CONTROL_EXECUTABLE_MEASUREMENT_H
/* Trusted native PRE-GUARD only. Hashes the running executable through the fixed
 * procfs /proc/self/exe kernel link, never a caller-supplied path or descriptor.
 * Requires nonroot main thread, inactive guard, a fully sealed anonymous owned
 * native ELF64 object <=128MiB. Temporary descriptors close; output zeros on
 * denial. No shell/env/keys or app/model tool. External guardian bounds runtime.
 * Raw SHA256 establishes byte identity only, NOT independent approval, immutable
 * dependency/image integrity, publisher identity, or hardware attestation. */
int imortal_control_executable_measure(unsigned char [32]);
#endif
