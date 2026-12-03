#ifndef IMORTAL_ADMISSION_CAPSULE_PYTHON_V1_H
#define IMORTAL_ADMISSION_CAPSULE_PYTHON_V1_H
#include <Python.h>
#include "admission_acceptor_v1.h"
/* I_Mortal TRUSTED NATIVE HOST ONLY. No PyInit/module method/FFI export.
 * Main CPython interpreter with GIL must already exist in the measured host.
 * Native independently authenticated currentness/context only; never a Python
 * callback, app/model pointer, request-derived pin or self-enrollment.
 * Borrows fixed FD3/FD4. Returns one owned reference to exactly 192 PUBLIC
 * bytes after native validation, or NULL. No Python error is set before
 * interpreter/GIL safety is established. Every call consumes the one-use latch.
 * No loader, interpreter initialization, import, path/env selection, exec, key
 * operation or signing authority. Deployment/launcher acceptance remains pending.
 */
PyObject *imortal_admission_capsule_python_once_v1(const struct imortal_admission_capsule_pin_v1 *,imortal_admission_handoff_current_v1,void *);
#endif
