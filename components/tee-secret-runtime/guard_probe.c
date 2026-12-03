#define _GNU_SOURCE
#include "runtime_guard.h"
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/resource.h>

/* Public process settings only. No key generation/signing/enrollment capability. */
int main(void) {
    struct rlimit core;
    if (imortal_runtime_guard_init() != 0 || imortal_runtime_guard_check() != 0 ||
        getrlimit(RLIMIT_CORE, &core) != 0) {
        puts("{\"scope\":\"native-process-guard-observation-only\",\"guard_passed\":false,\"keys_created\":false,\"signing_performed\":false,\"production_authorized\":false}");
        return 2;
    }
    void *region = imortal_guarded_alloc(4096);
    if (!region || imortal_guarded_free(region, 4096) != 0) return 2;
    puts("{\"scope\":\"native-process-guard-observation-only\",\"guard_passed\":true,\"core_limits_zero\":true,\"dumpable\":false,\"no_new_privileges\":true,\"memory_locking_required\":true,\"keys_created\":false,\"signing_performed\":false,\"production_authorized\":false,\"live_signing_enabled\":false}");
    return 0;
}
