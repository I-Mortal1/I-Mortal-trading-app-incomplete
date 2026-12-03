#ifndef IMORTAL_CONVERSATION_ENTRY_ARGUMENTS_H
#define IMORTAL_CONVERSATION_ENTRY_ARGUMENTS_H

#include <stddef.h>
#include <string.h>

/* Review-only. The admitted native entry must independently verify its
 * environment, descriptor roles, sandbox, and the exact mounted file bytes.
 */
static inline int exact_conversation_arguments(int argc, char *const argv[])
{
    static const char *const expected[] = {
        "node",
        "--jitless",
        "--no-expose-wasm",
        "--disallow-code-generation-from-strings",
        "--disable-proto=throw",
        "--no-addons",
        "--no-global-search-paths",
        "--disable-sigusr1",
        "--report-exclude-env",
        "--report-exclude-network",
        "--zero-fill-buffers",
        "--permission",
        "--allow-fs-read=/opt/imortal-analysis/conversation/analysis_conversation_frame.entry.mjs",
        "--allow-fs-read=/opt/imortal-analysis/conversation/analysis_conversation_frame.worker.mjs",
        "/opt/imortal-analysis/conversation/analysis_conversation_frame.entry.mjs",
    };
    const size_t count = sizeof(expected) / sizeof(expected[0]);
    if (argv == NULL || argc != (int)count)
        return 0;
    for (size_t i = 0; i < count; ++i)
        if (argv[i] == NULL || strcmp(argv[i], expected[i]) != 0)
            return 0;
    return argv[count] == NULL;
}

#endif
