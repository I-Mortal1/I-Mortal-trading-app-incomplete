#ifndef IMORTAL_CONVERSATION_ENTRY_DESCRIPTORS_H
#define IMORTAL_CONVERSATION_ENTRY_DESCRIPTORS_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

static inline int sample_conversation_pipe(int slot, struct stat *metadata)
{
    struct statfs filesystem;
    int access = slot == 0 ? O_RDONLY : O_WRONLY;
    return fstat(slot, metadata) == 0 && S_ISFIFO(metadata->st_mode) &&
           fstatfs(slot, &filesystem) == 0 && filesystem.f_type == PIPEFS_MAGIC &&
           fcntl(slot, F_GETFL) == (access | O_NONBLOCK) &&
           fcntl(slot, F_GETFD) == FD_CLOEXEC;
}

/* The native factory establishes exclusive pipe ownership independently. */
static inline int exact_conversation_descriptors(void)
{
    struct stat before[3];
    for (int i = 0; i < 3; ++i) {
        if (!sample_conversation_pipe(i, &before[i]))
            return 0;
        for (int j = 0; j < i; ++j)
            if (before[i].st_dev == before[j].st_dev &&
                before[i].st_ino == before[j].st_ino)
                return 0;
    }

    DIR *directory = opendir("/proc/self/fd");
    if (directory == NULL)
        return 0;
    int own = dirfd(directory);
    struct statfs filesystem;
    int valid = own >= 3 && fstatfs(own, &filesystem) == 0 &&
                filesystem.f_type == PROC_SUPER_MAGIC;
    unsigned seen = 0;
    char own_name[32];
    if (valid) {
        /* Compare the enumeration handle as a number without accepting
         * alternate spellings of the three standard descriptor slots. */
        unsigned value = (unsigned)own;
        size_t end = sizeof(own_name) - 1;
        own_name[end] = '\0';
        do {
            own_name[--end] = (char)('0' + value % 10);
            value /= 10;
        } while (value != 0);
        while (valid) {
            errno = 0;
            struct dirent *entry = readdir(directory);
            if (entry == NULL) {
                valid = errno == 0;
                break;
            }
            const char *name = entry->d_name;
            if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 ||
                strcmp(name, own_name + end) == 0)
                continue;
            if (name[0] < '0' || name[0] > '2' || name[1] != '\0') {
                valid = 0;
                break;
            }
            unsigned bit = 1U << (unsigned)(name[0] - '0');
            if (seen & bit)
                valid = 0;
            seen |= bit;
        }
    }
    if (closedir(directory) != 0 || !valid || seen != 7U)
        return 0;
    for (int i = 0; i < 3; ++i) {
        struct stat after;
        if (!sample_conversation_pipe(i, &after) ||
            after.st_dev != before[i].st_dev || after.st_ino != before[i].st_ino ||
            after.st_mode != before[i].st_mode || after.st_uid != before[i].st_uid ||
            after.st_gid != before[i].st_gid)
            return 0;
    }
    return 1;
}

#endif
