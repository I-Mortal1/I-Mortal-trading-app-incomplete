/* Unselected native entry for the fixed unavailable-only conversation worker. */
#include "analysis_syscalls.c"
#include <dlfcn.h>
#include <sys/sysmacros.h>
#include "conversation_entry_arguments.h"
#include "conversation_entry_descriptors.h"
#include "sealed_node_library.h"
#include "node_symbol_owner.h"

static int exact_source(const char *path, const char *expected)
{
    unsigned char bytes[32769], digest[32];
    static const char hex[] = "0123456789abcdef";
    struct stat info;
    size_t offset = 0;
    unsigned length = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return 0;
    int valid = fstat(fd, &info) == 0 && S_ISREG(info.st_mode) &&
                info.st_uid == 0 && (info.st_mode & 0222) == 0 &&
                info.st_size > 0 && info.st_size < (off_t)sizeof(bytes);
    while (valid && offset < (size_t)info.st_size) {
        ssize_t count = read(fd, bytes + offset, (size_t)info.st_size - offset);
        if (count <= 0)
            valid = 0;
        else
            offset += (size_t)count;
    }
    if (valid && read(fd, bytes + offset, 1) != 0)
        valid = 0;
    if (close(fd) != 0 || !valid ||
        EVP_Digest(bytes, offset, digest, &length, EVP_sha256(), NULL) != 1 ||
        length != sizeof(digest))
        return 0;
    for (unsigned i = 0; i < length; ++i)
        if (expected[2 * i] != hex[digest[i] >> 4] ||
            expected[2 * i + 1] != hex[digest[i] & 15])
            return 0;
    return 1;
}

static int sealed_entry(void)
{
    int fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    struct stat info;
    int seals = fcntl(fd, F_GET_SEALS);
    int required = F_SEAL_SEAL | F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK;
    int valid = seals >= 0 && (seals & required) == required &&
                fstat(fd, &info) == 0 && S_ISREG(info.st_mode) &&
                info.st_nlink == 0 && info.st_uid == geteuid() &&
                (info.st_mode & 0777) == 0500 &&
                info.st_size > 0 && info.st_size <= 1024 * 1024;
    return close(fd) == 0 && valid;
}

int main(int argc, char **argv)
{
    if (!environ || environ[0] || !exact_conversation_arguments(argc, argv))
        return 125;
    /* Standard streams must survive the supervisor's exec. Make them
     * close-on-exec again before the loader validates the pipe inventory. */
    for (int slot = 0; slot < 3; ++slot)
        if (fcntl(slot, F_GETFD) != 0 || fcntl(slot, F_SETFD, FD_CLOEXEC) != 0)
            return 123;
    if (!exact_conversation_descriptors())
        return 123;
    if (!sealed_entry())
        return 122;
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 ||
        prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 2)
        return 126;
    /* The factory must enforce the read-only image across verification and load. */
    if (!exact_source("/opt/imortal-analysis/conversation/analysis_conversation_frame.entry.mjs",
                      "39fcf3d242511493241a4f66687b6becff50fbac887d51e8ea24f15548a29bb7") ||
        !exact_source("/opt/imortal-analysis/conversation/analysis_conversation_frame.worker.mjs",
                      "08ea4aaa5ea61ac87a4802ddbf90487dbabf56edd3fbaf42c6fefdb8cc6988e2"))
        return 124;

    int fd = sealed_node_library();
    if (fd < 0)
        return 127;
    char path[64];
    int count = snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    if (count < 1 || (size_t)count >= sizeof(path)) {
        close(fd);
        return 127;
    }
    void *library = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    void *symbol = library ? dlsym(library, "_ZN4node5StartEiPPc") : NULL;
    int valid = library && node_symbol_owned(library, symbol, fd, path);
    if (close(fd) != 0 || !valid)
        return 127;
    int (*start)(int, char **) = NULL;
    _Static_assert(sizeof(start) == sizeof(symbol), "I_Mortal requires POSIX pointer ABI");
    memcpy(&start, &symbol, sizeof(start));
    return start ? start(argc, argv) : 127;
}
