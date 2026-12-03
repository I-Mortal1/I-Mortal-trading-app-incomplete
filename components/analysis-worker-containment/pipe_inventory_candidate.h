/* I_Mortal future Linux pipe inventory candidate; NOT wired or accepted.
 * This metadata precondition is NOT peer authentication or production admission.
 * The independently admitted supervisor must supply identities from its own
 * pipe creation, not worker JSON, argv, environment or self-reported descriptors.
 * Keep entry_input_policy.h and its diagnostic null-stdin entry unchanged.
 */
#ifndef I_MORTAL_PIPE_INVENTORY_CANDIDATE_H
#define I_MORTAL_PIPE_INVENTORY_CANDIDATE_H
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/types.h>
#include <unistd.h>
#include <linux/magic.h>

struct imortal_pipe_identity {
    dev_t device;
    ino_t inode;
    uid_t owner;
};

/* No descriptor contents, path lookup, credential reads or socket operations.
 * Must run before untrusted code/threads; the supervisor independently prevents
 * external descriptor substitution. A matching inode does not prove its peer. */
static int imortal_pipe_inventory_candidate(const struct imortal_pipe_identity expected[3]) {
    struct stat before[3];
    int original_flags[3];
    if(!expected || getuid()==0 || getuid()!=geteuid())return 0;
    for(int i=0;i<3;i++) {
        struct statfs filesystem;
        int flags=fcntl(i,F_GETFL),fdflags=fcntl(i,F_GETFD);
        if(flags<0 || fdflags<0 || !(flags&O_NONBLOCK) || (flags&~(O_ACCMODE|O_NONBLOCK))
            || (flags&O_ACCMODE)!=(i==0?O_RDONLY:O_WRONLY)
            || (fdflags&FD_CLOEXEC) || fstat(i,&before[i])!=0
            || !S_ISFIFO(before[i].st_mode) || fstatfs(i,&filesystem)!=0
            || filesystem.f_type!=PIPEFS_MAGIC || before[i].st_uid!=getuid()
            || expected[i].owner!=before[i].st_uid
            || expected[i].device!=before[i].st_dev
            || expected[i].inode!=before[i].st_ino)return 0;
        original_flags[i]=flags;
        for(int j=0;j<i;j++)
            if(before[j].st_dev==before[i].st_dev && before[j].st_ino==before[i].st_ino)return 0;
    }
    DIR *directory=opendir("/proc/self/fd");
    if(!directory)return 0;
    int enumeration=dirfd(directory),valid=1;
    unsigned seen=0;
    struct statfs filesystem;
    if(enumeration<3 || fstatfs(enumeration,&filesystem)!=0
        || filesystem.f_type!=PROC_SUPER_MAGIC)valid=0;
    while(valid) {
        errno=0;
        struct dirent *entry=readdir(directory);
        if(!entry){if(errno)valid=0;break;}
        if(strcmp(entry->d_name,".")==0 || strcmp(entry->d_name,"..")==0)continue;
        char *end=NULL;
        errno=0;
        long number=strtol(entry->d_name,&end,10);
        if(errno || end==entry->d_name || *end || number<0 || number>INT_MAX){valid=0;break;}
        if(number==enumeration)continue;
        if(number>2 || (seen&(1U<<(unsigned)number))){valid=0;break;}
        seen|=1U<<(unsigned)number;
    }
    if(closedir(directory)!=0)valid=0;
    if(!valid || seen!=7U)return 0;
    /* Recheck identity/flags after enumeration. This narrows a local race; it
     * does NOT replace supervisor single-thread/peer/lifecycle enforcement. */
    for(int i=0;i<3;i++) {
        struct stat after;
        struct statfs afterfs;
        if(fstat(i,&after)!=0 || fstatfs(i,&afterfs)!=0
            || afterfs.f_type!=PIPEFS_MAGIC || !S_ISFIFO(after.st_mode)
            || after.st_dev!=before[i].st_dev || after.st_ino!=before[i].st_ino
            || after.st_uid!=before[i].st_uid || after.st_mode!=before[i].st_mode
            || fcntl(i,F_GETFL)!=original_flags[i] || fcntl(i,F_GETFD)!=0)return 0;
    }
    return 1;
}
#endif
