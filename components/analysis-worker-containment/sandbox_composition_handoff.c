/* I_Mortal fixed key-free diagnostic handoff, NOT an app/runtime launcher.
 * Exact sealed public descriptor 3 -> fixed isolated public-worker composition
 * only. No path/command/digest input, signing, model or shell interface.
 * Dynamic loader/transitive dependency admission remains UNACCEPTED.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/magic.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#if !defined(__linux__) || !defined(__x86_64__)
#error I_Mortal requires separately reviewed Linux x86_64 diagnostic support
#endif

static const unsigned char expected_digest[32]={
    0x8b,0x23,0x60,0xe9,0x63,0x1a,0x4a,0xa2,0x56,0x66,0x7b,0xf4,0x02,0xda,0x4c,0x0b,
    0xca,0xc0,0x3f,0x62,0x4c,0x91,0x08,0xa3,0xa3,0xbb,0xf9,0x08,0x96,0x7d,0x16,0x0b
};

static int same(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_mode==b->st_mode
        && a->st_uid==b->st_uid && a->st_gid==b->st_gid && a->st_nlink==b->st_nlink
        && a->st_size==b->st_size && a->st_rdev==b->st_rdev
        && a->st_mtim.tv_sec==b->st_mtim.tv_sec && a->st_mtim.tv_nsec==b->st_mtim.tv_nsec
        && a->st_ctim.tv_sec==b->st_ctim.tv_sec && a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}

static int environment(void) {
    unsigned seen=0;
    for(char **p=environ;*p;p++) {
        unsigned bit=0;
        if(strcmp(*p,"PATH=/usr/bin:/bin")==0)bit=1;
        else if(strcmp(*p,"LC_ALL=C")==0)bit=2;
        if(!bit || (seen&bit))return 0;
        seen|=bit;
    }
    return seen==3;
}

/* Inventory is metadata-only. Refuse extra files/sockets and aliases. The
 * native diagnostic is single-threaded and contains no untrusted callbacks;
 * this snapshot is not a production supervisor/LSM admission substitute. */
static int descriptors(void) {
    struct stat before[4];int modes[4],fdflags[4];
    for(int i=0;i<4;i++) {
        modes[i]=fcntl(i,F_GETFL);fdflags[i]=fcntl(i,F_GETFD);
        if(modes[i]<0 || fdflags[i]<0 || (modes[i]&O_PATH) || fstat(i,&before[i])!=0
            || (modes[i]&O_ACCMODE)!=(i==0?O_RDONLY:i==3?O_RDWR:O_WRONLY))return 0;
        if(i==1 || i==2) {
            struct statfs fs;
            if(!S_ISFIFO(before[i].st_mode) || fstatfs(i,&fs)!=0 || fs.f_type!=PIPEFS_MAGIC)return 0;
        }
    }
    if(!S_ISCHR(before[0].st_mode) || major(before[0].st_rdev)!=1 || minor(before[0].st_rdev)!=3
        || (before[1].st_dev==before[2].st_dev && before[1].st_ino==before[2].st_ino))return 0;
    DIR *directory=opendir("/proc/self/fd");
    if(!directory)return 0;
    int enumeration=dirfd(directory),valid=1;unsigned seen=0;struct statfs fs;
    if(enumeration<4 || fstatfs(enumeration,&fs)!=0 || fs.f_type!=PROC_SUPER_MAGIC)valid=0;
    while(valid) {
        errno=0;struct dirent *entry=readdir(directory);
        if(!entry){if(errno)valid=0;break;}
        if(strcmp(entry->d_name,".")==0 || strcmp(entry->d_name,"..")==0)continue;
        char *end=NULL;errno=0;long number=strtol(entry->d_name,&end,10);
        if(errno || end==entry->d_name || *end || number<0 || number>INT_MAX){valid=0;break;}
        if(number==enumeration)continue;
        if(number>3 || (seen&(1U<<(unsigned)number))){valid=0;break;}
        seen|=1U<<(unsigned)number;
    }
    if(closedir(directory)!=0)valid=0;
    if(!valid || seen!=15)return 0;
    for(int i=0;i<4;i++) {
        struct stat after;
        if(fstat(i,&after)!=0 || !same(&before[i],&after)
            || fcntl(i,F_GETFL)!=modes[i] || fcntl(i,F_GETFD)!=fdflags[i])return 0;
    }
    return 1;
}

static int sealed_candidate(void) {
    const int required=F_SEAL_SEAL|F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK;
    int seals=fcntl(3,F_GET_SEALS);struct stat before,after;
    if(seals<0 || (seals&required)!=required || fstat(3,&before)!=0
        || !S_ISREG(before.st_mode) || before.st_nlink!=0 || before.st_uid!=geteuid()
        || (before.st_mode&07777)!=0500 || before.st_size!=84400)return 0;
    EVP_MD_CTX *context=EVP_MD_CTX_new();
    if(!context)return 0;
    int valid=EVP_DigestInit_ex(context,EVP_sha256(),NULL)==1;
    unsigned char buffer[16384],digest[32];unsigned length=0;off_t offset=0;
    while(valid && offset<before.st_size) {
        size_t amount=(size_t)(before.st_size-offset);if(amount>sizeof(buffer))amount=sizeof(buffer);
        ssize_t count=pread(3,buffer,amount,offset);
        if(count<0 && errno==EINTR)continue;
        if(count!=(ssize_t)amount || EVP_DigestUpdate(context,buffer,amount)!=1){valid=0;break;}
        offset+=(off_t)amount;
    }
    if(valid)valid=EVP_DigestFinal_ex(context,digest,&length)==1 && length==32
        && memcmp(digest,expected_digest,32)==0 && fstat(3,&after)==0 && same(&before,&after);
    EVP_MD_CTX_free(context);return valid;
}

int main(int argc,char **argv) {
    if(argc!=1 || !argv || !argv[0] || strcmp(argv[0],"I_Mortal-sandbox-composition-handoff")!=0
        || getuid()==0 || getgid()==0 || getuid()!=geteuid() || getgid()!=getegid()
        || !environment())return 125;
    /* Parent deliberately transfers descriptor 3 across the bridge exec only.
     * Restore CLOEXEC before inspection; successful sandbox exec closes it. */
    if(fcntl(3,F_SETFD,FD_CLOEXEC)!=0 || !descriptors())return 123;
    if(prctl(PR_SET_DUMPABLE,0,0,0,0)!=0 || prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)!=0
        || !sealed_candidate())return 121;
    char *const arguments[]={
        "I_Mortal-public-sandbox",
        "--unshare-user",
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-uts",
        "--unshare-cgroup",
        "--disable-userns",
        "--assert-userns-disabled",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--cap-drop",
        "ALL",
        "--size",
        "16777216",
        "--tmpfs",
        "/",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--ro-bind",
        "/input/I_Mortal-composition",
        "/test",
        "--dir",
        "/public",
        "--ro-bind",
        "/input/I_Mortal-composition/fixture.json",
        "/public/fixture.json",
        "--ro-bind",
        "/work/parent-baseline.json",
        "/public/parent-baseline.json",
        "--proc",
        "/proc",
        "--size",
        "1048576",
        "--tmpfs",
        "/dev",
        "--ro-bind",
        "/dev/null",
        "/dev/null",
        "--dir",
        "/tmp",
        "--dir",
        "/empty",
        "--setenv",
        "PATH",
        "/usr/bin",
        "--setenv",
        "LANG",
        "C",
        "--setenv",
        "LC_ALL",
        "C",
        "--setenv",
        "HOME",
        "/empty",
        "--setenv",
        "TMPDIR",
        "/tmp",
        "--setenv",
        "PYTHONDONTWRITEBYTECODE",
        "1",
        "--chdir",
        "/test",
        "--remount-ro",
        "/dev",
        "--remount-ro",
        "/proc",
        "--remount-ro",
        "/",
        "--",
        "/usr/bin/python3",
        "-I",
        "-B",
        "/test/worker_probe.py",
        NULL};
    char *const env[]={"PATH=/usr/bin:/bin","LC_ALL=C",NULL};
    syscall(SYS_execveat,3,"",arguments,env,AT_EMPTY_PATH);
    return 120; /* No retry, alternate executable or pathname fallback. */
}
