/* I_Mortal shared native diagnostic input policy; no model/tool authority.
 * Linux diagnostic inventory only, not the future authenticated IPC contract.
 */
#ifndef I_MORTAL_ANALYSIS_ENTRY_INPUT_POLICY_H
#define I_MORTAL_ANALYSIS_ENTRY_INPUT_POLICY_H
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <linux/magic.h>

/* Metadata only: never read an inherited file/socket's contents. Node starts
 * with null stdin and distinct anonymous output pipes, no extra capabilities.
 * This is the diagnostic inventory, not the future authenticated IPC contract. */
static int exact_descriptors(void) {
    struct stat streams[3];
    int original_flags[3], original_fdflags[3];
    for(int i=0;i<3;i++) {
        int flags=fcntl(i,F_GETFL),fdflags=fcntl(i,F_GETFD);
        if(flags<0 || fdflags<0 || (flags&O_PATH) || fstat(i,&streams[i])!=0)return 0;
        original_flags[i]=flags;original_fdflags[i]=fdflags;
        if((flags&O_ACCMODE)!=(i==0?O_RDONLY:O_WRONLY))return 0;
        if(i>0) {
            struct statfs pipefs;
            if(fstatfs(i,&pipefs)!=0 || pipefs.f_type!=PIPEFS_MAGIC)return 0;
        }
    }
    if(!S_ISCHR(streams[0].st_mode) || major(streams[0].st_rdev)!=1 || minor(streams[0].st_rdev)!=3
        || !S_ISFIFO(streams[1].st_mode) || !S_ISFIFO(streams[2].st_mode)
        || (streams[1].st_dev==streams[2].st_dev && streams[1].st_ino==streams[2].st_ino))return 0;
    DIR *directory=opendir("/proc/self/fd");
    if(!directory)return 0;
    int enumeration=dirfd(directory),valid=1;unsigned seen=0;
    struct statfs filesystem;
    if(enumeration<3 || fstatfs(enumeration,&filesystem)!=0 || filesystem.f_type!=PROC_SUPER_MAGIC)valid=0;
    while(valid) {
        errno=0;struct dirent *entry=readdir(directory);
        if(!entry){if(errno)valid=0;break;}
        if(strcmp(entry->d_name,".")==0 || strcmp(entry->d_name,"..")==0)continue;
        char *end=NULL;errno=0;long number=strtol(entry->d_name,&end,10);
        if(errno || end==entry->d_name || *end || number<0 || number>INT_MAX){valid=0;break;}
        if(number==enumeration)continue;
        if(number>2 || (seen&(1U<<(unsigned)number))){valid=0;break;}
        seen|=1U<<(unsigned)number;
    }
    if(closedir(directory)!=0)valid=0;
    if(!valid || seen!=7U)return 0;
    /* I_Mortal: enumeration is not atomic. Recheck every admitted descriptor's
     * identity, type, access and inheritance flags before runtime entry. This
     * narrows a race; independently enforced single-threaded supervision and
     * descriptor substitution prevention are still mandatory. No contents read. */
    for(int i=0;i<3;i++) {
        struct stat after;
        if(fstat(i,&after)!=0 || after.st_dev!=streams[i].st_dev
            || after.st_ino!=streams[i].st_ino || after.st_mode!=streams[i].st_mode
            || after.st_uid!=streams[i].st_uid || after.st_gid!=streams[i].st_gid
            || after.st_rdev!=streams[i].st_rdev
            || fcntl(i,F_GETFL)!=original_flags[i]
            || fcntl(i,F_GETFD)!=original_fdflags[i])return 0;
        if(i>0) {
            struct statfs pipefs;
            if(fstatfs(i,&pipefs)!=0 || pipefs.f_type!=PIPEFS_MAGIC)return 0;
        }
    }
    return 1;
}

static int exact_environment(void) {
    static const char *const allowed[]={
        "PATH=/usr/bin","LANG=C","SSL_CERT_FILE=/etc/imortal/ca-bundle.pem",
        "SSL_CERT_DIR=/tmp/empty-certs","OPENSSL_CONF=/etc/imortal/openssl.cnf",
        "PWD=/test"
    };
    unsigned seen=0;
    for(char **item=environ;*item;item++) {
        if(strnlen(*item,256)>=256)return 0;
        unsigned matched=0;
        for(unsigned i=0;i<sizeof(allowed)/sizeof(allowed[0]);i++) {
            if(strcmp(*item,allowed[i])==0) {
                if(seen&(1U<<i))return 0;
                seen|=1U<<i;matched=1;break;
            }
        }
        if(!matched)return 0;
    }
    return (seen&31U)==31U; /* Five fixed public values; PWD is optional. */
}

static int exact_arguments(int argc,char **argv) {
    static const char *const expected[]={
        "--jitless","--disallow-code-generation-from-strings","--disable-proto=throw",
        "--no-addons","--no-global-search-paths","--disable-sigusr1",
        "--report-exclude-env","--report-exclude-network","--zero-fill-buffers",
        "--permission","--allow-fs-read=/opt/imortal-receiver","--allow-fs-read=/test",
        "--allow-fs-read=/etc/imortal/openssl.cnf","--allow-fs-read=/etc/imortal/ca-bundle.pem","--use-openssl-ca","--openssl-shared-config",
        "--openssl-config=/etc/imortal/openssl.cnf","--allow-fs-read=/proc/self/status",
        "--allow-fs-read=/proc/self/maps","--allow-fs-read=/proc/self/fd/0",
        "--allow-fs-read=/dev/null","/test/probe.mjs","restricted"
    };
    if(argc!=(int)(sizeof(expected)/sizeof(expected[0]))+1)return 0;
    for(int i=1;i<argc;i++)if(strcmp(argv[i],expected[i-1])!=0)return 0;
    return 1;
}
#endif
