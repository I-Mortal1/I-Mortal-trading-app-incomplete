/* I_Mortal fixed operator diagnostic bridge, never a model/process tool.
 * Executes only the locally pinned public entry. No shell, path argument,
 * credential input or independent production-approval claim is introduced.
 * Loader and shared-library admission remain separate requirements.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "pinned_entry_digest.h"
#include "entry_input_policy.h"

#ifndef MFD_EXEC
#error I_Mortal requires explicit executable memfd support
#endif

static int same_source(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_mode==b->st_mode
        && a->st_uid==b->st_uid && a->st_gid==b->st_gid && a->st_nlink==b->st_nlink
        && a->st_size==b->st_size && a->st_mtim.tv_sec==b->st_mtim.tv_sec
        && a->st_mtim.tv_nsec==b->st_mtim.tv_nsec && a->st_ctim.tv_sec==b->st_ctim.tv_sec
        && a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}

/* Verify the actual immutable destination, not just the bytes read from source.
 * This is public executable integrity checking, never wallet-key handling. */
static int sealed_copy_matches(int fd,off_t expected_size) {
    struct stat before,after;
    const int required=F_SEAL_SEAL|F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK;
    int seals=fcntl(fd,F_GET_SEALS),flags=fcntl(fd,F_GETFD);
    if(seals<0 || (seals&required)!=required || flags<0 || !(flags&FD_CLOEXEC)
        || fstat(fd,&before)!=0 || !S_ISREG(before.st_mode) || before.st_nlink!=0
        || before.st_uid!=geteuid() || (before.st_mode&0777)!=0500
        || before.st_size!=expected_size || expected_size<1 || expected_size>1024*1024)return 0;
    EVP_MD_CTX *digest=EVP_MD_CTX_new();
    if(!digest)return 0;
    int valid=EVP_DigestInit_ex(digest,EVP_sha256(),NULL)==1;
    unsigned char buffer[16384],actual[32];unsigned length=0;off_t offset=0;
    while(valid && offset<expected_size) {
        size_t amount=(size_t)(expected_size-offset);if(amount>sizeof(buffer))amount=sizeof(buffer);
        ssize_t got=pread(fd,buffer,amount,offset);
        if(got<0 && errno==EINTR)continue;
        if(got!=(ssize_t)amount || EVP_DigestUpdate(digest,buffer,amount)!=1){valid=0;break;}
        offset+=(off_t)amount;
    }
    if(valid)valid=EVP_DigestFinal_ex(digest,actual,&length)==1 && length==32
        && memcmp(actual,I_Mortal_pinned_entry_digest,32)==0
        && fstat(fd,&after)==0 && same_source(&before,&after);
    EVP_MD_CTX_free(digest);return valid;
}

int main(int argc,char **argv) {
    if(getuid()==0 || geteuid()==0 || getuid()!=geteuid() || getgid()!=getegid()
        || !exact_environment() || !exact_arguments(argc,argv))return 125;
    if(!exact_descriptors())return 123;
    if(prctl(PR_SET_DUMPABLE,0,0,0,0)!=0
        || prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)!=0)return 125;
    /* Metadata-first lookup does not open a FIFO/device for data access.
     * Reopen only our own validated O_PATH descriptor through real procfs. */
    int pathfd=open("/test/I_Mortal-analysis-node",O_PATH|O_CLOEXEC|O_NOFOLLOW);
    int input=-1,output=-1;EVP_MD_CTX *digest=NULL;struct stat before,after;
    if(pathfd<0 || fstat(pathfd,&before)!=0 || !S_ISREG(before.st_mode)
        || before.st_nlink!=1 || (before.st_mode&0222) || before.st_size<1 || before.st_size>1024*1024)goto done;
    char descriptor[64];int length_written=snprintf(descriptor,sizeof(descriptor),"/proc/self/fd/%d",pathfd);
    if(length_written<1 || (size_t)length_written>=sizeof(descriptor))goto done;
    input=open(descriptor,O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    if(input<0 || fstat(input,&after)!=0 || !same_source(&before,&after))goto done;
    if(close(pathfd)!=0){pathfd=-1;goto done;}pathfd=-1;
    output=memfd_create("I_Mortal-analysis-node",MFD_EXEC|MFD_ALLOW_SEALING|MFD_CLOEXEC);
    if(output<0)goto done;
    digest=EVP_MD_CTX_new();
    if(!digest || EVP_DigestInit_ex(digest,EVP_sha256(),NULL)!=1)goto done;
    unsigned char buffer[16384],actual[32];unsigned length=0;off_t offset=0;
    while(offset<before.st_size) {
        size_t amount=(size_t)(before.st_size-offset);if(amount>sizeof(buffer))amount=sizeof(buffer);
        ssize_t got=pread(input,buffer,amount,offset);
        if(got<0 && errno==EINTR)continue;
        if(got!=(ssize_t)amount || EVP_DigestUpdate(digest,buffer,amount)!=1)goto done;
        size_t copied=0;
        while(copied<amount) {
            ssize_t written=pwrite(output,buffer+copied,amount-copied,offset+(off_t)copied);
            if(written<0 && errno==EINTR)continue;
            if(written<=0)goto done;
            copied+=(size_t)written;
        }
        offset+=(off_t)amount;
    }
    if(EVP_DigestFinal_ex(digest,actual,&length)!=1 || length!=32
        || memcmp(actual,I_Mortal_pinned_entry_digest,32)!=0 || fstat(input,&after)!=0
        || !same_source(&before,&after))goto done;
    if(fchmod(output,0500)!=0 || fcntl(output,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL)!=0)goto done;
    if(!sealed_copy_matches(output,before.st_size))goto done;
    EVP_MD_CTX_free(digest);digest=NULL;
    if(close(input)!=0){input=-1;goto done;}input=-1;
    argv[0]="I_Mortal-analysis-node";
    syscall(SYS_execveat,output,"",argv,environ,AT_EMPTY_PATH);
done:
    if(digest)EVP_MD_CTX_free(digest);
    if(pathfd>=0)close(pathfd);
    if(input>=0)close(input);
    if(output>=0)close(output);
    return 121; /* No fallback when hashing/sealing/exec fails. */
}
