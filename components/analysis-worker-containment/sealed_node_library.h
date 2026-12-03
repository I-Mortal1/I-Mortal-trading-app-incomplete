/* I_Mortal fixed public libnode delivery. Not production image admission.
 * No caller-selected paths, credentials or wallet-key operations. libcrypto,
 * the ELF loader and transitive dependencies still require immutable admission.
 */
#ifndef I_MORTAL_SEALED_NODE_LIBRARY_H
#define I_MORTAL_SEALED_NODE_LIBRARY_H
#include <linux/memfd.h>
#include <openssl/evp.h>
#include <sys/mman.h>
#include <stdio.h>
#include "pinned_node_library.h"

#ifndef MFD_EXEC
#error I_Mortal requires explicit executable memfd support
#endif

static int node_library_same(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_mode==b->st_mode
        && a->st_uid==b->st_uid && a->st_gid==b->st_gid && a->st_nlink==b->st_nlink
        && a->st_size==b->st_size && a->st_mtim.tv_sec==b->st_mtim.tv_sec
        && a->st_mtim.tv_nsec==b->st_mtim.tv_nsec && a->st_ctim.tv_sec==b->st_ctim.tv_sec
        && a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}

static int node_library_digest(int fd) {
    EVP_MD_CTX *context=EVP_MD_CTX_new();if(!context)return 0;
    int valid=EVP_DigestInit_ex(context,EVP_sha256(),NULL)==1;
    unsigned char buffer[16384],digest[32];unsigned length=0;off_t offset=0;
    while(valid && offset<I_Mortal_node_library_size) {
        size_t amount=(size_t)(I_Mortal_node_library_size-offset);if(amount>sizeof(buffer))amount=sizeof(buffer);
        ssize_t got=pread(fd,buffer,amount,offset);
        if(got<0 && errno==EINTR)continue;
        if(got!=(ssize_t)amount || EVP_DigestUpdate(context,buffer,amount)!=1){valid=0;break;}
        offset+=(off_t)amount;
    }
    if(valid)valid=EVP_DigestFinal_ex(context,digest,&length)==1 && length==32
        && memcmp(digest,I_Mortal_node_library_digest,32)==0;
    EVP_MD_CTX_free(context);return valid;
}

static int sealed_node_library(void) {
    int pathfd=-1,input=-1,output=-1,valid=0;struct stat source,after,destination;
    if(I_Mortal_node_library_size<1 || I_Mortal_node_library_size>128*1024*1024)return -1;
    pathfd=open("/lib/x86_64-linux-gnu/libnode.so.127",O_PATH|O_CLOEXEC|O_NOFOLLOW);
    if(pathfd<0 || fstat(pathfd,&source)!=0 || !S_ISREG(source.st_mode)
        || source.st_nlink!=1 || (source.st_mode&0222) || source.st_size!=I_Mortal_node_library_size)goto done;
    char descriptor[64];int count=snprintf(descriptor,sizeof(descriptor),"/proc/self/fd/%d",pathfd);
    if(count<1 || (size_t)count>=sizeof(descriptor))goto done;
    input=open(descriptor,O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    if(input<0 || fstat(input,&after)!=0 || !node_library_same(&source,&after))goto done;
    if(close(pathfd)!=0){pathfd=-1;goto done;}pathfd=-1;
    output=memfd_create("I_Mortal-node-library",MFD_EXEC|MFD_ALLOW_SEALING|MFD_CLOEXEC);
    if(output<0)goto done;
    unsigned char buffer[16384];off_t offset=0;
    while(offset<I_Mortal_node_library_size) {
        size_t amount=(size_t)(I_Mortal_node_library_size-offset);if(amount>sizeof(buffer))amount=sizeof(buffer);
        ssize_t got=pread(input,buffer,amount,offset);
        if(got<0 && errno==EINTR)continue;
        if(got!=(ssize_t)amount)goto done;
        size_t copied=0;
        while(copied<amount) {
            ssize_t written=pwrite(output,buffer+copied,amount-copied,offset+(off_t)copied);
            if(written<0 && errno==EINTR)continue;
            if(written<=0)goto done;
            copied+=(size_t)written;
        }
        offset+=(off_t)amount;
    }
    if(fstat(input,&after)!=0 || !node_library_same(&source,&after))goto done;
    if(fchmod(output,0500)!=0 || fcntl(output,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL)!=0)goto done;
    const int required=F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL;
    int seals=fcntl(output,F_GET_SEALS),flags=fcntl(output,F_GETFD);
    if(seals<0 || (seals&required)!=required || flags<0 || !(flags&FD_CLOEXEC)
        || fstat(output,&destination)!=0 || !S_ISREG(destination.st_mode) || destination.st_nlink!=0
        || destination.st_uid!=geteuid() || (destination.st_mode&0777)!=0500
        || destination.st_size!=I_Mortal_node_library_size || !node_library_digest(output)
        || fstat(output,&after)!=0 || !node_library_same(&destination,&after))goto done;
    valid=1;
done:
    if(pathfd>=0)close(pathfd);
    if(input>=0 && close(input)!=0)valid=0;
    if(!valid && output>=0)close(output);
    return valid?output:-1;
}
#endif
