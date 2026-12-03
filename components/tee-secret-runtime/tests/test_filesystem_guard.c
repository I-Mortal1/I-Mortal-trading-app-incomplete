#define _GNU_SOURCE
#include "filesystem_guard.h"
#include "runtime_guard.h"
#include "sealed_store.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <openssl/sha.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc,char **argv){
    assert(argc==4);
    int storage=open(argv[1],O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(storage>=3);
    int outside=open(argv[2],O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(outside>=3);
    int retained=openat(outside,"public-marker",O_RDONLY|O_CLOEXEC);assert(retained>=3);
    char comm[128];assert(snprintf(comm,sizeof(comm),"/proc/self/task/%ld/comm",(long)getpid())>0);
    int probe=open(comm,O_RDONLY|O_CLOEXEC);assert(probe>=3);assert(close(probe)==0);
    assert(imortal_filesystem_guard(storage)==-1); /* No active process guard. */
    int path_only=open(argv[1],O_PATH|O_DIRECTORY|O_CLOEXEC);assert(path_only>=3);
    if(!strcmp(argv[3],"invalid"))assert(fchmod(storage,0750)==0);
    assert(imortal_runtime_guard_init()==0);
    if(!strcmp(argv[3],"invalid")){
        assert(imortal_filesystem_guard(retained)==-1);
        assert(imortal_filesystem_guard(-2)==-1);
        assert(imortal_filesystem_guard(path_only)==-1);
        assert(imortal_filesystem_guard(storage)==-1);
        assert(close(path_only)==0);
        assert(close(retained)==0 && close(outside)==0 && close(storage)==0);
        puts("invalid-storage-descriptors-denied");return 0;
    }
    assert(close(path_only)==0);
    if(!strcmp(argv[3],"unavailable")){
        struct sock_filter filter[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_landlock_create_ruleset,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog program={4,filter};
        assert(prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program)==0);
        assert(imortal_filesystem_guard(storage)==-1);
        assert(close(retained)==0 && close(outside)==0 && close(storage)==0);
        puts("unavailable-landlock-denied-without-fallback");return 0;
    }
    int ephemeral=!strcmp(argv[3],"ephemeral");
    assert(imortal_filesystem_guard(ephemeral?-1:storage)==0);
    assert(imortal_filesystem_guard(storage)==-1);
    assert(imortal_runtime_guard_check()==0);
    errno=0;assert(openat(outside,"public-marker",O_RDONLY|O_CLOEXEC)==-1 && errno==EACCES);
    errno=0;assert(openat(outside,"new-file",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600)==-1 && errno==EACCES);
    errno=0;assert(open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC)==-1 && errno==EACCES);
    errno=0;assert(open(comm,O_RDONLY|O_CLOEXEC)==-1 && errno==EACCES);
    /* Explicit limitation: previously opened file reads are not retroactive.
     * The worker must separately reject unexpected inherited descriptors. */
    char marker;assert(read(retained,&marker,1)==1 && marker=='P');
    if(ephemeral){
        errno=0;assert(openat(storage,"denied",O_WRONLY|O_CREAT|O_EXCL,0600)==-1 && errno==EACCES);
    }else{
        unsigned char ciphertext[324]={0},digest[32],readback[IMORTAL_SEALED_MAX];size_t length=0;
        memcpy(ciphertext,"IMSEAL01",8);assert(SHA256(ciphertext,sizeof(ciphertext),digest));
        assert(imortal_sealed_publish(storage,digest,ciphertext,sizeof(ciphertext))==IMORTAL_STORE_DURABLE);
        assert(imortal_sealed_confirm(storage,digest,readback,&length)==IMORTAL_STORE_DURABLE);
        assert(length==sizeof(ciphertext) && !memcmp(ciphertext,readback,length));
        errno=0;assert(openat(storage,"outside-link",O_RDONLY|O_CLOEXEC)==-1 && errno==EACCES);
        errno=0;assert(mkdirat(storage,"subdir",0700)==-1 && errno==EPERM);
        errno=0;assert(symlinkat("public-marker",storage,"new-link")==-1 && errno==EPERM);
    }
    assert(close(retained)==0 && close(outside)==0 && close(storage)==0);
    puts("filesystem-boundary-and-guard-compatibility-pass-no-keys");return 0;
}
