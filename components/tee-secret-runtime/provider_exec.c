#define _GNU_SOURCE
#include "provider_exec.h"
#include "runtime_guard.h"
#include <elf.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int imortal_provider_exec(int fd,const uint8_t approved[32],unsigned role,const int *fds,size_t count){
    static const char *const names[]={"imortal-provider-registry","imortal-provider-record-release","imortal-native-admission"};
    const uint8_t zero[32]={0};
    if(geteuid()==0||getuid()!=geteuid()||getgid()!=getegid()||fd<3||!approved||!CRYPTO_memcmp(approved,zero,32)||role<1||role>3||count>4||(count&&!fds))return 0;
    int inventory[5];inventory[0]=fd;
    for(size_t i=0;i<count;i++){
        /* Application descriptors must survive exec, executable must not. */
        int flags=fcntl(fds[i],F_GETFD);
        if(fds[i]<3||flags<0||(flags&FD_CLOEXEC))return 0;
        inventory[i+1]=fds[i];
    }
    if(imortal_runtime_guard_null_standard_streams()||imortal_runtime_guard_inherited_descriptors(inventory,count+1))return 0;
    int flags=fcntl(fd,F_GETFD),seals=fcntl(fd,F_GET_SEALS);
    const int required=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
    struct stat metadata;
    if(flags<0||!(flags&FD_CLOEXEC)||seals<0||(seals&required)!=required||fstat(fd,&metadata)||!S_ISREG(metadata.st_mode)||metadata.st_nlink!=0||metadata.st_uid!=geteuid()||metadata.st_size<(off_t)sizeof(Elf64_Ehdr)||metadata.st_size>128*1024*1024)return 0;
    Elf64_Ehdr header;
    if(pread(fd,&header,sizeof(header),0)!=(ssize_t)sizeof(header)||memcmp(header.e_ident,ELFMAG,SELFMAG)||header.e_ident[EI_CLASS]!=ELFCLASS64||header.e_ident[EI_DATA]!=ELFDATA2LSB||header.e_ident[EI_VERSION]!=EV_CURRENT||header.e_version!=EV_CURRENT||header.e_ehsize!=sizeof(header)||(header.e_type!=ET_EXEC&&header.e_type!=ET_DYN))return 0;
#if defined(__x86_64__)
    if(header.e_machine!=EM_X86_64)return 0;
#elif defined(__aarch64__)
    if(header.e_machine!=EM_AARCH64)return 0;
#else
    return 0;
#endif
    EVP_MD_CTX *digest=EVP_MD_CTX_new();if(!digest)return 0;
    int valid=EVP_DigestInit_ex(digest,EVP_sha256(),NULL)==1;
    unsigned char buffer[16384],actual[32];unsigned length=0;off_t offset=0;
    while(valid&&offset<metadata.st_size){
        size_t amount=(size_t)(metadata.st_size-offset);if(amount>sizeof(buffer))amount=sizeof(buffer);
        ssize_t read_count=pread(fd,buffer,amount,offset);
        if(read_count!=(ssize_t)amount||EVP_DigestUpdate(digest,buffer,amount)!=1){valid=0;break;}
        offset+=read_count;
    }
    if(valid)valid=EVP_DigestFinal_ex(digest,actual,&length)==1&&length==32&&!CRYPTO_memcmp(actual,approved,32);
    EVP_MD_CTX_free(digest);
    if(!valid)return 0;
    struct rlimit core={0,0};
    if(setrlimit(RLIMIT_CORE,&core)||prctl(PR_SET_DUMPABLE,0)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return 0;
    char *const arguments[]={(char *)names[role-1],NULL};char *const environment[]={NULL};
    syscall(SYS_execveat,fd,"",arguments,environment,AT_EMPTY_PATH);
    return 0;
}
