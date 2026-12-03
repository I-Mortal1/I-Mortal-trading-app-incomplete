#define _GNU_SOURCE
#include "broker_sealed_inputs.h"
#include "broker_pipe_entry.h"
#include <elf.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

static int same_file(const struct stat *a,const struct stat *b){
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_mode==b->st_mode&&
        a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_nlink==b->st_nlink&&
        a->st_size==b->st_size&&a->st_mtim.tv_sec==b->st_mtim.tv_sec&&
        a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&a->st_ctim.tv_sec==b->st_ctim.tv_sec&&
        a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}

static int sealed_public(int fd,const uint8_t expected[32],int executable){
    const uint8_t zero[32]={0};
    const int seals=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
    const off_t maximum=executable?128*1024*1024:128*1024;
    struct stat before,after;struct statfs filesystem;
    int flags=fcntl(fd,F_GETFD),actual_seals=fcntl(fd,F_GET_SEALS);
    if(!CRYPTO_memcmp(expected,zero,32)||flags!=(executable?FD_CLOEXEC:0)||
       actual_seals<0||(actual_seals&seals)!=seals||fstat(fd,&before)||
       fstatfs(fd,&filesystem)||filesystem.f_type!=TMPFS_MAGIC||!S_ISREG(before.st_mode)||
       before.st_nlink!=0||before.st_uid!=geteuid()||before.st_gid!=getegid()||
       before.st_size<1||before.st_size>maximum)return 0;
    if(executable){
        Elf64_Ehdr header;
        if(pread(fd,&header,sizeof(header),0)!=(ssize_t)sizeof(header)||
           memcmp(header.e_ident,ELFMAG,SELFMAG)||header.e_ident[EI_CLASS]!=ELFCLASS64||
           header.e_ident[EI_DATA]!=ELFDATA2LSB||header.e_ident[EI_VERSION]!=EV_CURRENT||
           header.e_version!=EV_CURRENT||header.e_ehsize!=sizeof(header)||
           (header.e_type!=ET_EXEC&&header.e_type!=ET_DYN))return 0;
#if defined(__x86_64__)
        if(header.e_machine!=EM_X86_64)return 0;
#else
        return 0; /* Current image ABI is x86-64 only; no cross-ABI fallback. */
#endif
    }
    EVP_MD_CTX *digest=EVP_MD_CTX_new();if(!digest)return 0;
    int valid=EVP_DigestInit_ex(digest,EVP_sha256(),NULL)==1;
    unsigned char buffer[16384],actual[32];unsigned length=0;off_t offset=0;
    while(valid&&offset<before.st_size){
        size_t count=(size_t)(before.st_size-offset);if(count>sizeof(buffer))count=sizeof(buffer);
        if(pread(fd,buffer,count,offset)!=(ssize_t)count||EVP_DigestUpdate(digest,buffer,count)!=1){valid=0;break;}
        offset+=(off_t)count;
    }
    if(valid)valid=EVP_DigestFinal_ex(digest,actual,&length)==1&&length==32&&
        !CRYPTO_memcmp(actual,expected,32);
    EVP_MD_CTX_free(digest);
    if(!valid||fstat(fd,&after)||!same_file(&before,&after)||
       fcntl(fd,F_GETFD)!=flags||fcntl(fd,F_GET_SEALS)!=actual_seals)return 0;
    return 1;
}

int imortal_broker_sealed_inputs_check(const struct imortal_receiver_root_policy *input,
                                     const uint8_t executable[32],const uint8_t bootstrap[32]){
    if(!input||!executable||!bootstrap)return 0;
    const struct imortal_receiver_root_policy policy=*input;
    uint8_t executable_pin[32],bootstrap_pin[32];
    memcpy(executable_pin,executable,32);memcpy(bootstrap_pin,bootstrap,32);
    if(!imortal_broker_pipe_entry_check(&policy))return 0;
    struct stat a,b;
    if(fstat(3,&a)||fstat(4,&b)||(a.st_dev==b.st_dev&&a.st_ino==b.st_ino))return 0;
    if(!sealed_public(3,executable_pin,1)||!sealed_public(4,bootstrap_pin,0))return 0;
    if(!imortal_broker_pipe_entry_check(&policy))return 0;
    /* Checking the bootstrap/root must not hide replacement of the executable,
     * or vice versa. Exclusive native FD ownership remains a prerequisite. */
    struct stat final_a,final_b;
    const int required=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
    int a_seals=fcntl(3,F_GET_SEALS),b_seals=fcntl(4,F_GET_SEALS);
    return !fstat(3,&final_a)&&!fstat(4,&final_b)&&same_file(&a,&final_a)&&same_file(&b,&final_b)&&
        fcntl(3,F_GETFD)==FD_CLOEXEC&&fcntl(4,F_GETFD)==0&&a_seals>=0&&b_seals>=0&&
        (a_seals&required)==required&&(b_seals&required)==required;
}
