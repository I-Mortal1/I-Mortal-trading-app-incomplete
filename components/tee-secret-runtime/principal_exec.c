#define _GNU_SOURCE
#include "principal_exec.h"
#include "receiver_root_policy.h"
#include "runtime_guard.h"
#include <elf.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <poll.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

static int sealed(int fd,const uint8_t expected[32],off_t maximum,int executable){
    const uint8_t zero[32]={0};struct stat st;
    const int required=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
    int flags=fcntl(fd,F_GETFD),seals=fcntl(fd,F_GET_SEALS);
    if(!expected||!CRYPTO_memcmp(expected,zero,32)||flags<0||!!(flags&FD_CLOEXEC)!=executable||
       seals<0||(seals&required)!=required||fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_nlink!=0||
       st.st_uid!=geteuid()||st.st_size<1||st.st_size>maximum)return 0;
    if(executable){
        Elf64_Ehdr h;
        if(pread(fd,&h,sizeof(h),0)!=(ssize_t)sizeof(h)||memcmp(h.e_ident,ELFMAG,SELFMAG)||
           h.e_ident[EI_CLASS]!=ELFCLASS64||h.e_ident[EI_DATA]!=ELFDATA2LSB||h.e_ident[EI_VERSION]!=EV_CURRENT||
           h.e_version!=EV_CURRENT||h.e_ehsize!=sizeof(h)||(h.e_type!=ET_EXEC&&h.e_type!=ET_DYN))return 0;
#if defined(__x86_64__)
        if(h.e_machine!=EM_X86_64)return 0;
#elif defined(__aarch64__)
        if(h.e_machine!=EM_AARCH64)return 0;
#else
        return 0;
#endif
    }
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();if(!ctx)return 0;
    int valid=EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1;
    unsigned char bytes[16384],actual[32];unsigned length=0;off_t offset=0;
    while(valid&&offset<st.st_size){
        size_t amount=(size_t)(st.st_size-offset);if(amount>sizeof(bytes))amount=sizeof(bytes);
        if(pread(fd,bytes,amount,offset)!=(ssize_t)amount||EVP_DigestUpdate(ctx,bytes,amount)!=1){valid=0;break;}
        offset+=(off_t)amount;
    }
    if(valid)valid=EVP_DigestFinal_ex(ctx,actual,&length)==1&&length==32&&!CRYPTO_memcmp(actual,expected,32);
    EVP_MD_CTX_free(ctx);return valid;
}
static int socket_channel(int fd){
    struct sockaddr_un peer={0};socklen_t length=sizeof(peer),size=sizeof(int);int type=0,passcred=0;
    int flags=fcntl(fd,F_GETFD);
    struct pollfd activity={.fd=fd,.events=POLLIN|POLLRDHUP};
    if(poll(&activity,1,0)<0||(activity.revents&(POLLERR|POLLHUP|POLLNVAL|POLLRDHUP)))return 0;
    return flags>=0&&!(flags&FD_CLOEXEC)&&!getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&size)&&
        size==sizeof(int)&&type==SOCK_SEQPACKET&&
        !getsockopt(fd,SOL_SOCKET,SO_PASSCRED,&passcred,&size)&&size==sizeof(int)&&passcred==1&&!getpeername(fd,(struct sockaddr *)&peer,&length)&&
        peer.sun_family==AF_UNIX;
}
int imortal_principal_exec(const struct imortal_receiver_root_policy *input,const uint8_t executable[32],const uint8_t bootstrap[32]){
    if(!input)return 0;
    const struct imortal_receiver_root_policy policy=*input;
    if(policy.role!=IMORTAL_ROOT_PRINCIPAL||!imortal_receiver_root_policy_check(&policy))return 0;
    const int inventory[]={3,4,5,6};
    if(geteuid()==0||getuid()!=geteuid()||getgid()!=getegid()||
       imortal_runtime_guard_null_standard_streams()||imortal_runtime_guard_inherited_descriptors(inventory,4)||
       !sealed(3,executable,128*1024*1024,1)||!sealed(4,bootstrap,128*1024,0)||
       !socket_channel(5)||!socket_channel(6))return 0;
    struct stat a,b;if(fstat(5,&a)||fstat(6,&b)||(a.st_dev==b.st_dev&&a.st_ino==b.st_ino))return 0;
    struct rlimit core={0,0};
    if(setrlimit(RLIMIT_CORE,&core)||prctl(PR_SET_DUMPABLE,0)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return 0;
    char *const args[]={"imortal-model-principal","-I","-S","-B","/proc/self/fd/4",NULL};
    char *const environment[]={
        "LD_LIBRARY_PATH=/opt/imortal-python31216/lib",
        "OPENSSL_CONF=/etc/imortal-openssl.cnf",
        "OPENSSL_MODULES=/tmp/no-provider-modules",
        "SSL_CERT_FILE=/etc/imortal/ca-bundle.pem",
        "SSL_CERT_DIR=/tmp/empty-certs","LC_ALL=C",NULL};
    syscall(SYS_execveat,3,"",args,environment,AT_EMPTY_PATH);return 0;
}
