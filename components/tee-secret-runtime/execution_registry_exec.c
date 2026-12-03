#define _GNU_SOURCE
#include "execution_registry_exec.h"
#include "runtime_guard.h"
#include <elf.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

static int pinned_file(int fd,const uint8_t expected[32],off_t minimum,off_t maximum,int inherited){
 const uint8_t zero[32]={0};struct stat st;
 const int required=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
 int flags=fcntl(fd,F_GETFD),seals=fcntl(fd,F_GET_SEALS);
 if(fd<3||!expected||!CRYPTO_memcmp(expected,zero,32)||flags<0||!!(flags&FD_CLOEXEC)==!!inherited||seals<0||(seals&required)!=required||fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_nlink!=0||st.st_uid!=geteuid()||st.st_size<minimum||st.st_size>maximum)return 0;
 EVP_MD_CTX *digest=EVP_MD_CTX_new();if(!digest)return 0;
 int valid=EVP_DigestInit_ex(digest,EVP_sha256(),NULL)==1;off_t offset=0;unsigned char block[16384],actual[32];unsigned length=0;
 while(valid&&offset<st.st_size){size_t amount=(size_t)(st.st_size-offset);if(amount>sizeof(block))amount=sizeof(block);ssize_t got=pread(fd,block,amount,offset);if(got!=(ssize_t)amount||EVP_DigestUpdate(digest,block,amount)!=1){valid=0;break;}offset+=got;}
 if(valid)valid=EVP_DigestFinal_ex(digest,actual,&length)==1&&length==32&&!CRYPTO_memcmp(actual,expected,32);
 EVP_MD_CTX_free(digest);return valid;
}
static int credential_socket(int fd){
 int value=0;socklen_t length=sizeof(value);
 const int options[]={SO_TYPE,SO_DOMAIN,SO_PASSCRED,SO_ACCEPTCONN};const int expected[]={SOCK_SEQPACKET,AF_UNIX,1,0};
 for(unsigned i=0;i<4;i++){length=sizeof(value);if(getsockopt(fd,SOL_SOCKET,options[i],&value,&length)||length!=sizeof(value)||value!=expected[i])return 0;}
 struct ucred peer;length=sizeof(peer);if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&length)||length!=sizeof(peer)||peer.pid<=0||peer.uid==0)return 0;
 struct sockaddr_un address;length=sizeof(address);if(getpeername(fd,(struct sockaddr *)&address,&length)||length!=sizeof(sa_family_t)||address.sun_family!=AF_UNIX)return 0;
 length=sizeof(address);if(getsockname(fd,(struct sockaddr *)&address,&length)||length!=sizeof(sa_family_t)||address.sun_family!=AF_UNIX)return 0;
 int flags=fcntl(fd,F_GETFD);return flags>=0&&!(flags&FD_CLOEXEC);
}
/* Applied only after exact single-thread/descriptor checks, before exec.
 * Empty allowlist: deny ambient content writes and hierarchy mutation.
 * Read/execute and already-open capabilities are deliberately not claimed here.
 * ABI >=5 is mandatory; no silent downgrade when Landlock is unavailable. */
static int restrict_filesystem_writes(void){
 if(syscall(SYS_landlock_create_ruleset,NULL,0,LANDLOCK_CREATE_RULESET_VERSION)<5)return -1;
 struct landlock_ruleset_attr policy={.handled_access_fs=
  LANDLOCK_ACCESS_FS_WRITE_FILE|LANDLOCK_ACCESS_FS_REMOVE_DIR|LANDLOCK_ACCESS_FS_REMOVE_FILE|
  LANDLOCK_ACCESS_FS_MAKE_CHAR|LANDLOCK_ACCESS_FS_MAKE_DIR|LANDLOCK_ACCESS_FS_MAKE_REG|
  LANDLOCK_ACCESS_FS_MAKE_SOCK|LANDLOCK_ACCESS_FS_MAKE_FIFO|LANDLOCK_ACCESS_FS_MAKE_BLOCK|
  LANDLOCK_ACCESS_FS_MAKE_SYM|LANDLOCK_ACCESS_FS_REFER|LANDLOCK_ACCESS_FS_TRUNCATE};
 int fd=(int)syscall(SYS_landlock_create_ruleset,&policy,sizeof(policy.handled_access_fs),0);
 if(fd<0)return -1;
 int result=(int)syscall(SYS_landlock_restrict_self,fd,0);
 if(close(fd))return -1;
 return result==0?0:-1;
}
/* Shape checks only: object observation is NOT independent TPM admission.
 * The Go capability factory must still verify independently approved identity. */
static int tpm_capability_descriptor(int fd,struct stat *identity){
 struct stat st;int flags=fcntl(fd,F_GETFL),descriptor_flags=fcntl(fd,F_GETFD);
 if(fd!=5||flags<0||descriptor_flags!=0||(flags&O_ACCMODE)!=O_RDWR||
    (flags&(O_PATH|O_NONBLOCK|O_APPEND|O_ASYNC|O_DIRECT))||fstat(fd,&st)||
    !S_ISCHR(st.st_mode)||st.st_uid!=0||st.st_nlink!=1||
    (st.st_mode&(S_ISUID|S_ISGID|S_ISVTX|0002)))return 0;
 *identity=st;return 1;
}
static int device_identity_matches(const struct stat *actual,const struct imortal_registry_tpm_identity *expected){
 return actual&&expected&&expected->object_device&&expected->inode&&expected->device_number&&
  (uint64_t)actual->st_dev==expected->object_device&&(uint64_t)actual->st_ino==expected->inode&&
  (uint64_t)actual->st_rdev==expected->device_number;
}
static uint64_t capsule_u64(const unsigned char *raw){uint64_t value=0;for(unsigned i=0;i<8;i++)value=(value<<8)|raw[i];return value;}
/* Called only after the complete sealed object's approved hash is verified. */
static int device_capsule_matches(int fd,const struct imortal_registry_tpm_identity *expected){
 unsigned char raw[32];ssize_t got=pread(fd,raw,sizeof(raw),0);
 if(got<=0)return 0;
 int framed=got>=8&&!memcmp(raw,"IMRTDEV1",8);
 if(!expected)return !framed;
 struct stat st;
 if(!framed||got!=32||fstat(fd,&st)||st.st_size<=32)return 0;
 return expected->object_device&&expected->inode&&expected->device_number&&
  capsule_u64(raw+8)==expected->object_device&&capsule_u64(raw+16)==expected->inode&&capsule_u64(raw+24)==expected->device_number;
}
int imortal_execution_registry_exec_v2(int fd,const uint8_t approved[32],const uint8_t bootstrap[32],const int *extra,size_t count,const struct imortal_registry_tpm_identity *approved_device){
 if(geteuid()==0||getuid()!=geteuid()||getgid()!=getegid()||fd<5||count>1||(count&&(!extra||!approved_device))||(!count&&approved_device))return 0;
 struct stat executable_object,bootstrap_object;
 if(fstat(fd,&executable_object)||fstat(4,&bootstrap_object)||(executable_object.st_dev==bootstrap_object.st_dev&&executable_object.st_ino==bootstrap_object.st_ino))return 0;
 struct imortal_registry_tpm_identity expected_device={0};
 if(count){expected_device=*approved_device;if(!expected_device.object_device||!expected_device.inode||!expected_device.device_number)return 0;}
 struct stat device_identity={0};
 int inventory[4]={fd,3,4,0};
 for(size_t i=0;i<count;i++){if(!tpm_capability_descriptor(extra[i],&device_identity)||!device_identity_matches(&device_identity,&expected_device))return 0;inventory[i+3]=extra[i];}
 if(imortal_runtime_guard_null_standard_streams()||imortal_runtime_guard_inherited_descriptors(inventory,count+3)||!credential_socket(3)||!pinned_file(4,bootstrap,1,65536,1)||!device_capsule_matches(4,count?&expected_device:NULL)||!pinned_file(fd,approved,(off_t)sizeof(Elf64_Ehdr),128*1024*1024,0))return 0;
 Elf64_Ehdr header;if(pread(fd,&header,sizeof(header),0)!=(ssize_t)sizeof(header)||memcmp(header.e_ident,ELFMAG,SELFMAG)||header.e_ident[EI_CLASS]!=ELFCLASS64||header.e_ident[EI_DATA]!=ELFDATA2LSB||header.e_ident[EI_VERSION]!=EV_CURRENT||header.e_version!=EV_CURRENT||header.e_ehsize!=sizeof(header)||(header.e_type!=ET_EXEC&&header.e_type!=ET_DYN))return 0;
#if defined(__x86_64__)
 if(header.e_machine!=EM_X86_64)return 0;
#elif defined(__aarch64__)
 if(header.e_machine!=EM_AARCH64)return 0;
#else
 return 0;
#endif
 struct rlimit core={0,0};if(setrlimit(RLIMIT_CORE,&core)||prctl(PR_SET_DUMPABLE,0)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return 0;
 if(restrict_filesystem_writes())return 0;
 if(count){struct stat current;if(!tpm_capability_descriptor(5,&current)||!device_identity_matches(&current,&expected_device)||
  current.st_dev!=device_identity.st_dev||current.st_ino!=device_identity.st_ino||
  current.st_rdev!=device_identity.st_rdev)return 0;}
 char *const argv[]={(char *)"imortal-execution-registry",NULL};char *const env[]={NULL};
 syscall(SYS_execveat,fd,"",argv,env,AT_EMPTY_PATH);return 0;
}

/* Preserve the five-argument ABI, but never admit a device without pins. */
int imortal_execution_registry_exec(int fd,const uint8_t approved[32],const uint8_t bootstrap[32],const int *extra,size_t count){
 if(count)return 0;
 return imortal_execution_registry_exec_v2(fd,approved,bootstrap,extra,0,NULL);
}
