#define _GNU_SOURCE
#include "control_executable_measurement.h"
#include "runtime_guard.h"
#include <elf.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>
static int metadata(int fd,struct stat *s){
 const int required=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
 int seals=fcntl(fd,F_GET_SEALS);
 return seals>=0&&(seals&required)==required&&!fstat(fd,s)&&S_ISREG(s->st_mode)&&
  s->st_nlink==0&&s->st_uid==geteuid()&&s->st_size>=(off_t)sizeof(Elf64_Ehdr)&&s->st_size<=128*1024*1024;
}
int imortal_control_executable_measure(unsigned char out[32]){
 if(!out)return 0;
 memset(out,0,32);
 if(!geteuid()||getuid()!=geteuid()||getgid()!=getegid()||syscall(SYS_gettid)!=getpid()||imortal_runtime_guard_owner()==0)return 0;
 int proc=-1,fd=-1,valid=0;struct statfs fs;struct stat a,b;EVP_MD_CTX *ctx=NULL;
 unsigned char bytes[16384],digest[32];unsigned length=0;Elf64_Ehdr h;
 proc=open("/proc/self",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
 if(proc<0||fstatfs(proc,&fs)||fs.f_type!=PROC_SUPER_MAGIC)goto done;
 /* Intentional kernel magic link; O_NOFOLLOW here would reject the actual exe. */
 fd=openat(proc,"exe",O_RDONLY|O_CLOEXEC);
 if(fd<0||!metadata(fd,&a)||pread(fd,&h,sizeof(h),0)!=(ssize_t)sizeof(h)||
  memcmp(h.e_ident,ELFMAG,SELFMAG)||h.e_ident[EI_CLASS]!=ELFCLASS64||h.e_ident[EI_DATA]!=ELFDATA2LSB||
  h.e_ident[EI_VERSION]!=EV_CURRENT||h.e_version!=EV_CURRENT||h.e_ehsize!=sizeof(h)||
  (h.e_type!=ET_EXEC&&h.e_type!=ET_DYN))goto done;
#if defined(__x86_64__)
 if(h.e_machine!=EM_X86_64)goto done;
#elif defined(__aarch64__)
 if(h.e_machine!=EM_AARCH64)goto done;
#else
 goto done;
#endif
 ctx=EVP_MD_CTX_new();if(!ctx||EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)!=1)goto done;
 for(off_t offset=0;offset<a.st_size;){
  size_t amount=(size_t)(a.st_size-offset);if(amount>sizeof(bytes))amount=sizeof(bytes);
  if(pread(fd,bytes,amount,offset)!=(ssize_t)amount||EVP_DigestUpdate(ctx,bytes,amount)!=1)goto done;
  offset+=(off_t)amount;
 }
 if(EVP_DigestFinal_ex(ctx,digest,&length)!=1||length!=32||!metadata(fd,&b)||
  a.st_dev!=b.st_dev||a.st_ino!=b.st_ino||a.st_uid!=b.st_uid||a.st_size!=b.st_size)goto done;
 memcpy(out,digest,32);valid=1;
done:
 EVP_MD_CTX_free(ctx);if(fd>=0)close(fd);if(proc>=0)close(proc);
 OPENSSL_cleanse(bytes,sizeof(bytes));OPENSSL_cleanse(digest,sizeof(digest));return valid;
}
