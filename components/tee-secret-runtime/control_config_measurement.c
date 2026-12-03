#define _GNU_SOURCE
#include "control_config_measurement.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static int metadata(struct stat *s,int *flags,int *seals){
 *flags=fcntl(9,F_GETFD);*seals=fcntl(9,F_GET_SEALS);
 const int required=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
 return *flags>=0&&!(*flags&FD_CLOEXEC)&&*seals>=0&&(*seals&required)==required&&
  !fstat(9,s)&&S_ISREG(s->st_mode)&&s->st_nlink==0&&s->st_uid==geteuid()&&s->st_size==2416;
}
int imortal_control_config_measure(unsigned char out[32]){
 if(!out)return 0;
 memset(out,0,32);
 if(!geteuid()||getuid()!=geteuid()||getgid()!=getegid()||syscall(SYS_gettid)!=getpid()||imortal_runtime_guard_owner()==0)return 0;
 struct stat a,b;int af,as,bf,bs;unsigned char bytes[2416],digest[32];
 if(!metadata(&a,&af,&as)||pread(9,bytes,sizeof(bytes),0)!=(ssize_t)sizeof(bytes)||
  memcmp(bytes,"IMCF0001",8)||!SHA256(bytes,sizeof(bytes),digest)||!metadata(&b,&bf,&bs)||
  af!=bf||as!=bs||a.st_dev!=b.st_dev||a.st_ino!=b.st_ino||a.st_uid!=b.st_uid||a.st_size!=b.st_size){
  OPENSSL_cleanse(bytes,sizeof(bytes));return 0;
 }
 memcpy(out,digest,32);OPENSSL_cleanse(bytes,sizeof(bytes));OPENSSL_cleanse(digest,sizeof(digest));return 1;
}
