#define _GNU_SOURCE
#include "control_executable_measurement.h"
#include <assert.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statfs.h>
#include <unistd.h>
static int mode;
ssize_t __real_pread(int,void *,size_t,off_t);
ssize_t __wrap_pread(int fd,void *b,size_t n,off_t off){
 if(mode==1)return -1;
 ssize_t r=__real_pread(fd,b,n,off);
 if(mode==7&&r>0)((unsigned char *)b)[0]=0;
 if(mode==8&&n>1000&&r>0)return r-1;
 return r;
}
int __real_EVP_DigestFinal_ex(EVP_MD_CTX *,unsigned char *,unsigned int *);
int __wrap_EVP_DigestFinal_ex(EVP_MD_CTX *c,unsigned char *b,unsigned int *n){return mode==2?0:__real_EVP_DigestFinal_ex(c,b,n);}
int __real_fstatfs(int,struct statfs *);
int __wrap_fstatfs(int fd,struct statfs *s){int r=__real_fstatfs(fd,s);if(!r&&mode==3)s->f_type=0;return r;}
int __real_openat(int,const char *,int,...);
int __wrap_openat(int fd,const char *p,int f,...){return mode==4?-1:__real_openat(fd,p,f);}
int __real_EVP_DigestUpdate(EVP_MD_CTX *,const void *,size_t);
int __wrap_EVP_DigestUpdate(EVP_MD_CTX *c,const void *b,size_t n){return mode==9?0:__real_EVP_DigestUpdate(c,b,n);}
static unsigned char out[32];static int result;
static void *thread_call(void *p){(void)p;result=imortal_control_executable_measure(out);return NULL;}
int main(int argc,char **argv){
 assert(argc==2);mode=atoi(argv[1]);int flags[128];for(int i=3;i<128;i++)flags[i]=fcntl(i,F_GETFD);
 memset(out,0x55,32);
 if(mode==5){pthread_t t;assert(!pthread_create(&t,NULL,thread_call,NULL));assert(!pthread_join(t,NULL));}
 else result=imortal_control_executable_measure(out);
 for(int i=3;i<128;i++)assert(flags[i]==fcntl(i,F_GETFD));
 assert(!imortal_control_executable_measure(NULL));
 if(result){for(int i=0;i<32;i++)printf("%02x",out[i]);puts("");}
 else {unsigned char zero[32]={0};assert(!memcmp(out,zero,32));puts("DENY");}
 return 0;
}
