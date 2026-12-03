#define _GNU_SOURCE
#include "provider_exec.h"
#include <assert.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
int main(int argc,char **argv){
    assert(argc==3);int mode=atoi(argv[2]);
    int source=open(argv[1],O_RDONLY|O_CLOEXEC);assert(source>=3);
    int fd=memfd_create("public-test-executable",MFD_CLOEXEC|MFD_ALLOW_SEALING);assert(fd>=3);
    unsigned char buffer[16384],hash[32];unsigned length=0;ssize_t amount;
    EVP_MD_CTX *digest=EVP_MD_CTX_new();assert(digest&&EVP_DigestInit_ex(digest,EVP_sha256(),NULL)==1);
    while((amount=read(source,buffer,sizeof(buffer)))>0){assert(write(fd,buffer,(size_t)amount)==amount);assert(EVP_DigestUpdate(digest,buffer,(size_t)amount)==1);}
    assert(amount==0&&EVP_DigestFinal_ex(digest,hash,&length)==1&&length==32);EVP_MD_CTX_free(digest);close(source);
    if(mode==4)hash[0]^=1;
    if(mode==5)memset(hash,0,sizeof(hash));
    if(mode==6){const char bad=0;assert(pwrite(fd,&bad,1,0)==1);}
    if(mode!=7&&mode!=20)assert(!fcntl(fd,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE));
    if(mode==20)assert(!fcntl(fd,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_FUTURE_WRITE));
    if(mode==8)assert(!fcntl(fd,F_SETFD,0));
    int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=3);
    for(int i=0;i<3;i++)assert(dup2(null,i)==i);
    close(null);
    int app[2]={fd,fd};size_t count=0;
    if(mode==9)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)>=3);
    if(mode==10)count=1;
    if(mode==11)count=2;
    if(mode==12){app[0]=99;count=1;}
    if(mode==13)count=5;
    if(mode>=17&&mode<=19){
        /* Relocate executable so approved app descriptor can occupy fd 3. */
        int other=fcntl(fd,F_DUPFD_CLOEXEC,8);assert(other>=8);close(fd);fd=other;
        app[0]=open("/dev/null",O_RDONLY|(mode==19?O_CLOEXEC:0));assert(app[0]==3);count=1;
        if(mode==18){app[1]=app[0];count=2;}
    }
    unsigned role=mode<3?(unsigned)mode+1:1;
    if(mode==3)role=0;
    if(mode==14)role=4;
    /* Both mutation and growth fail once the executable is sealed. */
    if(mode<3){assert(pwrite(fd,"X",1,0)==-1);assert(ftruncate(fd,1)==-1);}
    int result=imortal_provider_exec(fd,mode==15?NULL:hash,role,mode==16?NULL:app,mode==16?1:count);
    return result==0?77:95;
}
