#define _GNU_SOURCE
#include "provider_exec_group.h"
#include <assert.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
struct fixture {int mode;unsigned phases;struct imortal_provider_executable *original;};
static int prepare(unsigned phase,const struct imortal_provider_child children[3],void *p){
    struct fixture *f=p;assert(phase==++f->phases);
    assert(children[0].pid>0&&children[1].pid>0&&children[0].pid!=children[1].pid);
    if(phase==1){
        assert(children[2].pid==-1);
        if(f->mode==6)return 0;
        if(f->mode==8)for(unsigned i=0;i<3;i++)memset(f->original[i].approved_sha256,0,32);
    }else {assert(children[2].pid>0);if(f->mode==7)return 0;}
    return 1;
}
static void load(struct imortal_provider_executable *role,const char *path,int unsealed){
    int source=open(path,O_RDONLY|O_CLOEXEC);assert(source>=3);
    role->executable=memfd_create("public-group-test-elf",MFD_CLOEXEC|MFD_ALLOW_SEALING);assert(role->executable>=3);
    EVP_MD_CTX *digest=EVP_MD_CTX_new();assert(digest&&EVP_DigestInit_ex(digest,EVP_sha256(),NULL)==1);
    unsigned char bytes[16384];ssize_t amount;unsigned length=0;
    while((amount=read(source,bytes,sizeof(bytes)))>0){assert(write(role->executable,bytes,(size_t)amount)==amount);assert(EVP_DigestUpdate(digest,bytes,(size_t)amount)==1);}
    assert(amount==0&&EVP_DigestFinal_ex(digest,role->approved_sha256,&length)==1&&length==32);EVP_MD_CTX_free(digest);close(source);
    if(!unsealed)assert(!fcntl(role->executable,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK));
}
static unsigned descriptors(void){unsigned result=0;for(int fd=0;fd<256;fd++)if(fcntl(fd,F_GETFD)>=0)result++;return result;}
int main(int argc,char **argv){
    assert(argc==3&&geteuid()!=0);int mode=atoi(argv[2]);assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
    unsigned baseline=descriptors();struct imortal_provider_executable roles[3]={{0}};int pipes[3][2],owned[3];
    for(unsigned i=0;i<3;i++){
        load(&roles[i],argv[1],mode==4&&i==0);owned[i]=roles[i].executable;
        assert(!pipe2(pipes[i],O_CLOEXEC));assert(!fcntl(pipes[i][1],F_SETFD,0));roles[i].application_count=1;roles[i].application_fds[0]=pipes[i][1];
    }
    /* Keep capture read endpoints in a test-only observer, outside role children.
     * The production loader's descriptor policy is not relaxed for test output. */
    pid_t observer=fork();assert(observer>=0);
    if(!observer){
        for(unsigned i=0;i<3;i++){close(pipes[i][1]);close(owned[i]);}
        int success=mode==0||mode==8||mode==17||mode==18;
        for(unsigned i=0;i<3;i++){
            char bytes[2];ssize_t n=read(pipes[i][0],bytes,2);
            if(n<0||n>1||(n==1&&bytes[0]!=(char)('1'+i))||(success&&n!=1))_exit(97);
            if((mode==6||mode==7||mode==12||mode==13||mode==14||mode==15||mode==16||mode==19)&&n)_exit(98);
            if(((mode==10&&i==0)||(mode==11&&i==2))&&n!=1)_exit(99);
            close(pipes[i][0]);
        }
        _exit(0);
    }
    for(unsigned i=0;i<3;i++)close(pipes[i][0]);
    if(mode>=1&&mode<=3)roles[mode-1].approved_sha256[0]^=1;
    int extra=-1;if(mode==5)extra=open("/dev/null",O_RDONLY|O_CLOEXEC);
    if(mode==14){roles[0].application_count=2;roles[0].application_fds[1]=roles[0].application_fds[0];}
    if(mode==15)roles[0].application_fds[0]=roles[1].executable;
    if(mode==16)roles[0].application_count=5;
    if(mode==18){roles[1].executable=roles[0].executable;memcpy(roles[1].approved_sha256,roles[0].approved_sha256,32);close(owned[1]);owned[1]=-1;}
    if(mode==19){close(roles[0].executable);owned[0]=-1;roles[0].executable=99999;}
    int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=3);for(int i=0;i<3;i++)assert(dup2(null,i)==i);close(null);
    struct imortal_provider_group state={0};struct fixture context={.mode=mode,.original=roles};
    int expected=mode==0||mode==8||mode==17||mode==18;
    int result=imortal_provider_exec_group(&state,250,mode==12?NULL:roles,mode==13?NULL:prepare,&context);
    assert(result==expected&&state.used&&state.completed==(unsigned)expected);
    if(mode==17){struct imortal_provider_group saved=state;assert(!imortal_provider_exec_group(&state,250,roles,prepare,&context));assert(!memcmp(&saved,&state,sizeof(state)));}
    for(unsigned i=0;i<3;i++)if(state.children[i].pid>0&&!state.retirement[i].reaped){
        struct pollfd event={.fd=state.children[i].pidfd,.events=POLLIN};assert(poll(&event,1,3000)==1);siginfo_t status={0};assert(!waitid(P_PIDFD,(id_t)state.children[i].pidfd,&status,WEXITED)&&status.si_pid);close(state.children[i].pidfd);close(state.children[i].bootstrap);
    }
    for(unsigned i=0;i<3;i++){if(owned[i]>=0)close(owned[i]);close(pipes[i][1]);}
    if(extra>=0)close(extra);
    int status;assert(waitpid(observer,&status,0)==observer&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    assert(descriptors()==baseline);return 0;
}
