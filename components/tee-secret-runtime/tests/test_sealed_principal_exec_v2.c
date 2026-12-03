#define _GNU_SOURCE
/* I_Mortal actual sealed mapper to packaged role execution; public fixtures. */
#include "receiver_sealed_entry_v2.h"
#include "principal_exec.h"
#include "receiver_root_policy.h"
#include <sys/stat.h>
#include <assert.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <errno.h>
#include <unistd.h>
static void hashfd(int fd,unsigned char result[32]){
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();assert(ctx&&EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1);
    unsigned char buf[16384];unsigned length=0;off_t offset=0;ssize_t n;
    while((n=pread(fd,buf,sizeof(buf),offset))>0){assert(EVP_DigestUpdate(ctx,buf,(size_t)n)==1);offset+=n;}
    assert(!n&&EVP_DigestFinal_ex(ctx,result,&length)==1&&length==32);EVP_MD_CTX_free(ctx);
}
static struct imortal_receiver_root_policy root_policy(void){
    struct imortal_receiver_root_policy p={.uid=getuid(),.gid=getgid(),.role=IMORTAL_ROOT_PRINCIPAL};struct stat st;assert(!lstat("/",&st));p.root_device=st.st_dev;p.root_inode=st.st_ino;
    const char *names[]={"/proc/self/ns/mnt","/proc/self/ns/net","/proc/self/ns/pid","/proc/self/ns/user","/proc/self/ns/ipc","/proc/self/ns/uts"};
    for(unsigned i=0;i<6;i++){int fd=open(names[i],O_RDONLY|O_CLOEXEC);assert(fd>=0&&!fstat(fd,&st));p.namespace_inode[i]=st.st_ino;close(fd);}return p;
}
/* I_Mortal public unused-role channels; parent holds peers until retirement. */
static int extra_peers[8];static unsigned extra_count;
static void stage_file(int target,off_t size){int fd=memfd_create("public-unused-role",MFD_ALLOW_SEALING|MFD_CLOEXEC);assert(fd>=3&&!ftruncate(fd,size)&&!fcntl(fd,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL));assert(dup3(fd,target,O_CLOEXEC)==target);close(fd);}
static void stage_channel(int target,int kind){int p[2];assert(!socketpair(AF_UNIX,kind|SOCK_CLOEXEC,0,p));if(kind==SOCK_SEQPACKET){int one=1;assert(!setsockopt(p[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));}assert(dup3(p[0],target,O_CLOEXEC)==target);close(p[0]);assert(extra_count<8);extra_peers[extra_count]=fcntl(p[1],F_DUPFD_CLOEXEC,100);assert(extra_peers[extra_count++]>=100);close(p[1]);}
static void stage_unused(unsigned role){int other=role==0?30:20;stage_file(other,64);stage_file(other+1,64);stage_channel(other+2,role==0?SOCK_SEQPACKET:SOCK_STREAM);stage_channel(other+3,role==0?SOCK_SEQPACKET:SOCK_STREAM);for(int fd=40;fd<=44;fd++)stage_channel(fd,fd==42||fd==43?SOCK_STREAM:SOCK_SEQPACKET);stage_file(45,64);stage_file(46,2528);}
int main(int argc,char **argv){
    assert(argc==3);int mode=atoi(argv[2]);struct imortal_receiver_root_policy policy=root_policy();int source=open(argv[1],O_RDONLY|O_CLOEXEC);assert(source==3);
    int executable=memfd_create("public-executable",MFD_CLOEXEC|MFD_ALLOW_SEALING);assert(executable==4);
    unsigned char buffer[16384],exe[32],boot[32];ssize_t n;
    while((n=read(source,buffer,sizeof(buffer)))>0)assert(write(executable,buffer,(size_t)n)==n);
    assert(!n);close(source);assert(dup3(executable,3,O_CLOEXEC)==3);close(executable);
    int script=memfd_create("public-bootstrap",MFD_ALLOW_SEALING);assert(script==4);
    const char *text="import os,sys,socket\nassert sys.flags.isolated and sys.flags.ignore_environment and sys.flags.no_site and sys.flags.dont_write_bytecode and sys.flags.safe_path\nassert set(os.environ)=={'LD_LIBRARY_PATH','OPENSSL_CONF','OPENSSL_MODULES','SSL_CERT_FILE','SSL_CERT_DIR','LC_ALL'}\nassert os.environ['LD_LIBRARY_PATH']=='/opt/imortal-python31216/lib'\nassert os.environ['OPENSSL_CONF']=='/etc/imortal-openssl.cnf'\nassert not any('/dev' in p or '/state' in p or p=='' for p in sys.path)\nsys.path[:0]=['/opt/imortal-components/application','/opt/imortal-components/libraries']\nimport imortal_model_principal as principal,imortal_principal_projection as projection\nassert principal.__file__.startswith('/opt/imortal-components/application/') and principal.__file__.endswith('.so')\nassert projection.__file__.endswith('.so')\nassert len(projection.projection_challenge(bytes(352),bytes(1112))['request_digest'])==32\nfor fd in (5,6):\n s=socket.socket(fileno=fd)\n assert s.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)==socket.SOCK_SEQPACKET and s.getsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED)==1\n s.detach()\n";
    assert(write(4,text,strlen(text))==(ssize_t)strlen(text));
    if(mode==12)assert(!ftruncate(4,128*1024+1));
    if(mode==13)assert(!ftruncate(4,0));
    if(mode==17)assert(pwrite(3,"X",1,0)==1);
    hashfd(3,exe);hashfd(4,boot);
    const int seals=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
    if(mode!=3)assert(!fcntl(3,F_ADD_SEALS,seals));
    if(mode!=4)assert(!fcntl(4,F_ADD_SEALS,seals));
    int pair[2],other[2];assert(!socketpair(AF_UNIX,mode==19?SOCK_DGRAM:SOCK_SEQPACKET,0,pair));assert(pair[0]==5&&pair[1]==6);
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,other));assert(other[0]==7&&other[1]==8);
    int enabled=1;assert(!setsockopt(5,SOL_SOCKET,SO_PASSCRED,&enabled,sizeof(enabled)));assert(!setsockopt(7,SOL_SOCKET,SO_PASSCRED,&enabled,sizeof(enabled)));
    stage_unused(1);
    pid_t child=fork();assert(child>=0);
    if(child){
        close(3);close(4);close(5);close(7);int status=0;pid_t got;
        do{got=waitpid(child,&status,0);}while(got<0&&errno==EINTR);
        assert(got==child&&WIFEXITED(status));for(unsigned i=0;i<extra_count;i++)close(extra_peers[i]);return WEXITSTATUS(status);
    }
    for(unsigned i=0;i<extra_count;i++)close(extra_peers[i]);
    close(6);assert(dup2(7,6)==6);close(7);close(8);
    if(mode==20)assert(!shutdown(5,SHUT_RDWR));
    if(mode==5)assert(!fcntl(3,F_SETFD,0));
    if(mode==6)assert(!fcntl(4,F_SETFD,FD_CLOEXEC));
    if(mode==7)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)>=7);
    if(mode==9){close(5);assert(open("/dev/null",O_RDONLY)==5);}
    if(mode==10)assert(dup2(5,6)==6);
    if(mode==11)close(6);
    if(mode==18){close(5);assert(socket(AF_UNIX,SOCK_STREAM,0)==5);}
    if(mode==1)exe[0]^=1;
    if(mode==2)boot[0]^=1;
    if(mode==15)memset(exe,0,32);
    if(mode==16)memset(boot,0,32);
    int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=3);
    for(int i=0;i<3;i++)assert(dup2(null,i)==i);
    close(null);
    if(mode==8){close(1);assert(dup2(5,1)==1);}
    if(mode==21)policy.root_inode++;
    if(mode==22)policy.namespace_inode[0]++;
    if(mode==23)policy.uid++;
    if(mode==24)policy.role=IMORTAL_ROOT_NODE;
    if(mode==25)assert(!chdir("/state"));
    if(mode==28)policy.namespace_inode[5]=0;
    int disabled=0;
    if(mode==29)assert(!setsockopt(5,SOL_SOCKET,SO_PASSCRED,&disabled,sizeof(disabled)));
    if(mode==30)assert(!setsockopt(6,SOL_SOCKET,SO_PASSCRED,&disabled,sizeof(disabled)));
    struct imortal_receiver_sealed_plan_v2 plans[3]={0};
    for(unsigned i=0;i<3;i++){plans[i].root=policy;plans[i].root.role=i+1;memset(plans[i].executable_sha256,(int)(i*2+1),32);memset(plans[i].bootstrap_sha256,(int)(i*2+2),32);}
    plans[1].root=policy;memcpy(plans[1].executable_sha256,exe,32);memcpy(plans[1].bootstrap_sha256,boot,32);
    for(int fd=3;fd<=6;fd++){assert(dup3(fd,fd+27,O_CLOEXEC)==fd+27);close(fd);}
    return imortal_receiver_sealed_principal_v2(plans)==0?77:95;
}
