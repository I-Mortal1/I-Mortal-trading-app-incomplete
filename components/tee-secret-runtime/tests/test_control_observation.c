#define _GNU_SOURCE
#include "control_observation.h"
#include "runtime_guard.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>
static unsigned checks,mode,hash_failure;static int stat_fd=-1;
#define CHECK(v) do{checks++;assert(v);}while(0)
static int zero(const void *p,size_t n){const unsigned char *b=p;unsigned v=0;for(size_t i=0;i<n;i++)v|=b[i];return v==0;}
unsigned char *__real_SHA256(const unsigned char *,size_t,unsigned char *);
unsigned char *__wrap_SHA256(const unsigned char *p,size_t n,unsigned char *out){if(hash_failure){if(out)memset(out,0x7b,32);return NULL;}return __real_SHA256(p,n,out);}
int __real_openat(int,const char *,int,...);
int __wrap_openat(int dir,const char *name,int flags,...){if(mode==12&&!strcmp(name,"ns/net")){errno=EIO;return -1;}int fd=__real_openat(dir,name,flags);if(!strcmp(name,"stat"))stat_fd=fd;return fd;}
ssize_t __real_read(int,void *,size_t);
ssize_t __wrap_read(int fd,void *out,size_t size){if(mode==13&&fd==stat_fd){errno=EIO;return -1;}return __real_read(fd,out,size);}
int __real_fstatfs(int,struct statfs *);
int __wrap_fstatfs(int fd,struct statfs *out){int result=__real_fstatfs(fd,out);if(!result&&mode==15)out->f_type=0x01021994;return result;}
static size_t record(const char *name,unsigned pid,unsigned parent,unsigned threads,const char *start,unsigned char out[4097]){
 int at=snprintf((char *)out,4097,"%u (%s) R",pid,name);CHECK(at>0);
 for(unsigned i=4;i<=52;i++){int n=i==4?snprintf((char *)out+at,4097-(size_t)at," %u",parent):i==20?snprintf((char *)out+at,4097-(size_t)at," %u",threads):snprintf((char *)out+at,4097-(size_t)at," %s",i==22?start:i==8?"-1":i==16?"-3":"0");CHECK(n>0&&at+n<4096);at+=n;}out[at++]='\n';return (size_t)at;
}
static void parser_checks(void){
 const char *names[]={"","native", ") hi (", "name\n)","a b","123456789012345"};unsigned char bytes[4097];uint64_t start=0;
 for(unsigned i=0;i<6;i++){size_t n=record(names[i],100,99,1,"123456",bytes);CHECK(imortal_control_stat_start(bytes,n,100,99,&start)&&start==123456);for(size_t size=0;size<n;size++){start=8;CHECK(!imortal_control_stat_start(bytes,size,100,99,&start)&&!start);}}
 size_t n=record("native",100,99,1,"123456",bytes);CHECK(!imortal_control_stat_start(bytes,n,101,99,&start)&&!start);CHECK(!imortal_control_stat_start(bytes,n,100,98,&start)&&!start);CHECK(!imortal_control_stat_start(bytes,n,0,99,&start)&&!start);CHECK(!imortal_control_stat_start(bytes,n,100,0,&start)&&!start);
 for(unsigned threads=0;threads<=3;threads++){n=record("native",100,99,threads,"123456",bytes);CHECK(imortal_control_stat_start(bytes,n,100,99,&start)==(threads==1));}
 const char *invalid[]={"0","-1","-0","01","+1","1x","18446744073709551616","9223372036854775808","","1 2"};for(unsigned i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++){n=record("native",100,99,1,invalid[i],bytes);CHECK(!imortal_control_stat_start(bytes,n,100,99,&start)&&!start);}
 n=record("1234567890123456",100,99,1,"123456",bytes);CHECK(!imortal_control_stat_start(bytes,n,100,99,&start)&&!start);n=record("native",100,99,1,"123456",bytes);bytes[n-1]=' ';bytes[n++]='\n';CHECK(!imortal_control_stat_start(bytes,n,100,99,&start)&&!start);bytes[5]=0;CHECK(!imortal_control_stat_start(bytes,n,100,99,&start)&&!start);CHECK(!imortal_control_stat_start(bytes,4097,100,99,&start)&&!start);
 const unsigned char valid[]="01234567-89ab-cdef-0123-456789abcdef\n";unsigned char hash[32];CHECK(imortal_control_boot_hash(valid,37,hash));char hex[65];for(unsigned i=0;i<32;i++)CHECK(snprintf(hex+i*2,3,"%02x",hash[i])==2);CHECK(!strcmp(hex,"da55fcbd137e68a1a6a062959b96891e58e88e30965c0221a99bd4e99168f0d7"));
 for(size_t size=0;size<37;size++){memset(hash,9,32);CHECK(!imortal_control_boot_hash(valid,size,hash)&&zero(hash,32));}
 for(unsigned i=0;i<37;i++){unsigned char changed[38];memcpy(changed,valid,37);changed[i]='?';memset(hash,9,32);CHECK(!imortal_control_boot_hash(changed,37,hash)&&zero(hash,32));}
 unsigned char uppercase[37];memcpy(uppercase,valid,37);uppercase[10]='A';CHECK(!imortal_control_boot_hash(uppercase,37,hash)&&zero(hash,32));const unsigned char empty[]="00000000-0000-0000-0000-000000000000\n";CHECK(!imortal_control_boot_hash(empty,37,hash)&&zero(hash,32));hash_failure=1;CHECK(!imortal_control_boot_hash(valid,37,hash)&&zero(hash,32));hash_failure=0;
}
static _Atomic unsigned thread_ready,thread_finish;
static void *other_thread(void *p){(void)p;if(mode==5){struct imortal_control_observation out;memset(&out,9,sizeof(out));CHECK(!imortal_control_observe(&out)&&zero(&out,sizeof(out)));}else{atomic_store(&thread_ready,1);while(!atomic_load(&thread_finish))usleep(1000);}return NULL;}
static void observe_child(pid_t creator,int peer){
 const unsigned scenario=mode;close(peer);if(scenario!=9)CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));else CHECK(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==0);
 if(scenario==4){int pair[2];CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,pair));CHECK(dup2(pair[0],7)==7);close(pair[0]);close(pair[1]);}
 if(scenario==7)close(7);
 if(scenario==10){int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);CHECK(fd>=3&&dup2(fd,7)==7);close(fd);}
 pthread_t thread={0};
 if(scenario==5){CHECK(!pthread_create(&thread,NULL,other_thread,NULL)&&!pthread_join(thread,NULL));_exit(0);}
 if(scenario==6){CHECK(!pthread_create(&thread,NULL,other_thread,NULL));while(!atomic_load(&thread_ready))usleep(1000);}
 if(scenario==8)CHECK(!imortal_runtime_guard_init());
 if(scenario==16)hash_failure=1;
 int before[128];for(unsigned i=3;i<128;i++)before[i]=fcntl((int)i,F_GETFD);
 struct imortal_control_observation out;memset(&out,9,sizeof(out));int result=imortal_control_observe(&out);int valid=scenario==0||scenario==11||scenario==14;
 CHECK(result==valid);if(valid){CHECK(out.actor_pid==(unsigned)getpid()&&out.parent_pid==(unsigned)getppid()&&out.bootstrap_creator_pid==(unsigned)creator&&out.bootstrap_creator_uid==getuid()&&out.bootstrap_creator_gid==getgid()&&out.root.uid==getuid()&&out.root.gid==getgid()&&out.root.role==3&&out.process_start_ticks>0&&!zero(out.boot_id_hash,32));if(scenario==14)CHECK(out.parent_pid!=out.bootstrap_creator_pid);struct stat st;CHECK(!stat("/",&st)&&out.root.root_device==(uint64_t)st.st_dev&&out.root.root_inode==(uint64_t)st.st_ino);CHECK(!fstat(7,&st)&&out.bootstrap_device==(uint64_t)st.st_dev&&out.bootstrap_inode==(uint64_t)st.st_ino);CHECK(!prctl(PR_SET_NAME,") tricky (\n)",0,0,0));struct imortal_control_observation next;CHECK(imortal_control_observe(&next)&&!memcmp(&next,&out,sizeof(out)));if(scenario==11){char bytes[8];CHECK(recv(7,bytes,sizeof(bytes),MSG_DONTWAIT)==6&&!memcmp(bytes,"PUBLIC",6));}}
 else CHECK(zero(&out,sizeof(out)));
 for(unsigned i=3;i<128;i++)CHECK(before[i]==fcntl((int)i,F_GETFD));
 if(scenario==6){atomic_store(&thread_finish,1);CHECK(!pthread_join(thread,NULL));}
 _exit(0);
}
int main(int argc,char **argv){CHECK(argc==2);mode=(unsigned)atoi(argv[1]);CHECK(mode<=16);if(mode==0)parser_checks();
 int pair[2];CHECK(!socketpair(AF_UNIX,(mode==1?SOCK_STREAM:SOCK_SEQPACKET)|SOCK_CLOEXEC,0,pair));CHECK(dup3(pair[0],7,O_CLOEXEC)==7);close(pair[0]);int yes=mode!=2;CHECK(!setsockopt(7,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));if(mode==3)CHECK(!shutdown(pair[1],SHUT_RDWR));if(mode==11)CHECK(send(pair[1],"PUBLIC",6,MSG_NOSIGNAL)==6);
 pid_t creator=getpid(),child=fork();CHECK(child>=0);if(!child){if(mode==14){pid_t nested=fork();CHECK(nested>=0);if(!nested)observe_child(creator,pair[1]);int status;CHECK(waitpid(nested,&status,0)==nested&&WIFEXITED(status)&&!WEXITSTATUS(status));_exit(0);}observe_child(creator,pair[1]);}
 int status;CHECK(waitpid(child,&status,0)==child&&WIFEXITED(status)&&!WEXITSTATUS(status));close(7);close(pair[1]);printf("{\"passed\":true,\"parent_checks\":%u}\n",checks);return 0;
}
