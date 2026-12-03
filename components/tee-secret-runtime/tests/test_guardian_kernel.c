#define _GNU_SOURCE
#include "receiver_guardian_adapter.h"
#include <assert.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
struct fixture {int socket;unsigned stops;};
static volatile pid_t *descendant;
static int request(struct fixture *f,const char *message,const int *fds){
 struct iovec iov={.iov_base=(void *)message,.iov_len=__builtin_strlen(message)};
 char control[CMSG_SPACE(3*sizeof(int))]={0};struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1};
 if(fds){msg.msg_control=control;msg.msg_controllen=sizeof(control);struct cmsghdr *c=CMSG_FIRSTHDR(&msg);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(3*sizeof(int));__builtin_memcpy(CMSG_DATA(c),fds,3*sizeof(int));}
 assert(sendmsg(f->socket,&msg,MSG_NOSIGNAL)==(ssize_t)iov.iov_len);
 char result[2];ssize_t n=recv(f->socket,result,sizeof(result),0);assert(n==1);return result[0]=='1';
}
static int current(const uint8_t binding[32],void *p){(void)binding;return request(p,"C",NULL);}
static int contains(const uint8_t binding[32],const struct imortal_provider_child c[3],void *p){
 (void)binding;char text[128];int fds[3]={c[0].pidfd,c[1].pidfd,c[2].pidfd};
 assert(snprintf(text,sizeof(text),"M %d %d %d",c[0].pid,c[1].pid,c[2].pid)>0);return request(p,text,fds);
}
static int stop(const uint8_t binding[32],void *p){(void)binding;struct fixture *f=p;f->stops++;return request(f,"K",NULL);}
static int node(void *p){
 (void)p;pid_t child=fork();assert(child>=0);
 if(!child){*descendant=getpid();for(;;)pause();}
 for(unsigned i=0;i<1000&&!*descendant;i++)usleep(1000);
 assert(*descendant==child);return 1;
}
static int other(void *p){(void)p;for(;;)pause();return 0;}
static int prepare(unsigned phase,const struct imortal_provider_child c[3],void *p){(void)phase;(void)c;(void)p;return 1;}
int main(int argc,char **argv){
 assert(argc==4&&geteuid()!=0);int scenario=atoi(argv[1]),directory=atoi(argv[2]),socket=atoi(argv[3]);
 assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
 assert(!fcntl(directory,F_SETFD,FD_CLOEXEC)&&!fcntl(socket,F_SETFD,FD_CLOEXEC));
 struct stat ds,es;assert(!fstat(directory,&ds));int events=openat(directory,"cgroup.events",O_RDONLY|O_CLOEXEC);assert(events>=3);assert(!fstat(events,&es));close(events);
 struct imortal_receiver_cgroup_pin pin={(uint64_t)ds.st_dev,(uint64_t)ds.st_ino,(uint64_t)es.st_ino,ds.st_uid,ds.st_gid};
 struct fixture f={.socket=socket};
 struct imortal_receiver_group_guardian authority={.binding={9},.fd_count=1,.supervisor_only_fds={socket},.current=current,.contains=contains,.stop=stop,.context=&f},mapped;
 struct imortal_receiver_guardian_adapter adapter={0};assert(imortal_receiver_guardian_adapter_init(&adapter,&authority,directory,&pin,&mapped));
 descendant=mmap(NULL,sizeof(*descendant),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(descendant!=MAP_FAILED);*descendant=0;
 struct imortal_receiver_role_group lifecycle={0};int (*const entries[3])(void *)={node,other,other};
 int result=imortal_receiver_role_group_run(&lifecycle,3000,entries,prepare,NULL,&mapped);
 assert(f.stops==1&&adapter.owned&&adapter.stop_attempted&&lifecycle.stop_requested);
 assert(result==(scenario==0));assert(lifecycle.retired==(unsigned)(scenario==0));
 assert(!mapped.stop(mapped.binding,mapped.context)&&f.stops==1);
 if(scenario!=1){assert(*descendant>0);assert(mapped.empty(mapped.binding,mapped.context));}
 else assert(!mapped.current(mapped.binding,mapped.context));
 for(unsigned i=0;i<3;i++)assert(lifecycle.children.retirement[i].reaped&&lifecycle.children.children[i].pidfd==-1);
 assert(imortal_receiver_role_group_observe(&lifecycle)==(scenario==0));
 assert(!munmap((void *)descendant,sizeof(*descendant)));return 0;
}
