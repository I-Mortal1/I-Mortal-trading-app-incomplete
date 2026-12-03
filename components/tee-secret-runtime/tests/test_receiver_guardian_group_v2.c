#define _GNU_SOURCE
/* Actual populated kernel cgroup DENIAL only. No cgroup writes or stop request. */
#include "receiver_guardian_group_v2.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
struct context {unsigned mode,calls,entries,stops,contains;struct imortal_receiver_guardian_group_v2 state;struct imortal_receiver_group_guardian upstream;struct imortal_receiver_cgroup_pin pin;struct imortal_control_authority_channel authority;int (*entries_ptr[3])(void *);int directory;};
static int entry(void *p){struct context *c=p;c->entries++;assert(0);return 0;}
static int prepare(unsigned phase,const struct imortal_provider_child children[3],void *p){(void)phase;(void)children;(void)p;assert(0);return 0;}
static int current(const uint8_t binding[32],void *p){struct context *c=p;assert(binding[0]==7);c->calls++;
 if(c->mode==16){c->upstream.stop=NULL;c->entries_ptr[2]=NULL;c->pin.events_inode++;memset(c->authority.scope_binding,0,32);}
 if(c->mode==17)close(c->directory);
 if(c->mode==18)close(10);
 if(c->mode==19){assert(!imortal_receiver_guardian_group_v2_observe(&c->state));assert(!imortal_receiver_guardian_group_v2_run(&c->state,250,NULL,NULL,NULL,NULL,-1,NULL,NULL));}
 return c->mode!=15&&!(c->mode==20&&c->calls>2);
}
static int contains(const uint8_t b[32],const struct imortal_provider_child kids[3],void *p){(void)b;(void)kids;struct context *c=p;c->contains++;assert(0);return 0;}
static int stop(const uint8_t b[32],void *p){(void)b;struct context *c=p;c->stops++;assert(0);return 0;}
int main(int argc,char **argv){assert(argc==2);struct context c={.mode=(unsigned)atoi(argv[1])};assert(c.mode<30);assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
 c.directory=open("/sys/fs/cgroup/init.scope",O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(c.directory==3);int fd=openat(c.directory,"cgroup.events",O_RDONLY|O_CLOEXEC);assert(fd>=4);struct stat ds,es;assert(!fstat(c.directory,&ds)&&!fstat(fd,&es));close(fd);
 c.pin=(struct imortal_receiver_cgroup_pin){ds.st_dev,ds.st_ino,es.st_ino,ds.st_uid,ds.st_gid};
 struct imortal_receiver_cgroup_events actual;assert(imortal_receiver_cgroup_bound_read(c.directory,&c.pin,&actual)&&actual.populated==1);
 int pair[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair)&&pair[0]==4&&pair[1]==5&&dup3(pair[0],10,O_CLOEXEC)==10);close(pair[0]);int one=1;struct timeval timeout={1,0};assert(!setsockopt(10,SOL_SOCKET,SO_PASSCRED,&one,sizeof(one))&&!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))&&!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)));struct stat st;assert(!fstat(10,&st));c.authority=(struct imortal_control_authority_channel){.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.device=st.st_dev,.inode=st.st_ino};memset(c.authority.scope_binding,9,32);
 c.upstream=(struct imortal_receiver_group_guardian){.binding={7},.fd_count=1,.supervisor_only_fds={pair[1]},.current=current,.contains=contains,.stop=stop,.context=&c};for(unsigned i=0;i<3;i++)c.entries_ptr[i]=entry;
 if(c.mode==1)c.pin.device++;
 if(c.mode==2)c.pin.directory_inode++;
 if(c.mode==3)c.pin.events_inode++;
 if(c.mode==4)c.pin.directory_uid++;
 if(c.mode==5)c.pin.directory_gid++;
 if(c.mode==6)c.upstream.current=NULL;
 if(c.mode==7)c.upstream.contains=NULL;
 if(c.mode==8)c.upstream.stop=NULL;
 if(c.mode==9)c.upstream.empty=current;
 if(c.mode==10)c.upstream.fd_count=0;
 if(c.mode==11)c.upstream.fd_count=4;
 if(c.mode==12)assert(!fcntl(pair[1],F_SETFD,0));
 if(c.mode==13)assert(!fcntl(c.directory,F_SETFD,0));
 if(c.mode==14){assert(!close(c.directory));c.directory=open("/tmp",O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(c.directory==3);}
 if(c.mode==25)c.entries_ptr[2]=NULL;
 if(c.mode==28)c.upstream.supervisor_only_fds[0]=10;
 int result=imortal_receiver_guardian_group_v2_run(c.mode==27?NULL:&c.state,c.mode==29?249:250,c.mode==24?NULL:c.entries_ptr,c.mode==26?NULL:prepare,&c,&c.upstream,c.mode==21?-1:c.directory,c.mode==22?NULL:&c.pin,c.mode==23?NULL:&c.authority);
 assert(!result&&!c.entries&&!c.stops&&!c.contains&&!c.state.roles.core.owns_group&&!c.state.adapter.owned);assert(!imortal_receiver_guardian_group_v2_observe(&c.state));
 if(c.mode==0||c.mode==16||c.mode==19){assert(c.state.adapter.used&&c.state.roles.core.used);assert(c.calls>=4&&c.state.adapter.authority.stop);
 if(c.mode==16)assert(c.state.adapter.pin.events_inode==es.st_ino&&c.pin.events_inode!=es.st_ino);}
 assert(!imortal_receiver_guardian_group_v2_run(&c.state,250,c.entries_ptr,prepare,&c,&c.upstream,c.directory,&c.pin,&c.authority));assert(!c.stops);
 if(fcntl(c.directory,F_GETFD)>=0)close(c.directory);
 close(pair[1]);if(fcntl(10,F_GETFD)>=0)close(10);puts("PASS");return 0;
}
