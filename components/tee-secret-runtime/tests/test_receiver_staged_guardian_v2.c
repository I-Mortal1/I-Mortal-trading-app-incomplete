#define _GNU_SOURCE
/* I_Mortal staged/kernel binding; actual populated cgroup DENIAL only. */
#include "receiver_staged_guardian_v2.h"
#include <assert.h>
#include <fcntl.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>
struct context {unsigned mode,calls,stops,contains,entered;int directory,fds[2];struct imortal_receiver_staged_guardian_v2 state;struct imortal_receiver_group_guardian upstream;struct imortal_receiver_cgroup_pin pin;uint8_t scopes[3][32];int (*entries[3])(void *);};
static int entry(void *p){struct context *c=p;c->entered++;assert(0);return 0;}
static int stage(unsigned role,void *p){(void)role;(void)p;assert(0);return 0;}
static int admit(const struct imortal_provider_child kids[3],void *p){(void)kids;(void)p;assert(0);return 0;}
static int current(const uint8_t binding[32],void *p){struct context *c=p;assert(binding[0]==7);c->calls++;
 if(c->mode==11){c->upstream.stop=NULL;c->pin.events_inode++;c->entries[2]=NULL;memset(c->scopes,0,sizeof(c->scopes));}
 if(c->mode==12){assert(!imortal_receiver_staged_guardian_v2_observe(&c->state));assert(!imortal_receiver_staged_guardian_v2_run(&c->state,250,NULL,NULL,NULL,NULL,NULL,NULL,-1,NULL));}
 if(c->mode==13&&c->calls==1)close(c->directory);
 return c->mode!=10;
}
static int contains(const uint8_t b[32],const struct imortal_provider_child kids[3],void *p){(void)b;(void)kids;struct context *c=p;c->contains++;assert(0);return 0;}
static int stop(const uint8_t b[32],void *p){(void)b;struct context *c=p;c->stops++;assert(0);return 0;}
int main(int argc,char **argv){assert(argc==2);struct context c={.mode=(unsigned)atoi(argv[1]),.scopes={{1},{2},{3}}};assert(c.mode<16);assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
 c.directory=open("/sys/fs/cgroup/init.scope",O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(c.directory==3);int events=openat(c.directory,"cgroup.events",O_RDONLY|O_CLOEXEC);struct stat ds,es;assert(events>=4&&!fstat(c.directory,&ds)&&!fstat(events,&es));close(events);c.pin=(struct imortal_receiver_cgroup_pin){ds.st_dev,ds.st_ino,es.st_ino,ds.st_uid,ds.st_gid};struct imortal_receiver_cgroup_events actual;assert(imortal_receiver_cgroup_bound_read(c.directory,&c.pin,&actual)&&actual.populated);
 assert(!pipe2(c.fds,O_CLOEXEC));c.upstream=(struct imortal_receiver_group_guardian){.binding={7},.fd_count=2,.supervisor_only_fds={c.fds[0],c.fds[1]},.current=current,.contains=contains,.stop=stop,.context=&c};for(unsigned i=0;i<3;i++)c.entries[i]=entry;
 if(c.mode==1){c.upstream.empty=current;}if(c.mode==2){c.pin.events_inode++;}if(c.mode==7){c.entries[2]=NULL;}if(c.mode==8)assert(!fcntl(c.directory,F_SETFD,0));if(c.mode==9)assert(!fcntl(c.fds[0],F_SETFD,0));
 int result=imortal_receiver_staged_guardian_v2_run(c.mode==15?NULL:&c.state,c.mode==14?249:250,c.mode==5?NULL:(const uint8_t (*)[32])c.scopes,c.mode==3?NULL:stage,c.mode==6?NULL:c.entries,c.mode==4?NULL:admit,&c,&c.upstream,c.directory,&c.pin);
 assert(!result&&!c.stops&&!c.contains&&!c.entered&&!c.state.group.owned);assert(!imortal_receiver_staged_guardian_v2_observe(&c.state));
 if(c.mode==0||c.mode==11||c.mode==12){assert(c.calls>=4&&c.state.group.used&&c.state.adapter.used&&c.state.adapter.authority.stop);assert(c.state.adapter.pin.events_inode==es.st_ino);}
 if(c.mode==1||(c.mode>=3&&c.mode<=7)||c.mode==8||c.mode==9||c.mode==14||c.mode==15)assert(!c.calls);
 assert(!imortal_receiver_staged_guardian_v2_run(c.mode==15?NULL:&c.state,250,(const uint8_t (*)[32])c.scopes,stage,c.entries,admit,&c,&c.upstream,c.directory,&c.pin));
 if(fcntl(c.directory,F_GETFD)>=0){close(c.directory);}close(c.fds[0]);close(c.fds[1]);return 0;}
