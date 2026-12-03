#define _GNU_SOURCE
#include "receiver_guardian_adapter.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
struct fixture {unsigned current,calls,stop,contains;};
static int current(const uint8_t b[32],void *p){(void)b;struct fixture *f=p;f->calls++;return f->current;}
static int stop(const uint8_t b[32],void *p){(void)b;((struct fixture *)p)->stop++;return 1;}
static int contains(const uint8_t b[32],const struct imortal_provider_child c[3],void *p){(void)b;(void)c;((struct fixture *)p)->contains++;return 1;}
static int entry(void *p){(void)p;_exit(99);}
static int prepare(unsigned phase,const struct imortal_provider_child c[3],void *p){(void)phase;(void)c;(void)p;assert(0);return 0;}
int main(void){
 int dir=open("/sys/fs/cgroup/init.scope",O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(dir>=3);
 int event=openat(dir,"cgroup.events",O_RDONLY|O_CLOEXEC);assert(event>=3);struct stat ds,es;assert(!fstat(dir,&ds)&&!fstat(event,&es));close(event);
 int ports[2];assert(!pipe2(ports,O_CLOEXEC));
 struct imortal_receiver_cgroup_pin pin={(uint64_t)ds.st_dev,(uint64_t)ds.st_ino,(uint64_t)es.st_ino,ds.st_uid,ds.st_gid};
 struct fixture f={.current=1};unsigned checks=0;
 struct imortal_receiver_group_guardian upstream={.binding={1},.fd_count=1,.supervisor_only_fds={ports[0]},.current=current,.contains=contains,.stop=stop,.context=&f};
 struct imortal_receiver_guardian_adapter state={0};struct imortal_receiver_group_guardian mapped;
 assert(imortal_receiver_guardian_adapter_init(&state,&upstream,dir,&pin,&mapped));checks++;
 assert(mapped.fd_count==2&&mapped.supervisor_only_fds[1]==dir);checks++;
 assert(mapped.current(mapped.binding,mapped.context));checks++;
 assert(!mapped.empty(mapped.binding,mapped.context)&&!state.owned);checks++;
 assert(!mapped.stop(mapped.binding,mapped.context)&&!f.stop);checks++;
 struct imortal_provider_child kids[3]={{.pid=1,.pidfd=3,.bootstrap=4},{.pid=2,.pidfd=5,.bootstrap=6},{.pid=3,.pidfd=7,.bootstrap=8}};
 assert(!mapped.contains(mapped.binding,kids,mapped.context)&&!f.contains);checks++;
 uint8_t bad[32]={2};assert(!mapped.current(bad,mapped.context));checks++;
 f.current=0;assert(!mapped.current(mapped.binding,mapped.context));checks++;f.current=1;
 upstream.current=NULL;pin.events_inode++;assert(mapped.current(mapped.binding,mapped.context));checks++;
 struct imortal_receiver_role_group lifecycle={0};int (*const entries[3])(void *)={entry,entry,entry};
 assert(!imortal_receiver_role_group_run(&lifecycle,250,entries,prepare,NULL,&mapped));assert(!lifecycle.owns_group&&!f.stop);checks++;
 assert(!imortal_receiver_guardian_adapter_init(&state,&upstream,dir,&pin,&mapped));checks++;
 assert(mapped.current&&mapped.current(mapped.binding,mapped.context));checks++;
 for(unsigned i=0;i<8;i++){
  struct imortal_receiver_guardian_adapter fresh={0};struct imortal_receiver_group_guardian a=state.authority,out;
  struct imortal_receiver_cgroup_pin p=state.pin;
  switch(i){case 0:a.current=NULL;break;case 1:a.contains=NULL;break;case 2:a.stop=NULL;break;case 3:a.empty=current;break;case 4:a.fd_count=0;break;case 5:a.fd_count=4;break;case 6:a.supervisor_only_fds[0]=dir;break;case 7:p.events_inode++;break;}
  assert(!imortal_receiver_guardian_adapter_init(&fresh,&a,dir,&p,&out));assert(!out.current);checks++;
 }
 close(ports[0]);close(ports[1]);close(dir);printf("%u\n",checks);return 0;
}
