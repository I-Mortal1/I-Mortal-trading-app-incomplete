#define _GNU_SOURCE
/* I_Mortal composition fixture: real pidfds, synthetic guardian/entry ports.
 * REAL_GUARDIAN variant verifies only populated kernel cgroup denial. */
#include "receiver_sealed_group_v2.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
static unsigned mode,wrapped_calls,stops;
static struct imortal_receiver_sealed_group_v2 state;
static struct imortal_receiver_sealed_plan_v2 plans[3];
static struct imortal_receiver_group_guardian guardian;
static struct imortal_control_authority_channel authority;
static struct imortal_receiver_cgroup_pin pin;
static _Atomic unsigned *entered;
static int fds[2],peer;
static int prepare(unsigned phase,const struct imortal_provider_child children[3],void *p){
 assert(p==plans&&children[0].pid>0);
 if(mode==1)memset(plans,0,sizeof(plans));
 if(mode==11)assert(!imortal_receiver_sealed_group_v2_run(mode==19?NULL:&state,250,plans,prepare,plans,&guardian,-1,&pin,&authority));
 return !(mode==12&&phase==1)&&!(mode==13&&phase==2);
}
int __wrap_imortal_receiver_role_root_enter_v2(unsigned role,const struct imortal_receiver_root_policy *p){assert(role>=1&&role<=3&&p->role==role&&p->root_inode==99+role);if(mode==24)((struct imortal_receiver_root_policy *)p)->root_inode++;if(mode==25)((struct imortal_receiver_root_policy *)p)->uid++;if(mode==26)((struct imortal_receiver_root_policy *)p)->role++;if(mode==27)((struct imortal_receiver_root_policy *)p)->namespace_inode[5]++;return mode==21?0:mode==22?2:mode==23?-1:1;}
static int entry(void *opaque,unsigned role){
 const struct imortal_receiver_sealed_plan_v2 *p=opaque;assert(p!=plans);
 for(unsigned i=0;i<3;i++){assert(p[i].root.role==i+1&&p[i].root.root_inode==100+i&&p[i].executable_sha256[0]==i*2+1&&p[i].bootstrap_sha256[0]==i*2+2);}
 assert(fcntl(fds[0],F_GETFD)<0&&fcntl(fds[1],F_GETFD)<0&&fcntl(peer,F_GETFD)<0);
 assert(role==2?fcntl(10,F_GETFD)==0:fcntl(10,F_GETFD)<0);
 atomic_fetch_add(entered+role,1);
 if(role==0){for(unsigned i=0;i<1000&&(atomic_load(entered)+atomic_load(entered+1)+atomic_load(entered+2))<3;i++)usleep(1000);assert(atomic_load(entered)==1&&atomic_load(entered+1)==1&&atomic_load(entered+2)==1);return 0;}
 for(;;)usleep(10000);
}
int __wrap_imortal_receiver_sealed_node_v2(void *p){return entry(p,0);}
int __wrap_imortal_receiver_sealed_principal_v2(void *p){return entry(p,1);}
int __wrap_imortal_receiver_sealed_control_v2(void *p){return entry(p,2);}
static int current(const uint8_t b[32],void *p){assert(b[0]==7&&p==plans);return 1;}
static int contains(const uint8_t b[32],const struct imortal_provider_child kids[3],void *p){assert(current(b,p));for(unsigned i=0;i<3;i++)assert(kids[i].pid>0&&kids[i].pidfd>=3);return 1;}
static int stop(const uint8_t b[32],void *p){assert(current(b,p));assert(++stops==1);return 1;}
#ifndef REAL_GUARDIAN
static int empty(const uint8_t b[32],void *p){return current(b,p);}
int __wrap_imortal_receiver_guardian_group_v2_run(struct imortal_receiver_guardian_group_v2 *s,unsigned timeout,int (*const entries[3])(void *),int (*callback)(unsigned,const struct imortal_provider_child [3],void *),void *context,const struct imortal_receiver_group_guardian *upstream,int directory,const struct imortal_receiver_cgroup_pin *pins,const struct imortal_control_authority_channel *auth){
 (void)directory;assert(pins==&pin&&auth==&authority&&upstream==&guardian);wrapped_calls++;
 if(mode==2)memset(plans,0,sizeof(plans));
 return imortal_receiver_role_group_v2_run(&s->roles,timeout,entries,callback,context,upstream,auth);
}
#endif
int main(int argc,char **argv){
 assert(argc==2);mode=(unsigned)atoi(argv[1]);assert(mode<=27);assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
 assert(!pipe2(fds,O_CLOEXEC));int pair[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair));assert(dup3(pair[0],10,O_CLOEXEC)==10);close(pair[0]);peer=pair[1];
 int one=1;struct timeval t={1,0};assert(!setsockopt(10,SOL_SOCKET,SO_PASSCRED,&one,sizeof(one))&&!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t))&&!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));
 struct stat st;assert(!fstat(10,&st));authority=(struct imortal_control_authority_channel){.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.device=st.st_dev,.inode=st.st_ino,.scope_binding={9}};
 guardian=(struct imortal_receiver_group_guardian){.binding={7},.fd_count=3,.supervisor_only_fds={fds[0],fds[1],peer},.current=current,.contains=contains,.stop=stop,.context=plans};
 for(unsigned i=0;i<3;i++){plans[i].root=(struct imortal_receiver_root_policy){.uid=getuid(),.gid=getgid(),.role=i+1,.root_device=1,.root_inode=100+i};for(unsigned n=0;n<6;n++)plans[i].root.namespace_inode[n]=200+n;memset(plans[i].executable_sha256,(int)i*2+1,32);memset(plans[i].bootstrap_sha256,(int)i*2+2,32);}
 entered=mmap(NULL,3*sizeof(*entered),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(entered!=MAP_FAILED);for(unsigned i=0;i<3;i++)atomic_init(entered+i,0);
 if(mode==4)memset(plans[0].executable_sha256,0,32);
 if(mode==5)plans[1].root.role=1;
 if(mode==6||mode==17)memcpy(plans[2].bootstrap_sha256,plans[0].executable_sha256,32);
 if(mode==15)plans[0].root.uid++;
 if(mode==16)plans[2].root.namespace_inode[3]=0;
 if(mode==18)state.guardian.used=1;
 int directory=-1;
#ifdef REAL_GUARDIAN
 assert(mode==20);directory=open("/sys/fs/cgroup/init.scope",O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(directory>=3);int events=openat(directory,"cgroup.events",O_RDONLY|O_CLOEXEC);struct stat ds,es;assert(events>=3&&!fstat(directory,&ds)&&!fstat(events,&es));close(events);pin=(struct imortal_receiver_cgroup_pin){ds.st_dev,ds.st_ino,es.st_ino,ds.st_uid,ds.st_gid};struct imortal_receiver_cgroup_events actual;assert(imortal_receiver_cgroup_bound_read(directory,&pin,&actual)&&actual.populated);
#else
 guardian.empty=empty;
#endif
 int result=imortal_receiver_sealed_group_v2_run(mode==19?NULL:&state,mode==14?249:1500,mode==3?NULL:plans,mode==7?NULL:prepare,plans,mode==8?NULL:&guardian,directory,mode==9?NULL:&pin,mode==10?NULL:&authority);
 unsigned positive=mode<=2||mode==11;
 for(unsigned i=0;i<1000&&state.guardian.roles.core.owns_group&&!result;i++){usleep(1000);result=imortal_receiver_role_group_v2_observe(&state.guardian.roles);}
 assert(result==(int)(positive||mode==12||mode==13||mode>=21));for(unsigned i=0;i<3;i++)assert(atomic_load(entered+i)==positive);
 assert(stops==(positive||mode==12||mode==13||mode>=21));
 if(mode==20){assert(!wrapped_calls&&!state.guardian.roles.core.owns_group);assert(!imortal_receiver_sealed_group_v2_observe(&state));}
 assert(!imortal_receiver_sealed_group_v2_run(mode==19?NULL:&state,250,plans,prepare,plans,&guardian,directory,&pin,&authority));
 if(directory>=3)close(directory);
 close(fds[0]);close(fds[1]);close(peer);close(10);assert(!munmap(entered,3*sizeof(*entered)));return 0;
}

