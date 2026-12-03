#define _GNU_SOURCE
/* I_Mortal fixed staged receiver fixtures; no actual root installation/signing. */
#include "receiver_staged_factory_v2.h"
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
#include <sys/wait.h>
#include <unistd.h>
static unsigned mode,stops;
static _Atomic unsigned *counts;
static struct imortal_receiver_staged_factory_v2 state;
static struct imortal_receiver_sealed_plan_v2 original[3];static uint8_t scopes[3][32]={{1},{2},{3}};
static int current(const uint8_t b[32],void *p){assert(b[0]==7&&p==counts);if(mode==9){original[0].root.root_inode++;memset(scopes,0,sizeof(scopes));}return 1;}
static int empty(const uint8_t b[32],void *p){return current(b,p);}
static int contains(const uint8_t b[32],const struct imortal_provider_child c[3],void *p){assert(current(b,p));for(unsigned i=0;i<3;i++)assert(c[i].pid>0);return 1;}
static int stop(const uint8_t b[32],void *p){assert(current(b,p));assert(++stops==1);return 1;}
int imortal_receiver_native_stage_v2(unsigned role,const struct imortal_receiver_sealed_plan_v2 *p){assert(role>=1&&role<=3&&p->root.role==role&&p->root.root_inode==99+role);assert(role==3?fcntl(10,F_GETFD)==FD_CLOEXEC:fcntl(10,F_GETFD)<0);atomic_fetch_add(counts+role-1,1);
 if(mode==3&&role==2)((struct imortal_receiver_sealed_plan_v2 *)p)->root.root_inode++;
 if(mode==4&&role==2)((struct imortal_receiver_sealed_plan_v2 *)p)->executable_sha256[0]^=1;
 if(mode==5&&role==3)assert(!fcntl(10,F_SETFD,0));
 if(mode==15&&role==1){int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(fd>=3&&dup3(fd,10,O_CLOEXEC)==10);close(fd);}
 if(mode==16&&role==3){struct timeval t={0,500000};assert(!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));}
 return mode==1&&role==2?0:mode==2&&role==2?2:1;
}
int imortal_receiver_native_staged_admit_v2(const struct imortal_provider_child c[3],const struct imortal_receiver_sealed_plan_v2 p[3],const uint8_t bindings[3][32],const struct imortal_control_authority_channel *a){atomic_fetch_add(counts+6,1);for(unsigned i=0;i<3;i++){assert(atomic_load(counts+i)==1&&!atomic_load(counts+3+i)&&c[i].pid>0&&p[i].root.root_inode==100+i&&bindings[i][0]==i+1);}assert(a->scope_binding[0]==9);
 if(mode==10)((struct imortal_provider_child *)c)[0].pid++;
 if(mode==11)((struct imortal_receiver_sealed_plan_v2 *)p)[1].bootstrap_sha256[0]^=1;
 if(mode==12)((uint8_t (*)[32])bindings)[1][0]^=1;
 if(mode==13)((struct imortal_control_authority_channel *)a)->scope_binding[0]^=1;
 if(mode==14)close(10);
 return mode==6?0:mode==7?2:1;
}
int __wrap_imortal_receiver_root_policy_check(const struct imortal_receiver_root_policy *p){assert(p->role==1||p->role==2);assert(p->root_inode>=100&&p->root_inode<=102);atomic_fetch_add(counts+8,1);return mode!=28;}
static int entry(void *opaque,unsigned role){const struct imortal_receiver_sealed_plan_v2 *p=opaque;assert(p!=original&&p[role-1].root.root_inode==99+role);assert(role==3?fcntl(10,F_GETFD)==0:fcntl(10,F_GETFD)<0);atomic_fetch_add(counts+2+role,1);if(mode==27&&role==3){char bytes[6];assert(recv(10,bytes,6,MSG_PEEK|MSG_DONTWAIT)==6&&!memcmp(bytes,"PUBLIC",6));}if(role==1){for(unsigned i=0;i<1000&&atomic_load(counts+3)+atomic_load(counts+4)+atomic_load(counts+5)<3;i++)usleep(1000);assert(atomic_load(counts+3)==1&&atomic_load(counts+4)==1&&atomic_load(counts+5)==1);return 0;}for(;;)usleep(10000);}
int __wrap_imortal_receiver_sealed_node_v2(void *p){return entry(p,1);}int __wrap_imortal_receiver_sealed_principal_v2(void *p){return entry(p,2);}int __wrap_imortal_receiver_sealed_control_v2(void *p){return entry(p,3);}
#ifndef REAL_KERNEL
int __wrap_imortal_receiver_staged_guardian_v2_run(struct imortal_receiver_staged_guardian_v2 *s,unsigned timeout,const uint8_t b[3][32],int (*stage)(unsigned,void *),int (*const entries[3])(void *),int (*admit)(const struct imortal_provider_child [3],void *),void *context,const struct imortal_receiver_group_guardian *g,int directory,const struct imortal_receiver_cgroup_pin *pin){(void)directory;(void)pin;atomic_fetch_add(counts+7,1);assert(!g->empty);struct imortal_receiver_group_guardian fixture=*g;fixture.empty=empty;s->used=1;s->owner=getpid();return imortal_provider_staged_group_run(&s->group,timeout,b,stage,entries,admit,context,&fixture);}
#endif
int main(int argc,char **argv){assert(argc==2);mode=(unsigned)atoi(argv[1]);assert(mode<29);assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);counts=mmap(NULL,9*sizeof(*counts),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(counts!=MAP_FAILED);for(unsigned i=0;i<9;i++)atomic_init(counts+i,0);
 int pair[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair));assert(dup3(pair[0],10,O_CLOEXEC)==10);close(pair[0]);int one=1;struct timeval t={1,0};assert(!setsockopt(10,SOL_SOCKET,SO_PASSCRED,&one,sizeof(one))&&!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t))&&!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));struct stat st;assert(!fstat(10,&st));struct imortal_control_authority_channel authority={.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.device=st.st_dev,.inode=st.st_ino,.scope_binding={9}};if(mode==27)assert(send(pair[1],"PUBLIC",6,MSG_NOSIGNAL)==6);
 pid_t supervisor=fork();assert(supervisor>=0);if(!supervisor){close(pair[1]);int fds[2];assert(!pipe2(fds,O_CLOEXEC));struct imortal_receiver_group_guardian guard={.binding={7},.fd_count=2,.supervisor_only_fds={fds[0],fds[1]},.current=current,.contains=contains,.stop=stop,.context=counts};struct imortal_receiver_cgroup_pin pin={0};int directory=-1;
 for(unsigned i=0;i<3;i++){original[i].root=(struct imortal_receiver_root_policy){.root_device=1,.root_inode=100+i,.uid=getuid(),.gid=getgid(),.role=i+1};for(unsigned n=0;n<6;n++)original[i].root.namespace_inode[n]=200+n;memset(original[i].executable_sha256,(int)i*2+1,32);memset(original[i].bootstrap_sha256,(int)i*2+2,32);}
 if(mode==8)guard.empty=empty;
 if(mode==18)memcpy(scopes[1],scopes[0],32);
 if(mode==20)original[1].root.namespace_inode[0]=0;
 if(mode==21)original[1].root.role=1;
 if(mode==23)authority.creator_pid++;
 if(mode==24)directory=10;
 if(mode==25)guard.supervisor_only_fds[0]=10;
#ifdef REAL_KERNEL
 assert(mode==26);directory=open("/sys/fs/cgroup/init.scope",O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(directory>=3);int fd=openat(directory,"cgroup.events",O_RDONLY|O_CLOEXEC);struct stat ds,es;assert(fd>=3&&!fstat(directory,&ds)&&!fstat(fd,&es));close(fd);pin=(struct imortal_receiver_cgroup_pin){ds.st_dev,ds.st_ino,es.st_ino,ds.st_uid,ds.st_gid};struct imortal_receiver_cgroup_events actual;assert(imortal_receiver_cgroup_bound_read(directory,&pin,&actual)&&actual.populated);
#endif
 int result=imortal_receiver_staged_factory_v2_run(mode==22?NULL:&state,1500,mode==17?NULL:original,(const uint8_t (*)[32])scopes,mode==19?NULL:&authority,&guard,directory,&pin);
 for(unsigned i=0;i<1000&&state.lifecycle.group.owned&&!result;i++){unsigned pending=0;for(unsigned j=0;j<3;j++)if(state.lifecycle.group.children[j].child.pid>0&&!state.lifecycle.group.reaped[j])pending=1;if(!pending)break;usleep(1000);result=imortal_receiver_staged_factory_v2_observe(&state);}
 unsigned owned=mode!=8&&mode<17; if(mode==27||mode==28)owned=1;unsigned success=mode==0||mode==9||mode==27;assert(result==(int)owned&&stops==owned);
 for(unsigned i=0;i<3;i++){unsigned count=atomic_load(counts+3+i);assert(count==success);if(state.lifecycle.group.children[i].child.pid>0)assert(state.lifecycle.group.reaped[i]);}
 if(mode==5||mode==15||mode==16||mode==28)assert(!atomic_load(counts+6));
 if(mode==26)assert(!atomic_load(counts+6)&&!atomic_load(counts+7)&&!atomic_load(counts+8));
 assert(!imortal_receiver_staged_factory_v2_run(mode==22?NULL:&state,1500,original,(const uint8_t (*)[32])scopes,&authority,&guard,directory,&pin));_exit(0);}
 int status;assert(waitpid(supervisor,&status,0)==supervisor&&WIFEXITED(status)&&WEXITSTATUS(status)==0);close(pair[1]);close(10);assert(!munmap(counts,9*sizeof(*counts)));return 0;}
