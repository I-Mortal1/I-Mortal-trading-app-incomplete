#define _GNU_SOURCE
/* I_Mortal real staged groups; synthetic guardian/admission only. */
#include "provider_staged_group.h"
#include <assert.h>
#include <fcntl.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>
static unsigned mode,stops,approvals,revoked;
static _Atomic unsigned *counts;
static struct imortal_provider_staged_group group;
static int fds[2];static int (*entries[3])(void *);
static int current(const uint8_t b[32],void *p){assert(b[0]==7&&p==counts);return mode!=15&&!revoked;}
static int empty(const uint8_t b[32],void *p){assert(b[0]==7&&p==counts);return mode!=14&&!(mode==8&&stops);}
static int contains(const uint8_t b[32],const struct imortal_provider_child c[3],void *p){assert(current(b,p));for(unsigned i=0;i<3;i++){assert(c[i].pid>0&&atomic_load(counts+i)==1&&!atomic_load(counts+3+i));}if(mode==19)((struct imortal_provider_child *)c)[0].pid++;return mode!=5;}
static int stop(const uint8_t b[32],void *p){assert(b[0]==7&&p==counts);assert(++stops==1);return mode!=7;}
static int stage(unsigned role,void *p){assert(p==counts&&role>=1&&role<=3);assert(fcntl(fds[0],F_GETFD)<0&&fcntl(fds[1],F_GETFD)<0);for(unsigned i=0;i+1<role;i++){assert(fcntl(group.children[i].child.pidfd,F_GETFD)<0&&fcntl(group.children[i].child.bootstrap,F_GETFD)<0&&fcntl(group.children[i].readiness,F_GETFD)<0);}atomic_fetch_add(counts+role-1,1);if(mode==21&&role==2)assert(!prctl(PR_SET_PDEATHSIG,0));if(mode==2&&role==3)usleep(1000000);return mode==1&&role==2?0:1;}
static int enter(void *p,unsigned role){assert(p==counts);atomic_fetch_add(counts+3+role,1);if(role==0){for(unsigned i=0;i<1000&&atomic_load(counts+3)+atomic_load(counts+4)+atomic_load(counts+5)<3;i++)usleep(1000);assert(atomic_load(counts+3)==1&&atomic_load(counts+4)==1&&atomic_load(counts+5)==1);return 1;}for(;;)usleep(10000);}
static int node(void *p){return enter(p,0);}static int principal(void *p){return enter(p,1);}static int control(void *p){return enter(p,2);}static int evil(void *p){(void)p;atomic_fetch_add(counts+6,1);return 1;}
static int approve(const struct imortal_provider_child c[3],void *p){assert(p==counts);approvals++;for(unsigned i=0;i<3;i++)assert(c[i].pid>0&&atomic_load(counts+i)==1&&!atomic_load(counts+3+i));if(mode==6)revoked=1;if(mode==9)assert(!imortal_provider_staged_group_observe(&group));if(mode==10)entries[2]=evil;if(mode==11)close(group.children[0].child.bootstrap);if(mode==18)usleep(400000);return mode==3?0:mode==4?2:1;}
int main(int argc,char **argv){assert(argc==2);mode=(unsigned)atoi(argv[1]);assert(mode<22);assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);assert(!pipe2(fds,O_CLOEXEC));counts=mmap(NULL,7*sizeof(*counts),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(counts!=MAP_FAILED);for(unsigned i=0;i<7;i++)atomic_init(counts+i,0);
 struct imortal_receiver_group_guardian guard={.binding={7},.fd_count=2,.supervisor_only_fds={fds[0],fds[1]},.current=current,.contains=contains,.stop=stop,.empty=empty,.context=counts};uint8_t scopes[3][32]={{1},{2},{3}};entries[0]=node;entries[1]=principal;entries[2]=control;if(mode==12)memcpy(scopes[1],scopes[0],32);if(mode==17)entries[2]=NULL;if(mode==20)assert(dup3(fds[0],64,O_CLOEXEC)==64);
 int result=imortal_provider_staged_group_run(&group,mode==16?249:mode==2||mode==18?250:1500,(const uint8_t (*)[32])scopes,stage,entries,mode==13?NULL:approve,counts,&guard);
 for(unsigned i=0;i<1000&&group.owned&&!result;i++){unsigned pending=0;for(unsigned j=0;j<3;j++)if(group.children[j].child.pid>0&&!group.reaped[j])pending=1;if(!pending)break;usleep(1000);result=imortal_provider_staged_group_observe(&group);}
 unsigned owned=!((mode>=12&&mode<=17)||mode==20),success=mode==0||mode==7||mode==8||mode==9||mode==10;
 assert(group.owned==owned&&stops==owned);assert(result==(int)(owned&&mode!=6&&mode!=7&&mode!=8&&mode!=11));
 for(unsigned i=0;i<3;i++){assert(atomic_load(counts+3+i)==success);if(group.children[i].child.pid>0)assert(group.reaped[i]&&group.children[i].child.pidfd==-1);}
 assert(!atomic_load(counts+6));if(mode==19)assert(!approvals);
 assert(!imortal_provider_staged_group_run(&group,250,(const uint8_t (*)[32])scopes,stage,entries,approve,counts,&guard));assert(stops==owned);
 if(mode==20){close(64);}close(fds[0]);close(fds[1]);assert(!munmap(counts,7*sizeof(*counts)));return 0;}
