#define _GNU_SOURCE
#include "control_startup.h"
#include "runtime_guard.h"
#include "receiver_role_group.h"
#include <stdatomic.h>
#include <signal.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
static unsigned scenario;
struct fixture {unsigned configuration_calls,publisher_calls,adoptions;struct imortal_control_startup *state;struct imortal_control_startup_ports *original;uint8_t *hash,*policy;};
static void put(uint8_t *p,uint64_t n,unsigned size){for(unsigned i=0;i<size;i++)p[size-1-i]=(uint8_t)(n>>(i*8));}
static int configuration(struct imortal_control_bootstrap c,const uint8_t digest[32],void *context){(void)c;(void)digest;((struct fixture *)context)->configuration_calls++;return 1;}
static int publisher(struct imortal_receiver_result_channel c,struct imortal_receiver_result_claim q,void *context){(void)c;(void)q;((struct fixture *)context)->publisher_calls++;return 1;}
static int clock_port(uint64_t *out,void *context){(void)context;*out=1001;return 1;}
static int key_current(struct imortal_registry_profile p,void *context){(void)p;(void)context;return 1;}
static int mapping(struct imortal_receiver_result_claim c,const uint8_t digest[32],void *context){(void)c;(void)digest;(void)context;return scenario!=7;}
static int message_current(struct imortal_provider_authority a,struct imortal_receiver_message m,void *context){(void)a;(void)m;(void)context;return 1;}
static int identity(struct imortal_receiver_result_claim c,void *context){(void)c;(void)context;return 1;}
static int never_adopt(struct imortal_receiver_result_claim c,struct imortal_registry_challenge q,uint64_t expiry,void *context){(void)c;(void)q;(void)expiry;((struct fixture *)context)->adoptions++;return 0;}

/* TEST ONLY: node stub and synthetic guardian; actual compiled Python principal.
 * Real clone3/pidfd supervision and guarded control startup are composed. */
struct shared {uint8_t hash[32],policy[32];_Atomic unsigned entered[3],initialized,stage,completed,guarded;ssize_t observed;uint8_t observed_packet[1336];};
struct group_fixture {struct imortal_receiver_role_group group;struct shared *shared;int peers[5],guardian[2];uint8_t wire[2416],packet[1336];unsigned stops;const char *helper;};
static struct shared *observed_shared;
ssize_t __real_recvmsg(int,struct msghdr *,int);
ssize_t __wrap_recvmsg(int fd,struct msghdr *m,int flags){ssize_t n=__real_recvmsg(fd,m,flags);if(fd==7&&observed_shared&&n==1336){observed_shared->observed=n;memcpy(observed_shared->observed_packet,m->msg_iov[0].iov_base,1336);}return n;}
static int node_role(void *p){struct group_fixture *f=p;atomic_store(&f->shared->entered[0],1);for(;;)usleep(1000);return 0;}
static int principal_role(void *p){struct group_fixture *f=p;atomic_store(&f->shared->entered[1],1);
 assert(dup2(f->peers[4],5)==5&&dup2(f->peers[3],6)==6);
 for(unsigned i=0;i<5;i++)close(f->peers[i]);
 close(3);close(4);close(7);close(9);
 char mode[16];assert(snprintf(mode,sizeof(mode),"%u",scenario)>0);
 char cache[96];assert(snprintf(cache,sizeof(cache),"pycache_prefix=/tmp/imortal-principal-role-%ld",(long)getppid())>0);
 char *const args[]={"/tmp/imortal-auth312-venv/bin/python","-X",cache,(char *)f->helper,mode,NULL};
 execv(args[0],args);return 0;
}
static int control_role(void *p){struct group_fixture *f=p;observed_shared=f->shared;atomic_store(&f->shared->entered[2],1);
 for(unsigned i=0;i<5;i++)close(f->peers[i]);
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=8);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);close(null);
 
 struct imortal_control_startup state={0};struct fixture fixture={.state=&state};
 struct imortal_control_startup_ports ports={.configuration_current=configuration,.configuration_context=&fixture,.lease={clock_port,message_current,key_current,identity,never_adopt,never_adopt,&fixture},.principal_clock=clock_port,.principal_admission=key_current,.principal_current=mapping,.principal_context=&fixture,.publisher_current=publisher,.publisher_context=&fixture};fixture.original=&ports;
 atomic_store(&f->shared->stage,1);
 int begun=imortal_control_startup_begin(&state,f->shared->hash,f->shared->policy,&ports);atomic_store(&f->shared->stage,begun?2:3);assert(begun);
 int status=0;while(!status){status=imortal_control_startup_step(&state);if(!status)usleep(12000);}
 atomic_store(&f->shared->guarded,imortal_runtime_guard_owner()==0);
 atomic_store(&f->shared->stage,status==1?4:5);
 if(scenario==0||scenario==6||scenario==7){assert(status==1&&f->shared->observed==1336);struct imortal_receiver_principal resolved;
 int verified=imortal_receiver_principal_verify(&state.configuration.claim,&state.configuration.principal,f->shared->observed_packet+40,1296,clock_port,key_current,mapping,&fixture,&resolved);assert(verified==(scenario==0));
 if(verified)atomic_store(&f->shared->initialized,1);
 assert(imortal_receiver_principal_control_close());}
 else assert(status==-1);
 assert(!fixture.adoptions);atomic_store(&f->shared->completed,1);return 1;
}
static int guardian_current(const uint8_t b[32],void *p){(void)p;return b[0]==7;}
static int guardian_contains(const uint8_t b[32],const struct imortal_provider_child c[3],void *p){(void)p;return b[0]==7&&c[0].pid>0&&c[1].pid>0&&c[2].pid>0;}
static int guardian_stop(const uint8_t b[32],void *p){struct group_fixture *f=p;assert(b[0]==7&&++f->stops==1);return 1;}
static int guardian_empty(const uint8_t b[32],void *p){(void)p;return b[0]==7;}
static int prepare_group(unsigned phase,const struct imortal_provider_child c[3],void *p){struct group_fixture *f=p;if(phase!=1)return 1;
 put(f->wire+400+4*96+12,(uint64_t)c[1].pid,4);
 assert(pwrite(9,f->wire,2416,0)==2416);assert(!fcntl(9,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE));assert(SHA256(f->wire,2416,f->shared->hash));memcpy(f->shared->policy,f->wire+16,32);
 uint8_t request[360];memcpy(request,"IMBQ0001",8);memcpy(request+8,f->wire+48,352);if(scenario==2)request[8]^=1;
 if(scenario==4){pid_t wrong=fork();assert(wrong>=0);if(!wrong){assert(send(7,request,360,MSG_NOSIGNAL)==360);_exit(0);}assert(waitpid(wrong,NULL,0)==wrong);}
 else assert(send(7,request,360,MSG_NOSIGNAL)==360);
 if(scenario==3)assert(send(7,request,360,MSG_NOSIGNAL)==360);
 return 1;
}
int main(int argc,char **argv){assert(argc==4);scenario=(unsigned)atoi(argv[2]);assert(scenario<8);assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);struct group_fixture f={.helper=argv[3]};
 FILE *file=fopen(argv[1],"rb");assert(file&&fread(f.wire,1,2416,file)==2416&&!fclose(file));
 f.shared=mmap(NULL,sizeof(*f.shared),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(f.shared!=MAP_FAILED);
 for(unsigned i=0;i<3;i++)atomic_init(&f.shared->entered[i],0);
 atomic_init(&f.shared->initialized,0);
 for(int fd=3;fd<=7;fd++){int pair[2];assert(!socketpair(AF_UNIX,fd==5?SOCK_STREAM:SOCK_SEQPACKET,0,pair)&&pair[0]==fd);int yes=1;if(fd!=5)assert(!setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));f.peers[fd-3]=fcntl(pair[1],F_DUPFD_CLOEXEC,32);assert(f.peers[fd-3]>=32);close(pair[1]);struct stat st;assert(!fstat(fd,&st));uint8_t *w=f.wire+400+(fd-3)*96;put(w+8,getpid(),4);put(w+12,getpid(),4);put(w+16,getuid(),4);put(w+20,getuid(),4);put(w+24,getgid(),4);put(w+28,getgid(),4);put(w+32,st.st_dev,8);put(w+40,st.st_ino,8);}
 int credential_pass=1;assert(!setsockopt(f.peers[4],SOL_SOCKET,SO_PASSCRED,&credential_pass,sizeof(credential_pass)));
 int input=memfd_create("supervised-public-config",MFD_ALLOW_SEALING);assert(input==8&&dup2(input,9)==9);close(input);
 struct imortal_control_bootstrap decoded;assert(imortal_control_bootstrap_decode(f.wire,2416,&decoded));struct imortal_receiver_principal ids={0};strcpy(ids.account,"account");strcpy(ids.agent,"agent");strcpy(ids.device,"device");strcpy(ids.session,"session");uint8_t projection[1296]={0};assert(imortal_receiver_control_encode(3,1,1015000,&decoded.claim,&ids,projection));assert(imortal_receiver_projection_packet(&decoded.claim,projection,1296,f.packet));
 assert(!pipe2(f.guardian,O_CLOEXEC));struct imortal_receiver_group_guardian guardian={.fd_count=2,.supervisor_only_fds={f.guardian[0],f.guardian[1]},.current=guardian_current,.contains=guardian_contains,.stop=guardian_stop,.empty=guardian_empty,.context=&f};memset(guardian.binding,7,32);int (*entries[3])(void *)={node_role,principal_role,control_role};
 int retired=imortal_receiver_role_group_run(&f.group,15000,entries,prepare_group,&f,&guardian);
 for(unsigned i=0;i<200&&!retired;i++){usleep(1000);retired=imortal_receiver_role_group_observe(&f.group);}
 assert(retired);assert(f.stops==1&&f.group.retired);

 if(scenario==0||scenario==6||scenario==7)assert(atomic_load(&f.shared->completed)==1);
 char report[4];ssize_t count=recv(6,report,sizeof(report),MSG_DONTWAIT);assert(count==1&&report[0]==((scenario==0||scenario>=5)?'S':'D'));
 if(atomic_load(&f.shared->initialized)!=(scenario==0))fprintf(stderr,"scenario=%u stage=%u\n",scenario,atomic_load(&f.shared->stage));
 assert(atomic_load(&f.shared->initialized)==(scenario==0));
 for(unsigned i=0;i<3;i++)assert(f.group.children.retirement[i].reaped);
 assert(!imortal_receiver_role_group_run(&f.group,15000,entries,prepare_group,&f,&guardian)&&f.stops==1);return 0;}
