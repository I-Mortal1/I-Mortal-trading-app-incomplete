#define _GNU_SOURCE
#include "control_startup.h"
#include "runtime_guard.h"
#include "receiver_role_group.h"
#include "receiver_node_relay.h"
#include <sys/prctl.h>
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
struct fixture {unsigned configuration_calls,publisher_calls,adoptions;struct imortal_control_startup *state;struct imortal_control_startup_ports *original;_Atomic unsigned *shared_adoptions;uint8_t *hash,*policy;};
static void put(uint8_t *p,uint64_t n,unsigned size){for(unsigned i=0;i<size;i++)p[size-1-i]=(uint8_t)(n>>(i*8));}
static int configuration(struct imortal_control_bootstrap c,const uint8_t digest[32],void *context){(void)c;(void)digest;((struct fixture *)context)->configuration_calls++;return 1;}
static int publisher(struct imortal_receiver_result_channel c,struct imortal_receiver_result_claim q,void *context){(void)c;(void)q;((struct fixture *)context)->publisher_calls++;return 1;}
static int clock_port(uint64_t *out,void *context){(void)context;*out=1001;return 1;}
static int key_current(struct imortal_registry_profile p,void *context){(void)p;(void)context;return 1;}
static int mapping(struct imortal_receiver_result_claim c,const uint8_t digest[32],void *context){(void)c;(void)digest;(void)context;return 1;}
static int message_current(struct imortal_provider_authority a,struct imortal_receiver_message m,void *context){(void)a;(void)m;(void)context;return 1;}
static int identity(struct imortal_receiver_result_claim c,void *context){(void)c;(void)context;return 1;}
static int never_adopt(struct imortal_receiver_result_claim c,struct imortal_registry_challenge q,uint64_t expiry,void *context){(void)c;(void)q;(void)expiry;struct fixture *f=context;f->adoptions++;if(f->shared_adoptions)atomic_fetch_add(f->shared_adoptions,1);return 0;}

/* TEST ONLY: actual Node driver/guarded relay/compiled principal; synthetic guardian.
 * Real clone3/pidfd supervision and guarded control startup are composed. */
struct shared {uint8_t hash[32],policy[32];_Atomic unsigned entered[3],initialized,stage,completed,guarded,node_completed,control_denied,adoptions,relay_stage;pid_t node_pid,server_pid;ssize_t observed;uint8_t observed_packet[1336];};
struct group_fixture {struct imortal_receiver_role_group group;struct shared *shared;int peers[5],guardian[2];uint8_t wire[2416],packet[1336];unsigned stops;const char *helper,*node_helper,*driver;int node_socket[2],node_report[2];pid_t creator;};
static struct shared *observed_shared;
ssize_t __real_recvmsg(int,struct msghdr *,int);
ssize_t __wrap_recvmsg(int fd,struct msghdr *m,int flags){ssize_t n=__real_recvmsg(fd,m,flags);if(fd==7&&observed_shared&&n==1336){observed_shared->observed=n;memcpy(observed_shared->observed_packet,m->msg_iov[0].iov_base,1336);}return n;}
static int relay_peer(struct imortal_receiver_result_channel c,struct imortal_receiver_result_claim q,void *p){(void)c;(void)q;(void)p;return 1;}
static int node_role(void *p){struct group_fixture *f=p;atomic_store(&f->shared->entered[0],1);atomic_store(&f->shared->relay_stage,1);
 pid_t owner=getpid(),child=fork();assert(child>=0);
 if(!child){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);
 assert(dup2(f->node_socket[1],3)==3&&dup2(f->node_report[1],4)==4);
 for(int fd=5;fd<256;fd++)close(fd);
 char mode[16],read_helper[4096],read_driver[4096];assert(snprintf(mode,sizeof(mode),"%u",scenario)>0);
 assert(snprintf(read_helper,sizeof(read_helper),"--allow-fs-read=%s",f->node_helper)>0&&snprintf(read_driver,sizeof(read_driver),"--allow-fs-read=%s",f->driver)>0);
 char *const args[]={"/usr/bin/node","--permission",read_helper,read_driver,"--disallow-code-generation-from-strings","--disable-proto=throw","--no-addons","--no-global-search-paths","--disable-sigusr1","--zero-fill-buffers",(char *)f->node_helper,(char *)f->driver,mode,NULL};char *const env[]={NULL};execve(args[0],args,env);_exit(125);}
 f->shared->node_pid=child;atomic_store(&f->shared->relay_stage,2);
 assert(f->peers[1]>=32&&f->node_socket[0]>=64&&f->node_report[0]>=64);
 assert(dup2(f->peers[1],3)==3);assert(dup2(f->node_socket[0],4)==4);assert(dup2(f->node_report[0],5)==5);
 for(unsigned i=0;i<5;i++)close(f->peers[i]);
 for(unsigned i=0;i<2;i++){close(f->node_socket[i]);close(f->node_report[i]);}close(7);close(9);
 for(int fd=3;fd<=6;fd++)assert(!fcntl(fd,F_SETFD,FD_CLOEXEC));
 struct stat control,node;assert(!fstat(3,&control)&&!fstat(4,&node));
 struct imortal_receiver_result_channel server={.version=1,.creator_pid=f->creator,.actor_pid=f->shared->server_pid,.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=control.st_dev,.inode=control.st_ino};memset(server.binding,13,32);
 struct imortal_receiver_result_channel np=server;np.actor_pid=child;np.device=node.st_dev;np.inode=node.st_ino;
 struct imortal_control_bootstrap config;assert(imortal_control_bootstrap_decode(f->wire,2416,&config));
 for(unsigned i=0;i<14000&&!atomic_load(&f->shared->initialized);i++)usleep(1000);
 assert(atomic_load(&f->shared->initialized));
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=7);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);close(null);
 atomic_store(&f->shared->relay_stage,3);
 struct imortal_receiver_node_relay_ports ports={clock_port,relay_peer,relay_peer,NULL};assert(!imortal_runtime_guard_init());atomic_store(&f->shared->relay_stage,4);assert(imortal_receiver_node_relay_begin(&server,&np,&config.claim,&ports));atomic_store(&f->shared->relay_stage,5);assert(send(4,"R",1,MSG_NOSIGNAL)==1);
 int status=0;char done=0;for(unsigned i=0;i<8190;i++){if(status>=0)status=imortal_receiver_node_relay_step();if(status==-1){assert(imortal_receiver_node_relay_close());close(3);close(4);status=-2;}if(recv(5,&done,1,MSG_DONTWAIT)==1)break;usleep(1000);}
 atomic_store(&f->shared->relay_stage,6);assert(done=='D');if(status>=0){assert(imortal_receiver_node_relay_close());close(3);close(4);}close(5);close(6);atomic_store(&f->shared->node_completed,1);return 1;
}
static int principal_role(void *p){struct group_fixture *f=p;atomic_store(&f->shared->entered[1],1);
 assert(dup2(f->peers[4],5)==5&&dup2(f->peers[3],6)==6);
 for(unsigned i=0;i<5;i++)close(f->peers[i]);
 for(unsigned i=0;i<2;i++){close(f->node_socket[i]);close(f->node_report[i]);}
 close(3);close(4);close(7);close(9);
 char mode[16]="0";
 char cache[96];assert(snprintf(cache,sizeof(cache),"pycache_prefix=/tmp/imortal-principal-role-%ld",(long)getppid())>0);
 char *const args[]={"/tmp/imortal-auth312-venv/bin/python","-X",cache,(char *)f->helper,mode,NULL};
 execv(args[0],args);return 0;
}
static int control_role(void *p){struct group_fixture *f=p;observed_shared=f->shared;atomic_store(&f->shared->entered[2],1);
 for(unsigned i=0;i<5;i++)close(f->peers[i]);
 for(unsigned i=0;i<2;i++){close(f->node_socket[i]);close(f->node_report[i]);}
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=8);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);close(null);
 
 struct imortal_control_startup state={0};struct fixture fixture={.state=&state,.shared_adoptions=&f->shared->adoptions};
 struct imortal_control_startup_ports ports={.configuration_current=configuration,.configuration_context=&fixture,.lease={clock_port,message_current,key_current,identity,never_adopt,never_adopt,&fixture},.principal_clock=clock_port,.principal_admission=key_current,.principal_current=mapping,.principal_context=&fixture,.publisher_current=publisher,.publisher_context=&fixture};fixture.original=&ports;
 atomic_store(&f->shared->stage,1);
 int begun=imortal_control_startup_begin(&state,f->shared->hash,f->shared->policy,&ports);atomic_store(&f->shared->stage,begun?2:3);assert(begun);
 int status=0;while(!status){status=imortal_control_startup_step(&state);if(!status)usleep(12000);}
 atomic_store(&f->shared->guarded,imortal_runtime_guard_owner()==0);
 atomic_store(&f->shared->stage,status==1?4:5);
 assert(status==1&&f->shared->observed==1336);struct imortal_receiver_principal resolved;
 assert(imortal_receiver_principal_verify(&state.configuration.claim,&state.configuration.principal,f->shared->observed_packet+40,1296,clock_port,key_current,mapping,&fixture,&resolved));atomic_store(&f->shared->initialized,1);
 int operation=0;for(unsigned i=0;i<8100&&!operation;i++){operation=imortal_receiver_principal_control_step();if(!operation)usleep(1000);}
 assert(operation==-1&&!fixture.adoptions);assert(imortal_receiver_principal_control_close());close(4);atomic_store(&f->shared->control_denied,1);
 for(;;)usleep(1000);
 return 0;
}

static int guardian_current(const uint8_t b[32],void *p){(void)p;return b[0]==7;}
static int guardian_contains(const uint8_t b[32],const struct imortal_provider_child c[3],void *p){(void)p;return b[0]==7&&c[0].pid>0&&c[1].pid>0&&c[2].pid>0;}
static int guardian_stop(const uint8_t b[32],void *p){struct group_fixture *f=p;assert(b[0]==7&&++f->stops==1);return 1;}
static int guardian_empty(const uint8_t b[32],void *p){(void)p;return b[0]==7;}
static int prepare_group(unsigned phase,const struct imortal_provider_child c[3],void *p){struct group_fixture *f=p;if(phase==2){f->shared->server_pid=c[2].pid;close(4);close(f->peers[1]);for(unsigned i=0;i<2;i++){close(f->node_socket[i]);close(f->node_report[i]);}return 1;}
 put(f->wire+400+96+12,(uint64_t)c[0].pid,4);
 put(f->wire+400+4*96+12,(uint64_t)c[1].pid,4);
 assert(pwrite(9,f->wire,2416,0)==2416);assert(!fcntl(9,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE));assert(SHA256(f->wire,2416,f->shared->hash));memcpy(f->shared->policy,f->wire+16,32);
 uint8_t request[360];memcpy(request,"IMBQ0001",8);memcpy(request+8,f->wire+48,352);
 assert(send(7,request,360,MSG_NOSIGNAL)==360);uint8_t malformed[520]={0};assert(send(f->peers[0],malformed,520,MSG_NOSIGNAL)==520);
 return 1;
}
int main(int argc,char **argv){assert(argc==6);scenario=(unsigned)atoi(argv[2]);assert(scenario<4);assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);assert(!prctl(PR_SET_CHILD_SUBREAPER,1));struct group_fixture f={.helper=argv[3],.node_helper=argv[4],.driver=argv[5],.creator=getpid()};
 FILE *file=fopen(argv[1],"rb");assert(file&&fread(f.wire,1,2416,file)==2416&&!fclose(file));
 f.shared=mmap(NULL,sizeof(*f.shared),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(f.shared!=MAP_FAILED);
 for(unsigned i=0;i<3;i++)atomic_init(&f.shared->entered[i],0);
 atomic_init(&f.shared->initialized,0);
 for(int fd=3;fd<=7;fd++){int pair[2];assert(!socketpair(AF_UNIX,fd==5?SOCK_STREAM:SOCK_SEQPACKET,0,pair)&&pair[0]==fd);int yes=1;if(fd!=5)assert(!setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));f.peers[fd-3]=fcntl(pair[1],F_DUPFD_CLOEXEC,32);assert(f.peers[fd-3]>=32);close(pair[1]);struct stat st;assert(!fstat(fd,&st));uint8_t *w=f.wire+400+(fd-3)*96;put(w+8,getpid(),4);put(w+12,getpid(),4);put(w+16,getuid(),4);put(w+20,getuid(),4);put(w+24,getgid(),4);put(w+28,getgid(),4);put(w+32,st.st_dev,8);put(w+40,st.st_ino,8);}
 int credential_pass=1;assert(!setsockopt(f.peers[4],SOL_SOCKET,SO_PASSCRED,&credential_pass,sizeof(credential_pass)));
 assert(!setsockopt(f.peers[1],SOL_SOCKET,SO_PASSCRED,&credential_pass,sizeof(credential_pass)));
 int input=memfd_create("supervised-public-config",MFD_ALLOW_SEALING);assert(input==8&&dup2(input,9)==9);close(input);
 struct imortal_control_bootstrap decoded;assert(imortal_control_bootstrap_decode(f.wire,2416,&decoded));struct imortal_receiver_principal ids={0};strcpy(ids.account,"account");strcpy(ids.agent,"agent");strcpy(ids.device,"device");strcpy(ids.session,"session");uint8_t projection[1296]={0};assert(imortal_receiver_control_encode(3,1,1015000,&decoded.claim,&ids,projection));assert(imortal_receiver_projection_packet(&decoded.claim,projection,1296,f.packet));
 int pair[2];for(unsigned kind=0;kind<2;kind++){assert(!socketpair(AF_UNIX,kind?SOCK_SEQPACKET:SOCK_STREAM,0,pair));int *target=kind?f.node_report:f.node_socket;for(unsigned i=0;i<2;i++){target[i]=fcntl(pair[i],F_DUPFD_CLOEXEC,64);assert(target[i]>=64);close(pair[i]);}if(!kind){int yes=1;assert(!setsockopt(target[0],SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));}}
 assert(!pipe2(f.guardian,O_CLOEXEC));struct imortal_receiver_group_guardian guardian={.fd_count=2,.supervisor_only_fds={f.guardian[0],f.guardian[1]},.current=guardian_current,.contains=guardian_contains,.stop=guardian_stop,.empty=guardian_empty,.context=&f};memset(guardian.binding,7,32);int (*entries[3])(void *)={node_role,principal_role,control_role};
 int retired=imortal_receiver_role_group_run(&f.group,15000,entries,prepare_group,&f,&guardian);
 for(unsigned i=0;i<200&&!retired;i++){usleep(1000);retired=imortal_receiver_role_group_observe(&f.group);}
 assert(retired);assert(f.stops==1&&f.group.retired);
 assert(!atomic_load(&f.shared->adoptions));
 if(!atomic_load(&f.shared->initialized)||!atomic_load(&f.shared->node_completed))fprintf(stderr,"case=%u control_stage=%u relay_stage=%u initialized=%u\n",scenario,atomic_load(&f.shared->stage),atomic_load(&f.shared->relay_stage),atomic_load(&f.shared->initialized));
 assert(atomic_load(&f.shared->initialized)&&atomic_load(&f.shared->node_completed));if(scenario==0)assert(atomic_load(&f.shared->control_denied));
 char report[4];assert(recv(6,report,sizeof(report),MSG_DONTWAIT)==1&&report[0]=='S');
 pid_t node=f.shared->node_pid;assert(node>0);int child_status=0;pid_t reaped=0;for(unsigned i=0;i<1000&&!reaped;i++){pid_t got=waitpid(node,&child_status,WNOHANG);if(got==node)reaped=got;else{assert(!got);usleep(1000);}}assert(reaped==node);

 for(unsigned i=0;i<3;i++)assert(f.group.children.retirement[i].reaped);
 assert(!imortal_receiver_role_group_run(&f.group,15000,entries,prepare_group,&f,&guardian)&&f.stops==1);return 0;}
