#define _GNU_SOURCE
#define main original_result_fixture_main
#include "test_receiver_result.c"
#undef main
#include "../receiver_result_ipc_v2.h"
#include "../control_authority_guarded.h"
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
static unsigned v2_case;
static int v2_adopt(struct imortal_receiver_result_claim c,struct imortal_registry_challenge q,uint64_t expires,void *p){int result=adopt_port(c,q,expires,p);if(v2_case==28)close(10);return result;}
static int v2_current(struct imortal_provider_authority a,struct imortal_receiver_message m,void *p){int result=current_port(a,m,p);if(v2_case==29)close(10);return result;}
int main(int argc,char **argv){
 assert(argc==2);unsigned scenario=(unsigned)atoi(argv[1]);mode=0;v2_case=scenario;
 struct imortal_receiver_result_claim claim={.started_at=1000,.message={.started_at=1000}};memset(claim.parent_nonce,12,32);memset(claim.channel_binding,13,32);struct imortal_receiver_message *m=&claim.message;
 memset(m->workload,1,32);memset(m->peer_digest,2,32);memset(m->account,3,32);memset(m->session,4,32);memset(m->frame_sha256,5,32);memset(m->nonce,6,32);memset(m->request_id,7,16);memset(m->role_bindings[0],8,32);memset(m->role_bindings[1],9,32);
 EVP_PKEY *keys[3];struct imortal_provider_authority a[2]={{0}};struct imortal_registry_profile root={0};
 for(unsigned i=0;i<3;i++)keys[i]=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");
 for(unsigned i=0;i<2;i++){assert(keys[i]);a[i].role=i+1;a[i].version=7;uint8_t *at=a[i].public_key_der;int n=i2d_PUBKEY(keys[i],&at);assert(n>0&&n<=128);a[i].public_key_length=(size_t)n;assert(SHA256(a[i].public_key_der,(size_t)n,a[i].fingerprint));}
 assert(keys[2]);uint8_t *at=root.public_key_der;int n=i2d_PUBKEY(keys[2],&at);assert(n>0&&n<=128);root.public_key_length=(size_t)n;strcpy(root.key_version,"projects/fixture/locations/global/keyRings/fixture/cryptoKeys/model-result/cryptoKeyVersions/1");
 if(mode==16){memcpy(root.public_key_der,a[0].public_key_der,a[0].public_key_length);root.public_key_length=a[0].public_key_length;}
 if(mode==17){a[1]=a[0];a[1].role=2;}
 struct imortal_provider_request requests[2];assert(imortal_receiver_message_requests(m,requests));struct imortal_provider_receipt receipts[2]={{0}};
 for(unsigned i=0;i<2;i++){receipts[i].approved=1;receipts[i].issued_at=1000;receipts[i].expires_at=1010;struct imortal_provider_request q=requests[i];
 if(mode==51)memset(q.channel_digest,11,32);
  sign_fixture(keys[mode==17?0:i],a[i],q,&receipts[i]);}
 uint8_t bundle[264];bundle_encode(m,receipts,bundle);
 if(mode==10)bundle[104]^=1;
 struct imortal_registry_challenge challenge;assert(imortal_receiver_result_challenge(&claim,a,bundle,264,&challenge));struct imortal_registry_receipt ack={.action=1,.result=1,.issued_at=1000,.expires_at=mode==18?1001:1010};memcpy(ack.engine_binding,challenge.engine_binding,32);memcpy(ack.nonce,challenge.nonce,32);memcpy(ack.request_digest,challenge.request_digest,32);root_sign(keys[mode==16||mode==52?0:2],&root,&ack);
 uint8_t wire[521]={0};assert(imortal_receiver_result_encode(&claim,a,bundle,264,&ack,wire));
 if(mode==999){assert(fwrite(a[0].fingerprint,1,32,stdout)==32&&fwrite(a[1].fingerprint,1,32,stdout)==32&&fwrite(wire,1,520,stdout)==520);for(unsigned i=0;i<3;i++)EVP_PKEY_free(keys[i]);return 0;}
 for(unsigned i=0;i<3;i++)EVP_PKEY_free(keys[i]);


 int endpoints[5],peers[5];struct imortal_control_descriptor_v2 profile={.version=2};
 profile.services[0]=profile.services[1]=scenario==1?IMORTAL_CONTROL_SEQPACKET:IMORTAL_CONTROL_STREAM;
 for(unsigned i=0;i<5;i++){
  int kind=i<2||i==4||scenario==1?SOCK_SEQPACKET:SOCK_STREAM,pair[2];
  assert(!socketpair(AF_UNIX,kind|SOCK_CLOEXEC|(i==4?SOCK_NONBLOCK:0),0,pair));
  if(kind==SOCK_SEQPACKET){int yes=1;assert(!setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));}
  if(i==4){struct timeval t={1,0};assert(!setsockopt(pair[0],SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));assert(!setsockopt(pair[0],SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));}
  endpoints[i]=fcntl(pair[0],F_DUPFD_CLOEXEC,20);peers[i]=fcntl(pair[1],F_DUPFD_CLOEXEC,20);assert(endpoints[i]>=20&&peers[i]>=20);close(pair[0]);close(pair[1]);
  struct stat st;assert(!fstat(endpoints[i],&st));
  if(i<4){profile.existing[i]=(struct imortal_receiver_result_channel){.version=1,.creator_pid=getpid(),.actor_pid=getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=st.st_dev,.inode=st.st_ino};memset(profile.existing[i].binding,i<2?13:(int)i+13,32);}
  else{profile.authority=(struct imortal_control_authority_channel){.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.device=st.st_dev,.inode=st.st_ino};memset(profile.authority.scope_binding,19,32);}
 }
 volatile unsigned *checkpoint=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(checkpoint!=MAP_FAILED);*checkpoint=0;pid_t owner=getpid();
 pid_t producer=fork();assert(producer>=0);
 if(!producer){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);
  for(unsigned i=0;i<5;i++){close(endpoints[i]);if(i)close(peers[i]);}
  int fd=peers[0];char trigger;if(recv(fd,&trigger,1,0)!=1)_exit(0);
  if(scenario==4)_exit(0);
  if(scenario==9){pid_t other=fork();assert(other>=0);if(other){int status;waitpid(other,&status,0);_exit(0);}}
  if(scenario==10)wire[0]^=1;
  if(scenario==11)wire[456]^=1;
  if(scenario==23)wire[176]^=1;
  if(scenario==6){struct iovec io={wire,520};char control[CMSG_SPACE(sizeof(int))]={0};struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};struct cmsghdr *c=CMSG_FIRSTHDR(&msg);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));memcpy(CMSG_DATA(c),&fd,sizeof(fd));sendmsg(fd,&msg,MSG_NOSIGNAL);}
  else send(fd,wire,scenario==2?519:scenario==3?521:scenario==5?0:520,MSG_NOSIGNAL);
  _exit(0);
 }
 profile.existing[0].actor_pid=producer;
 pid_t verifier=fork();assert(verifier>=0);
 if(!verifier){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);
  const int fixed[]={3,4,5,6,10};for(unsigned i=0;i<5;i++)assert(dup3(endpoints[i],fixed[i],O_CLOEXEC)==fixed[i]);
  for(unsigned i=0;i<5;i++){close(endpoints[i]);close(peers[i]);}
  int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=0);for(int i=0;i<3;i++)assert(dup2(null,i)==i);if(null>2)close(null);*checkpoint=1;
  if(scenario==7)profile.existing[0].creator_pid++;
  if(scenario==8)profile.existing[0].actor_pid=owner;
  if(scenario==12)profile.existing[0].binding[0]^=1;
  if(scenario==13)profile.existing[0].inode++;
  if(scenario==14)profile.version=1;
  if(scenario==15){int zero=0;assert(!setsockopt(3,SOL_SOCKET,SO_PASSCRED,&zero,sizeof(zero)));}
  struct ports p={.now=1001,.original=&claim,.root=&root,.wire=wire};
  if(scenario==16)mode=27;
  if(scenario==17)mode=23;
  if(scenario==18)mode=25;
  if(scenario==19)p.used=1;
  if(scenario==20)mode=28;
  if(scenario==21)mode=55;
  assert(!imortal_runtime_guard_init());assert(imortal_control_authority_guarded_lock_v2());*checkpoint=2;
  struct imortal_receiver_result_ipc legacy={0};assert(!imortal_receiver_result_ipc_begin(&legacy,&profile.existing[0],&claim,a,&root,clock_port,v2_current,admitted_port,identity_port,v2_adopt,&p));
  struct imortal_receiver_result_ipc_v2 state={0};
  int begun=imortal_receiver_result_ipc_v2_begin(&state,&profile,&claim,a,&root,clock_port,v2_current,admitted_port,identity_port,v2_adopt,&p);
  if(scenario==7||scenario==12||scenario==13||scenario==14||scenario==15||scenario==16){assert(!begun);*checkpoint=0xd1;_exit(0);}
  assert(begun);*checkpoint=3;struct imortal_receiver_result_ipc_v2 saved=state,other={0};
  assert(!imortal_receiver_result_ipc_v2_begin(&state,&profile,&claim,a,&root,clock_port,v2_current,admitted_port,identity_port,v2_adopt,&p)&&!memcmp(&saved,&state,sizeof(state)));
  assert(!imortal_receiver_result_ipc_v2_begin(&other,&profile,&claim,a,&root,clock_port,v2_current,admitted_port,identity_port,v2_adopt,&p)&&!other.used);
  assert(imortal_receiver_result_ipc_v2_step(&state)==0);
  if(scenario==22){claim.message.account[0]^=1;root.key_version[0]='x';memset(&profile,0,sizeof(profile));}
  if(scenario==24)close(10);
  if(scenario==25)close(5);
  if(scenario==26)p.now=1010;
  if(scenario==27)mode=25;
  assert(send(3,"G",1,MSG_NOSIGNAL)==1);int result=0;
  for(unsigned i=0;i<1025&&!result;i++){result=imortal_receiver_result_ipc_v2_step(&state);if(!result)usleep(1000);}
  assert(result==((scenario==0||scenario==1||scenario==22)?1:-1));
  assert(state.core.verified==(unsigned)(result==1));
  if(result==1||scenario==20||scenario==21||scenario==28)assert(p.used);else if(scenario!=19)assert(!p.used);
  for(unsigned i=0;i<sizeof(state.core.packet);i++)assert(!state.core.packet[i]);
  saved=state;assert(imortal_receiver_result_ipc_v2_step(&state)==-1&&!memcmp(&saved,&state,sizeof(state)));
  *checkpoint=0xd1;_exit(0);
 }
 for(unsigned i=0;i<5;i++){close(endpoints[i]);close(peers[i]);}
 int status;assert(waitpid(verifier,&status,0)==verifier);kill(producer,SIGKILL);int ignored;assert(waitpid(producer,&ignored,0)==producer);
 if(!WIFEXITED(status)||WEXITSTATUS(status)!=0||*checkpoint!=0xd1){fprintf(stderr,"RESULT_V2_CASE_FAILED scenario=%u checkpoint=%u status=%d\n",scenario,*checkpoint,status);return 1;}
 assert(!munmap((void *)checkpoint,4096));puts("PASS");return 0;
}
