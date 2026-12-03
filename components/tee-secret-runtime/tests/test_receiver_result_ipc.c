#define _GNU_SOURCE
#define main original_result_fixture_main
#include "test_receiver_result.c"
#undef main
#include "../receiver_result_ipc.h"
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
int main(int argc,char **argv){
 assert(argc==2);unsigned scenario=(unsigned)atoi(argv[1]);mode=0;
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

 int pair[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)&&pair[0]==3&&pair[1]==4);
 int yes=1;assert(!setsockopt(3,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
 assert(open("/dev/null",O_RDWR)==5&&open("/dev/null",O_RDWR)==6);
 struct stat st;assert(!fstat(3,&st));pid_t owner=getpid();
 pid_t producer=fork();assert(producer>=0);
 if(!producer){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);close(3);close(5);close(6);char trigger;if(recv(4,&trigger,1,0)!=1)_exit(0);
  if(scenario==4)_exit(0);
  if(scenario==9){pid_t other=fork();if(other>0){int status;waitpid(other,&status,0);_exit(0);}assert(other==0);}
  if(scenario==10)wire[0]^=1;
  if(scenario==11)wire[456]^=1;
  if(scenario==6){struct iovec io={wire,520};char control[CMSG_SPACE(sizeof(int))]={0};struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};struct cmsghdr *c=CMSG_FIRSTHDR(&msg);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));int fd=4;memcpy(CMSG_DATA(c),&fd,sizeof(fd));sendmsg(4,&msg,MSG_NOSIGNAL);}
  else send(4,wire,scenario==2?519:scenario==3?521:scenario==5?0:520,MSG_NOSIGNAL);
  _exit(0);
 }
 pid_t verifier=fork();assert(verifier>=0);
 if(!verifier){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);close(4);assert(open("/dev/null",O_RDWR)==4);
  for(int i=0;i<3;i++)assert(dup2(4,i)==i);
  struct imortal_receiver_result_channel profile={.version=1,.creator_pid=owner,.actor_pid=producer,.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=st.st_dev,.inode=st.st_ino};memset(profile.binding,13,32);
  if(scenario==7)profile.creator_pid++;
  if(scenario==8)profile.actor_pid=owner;
  if(scenario==12)profile.binding[0]^=1;
  if(scenario==13)profile.inode++;
  if(scenario==14)profile.version=2;
  if(scenario==15){yes=0;assert(!setsockopt(3,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));}
  struct ports p={.now=1001,.original=&claim,.root=&root,.wire=wire};
  if(scenario==16)mode=27;
  if(scenario==17)mode=23;
  if(scenario==18)mode=25;
  if(scenario==19)p.used=1;
  if(scenario==20)mode=28;
  if(scenario==21)mode=55;
  assert(!imortal_runtime_guard_init());struct imortal_receiver_result_ipc state={0};
  int begun=imortal_receiver_result_ipc_begin(&state,&profile,&claim,a,&root,clock_port,current_port,admitted_port,identity_port,adopt_port,&p);
  if(scenario==7||scenario==12||scenario==13||scenario==14||scenario==15||scenario==16){assert(!begun);_exit(0);}
  assert(begun);struct imortal_receiver_result_ipc saved=state;
  assert(!imortal_receiver_result_ipc_begin(&state,&profile,&claim,a,&root,clock_port,current_port,admitted_port,identity_port,adopt_port,&p)&&!memcmp(&saved,&state,sizeof(state)));
  assert(imortal_receiver_result_ipc_step(&state)==0);
  for(unsigned i=0;i<sizeof(state.packet);i++)assert(state.packet[i]==0);
  if(scenario==22){claim.message.account[0]^=1;root.key_version[0]='x';}
  assert(send(3,"G",1,MSG_NOSIGNAL)==1);int result=0;
  for(unsigned i=0;i<1025&&!result;i++){result=imortal_receiver_result_ipc_step(&state);if(!result)usleep(1000);}
  assert(result==((scenario==0||scenario==1||scenario==22)?1:-1));
  assert(state.verified==(unsigned)(result==1));
  if(scenario==20||scenario==21)assert(p.used);
  for(unsigned i=0;i<sizeof(state.packet);i++)assert(!state.packet[i]);
  saved=state;assert(imortal_receiver_result_ipc_step(&state)==-1&&!memcmp(&saved,&state,sizeof(state)));
  _exit(0);
 }
 for(int fd=3;fd<=6;fd++)close(fd);
 int status;assert(waitpid(verifier,&status,0)==verifier);kill(producer,SIGKILL);int ignored;assert(waitpid(producer,&ignored,0)==producer);
 return WIFEXITED(status)&&WEXITSTATUS(status)==0?0:87;
}
