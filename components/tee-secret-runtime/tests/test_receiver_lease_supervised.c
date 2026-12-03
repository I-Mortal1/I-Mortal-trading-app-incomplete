#define _GNU_SOURCE
#define main original_result_fixture_main
#include "test_receiver_result.c"
#undef main
#include "../receiver_export.h"
#include "../receiver_lease.h"
#include <sys/random.h>
#include "../provider_supervisor.h"
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <signal.h>
#include <fcntl.h>
#include <stddef.h>
#include <unistd.h>
#include <errno.h>
static unsigned scenario,send_calls,after_send;
ssize_t __real_recvmsg(int,struct msghdr *,int);
ssize_t __wrap_recvmsg(int fd,struct msghdr *message,int flags){size_t old=message->msg_iov[0].iov_len;if(scenario==37&&fd==6&&old>11)message->msg_iov[0].iov_len=11;ssize_t n=__real_recvmsg(fd,message,flags);message->msg_iov[0].iov_len=old;return n;}
int __real_clock_nanosleep(clockid_t,int,const struct timespec *,struct timespec *);
int __wrap_clock_nanosleep(clockid_t clock,int flags,const struct timespec *delay,struct timespec *remaining){if(scenario==39)return EINTR;return __real_clock_nanosleep(clock,flags,delay,remaining);}

struct export_context {unsigned consumed,committed,revoked;uint64_t now;struct imortal_registry_receipt ack;struct imortal_receiver_result_claim expected,*caller;struct imortal_registry_profile *caller_root;};
ssize_t __real_send(int,const void *,size_t,int);
ssize_t __wrap_send(int fd,const void *data,size_t size,int flags){
 if(scenario==36&&fd==6&&size>13)size=13;
 if(fd==3){send_calls++;if(scenario==1&&send_calls==1){errno=EAGAIN;return -1;}if(scenario==2){if(send_calls==2)monotonic_fault=3;errno=EAGAIN;return -1;}if(scenario==3){errno=EPIPE;return -1;}if(scenario==4)return 100;if(scenario==5)return 0;}
 ssize_t n=__real_send(fd,data,size,flags);if(fd==3&&scenario==46&&n==(ssize_t)size)after_send=1;return n;
}
static int eclock(uint64_t *now,void *opaque){struct export_context *c=opaque;*now=c->now;return 1;}
static int eidentity(struct imortal_receiver_peers peers,struct imortal_receiver_message m,void *opaque){struct export_context *c=opaque;(void)peers;if(scenario==42)for(;;)usleep(10000);return scenario!=11&&!c->revoked&&!(scenario==46&&after_send)&&!memcmp(&m,&c->expected.message,sizeof(m));}
static int eparent(struct imortal_receiver_result_claim claim,void *opaque){struct export_context *c=opaque;return scenario!=12&&!memcmp(&claim,&c->expected,sizeof(claim));}
static int ecurrent(struct imortal_provider_authority a,struct imortal_receiver_message m,void *opaque){(void)a;(void)m;(void)opaque;return scenario!=13;}
static int eadmitted(struct imortal_registry_profile root,void *opaque){struct export_context *c=opaque;(void)root;return scenario!=14&&!(scenario==45&&c->committed);}
static int econsume(struct imortal_receiver_message m,uint64_t expiry,void *opaque){struct export_context *c=opaque;(void)m;assert(expiry==1010);if(scenario==41)for(;;)usleep(10000);if(c->consumed||scenario==9)return 0;c->consumed=1;return 1;}
static int ecommit(struct imortal_receiver_result_claim claim,struct imortal_registry_challenge challenge,const uint8_t bundle[264],struct imortal_registry_receipt *ack,void *opaque){
 struct export_context *c=opaque;assert(c->consumed&&!c->committed&&!memcmp(&claim,&c->expected,sizeof(claim))&&!memcmp(bundle,"IMMR0001",8));assert(!memcmp(challenge.request_digest,c->ack.request_digest,32));
 if(scenario==40)for(;;)usleep(10000);
 if(scenario==6)return 0;
 c->committed=1;*ack=c->ack;
 if(scenario==7)ack->signature[0]^=1;
 if(scenario==8)ack->request_digest[0]^=1;
 if(scenario==15)c->revoked=1;
 if(scenario==16)c->now=1010;
 if(scenario==17)c->now=1000;
 if(scenario==29){c->caller->message.account[0]^=1;c->caller_root->key_version[0]='x';}
 if(scenario==31)monotonic_fault=3;
 if(scenario==33)assert(open("/dev/null",O_RDONLY)==7);
 if(scenario==34)close(3);
 if(scenario==35)return 0; /* Simulated lost response AFTER durable commit. */
 return 1;
}
static pid_t peer(int target,unsigned role){
 int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);assert(listener==target);struct sockaddr_un address={.sun_family=AF_UNIX};int n=snprintf(address.sun_path+1,sizeof(address.sun_path)-1,"imortal-export-%ld-%u",(long)getpid(),role);assert(n>0);socklen_t length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+(size_t)n);assert(!bind(listener,(struct sockaddr *)&address,length)&&!listen(listener,1));
 pid_t owner=getpid(),child=fork();assert(child>=0);if(!child){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);for(int fd=3;fd<64;fd++)close(fd);int client=socket(AF_UNIX,SOCK_STREAM,0);assert(client==3&&!connect(client,(struct sockaddr *)&address,length));if(role==2){uint8_t fixture[264],challenge[664];size_t at=0;while(at<264){ssize_t n=read(client,fixture+at,264-at);if(n<=0)_exit(0);at+=(size_t)n;}if(write(client,"A",1)!=1)_exit(0);at=0;while(at<664){ssize_t n=read(client,challenge+at,664-at);if(n<=0)_exit(0);at+=(size_t)n;}assert(!memcmp(challenge,"IMMC0001",8));size_t length=scenario==22?263:264;at=0;while(at<length){ssize_t n=write(client,fixture+at,length-at);if(n<=0)_exit(0);at+=(size_t)n;}if(scenario==22)_exit(0);}
 char byte;ssize_t count=read(client,&byte,1);(void)count;_exit(0);}
 int accepted=accept4(listener,NULL,NULL,0);assert(accepted==target+1);close(listener);assert(dup2(accepted,target)==target);close(accepted);return child;
}
struct supervised_inputs {pid_t owner;struct stat st;struct imortal_receiver_peers profile;struct imortal_receiver_result_claim claim;struct imortal_provider_authority authorities[2];struct imortal_registry_profile root;struct imortal_registry_receipt ack;uint8_t bundle[264];};
static int supervised_entry(void *opaque){
 if(scenario==43)return 1; /* Clean exit with NO result is deliberately not authority. */
 struct supervised_inputs *input=opaque;
 pid_t owner=input->owner;struct stat st=input->st;struct imortal_receiver_peers profile=input->profile;struct imortal_receiver_result_claim claim=input->claim;struct imortal_provider_authority a[2]={input->authorities[0],input->authorities[1]};struct imortal_registry_profile root=input->root;struct imortal_registry_receipt ack=input->ack;uint8_t bundle[264];memcpy(bundle,input->bundle,264);int yes=1;
close(4);assert(open("/dev/null",O_RDWR)==4);
  struct imortal_receiver_result_channel destination={.version=1,.creator_pid=owner,.actor_pid=getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=st.st_dev,.inode=st.st_ino};memset(destination.binding,13,32);
  struct export_context context={.now=1001,.ack=ack,.expected=claim,.caller=&claim,.caller_root=&root};
  struct imortal_receiver_export_ports ports={eclock,ecurrent,econsume,eidentity,eparent,eadmitted,ecommit,&context};
  if(scenario==10)context.consumed=1;
  if(scenario==18)destination.creator_pid++;
  if(scenario==19)destination.actor_pid=owner;
  if(scenario==20)destination.inode++;
  if(scenario==21)destination.binding[0]^=1;
  if(scenario==23)bundle[104]^=1;
  if(scenario==24){memcpy(root.public_key_der,a[0].public_key_der,a[0].public_key_length);root.public_key_length=a[0].public_key_length;}
  if(scenario==25)ports.commit=NULL;
  if(scenario==26)ports.clock=NULL;
  if(scenario==32)root.key_version[0]='x';
  struct imortal_receiver_export_factory factory={0};
  struct imortal_receiver_export *output=&factory.output;
  if(scenario==28)factory.used=1;
  if(scenario==27)assert(!imortal_runtime_guard_init());
  if(scenario==38){yes=0;assert(!setsockopt(6,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));}
  int result=imortal_receiver_export_factory_run(&factory,&destination,&profile,&claim,a,&root,&ports);
  assert(result==(scenario==0||scenario==1||scenario==29||scenario==30||scenario==36||scenario==37));
  if(scenario==14)assert(!context.consumed&&!context.committed);
  if(scenario==2)assert(send_calls==2);
  if(scenario==1)assert(send_calls==2);
  if(scenario==35)assert(context.committed&&output->commit_attempted&&!output->committed&&!output->sent);
  if(scenario==16||scenario==17)assert(context.consumed&&context.committed&&output->commit_attempted&&output->committed&&!output->sent);
  if(scenario==15||scenario==31||scenario==33||scenario==34)assert(context.consumed&&context.committed&&output->commit_attempted&&!output->committed&&!output->sent);
  if(scenario==45)assert(context.consumed&&context.committed&&output->committed&&!output->sent);
  if(scenario==46)assert(context.consumed&&context.committed&&output->sent);
  struct imortal_receiver_export_factory saved=factory;assert(!imortal_receiver_export_factory_run(&factory,&destination,&profile,&claim,a,&root,&ports)&&!memcmp(&saved,&factory,sizeof(factory)));
  return 1;
}
static int supervised_prepare(void *opaque){(void)opaque;close(3);return scenario!=44;}
ssize_t __real_getrandom(void *,size_t,unsigned);
ssize_t __wrap_getrandom(void *out,size_t size,unsigned flags){return __real_getrandom(out,size,flags);}
void *__real_imortal_guarded_alloc(size_t);
void *__wrap_imortal_guarded_alloc(size_t size){return __real_imortal_guarded_alloc(size);}
static int fixture_adoption_current(struct imortal_receiver_result_claim claim,struct imortal_registry_challenge challenge,uint64_t expiry,void *opaque){struct ports *p=opaque;assert(claim.message.account[0]==3&&expiry==1010&&challenge.action==1&&!memcmp(challenge.request_digest,p->wire+408,32)&&!memcmp(challenge.nonce,claim.parent_nonce,32));return p->used&&p->now<expiry;}
int main(int argc,char **argv){
 assert(argc==2);scenario=(unsigned)atoi(argv[1]);mode=0;
 int pair[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)&&pair[0]==3&&pair[1]==4);int yes=1;assert(!setsockopt(4,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
 pid_t peers[2]={peer(5,1),peer(6,2)};int null=open("/dev/null",O_RDWR);assert(null==7);for(int i=0;i<3;i++)assert(dup2(null,i)==i);close(null);
 struct imortal_receiver_peers profile={.version=1};memset(profile.workload,1,32);memset(profile.policy,2,32);
 for(unsigned i=0;i<2;i++){profile.peers[i].role=i+1;profile.peers[i].creator_pid=peers[i];profile.peers[i].creator_uid=getuid();profile.peers[i].creator_gid=getgid();memset(profile.peers[i].role_binding,8+i,32);}
 uint8_t digest[32];assert(imortal_receiver_peers_check(&profile,digest));
 struct imortal_receiver_result_claim claim={.started_at=1000,.message={.started_at=1000}};memset(claim.parent_nonce,12,32);memset(claim.channel_binding,13,32);struct imortal_receiver_message *m=&claim.message;
 memset(m->workload,1,32);memcpy(m->peer_digest,digest,32);memset(m->account,3,32);memset(m->session,4,32);memset(m->frame_sha256,5,32);memset(m->nonce,6,32);memset(m->request_id,7,16);memset(m->role_bindings[0],8,32);memset(m->role_bindings[1],9,32);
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

 uint8_t fixture[264];memcpy(fixture,bundle,264);if(scenario==23)fixture[104]^=1;
 size_t preload=0;while(preload<264){ssize_t n=write(6,fixture+preload,264-preload);assert(n>0);preload+=(size_t)n;}char ready;assert(read(6,&ready,1)==1&&ready=='A');assert(!setsockopt(6,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
 struct stat st;assert(!fstat(3,&st));pid_t owner=getpid();
 struct supervised_inputs input={.owner=owner,.st=st,.profile=profile,.claim=claim,.authorities={a[0],a[1]},.root=root,.ack=ack};memcpy(input.bundle,bundle,264);
 assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);struct imortal_provider_supervision supervision={0};
 int completed=imortal_provider_supervise(&supervision,(scenario==40||scenario==41||scenario==42)?250:3000,supervised_entry,supervised_prepare,&input);
 assert(completed==!(scenario==40||scenario==41||scenario==42||scenario==44));
 pid_t child=supervision.child.pid;
 if(child>0&&!supervision.retirement.reaped){struct pollfd ready={.fd=supervision.child.pidfd,.events=POLLIN};assert(poll(&ready,1,3000)==1);assert(waitpid(child,NULL,0)==child);close(supervision.child.pidfd);close(supervision.child.bootstrap);}

 for(unsigned i=0;i<2;i++){kill(peers[i],SIGKILL);int ignored;assert(waitpid(peers[i],&ignored,0)==peers[i]);}
 assert(dup3(4,3,O_CLOEXEC)==3);close(4);assert(open("/dev/null",O_RDWR)==4);struct stat receiver;assert(!fstat(3,&receiver));
 struct imortal_receiver_result_channel destination={.version=1,.creator_pid=owner,.actor_pid=child,.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=receiver.st_dev,.inode=receiver.st_ino};memset(destination.binding,13,32);
 if(scenario==46)mode=25; /* Independent current-trust fixture also revoked. */
 struct ports p={.now=1001,.original=&claim,.root=&root,.wire=wire};struct imortal_receiver_lease_handle received={0};assert(!imortal_runtime_guard_init());
 struct imortal_receiver_lease_ports ports={clock_port,current_port,admitted_port,identity_port,adopt_port,fixture_adoption_current,&p};
 assert(imortal_receiver_lease_start(&received,&destination,&claim,a,&root,&ports));
 int expected=scenario==0||scenario==1||scenario==29||scenario==30||scenario==36||scenario==37;
 assert(imortal_receiver_lease_step(&received)==(expected?1:-1));uint64_t expiry=0;
 assert(imortal_receiver_lease_check(&received,&claim,&expiry)==expected&&p.used==expected);assert(expiry==(expected?1010:0));
 assert(imortal_receiver_lease_release(&received));assert(!imortal_receiver_lease_check(&received,&claim,&expiry)&&expiry==0);assert(imortal_receiver_lease_destroy(&received));

 return 0;
}
