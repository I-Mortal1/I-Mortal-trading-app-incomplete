#define _GNU_SOURCE
#include "receiver_bundle.h"
#include "runtime_guard.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <poll.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
/* All signing keys below are ephemeral in-memory fixtures, never distributed. */
static void be(unsigned char *p,uint64_t n,unsigned count){for(unsigned i=0;i<count;i++)p[count-i-1]=(unsigned char)(n>>(8*i));}
static void sign_fixture(EVP_PKEY *key,struct imortal_provider_authority a,struct imortal_provider_request q,struct imortal_provider_receipt *r){
    /* Independent fixed-offset encoding, including the domain's terminating NUL. */
    static const unsigned char domain[]="I-MORTAL:PROVIDER-ADMISSION:V1";
    unsigned char data[sizeof(domain)+200],der[80];memcpy(data,domain,sizeof(domain));unsigned char *p=data+sizeof(domain);
    be(p,q.role,4);be(p+4,a.version,8);memcpy(p+12,a.fingerprint,32);memcpy(p+44,q.workload,32);memcpy(p+76,q.role_binding,32);memcpy(p+108,q.channel_digest,32);memcpy(p+140,q.nonce,32);be(p+172,q.started_at,8);be(p+180,r->issued_at,8);be(p+188,r->expires_at,8);be(p+196,r->approved,4);
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();size_t length=sizeof(der);assert(ctx&&EVP_DigestSignInit(ctx,NULL,EVP_sha256(),NULL,key)==1&&EVP_DigestSign(ctx,der,&length,data,sizeof(data))==1);EVP_MD_CTX_free(ctx);
    const unsigned char *position=der;ECDSA_SIG *signature=d2i_ECDSA_SIG(NULL,&position,(long)length);assert(signature);const BIGNUM *x,*y;ECDSA_SIG_get0(signature,&x,&y);BIGNUM *order=NULL,*half=NULL,*low=BN_dup(y);assert(BN_hex2bn(&order,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));half=BN_dup(order);assert(low&&half&&BN_rshift1(half,half));if(BN_cmp(low,half)>0)assert(BN_sub(low,order,low));assert(BN_bn2binpad(x,r->signature,32)==32&&BN_bn2binpad(low,r->signature+32,32)==32);BN_free(low);BN_free(half);BN_free(order);ECDSA_SIG_free(signature);
}
static unsigned peer_mode,monotonic_fault,monotonic_calls;
int __real_clock_gettime(clockid_t,struct timespec *);
int __wrap_clock_gettime(clockid_t clock,struct timespec *value){
 int result=__real_clock_gettime(clock,value);
 if(!result&&clock==CLOCK_MONOTONIC&&monotonic_fault){
  monotonic_calls++;
  if(monotonic_fault==3||monotonic_calls>1)value->tv_sec+=monotonic_fault==2?-16:16;
 }
 return result;
}
static pid_t connect_peer(int target,unsigned role){
 int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);assert(listener==target);
 struct sockaddr_un address={.sun_family=AF_UNIX};
 int count=snprintf(address.sun_path+1,sizeof(address.sun_path)-1,"imortal-public-peer-%ld-%u",(long)getpid(),role);assert(count>0);
 socklen_t length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+(size_t)count);
 assert(!bind(listener,(struct sockaddr *)&address,length)&&!listen(listener,1));
 pid_t parent=getpid(),child=fork();assert(child>=0);
 if(!child){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent);
  for(int fd=3;fd<64;fd++)close(fd);
  int client=socket(AF_UNIX,SOCK_STREAM,0);assert(client==3);
  assert(!connect(client,(struct sockaddr *)&address,length));
  if((peer_mode==36&&role==1)||(peer_mode==37&&role==2))assert(write(client,"Q",1)==1);
  if(peer_mode==39&&role==1){
   int public_fd=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(public_fd==4);
   char value='Q';struct iovec data={.iov_base=&value,.iov_len=1};char control[CMSG_SPACE(sizeof(int))]={0};
   struct msghdr message={.msg_iov=&data,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};
   struct cmsghdr *item=CMSG_FIRSTHDR(&message);item->cmsg_level=SOL_SOCKET;item->cmsg_type=SCM_RIGHTS;item->cmsg_len=CMSG_LEN(sizeof(int));memcpy(CMSG_DATA(item),&public_fd,sizeof(public_fd));assert(sendmsg(client,&message,0)==1);close(public_fd);
  }
  char byte;ssize_t got=read(client,&byte,1);(void)got;_exit(0);
 }
 int accepted=accept4(listener,NULL,NULL,0);assert(accepted==target+1);
 close(listener);assert(dup2(accepted,target)==target);close(accepted);
 if((peer_mode==36&&role==1)||(peer_mode==37&&role==2)||(peer_mode==39&&role==1)){
  struct pollfd ready={.fd=target,.events=POLLIN};assert(poll(&ready,1,3000)==1&&(ready.revents&POLLIN));
 }
 return child;
}

struct state {unsigned mode,current_calls,clock_calls,identities;int used;uint64_t now;struct imortal_receiver_message *original;};
static int clock_port(uint64_t *now,void *opaque){
 struct state *s=opaque;s->clock_calls++;*now=s->now;
 if(s->mode==25&&s->clock_calls>1)*now=1000;
 if(s->mode==35&&s->clock_calls==1)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)>=7);
 return 1;
}
static int identity_port(struct imortal_receiver_peers peers,struct imortal_receiver_message m,void *opaque){
 struct state *s=opaque;s->identities++;assert(peers.version==1);
 if(s->mode==42||(s->mode==44&&s->clock_calls>=8))monotonic_fault=3;
 if(s->mode==24)s->original->account[0]^=1;
 if(s->mode==34&&s->identities==1)assert(!shutdown(5,SHUT_RDWR));
 for(unsigned i=0;i<32;i++)if(m.account[i]!=3||m.session[i]!=4||m.frame_sha256[i]!=5)return 0;
 for(unsigned i=0;i<16;i++)if(m.request_id[i]!=7)return 0;
 return 1;
}
static int current_port(struct imortal_provider_authority a,struct imortal_receiver_message m,void *opaque){
 struct state *s=opaque;(void)a;(void)m;s->current_calls++;
 if(s->mode==23&&s->current_calls==1)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)>=7);
 if(s->mode==33&&s->current_calls==1)assert(!shutdown(5,SHUT_RDWR));
 return !((s->mode==13&&s->current_calls==1)||(s->mode==14&&s->current_calls==4)||(s->mode==15&&s->current_calls==6));
}
static int consume_port(struct imortal_receiver_message m,uint64_t expires,void *opaque){
 struct state *s=opaque;(void)m;assert(expires==1010);
 if(s->used||s->mode==16)return 0;
 s->used=1;
 if(s->mode==31)s->now=1010;
 if(s->mode==43)monotonic_fault=3;
 if(s->mode==32)assert(!shutdown(5,SHUT_RDWR));
 return 1;
}
static void encode(const struct imortal_receiver_message *m,const struct imortal_provider_receipt r[2],uint8_t bytes[265]){
 memset(bytes,0,265);struct imortal_provider_request requests[2];if(!imortal_receiver_message_requests(m,requests))return;
 memcpy(bytes,"IMMR0001",8);memcpy(bytes+8,requests[0].channel_digest,32);memcpy(bytes+40,requests[1].channel_digest,32);
 for(unsigned i=0;i<2;i++){uint8_t *record=bytes+72+i*96;memcpy(record,"IMPA0001",8);be(record+8,i+1,4);be(record+12,r[i].approved,4);be(record+16,r[i].issued_at,8);be(record+24,r[i].expires_at,8);memcpy(record+32,r[i].signature,64);}
}
int main(int argc,char **argv){
 assert(argc==2&&geteuid()!=0);unsigned mode=(unsigned)atoi(argv[1]);peer_mode=mode;
 struct rlimit limit={0,0};assert(!setrlimit(RLIMIT_CORE,&limit));
 assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==3&&open("/dev/null",O_RDONLY|O_CLOEXEC)==4);
 pid_t children[2]={connect_peer(5,1),connect_peer(6,2)};
 struct imortal_receiver_peers peers={.version=1,.workload={1},.policy={2},.peers={
  {.role=1,.creator_pid=children[0],.creator_uid=getuid(),.creator_gid=getgid(),.role_binding={3}},
  {.role=2,.creator_pid=children[1],.creator_uid=getuid(),.creator_gid=getgid(),.role_binding={4}}}};
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null==7);
 for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);
 close(null);
 struct imortal_receiver_message m={.started_at=1000};memcpy(m.workload,peers.workload,32);memcpy(m.role_bindings[0],peers.peers[0].role_binding,32);memcpy(m.role_bindings[1],peers.peers[1].role_binding,32);
 memset(m.account,3,32);memset(m.session,4,32);memset(m.frame_sha256,5,32);memset(m.nonce,6,32);memset(m.request_id,7,16);
 assert(imortal_receiver_peers_check(&peers,m.peer_digest));
 struct imortal_provider_request requests[2];assert(imortal_receiver_message_requests(&m,requests));
 struct imortal_provider_authority a[2]={{0}};struct imortal_provider_receipt r[2]={{0}};
 for(unsigned i=0;i<2;i++){
  EVP_PKEY *key=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");assert(key);a[i].role=i+1;a[i].version=7;unsigned char *at=a[i].public_key_der;int size=i2d_PUBKEY(key,&at);assert(size>0&&size<=128);a[i].public_key_length=(size_t)size;assert(SHA256(a[i].public_key_der,(size_t)size,a[i].fingerprint));
  r[i].approved=1;r[i].issued_at=1000;r[i].expires_at=1010;sign_fixture(key,a[i],requests[i],&r[i]);EVP_PKEY_free(key);
 }
 struct state context={.mode=mode,.now=mode==26?1010:1001,.original=&m};
 if(mode==1)m.peer_digest[0]^=1;
 if(mode==2)m.workload[0]^=1;
 if(mode==3)m.role_bindings[0][0]^=1;
 if(mode==4)m.account[0]^=1;
 if(mode==5)m.session[0]^=1;
 if(mode==6)m.frame_sha256[0]^=1;
 if(mode==7)m.request_id[0]^=1;
 if(mode==8)m.nonce[0]^=1;
 if(mode==9)peers.peers[0].creator_pid+=500;
 if(mode==10)peers.peers[0].creator_uid++;
 if(mode==11)a[0].fingerprint[0]^=1;
 if(mode==12)r[0].signature[0]^=1;
 if(mode==28)m.started_at=UINT64_MAX;
 if(mode==30)peers.policy[0]^=1;
 uint8_t packet[265];size_t packet_size=264;encode(&m,r,packet);
 if(mode==45)packet[0]^=1;
 if(mode==46)packet[83]=2;
 if(mode==47)packet[179]=1;
 if(mode==48)packet[88]=255;
 if(mode==49)packet_size=263;
 if(mode==50)packet_size=265;
 if(mode==51)packet[8]^=1;
 if(mode==52)packet[40]^=1;
 if(mode==53)memcpy(packet,"IMPA0001",8);
 if(mode==54)packet[168]^=1;
 if(mode==55)packet[87]=0;
 if(mode==56)be(packet+96,1016,8);
 if(mode==57)be(packet+88,999,8);
 if(mode==61){memset(packet+104,17,64);memset(packet+200,18,64);}
 struct imortal_provider_receipt decoded[2];memset(decoded,255,sizeof(decoded));
 int parsed=imortal_receiver_bundle_decode(mode==59?NULL:&m,mode==58?NULL:packet,packet_size,decoded);
 if(!parsed){uint8_t zero[sizeof(decoded)]={0};assert(!memcmp(decoded,zero,sizeof(decoded)));}
 if(mode==61)assert(parsed); /* Parsing is deliberately NOT signature approval. */
 assert(!imortal_receiver_bundle_decode(&m,packet,packet_size,NULL));
 pid_t owner=getpid(),worker=fork();assert(worker>=0);
 if(!worker){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);
  struct imortal_receiver_bundle_attempt state={0};
  if(mode==21){assert(!imortal_receiver_bundle_operation(&state,&peers,mode==60?NULL:a,mode==59?NULL:&m,mode==58?NULL:packet,packet_size,clock_port,current_port,consume_port,identity_port,&context));assert(state.used);state=(struct imortal_receiver_bundle_attempt){0};}
  if(mode==22)assert(!shutdown(5,SHUT_RDWR));
  if(mode==38)assert(!shutdown(5,SHUT_RD));
  assert(!imortal_runtime_guard_init());
  if(mode==40)monotonic_fault=1;
  if(mode==41)monotonic_fault=2;
 if(mode==29)state.used=1;
  int result=imortal_receiver_bundle_operation(&state,mode==27?NULL:&peers,mode==60?NULL:a,mode==59?NULL:&m,mode==58?NULL:packet,packet_size,mode==17?NULL:clock_port,mode==18?NULL:current_port,mode==19?NULL:consume_port,mode==20?NULL:identity_port,&context);
  int accepted=mode==0||mode==21||mode==24;assert(result==accepted&&state.used&&state.verified==(unsigned)accepted);
  if(mode==15||mode==31||mode==32||mode==43||mode==44)assert(context.used);
  if(mode==36||mode==37||mode==39){
   for(int fd=7;fd<32;fd++)assert(fcntl(fd,F_GETFD)<0&&errno==EBADF);
   char queued=0;assert(recv(mode==37?6:5,&queued,1,MSG_DONTWAIT)==1&&queued=='Q');
  }
  struct imortal_receiver_bundle_attempt saved=state;assert(!imortal_receiver_bundle_operation(&state,&peers,mode==60?NULL:a,mode==59?NULL:&m,mode==58?NULL:packet,packet_size,clock_port,current_port,consume_port,identity_port,&context));assert(!memcmp(&saved,&state,sizeof(saved)));
  if(accepted){struct imortal_receiver_bundle_attempt replay={0};context.mode=0;memset(m.account,3,32);assert(!imortal_receiver_bundle_operation(&replay,&peers,mode==60?NULL:a,mode==59?NULL:&m,mode==58?NULL:packet,packet_size,clock_port,current_port,consume_port,identity_port,&context));}
  _exit(0);
 }
 for(int fd=3;fd<=6;fd++)close(fd);
 int status=0;assert(waitpid(worker,&status,0)==worker);int success=WIFEXITED(status)&&!WEXITSTATUS(status);
 for(unsigned i=0;i<2;i++){if(kill(children[i],SIGKILL))assert(errno==ESRCH);assert(waitpid(children[i],NULL,0)==children[i]);}
 return success?0:87;
}
