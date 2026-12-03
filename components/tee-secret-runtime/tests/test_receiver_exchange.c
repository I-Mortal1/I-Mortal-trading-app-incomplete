#define _GNU_SOURCE
#include "receiver_exchange.h"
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


static unsigned mode,clock_fault,send_calls;
static EVP_PKEY *fixture_keys[2];
static struct imortal_provider_authority fixture_profiles[2];
int __real_clock_gettime(clockid_t,struct timespec *);
int __wrap_clock_gettime(clockid_t clock,struct timespec *value){int result=__real_clock_gettime(clock,value);if(!result&&clock==CLOCK_MONOTONIC&&clock_fault)value->tv_sec+=clock_fault==1?16:-16;return result;}
ssize_t __real_send(int,const void *,size_t,int);
ssize_t __wrap_send(int fd,const void *bytes,size_t length,int flags){
 if(fd==6&&length>1){send_calls++;
 if(mode==3&&send_calls<4){errno=EAGAIN;return -1;}if(mode==4){errno=EIO;return -1;}if(mode==5)return 0;
 if(mode==8){errno=EAGAIN;return -1;}if(mode==1||mode==10){if(length>7)length=7;}if(mode==2)length=1;}
 return __real_send(fd,bytes,length,flags);
}
static uint64_t number(const uint8_t *p,unsigned size){uint64_t v=0;for(unsigned i=0;i<size;i++)v=(v<<8)|p[i];return v;}
static void read_exact(int fd,void *output,size_t length){size_t at=0;while(at<length){ssize_t n=read(fd,(uint8_t *)output+at,length-at);if(n<=0)_exit(0);at+=(size_t)n;}}
static void write_exact(int fd,const void *input,size_t length){size_t at=0;while(at<length){ssize_t n=write(fd,(const uint8_t *)input+at,length-at);if(n<=0)_exit(0);at+=(size_t)n;}}
static void relay(int fd){
 if(mode==9)write_exact(fd,"X",1);
 uint8_t challenge[664];
 if(mode==10){read_exact(fd,challenge,1);write_exact(fd,"X",1);read_exact(fd,challenge+1,663);}else read_exact(fd,challenge,664);
 assert(!memcmp(challenge,"IMMC0001",8));struct imortal_receiver_message m={.started_at=number(challenge+8,8)};
 uint8_t *fields[]={m.workload,m.peer_digest,m.account,m.session,m.frame_sha256,m.nonce};
 for(unsigned i=0;i<6;i++)memcpy(fields[i],challenge+16+32*i,32);
 memcpy(m.request_id,challenge+208,16);memcpy(m.role_bindings[0],challenge+224,32);memcpy(m.role_bindings[1],challenge+256,32);
 struct imortal_provider_request requests[2];assert(imortal_receiver_message_requests(&m,requests));
 for(unsigned i=0;i<2;i++){const uint8_t *record=challenge+288+i*188;assert(!memcmp(record,"IMPAQ001",8)&&number(record+8,4)==i+1&&number(record+12,8)==7&&!memcmp(record+20,fixture_profiles[i].fingerprint,32)&&!memcmp(record+116,requests[i].channel_digest,32));}
 if(mode==12){m.frame_sha256[0]^=1;assert(imortal_receiver_message_requests(&m,requests));}
 uint8_t bundle[265]={0};memcpy(bundle,"IMMR0001",8);memcpy(bundle+8,requests[0].channel_digest,32);memcpy(bundle+40,requests[1].channel_digest,32);
 for(unsigned i=0;i<2;i++){struct imortal_provider_receipt receipt={.approved=1,.issued_at=1000,.expires_at=1010};sign_fixture(fixture_keys[i],fixture_profiles[i],requests[i],&receipt);uint8_t *record=bundle+72+i*96;memcpy(record,"IMPA0001",8);be(record+8,i+1,4);be(record+12,1,4);be(record+16,1000,8);be(record+24,1010,8);memcpy(record+32,receipt.signature,64);}
 if(mode==13)bundle[104]^=1;
 if(mode==14)bundle[168]^=1;
 if(mode==18){close(fd);_exit(0);}if(mode==19){write_exact(fd,bundle,100);close(fd);_exit(0);}
 if(mode==20){bundle[264]='X';write_exact(fd,bundle,265);}
 else if(mode==16){int public_fd=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(public_fd>=4);struct iovec io={.iov_base=bundle,.iov_len=264};char control[CMSG_SPACE(sizeof(int))]={0};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};struct cmsghdr *item=CMSG_FIRSTHDR(&message);item->cmsg_level=SOL_SOCKET;item->cmsg_type=SCM_RIGHTS;item->cmsg_len=CMSG_LEN(sizeof(int));memcpy(CMSG_DATA(item),&public_fd,sizeof(int));if(sendmsg(fd,&message,0)!=264)_exit(0);close(public_fd);}
 else if(mode==17){pid_t owner=getpid(),writer=fork();assert(writer>=0);if(!writer){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);write_exact(fd,bundle,264);_exit(0);}assert(waitpid(writer,NULL,0)==writer);}
 else if(mode==15){for(unsigned i=0;i<264;i++){write_exact(fd,bundle+i,1);if(i<263){char ack;read_exact(fd,&ack,1);assert(ack=='A');}}}
 else write_exact(fd,bundle,264);
 char done;while(read(fd,&done,1)>0){} _exit(0);
}
static pid_t connect_peer(int target,unsigned role){
 int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);assert(listener==target);struct sockaddr_un address={.sun_family=AF_UNIX};int n=snprintf(address.sun_path+1,sizeof(address.sun_path)-1,"imortal-exchange-%ld-%u",(long)getpid(),role);assert(n>0);socklen_t length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+(size_t)n);assert(!bind(listener,(struct sockaddr *)&address,length)&&!listen(listener,1));
 pid_t owner=getpid(),child=fork();assert(child>=0);if(!child){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);for(int fd=3;fd<64;fd++)close(fd);int client=socket(AF_UNIX,SOCK_STREAM,0);assert(client==3&&!connect(client,(struct sockaddr *)&address,length));if(role==2)relay(client);char byte;ssize_t got=read(client,&byte,1);(void)got;_exit(0);}
 int accepted=accept4(listener,NULL,NULL,0);assert(accepted==target+1);close(listener);assert(dup2(accepted,target)==target);close(accepted);return child;
}
struct ports {unsigned clocks,currents;int used;};
static int clock_port(uint64_t *now,void *context){struct ports *p=context;p->clocks++;*now=mode==27&&p->clocks>2?1000:1001;return 1;}
static int current_port(struct imortal_provider_authority a,struct imortal_receiver_message m,void *context){struct ports *p=context;(void)a;(void)m;p->currents++;return mode!=25&&!(mode==28&&p->currents>2);}
static int identity_port(struct imortal_receiver_peers p,struct imortal_receiver_message m,void *context){(void)p;(void)context;return mode!=24&&m.account[0]==3&&m.session[0]==4&&m.frame_sha256[0]==5;}
static int consume_port(struct imortal_receiver_message m,uint64_t expires,void *context){(void)m;assert(expires==1010);struct ports *p=context;if(p->used||mode==26)return 0;p->used=1;
 if(mode==29)clock_fault=1;
 return 1;}
int main(int argc,char **argv){
 assert(argc==2&&geteuid()!=0);mode=(unsigned)atoi(argv[1]);assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));
 for(unsigned i=0;i<2;i++){fixture_keys[i]=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");assert(fixture_keys[i]);fixture_profiles[i].role=i+1;fixture_profiles[i].version=7;uint8_t *at=fixture_profiles[i].public_key_der;int n=i2d_PUBKEY(fixture_keys[i],&at);assert(n>0&&n<=128);fixture_profiles[i].public_key_length=(size_t)n;assert(SHA256(fixture_profiles[i].public_key_der,(size_t)n,fixture_profiles[i].fingerprint));}
 if(mode==41){struct imortal_receiver_message m={.started_at=1000};memset(m.workload,1,32);memset(m.peer_digest,2,32);memset(m.account,3,32);memset(m.session,4,32);memset(m.frame_sha256,5,32);memset(m.nonce,6,32);memset(m.request_id,7,16);memset(m.role_bindings[0],8,32);memset(m.role_bindings[1],9,32);uint8_t packet[664];assert(imortal_receiver_challenge_encode(fixture_profiles,&m,packet));write_exact(1,packet,sizeof(packet));for(unsigned i=0;i<2;i++)EVP_PKEY_free(fixture_keys[i]);return 0;}
 assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==3&&open("/dev/null",O_RDONLY|O_CLOEXEC)==4);pid_t children[2]={connect_peer(5,1),connect_peer(6,2)};
 for(unsigned i=0;i<2;i++)EVP_PKEY_free(fixture_keys[i]);
 struct imortal_receiver_peers peers={.version=1,.workload={1},.policy={2},.peers={
  {.role=1,.creator_pid=children[0],.creator_uid=getuid(),.creator_gid=getgid(),.role_binding={3}},
  {.role=2,.creator_pid=children[1],.creator_uid=getuid(),.creator_gid=getgid(),.role_binding={4}}}};
 int enabled=mode==21?0:1;assert(!setsockopt(6,SOL_SOCKET,SO_PASSCRED,&enabled,sizeof(enabled)));
 if(mode==9){struct pollfd ready={.fd=6,.events=POLLIN};assert(poll(&ready,1,3000)==1);}
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null==7);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);
 close(null);
 struct imortal_receiver_message m={.started_at=1000};memcpy(m.workload,peers.workload,32);memcpy(m.role_bindings[0],peers.peers[0].role_binding,32);memcpy(m.role_bindings[1],peers.peers[1].role_binding,32);memset(m.account,3,32);memset(m.session,4,32);memset(m.frame_sha256,5,32);memset(m.nonce,6,32);memset(m.request_id,7,16);assert(imortal_receiver_peers_check(&peers,m.peer_digest));
 if(mode==31)fixture_profiles[0].fingerprint[0]^=1;
 if(mode==37)fixture_profiles[0].role=2;
 if(mode==38)fixture_profiles[0].public_key_der[fixture_profiles[0].public_key_length++]=0;
 if(mode==39){fixture_profiles[1]=fixture_profiles[0];fixture_profiles[1].role=2;}if(mode==40)fixture_profiles[0].version=0;
 pid_t owner=getpid(),worker=fork();assert(worker>=0);if(!worker){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);assert(!imortal_runtime_guard_init());
 if(mode==22)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==7);
  struct imortal_receiver_exchange exchange={0};
 if(mode==36)exchange.used=1;
  struct ports ports={.used=mode==30};
  int begun=imortal_receiver_exchange_begin(&exchange,&peers,fixture_profiles,&m,mode==33?NULL:clock_port,mode==34?NULL:current_port,mode==35?NULL:consume_port,mode==32?NULL:identity_port,&ports),result=-1;
  if(begun){
   if(mode==11){struct imortal_receiver_exchange saved=exchange;assert(!imortal_receiver_exchange_begin(&exchange,&peers,fixture_profiles,&m,clock_port,current_port,consume_port,identity_port,&ports));assert(!memcmp(&saved,&exchange,sizeof(saved)));}
   if(mode==6)clock_fault=1;
 if(mode==7)clock_fault=2;
   if(mode==23){m.account[0]^=1;fixture_profiles[0].fingerprint[0]^=1;peers.peers[1].creator_uid++;}
   unsigned last=0;
   for(unsigned step=0;step<1025;step++){
    result=imortal_receiver_exchange_step(&exchange);if(result)break;
    if(mode==15&&exchange.stream.received>last){assert(send(6,"A",1,MSG_NOSIGNAL)==1);last=exchange.stream.received;}
    usleep(mode==8?0:3000);
   }
  }
  int expected=mode==0||mode==1||mode==2||mode==3||mode==11||mode==15||mode==23;assert((result==1)==expected&&exchange.verified==(unsigned)expected);
  if(!begun)assert(exchange.sent==0);
 if(mode==29)assert(ports.used);
  uint8_t zero[664]={0};assert(!memcmp(exchange.packet,zero,sizeof(exchange.packet)));assert(!memcmp(exchange.stream.packet,zero,sizeof(exchange.stream.packet)));
  if(mode==36)assert(imortal_receiver_exchange_step(&exchange)==-1);
  struct imortal_receiver_exchange saved=exchange;assert(imortal_receiver_exchange_step(&exchange)==-1);assert(!memcmp(&saved,&exchange,sizeof(saved)));
  if(mode==16)for(int fd=7;fd<256;fd++)assert(fcntl(fd,F_GETFD)<0&&errno==EBADF);
  _exit(0);
 }
 for(int fd=3;fd<=6;fd++)close(fd);
 int status;assert(waitpid(worker,&status,0)==worker);int success=WIFEXITED(status)&&!WEXITSTATUS(status);for(unsigned i=0;i<2;i++){if(kill(children[i],SIGKILL))assert(errno==ESRCH);assert(waitpid(children[i],NULL,0)==children[i]);}return success?0:87;
}
