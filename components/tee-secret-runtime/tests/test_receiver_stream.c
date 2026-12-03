#define _GNU_SOURCE
#include "receiver_stream.h"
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

static unsigned mode,clock_fault;
ssize_t __real_recvmsg(int,struct msghdr *,int);
ssize_t __wrap_recvmsg(int fd,struct msghdr *message,int flags){
 size_t capacity=message->msg_controllen;
 if(mode==36){
  /* Failed receive must NOT interpret fake ancillary bytes or close FD3. */
  struct cmsghdr *item=message->msg_control;item->cmsg_level=SOL_SOCKET;item->cmsg_type=SCM_RIGHTS;item->cmsg_len=CMSG_LEN(sizeof(int));int fake=3;memcpy(CMSG_DATA(item),&fake,sizeof(fake));message->msg_controllen=CMSG_SPACE(sizeof(int));errno=EIO;return -1;
 }
 ssize_t result=__real_recvmsg(fd,message,flags);
 if(result>0&&mode==19)message->msg_flags|=MSG_TRUNC;
 if(result>0&&mode==33){
  size_t at=CMSG_ALIGN(message->msg_controllen);assert(at+CMSG_SPACE(sizeof(struct timespec))<=capacity);
  struct cmsghdr *item=(struct cmsghdr *)((unsigned char *)message->msg_control+at);item->cmsg_level=SOL_SOCKET;item->cmsg_type=SCM_TIMESTAMPNS;item->cmsg_len=CMSG_LEN(sizeof(struct timespec));memset(CMSG_DATA(item),0,sizeof(struct timespec));message->msg_controllen=at+CMSG_SPACE(sizeof(struct timespec));
 }
 return result;
}
int __real_clock_gettime(clockid_t,struct timespec *);
int __wrap_clock_gettime(clockid_t clock,struct timespec *value){int result=__real_clock_gettime(clock,value);if(!result&&clock==CLOCK_MONOTONIC&&clock_fault)value->tv_sec+=clock_fault==1?16:-16;return result;}
static void read_exact(int fd,void *output,size_t length){size_t got=0;while(got<length){ssize_t n=read(fd,(uint8_t *)output+got,length-got);if(n<=0)_exit(0);got+=(size_t)n;}}
static void write_exact(int fd,const void *input,size_t length){size_t sent=0;while(sent<length){ssize_t n=write(fd,(const uint8_t *)input+sent,length-sent);if(n<=0)_exit(0);sent+=(size_t)n;}}
static void relay(int fd){
 uint8_t request[265];read_exact(fd,request,sizeof(request));assert(request[0]=='S');
 if(mode==5){close(fd);_exit(0);}
 if(mode==4){write_exact(fd,request+1,100);close(fd);_exit(0);}
 if(mode==6){request[0]='Q';uint8_t excess[265];memcpy(excess,request+1,264);excess[264]='X';write_exact(fd,excess,265);}
 else if(mode==7||mode==8){
  int public_fd=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(public_fd>=4);unsigned count=mode==8?64:1;
  struct iovec data={.iov_base=request+1,.iov_len=264};char control[512]={0};
  struct msghdr message={.msg_iov=&data,.msg_iovlen=1,.msg_control=control,.msg_controllen=CMSG_SPACE(count*sizeof(int))};
  struct cmsghdr *item=CMSG_FIRSTHDR(&message);item->cmsg_level=SOL_SOCKET;item->cmsg_type=SCM_RIGHTS;item->cmsg_len=CMSG_LEN(count*sizeof(int));
  for(unsigned i=0;i<count;i++)memcpy((uint8_t *)CMSG_DATA(item)+i*sizeof(int),&public_fd,sizeof(int));
  if(sendmsg(fd,&message,0)!=264)_exit(0);
  close(public_fd);
 }else if(mode==9){
  pid_t owner=getpid(),writer=fork();assert(writer>=0);
  if(!writer){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);write_exact(fd,request+1,264);_exit(0);}
  assert(waitpid(writer,NULL,0)==writer);
 }else{
  size_t sent=0,chunk=mode==1?1:mode==2?11:mode==3?132:264;
  while(sent<264){size_t n=264-sent;if(n>chunk)n=chunk;write_exact(fd,request+1+sent,n);sent+=n;
   if(sent<264){char ack;read_exact(fd,&ack,1);assert(ack=='A');}
  }
 }
 char done;while(read(fd,&done,1)>0){} _exit(0);
}
static pid_t connect_peer(int target,unsigned role){
 int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);assert(listener==target);
 struct sockaddr_un address={.sun_family=AF_UNIX};int count=snprintf(address.sun_path+1,sizeof(address.sun_path)-1,"imortal-stream-%ld-%u",(long)getpid(),role);assert(count>0);
 socklen_t length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+(size_t)count);assert(!bind(listener,(struct sockaddr *)&address,length)&&!listen(listener,1));
 pid_t owner=getpid(),child=fork();assert(child>=0);
 if(!child){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);for(int fd=3;fd<64;fd++)close(fd);
  int client=socket(AF_UNIX,SOCK_STREAM,0);assert(client==3&&!connect(client,(struct sockaddr *)&address,length));
  if(role==2)relay(client);
  char byte;ssize_t got=read(client,&byte,1);(void)got;_exit(0);
 }
 int accepted=accept4(listener,NULL,NULL,0);assert(accepted==target+1);close(listener);assert(dup2(accepted,target)==target);close(accepted);return child;
}
struct ports {int used;};
static int clock_port(uint64_t *now,void *context){(void)context;*now=1001;return 1;}
static int current_port(struct imortal_provider_authority a,struct imortal_receiver_message m,void *context){(void)a;(void)m;(void)context;return 1;}
static int identity_port(struct imortal_receiver_peers p,struct imortal_receiver_message m,void *context){(void)p;(void)context;return m.account[0]==3&&m.session[0]==4&&m.frame_sha256[0]==5;}
static int consume_port(struct imortal_receiver_message m,uint64_t expires,void *context){(void)m;assert(expires==1010);struct ports *p=context;if(p->used)return 0;p->used=1;return 1;}
static void encode(const struct imortal_receiver_message *,const struct imortal_provider_receipt [2],uint8_t [265]);
int main(int argc,char **argv){
 assert(argc==2&&geteuid()!=0);mode=(unsigned)atoi(argv[1]);assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));
 assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==3&&open("/dev/null",O_RDONLY|O_CLOEXEC)==4);
 pid_t children[2]={connect_peer(5,1),connect_peer(6,2)};
 struct imortal_receiver_peers peers={.version=1,.workload={1},.policy={2},.peers={
  {.role=1,.creator_pid=children[0],.creator_uid=getuid(),.creator_gid=getgid(),.role_binding={3}},
  {.role=2,.creator_pid=children[1],.creator_uid=getuid(),.creator_gid=getgid(),.role_binding={4}}}};
 int enabled=mode==10?0:1;assert(!setsockopt(6,SOL_SOCKET,SO_PASSCRED,&enabled,sizeof(enabled)));
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null==7);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);
 close(null);
 struct imortal_receiver_message m={.started_at=1000};memcpy(m.workload,peers.workload,32);memcpy(m.role_bindings[0],peers.peers[0].role_binding,32);memcpy(m.role_bindings[1],peers.peers[1].role_binding,32);
 memset(m.account,3,32);memset(m.session,4,32);memset(m.frame_sha256,5,32);memset(m.nonce,6,32);memset(m.request_id,7,16);assert(imortal_receiver_peers_check(&peers,m.peer_digest));
 struct imortal_provider_request q[2];assert(imortal_receiver_message_requests(&m,q));struct imortal_provider_authority a[2]={{0}};struct imortal_provider_receipt r[2]={{0}};
 for(unsigned i=0;i<2;i++){EVP_PKEY *key=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");assert(key);a[i].role=i+1;a[i].version=7;unsigned char *at=a[i].public_key_der;int length=i2d_PUBKEY(key,&at);assert(length>0&&length<=128);a[i].public_key_length=(size_t)length;assert(SHA256(a[i].public_key_der,(size_t)length,a[i].fingerprint));r[i].approved=1;r[i].issued_at=1000;r[i].expires_at=1010;sign_fixture(key,a[i],q[i],&r[i]);EVP_PKEY_free(key);}
 uint8_t packet[265];encode(&m,r,packet);
 if(mode==13)packet[8]^=1;
 if(mode==14)be(packet+96,1016,8);
 if(mode==15)packet[104]^=1;
 pid_t owner=getpid(),worker=fork();assert(worker>=0);
 if(!worker){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);struct imortal_receiver_stream stream={0};uint8_t output[264],request[265];request[0]='S';memcpy(request+1,packet,264);
  if(mode==29){assert(send(6,request,265,MSG_NOSIGNAL)==265);struct pollfd ready={.fd=6,.events=POLLIN};assert(poll(&ready,1,3000)==1);}
  if(mode==23){assert(!imortal_receiver_stream_begin(&stream,&peers,&m));assert(stream.used);stream=(struct imortal_receiver_stream){0};}
  assert(!imortal_runtime_guard_init());
  if(mode==11)peers.peers[1].creator_uid++;
 if(mode==12)m.peer_digest[0]^=1;
 if(mode==28)m.account[0]^=1;
  if(mode==31){memset(output,255,sizeof(output));assert(imortal_receiver_stream_step(&stream,output)==-1);assert(stream.used);}
  
  int begun=imortal_receiver_stream_begin(&stream,&peers,mode==34?NULL:&m),parsed=-1,verified=0;
  if(begun){
   if(mode==18){struct imortal_receiver_stream saved=stream;assert(!imortal_receiver_stream_begin(&stream,&peers,&m));assert(!memcmp(&saved,&stream,sizeof(saved)));}
   if(mode==25)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==7);
   if(mode==16)clock_fault=1;
 if(mode==17)clock_fault=2;
   if(mode==24){assert(imortal_receiver_stream_step(&stream,stream.packet)==-1);assert(stream.phase==3);}
   else if(mode==32){assert(imortal_receiver_stream_step(&stream,NULL)==-1);assert(stream.phase==3);}
   else{
    if(mode==20){memset(output,255,264);assert(imortal_receiver_stream_step(&stream,output)==0);uint8_t zero[264]={0};assert(!memcmp(output,zero,264));}
    if(mode==22){for(unsigned i=0;i<1025;i++){parsed=imortal_receiver_stream_step(&stream,output);if(parsed<0)break;}assert(parsed==-1&&stream.phase==3);}
    else{
     if(mode==26){int zero=0;assert(!setsockopt(6,SOL_SOCKET,SO_PASSCRED,&zero,sizeof(zero)));}
     if(mode==27){close(6);assert(open("/dev/null",O_RDWR)==6);}
     if(mode==30){m.account[0]^=1;peers.peers[1].creator_uid++;}
     if(mode!=27)assert(send(6,request,265,MSG_NOSIGNAL)==265);
     if(mode==21){
      assert(send(5,"Q",1,MSG_NOSIGNAL)==1);int ended=0;
      for(unsigned i=0;i<1000;i++){char byte;ssize_t got=recv(5,&byte,1,MSG_PEEK|MSG_DONTWAIT);if(!got){ended=1;break;}usleep(3000);}assert(ended);
     }
     unsigned last=0;
     for(unsigned step=0;step<1025;step++){
      parsed=imortal_receiver_stream_step(&stream,output);if(parsed)break;
      uint8_t zero[264]={0};assert(!memcmp(output,zero,264));
      if((mode==1||mode==2||mode==3)&&stream.received>last){assert(send(6,"A",1,MSG_NOSIGNAL)==1);last=stream.received;}
      usleep(3000);
     }
     if(parsed==1){
      struct ports ports={.used=mode==35};struct imortal_receiver_bundle_attempt attempt={0};
      verified=imortal_receiver_bundle_operation(&attempt,&stream.peers,a,&stream.message,output,264,clock_port,current_port,consume_port,identity_port,&ports);
      if(mode==15||mode==35)assert(!verified);else assert(verified);
      struct imortal_receiver_stream saved=stream;memset(output,255,264);assert(imortal_receiver_stream_step(&stream,output)==-1);assert(!memcmp(&saved,&stream,sizeof(saved)));uint8_t zero[264]={0};assert(!memcmp(output,zero,264));
     }
    }
   }
  }
  int expected=mode==0||mode==1||mode==2||mode==3||mode==18||mode==20||mode==23||mode==30;assert(verified==expected);
  if(mode==15||mode==35)assert(parsed==1);
  if(!begun||parsed<0){uint8_t zero[264]={0};assert(!memcmp(stream.packet,zero,264));}
  if(mode==36)assert(fcntl(3,F_GETFD)>=0);
  if(mode==7||mode==8)for(int fd=7;fd<256;fd++)assert(fcntl(fd,F_GETFD)<0&&errno==EBADF);
  _exit(0);
 }
 for(int fd=3;fd<=6;fd++)close(fd);
 int status;assert(waitpid(worker,&status,0)==worker);int success=WIFEXITED(status)&&!WEXITSTATUS(status);
 for(unsigned i=0;i<2;i++){if(kill(children[i],SIGKILL))assert(errno==ESRCH);assert(waitpid(children[i],NULL,0)==children[i]);}return success?0:87;
}
static void encode(const struct imortal_receiver_message *m,const struct imortal_provider_receipt r[2],uint8_t bytes[265]){
 memset(bytes,0,265);struct imortal_provider_request requests[2];if(!imortal_receiver_message_requests(m,requests))return;
 memcpy(bytes,"IMMR0001",8);memcpy(bytes+8,requests[0].channel_digest,32);memcpy(bytes+40,requests[1].channel_digest,32);
 for(unsigned i=0;i<2;i++){uint8_t *record=bytes+72+i*96;memcpy(record,"IMPA0001",8);be(record+8,i+1,4);be(record+12,r[i].approved,4);be(record+16,r[i].issued_at,8);be(record+24,r[i].expires_at,8);memcpy(record+32,r[i].signature,64);}
}
