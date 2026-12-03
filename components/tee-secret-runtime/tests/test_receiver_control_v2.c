#define _GNU_SOURCE
#define main original_result_fixture_main
#include "test_receiver_result.c"
#undef main
#include "../receiver_control_v2.h"
#include "../control_authority_guarded.h"
#include <sys/time.h>
#include <sys/mman.h>
#include "../provider_supervisor.h"
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
static unsigned scenario,send_calls;
static volatile unsigned *stall_checkpoint;
static void stall(void){*stall_checkpoint=1;for(;;)usleep(10000);}
ssize_t __real_send(int,const void *,size_t,int);
ssize_t __wrap_send(int fd,const void *bytes,size_t size,int flags){if(fd==4&&size==1112){send_calls++;
 if(scenario==37&&send_calls==1){errno=EAGAIN;return -1;}
 if(scenario==38){errno=EPIPE;return -1;}
 if(scenario==39)return 100;
 if(scenario==40)return 0;}return __real_send(fd,bytes,size,flags);}
static int identity_current(struct imortal_receiver_result_claim c,void *opaque){if(scenario==48)stall();return identity_port(c,opaque);}
static int adoption_current(struct imortal_receiver_result_claim c,struct imortal_registry_challenge q,uint64_t expiry,void *opaque){struct ports *p=opaque;assert(c.message.account[0]==3&&p->used&&expiry==1010&&!memcmp(q.request_digest,p->wire+408,32));
 if(scenario==49)stall();
 return scenario!=45;}
struct worker {int endpoints[5],peers[5];struct imortal_control_descriptor_v2 descriptors;pid_t owner,producer,client;struct stat result,control;struct imortal_receiver_result_claim claim;struct imortal_provider_authority a[2];struct imortal_registry_profile root;uint8_t wire[521];unsigned mappings;struct ports ports;};
static int resolve_principal(struct imortal_receiver_result_claim c,struct imortal_receiver_principal *out,void *opaque){
 struct worker *w=opaque;assert(c.message.account[0]==3);w->mappings++;strcpy(out->account,"account");strcpy(out->agent,"agent");strcpy(out->device,"device");strcpy(out->session,"session");
 if(scenario==24)return 0;
 if(scenario==25)out->account[0]=0;
 if(scenario==26)out->agent[0]=' ';
 if(scenario==27)memset(out->session,'x',257);
 if(scenario==28&&w->mappings>1)strcpy(out->account,"other");
 if(scenario==29){assert(imortal_receiver_control_v2_step()==-1);assert(!imortal_receiver_control_v2_close());}
 if(scenario==30)mode=27;
 if(scenario==31)mode=23;
 if(scenario==32)mode=25;
 if(scenario==33)w->ports.now=1010;
 if(scenario==34)monotonic_fault=3;
 if(scenario==35)close(4);
 if(scenario==36||scenario==55)close(10);
 if(scenario==47)stall();
 return 1;
}
static int entry(void *opaque){
 struct worker *w=opaque;const int fixed[]={3,4,5,6,10};for(unsigned i=0;i<5;i++)assert(dup3(w->endpoints[i],fixed[i],O_CLOEXEC)==fixed[i]);for(unsigned i=0;i<5;i++){close(w->endpoints[i]);close(w->peers[i]);}
 struct imortal_receiver_result_channel r={.version=1,.creator_pid=w->owner,.actor_pid=w->producer,.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=w->result.st_dev,.inode=w->result.st_ino};memset(r.binding,13,32);
 struct imortal_receiver_result_channel c=r;c.actor_pid=w->client;c.device=w->control.st_dev;c.inode=w->control.st_ino;
 if(scenario==18)c.actor_pid=w->owner;
 if(scenario==19)c.creator_pid++;
 if(scenario==20){int no=0;assert(!setsockopt(4,SOL_SOCKET,SO_PASSCRED,&no,sizeof(no)));}
 if(scenario==21)c.inode++;
 if(scenario==22)c.version=2;
 if(scenario==23)c.binding[0]^=1;
 if(scenario==43)c.actor_uid++;
 w->descriptors.existing[0]=r;w->descriptors.existing[1]=c;
 w->ports=(struct ports){.now=1001,.original=&w->claim,.root=&w->root,.wire=w->wire};struct imortal_receiver_lease_ports ports={clock_port,current_port,admitted_port,identity_current,adopt_port,adoption_current,&w->ports};
 if(scenario==51)assert(!imortal_receiver_control_v2_begin(&w->descriptors,&w->claim,w->a,&w->root,&ports,resolve_principal,w));
 if(scenario==57)close(10);
 assert(!imortal_runtime_guard_init());assert(imortal_control_authority_guarded_lock_v2());int begun=imortal_receiver_control_v2_begin(&w->descriptors,&w->claim,w->a,&w->root,&ports,scenario==50?NULL:resolve_principal,w);
 if(scenario==19||scenario==20||scenario==21||scenario==22||scenario==23||scenario==50||scenario==57){assert(!begun);return 1;}
 assert(begun);
 if(scenario==53){assert(imortal_receiver_control_v2_close());return 1;}
 if(scenario==54)close(10);
 if(scenario==56)memset(&w->descriptors,0,sizeof(w->descriptors));
 assert(send(3,"G",1,MSG_NOSIGNAL)==1);int result=0;
 for(unsigned i=0;i<8194;i++){result=imortal_receiver_control_v2_step();
 if(result<0||result==2)break;
 usleep(1000);}
 int success=scenario==0||scenario==1||scenario==29||scenario==37||scenario==51||scenario==52||scenario==56;
 assert(result==(success?2:-1));
 if(scenario==37)assert(send_calls==6);
 if((scenario>=24&&scenario<=40)||scenario==45)assert(w->ports.used);
 
 for(int fd=7;fd<256;fd++)if(fd!=10)assert(fcntl(fd,F_GETFD)==-1);
 assert(imortal_receiver_control_v2_close());assert(!imortal_receiver_control_v2_begin(&w->descriptors,&w->claim,w->a,&w->root,&ports,resolve_principal,w));return 1;
}
static int prepare_parent(void *opaque){struct worker *w=opaque;for(unsigned i=0;i<5;i++){close(w->endpoints[i]);close(w->peers[i]);}return 1;}
static void client(int fd,const struct imortal_receiver_result_claim *claim){

 if(scenario==15)_exit(0);
 unsigned fail_at=1;
 if(scenario==0||scenario==1||scenario==29||scenario==37||scenario==51||scenario==52||scenario==56)fail_at=99;
 else if(scenario==4||scenario==6)fail_at=2;
 else if((scenario>=24&&scenario<=36)||scenario==47||scenario==55)fail_at=scenario==28?4:3;
 for(unsigned index=1;index<=(scenario==1?1:5);index++){
  unsigned op=index==1?1:index==2?2:index==5?4:3,seq=index;
  if(scenario==1)op=4;
 if(scenario==2&&index==1)op=2;
 if(scenario==3&&index==1)op=3;
 if(scenario==4&&index==2)op=1;
 if(scenario==5&&index==1)seq=2;
 if(scenario==6&&index==2)seq=1;
  uint8_t packet[97]={0};memcpy(packet,"IMLC0001",8);be(packet+8,op,4);be(packet+12,seq,4);memcpy(packet+16,claim->message.frame_sha256,32);memcpy(packet+48,claim->message.request_id,16);memcpy(packet+64,claim->channel_binding,32);
  if(index==1){if(scenario==7)be(packet+8,5,4);
 if(scenario==8)packet[0]^=1;
 if(scenario==9)packet[16]^=1;
 if(scenario==10)packet[48]^=1;
 if(scenario==11)packet[64]^=1;}
  if(scenario==16||scenario==42){struct iovec io={packet,96};char control[CMSG_SPACE(64*sizeof(int))]={0};unsigned count=scenario==16?1:64;struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,.msg_controllen=CMSG_SPACE(count*sizeof(int))};struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(count*sizeof(int));for(unsigned n=0;n<count;n++)memcpy((uint8_t *)CMSG_DATA(c)+n*sizeof(int),&fd,sizeof(fd));
 if(sendmsg(fd,&m,MSG_NOSIGNAL)!=96)_exit(0);}
  else if(scenario==17){pid_t owner=getpid(),other=fork();assert(other>=0);
 if(!other){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);ssize_t n=send(fd,packet,96,MSG_NOSIGNAL);(void)n;_exit(0);}assert(waitpid(other,NULL,0)==other);}
  else {size_t size=scenario==12?95:scenario==13?97:scenario==14?0:96;
 if(send(fd,packet,size,MSG_NOSIGNAL)!=(ssize_t)size)_exit(0);}
  if(scenario==41){be(packet+8,2,4);be(packet+12,2,4);ssize_t n=send(fd,packet,96,MSG_NOSIGNAL);(void)n;}
  uint8_t reply[1113];ssize_t n=recv(fd,reply,sizeof(reply),0);
  if(index==fail_at){assert(n<=0);_exit(0);}
  assert(n==1112&&!memcmp(reply,"IMLR0001",8)&&reply[11]==op&&reply[15]==seq&&reply[19]==1&&!memcmp(reply+32,claim->message.frame_sha256,32)&&!memcmp(reply+64,claim->message.request_id,16));
  uint8_t expected[1112];struct imortal_receiver_principal ids={0};strcpy(ids.account,"account");strcpy(ids.agent,"agent");strcpy(ids.device,"device");strcpy(ids.session,"session");assert(imortal_receiver_control_encode(op,seq,op==4?0:1010000,claim,op==3?&ids:NULL,expected)&&!memcmp(reply,expected,1112));
 }
 _exit(0);
}
int main(int argc,char **argv){assert(argc==2);scenario=(unsigned)atoi(argv[1]);mode=0;stall_checkpoint=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(stall_checkpoint!=MAP_FAILED);*stall_checkpoint=0;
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


 struct worker w={.owner=getpid(),.claim=claim,.a={a[0],a[1]},.root=root};memcpy(w.wire,wire,521);w.descriptors.version=2;
 w.descriptors.services[0]=w.descriptors.services[1]=scenario==52?IMORTAL_CONTROL_SEQPACKET:IMORTAL_CONTROL_STREAM;
 for(unsigned i=0;i<5;i++){
  int kind=i<2||i==4||scenario==52?SOCK_SEQPACKET:SOCK_STREAM,pair[2];
  assert(!socketpair(AF_UNIX,kind|SOCK_CLOEXEC|(i==4?SOCK_NONBLOCK:0),0,pair));
  if(kind==SOCK_SEQPACKET){int yes=1;assert(!setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));}
  if(i==4){struct timeval t={1,0};assert(!setsockopt(pair[0],SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));assert(!setsockopt(pair[0],SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));}
  w.endpoints[i]=fcntl(pair[0],F_DUPFD_CLOEXEC,20);w.peers[i]=fcntl(pair[1],F_DUPFD_CLOEXEC,20);assert(w.endpoints[i]>=20&&w.peers[i]>=20);close(pair[0]);close(pair[1]);
  struct stat st;assert(!fstat(w.endpoints[i],&st));
  if(i<4){w.descriptors.existing[i]=(struct imortal_receiver_result_channel){.version=1,.creator_pid=getpid(),.actor_pid=getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=st.st_dev,.inode=st.st_ino};memset(w.descriptors.existing[i].binding,i<2?13:(int)i+13,32);}
  else{w.descriptors.authority=(struct imortal_control_authority_channel){.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.device=st.st_dev,.inode=st.st_ino};memset(w.descriptors.authority.scope_binding,19,32);}
 }
 assert(!fstat(w.endpoints[0],&w.result)&&!fstat(w.endpoints[1],&w.control));
 pid_t producer=fork();assert(producer>=0);
 if(!producer){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==w.owner);for(unsigned i=0;i<5;i++){close(w.endpoints[i]);if(i)close(w.peers[i]);}int fd=w.peers[0];char trigger;
 if(recv(fd,&trigger,1,0)!=1)_exit(0);
 if(scenario==46)stall();
 if(scenario==44)wire[456]^=1;
 ssize_t n=send(fd,wire,520,MSG_NOSIGNAL);(void)n;_exit(0);}w.producer=producer;
 pid_t node=fork();assert(node>=0);
 if(!node){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==w.owner);for(unsigned i=0;i<5;i++){close(w.endpoints[i]);if(i!=1)close(w.peers[i]);}client(w.peers[1],&claim);}w.client=node;
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=0);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);if(null>2)close(null);

 assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
 struct imortal_provider_supervision supervision={0};int completed=imortal_provider_supervise(&supervision,(scenario>=46&&scenario<=49)?2000:5000,entry,prepare_parent,&w);
 assert(completed==!(scenario>=46&&scenario<=49));if(scenario>=46&&scenario<=49)assert(*stall_checkpoint==1);
 if(supervision.child.pid>0&&!supervision.retirement.reaped){struct pollfd ready={.fd=supervision.child.pidfd,.events=POLLIN};assert(poll(&ready,1,3000)==1);assert(waitpid(supervision.child.pid,NULL,0)==supervision.child.pid);close(supervision.child.pidfd);close(supervision.child.bootstrap);}
 int status;assert(waitpid(node,&status,0)==node);assert(WIFEXITED(status)&&WEXITSTATUS(status)==0);kill(producer,SIGKILL);assert(waitpid(producer,NULL,0)==producer);assert(!munmap((void *)stall_checkpoint,4096));return 0;
}
