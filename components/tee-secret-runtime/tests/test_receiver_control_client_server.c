#define _GNU_SOURCE
#define main original_result_fixture_main
#include "test_receiver_result.c"
#undef main
#include "../receiver_control.h"
#include "../receiver_control_client.h"
#include <sys/mman.h>
#include <stdatomic.h>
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
static _Atomic int *expected_reply_actor;
static struct imortal_provider_supervision *host_supervision;
static void stall(void){for(;;)usleep(10000);}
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
struct worker {pid_t owner,producer,client;struct stat result,control;struct imortal_receiver_result_claim claim;struct imortal_provider_authority a[2];struct imortal_registry_profile root;uint8_t wire[521];unsigned mappings;struct ports ports;};
static int resolve_principal(struct imortal_receiver_result_claim c,struct imortal_receiver_principal *out,void *opaque){
 struct worker *w=opaque;assert(c.message.account[0]==3);w->mappings++;strcpy(out->account,"account");strcpy(out->agent,"agent");strcpy(out->device,"device");strcpy(out->session,"session");
 if(scenario==24)return 0;
 if(scenario==25)out->account[0]=0;
 if(scenario==26)out->agent[0]=' ';
 if(scenario==27)memset(out->session,'x',257);
 if(scenario==28&&w->mappings>1)strcpy(out->account,"other");
 if(scenario==29){assert(imortal_receiver_control_step()==-1);assert(!imortal_receiver_control_close());}
 if(scenario==30)mode=27;
 if(scenario==31)mode=23;
 if(scenario==32)mode=25;
 if(scenario==33)w->ports.now=1010;
 if(scenario==34)monotonic_fault=3;
 if(scenario==35)close(4);
 if(scenario==36)assert(open("/dev/null",O_RDONLY)==7);
 if(scenario==47)stall();
 return 1;
}
static int entry(void *opaque){
 struct worker *w=opaque;close(4);assert(dup3(7,4,O_CLOEXEC)==4);close(7);close(8);
 struct imortal_receiver_result_channel r={.version=1,.creator_pid=w->owner,.actor_pid=w->producer,.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=w->result.st_dev,.inode=w->result.st_ino};memset(r.binding,13,32);
 struct imortal_receiver_result_channel c=r;c.actor_pid=w->client;c.device=w->control.st_dev;c.inode=w->control.st_ino;
 if(scenario==18)c.actor_pid=w->owner;
 if(scenario==19)c.creator_pid++;
 if(scenario==20){int no=0;assert(!setsockopt(4,SOL_SOCKET,SO_PASSCRED,&no,sizeof(no)));}
 if(scenario==21)c.inode++;
 if(scenario==22)c.version=2;
 if(scenario==23)c.binding[0]^=1;
 if(scenario==43)c.actor_uid++;
 w->ports=(struct ports){.now=1001,.original=&w->claim,.root=&w->root,.wire=w->wire};struct imortal_receiver_lease_ports ports={clock_port,current_port,admitted_port,identity_current,adopt_port,adoption_current,&w->ports};
 if(scenario==51)assert(!imortal_receiver_control_begin(&r,&c,&w->claim,w->a,&w->root,&ports,resolve_principal,w));
 assert(!imortal_runtime_guard_init());int begun=imortal_receiver_control_begin(&r,&c,&w->claim,w->a,&w->root,&ports,scenario==50?NULL:resolve_principal,w);
 if(scenario==19||scenario==20||scenario==21||scenario==22||scenario==23||scenario==50){assert(!begun);return 1;}
 assert(begun);
 if(scenario==53){assert(imortal_receiver_control_close());return 1;}
 assert(send(3,"G",1,MSG_NOSIGNAL)==1);int result=0;
 for(unsigned i=0;i<8194;i++){result=imortal_receiver_control_step();
 if(result<0||result==2)break;
 usleep(1000);}
 int success=scenario==0||scenario==1||scenario==29||scenario==37||scenario==51||scenario==52;
 assert(result==(success?2:-1));
 if(scenario==37)assert(send_calls==6);
 if((scenario>=24&&scenario<=40)||scenario==45)assert(w->ports.used);
 if(scenario==36)close(7);
 for(int fd=7;fd<256;fd++)assert(fcntl(fd,F_GETFD)==-1);
 assert(imortal_receiver_control_close());assert(!imortal_receiver_control_begin(&r,&c,&w->claim,w->a,&w->root,&ports,resolve_principal,w));return 1;
}
static int prepare_parent(void *opaque){(void)opaque;atomic_store_explicit(expected_reply_actor,host_supervision->child.pid,memory_order_release);for(int fd=3;fd<=8;fd++)close(fd);return 1;}
static int client_clock(uint64_t *now,void *opaque){(void)opaque;*now=1001;return 1;}
static int client_peer(struct imortal_receiver_result_channel profile,struct imortal_receiver_result_claim claim,void *opaque){(void)opaque;return profile.actor_pid==atomic_load_explicit(expected_reply_actor,memory_order_acquire)&&claim.message.account[0]==3;}
static void client(int fd,const struct imortal_receiver_result_claim *claim){
 pid_t creator=getppid();int actor=0;for(unsigned i=0;i<5000&&!actor;i++){actor=atomic_load_explicit(expected_reply_actor,memory_order_acquire);if(!actor)usleep(1000);}assert(actor>0);
 for(int i=3;i<8;i++)close(i);
 assert(dup3(fd,3,O_CLOEXEC)==3);close(fd);assert(open("/dev/null",O_RDWR)==4&&open("/dev/null",O_RDWR)==5&&open("/dev/null",O_RDWR)==6);
 for(int i=0;i<3;i++)assert(dup2(4,i)==i);
 int yes=1;assert(!setsockopt(3,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));struct stat metadata;assert(!fstat(3,&metadata));
 struct imortal_receiver_result_channel profile={.version=1,.creator_pid=creator,.actor_pid=actor,.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=metadata.st_dev,.inode=metadata.st_ino};memset(profile.binding,13,32);
 assert(!imortal_runtime_guard_init());int begun=imortal_receiver_control_client_begin(&profile,claim,client_clock,client_peer,NULL);
 int success=scenario==0||scenario==1||scenario==29||scenario==37||scenario==51||scenario==52;
 if(!begun){assert(!success);_exit(0);}
 for(unsigned index=1;index<=(scenario==1?1:5);index++){
  unsigned op=scenario==1?4:index==1?1:index==2?2:index==5?4:3;
  if(!imortal_receiver_control_client_request(op)){assert(!success);assert(imortal_receiver_control_client_close());_exit(0);}
  struct imortal_receiver_control_reply reply;int result=0;
  for(unsigned n=0;n<8194&&!result;n++){result=imortal_receiver_control_client_poll(&reply);if(!result)usleep(1000);}
  if(result<0){assert(!success);assert(imortal_receiver_control_client_close());_exit(0);}
  assert(result==(op==4?2:1)&&reply.opcode==op&&reply.sequence==index);
  if(op==3)assert(!strcmp(reply.principal.account,"account")&&!strcmp(reply.principal.session,"session"));
 }
 assert(success&&imortal_receiver_control_client_close());_exit(0);
}
int main(int argc,char **argv){assert(argc==2);scenario=(unsigned)atoi(argv[1]);mode=0;expected_reply_actor=mmap(NULL,sizeof(*expected_reply_actor),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(expected_reply_actor!=MAP_FAILED);atomic_init(expected_reply_actor,0);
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

 int pair[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)&&pair[0]==3&&pair[1]==4);assert(open("/dev/null",O_RDWR)==5&&open("/dev/null",O_RDWR)==6);int control[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,control)&&control[0]==7&&control[1]==8);int yes=1;assert(!setsockopt(3,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes))&&!setsockopt(7,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
 struct worker w={.owner=getpid(),.claim=claim,.a={a[0],a[1]},.root=root};memcpy(w.wire,wire,521);assert(!fstat(3,&w.result)&&!fstat(7,&w.control));
 pid_t producer=fork();assert(producer>=0);
 if(!producer){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==w.owner);close(3);close(5);close(6);close(7);close(8);char trigger;
 if(recv(4,&trigger,1,0)!=1)_exit(0);
 if(scenario==46)stall();
 if(scenario==44)wire[456]^=1;
 ssize_t n=send(4,wire,520,MSG_NOSIGNAL);(void)n;_exit(0);}w.producer=producer;
 pid_t node=fork();assert(node>=0);
 if(!node){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==w.owner);client(8,&claim);}w.client=node;
 for(int fd=0;fd<3;fd++)assert(dup2(5,fd)==fd);
 assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
 struct imortal_provider_supervision supervision={0};host_supervision=&supervision;int completed=imortal_provider_supervise(&supervision,(scenario>=46&&scenario<=49)?250:3000,entry,prepare_parent,&w);
 assert(completed==!(scenario>=46&&scenario<=49));
 if(supervision.child.pid>0&&!supervision.retirement.reaped){struct pollfd ready={.fd=supervision.child.pidfd,.events=POLLIN};assert(poll(&ready,1,3000)==1);assert(waitpid(supervision.child.pid,NULL,0)==supervision.child.pid);close(supervision.child.pidfd);close(supervision.child.bootstrap);}
 int status;assert(waitpid(node,&status,0)==node);assert(WIFEXITED(status)&&WEXITSTATUS(status)==0);kill(producer,SIGKILL);assert(waitpid(producer,NULL,0)==producer);return 0;
}
