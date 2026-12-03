#define _GNU_SOURCE
#define main original_result_fixture_main
#include "test_receiver_result.c"
#undef main
#include "../receiver_control.h"
#include "../receiver_principal_factory.h"
#include "../receiver_projection_bootstrap.h"
#include "../projection_startup.h"
static int bootstrap_pair[2];
static struct imortal_receiver_principal_mapper projection;
#include "../receiver_control_client.h"
#include "../receiver_node_relay.h"
#include <sys/un.h>
#include <stddef.h>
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
static unsigned scenario,send_calls,suite_case,is_relay;
static pid_t actual_node_pid;
static int accepted_node_fd;
static _Atomic int *expected_relay_actor;
static struct imortal_provider_supervision *relay_host_supervision;
static _Atomic int *expected_reply_actor;
static struct imortal_provider_supervision *host_supervision;
static void stall(void){for(;;)usleep(10000);}
ssize_t __real_send(int,const void *,size_t,int);
ssize_t __wrap_send(int fd,const void *bytes,size_t size,int flags){if(is_relay&&suite_case==2&&fd==4&&size>17)size=17;if(fd==4&&size==1112){send_calls++;
 if(scenario==37&&send_calls==1){errno=EAGAIN;return -1;}
 if(scenario==38){errno=EPIPE;return -1;}
 if(scenario==39)return 100;
 if(scenario==40)return 0;}return __real_send(fd,bytes,size,flags);}
static int identity_current(struct imortal_receiver_result_claim c,void *opaque){if(scenario==48)stall();return identity_port(c,opaque);}
static int adoption_current(struct imortal_receiver_result_claim c,struct imortal_registry_challenge q,uint64_t expiry,void *opaque){struct ports *p=opaque;assert(c.message.account[0]==3&&p->used&&expiry==1010&&!memcmp(q.request_digest,p->wire+408,32));
 if(scenario==49)stall();
 return scenario!=45;}
struct worker {pid_t owner,producer,client;struct stat result,control;struct imortal_receiver_result_claim claim;struct imortal_provider_authority a[2];struct imortal_registry_profile root;uint8_t wire[521];unsigned mappings;struct ports ports;struct imortal_receiver_principal_mapper mapper;struct imortal_receiver_result_channel bootstrap;unsigned bootstrap_checks;};
static int projection_clock(uint64_t *now,void *opaque){struct worker *w=opaque;*now=w->ports.now;return 1;}
static int projection_admission(struct imortal_registry_profile p,void *opaque){(void)opaque;return p.public_key_length==projection.profile.public_key_length&&!memcmp(p.public_key_der,projection.profile.public_key_der,p.public_key_length);}
static int projection_current(struct imortal_receiver_result_claim c,const uint8_t digest[32],void *opaque){
 struct worker *w=opaque;w->mappings++;struct imortal_registry_challenge expected;
 if(suite_case==30||((suite_case==31||scenario==28)&&w->mappings>1))return 0;
 if(scenario==32)mode=25;
 if(scenario==33)w->ports.now=1010;
 return c.message.account[0]==3&&imortal_receiver_principal_challenge(&w->claim,projection.projection,1296,&expected)&&!memcmp(expected.request_digest,digest,32);
}
static int bootstrap_current(struct imortal_receiver_result_channel channel,struct imortal_receiver_result_claim claim,void *opaque){
 struct worker *w=opaque;w->bootstrap_checks++;return suite_case!=49&&!(suite_case==50&&w->bootstrap_checks>1)&&channel.actor_pid==w->owner&&claim.message.account[0]==3;
}
static int entry(void *opaque){
 struct worker *w=opaque;close(10);close(4);assert(dup3(7,4,O_CLOEXEC)==4);close(7);close(8);assert(dup3(bootstrap_pair[0],7,O_CLOEXEC)==7);close(bootstrap_pair[0]);close(bootstrap_pair[1]);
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
 if(scenario==51)assert(!imortal_receiver_principal_control_begin(&r,&c,&w->claim,w->a,&w->root,&ports,&w->mapper));
 if(suite_case==38)w->bootstrap.creator_pid++;
 if(suite_case==39)w->bootstrap.actor_pid++;
 if(suite_case==40)w->bootstrap.inode++;
 if(suite_case==41){int no=0;assert(!setsockopt(7,SOL_SOCKET,SO_PASSCRED,&no,sizeof(no)));}
 if(suite_case==51)w->bootstrap.binding[0]^=1;
 if(suite_case==54)assert(!fcntl(7,F_SETFD,0));
 struct imortal_projection_startup startup={0};int begun=0;
 int staged=imortal_projection_startup_begin(&startup,1000,&w->bootstrap,&r,&c,&w->claim,w->a,&w->root,&ports,&w->mapper,suite_case==56?NULL:bootstrap_current,w);
 if(staged){int status=0;for(unsigned spin=0;spin<1025&&!status;spin++){status=imortal_projection_startup_step(&startup);if(!status)usleep(1000);}begun=status==1;assert(imortal_projection_startup_step(&startup)==-1);}
 if(!begun&&fcntl(7,F_GETFD)>=0)close(7);
 assert(fcntl(7,F_GETFD)==-1);
 if(scenario==19||scenario==20||scenario==21||scenario==22||scenario==23||scenario==50){assert(!begun);return 1;}
 if((suite_case>=32&&suite_case<=36)||(suite_case>=38&&suite_case<=52)||(suite_case>=54&&suite_case<=56)){
  assert(!begun);uint8_t rejected[96];ssize_t n=-1;
  /* Fixture-only synchronization: let the relay observe a live idle endpoint
   * before its first request. No reply/adoption is produced on factory deny. */
  for(unsigned i=0;i<5000;i++){n=recv(4,rejected,sizeof(rejected),MSG_DONTWAIT);if(n>=0)break;assert(errno==EAGAIN||errno==EWOULDBLOCK);usleep(1000);}
  assert(n==96);return 1;
 }
 assert(begun);if(suite_case==37)w->mapper.projection[1295]^=1;
 if(scenario==53){assert(imortal_receiver_principal_control_close());return 1;}
 assert(send(3,"G",1,MSG_NOSIGNAL)==1);int result=0;
 for(unsigned i=0;i<8194;i++){result=imortal_receiver_principal_control_step();
 if(result<0||result==2)break;
 usleep(1000);}
 int success=scenario==0||scenario==1||scenario==29||scenario==37||scenario==51||scenario==52;
 assert(result==2||result==-1);(void)success;
 if(scenario==37)assert(send_calls==6);
 if((scenario>=24&&scenario<=40)||scenario==45)assert(w->ports.used);
 if(scenario==36)close(7);
 for(int fd=7;fd<256;fd++)assert(fcntl(fd,F_GETFD)==-1);
 assert(imortal_receiver_principal_control_close());assert(!imortal_receiver_principal_control_begin(&r,&c,&w->claim,w->a,&w->root,&ports,&w->mapper));return 1;
}
static int prepare_parent(void *opaque){
 struct worker *w=opaque;atomic_store_explicit(expected_reply_actor,host_supervision->child.pid,memory_order_release);
 uint8_t packet[1337]={0};assert(imortal_receiver_projection_packet(&w->claim,projection.projection,1296,packet));
 if(suite_case==42)packet[0]^=1;
 if(suite_case==43)packet[8]^=1;
 size_t size=suite_case==44?1335:suite_case==45?1337:1336;
 if(suite_case==47){char ancillary[CMSG_SPACE(sizeof(int))]={0};struct iovec io={packet,size};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary,.msg_controllen=sizeof(ancillary)};struct cmsghdr *c=CMSG_FIRSTHDR(&message);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));memcpy(CMSG_DATA(c),&bootstrap_pair[1],sizeof(int));assert(sendmsg(bootstrap_pair[1],&message,MSG_NOSIGNAL)==(ssize_t)size);}
 else if(suite_case==48){pid_t child=fork();assert(child>=0);if(!child){assert(send(bootstrap_pair[1],packet,size,MSG_NOSIGNAL)==(ssize_t)size);_exit(0);}assert(waitpid(child,NULL,0)==child);}
 else if(suite_case!=52){assert(send(bootstrap_pair[1],packet,size,MSG_NOSIGNAL)==(ssize_t)size);if(suite_case==46)assert(send(bootstrap_pair[1],packet,size,MSG_NOSIGNAL)==(ssize_t)size);}
 for(int fd=3;fd<=8;fd++)close(fd);
 close(10);close(bootstrap_pair[0]);close(bootstrap_pair[1]);return 1;
}
static int relay_clock(uint64_t *now,void *opaque){(void)opaque;if(suite_case==11)stall();*now=1001;return 1;}
static int relay_server_current(struct imortal_receiver_result_channel p,struct imortal_receiver_result_claim c,void *opaque){(void)p;(void)opaque;return c.message.account[0]==3;}
static int relay_node_current(struct imortal_receiver_result_channel p,struct imortal_receiver_result_claim c,void *opaque){(void)p;(void)opaque;if(suite_case==10)stall();if(suite_case==24){assert(imortal_receiver_node_relay_step()==-1);assert(!imortal_receiver_node_relay_close());}return c.message.account[0]==3;}
struct relay_args {struct imortal_receiver_result_claim claim;pid_t creator;};
static int relay_entry(void *opaque){
 struct relay_args *args=opaque;is_relay=1;int actor=0;
 for(unsigned i=0;i<5000&&!actor;i++){actor=atomic_load_explicit(expected_reply_actor,memory_order_acquire);if(!actor)usleep(1000);}assert(actor>0);
 close(3);assert(dup3(8,3,O_CLOEXEC)==3);close(4);assert(dup3(accepted_node_fd,4,O_CLOEXEC)==4);close(7);close(8);close(accepted_node_fd);close(bootstrap_pair[0]);close(bootstrap_pair[1]);
 for(int i=0;i<3;i++)assert(dup2(5,i)==i);
 int yes=1;assert(!setsockopt(3,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));struct stat server_metadata,node_metadata;assert(!fstat(3,&server_metadata)&&!fstat(4,&node_metadata));
 struct imortal_receiver_result_channel server={.version=1,.creator_pid=args->creator,.actor_pid=actor,.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=server_metadata.st_dev,.inode=server_metadata.st_ino};memset(server.binding,13,32);
 struct imortal_receiver_result_channel node=server;node.creator_pid=actual_node_pid;node.actor_pid=suite_case==7?args->creator:actual_node_pid;node.device=node_metadata.st_dev;node.inode=node_metadata.st_ino;if(suite_case==12)server.actor_pid=args->creator;
 struct imortal_receiver_node_relay_ports ports={relay_clock,relay_server_current,relay_node_current,NULL};assert(!imortal_runtime_guard_init());assert(imortal_receiver_node_relay_begin(&server,&node,&args->claim,&ports));
 assert(send(4,"R",1,MSG_NOSIGNAL)==1);int result=0;
 for(unsigned i=0;i<8194;i++){result=imortal_receiver_node_relay_step();if(result<0||result==2)break;usleep(1000);}
 int success=suite_case==0||suite_case==13||suite_case==37||suite_case==53;assert(success?result==2:(result==-1||result==2));assert(imortal_receiver_node_relay_close());for(int fd=7;fd<256;fd++)assert(fcntl(fd,F_GETFD)==-1);
 return 1;
}
static int relay_prepare(void *opaque){(void)opaque;atomic_store_explicit(expected_relay_actor,relay_host_supervision->child.pid,memory_order_release);for(int fd=3;fd<=10;fd++)close(fd);close(bootstrap_pair[1]);return 1;}
static void client(int fd,const struct imortal_receiver_result_claim *claim){
 (void)fd;struct relay_args args={.claim=*claim,.creator=getppid()};assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);struct imortal_provider_supervision host={0};relay_host_supervision=&host;
 int completed=imortal_provider_supervise(&host,(suite_case==10||suite_case==11)?250:10000,relay_entry,relay_prepare,&args);assert(completed==!(suite_case==10||suite_case==11));
 if(host.child.pid>0&&!host.retirement.reaped){struct pollfd ready={.fd=host.child.pidfd,.events=POLLIN};assert(poll(&ready,1,3000)==1);assert(waitpid(host.child.pid,NULL,0)==host.child.pid);close(host.child.pidfd);close(host.child.bootstrap);} _exit(0);
}
static void fixture_frame(uint8_t out[32]){
 const char request[]="{\"model\":\"fixture\",\"privacy\":\"private\",\"purpose\":\"conversation\",\"messages\":[{\"role\":\"system\",\"content\":\"Fixture policy\"},{\"role\":\"user\",\"content\":\"Fixture request\"}]}";
 uint8_t digest[32];char encoded[65],escaped[1024],wire[2048];size_t j=0;
 assert(SHA256((const uint8_t *)request,strlen(request),digest));hex32(digest,encoded);
 for(size_t i=0;i<strlen(request);i++){if(request[i]=='"'||request[i]=='\\')escaped[j++]='\\';escaped[j++]=request[i];}escaped[j]=0;
 int n=snprintf(wire,sizeof(wire),"{\"protocol\":\"imortal-model-completion-command-v1\",\"request\":\"%s\",\"requestDigest\":\"%s\",\"requestId\":\"07070707-0707-0707-0707-070707070707\"}",escaped,encoded);assert(n>0&&(size_t)n<sizeof(wire)&&SHA256((const uint8_t *)wire,(size_t)n,out));
}
static void fake_node(const struct sockaddr_un *address,socklen_t length){
 int fd=socket(AF_UNIX,SOCK_STREAM,0);assert(fd==3&&!connect(fd,(const struct sockaddr *)address,length));char ready;assert(recv(fd,&ready,1,0)==1&&ready=='R');
 uint8_t packet[192]={0};memcpy(packet,"IMLC0001",8);be(packet+8,1,4);be(packet+12,1,4);fixture_frame(packet+16);memset(packet+48,7,16);memset(packet+64,13,32);
 if(suite_case==16||suite_case==17){unsigned count=suite_case==16?1:64;char control[CMSG_SPACE(64*sizeof(int))]={0};struct iovec io={packet,96};struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,.msg_controllen=CMSG_SPACE(count*sizeof(int))};struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(count*sizeof(int));for(unsigned i=0;i<count;i++)memcpy((uint8_t *)CMSG_DATA(c)+i*sizeof(int),&fd,sizeof(fd));assert(sendmsg(fd,&m,MSG_NOSIGNAL)==96);}
 else if(suite_case==18){pid_t owner=getpid(),writer=fork();assert(writer>=0);if(!writer){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);ssize_t n=send(fd,packet,96,MSG_NOSIGNAL);(void)n;_exit(0);}assert(waitpid(writer,NULL,0)==writer);}
 else {size_t size=96;if(suite_case==19)size=31;if(suite_case==20){memcpy(packet+96,packet,96);be(packet+104,2,4);be(packet+108,2,4);size=192;}if(suite_case==21)be(packet+8,5,4);if(suite_case==22)packet[0]^=1;if(suite_case==23)be(packet+12,0,4);assert(send(fd,packet,size,MSG_NOSIGNAL)==(ssize_t)size);if(suite_case==19)assert(!shutdown(fd,SHUT_WR));}
 uint8_t reply[1112];assert(recv(fd,reply,sizeof(reply),0)<=0);_exit(0);
}
static void start_node(void){
 int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);assert(listener==9);struct sockaddr_un address={.sun_family=AF_UNIX};char name[80],index[16];int n=snprintf(name,sizeof(name),"imortal-node-relay-%ld-%u",(long)getpid(),suite_case);assert(n>0&&(size_t)n<sizeof(name));memcpy(address.sun_path+1,name,(size_t)n);socklen_t length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+(size_t)n);assert(!bind(listener,(struct sockaddr *)&address,length)&&!listen(listener,1));
 pid_t owner=getpid();actual_node_pid=fork();assert(actual_node_pid>=0);if(!actual_node_pid){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);for(int fd=3;fd<=10;fd++)close(fd);if(suite_case>=16&&suite_case<24)fake_node(&address,length);assert(snprintf(index,sizeof(index),"%u",suite_case)>0);execl("/usr/bin/node","node",IMORTAL_NODE_TEST_PATH,name,index,IMORTAL_NATIVE_DRIVER_ENTRY,(char *)NULL);_exit(127);}
 accepted_node_fd=accept4(listener,NULL,NULL,SOCK_CLOEXEC);assert(accepted_node_fd==10);close(listener);int yes=1;assert(!setsockopt(accepted_node_fd,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
}
int main(int argc,char **argv){assert(argc==2);suite_case=(unsigned)atoi(argv[1]);scenario=suite_case==3?32:suite_case==4?28:suite_case==5?33:suite_case==6?47:suite_case==25?44:0;mode=0;expected_relay_actor=mmap(NULL,sizeof(*expected_relay_actor),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(expected_relay_actor!=MAP_FAILED);atomic_init(expected_relay_actor,0);expected_reply_actor=mmap(NULL,sizeof(*expected_reply_actor),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(expected_reply_actor!=MAP_FAILED);atomic_init(expected_reply_actor,0);
 struct imortal_receiver_result_claim claim={.started_at=1000,.message={.started_at=1000}};memset(claim.parent_nonce,12,32);memset(claim.channel_binding,13,32);struct imortal_receiver_message *m=&claim.message;
 memset(m->workload,1,32);memset(m->peer_digest,2,32);memset(m->account,3,32);memset(m->session,4,32);fixture_frame(m->frame_sha256);memset(m->nonce,6,32);memset(m->request_id,7,16);memset(m->role_bindings[0],8,32);memset(m->role_bindings[1],9,32);
 uint8_t encoded_claim[352],expected_claim[352];assert(imortal_receiver_principal_claim(&claim,encoded_claim));
 FILE *public_input=fopen(IMORTAL_PRINCIPAL_FIXTURE_PATH,"rb");assert(public_input&&fread(expected_claim,1,352,public_input)==352&&fread(projection.projection,1,1296,public_input)==1296&&fread(projection.profile.public_key_der,1,91,public_input)==91&&fgetc(public_input)==EOF&&!fclose(public_input));assert(!memcmp(encoded_claim,expected_claim,352));
 projection.profile.public_key_length=91;strcpy(projection.profile.key_version,"projects/fixture/locations/global/keyRings/fixture/cryptoKeys/model-principal/cryptoKeyVersions/1");projection.clock=projection_clock;projection.admission=projection_admission;projection.current=projection_current;
 if(suite_case==28)projection.projection[1295]^=1;
 if(suite_case==29)projection.profile.key_version[strlen(projection.profile.key_version)-1]='2';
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
 start_node();assert(!socketpair(AF_UNIX,(suite_case==55?SOCK_STREAM:SOCK_SEQPACKET)|SOCK_CLOEXEC,0,bootstrap_pair));assert(bootstrap_pair[0]==9&&bootstrap_pair[1]==11);assert(!setsockopt(bootstrap_pair[0],SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
 struct worker w={.owner=getpid(),.claim=claim,.a={a[0],a[1]},.root=root};w.mapper=projection;w.mapper.context=&w;struct stat bootstrap_stat;assert(!fstat(bootstrap_pair[0],&bootstrap_stat));
 w.bootstrap=(struct imortal_receiver_result_channel){.version=1,.creator_pid=getpid(),.actor_pid=getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=bootstrap_stat.st_dev,.inode=bootstrap_stat.st_ino};memset(w.bootstrap.binding,13,32);
 if(suite_case==32)w.mapper.profile=root;
 if(suite_case==33||suite_case==34){unsigned k=suite_case-33;memcpy(w.mapper.profile.public_key_der,a[k].public_key_der,a[k].public_key_length);w.mapper.profile.public_key_length=a[k].public_key_length;}
 if(suite_case==35)w.mapper.current=NULL;
 if(suite_case==36)w.mapper.projection[20]=1;
 memcpy(w.wire,wire,521);assert(!fstat(3,&w.result)&&!fstat(7,&w.control));
 pid_t producer=fork();assert(producer>=0);
 if(!producer){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==w.owner);close(3);close(5);close(6);close(7);close(8);close(10);close(bootstrap_pair[0]);close(bootstrap_pair[1]);char trigger;
 if(recv(4,&trigger,1,0)!=1)_exit(0);
 if(scenario==46)stall();
 if(scenario==44)wire[456]^=1;
 ssize_t n=send(4,wire,520,MSG_NOSIGNAL);(void)n;_exit(0);}w.producer=producer;
 pid_t node=fork();assert(node>=0);
 if(!node){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==w.owner);client(8,&claim);}int relay_actor=0;for(unsigned i=0;i<5000&&!relay_actor;i++){relay_actor=atomic_load_explicit(expected_relay_actor,memory_order_acquire);if(!relay_actor)usleep(1000);}assert(relay_actor>0);w.client=relay_actor;
 for(int fd=0;fd<3;fd++)assert(dup2(5,fd)==fd);
 assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
 struct imortal_provider_supervision supervision={0};host_supervision=&supervision;int completed=imortal_provider_supervise(&supervision,(scenario>=46&&scenario<=49)?250:10000,entry,prepare_parent,&w);
 assert(completed==!(scenario>=46&&scenario<=49));
 if(supervision.child.pid>0&&!supervision.retirement.reaped){struct pollfd ready={.fd=supervision.child.pidfd,.events=POLLIN};assert(poll(&ready,1,3000)==1);assert(waitpid(supervision.child.pid,NULL,0)==supervision.child.pid);close(supervision.child.pidfd);close(supervision.child.bootstrap);}
 int status;assert(waitpid(node,&status,0)==node);assert(WIFEXITED(status)&&WEXITSTATUS(status)==0);kill(producer,SIGKILL);assert(waitpid(producer,NULL,0)==producer);assert(waitpid(actual_node_pid,&status,0)==actual_node_pid);assert(WIFEXITED(status)&&WEXITSTATUS(status)==0);return 0;
}
