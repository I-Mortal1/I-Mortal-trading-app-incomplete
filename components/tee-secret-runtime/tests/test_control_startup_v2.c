#define _GNU_SOURCE
#define main original_result_fixture_main
#include "test_receiver_result.c"
#undef main
#include "../control_startup_v2.h"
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
static void principal_sign(EVP_PKEY *key,const struct imortal_registry_profile *profile,struct imortal_registry_receipt *ack){
 char engine[65],nonce[65],request[65],payload[1024],domain[1024],payload_hex[65],key_hex[65];uint8_t hash[32],fingerprint[32];hex32(ack->engine_binding,engine);hex32(ack->nonce,nonce);hex32(ack->request_digest,request);
 int n=snprintf(payload,sizeof(payload),"{\"action\":\"current\",\"engine_binding\":\"%s\",\"expires_at\":%" PRIu64 ",\"issued_at\":%" PRIu64 ",\"nonce\":\"%s\",\"protocol\":\"imortal-native-reference-receipt-v1\",\"request_digest\":\"%s\",\"result\":true}",engine,ack->expires_at,ack->issued_at,nonce,request);assert(n>0&&(size_t)n<sizeof(payload)&&SHA256((const uint8_t *)payload,(size_t)n,hash)&&SHA256(profile->public_key_der,profile->public_key_length,fingerprint));hex32(hash,payload_hex);hex32(fingerprint,key_hex);
 n=snprintf(domain,sizeof(domain),"{\"algorithm\":\"EC_SIGN_P256_SHA256\",\"key_fingerprint\":\"%s\",\"key_version\":\"%s\",\"payload_sha256\":\"%s\",\"protocol\":\"imortal-protected-signature-v2\",\"role\":\"checkpoint\"}",key_hex,profile->key_version,payload_hex);assert(n>0&&(size_t)n<sizeof(domain));raw_sign(key,(const uint8_t *)domain,(size_t)n,ack->signature);
}
static unsigned scenario,send_calls,suite_case;
static struct imortal_receiver_principal_mapper projection;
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
struct worker {unsigned configuration_queries;uint8_t configuration_hash[32],configuration_policy[32],approved_hash[32];struct imortal_control_startup_v2_ports *original_host_ports;struct imortal_receiver_principal_mapper mapper;int endpoints[6],peers[6];struct imortal_receiver_result_channel bootstrap;unsigned bootstrap_queries;uint8_t bootstrap_packet[1337];struct imortal_control_descriptor_v2 descriptors;pid_t owner,producer,client;struct stat result,control;struct imortal_receiver_result_claim claim;struct imortal_provider_authority a[2];struct imortal_registry_profile root;uint8_t wire[521];unsigned mappings;struct ports ports;};
static int projection_clock(uint64_t *now,void *opaque){struct worker *w=opaque;*now=suite_case==41?1010:w->ports.now;return 1;}
static int projection_admission(struct imortal_registry_profile p,void *opaque){(void)opaque;return suite_case!=40&&p.public_key_length==projection.profile.public_key_length&&!memcmp(p.public_key_der,projection.profile.public_key_der,p.public_key_length);}
static int projection_current(struct imortal_receiver_result_claim c,const uint8_t digest[32],void *opaque){
 struct worker *w=opaque;w->mappings++;struct imortal_registry_challenge expected;
 if(suite_case==29||(suite_case==30&&w->mappings>1))return 0;
 if(suite_case==37)mode=25;
 if(suite_case==38)close(10);
 if(suite_case==39)stall();
 return c.message.account[0]==3&&imortal_receiver_principal_challenge(&w->claim,projection.projection,1296,&expected)&&!memcmp(expected.request_digest,digest,32);
}
static int bootstrap_current(struct imortal_receiver_result_channel b,struct imortal_receiver_result_claim c,void *opaque){
 struct worker *w=opaque;w->bootstrap_queries++;assert(b.actor_pid>0&&c.message.account[0]==3);
 if(suite_case==53||(suite_case==54&&w->bootstrap_queries>1))return 0;
 if(suite_case==55)close(10);
 if(suite_case==56)memset(&w->descriptors,0,sizeof(w->descriptors));
 if(suite_case==57)stall();
 if(suite_case==63)w->mapper.projection[1295]^=1;
 if(suite_case==64)monotonic_fault=3;
 if(suite_case==81&&w->bootstrap_queries==1)usleep(100000);
 if(suite_case==67||(suite_case==68&&w->bootstrap_queries==5))usleep(300000);
 if(suite_case==70){assert(imortal_control_startup_v2_step()==-1);assert(!imortal_control_startup_v2_begin(NULL,NULL,NULL));}
 return 1;
}
static int configuration_current(struct imortal_control_bootstrap_v2 c,const uint8_t digest[32],void *opaque){
 struct worker *w=opaque;w->configuration_queries++;assert(c.base.claim.message.account[0]==3&&!memcmp(digest,w->approved_hash,32));
 if(suite_case==71||(suite_case==72&&w->configuration_queries>1))return 0;
 if(suite_case==73)close(10);
 if(suite_case==80)memset(w->original_host_ports,0,sizeof(*w->original_host_ports));
 if(suite_case==81)usleep(100000);
 if(suite_case==82)stall();
 if(suite_case==84){assert(imortal_control_startup_v2_step()==-1);assert(!imortal_control_startup_v2_begin(NULL,NULL,NULL));}
 if(suite_case==85){w->configuration_hash[0]^=1;w->configuration_policy[0]^=1;}
 if(suite_case==86)monotonic_fault=3;
 if(suite_case==87)((uint8_t *)digest)[0]^=1;
 if(suite_case==89){int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(fd>=0&&dup2(fd,9)==9);if(fd!=9)close(fd);}
 return 1;
}
static void encode_profile(uint8_t *out,const struct imortal_registry_profile *p){assert(p->public_key_length==91);memcpy(out,p->public_key_der,91);size_t n=strlen(p->key_version);assert(n>0&&n<512);be(out+96,n,2);memcpy(out+98,p->key_version,n);}
static void configuration_file(struct worker *w,unsigned timeout){
 uint8_t bytes[2528]={0};memcpy(bytes,"IMCF0002",8);be(bytes+8,timeout,4);memset(bytes+16,99,32);assert(imortal_receiver_principal_claim(&w->claim,bytes+48));
 for(unsigned i=0;i<5;i++){
  const struct imortal_receiver_result_channel *c=i<4?&w->descriptors.existing[i]:&w->bootstrap;uint8_t *out=bytes+400+i*96;
  unsigned kind=i==2||i==3?(unsigned)w->descriptors.services[i-2]:2;be(out,c->version,4);be(out+4,kind,4);be(out+8,(uint64_t)c->creator_pid,4);be(out+12,(uint64_t)c->actor_pid,4);be(out+16,c->creator_uid,4);be(out+20,c->actor_uid,4);be(out+24,c->creator_gid,4);be(out+28,c->actor_gid,4);be(out+32,c->device,8);be(out+40,c->inode,8);memcpy(out+48,c->binding,32);
 }
 for(unsigned i=0;i<2;i++){const struct imortal_provider_authority *a=&w->a[i];uint8_t *out=bytes+880+i*144;assert(a->public_key_length==91);be(out,a->role,4);be(out+8,a->version,8);memcpy(out+16,a->fingerprint,32);memcpy(out+48,a->public_key_der,91);}
 encode_profile(bytes+1168,&w->root);encode_profile(bytes+1792,&w->mapper.profile);
 const struct imortal_control_authority_channel *a=&w->descriptors.authority;uint8_t *out=bytes+2416;be(out,a->version,4);be(out+4,a->role,4);be(out+8,a->timeout_ms,4);be(out+12,a->creator_pid,4);be(out+16,a->creator_uid,4);be(out+20,a->creator_gid,4);be(out+24,a->device,8);be(out+32,a->inode,8);memcpy(out+40,a->scope_binding,32);
 if(suite_case==77)memcpy(bytes,"IMCF0001",8);
 if(suite_case==88)bytes[2488]=1;
 assert(SHA256(bytes,sizeof(bytes),w->configuration_hash));memcpy(w->approved_hash,w->configuration_hash,32);memcpy(w->configuration_policy,bytes+16,32);
 if(suite_case==74)w->configuration_hash[0]^=1;
 if(suite_case==75)w->configuration_policy[0]^=1;
 int source=memfd_create("public-v2-control-config",MFD_ALLOW_SEALING);assert(source>=8);assert(write(source,bytes,sizeof(bytes))==(ssize_t)sizeof(bytes));assert(dup2(source,9)==9);if(source!=9)close(source);
 if(suite_case!=76)assert(!fcntl(9,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL));
 const int retained[]={3,4,5,6,7,10};for(unsigned i=0;i<6;i++)if(fcntl(retained[i],F_GETFD)>=0)assert(!fcntl(retained[i],F_SETFD,suite_case==78&&retained[i]==10?FD_CLOEXEC:0));
}
static int bootstrap_denial(void){return (suite_case>=42&&suite_case<=64&&suite_case!=56&&suite_case!=63)||suite_case==67||suite_case==68||suite_case==69||(suite_case>=71&&suite_case!=80&&suite_case!=84&&suite_case!=85);}
static int entry(void *opaque){
 struct worker *w=opaque;const int fixed[]={3,4,5,6,10,7};for(unsigned i=0;i<6;i++)assert(dup3(w->endpoints[i],fixed[i],O_CLOEXEC)==fixed[i]);for(unsigned i=0;i<6;i++){close(w->endpoints[i]);close(w->peers[i]);}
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
 if(scenario==51)assert(!imortal_receiver_principal_control_v2_begin(&w->descriptors,&w->claim,w->a,&w->root,&ports,&w->mapper));
 if(suite_case==58){assert(dup3(10,7,O_CLOEXEC)==7);w->bootstrap.device=w->descriptors.authority.device;w->bootstrap.inode=w->descriptors.authority.inode;}
 else if(scenario==57)close(10);
 if(suite_case==59)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==8);
 if(suite_case==61){int zero=0;assert(!setsockopt(7,SOL_SOCKET,SO_PASSCRED,&zero,sizeof(zero)));}
 if(suite_case==62)w->descriptors.authority.timeout_ms=500;
 if(suite_case==60)assert(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==0);else assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
 unsigned timeout=suite_case==42||suite_case==67||suite_case==68?250:15000;
 if(suite_case==81)timeout=250;
 configuration_file(w,timeout);
 struct imortal_control_startup_v2_ports host_ports={.configuration_current=configuration_current,.configuration_context=w,.lease=ports,.principal_clock=w->mapper.clock,.principal_admission=w->mapper.admission,.principal_current=w->mapper.current,.principal_context=w,.publisher_current=bootstrap_current,.publisher_context=w};w->original_host_ports=&host_ports;
 if(suite_case==79)host_ports.configuration_current=NULL;
 if(suite_case==83)host_ports.principal_current=NULL;
 int staged=imortal_control_startup_v2_begin(w->configuration_hash,w->configuration_policy,&host_ports),begun=0;
 assert(fcntl(9,F_GETFD)==-1);
 if(suite_case==81)assert(w->configuration_queries==2&&w->bootstrap_queries==1);
 if(staged){
  if(suite_case==0){uint8_t peek[1336];assert(recv(7,peek,sizeof(peek),MSG_PEEK|MSG_DONTWAIT)==1336&&!memcmp(peek,w->bootstrap_packet,1336));}
  unsigned pending=0;int status=0;
  for(unsigned i=0;i<1025&&!status;i++){status=imortal_control_startup_v2_step();if(!status){pending++;if(suite_case==66&&pending==1)assert(send(3,"R",1,MSG_NOSIGNAL)==1);usleep(1000);}}
  assert(status==1||status==-1);begun=status==1;
  if(suite_case==66)assert(pending>0);
  assert(imortal_control_startup_v2_step()==-1);
 }
 assert(fcntl(7,F_GETFD)==-1);
 if(bootstrap_denial()){assert(!begun);assert(!imortal_control_startup_v2_begin(w->configuration_hash,w->configuration_policy,&host_ports));return 1;}
 if(scenario==19||scenario==20||scenario==21||scenario==22||scenario==23||scenario==50||scenario==57||(suite_case>=31&&suite_case<=35)){assert(!begun);return 1;}
 assert(begun);if(suite_case==36)w->mapper.projection[1295]^=1;
 if(scenario==53){assert(imortal_receiver_principal_control_v2_close());return 1;}
 if(scenario==54)close(10);
 if(scenario==56)memset(&w->descriptors,0,sizeof(w->descriptors));
 assert(send(3,"G",1,MSG_NOSIGNAL)==1);int result=0;
 for(unsigned i=0;i<8194;i++){result=imortal_receiver_principal_control_v2_step();
 if(result<0||result==2)break;
 usleep(1000);}
 int success=(scenario==0||scenario==1||scenario==29||scenario==37||scenario==51||scenario==52||scenario==56)&&!(suite_case>=27&&suite_case<=35)&&(suite_case<37||suite_case==56||suite_case==63||suite_case==65||suite_case==66||suite_case==70||suite_case==80||suite_case==84||suite_case==85);
 assert(result==(success?2:-1));
 if(scenario==37)assert(send_calls==6);
 if((scenario>=24&&scenario<=40)||scenario==45)assert(w->ports.used);
 
 for(int fd=7;fd<256;fd++)if(fd!=10)assert(fcntl(fd,F_GETFD)==-1);
 assert(imortal_receiver_principal_control_v2_close());assert(!imortal_receiver_principal_control_v2_begin(&w->descriptors,&w->claim,w->a,&w->root,&ports,&w->mapper));return 1;
}
static int prepare_parent(void *opaque){struct worker *w=opaque;for(unsigned i=0;i<6;i++){close(w->endpoints[i]);close(w->peers[i]);}return 1;}
static void client(int fd,const struct imortal_receiver_result_claim *claim){

 if(scenario==15)_exit(0);
 unsigned fail_at=1;
 if((scenario==0||scenario==1||scenario==29||scenario==37||scenario==51||scenario==52||scenario==56)&&!(suite_case>=27&&suite_case<=35)&&(suite_case<37||suite_case==56||suite_case==63||suite_case==65||suite_case==66||suite_case==70||suite_case==80||suite_case==84||suite_case==85))fail_at=99;
 if((suite_case>=27&&suite_case<=30)||(suite_case>=37&&suite_case<=41))fail_at=3;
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
int main(int argc,char **argv){assert(argc==2);suite_case=(unsigned)atoi(argv[1]);const unsigned scenarios[]={0,1,2,3,5,16,17,18,19,21,23,37,38,39,40,42,44,45,46,48,49,51,52,53,54,56,57};scenario=suite_case<27?scenarios[suite_case]:0;mode=0;stall_checkpoint=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(stall_checkpoint!=MAP_FAILED);*stall_checkpoint=0;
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

 EVP_PKEY *principal_key=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");assert(principal_key);uint8_t *public_at=projection.profile.public_key_der;int public_length=i2d_PUBKEY(principal_key,&public_at);assert(public_length>0&&public_length<=128);projection.profile.public_key_length=(size_t)public_length;
 strcpy(projection.profile.key_version,"projects/fixture/locations/global/keyRings/fixture/cryptoKeys/model-principal/cryptoKeyVersions/1");
 struct imortal_receiver_principal ids={0};strcpy(ids.account,"account");strcpy(ids.agent,"agent");strcpy(ids.device,"device");strcpy(ids.session,"session");assert(imortal_receiver_control_encode(3,1,1010000,&claim,&ids,projection.projection));
 struct imortal_registry_challenge pq;assert(imortal_receiver_principal_challenge(&claim,projection.projection,1296,&pq));struct imortal_registry_receipt pr={.action=IMORTAL_REGISTRY_CURRENT,.result=1,.issued_at=1000,.expires_at=1010};memcpy(pr.engine_binding,pq.engine_binding,32);memcpy(pr.nonce,pq.nonce,32);memcpy(pr.request_digest,pq.request_digest,32);principal_sign(principal_key,&projection.profile,&pr);EVP_PKEY_free(principal_key);
 uint8_t *record=projection.projection+1112;be(record,pr.action,4);be(record+4,pr.result,4);memcpy(record+8,pr.engine_binding,32);memcpy(record+40,pr.nonce,32);memcpy(record+72,pr.request_digest,32);be(record+104,pr.issued_at,8);be(record+112,pr.expires_at,8);memcpy(record+120,pr.signature,64);
 projection.clock=projection_clock;projection.admission=projection_admission;projection.current=projection_current;
 if(suite_case==27)projection.projection[1295]^=1;
 if(suite_case==28)projection.profile.key_version[strlen(projection.profile.key_version)-1]='2';
 for(unsigned i=0;i<3;i++)EVP_PKEY_free(keys[i]);


 struct worker w={.owner=getpid(),.claim=claim,.a={a[0],a[1]},.root=root};memcpy(w.wire,wire,521);w.descriptors.version=2;w.mapper=projection;w.mapper.context=&w;
 if(suite_case==31)w.mapper.profile=root;
 if(suite_case==32||suite_case==33){unsigned k=suite_case-32;memcpy(w.mapper.profile.public_key_der,a[k].public_key_der,a[k].public_key_length);w.mapper.profile.public_key_length=a[k].public_key_length;}
 if(suite_case==34)w.mapper.current=NULL;
 if(suite_case==35)w.mapper.projection[20]=1;
 w.descriptors.services[0]=w.descriptors.services[1]=scenario==52?IMORTAL_CONTROL_SEQPACKET:IMORTAL_CONTROL_STREAM;
 for(unsigned i=0;i<6;i++){
  int kind=i<2||i>=4||scenario==52?SOCK_SEQPACKET:SOCK_STREAM,pair[2];
  assert(!socketpair(AF_UNIX,kind|SOCK_CLOEXEC|(i==4?SOCK_NONBLOCK:0),0,pair));
  if(kind==SOCK_SEQPACKET){int yes=1;assert(!setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));}
  if(i==4){struct timeval t={1,0};assert(!setsockopt(pair[0],SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));assert(!setsockopt(pair[0],SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));}
  w.endpoints[i]=fcntl(pair[0],F_DUPFD_CLOEXEC,20);w.peers[i]=fcntl(pair[1],F_DUPFD_CLOEXEC,20);assert(w.endpoints[i]>=20&&w.peers[i]>=20);close(pair[0]);close(pair[1]);
  struct stat st;assert(!fstat(w.endpoints[i],&st));
  if(i<4){w.descriptors.existing[i]=(struct imortal_receiver_result_channel){.version=1,.creator_pid=getpid(),.actor_pid=getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=st.st_dev,.inode=st.st_ino};memset(w.descriptors.existing[i].binding,i<2?13:(int)i+13,32);}
  else if(i==4){w.descriptors.authority=(struct imortal_control_authority_channel){.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.device=st.st_dev,.inode=st.st_ino};memset(w.descriptors.authority.scope_binding,19,32);}
  else{w.bootstrap=(struct imortal_receiver_result_channel){.version=1,.creator_pid=getpid(),.actor_pid=getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=st.st_dev,.inode=st.st_ino};memset(w.bootstrap.binding,13,32);}
 }

 uint8_t claim_bytes[352];assert(imortal_receiver_principal_claim(&claim,claim_bytes));memcpy(w.bootstrap_packet,"IMPB0001",8);assert(SHA256(claim_bytes,352,w.bootstrap_packet+8));memcpy(w.bootstrap_packet+40,projection.projection,1296);
 if(suite_case==35)w.bootstrap_packet[60]=1;
 if(suite_case==43)w.bootstrap.actor_pid++;
 if(suite_case==44)w.bootstrap.creator_pid++;
 if(suite_case==45)w.bootstrap.binding[0]^=1;
 if(suite_case==48)w.bootstrap_packet[0]^=1;
 if(suite_case==49)w.bootstrap_packet[8]^=1;
 if(suite_case!=42&&suite_case!=66&&suite_case!=69){
  if(suite_case==50||suite_case==51){unsigned count=suite_case==50?1:64;struct iovec io={w.bootstrap_packet,1336};char control[CMSG_SPACE(64*sizeof(int))]={0};struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,.msg_controllen=CMSG_SPACE(count*sizeof(int))};struct cmsghdr *h=CMSG_FIRSTHDR(&msg);h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(count*sizeof(int));for(unsigned j=0;j<count;j++)memcpy((uint8_t *)CMSG_DATA(h)+j*sizeof(int),&w.peers[5],sizeof(int));assert(sendmsg(w.peers[5],&msg,MSG_NOSIGNAL)==1336);}
  else{size_t size=suite_case==46?1335:suite_case==47?1337:1336;assert(send(w.peers[5],w.bootstrap_packet,size,MSG_NOSIGNAL)==(ssize_t)size);}
 }
 if(suite_case==52)assert(send(w.peers[5],"X",1,MSG_NOSIGNAL)==1);
 assert(!fstat(w.endpoints[0],&w.result)&&!fstat(w.endpoints[1],&w.control));
 pid_t producer=fork();assert(producer>=0);
 if(!producer){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==w.owner);for(unsigned i=0;i<6;i++){close(w.endpoints[i]);if(i&&!(suite_case==66&&i==5))close(w.peers[i]);}int fd=w.peers[0];char trigger;
 if(suite_case==66){assert(recv(fd,&trigger,1,0)==1&&trigger=='R');assert(send(w.peers[5],w.bootstrap_packet,1336,MSG_NOSIGNAL)==1336);close(w.peers[5]);}
 if(recv(fd,&trigger,1,0)!=1)_exit(0);
 if(scenario==46)stall();
 if(scenario==44)wire[456]^=1;
 ssize_t n=send(fd,wire,520,MSG_NOSIGNAL);(void)n;_exit(0);}w.producer=producer;if(suite_case==66)w.bootstrap.actor_pid=producer;
 pid_t node=fork();assert(node>=0);
 if(!node){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==w.owner);for(unsigned i=0;i<6;i++){close(w.endpoints[i]);if(i!=1)close(w.peers[i]);}client(w.peers[1],&claim);}w.client=node;
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=0);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);if(null>2)close(null);

 assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
 struct imortal_provider_supervision supervision={0};int completed=imortal_provider_supervise(&supervision,((scenario>=46&&scenario<=49)||suite_case==39||suite_case==57||suite_case==82)?2000:5000,entry,prepare_parent,&w);
 assert(completed==!((scenario>=46&&scenario<=49)||suite_case==39||suite_case==57||suite_case==82));if((scenario>=46&&scenario<=49)||suite_case==39||suite_case==57||suite_case==82)assert(*stall_checkpoint==1);
 if(supervision.child.pid>0&&!supervision.retirement.reaped){struct pollfd ready={.fd=supervision.child.pidfd,.events=POLLIN};assert(poll(&ready,1,3000)==1);assert(waitpid(supervision.child.pid,NULL,0)==supervision.child.pid);close(supervision.child.pidfd);close(supervision.child.bootstrap);}
 int status;assert(waitpid(node,&status,0)==node);assert(WIFEXITED(status)&&WEXITSTATUS(status)==0);kill(producer,SIGKILL);assert(waitpid(producer,NULL,0)==producer);assert(!munmap((void *)stall_checkpoint,4096));return 0;
}
