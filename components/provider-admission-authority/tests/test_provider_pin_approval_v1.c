#define _GNU_SOURCE
#include "admission_capsule_python_v1.h"
#include "provider_pin_ipc_v1.h"
#include "provider_host_v1.h"
#include "runtime_guard.h"
#include <assert.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
/* I_Mortal public-only transcript fixture. Profile/currentness/nonce state here
 * are synthetic, not independently enrolled production services. */
static uint64_t get(const uint8_t *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v=(v<<8)|p[i];return v;}
struct context {unsigned mode,clocks,currents,consumes;int used;struct imortal_provider_pin_profile_v1 *profile;struct imortal_admission_capsule_pin_v1 *pin,*output;};
static int clock_port(uint64_t *now,void *v){struct context *c=v;c->clocks++;*now=c->mode==20&&c->clocks>1?999:1001;return c->mode==27?2:1;}
static int current_port(struct imortal_provider_authority a,struct imortal_provider_request q,void *v){
 struct context *c=v;c->currents++;assert(a.role==q.role);
 if((c->mode==16&&c->currents==1)||(c->mode==17&&c->currents==3)||(c->mode==31&&c->currents==5))return 0;
 if(c->mode==21&&c->currents==1)usleep(600000);
 if(c->mode==22){c->profile->scope[0]^=1;c->pin->inode++;}
 if(c->mode==23){memset(c->output,0xaa,sizeof(*c->output));return 0;}
 return c->mode==26?2:1;
}
static int consume_port(struct imortal_provider_request a,struct imortal_provider_request b,uint64_t expires,void *v){
 struct context *c=v;c->consumes++;assert(a.role==1&&b.role==2&&expires==1015);
 if(c->used||c->mode==18)return 0;
 c->used=1;
 if(c->mode==32)usleep(600000);
 return c->mode==19?-1:1;
}
/* Kernel IPC fixtures below use a mock broker decision, NOT the guarded
 * crypto verifier. They prove transport/authentication only, not live approval. */
static void put(uint8_t *p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++)p[n-1-i]=(uint8_t)(v>>(8*i));}
struct ipc_context {unsigned mode,calls;struct imortal_provider_pin_channel_v1 *channel;struct imortal_admission_capsule_pin_v1 *pin,*out;};
static void replace_socket_signal(int signal_number){(void)signal_number;if(syscall(SYS_close,5)||syscall(SYS_dup3,3,5,O_CLOEXEC)!=5)_exit(127);}
static int channel_current(struct imortal_provider_pin_channel_v1 c,struct imortal_admission_capsule_pin_v1 p,void *v){
 struct ipc_context *x=v;x->calls++;assert(c.peer_pid==(uint32_t)getppid()&&p.device&&p.inode);
 if((x->mode==41&&x->calls==1)||(x->mode==42&&x->calls==2)||(x->mode==43&&x->calls==3))return 0;
 if(x->mode==58){x->channel->cookie++;x->pin->inode++;}
 if(x->mode==59){memset(x->out,0xaa,sizeof(*x->out));return 0;}
 if(x->mode==64&&x->calls==1){assert(!syscall(SYS_close,5)&&syscall(SYS_dup3,3,5,O_CLOEXEC)==5);}
 if(x->mode==65&&x->calls==1)assert(!syscall(SYS_close,5));
 if(x->mode==66&&x->calls==1)usleep(600000);
 if(x->mode==67)return 2;
 if(x->mode==69&&x->calls==3)assert(!raise(SIGUSR1));
 return 1;
}
/* Fixture-owned FD slots are intentionally reused; explicit kernel close avoids
 * the analyzer treating a later reopened slot as the earlier handle. */
static int fixture_close(int fd){return (int)syscall(SYS_close,fd);}
static int fixture_socket(int domain,int type,int protocol){return (int)syscall(SYS_socket,domain,type,protocol);}
static int fixture_pair(int domain,int type,int protocol,int pair[2]){return (int)syscall(SYS_socketpair,domain,type,protocol,pair);}
static int fixture_accept(int fd,struct sockaddr *address,socklen_t *size,int flags){return (int)syscall(SYS_accept4,fd,address,size,flags);}
static int fixture_dup(int source,int target,int flags){return (int)syscall(SYS_dup3,source,target,flags);}
static int fixture_open(const char *path,int flags){return (int)syscall(SYS_openat,AT_FDCWD,path,flags,0);}
struct scoped_open_context {struct ipc_context ipc;struct sockaddr_un path;socklen_t path_length;unsigned opens;};
static int scoped_fixture_open(struct imortal_admission_capsule_pin_v1 pin,void *v,struct imortal_provider_pin_channel_v1 *out){
 struct scoped_open_context *x=v;x->opens++;assert(pin.device&&pin.inode&&x->opens==1);int fd=fixture_socket(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0);assert(fd==5);int yes=1;assert(!setsockopt(5,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes))&&!connect(5,(struct sockaddr *)&x->path,x->path_length));
 struct stat metadata;assert(!fstat(5,&metadata));*out=(struct imortal_provider_pin_channel_v1){.device=(uint64_t)metadata.st_dev,.inode=metadata.st_ino,.peer_pid=(uint32_t)getppid(),.peer_uid=getuid(),.peer_gid=getgid()};out->enrollment[0]=1;socklen_t size=sizeof(out->cookie);assert(!getsockopt(5,SOL_SOCKET,SO_COOKIE,&out->cookie,&size));return 1;
}
static int ipc_case(unsigned mode,struct imortal_provider_pin_profile_v1 *profile,int owned){
 int listener=fixture_socket(AF_INET,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);assert(listener==3);
 struct sockaddr_in address={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};socklen_t size=sizeof(address);
 assert(!bind(listener,(struct sockaddr *)&address,sizeof(address))&&!listen(listener,1)&&!getsockname(listener,(struct sockaddr *)&address,&size));
 int tcp=fixture_socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);assert(tcp==4&&!connect(tcp,(struct sockaddr *)&address,sizeof(address)));
 int accepted=fixture_accept(listener,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);assert(accepted==5);
 int pair[2];assert(!fixture_pair(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair)&&pair[0]==6&&pair[1]==7);
 int yes=1;assert(!setsockopt(7,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes))&&!setsockopt(6,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
 pid_t parent=getpid(),child=fork();assert(child>=0);
 if(!child){
  assert(!fixture_close(6)&&!fixture_close(3)&&!fixture_close(4));assert(fixture_dup(accepted,3,O_CLOEXEC)==3&&!fixture_close(accepted));assert(fixture_dup(7,5,O_CLOEXEC)==5&&!fixture_close(7));
  struct stat socket_id;assert(!fstat(3,&socket_id));
  struct imortal_admission_capsule_pin_v1 pin={0};uint8_t *r=pin.expected.bytes;memcpy(r,"IMAH0001",8);
  put(r+8,(uint64_t)socket_id.st_dev,8);put(r+16,socket_id.st_ino,8);put(r+24,getuid(),4);put(r+28,getgid(),4);put(r+32,AF_INET,4);
  struct sockaddr_in local,peer;socklen_t n=sizeof(local);assert(!getsockname(3,(struct sockaddr *)&local,&n));n=sizeof(peer);assert(!getpeername(3,(struct sockaddr *)&peer,&n));
  put(r+36,ntohs(local.sin_port),4);put(r+40,ntohs(peer.sin_port),4);memcpy(r+48,&local.sin_addr,4);memcpy(r+64,&peer.sin_addr,4);memcpy(r+80,profile->scope,32);
  struct timespec now;assert(!clock_gettime(CLOCK_MONOTONIC,&now));uint64_t start=(uint64_t)now.tv_sec*1000000000+(uint64_t)now.tv_nsec;
  put(r+112,start,8);put(r+120,start+500000000,8);put(r+128,(uint32_t)getpid(),4);put(r+136,profile->time_namespace_device,8);put(r+144,profile->time_namespace_inode,8);
  profile->receiver_pid=(uint32_t)getpid();profile->origin_uid=getuid();profile->origin_gid=getgid();
  int fd=memfd_create("public-ipc-fixture",MFD_CLOEXEC|MFD_ALLOW_SEALING);assert(fd==4&&write(fd,r,192)==192&&!fchmod(fd,0400)&&!fcntl(fd,F_ADD_SEALS,15));
  int reader=fixture_open("/proc/self/fd/4",O_RDONLY|O_CLOEXEC|O_NONBLOCK);assert(reader==6&&fixture_dup(reader,4,O_CLOEXEC)==4&&!fixture_close(reader));
  struct stat file_id,channel_id;assert(!fstat(4,&file_id)&&!fstat(5,&channel_id));pin.device=(uint64_t)file_id.st_dev;pin.inode=file_id.st_ino;
  struct imortal_provider_pin_channel_v1 c={.device=(uint64_t)channel_id.st_dev,.inode=channel_id.st_ino,.peer_pid=(uint32_t)parent,.peer_uid=getuid(),.peer_gid=getgid()};c.enrollment[0]=1;
  n=sizeof(c.cookie);assert(!getsockopt(5,SOL_SOCKET,SO_COOKIE,&c.cookie,&n));
  int null=fixture_open("/dev/null",O_RDWR|O_CLOEXEC);assert(null==6);for(int i=0;i<3;i++)assert(dup2(null,i)==i);assert(!fixture_close(null));
  assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)&&!prctl(PR_SET_DUMPABLE,0));
  if(mode==37)c.cookie++;
  if(mode==38)c.peer_pid++;
  if(mode==39)c.peer_uid++;
  if(mode==54){int no=0;assert(!setsockopt(5,SOL_SOCKET,SO_PASSCRED,&no,sizeof(no)));}
  if(mode==55)assert(!fcntl(5,F_SETFD,0));
  if(mode==56)assert(fixture_dup(5,6,O_CLOEXEC)==6);
  if(mode==57){struct sock_filter filter[]={BPF_STMT(BPF_LD|BPF_W|BPF_ABS,0),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getrandom,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EIO),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};struct sock_fprog program={.len=4,.filter=filter};assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));}
  if(mode==68||mode==70){
   struct sock_filter f[]={BPF_STMT(BPF_LD|BPF_W|BPF_ABS,0),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_rt_sigprocmask,0,3),BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SIG_SETMASK,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EIO),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
   if(mode==68)f[3]=(struct sock_filter){.code=BPF_RET|BPF_K,.k=SECCOMP_RET_ERRNO|EIO};
   struct sock_fprog program={.len=6,.filter=f};assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));
  }
  if(mode==69){struct sigaction action={.sa_handler=replace_socket_signal};assert(!sigemptyset(&action.sa_mask)&&!sigaction(SIGUSR1,&action,NULL));}
  if(mode==63)assert(lseek(4,17,SEEK_SET)==17);
  const struct imortal_admission_capsule_pin_v1 initial=pin;struct imortal_admission_capsule_pin_v1 out;memset(&out,0xff,sizeof(out));
  struct ipc_context x={.mode=mode,.channel=&c,.pin=&pin,.out=&out};int (*exchange)(const struct imortal_provider_pin_profile_v1 *,const struct imortal_admission_capsule_pin_v1 *,const struct imortal_provider_pin_channel_v1 *,imortal_provider_pin_channel_current_v1,void *,struct imortal_admission_capsule_pin_v1 *)=owned?imortal_provider_pin_owned_exchange_once_v1:imortal_provider_pin_exchange_once_v1;
  int good=exchange(profile,&pin,&c,mode==40?NULL:channel_current,&x,&out);
  int success=mode==36||mode==58||mode==62||mode==63;assert(good==success);
  if(success)assert(!memcmp(&out,&initial,sizeof(out))&&x.calls==3);
  else {const uint8_t *bytes=(const uint8_t *)&out;for(unsigned i=0;i<sizeof(out);i++)assert(!bytes[i]);}
  assert(fcntl(3,F_GETFD)>=0&&fcntl(4,F_GETFD)>=0);
  if(owned&&mode!=37){errno=0;assert(fcntl(5,F_GETFD)==-1&&errno==EBADF);}else assert(fcntl(5,F_GETFD)>=0);
  if(mode==56)assert(fcntl(6,F_GETFD)>=0);else {errno=0;assert(fcntl(6,F_GETFD)==-1&&errno==EBADF);}
  const int inventory[]={3,4,5,6},closed_inventory[]={3,4,6};
  assert(!imortal_runtime_guard_inherited_descriptors(owned&&mode!=37?closed_inventory:inventory,owned&&mode!=37?(mode==56?3:2):(mode==56?4:3)));
  if(mode==63)assert(lseek(4,0,SEEK_CUR)==17);
  unsigned calls=x.calls;
  if(owned&&mode!=37){assert(fixture_dup(3,5,O_CLOEXEC)==5);struct stat before,after;assert(!fstat(5,&before));memset(&out,0x5a,sizeof(out));assert(!exchange(profile,&pin,&c,channel_current,&x,&out)&&x.calls==calls&&!fstat(5,&after)&&before.st_dev==after.st_dev&&before.st_ino==after.st_ino);const uint8_t *v=(const uint8_t *)&out;for(unsigned i=0;i<sizeof(out);i++)assert(v[i]==0x5a);}
  else assert(!exchange(profile,&pin,&c,channel_current,&x,&out)&&x.calls==calls);
  _exit(0);
 }
 assert(!fixture_close(listener)&&!fixture_close(accepted)&&!fixture_close(7));
 struct pollfd ready={.fd=6,.events=POLLIN};assert(poll(&ready,1,2000)>=0);
 uint8_t request[248]={0};union {struct cmsghdr align;uint8_t bytes[CMSG_SPACE(sizeof(struct ucred))];} credentials={0};
 struct iovec io={request,sizeof(request)};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=credentials.bytes,.msg_controllen=sizeof(credentials.bytes)};
 ssize_t received=recvmsg(6,&message,MSG_DONTWAIT);
 if(received==248){
  struct cmsghdr *h=CMSG_FIRSTHDR(&message);assert(h&&h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_CREDENTIALS);
  struct ucred sender;memcpy(&sender,CMSG_DATA(h),sizeof(sender));assert(sender.pid==child&&get(request+56+128,4)==(uint32_t)child);
  struct imortal_admission_capsule_pin_v1 approved={.device=get(request+40,8),.inode=get(request+48,8)};memcpy(approved.expected.bytes,request+56,192);
  uint8_t reply[81]={0};
  if(mode==60)request[0]^=1;
  if(mode==61)memset(request+8,0,32);
  if(mode==62){uint8_t saved[248];memcpy(saved,request,248);assert(!imortal_provider_pin_reply_encode_v1(request,248,&approved,request)&&!memcmp(saved,request,248));}
  int encoded=imortal_provider_pin_reply_encode_v1(request,248,&approved,reply);assert(encoded==(mode!=60&&mode!=61));
  if(mode==44)reply[8]^=1;
  if(mode==45)reply[40]^=1;
  if(mode==46)reply[79]=1;
  if(mode==47)reply[75]=2;
  if(mode==53)usleep(650000);
  if(mode==50||mode==51){
   int null=fixture_open("/dev/null",O_RDONLY|O_CLOEXEC);assert(null>=3);unsigned count=mode==50?1:32;
   union {struct cmsghdr align;uint8_t bytes[CMSG_SPACE(32*sizeof(int))];} ancillary={0};struct iovec data={reply,80};struct msghdr out={.msg_iov=&data,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=CMSG_SPACE(count*sizeof(int))};
   h=CMSG_FIRSTHDR(&out);h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(count*sizeof(int));int *fds=(int *)CMSG_DATA(h);for(unsigned i=0;i<count;i++)fds[i]=null;
   (void)sendmsg(6,&out,MSG_NOSIGNAL);assert(!fixture_close(null));
  }else if(mode==52){pid_t other=fork();assert(other>=0);if(!other){(void)send(6,reply,80,MSG_NOSIGNAL);_exit(0);}int status;assert(waitpid(other,&status,0)==other&&WIFEXITED(status)&&WEXITSTATUS(status)==0);}
  else {(void)send(6,reply,mode==48?79:(mode==49?81:80),MSG_NOSIGNAL);}
 }
 int status;assert(waitpid(child,&status,0)==child);assert(!fixture_close(tcp)&&!fixture_close(6));
 if(!WIFEXITED(status)||WEXITSTATUS(status)!=(owned&&(mode==64||mode==65||mode==68||mode==69||mode==70)?126:0))fprintf(stderr,"IPC case %u child status %d\n",mode,status);
 assert(WIFEXITED(status)&&WEXITSTATUS(status)==(owned&&(mode==64||mode==65||mode==68||mode==69||mode==70)?126:0));puts("{\"passed\":true}");return 0;
}

/* I_Mortal two-process guarded IPC integration fixture. Public request and
 * receipt pipes are operator-only PRE-GUARD; never a production trust source. */
struct e2e_context {struct context crypto;unsigned scenario,calls;pid_t child;struct imortal_provider_pin_channel_v1 *channel;};
static int e2e_current(struct imortal_provider_pin_channel_v1 c,struct imortal_admission_capsule_pin_v1 pin,void *v){
 struct e2e_context *x=v;x->calls++;assert(c.peer_pid==(uint32_t)x->child&&pin.device&&pin.inode);
 if((x->scenario==3&&x->calls==1)||(x->scenario==4&&x->calls==2)||(x->scenario==5&&x->calls==3))return 0;
 if(x->scenario==13){x->channel->cookie++;x->crypto.pin->inode++;x->crypto.profile->scope[0]^=1;}
 return 1;
}
static void fixture_python_start(void){
 PyConfig config;PyConfig_InitIsolatedConfig(&config);config.site_import=0;config.install_signal_handlers=0;config.write_bytecode=0;
 assert(!PyStatus_Exception(PyConfig_SetBytesString(&config,&config.home,"/opt/imortal-python31216"))&&!PyStatus_Exception(PyConfig_SetBytesString(&config,&config.pycache_prefix,"/tmp/imortal-pin-bridge-cache")));
 PyStatus status=Py_InitializeFromConfig(&config);PyConfig_Clear(&config);assert(!PyStatus_Exception(status)&&Py_IsInitialized()&&PyGILState_Check());
}
struct reader_context {struct imortal_admission_capsule_v1 expected;unsigned mode,calls;};
static int reader_current(struct imortal_admission_capsule_v1 capsule,void *v){struct reader_context *x=v;x->calls++;assert(!memcmp(capsule.bytes,x->expected.bytes,192));if(x->mode==17||(x->mode==20&&x->calls==2))return 0;return x->mode==18?2:1;}
#define E2E_ASSERT(condition) do {if(!(condition))_exit(100+(__LINE__%100));} while(0)
static int e2e_case(unsigned scenario,struct imortal_provider_pin_profile_v1 *profile,int stage){
 int owned=stage!=0;unsigned reader_case=scenario;if(stage>=2&&scenario>=14)scenario=0;
 if(stage==4)E2E_ASSERT(fcntl(20,F_GETFD)>=0&&fcntl(21,F_GETFD)>=0);
 int listener=fixture_socket(AF_INET,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);E2E_ASSERT(listener==3);
 struct sockaddr_in address={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};socklen_t size=sizeof(address);
 E2E_ASSERT(!bind(3,(struct sockaddr *)&address,sizeof(address))&&!listen(3,1)&&!getsockname(3,(struct sockaddr *)&address,&size));
 int tcp=fixture_socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);E2E_ASSERT(tcp==4&&!connect(4,(struct sockaddr *)&address,sizeof(address)));
 int accepted=fixture_accept(3,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);E2E_ASSERT(accepted==5);
 if(stage==4){int pipe[2];E2E_ASSERT(!syscall(SYS_pipe2,pipe,O_CLOEXEC)&&pipe[0]==6&&pipe[1]==7&&fixture_dup(6,22,O_CLOEXEC)==22&&fixture_dup(7,23,O_CLOEXEC)==23&&!fixture_close(6)&&!fixture_close(7));}
 /* Operator-only supervisor retains the live TCP peer while guarded broker
  * closes its copy. It verifies BOTH worker exits outside confinement. */
 if(owned){
  E2E_ASSERT(!prctl(PR_SET_CHILD_SUBREAPER,1,0,0,0));pid_t broker=fork();E2E_ASSERT(broker>=0);
  if(broker){E2E_ASSERT(!fixture_close(3)&&!fixture_close(5));Py_ssize_t tls_response_size=-1;
   if(stage==4){
    E2E_ASSERT(!fixture_close(23)&&!fixture_close(20));uint8_t packet[188];size_t at=0;while(at<188){ssize_t n=read(22,packet+at,188-at);E2E_ASSERT(n>0);at+=(size_t)n;}E2E_ASSERT(!fixture_close(22));fixture_python_start();E2E_ASSERT(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
    PyObject *g=PyDict_New(),*request=PyBytes_FromStringAndSize((const char *)packet,188);E2E_ASSERT(g&&request&&!PyDict_SetItemString(g,"__builtins__",PyEval_GetBuiltins())&&!PyDict_SetItemString(g,"packet",request));Py_DECREF(request);
    const char *client_code="import ssl,socket,os,struct\nctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_3\nctx.load_verify_locations(cafile='/tmp/imortal-public-tls-ca.pem');ctx.load_cert_chain('/proc/self/fd/21');os.close(21)\nctx.set_alpn_protocols([] if TLS_CASE==14 else ['imortal-provider-admission/1'])\nresponse=b''\ntry:\n raw=socket.socket(fileno=os.dup(4));raw.settimeout(6)\n with ctx.wrap_socket(raw,server_hostname='authority.test') as secure:\n  secure.sendall(struct.pack('>I',188)+packet)\n  while len(response)<100:\n   part=secure.recv(100-len(response))\n   if not part:break\n   response+=part\nexcept OSError:pass\n";
    PyObject *mode=PyLong_FromUnsignedLong(reader_case);E2E_ASSERT(mode&&!PyDict_SetItemString(g,"TLS_CASE",mode));Py_DECREF(mode);PyObject *result=PyRun_String(client_code,Py_file_input,g,g);E2E_ASSERT(result);Py_DECREF(result);PyObject *response=PyDict_GetItemString(g,"response");E2E_ASSERT(response&&PyBytes_CheckExact(response));tls_response_size=PyBytes_GET_SIZE(response);if(PyBytes_GET_SIZE(response))E2E_ASSERT(!memcmp(PyBytes_AS_STRING(response)+4,"IMPA0001",8));
   }
   int broker_status,client_status;E2E_ASSERT(waitpid(broker,&broker_status,0)==broker);if(!WIFEXITED(broker_status)||WEXITSTATUS(broker_status))fprintf(stderr,"broker status %d\n",broker_status);E2E_ASSERT(WIFEXITED(broker_status)&&!WEXITSTATUS(broker_status));E2E_ASSERT(waitpid(-1,&client_status,0)>0);if(!WIFEXITED(client_status)||WEXITSTATUS(client_status))fprintf(stderr,"receiver status %d\n",client_status);E2E_ASSERT(WIFEXITED(client_status)&&!WEXITSTATUS(client_status));if(stage==4)E2E_ASSERT(tls_response_size==((reader_case==0||reader_case==13)?100:0));errno=0;E2E_ASSERT(waitpid(-1,&client_status,WNOHANG)==-1&&errno==ECHILD);E2E_ASSERT(!fixture_close(tcp));return 0;}
 }

 int unix_listener=fixture_socket(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0);E2E_ASSERT(unix_listener==6);int passcred=1;E2E_ASSERT(!setsockopt(6,SOL_SOCKET,SO_PASSCRED,&passcred,sizeof(passcred)));
 struct sockaddr_un path={.sun_family=AF_UNIX};int length=snprintf(path.sun_path+1,sizeof(path.sun_path)-1,"imortal-public-e2e-%ld",(long)getpid());E2E_ASSERT(length>0&&(size_t)length<sizeof(path.sun_path)-1);
 socklen_t path_length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+(size_t)length);E2E_ASSERT(!bind(6,(struct sockaddr *)&path,path_length)&&!listen(6,1));
 pid_t parent=getpid(),child=fork();E2E_ASSERT(child>=0);
 if(!child){
  PyObject *tls_globals=NULL;if(stage==4)E2E_ASSERT(!fixture_close(21)&&!fixture_close(22));
  E2E_ASSERT(!fixture_close(6)&&!fixture_close(3)&&!fixture_close(4));E2E_ASSERT(fixture_dup(accepted,3,O_CLOEXEC)==3&&!fixture_close(accepted));
  if(stage!=5){int channel=fixture_socket(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0);E2E_ASSERT(channel==4&&!connect(channel,(struct sockaddr *)&path,path_length));E2E_ASSERT(fixture_dup(4,5,O_CLOEXEC)==5&&!fixture_close(4));int yes=1;E2E_ASSERT(!setsockopt(5,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));}
  if((stage==3||stage==4)&&(stage==4||reader_case!=21)){
   fixture_python_start();
   if(stage==4){
    E2E_ASSERT(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);tls_globals=PyDict_New();E2E_ASSERT(tls_globals&&!PyDict_SetItemString(tls_globals,"__builtins__",PyEval_GetBuiltins()));
    const char *setup="import sys,os,time,ssl,hashlib,dataclasses\nsys.path[:0]=['/opt/imortal-components/application','/opt/imortal-components/libraries','/fixtures/provider-tests']\nimport provider_authority as a\nassert a.__file__.endswith('.so')\nfrom test_provider_authority import Fixture\nf=Fixture(1)\nwith open('/tmp/imortal-public-tls-peer.bin','rb') as source:peer=source.read()\ndef tls_claim(request,supplied_peer,digest,expires):\n assert supplied_peer==peer and len(digest)==32 and expires==1015\n if f.claimed:return False\n f.claimed=True;return True\nauthority=dataclasses.replace(f.authority,enrolled_clients=frozenset((peer,)),claim_challenge=tls_claim)\nserver=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server.minimum_version=ssl.TLSVersion.TLSv1_3;server.verify_mode=ssl.CERT_REQUIRED;server.num_tickets=0\nserver.load_verify_locations(cafile='/tmp/imortal-public-tls-ca.pem');server.load_cert_chain('/proc/self/fd/20');os.close(20);server.set_alpn_protocols(['imortal-provider-admission/1'])\nassert os.write(23,f.packet)==188;os.close(23)\n";
    PyObject *result=PyRun_String(setup,Py_file_input,tls_globals,tls_globals);E2E_ASSERT(result);Py_DECREF(result);
   }
   errno=0;E2E_ASSERT(fcntl(4,F_GETFD)==-1&&errno==EBADF);
  }
  struct stat socket_id;E2E_ASSERT(!fstat(3,&socket_id));struct imortal_admission_capsule_pin_v1 pin={0};uint8_t *r=pin.expected.bytes;memcpy(r,"IMAH0001",8);
  put(r+8,(uint64_t)socket_id.st_dev,8);put(r+16,socket_id.st_ino,8);put(r+24,getuid(),4);put(r+28,getgid(),4);put(r+32,AF_INET,4);
  struct sockaddr_in local,peer;socklen_t n=sizeof(local);E2E_ASSERT(!getsockname(3,(struct sockaddr *)&local,&n));n=sizeof(peer);E2E_ASSERT(!getpeername(3,(struct sockaddr *)&peer,&n));
  put(r+36,ntohs(local.sin_port),4);put(r+40,ntohs(peer.sin_port),4);memcpy(r+48,&local.sin_addr,4);memcpy(r+64,&peer.sin_addr,4);memcpy(r+80,profile->scope,32);
  struct timespec now;E2E_ASSERT(!clock_gettime(CLOCK_MONOTONIC,&now));uint64_t start=(uint64_t)now.tv_sec*1000000000+(uint64_t)now.tv_nsec;
  put(r+112,start,8);put(r+120,start+5000000000,8);put(r+128,(uint32_t)getpid(),4);put(r+136,profile->time_namespace_device,8);put(r+144,profile->time_namespace_inode,8);profile->receiver_pid=(uint32_t)getpid();
  int fd=memfd_create("public-e2e-fixture",MFD_CLOEXEC|MFD_ALLOW_SEALING);E2E_ASSERT(fd==4&&write(fd,r,192)==192&&!fchmod(fd,0400)&&!fcntl(fd,F_ADD_SEALS,15));
  int reader=fixture_open("/proc/self/fd/4",O_RDONLY|O_CLOEXEC|O_NONBLOCK);E2E_ASSERT(reader==(stage==5?5:6)&&fixture_dup(reader,4,O_CLOEXEC)==4&&!fixture_close(reader));
  struct stat file_id,channel_id={0};E2E_ASSERT(!fstat(4,&file_id));if(stage!=5)E2E_ASSERT(!fstat(5,&channel_id));pin.device=(uint64_t)file_id.st_dev;pin.inode=file_id.st_ino;
  struct imortal_provider_pin_channel_v1 c={.device=(uint64_t)channel_id.st_dev,.inode=channel_id.st_ino,.peer_pid=(uint32_t)parent,.peer_uid=getuid(),.peer_gid=getgid()};c.enrollment[0]=1;n=sizeof(c.cookie);if(stage!=5)E2E_ASSERT(!getsockopt(5,SOL_SOCKET,SO_COOKIE,&c.cookie,&n));
  int null=fixture_open("/dev/null",O_RDWR|O_CLOEXEC);E2E_ASSERT(null==(stage==5?5:6));for(int i=0;i<3;i++)E2E_ASSERT(fixture_dup(null,i,0)==i);E2E_ASSERT(!fixture_close(null));E2E_ASSERT(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)&&!prctl(PR_SET_DUMPABLE,0));
  if(scenario<14){
   struct imortal_admission_capsule_pin_v1 output;struct ipc_context x={.mode=36,.channel=&c,.pin=&pin,.out=&output};
   int (*exchange)(const struct imortal_provider_pin_profile_v1 *,const struct imortal_admission_capsule_pin_v1 *,const struct imortal_provider_pin_channel_v1 *,imortal_provider_pin_channel_current_v1,void *,struct imortal_admission_capsule_pin_v1 *)=owned?imortal_provider_pin_owned_exchange_once_v1:imortal_provider_pin_exchange_once_v1;
   uint64_t before_mask=0,after_mask=0;if(owned){uint64_t block=UINT64_C(1)<<(SIGUSR2-1);E2E_ASSERT(!syscall(SYS_rt_sigprocmask,SIG_BLOCK,&block,NULL,sizeof(block))&&!syscall(SYS_rt_sigprocmask,SIG_BLOCK,NULL,&before_mask,sizeof(before_mask)));E2E_ASSERT(lseek(4,17,SEEK_SET)==17);}
   struct scoped_open_context open_context={.ipc=x,.path=path,.path_length=path_length};struct imortal_provider_pin_authorizer_v1 authorization={.profile=*profile,.open_channel=scoped_fixture_open,.channel_current=channel_current,.context=&open_context};imortal_provider_pin_authorize_v1 host_authorize=imortal_provider_pin_authorize_scoped_once_v1;
   int good=stage==5?host_authorize(pin,&authorization,&output):exchange(profile,&pin,&c,channel_current,&x,&output);E2E_ASSERT(good==(scenario==0||scenario==13));if(stage==5)E2E_ASSERT(open_context.opens==1);
   if(owned){errno=0;E2E_ASSERT(fcntl(5,F_GETFD)==-1&&errno==EBADF&&lseek(4,0,SEEK_CUR)==17);const int inventory[]={3,4};E2E_ASSERT(!imortal_runtime_guard_inherited_descriptors(inventory,2));E2E_ASSERT(!syscall(SYS_rt_sigprocmask,SIG_BLOCK,NULL,&after_mask,sizeof(after_mask))&&before_mask==after_mask);}
   if(good)E2E_ASSERT(!memcmp(&output,&pin,sizeof(pin)));else {const uint8_t *v=(const uint8_t *)&output;for(unsigned i=0;i<sizeof(output);i++)E2E_ASSERT(!v[i]);}
   if(stage==2&&good){
    struct imortal_admission_capsule_pin_v1 expected=output;struct imortal_admission_capsule_v1 decoded;memset(&decoded,0xff,sizeof(decoded));struct reader_context rc={.expected=output.expected,.mode=reader_case};
    if(reader_case==14)expected.inode++;
    if(reader_case==15)expected.expected.bytes[80]^=1;
    if(reader_case==19)E2E_ASSERT(fixture_dup(3,6,O_CLOEXEC)==6);
    int read_ok=imortal_admission_read_capsule_once_v1(&expected,reader_case==16?NULL:reader_current,&rc,&decoded);E2E_ASSERT(read_ok==(reader_case<14));
    if(read_ok)E2E_ASSERT(!memcmp(decoded.bytes,pin.expected.bytes,192)&&rc.calls==2);else {for(unsigned i=0;i<192;i++)E2E_ASSERT(!decoded.bytes[i]);}
    if(reader_case==19){E2E_ASSERT(fcntl(6,F_GETFD)>=0&&!fixture_close(6));}
    E2E_ASSERT(lseek(4,0,SEEK_CUR)==17);const int inventory[]={3,4};E2E_ASSERT(!imortal_runtime_guard_inherited_descriptors(inventory,2));
    unsigned read_calls=rc.calls;memset(&decoded,0x5a,sizeof(decoded));E2E_ASSERT(!imortal_admission_read_capsule_once_v1(&expected,reader_current,&rc,&decoded)&&read_calls==rc.calls);for(unsigned i=0;i<192;i++)E2E_ASSERT(decoded.bytes[i]==0x5a);
   }
   if((stage==3||stage==4)&&good){
    struct imortal_admission_capsule_pin_v1 expected=output;struct reader_context rc={.expected=output.expected,.mode=reader_case};
    if(stage==3&&reader_case==14)expected.inode++;
    if(stage==3&&reader_case==15)expected.expected.bytes[80]^=1;
    if(reader_case==19)E2E_ASSERT(fixture_dup(3,6,O_CLOEXEC)==6);
    PyThreadState *saved=NULL;if(reader_case==22)saved=PyEval_SaveThread();
    PyObject *decoded=imortal_admission_capsule_python_once_v1(&expected,reader_case==16?NULL:reader_current,&rc);
    if(saved){PyEval_RestoreThread(saved);E2E_ASSERT(!PyErr_Occurred());}
    E2E_ASSERT((decoded!=NULL)==(stage==4||reader_case<14));
    if(decoded){E2E_ASSERT(PyBytes_CheckExact(decoded)&&PyBytes_GET_SIZE(decoded)==192&&!memcmp(PyBytes_AS_STRING(decoded),pin.expected.bytes,192)&&rc.calls==2);
     if(stage==4){
      E2E_ASSERT(!PyDict_SetItemString(tls_globals,"authorized_capsule",decoded));PyObject *mode=PyLong_FromUnsignedLong(reader_case);E2E_ASSERT(mode&&!PyDict_SetItemString(tls_globals,"TLS_CASE",mode));Py_DECREF(mode);
      const char *serve="ns=os.stat('/proc/self/ns/time')\nhandler=a.AdmissionTlsAcceptedSocket(authority=authority,context=server,verify_peer=lambda value:value==peer,monotonic=time.monotonic,timeout_ms=5000)\nreceiver=a.AdmissionTlsCapsuleReceiver(handler=handler,expected_sha256=(b'x'*32 if TLS_CASE==15 else hashlib.sha256(authorized_capsule).digest()),expected_scope=authorized_capsule[80:112],receiver_pid=os.getpid(),time_namespace_device=ns.st_dev,time_namespace_inode=ns.st_ino,verify_capsule=lambda value:value==authorized_capsule,verify_handoff=lambda proof:True)\ntls_ok=False\ntry:tls_ok=receiver.serve_capsule(authorized_capsule)\nexcept a.AdmissionDenied:pass\nassert tls_ok is (TLS_CASE in (0,13))\nassert f.signs==(1 if tls_ok else 0)\n";
      PyObject *result=PyRun_String(serve,Py_file_input,tls_globals,tls_globals);E2E_ASSERT(result);Py_DECREF(result);Py_DECREF(decoded);_exit(0);
     }
     Py_DECREF(decoded);}
    else if(reader_case<21){E2E_ASSERT(PyErr_ExceptionMatches(PyExc_ValueError));PyObject *type=NULL,*value=NULL,*trace=NULL;PyErr_Fetch(&type,&value,&trace);PyObject *message=PyObject_Str(value);E2E_ASSERT(message&&!strcmp(PyUnicode_AsUTF8(message),"PROVIDER_CAPSULE_BRIDGE_DENIED"));Py_DECREF(message);Py_XDECREF(type);Py_XDECREF(value);Py_XDECREF(trace);}
    if(reader_case==19){E2E_ASSERT(fcntl(6,F_GETFD)>=0&&!fixture_close(6));}
    E2E_ASSERT(lseek(4,0,SEEK_CUR)==17);const int inventory[]={3,4};E2E_ASSERT(!imortal_runtime_guard_inherited_descriptors(inventory,2));
    unsigned read_calls=rc.calls;E2E_ASSERT(!imortal_admission_capsule_python_once_v1(&expected,reader_current,&rc)&&read_calls==rc.calls);if(Py_IsInitialized()){E2E_ASSERT(PyErr_ExceptionMatches(PyExc_ValueError));PyErr_Clear();}
   }
   unsigned calls=stage==5?open_context.ipc.calls:x.calls;
   if(owned){E2E_ASSERT(fixture_dup(3,5,O_CLOEXEC)==5);struct stat before,after;E2E_ASSERT(!fstat(5,&before));memset(&output,0x5a,sizeof(output));int reused=stage==5?host_authorize(pin,&authorization,&output):exchange(profile,&pin,&c,channel_current,&x,&output);E2E_ASSERT(!reused&&calls==(stage==5?open_context.ipc.calls:x.calls)&&!fstat(5,&after)&&before.st_dev==after.st_dev&&before.st_ino==after.st_ino);if(stage==5)E2E_ASSERT(open_context.opens==1);const uint8_t *v=(const uint8_t *)&output;for(unsigned i=0;i<sizeof(output);i++)E2E_ASSERT(v[i]==0x5a);_exit(0);}
   E2E_ASSERT(!exchange(profile,&pin,&c,channel_current,&x,&output)&&calls==x.calls);
  }else{
   uint8_t frame[249]={0};memcpy(frame,"IMPPQ001",8);memset(frame+8,0x71,32);put(frame+40,pin.device,8);put(frame+48,pin.inode,8);memcpy(frame+56,r,192);
   if(scenario==14)frame[0]^=1;
   if(scenario==15)memset(frame+8,0,32);
   if(scenario==18||scenario==19){
    unsigned count=scenario==18?1:32;union {struct cmsghdr align;uint8_t bytes[CMSG_SPACE(32*sizeof(int))];} ancillary={0};struct iovec io={frame,248};struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=CMSG_SPACE(count*sizeof(int))};struct cmsghdr *h=CMSG_FIRSTHDR(&msg);h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(count*sizeof(int));int *fds=(int *)CMSG_DATA(h);for(unsigned i=0;i<count;i++)fds[i]=3;E2E_ASSERT(sendmsg(5,&msg,MSG_NOSIGNAL)==248);
   }else if(scenario==20){pid_t writer=fork();E2E_ASSERT(writer>=0);if(!writer){E2E_ASSERT(send(5,frame,248,MSG_NOSIGNAL)==248);_exit(0);}int status;E2E_ASSERT(waitpid(writer,&status,0)==writer&&WIFEXITED(status)&&!WEXITSTATUS(status));}
   else {size_t bytes=scenario==16?247:(scenario==17?249:248);E2E_ASSERT(send(5,frame,bytes,MSG_NOSIGNAL)==(ssize_t)bytes);}
   struct pollfd ready={.fd=5,.events=POLLIN};E2E_ASSERT(poll(&ready,1,6000)==1);uint8_t denied[80];E2E_ASSERT(recv(5,denied,80,MSG_DONTWAIT)==0);
  }
  const int inventory[]={3,4,5};E2E_ASSERT(!imortal_runtime_guard_inherited_descriptors(inventory,3));uint8_t passed=0xa5;E2E_ASSERT(send(5,&passed,1,MSG_NOSIGNAL)==1);_exit(0);
 }
 if(stage==4)E2E_ASSERT(!fixture_close(20)&&!fixture_close(21)&&!fixture_close(22)&&!fixture_close(23));
 struct pollfd connected={.fd=6,.events=POLLIN};E2E_ASSERT(poll(&connected,1,2000)==1);int server=fixture_accept(6,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);E2E_ASSERT(server==7);
 E2E_ASSERT(!fixture_close(3)&&!fixture_close(5)&&!fixture_close(6)&&fixture_dup(7,5,O_CLOEXEC)==5&&!fixture_close(7));int yes=1;E2E_ASSERT(!setsockopt(5,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
 struct pollfd queued={.fd=5,.events=POLLIN};E2E_ASSERT(poll(&queued,1,2000)==1);uint8_t request[248]={0};ssize_t count=recv(5,request,248,MSG_PEEK|MSG_DONTWAIT);E2E_ASSERT(count==(scenario==16?247:248));
 /* Synthetic pre-guard enrollment/proof input: only public bytes cross pipes. */
 E2E_ASSERT(write(1,request,248)==248);uint8_t proof[568];size_t at=0;while(at<sizeof(proof)){ssize_t got=read(0,proof+at,sizeof(proof)-at);E2E_ASSERT(got>0);at+=(size_t)got;}
 struct imortal_admission_capsule_pin_v1 pin={.device=get(request+40,8),.inode=get(request+48,8)};memcpy(pin.expected.bytes,request+56,192);profile->receiver_pid=(uint32_t)child;
 struct imortal_provider_request q[2]={{0}};struct imortal_provider_receipt receipts[2]={{0}};
 for(unsigned i=0;i<2;i++){const uint8_t *v=proof+i*188;E2E_ASSERT(!memcmp(v,"IMPAQ001",8)&&get(v+8,4)==i+1&&get(v+12,8)==7&&!memcmp(v+20,profile->authorities[i].fingerprint,32));q[i].role=i+1;memcpy(q[i].workload,v+52,32);memcpy(q[i].role_binding,v+84,32);memcpy(q[i].channel_digest,v+116,32);memcpy(q[i].nonce,v+148,32);q[i].started_at=get(v+180,8);v=proof+376+i*96;E2E_ASSERT(!memcmp(v,"IMPA0001",8)&&get(v+8,4)==i+1);receipts[i].approved=(unsigned)get(v+12,4);receipts[i].issued_at=get(v+16,8);receipts[i].expires_at=get(v+24,8);memcpy(receipts[i].signature,v+32,64);}
 struct stat metadata;E2E_ASSERT(!fstat(5,&metadata));struct imortal_provider_pin_channel_v1 channel={.device=(uint64_t)metadata.st_dev,.inode=metadata.st_ino,.peer_pid=(uint32_t)child,.peer_uid=getuid(),.peer_gid=getgid()};channel.enrollment[0]=1;size=sizeof(channel.cookie);E2E_ASSERT(!getsockopt(5,SOL_SOCKET,SO_COOKIE,&channel.cookie,&size));
 struct imortal_admission_capsule_pin_v1 output={0};struct e2e_context x={.crypto={.mode=scenario==6?19:0,.profile=profile,.pin=&pin,.output=&output},.scenario=scenario,.child=child,.channel=&channel};
 if(scenario==1)receipts[0].signature[0]^=1;
 if(scenario==2)q[0].channel_digest[0]^=1;
 if(scenario==7)channel.cookie++;
 if(scenario==8)E2E_ASSERT(fixture_dup(5,6,O_CLOEXEC)==6);
 if(scenario==10)pin.inode++;
 E2E_ASSERT(!fixture_close(tcp));int null=fixture_open("/dev/null",O_RDWR|O_CLOEXEC);E2E_ASSERT(null==3);for(int i=0;i<3;i++)E2E_ASSERT(fixture_dup(null,i,0)==i);E2E_ASSERT(!fixture_close(null));
 if(scenario!=9)E2E_ASSERT(!imortal_runtime_guard_init());
 int good=imortal_provider_pin_respond_once_v1(profile,&pin,&channel,q,receipts,scenario==11?NULL:e2e_current,clock_port,current_port,scenario==12?NULL:consume_port,&x);E2E_ASSERT(good==(scenario==0||scenario==13));
 if(scenario==0||scenario==5||scenario==6||scenario==13)E2E_ASSERT(x.crypto.used&&x.crypto.consumes==1);else E2E_ASSERT(!x.crypto.used&&!x.crypto.consumes);
 const int inventory[]={5,6};E2E_ASSERT(!imortal_runtime_guard_inherited_descriptors(inventory,scenario==8?2:1));unsigned calls=x.calls+x.crypto.clocks+x.crypto.currents+x.crypto.consumes;
 E2E_ASSERT(!imortal_provider_pin_respond_once_v1(profile,&pin,&channel,q,receipts,e2e_current,clock_port,current_port,consume_port,&x)&&calls==x.calls+x.crypto.clocks+x.crypto.currents+x.crypto.consumes);
 if(!good)E2E_ASSERT(!shutdown(5,SHUT_WR));
 uint8_t completion[248]={0};int observed=0,retained=0;
 for(unsigned i=0;i<3000;i++){
  ssize_t got=recv(5,completion,sizeof(completion),MSG_DONTWAIT|MSG_TRUNC);
  if(got==0&&owned){observed=1;break;}
  if(got==1){E2E_ASSERT(!owned);observed=1;break;}
  if(got==248){E2E_ASSERT(!retained&&!memcmp(completion,request,248));retained=1;continue;}
  E2E_ASSERT(got<0&&(errno==EAGAIN||errno==EWOULDBLOCK));usleep(1000);
 }
 E2E_ASSERT(observed&&(owned||completion[0]==0xa5));return 0;
}
#undef E2E_ASSERT

/* I_Mortal clean-exec operator helper; never a production launcher/authority. */
static int host_broker_fixture(unsigned scenario,struct imortal_provider_pin_profile_v1 *profile){
 int listener=fixture_socket(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0);assert(listener==3);int yes=1;assert(!setsockopt(3,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
 struct sockaddr_un path={.sun_family=AF_UNIX};int length=snprintf(path.sun_path+1,sizeof(path.sun_path)-1,"imortal-host-%ld",(long)getppid());assert(length>0&&(size_t)length<sizeof(path.sun_path)-1);socklen_t path_length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+(size_t)length);assert(!bind(3,(struct sockaddr *)&path,path_length)&&!listen(3,1));uint8_t ready=1;assert(write(6,&ready,1)==1&&!fixture_close(6));
 struct pollfd pending={.fd=3,.events=POLLIN};assert(poll(&pending,1,8000)==1);int connection=fixture_accept(3,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);assert(connection==4);assert(fixture_dup(4,5,O_CLOEXEC)==5&&!fixture_close(3)&&!fixture_close(4));
 pending.fd=5;assert(poll(&pending,1,5000)==1);uint8_t request[248];assert(recv(5,request,248,MSG_PEEK|MSG_DONTWAIT)==248);struct ucred peer;socklen_t size=sizeof(peer);assert(!getsockopt(5,SOL_SOCKET,SO_PEERCRED,&peer,&size)&&peer.pid>0&&peer.uid==getuid()&&peer.gid==getgid());
 assert(write(1,request,248)==248);uint8_t proof[568];size_t at=0;while(at<sizeof(proof)){ssize_t n=read(0,proof+at,sizeof(proof)-at);assert(n>0);at+=(size_t)n;}
 struct imortal_admission_capsule_pin_v1 pin={.device=get(request+40,8),.inode=get(request+48,8)};memcpy(pin.expected.bytes,request+56,192);profile->receiver_pid=(uint32_t)peer.pid;
 struct imortal_provider_request q[2]={{0}};struct imortal_provider_receipt receipts[2]={{0}};
 for(unsigned i=0;i<2;i++){const uint8_t *v=proof+i*188;assert(!memcmp(v,"IMPAQ001",8)&&get(v+8,4)==i+1&&get(v+12,8)==7&&!memcmp(v+20,profile->authorities[i].fingerprint,32));q[i].role=i+1;memcpy(q[i].workload,v+52,32);memcpy(q[i].role_binding,v+84,32);memcpy(q[i].channel_digest,v+116,32);memcpy(q[i].nonce,v+148,32);q[i].started_at=get(v+180,8);v=proof+376+i*96;assert(!memcmp(v,"IMPA0001",8));receipts[i].approved=(unsigned)get(v+12,4);receipts[i].issued_at=get(v+16,8);receipts[i].expires_at=get(v+24,8);memcpy(receipts[i].signature,v+32,64);}
 if(scenario==1)receipts[0].signature[0]^=1;
 struct stat metadata;assert(!fstat(5,&metadata));struct imortal_provider_pin_channel_v1 channel={.device=(uint64_t)metadata.st_dev,.inode=metadata.st_ino,.peer_pid=(uint32_t)peer.pid,.peer_uid=peer.uid,.peer_gid=peer.gid};channel.enrollment[0]=1;size=sizeof(channel.cookie);assert(!getsockopt(5,SOL_SOCKET,SO_COOKIE,&channel.cookie,&size));
 struct imortal_admission_capsule_pin_v1 output={0};struct e2e_context context={.crypto={.profile=profile,.pin=&pin,.output=&output},.scenario=scenario==2?3:0,.child=peer.pid,.channel=&channel};
 int null=fixture_open("/dev/null",O_RDWR|O_CLOEXEC);assert(null==3);for(int fd=0;fd<3;fd++)assert(fixture_dup(null,fd,0)==fd);assert(!fixture_close(null)&&!imortal_runtime_guard_init());
 int good=imortal_provider_pin_respond_once_v1(profile,&pin,&channel,q,receipts,e2e_current,clock_port,current_port,consume_port,&context);assert(good==(scenario==0));assert(context.crypto.used==(scenario==0));
 if(!good)assert(!shutdown(5,SHUT_WR));
 uint8_t remaining[248];int eof=0,retained=0;for(unsigned i=0;i<6000;i++){ssize_t n=recv(5,remaining,sizeof(remaining),MSG_DONTWAIT|MSG_TRUNC);if(!n){eof=1;break;}if(n==248){assert(!retained&&!memcmp(remaining,request,248));retained=1;continue;}assert(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK));usleep(1000);}assert(eof);return 0;
}
int main(int argc,char **argv){
 assert((argc==3||argc==4||argc==5)&&getuid()!=0&&getgid()!=0);unsigned mode=(unsigned)atoi(argv[2]);assert(mode<236);int adapter=mode>=64&&mode<100;if(adapter)mode-=64;
 struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));
 uint8_t raw[1200];FILE *file=fopen(argv[1],"rb");assert(file);size_t size=fread(raw,1,sizeof(raw),file);assert(feof(file)&&!ferror(file)&&!fclose(file)&&!memcmp(raw,"IMPAFX01",8));
 size_t at=8;struct imortal_provider_pin_profile_v1 p={0};struct imortal_provider_request q[2]={{0}};struct imortal_provider_receipt r[2]={{0}};
 for(unsigned i=0;i<2;i++){
  assert(at+2<=size);size_t length=(size_t)get(raw+at,2);at+=2;assert(length&&length<=128&&at+length<=size);
  p.authorities[i].public_key_length=length;memcpy(p.authorities[i].public_key_der,raw+at,length);assert(SHA256(raw+at,length,p.authorities[i].fingerprint));at+=length;
 }
 for(unsigned i=0;i<2;i++){
  assert(at+188<=size);const uint8_t *v=raw+at;assert(!memcmp(v,"IMPAQ001",8));p.authorities[i].role=q[i].role=(unsigned)get(v+8,4);p.authorities[i].version=get(v+12,8);assert(!memcmp(v+20,p.authorities[i].fingerprint,32));
  memcpy(q[i].workload,v+52,32);memcpy(q[i].role_binding,v+84,32);memcpy(q[i].channel_digest,v+116,32);memcpy(q[i].nonce,v+148,32);q[i].started_at=get(v+180,8);memcpy(p.role_bindings[i],q[i].role_binding,32);at+=188;
 }
 for(unsigned i=0;i<2;i++){
  assert(at+96<=size);const uint8_t *v=raw+at;assert(!memcmp(v,"IMPA0001",8)&&get(v+8,4)==i+1);r[i].approved=(unsigned)get(v+12,4);r[i].issued_at=get(v+16,8);r[i].expires_at=get(v+24,8);memcpy(r[i].signature,v+32,64);at+=96;
 }
 assert(at+208==size);struct imortal_admission_capsule_pin_v1 pin={.device=get(raw+at,8),.inode=get(raw+at+8,8)};memcpy(pin.expected.bytes,raw+at+16,192);
 const struct imortal_admission_capsule_pin_v1 initial=pin;
 memcpy(p.workload,q[0].workload,32);memcpy(p.scope,pin.expected.bytes+80,32);p.receiver_pid=(uint32_t)get(pin.expected.bytes+128,4);p.origin_uid=(uint32_t)get(pin.expected.bytes+24,4);p.origin_gid=(uint32_t)get(pin.expected.bytes+28,4);p.time_namespace_device=get(pin.expected.bytes+136,8);p.time_namespace_inode=get(pin.expected.bytes+144,8);
 uint8_t channels[2][32];assert(imortal_provider_pin_channels_v1(&p,&pin,channels)&&memcmp(channels[0],channels[1],32)&&!memcmp(channels[0],q[0].channel_digest,32)&&!memcmp(channels[1],q[1].channel_digest,32));
 if(mode>=233){assert(argc==4&&atoi(argv[3])==6);return host_broker_fixture(mode-233,&p);}
 if(mode>=219)return e2e_case(mode-219,&p,5);
 if(mode>=214){const unsigned tls_cases[]={0,1,13,14,15};assert(argc==5&&atoi(argv[3])==20&&atoi(argv[4])==21);return e2e_case(tls_cases[mode-214],&p,4);}
 if(mode>=191)return e2e_case(mode-191,&p,3);
 if(mode>=170)return e2e_case(mode-170,&p,2);
 if(mode>=156)return e2e_case(mode-156,&p,1);
 if(mode>=121)return ipc_case(mode-85,&p,1);
 if(mode>=100)return e2e_case(mode-100,&p,0);
 if(!adapter&&mode>=36)return ipc_case(mode,&p,0);
 switch(mode){
  case 1:pin.expected.bytes[191]=1;break;case 2:pin.inode++;break;case 3:pin.expected.bytes[48]^=2;break;
  case 4:p.receiver_pid++;break;case 5:p.origin_uid++;break;case 6:p.time_namespace_inode++;break;
  case 7:q[0].workload[0]^=1;break;case 8:q[0].role_binding[0]^=1;break;
  case 9:memcpy(q[0].channel_digest,q[1].channel_digest,32);break;case 10:r[0].signature[0]^=1;break;
  case 11:p.authorities[1]=p.authorities[0];p.authorities[1].role=2;break;
  case 28:r[0].expires_at=1001;break;case 29:q[1].nonce[0]^=1;break;case 30:pin.expected.bytes[0]^=1;break;
  case 33:memset(p.workload,0,32);break;case 34:p.authorities[0].public_key_length=0;break;
  case 35:memset(pin.expected.bytes+120,0,8);break;
 }
 struct imortal_admission_capsule_pin_v1 output;memset(&output,0xff,sizeof(output));struct context c={.mode=mode,.profile=&p,.pin=&pin,.output=&output};
 if(mode!=15)assert(!imortal_runtime_guard_init());
 if(mode==25){assert(!imortal_provider_pin_channels_v1(&p,&pin,(uint8_t (*)[32])&pin));assert(!memcmp(&pin,&initial,sizeof(pin)));}
 uint8_t frame[248]={0},reply[80],expected_reply[80];memcpy(frame,"IMPPQ001",8);memset(frame+8,0x53,32);put(frame+40,pin.device,8);put(frame+48,pin.inode,8);memcpy(frame+56,pin.expected.bytes,192);memset(reply,0xff,80);
 int good;
 if(adapter){
  if(mode==24){uint8_t saved[248];memcpy(saved,frame,248);good=imortal_provider_pin_approve_reply_once_v1(frame,248,&p,q,r,clock_port,current_port,consume_port,&c,frame);assert(!memcmp(frame,saved,248));}
  else good=imortal_provider_pin_approve_reply_once_v1(frame,248,&p,q,r,mode==12?NULL:clock_port,mode==13?NULL:current_port,mode==14?NULL:consume_port,&c,reply);
  if(good){assert(imortal_provider_pin_reply_encode_v1(frame,248,&initial,expected_reply)&&!memcmp(reply,expected_reply,80));output=initial;}
  else if(mode!=24){for(unsigned i=0;i<80;i++)assert(!reply[i]);memset(&output,0,sizeof(output));}
  unsigned count=c.clocks+c.currents+c.consumes;memset(reply,0xa7,80);assert(!imortal_provider_pin_approve_reply_once_v1(frame,248,&p,q,r,clock_port,current_port,consume_port,&c,reply)&&count==c.clocks+c.currents+c.consumes);for(unsigned i=0;i<80;i++)assert(reply[i]==0xa7);
 }else good=imortal_provider_pin_approval_once_v1(&p,&pin,q,r,mode==12?NULL:clock_port,mode==13?NULL:current_port,mode==14?NULL:consume_port,&c,mode==24?&pin:&output);
 int success=mode==0||mode==22||mode==25;assert(good==success);
 if(success){assert(!memcmp(&output,&initial,sizeof(output))&&c.consumes==1&&c.used);}
 else if(mode==24)assert(!memcmp(&pin,&initial,sizeof(pin)));
 else {const uint8_t *bytes=(const uint8_t *)&output;for(unsigned i=0;i<sizeof(output);i++)assert(!bytes[i]);}
 if(mode==19||mode==31||mode==32)assert(c.used&&c.consumes==1);
 if(mode==18)assert(!c.used&&c.consumes==1);
 unsigned calls=c.clocks+c.currents+c.consumes;if(!adapter)assert(!imortal_provider_pin_approval_once_v1(&p,&pin,q,r,clock_port,current_port,consume_port,&c,&output)&&calls==c.clocks+c.currents+c.consumes);
 puts("{\"passed\":true}");return 0;
}
