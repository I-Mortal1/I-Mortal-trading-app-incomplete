#define _GNU_SOURCE
#include "provider_host_v1.h"
#include "provider_pin_ipc_v1.h"
#include <openssl/sha.h>
#include <sys/un.h>
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
/* I_Mortal operator host-coordinator fixtures. Expectations/currentness and
 * TLS identities are synthetic; no production authorization implementation. */
struct context {unsigned mode,listeners,handoffs,authorizations,factories,opens,factory_checks;PyObject *globals;struct imortal_provider_host_config_v1 *input;struct imortal_provider_pin_authorizer_v1 authorizer;pid_t broker;struct imortal_provider_host_config_v2 *enhanced;};
static int host_channel_current(struct imortal_provider_pin_channel_v1 channel,struct imortal_admission_capsule_pin_v1 pin,void *v){struct context *c=v;return channel.peer_pid==(uint32_t)c->broker&&pin.device&&pin.inode?1:0;}
static int host_channel_open(struct imortal_admission_capsule_pin_v1 pin,void *v,struct imortal_provider_pin_channel_v1 *out){
 struct context *c=v;c->opens++;assert(c->opens==1&&pin.device&&pin.inode);int fd=(int)syscall(SYS_socket,AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0);assert(fd==5);int yes=1;assert(!setsockopt(5,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
 struct sockaddr_un path={.sun_family=AF_UNIX};int length=snprintf(path.sun_path+1,sizeof(path.sun_path)-1,"imortal-host-%ld",(long)getppid());assert(length>0&&(size_t)length<sizeof(path.sun_path)-1);assert(!connect(5,(struct sockaddr *)&path,(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+(size_t)length)));
 struct stat metadata;assert(!fstat(5,&metadata));*out=(struct imortal_provider_pin_channel_v1){.device=(uint64_t)metadata.st_dev,.inode=metadata.st_ino,.peer_pid=(uint32_t)c->broker,.peer_uid=getuid(),.peer_gid=getgid()};out->enrollment[0]=1;socklen_t size=sizeof(out->cookie);assert(!getsockopt(5,SOL_SOCKET,SO_COOKIE,&out->cookie,&size));return 1;
}
static void load_host_profile(const char *path,struct imortal_provider_pin_profile_v1 *profile){
 uint8_t raw[1200];FILE *file=fopen(path,"rb");assert(file);size_t size=fread(raw,1,sizeof(raw),file);assert(feof(file)&&!ferror(file)&&!fclose(file)&&size>200&&!memcmp(raw,"IMPAFX01",8));size_t at=8;
 for(unsigned i=0;i<2;i++){assert(at+2<=size);size_t length=((size_t)raw[at]<<8)|raw[at+1];at+=2;assert(length&&length<=128&&at+length<=size);profile->authorities[i].role=i+1;profile->authorities[i].version=7;profile->authorities[i].public_key_length=length;memcpy(profile->authorities[i].public_key_der,raw+at,length);assert(SHA256(raw+at,length,profile->authorities[i].fingerprint));at+=length;memset(profile->role_bindings[i],i+2,32);}
 memset(profile->workload,'w',32);profile->scope[0]=1;profile->receiver_pid=(uint32_t)getpid();profile->origin_uid=getuid();profile->origin_gid=getgid();struct stat ns;assert(!stat("/proc/self/ns/time",&ns));profile->time_namespace_device=(uint64_t)ns.st_dev;profile->time_namespace_inode=ns.st_ino;
}
static PyObject *factory(struct imortal_admission_capsule_pin_v1,void *);
static int factory_current(struct imortal_provider_factory_binding_v2 binding,struct imortal_admission_capsule_pin_v1 pin,imortal_provider_receiver_factory_v1 factory_pointer,PyObject *receiver,unsigned phase,void *v){
 struct context *c=v;c->factory_checks++;assert(binding.purpose==1&&factory_pointer==factory);for(unsigned i=0;i<32;i++)assert(binding.factory[i]==0x11&&binding.key_version[i]==0x22&&binding.server_spki[i]==0x33&&binding.certificate[i]==0x44&&binding.enrollment[i]==0x55);
 assert(phase==c->factory_checks);if(phase==IMORTAL_FACTORY_PRE_ADMISSION)assert(!pin.device&&!pin.inode&&!receiver);else assert(pin.device&&pin.inode);
 if(phase>=IMORTAL_FACTORY_BEFORE_RESPONSE)assert(receiver);else assert(!receiver);
 if(c->mode==37&&phase==1){c->enhanced->factory_binding.purpose=0;c->enhanced->host.receiver_factory=NULL;c->enhanced->factory_current=NULL;}
 if((c->mode==32&&phase==1)||(c->mode==33&&phase==2)||(c->mode==34&&phase==3)||(c->mode==35&&phase==4))return 0;
 return c->mode==36?2:1;
}
static int listener_current(struct imortal_admission_listener_pin_v1 p,void *v){struct context *c=v;c->listeners++;return c->mode!=24&&p.inode?1:0;}
static int capsule_current(struct imortal_admission_capsule_v1 p,void *v){struct context *c=v;c->handoffs++;return !(c->mode==23&&c->handoffs==4)&&!memcmp(p.bytes,"IMAH0001",8);}
static int authorize(struct imortal_admission_capsule_pin_v1 p,void *v,struct imortal_admission_capsule_pin_v1 *output){
 struct context *c=v;c->authorizations++;if(c->mode>=26)return imortal_provider_pin_authorize_scoped_once_v1(p,&c->authorizer,output);
 if(c->mode==7)return 0;
 if(c->mode==10){PyErr_SetString(PyExc_ValueError,"SENSITIVE_TEST_SENTINEL");return 0;}
 if(c->mode==17)usleep(300000);
 *output=p;if(c->mode==8)output->inode++;
 if(c->mode==9)output->expected.bytes[80]^=1;
 if(c->mode==21)c->input->receiver_factory=NULL;
 return 1;
}
static PyObject *factory(struct imortal_admission_capsule_pin_v1 p,void *v){
 struct context *c=v;c->factories++;
 if(c->mode==11){PyErr_SetString(PyExc_ValueError,"SENSITIVE_TEST_SENTINEL");return NULL;}
 if(c->mode==12)return PyDict_New();
 if(c->mode==13)usleep(300000);
 PyObject *packet=PyBytes_FromStringAndSize((const char *)p.expected.bytes,192),*mode=PyLong_FromUnsignedLong(c->mode);
 assert(packet&&mode&&!PyDict_SetItemString(c->globals,"authorized_capsule",packet)&&!PyDict_SetItemString(c->globals,"test_mode",mode));Py_DECREF(packet);Py_DECREF(mode);
 const char *code="ns=os.stat('/proc/self/ns/time')\nhandler=a.AdmissionTlsAcceptedSocket(authority=f.authority,context=f.server,verify_peer=f.current,monotonic=time.monotonic,timeout_ms=(5000 if test_mode>=26 else 250))\nreceiver=a.AdmissionTlsCapsuleReceiver(handler=handler,expected_sha256=(bytes([9])*32 if test_mode==22 else hashlib.sha256(authorized_capsule).digest()),expected_scope=bytes([1])+bytes(31),receiver_pid=os.getpid(),time_namespace_device=ns.st_dev,time_namespace_inode=ns.st_ino,verify_capsule=lambda b:b==authorized_capsule,verify_handoff=lambda proof:True)\nif test_mode==15:receiver.serve_capsule=lambda value:False\nif test_mode==14:a.AdmissionTlsCapsuleReceiver.serve_capsule=lambda *args:True\n";
 PyObject *result=PyRun_String(code,Py_file_input,c->globals,c->globals);if(!result)return NULL;Py_DECREF(result);
 PyObject *receiver=PyDict_GetItemString(c->globals,"receiver");Py_XINCREF(receiver);return receiver;
}
int main(int argc,char **argv){
 assert((argc==8||argc==9)&&getuid()!=0&&getgid()!=0);unsigned mode=(unsigned)atoi(argv[1]);assert(mode<38);int family=mode==1?AF_INET6:AF_INET;
 assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR); /* Operator client fixture only. */
 struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));
 PyConfig config;PyConfig_InitIsolatedConfig(&config);config.site_import=0;config.install_signal_handlers=0;config.write_bytecode=0;
 assert(!PyStatus_Exception(PyConfig_SetBytesString(&config,&config.home,argv[4])));
 assert(!PyStatus_Exception(PyConfig_SetBytesString(&config,&config.pycache_prefix,argv[7])));
 PyStatus status=Py_InitializeFromConfig(&config);PyConfig_Clear(&config);assert(!PyStatus_Exception(status));
 PyObject *path=PySys_GetObject("path");assert(path);
 for(int i=6;i>=2;i--){if(i==4)continue;PyObject *p=PyUnicode_FromString(argv[i]);assert(p&&!PyList_Insert(path,0,p));Py_DECREF(p);}
 PyObject *globals=PyDict_New();assert(globals&&!PyDict_SetItemString(globals,"__builtins__",PyEval_GetBuiltins()));
 const char *setup="import sys, os, time, random, hashlib, socket, struct\nassert sys.version_info[:3]==(3,12,16) and hasattr(os,'getrandom')\nimport provider_authority as a, provider_challenges as c, provider_pairs as p, imortal_custody.journal as j\nassert all(m.__file__.endswith('.so') for m in (a,c,p,j))\nimport test_provider_tls as fixtures\nfixtures.TlsTests.setUpClass()\nf=fixtures.TlsTests(); f.setUp()\nfixtures.TlsTests.tearDownClass()\n";
 PyObject *result=PyRun_String(setup,Py_file_input,globals,globals);
 if(!result){PyErr_Print();}
 assert(result);Py_DECREF(result);
 /* No cache handle to close; the selected candidate uses kernel getrandom. */
 errno=0;assert(fcntl(3,F_GETFD)==-1&&errno==EBADF);
 int listener=socket(family,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);assert(listener>=3);assert(listener==3);
 struct sockaddr_storage address={0};socklen_t size;
 if(family==AF_INET){struct sockaddr_in *v=(struct sockaddr_in *)&address;v->sin_family=family;v->sin_addr.s_addr=htonl(INADDR_LOOPBACK);size=sizeof(*v);}
 else {struct sockaddr_in6 *v=(struct sockaddr_in6 *)&address;v->sin6_family=family;v->sin6_addr=in6addr_loopback;size=sizeof(*v);}
 assert(!bind(listener,(struct sockaddr *)&address,size)&&!listen(listener,1)&&!getsockname(listener,(struct sockaddr *)&address,&size));
 struct stat st;assert(!fstat(listener,&st));struct imortal_admission_listener_pin_v1 pin={.device=(uint64_t)st.st_dev,.inode=st.st_ino,.uid=getuid(),.gid=getgid(),.family=(uint16_t)family,.timeout_ms=250};pin.scope[0]=1;
 if(family==AF_INET){struct sockaddr_in *v=(struct sockaddr_in *)&address;pin.port=ntohs(v->sin_port);memcpy(pin.address,&v->sin_addr,4);}
 else {struct sockaddr_in6 *v=(struct sockaddr_in6 *)&address;pin.port=ntohs(v->sin6_port);memcpy(pin.address,&v->sin6_addr,16);}
 if(mode>=26)pin.timeout_ms=5000;
 int client=socket(family,SOCK_STREAM|SOCK_CLOEXEC,0);assert(client>=4);assert(client==4&&!connect(client,(struct sockaddr *)&address,size));
 pid_t broker=0;if(mode>=26&&!(mode>=30&&mode<=32)&&mode!=36){assert(argc==9);int ready[2];assert(!syscall(SYS_pipe2,ready,O_CLOEXEC)&&ready[0]==5&&ready[1]==6);broker=fork();assert(broker>=0);if(!broker){assert(!syscall(SYS_close,5)&&!fcntl(6,F_SETFD,0));char helper_mode[16];assert(snprintf(helper_mode,sizeof(helper_mode),"%u",233+(mode==27?1:mode==28?2:0))>0);execl("/fixtures/pin-broker","pin-broker",argv[8],helper_mode,"6",(char *)NULL);_exit(127);}assert(!syscall(SYS_close,6));uint8_t state=0;assert(read(5,&state,1)==1&&state==1&&!syscall(SYS_close,5));}
 pid_t parent=getpid(),child=fork();assert(child>=0);
 if(!child){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent&&!close(client));
  int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=4);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);
  assert(!close(null)); /* No close_range or entropy-descriptor cleanup. */
  assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)&&!prctl(PR_SET_DUMPABLE,0));
  PyObject *type=PyDict_GetItemString(PyModule_GetDict(PyImport_AddModule("provider_authority")),"AdmissionTlsCapsuleReceiver");assert(type&&PyType_Check(type));
  PyObject *method=PyDict_GetItemString(((PyTypeObject *)type)->tp_dict,"serve_capsule");assert(method);Py_INCREF(method);
  struct context c={.mode=mode,.globals=globals,.broker=broker};if(mode>=26){load_host_profile(argv[8],&c.authorizer.profile);c.authorizer.open_channel=host_channel_open;c.authorizer.channel_current=host_channel_current;c.authorizer.context=&c;}
  struct imortal_provider_host_config_v1 config={.listener=pin,.listener_current=listener_current,.handoff_current=capsule_current,.authorize_pin=authorize,.receiver_factory=factory,.context=&c,.receiver_type=(PyTypeObject *)type,.method_type=Py_TYPE(method),.serve_method=method};c.input=&config;
  struct imortal_provider_host_config_v2 enhanced={.host=config,.factory_current=factory_current,.factory_context=&c};c.enhanced=&enhanced;enhanced.factory_binding.purpose=1;memset(enhanced.factory_binding.factory,0x11,32);memset(enhanced.factory_binding.key_version,0x22,32);memset(enhanced.factory_binding.server_spki,0x33,32);memset(enhanced.factory_binding.certificate,0x44,32);memset(enhanced.factory_binding.enrollment,0x55,32);
  if(mode==30)enhanced.factory_current=NULL;
  if(mode==31)enhanced.factory_binding.purpose=2;
  if(mode==2)config.authorize_pin=NULL;
  if(mode==3)config.receiver_factory=NULL;
  if(mode==4)config.serve_method=Py_None;
  if(mode==5)config.method_type=&PyFunction_Type;
  if(mode==6)assert(!PyDict_SetItemString(((PyTypeObject *)type)->tp_dict,"serve_capsule",Py_None));
  if(mode==16)config.receiver_type=&PyDict_Type;
  if(mode==18)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==4);
  if(mode==20)PyErr_SetString(PyExc_ValueError,"SENSITIVE_TEST_SENTINEL");
  struct stat original;assert(!fstat(3,&original));
  PyThreadState *released=mode==19?PyEval_SaveThread():NULL;
  int good=mode>=29?imortal_provider_host_once_v2(&enhanced):imortal_provider_host_once_v1(&config);
  if(released)PyEval_RestoreThread(released);
  int success=mode==0||mode==1||mode==15||mode==21||mode==25||mode==26||mode==29||mode==37;assert(good==success);
  if(success){
   assert(c.listeners==2&&c.handoffs==5&&c.authorizations==1&&c.factories==1);if(mode>=26)assert(c.opens==1);if(mode>=29)assert(c.factory_checks==4);
   result=PyRun_String("assert f.f.signs==1",Py_file_input,globals,globals);assert(result);Py_DECREF(result);
   if(mode==25)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==3);
  }else {
   struct stat after;assert(!fstat(3,&after)&&after.st_dev==original.st_dev&&after.st_ino==original.st_ino);
   assert(c.authorizations==0&&c.factories==0);
   if(mode==19){assert(!PyErr_Occurred());}
   else {
    assert(PyErr_Occurred());PyObject *error_type,*error_value,*traceback;
    PyErr_Fetch(&error_type,&error_value,&traceback);PyObject *message=PyObject_Str(error_value);
    assert(message&&!strcmp(PyUnicode_AsUTF8(message),"PROVIDER_NATIVE_HOST_DENIED"));
    Py_DECREF(message);Py_XDECREF(error_type);Py_XDECREF(error_value);Py_XDECREF(traceback);
   }
  }
  struct stat before;int open_before=fstat(3,&before)==0;
  unsigned calls=c.listeners+c.handoffs+c.authorizations+c.factories+c.factory_checks;
  assert(!imortal_provider_host_once_v1(&config)&&calls==c.listeners+c.handoffs+c.authorizations+c.factories+c.factory_checks);PyErr_Clear();assert(!imortal_provider_host_once_v2(&enhanced)&&calls==c.listeners+c.handoffs+c.authorizations+c.factories+c.factory_checks);PyErr_Clear();
  struct stat after;if(open_before)assert(!fstat(3,&after)&&after.st_dev==before.st_dev&&after.st_ino==before.st_ino);
  _exit(0);
 }
 assert(!close(listener));
 PyObject *fd=PyLong_FromLong(client);assert(fd&&!PyDict_SetItemString(globals,"client_fd",fd));Py_DECREF(fd);
 const char *exchange="response=b''\ntry:\n raw=socket.socket(fileno=os.dup(client_fd));raw.settimeout(2)\n with f.client.wrap_socket(raw,server_hostname='authority.test') as secure:\n  secure.sendall(struct.pack('>I',188)+f.f.packet)\n  while len(response)<100:\n   part=secure.recv(100-len(response))\n   if not part:break\n   response+=part\nexcept OSError:pass\n";
 result=PyRun_String(exchange,Py_file_input,globals,globals);if(!result)PyErr_Print();assert(result);Py_DECREF(result);
 int child_status;assert(waitpid(child,&child_status,0)==child&&!close(client));
 int fatal=mode==27||mode==28||mode==33||mode==34||mode==35||mode==7||mode==8||mode==9||mode==10||mode==11||mode==12||mode==13||mode==14||mode==17||mode==22||mode==23;
 if(!WIFEXITED(child_status)||WEXITSTATUS(child_status)!=(fatal?126:0))fprintf(stderr,"coordinator case %u child status %d\n",mode,child_status);
 assert(WIFEXITED(child_status)&&WEXITSTATUS(child_status)==(fatal?126:0));
 if(broker){int broker_status;assert(waitpid(broker,&broker_status,0)==broker&&WIFEXITED(broker_status)&&!WEXITSTATUS(broker_status));}
 PyObject *response=PyDict_GetItemString(globals,"response");assert(response&&PyBytes_CheckExact(response));
 int success=mode==0||mode==1||mode==15||mode==21||mode==25||mode==26||mode==29||mode==37||mode==35;assert(PyBytes_GET_SIZE(response)==(success?100:0));
 puts("{\"passed\":true}");return 0;
}
