#define _GNU_SOURCE
#include "admission_capsule_python_v1.h"
#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
/* I_Mortal operator-only embedded runtime fixture; no production authority.
 * Pins/currentness here are synthetic self-observations, not live enrollment. */
struct context {unsigned mode,calls;};
static int listener_current(struct imortal_admission_listener_pin_v1 pin,void *ctx){(void)ctx;return pin.inode?1:0;}
static int mapper_current(struct imortal_admission_capsule_v1 pin,void *ctx){(void)ctx;return !memcmp(pin.bytes,"IMAH0001",8);}
static int reader_current(struct imortal_admission_capsule_v1 pin,void *value){
 struct context *c=value;unsigned call=++c->calls;assert(!memcmp(pin.bytes,"IMAH0001",8));
 if((c->mode==5&&call==1)||(c->mode==6&&call==2))return 0;
 if(c->mode==7&&call==1)usleep(350000);
 if(c->mode==9)memset(&pin,0,sizeof(pin));
 return 1;
}
int main(int argc,char **argv){
 assert(argc==6&&getuid()!=0&&getgid()!=0);unsigned mode=(unsigned)atoi(argv[1]);assert(mode<14);
 struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));
 int family=mode==1?AF_INET6:AF_INET;
 int listener=socket(family,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);assert(listener==3);
 struct sockaddr_storage address={0};socklen_t length;
 if(family==AF_INET){struct sockaddr_in *a=(struct sockaddr_in *)&address;a->sin_family=family;a->sin_addr.s_addr=htonl(INADDR_LOOPBACK);length=sizeof(*a);}
 else {struct sockaddr_in6 *a=(struct sockaddr_in6 *)&address;a->sin6_family=family;a->sin6_addr=in6addr_loopback;length=sizeof(*a);}
 assert(!bind(listener,(struct sockaddr *)&address,length)&&!listen(listener,1)&&!getsockname(listener,(struct sockaddr *)&address,&length));
 struct stat metadata;assert(!fstat(listener,&metadata));
 struct imortal_admission_listener_pin_v1 pin={.device=(uint64_t)metadata.st_dev,.inode=metadata.st_ino,.uid=getuid(),.gid=getgid(),.family=(uint16_t)family,.timeout_ms=250};pin.scope[0]=1;
 if(family==AF_INET){struct sockaddr_in *a=(struct sockaddr_in *)&address;pin.port=ntohs(a->sin_port);memcpy(pin.address,&a->sin_addr,4);}
 else {struct sockaddr_in6 *a=(struct sockaddr_in6 *)&address;pin.port=ntohs(a->sin6_port);memcpy(pin.address,&a->sin6_addr,16);}
 int client=socket(family,SOCK_STREAM|SOCK_CLOEXEC,0);assert(client==4&&!connect(client,(struct sockaddr *)&address,length));
 pid_t parent=getpid(),child=fork();assert(child>=0);
 if(!child){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent);assert(!close(client));
  if(mode==10)assert(imortal_admission_capsule_python_once_v1(NULL,NULL,NULL)==NULL&&!Py_IsInitialized());
  PyConfig config;PyConfig_InitIsolatedConfig(&config);config.site_import=0;config.install_signal_handlers=0;config.write_bytecode=0;
  assert(!PyStatus_Exception(PyConfig_SetBytesString(&config,&config.home,argv[4])));
  PyStatus status=Py_InitializeFromConfig(&config);PyConfig_Clear(&config);assert(!PyStatus_Exception(status));
  PyObject *path=PySys_GetObject("path"),*release=PyUnicode_FromString(argv[2]),*core_path=PyUnicode_FromString(argv[3]),*dependencies=PyUnicode_FromString(argv[5]);
  assert(path&&release&&core_path&&dependencies&&!PyList_Insert(path,0,dependencies)&&!PyList_Insert(path,0,core_path)&&!PyList_Insert(path,0,release));Py_DECREF(release);Py_DECREF(core_path);Py_DECREF(dependencies);
  PyObject *module=PyImport_ImportModule("provider_authority");if(!module)PyErr_Print();assert(module);
  PyObject *globals=PyDict_New();assert(globals&& !PyDict_SetItemString(globals,"__builtins__",PyEval_GetBuiltins())&&!PyDict_SetItemString(globals,"authority",module));
  const char *prepare="import hashlib, os, time\nassert authority.__file__.endswith('.so')\nns=os.stat('/proc/self/ns/time')\n";
  PyObject *evaluated=PyRun_String(prepare,Py_file_input,globals,globals);assert(evaluated);Py_DECREF(evaluated);
  if(mode==11)assert(Py_NewInterpreter()); /* Rejected before native FD adoption. */
  int blackhole=open("/dev/null",O_RDWR|O_CLOEXEC);assert(blackhole>=4);
  for(int fd=0;fd<3;fd++)assert(dup2(blackhole,fd)==fd);
  assert(!close(blackhole)&&!syscall(SYS_close_range,4U,~0U,0)); /* Fixture cleanup only. */
  assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)&&!prctl(PR_SET_DUMPABLE,0));
  struct imortal_admission_capsule_v1 mapped;assert(imortal_admission_accept_map_once_v1(&pin,listener_current,mapper_current,NULL,&mapped));
  assert(!fstat(4,&metadata));struct imortal_admission_capsule_pin_v1 enrolled={.device=(uint64_t)metadata.st_dev,.inode=metadata.st_ino,.expected=mapped};
  if(mode==3)enrolled.inode++;
  if(mode==4)enrolled.expected.bytes[80]^=1;
  if(mode==8)assert(dup3(4,5,O_CLOEXEC)==5);
  if(mode==13)PyErr_SetString(PyExc_ValueError,"SENSITIVE_TEST_SENTINEL");
  PyThreadState *released=mode==12?PyEval_SaveThread():NULL;
  struct context c={.mode=mode};PyObject *capsule=imortal_admission_capsule_python_once_v1(&enrolled,mode==2?NULL:reader_current,&c);
  if(released)PyEval_RestoreThread(released);
  int success=mode==0||mode==1||mode==9;assert((capsule!=NULL)==success);
  if(success){
   assert(PyBytes_CheckExact(capsule)&&PyBytes_GET_SIZE(capsule)==192&&!memcmp(PyBytes_AS_STRING(capsule),mapped.bytes,192)&&c.calls==2);
   assert(!PyDict_SetItemString(globals,"capsule",capsule));
   /* Observed fixture expectations below are NOT independent enrollment. */
   const char *decode="decoded=authority.decode_admission_capsule(capsule, expected_sha256=hashlib.sha256(capsule).digest(), expected_scope=bytes([1])+bytes(31), receiver_pid=os.getpid(), time_namespace_device=ns.st_dev, time_namespace_inode=ns.st_ino, now_ns=time.monotonic_ns(), timeout_ms=250)\nassert decoded.pin.inode == os.fstat(3).st_ino\nassert decoded.pin.local_port > 0 and decoded.pin.peer_port > 0\nassert decoded.deadline_ns > time.monotonic_ns()\n";
   evaluated=PyRun_String(decode,Py_file_input,globals,globals);assert(evaluated);Py_DECREF(evaluated);Py_DECREF(capsule);
  }else if(mode==12){assert(!PyErr_Occurred()&&c.calls==0);}
  else {
   assert(PyErr_Occurred());PyObject *type,*value,*trace;PyErr_Fetch(&type,&value,&trace);
   PyObject *message=PyObject_Str(value);assert(message&&!strcmp(PyUnicode_AsUTF8(message),"PROVIDER_CAPSULE_BRIDGE_DENIED"));
   Py_DECREF(message);Py_XDECREF(type);Py_XDECREF(value);Py_XDECREF(trace);
  }
  unsigned calls=c.calls;assert(imortal_admission_capsule_python_once_v1(&enrolled,reader_current,&c)==NULL&&c.calls==calls);PyErr_Clear();
  struct stat after;assert(!fstat(4,&after)&&after.st_dev==metadata.st_dev&&after.st_ino==metadata.st_ino);
  assert(fcntl(3,F_GETFD)>=0&&(fcntl(4,F_GETFD)&FD_CLOEXEC));_exit(0);
 }
 assert(!close(listener));int status;assert(waitpid(child,&status,0)==child);assert(!close(client));
 if(!WIFEXITED(status)||WEXITSTATUS(status))fprintf(stderr,"bridge case %u child status %d\n",mode,status);
 assert(WIFEXITED(status)&&WEXITSTATUS(status)==0);puts("{\"passed\":true}");return 0;
}
