#define _GNU_SOURCE
#include "admission_capsule_python_v1.h"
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
/* I_Mortal patched-runtime full-path fixture. All keys and currentness are
 * synthetic. Never close a library-owned entropy handle or relax inventories. */
static int listener_current(struct imortal_admission_listener_pin_v1 p,void *v){(void)v;return p.inode?1:0;}
static int capsule_current(struct imortal_admission_capsule_v1 p,void *v){(void)v;return !memcmp(p.bytes,"IMAH0001",8);}
int main(int argc,char **argv){
 assert(argc==8&&getuid()!=0&&getgid()!=0);unsigned mode=(unsigned)atoi(argv[1]);assert(mode<3);int family=mode==1?AF_INET6:AF_INET;
 struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));
 if(mode==2){
  assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
  struct sock_filter filter[]={BPF_STMT(BPF_LD|BPF_W|BPF_ABS,0),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getrandom,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOSYS),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
  struct sock_fprog program={.len=4,.filter=filter};assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));
 }
 PyConfig config;PyConfig_InitIsolatedConfig(&config);config.site_import=0;config.install_signal_handlers=0;config.write_bytecode=0;
 assert(!PyStatus_Exception(PyConfig_SetBytesString(&config,&config.home,argv[4])));
 assert(!PyStatus_Exception(PyConfig_SetBytesString(&config,&config.pycache_prefix,argv[7])));
 PyStatus status=Py_InitializeFromConfig(&config);PyConfig_Clear(&config);assert(!PyStatus_Exception(status));
 PyObject *path=PySys_GetObject("path");assert(path);
 for(int i=6;i>=2;i--){if(i==4)continue;PyObject *p=PyUnicode_FromString(argv[i]);assert(p&&!PyList_Insert(path,0,p));Py_DECREF(p);}
 PyObject *globals=PyDict_New();assert(globals&&!PyDict_SetItemString(globals,"__builtins__",PyEval_GetBuiltins()));
 const char *setup="import sys, os, time, random, hashlib, socket, struct\nassert sys.version_info[:3]==(3,12,16) and hasattr(os,'getrandom')\nimport provider_authority as a, provider_challenges as c, provider_pairs as p, imortal_custody.journal as j\nassert all(m.__file__.endswith('.so') for m in (a,c,p,j))\nimport test_provider_tls as fixtures\nfixtures.TlsTests.setUpClass()\nf=fixtures.TlsTests(); f.setUp()\nfixtures.TlsTests.tearDownClass()\n";
 PyObject *result=PyRun_String(setup,Py_file_input,globals,globals);
 if(mode==2){
  /* This crypto provider rejects forced kernel-entropy failure before creating
   * the TLS fixture. No listener, mapping, currentness or receipt exists. */
  assert(!result&&PyErr_Occurred());PyErr_Clear();puts("{\"passed\":true}");return 0;
 }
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
 int client=socket(family,SOCK_STREAM|SOCK_CLOEXEC,0);assert(client>=4);assert(client==4&&!connect(client,(struct sockaddr *)&address,size));
 pid_t parent=getpid(),child=fork();assert(child>=0);
 if(!child){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent&&!close(client));
  int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=4);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);
  assert(!close(null)); /* No close_range or entropy-descriptor cleanup. */
  assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)&&!prctl(PR_SET_DUMPABLE,0));
  struct imortal_admission_capsule_v1 mapped;
  assert(imortal_admission_accept_map_once_v1(&pin,listener_current,capsule_current,NULL,&mapped));
  assert(!fstat(4,&st));struct imortal_admission_capsule_pin_v1 enrolled={.device=(uint64_t)st.st_dev,.inode=st.st_ino,.expected=mapped};
  PyObject *packet=imortal_admission_capsule_python_once_v1(&enrolled,capsule_current,NULL);assert(packet&&!PyDict_SetItemString(globals,"capsule",packet));Py_DECREF(packet);
  const char *serve="ns=os.stat('/proc/self/ns/time')\nhandler=a.AdmissionTlsAcceptedSocket(authority=f.authority,context=f.server,verify_peer=f.current,monotonic=time.monotonic,timeout_ms=250)\nreceiver=a.AdmissionTlsCapsuleReceiver(handler=handler,expected_sha256=hashlib.sha256(capsule).digest(),expected_scope=bytes([1])+bytes(31),receiver_pid=os.getpid(),time_namespace_device=ns.st_dev,time_namespace_inode=ns.st_ino,verify_capsule=lambda b:b==capsule,verify_handoff=lambda proof:True)\nassert receiver.serve_capsule(capsule) is True\nassert f.f.signs==1\n";
  result=PyRun_String(serve,Py_file_input,globals,globals);assert(result);Py_DECREF(result);_exit(0);
 }
 assert(!close(listener));
 PyObject *fd=PyLong_FromLong(client);assert(fd&&!PyDict_SetItemString(globals,"client_fd",fd));Py_DECREF(fd);
 const char *exchange="raw=socket.socket(fileno=os.dup(client_fd));raw.settimeout(2)\nwith f.client.wrap_socket(raw,server_hostname='authority.test') as secure:\n secure.sendall(struct.pack('>I',188)+f.f.packet)\n response=b''\n while len(response)<100:\n  part=secure.recv(100-len(response))\n  assert part\n  response+=part\n assert response[:4]==struct.pack('>I',96)\n";
 result=PyRun_String(exchange,Py_file_input,globals,globals);if(!result)PyErr_Print();assert(result);Py_DECREF(result);
 int child_status;assert(waitpid(child,&child_status,0)==child&&!close(client));
 if(!WIFEXITED(child_status)||WEXITSTATUS(child_status))fprintf(stderr,"patched runtime TLS child status %d\n",child_status);
 assert(WIFEXITED(child_status)&&WEXITSTATUS(child_status)==0);puts("{\"passed\":true}");return 0;
}
