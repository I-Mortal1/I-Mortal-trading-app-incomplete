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
#include <sys/sysmacros.h>
#include "runtime_guard.h"
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
/* I_Mortal real runtime-inventory DENIAL fixture, NOT full TLS acceptance.
 * Do not close the crypto runtime-owned entropy handle to manufacture success.
 * All authority/TLS keys are synthetic;
 * fixture pins/currentness are self-observations, never production enrollment. */
static unsigned calls;
static int listener_current(struct imortal_admission_listener_pin_v1 p,void *v){(void)v;calls++;return p.inode?1:0;}
static int capsule_current(struct imortal_admission_capsule_v1 p,void *v){(void)v;calls++;return !memcmp(p.bytes,"IMAH0001",8);}
int main(int argc,char **argv){
 assert(argc==8&&getuid()!=0&&getgid()!=0);int family=atoi(argv[1])?AF_INET6:AF_INET;
 struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));
 PyConfig config;PyConfig_InitIsolatedConfig(&config);config.site_import=0;config.install_signal_handlers=0;config.write_bytecode=0;
 assert(!PyStatus_Exception(PyConfig_SetBytesString(&config,&config.home,argv[4])));
 assert(!PyStatus_Exception(PyConfig_SetBytesString(&config,&config.pycache_prefix,argv[7])));
 PyStatus status=Py_InitializeFromConfig(&config);PyConfig_Clear(&config);assert(!PyStatus_Exception(status));
 PyObject *path=PySys_GetObject("path");assert(path);
 for(int i=6;i>=2;i--){if(i==4)continue;PyObject *p=PyUnicode_FromString(argv[i]);assert(p&&!PyList_Insert(path,0,p));Py_DECREF(p);}
 PyObject *globals=PyDict_New();assert(globals&&!PyDict_SetItemString(globals,"__builtins__",PyEval_GetBuiltins()));
 const char *setup="import provider_authority as a, provider_challenges as c, provider_pairs as p, imortal_custody.journal as j\nassert all(m.__file__.endswith('.so') for m in (a,c,p,j))\nimport test_provider_tls as fixtures\nfixtures.TlsTests.setUpClass()\nf=fixtures.TlsTests(); f.setUp()\nfixtures.TlsTests.tearDownClass()\nimport os, time, hashlib, socket, struct\n";
 PyObject *result=PyRun_String(setup,Py_file_input,globals,globals);if(!result)PyErr_Print();assert(result);Py_DECREF(result);
 struct stat entropy;assert(!fstat(3,&entropy)&&S_ISCHR(entropy.st_mode)&&major(entropy.st_rdev)==1&&minor(entropy.st_rdev)==9);
 int listener=socket(family,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);assert(listener==4);
 struct sockaddr_storage address={0};socklen_t size;
 if(family==AF_INET){struct sockaddr_in *v=(struct sockaddr_in *)&address;v->sin_family=family;v->sin_addr.s_addr=htonl(INADDR_LOOPBACK);size=sizeof(*v);}
 else {struct sockaddr_in6 *v=(struct sockaddr_in6 *)&address;v->sin6_family=family;v->sin6_addr=in6addr_loopback;size=sizeof(*v);}
 assert(!bind(listener,(struct sockaddr *)&address,size)&&!listen(listener,1)&&!getsockname(listener,(struct sockaddr *)&address,&size));
 struct stat st;assert(!fstat(listener,&st));struct imortal_admission_listener_pin_v1 pin={.device=(uint64_t)st.st_dev,.inode=st.st_ino,.uid=getuid(),.gid=getgid(),.family=(uint16_t)family,.timeout_ms=250};pin.scope[0]=1;
 if(family==AF_INET){struct sockaddr_in *v=(struct sockaddr_in *)&address;pin.port=ntohs(v->sin_port);memcpy(pin.address,&v->sin_addr,4);}
 else {struct sockaddr_in6 *v=(struct sockaddr_in6 *)&address;pin.port=ntohs(v->sin6_port);memcpy(pin.address,&v->sin6_addr,16);}
 pid_t parent=getpid(),child=fork();assert(child>=0);
 if(!child){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent);
  int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=5);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);
  assert(!close(null)); /* Preserve runtime-owned entropy and listener handles. */
  assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)&&!prctl(PR_SET_DUMPABLE,0));
  assert(!imortal_runtime_guard_null_standard_streams());
  struct imortal_admission_capsule_v1 mapped;memset(&mapped,0xff,sizeof(mapped));
  assert(!imortal_admission_accept_map_once_v1(&pin,listener_current,capsule_current,NULL,&mapped)&&calls==0);
  for(unsigned i=0;i<192;i++)assert(!mapped.bytes[i]);
  struct stat actual;assert(!fstat(3,&actual)&&actual.st_dev==entropy.st_dev&&actual.st_ino==entropy.st_ino&&actual.st_rdev==entropy.st_rdev);
  assert(!fstat(4,&actual)&&actual.st_dev==st.st_dev&&actual.st_ino==st.st_ino);_exit(0);
 }
 int child_status;assert(waitpid(child,&child_status,0)==child);assert(!close(listener));
 if(!WIFEXITED(child_status)||WEXITSTATUS(child_status))fprintf(stderr,"runtime inventory denial child status %d\n",child_status);
 assert(WIFEXITED(child_status)&&WEXITSTATUS(child_status)==0);puts("{\"passed\":true}");return 0;
}
