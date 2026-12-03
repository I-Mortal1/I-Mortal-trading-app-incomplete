#define _GNU_SOURCE
#include "control_filesystem_v2.h"
#include "filesystem_guard.h"
#include "runtime_guard.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>
static unsigned inject,count;
int __real_fstatfs(int,struct statfs *);
int __wrap_fstatfs(int fd,struct statfs *s){int r=__real_fstatfs(fd,s);if(inject&&++count==2&&!r)s->f_type=0;return r;}
int main(int argc,char **argv){
 assert(argc==3);unsigned mode=(unsigned)atoi(argv[1]);int pair[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair));assert(dup2(pair[0],10)==10);close(pair[0]);close(pair[1]);
 int retained=open(argv[2],O_RDONLY|O_CLOEXEC);assert(retained>=3);const int expected[]={10};assert(imortal_runtime_guard_inherited_descriptors(expected,1)==-1);
 if(mode!=4){assert(!close(retained));assert(!imortal_runtime_guard_inherited_descriptors(expected,1));}
 if(mode==5)assert(imortal_control_filesystem_v2()==-1);
 assert(imortal_runtime_guard_init()==0);
 if(mode==1){assert(!imortal_filesystem_guard(-1));assert(imortal_runtime_guard_inherited_descriptors(expected,1)==-1);}
 if(mode==2){struct sock_filter code[]={BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_landlock_create_ruleset,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOSYS),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};struct sock_fprog p={4,code};assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&p));}
 if(mode==3){inject=1;count=0;}
 int result=imortal_control_filesystem_v2();assert((result==0)==(mode==0||mode==4));assert(imortal_control_filesystem_v2()==-1);
 if(result){puts("PASS");return 0;}
 assert(!imortal_runtime_guard_check());assert((imortal_runtime_guard_inherited_descriptors(expected,1)==0)==(mode==0));
 errno=0;assert(open(argv[2],O_RDONLY)==-1&&errno==EACCES);
 errno=0;assert(open(argv[2],O_WRONLY|O_TRUNC)==-1&&errno==EACCES);
 errno=0;assert(open("/proc/self/environ",O_RDONLY)==-1&&errno==EACCES);
 errno=0;assert(open("/proc/self/status",O_RDONLY)==-1&&errno==EACCES);
 errno=0;assert(open("/",O_RDONLY|O_DIRECTORY)==-1&&errno==EACCES);
 errno=0;assert(unlink(argv[2])==-1&&(errno==EACCES||errno==EPERM));
 assert(imortal_runtime_guard_inherited_descriptors(NULL,0)==-1); // FD10 not silently admitted.
 if(mode==4){char c;assert(read(retained,&c,1)==1&&c=='P');close(retained);} // Explicit retroactivity limitation; inventory rejected it.
 puts("PASS");return 0;
}
