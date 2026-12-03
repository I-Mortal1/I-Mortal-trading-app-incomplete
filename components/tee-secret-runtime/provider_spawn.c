#define _GNU_SOURCE
#include "provider_spawn.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>
static int single_thread(void){
    DIR *directory=opendir("/proc/self/task");if(!directory)return 0;
    struct statfs fs;unsigned entries=0,threads=0;int valid=0;
    if(fstatfs(dirfd(directory),&fs)||fs.f_type!=PROC_SUPER_MAGIC)goto done;
    for(;;){errno=0;struct dirent *entry=readdir(directory);if(!entry){valid=!errno&&threads==1;break;}if(++entries>64)break;
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        threads++;if(threads>1)break;
    }
done:if(closedir(directory))valid=0;return valid;
}
int imortal_provider_spawn(struct imortal_provider_child *output){
    if(!output)return -1;
    *output=(struct imortal_provider_child){.pid=-1,.pidfd=-1,.bootstrap=-1};
    for(int fd=0;fd<3;fd++)if(fcntl(fd,F_GETFD)<0)return -1;
    struct sigaction children;
    if(geteuid()==0||!single_thread()||sigaction(SIGCHLD,NULL,&children)||children.sa_handler==SIG_IGN||(children.sa_flags&SA_NOCLDWAIT))return -1;
    int barrier[2];if(pipe2(barrier,O_CLOEXEC))return -1;
    if(fcntl(barrier[1],F_SETFL,O_NONBLOCK)){close(barrier[0]);close(barrier[1]);return -1;}
    pid_t parent=getpid();int pidfd=-1;struct clone_args arguments={.flags=CLONE_PIDFD,.pidfd=(uint64_t)(uintptr_t)&pidfd,.exit_signal=SIGCHLD};
    long child=syscall(SYS_clone3,&arguments,sizeof(arguments));
    if(child<0){close(barrier[0]);close(barrier[1]);return -1;}
    if(!child){
        close(barrier[1]);
        if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent)_exit(126);
        unsigned char release=0;ssize_t count=read(barrier[0],&release,1);close(barrier[0]);
        if(count!=1||release!=1||getppid()!=parent)_exit(126);
        *output=(struct imortal_provider_child){.pid=0,.pidfd=-1,.bootstrap=-1};return 0;
    }
    close(barrier[0]);*output=(struct imortal_provider_child){.pid=(pid_t)child,.pidfd=pidfd,.bootstrap=barrier[1]};int flags=fcntl(pidfd,F_GETFD);
    if(pidfd<3||flags<0||!(flags&FD_CLOEXEC)){
        if(pidfd>=0)syscall(SYS_pidfd_send_signal,pidfd,SIGKILL,NULL,0);
        return -1; /* Preserve ownership for caller retirement, even on denial. */
    }
    return 1;
}
