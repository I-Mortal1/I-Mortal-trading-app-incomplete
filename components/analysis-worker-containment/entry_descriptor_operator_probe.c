/* I_Mortal operator-only fixed descriptor diagnostic; NOT an app/model tool.
 * Separate diagnostic-only build exception required. No external endpoint,
 * metadata request, credential, environment input, file content or signing.
 * Uses only /dev/null, anonymous pipes and local Unix socketpairs. */
#define _GNU_SOURCE
#include "entry_input_policy.h"
#include <stdio.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>

static int child_case(unsigned scenario,int output,int errors) {
    int nullfd=open("/dev/null",O_RDONLY|O_CLOEXEC);
    if(nullfd<0 || dup2(nullfd,0)!=0 || dup2(output,1)!=1 || dup2(errors,2)!=2)return 10;
    /* No inherited operator descriptors survive into the tested inventory. */
    if(syscall(SYS_close_range,3U,~0U,0U)!=0)return 11;
    if(scenario==1 && dup(0)<3)return 12; /* Unapproved extra descriptor. */
    if(scenario==2 || scenario==7) {
        int pair[2];
        if(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair))return 13;
        if(scenario==2) {
            if(dup2(pair[0],0)!=0)return 14;
            if(close(pair[0]) || close(pair[1]))return 15;
        } /* scenario 7 leaves connected sockets above descriptor 2. */
    }
    if(scenario==3 && dup2(1,2)!=2)return 16; /* Aliased output pipes. */
    if(scenario==4 && close(0))return 17;
    if(scenario==5) {
        int fd=open("/dev/null",O_WRONLY|O_CLOEXEC);
        if(fd<3 || dup2(fd,0)!=0 || close(fd))return 18;
    }
    if(scenario==6) {
        int fd=open("/dev/null",O_WRONLY|O_CLOEXEC);
        if(fd<3 || dup2(fd,1)!=1 || close(fd))return 19;
    }
    if(scenario==8) {
        int pair[2];if(pipe2(pair,O_CLOEXEC))return 20;
        if(dup2(pair[0],0)!=0 || close(pair[0]) || close(pair[1]))return 21;
    }
    int accepted=exact_descriptors();
    return accepted==(scenario==0)?0:22;
}

int main(void) {
    /* Reference header's unrelated helpers without calling or relaxing them. */
    (void)&exact_environment;(void)&exact_arguments;
    if(getuid()==0 || geteuid()!=getuid())return 90;
    if(prctl(PR_SET_DUMPABLE,0,0,0,0) || prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return 91;
    alarm(25);
    unsigned passed=0;
    for(unsigned scenario=0;scenario<9;scenario++) {
        int output[2],errors[2];
        if(pipe2(output,O_CLOEXEC) || pipe2(errors,O_CLOEXEC))return 92;
        pid_t parent=getpid(),child=fork();
        if(child<0)return 93;
        if(child==0) {
            if(prctl(PR_SET_PDEATHSIG,SIGKILL) || getppid()!=parent)_exit(94);
            alarm(2);
            _exit(child_case(scenario,output[1],errors[1]));
        }
        int status=0;pid_t waited;
        do {waited=waitpid(child,&status,0);} while(waited<0 && errno==EINTR);
        int failed=close(output[0]);failed|=close(output[1]);
        failed|=close(errors[0]);failed|=close(errors[1]);
        if(failed || waited!=child || !WIFEXITED(status) || WEXITSTATUS(status)!=0) {
            printf("I_Mortal descriptor case %u failed\n",scenario);return 95;
        }
        passed++;
    }
    printf("I_Mortal descriptor cases passed: %u; production_ready=false\n",passed);
    return passed==9?0:96;
}
