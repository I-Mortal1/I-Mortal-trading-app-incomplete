/* I_Mortal operator-only fixed synthetic filter diagnostic, NOT a worker tool.
 * Compile/run only under the separately approved diagnostic exception. No argv,
 * environment values, credentials, endpoint addresses, DNS, packets or signing.
 * Includes the actual current constructor/filter, never a relaxed test variant.
 */
#define _GNU_SOURCE
#include "analysis_syscalls.c"
#include <stdio.h>
#include <sys/socket.h>

static int rejected(long result) {
    int saved=errno;
    if(result>=0)close((int)result); /* Creation case: never retain a socket. */
    return result==-1 && saved==EPERM;
}

int main(void) {
    unsigned passed=0;
    const long operations[]={SYS_connect,SYS_bind,SYS_listen,SYS_accept,SYS_accept4,
        SYS_shutdown,SYS_sendto,SYS_sendmsg,SYS_sendmmsg,SYS_recvfrom,SYS_recvmsg,
        SYS_recvmmsg,SYS_getsockname,SYS_getpeername,SYS_getsockopt,SYS_setsockopt};
    for(unsigned i=0;i<sizeof(operations)/sizeof(operations[0]);i++) {
        /* Invalid FD and null/zero arguments cannot designate an endpoint.
         * EPERM must come from the real filter rather than EBADF/EINVAL. */
        errno=0;
        long result=syscall(operations[i],-1L,0L,0L,0L,0L,0L);
        if(result!=-1 || errno!=EPERM){printf("I_Mortal socket-operation case %u failed\n",i);return 30;}
        passed++;
    }
    const int domains[]={AF_INET,AF_INET6,AF_UNIX};
    for(unsigned i=0;i<sizeof(domains)/sizeof(domains[0]);i++) {
        errno=0;
        if(!rejected(socket(domains[i],SOCK_STREAM|SOCK_CLOEXEC,0))) {
            printf("I_Mortal socket-creation case %u failed\n",i);return 31;
        }
        passed++;
    }
    int pair[2]={-1,-1};errno=0;
    int result=socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair),saved=errno;
    if(result==0){close(pair[0]);close(pair[1]);}
    if(result!=-1 || saved!=EPERM){puts("I_Mortal socketpair case failed");return 32;}
    passed++;
    if(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1)return 33;
    passed++;
    if(prctl(PR_GET_SECCOMP,0,0,0,0)!=2)return 34;
    passed++;
    if(prctl(PR_GET_DUMPABLE,0,0,0,0)!=0)return 35;
    passed++;
    errno=0;
    if(prctl(PR_SET_DUMPABLE,1,0,0,0)!=-1 || errno!=EPERM)return 36;
    passed++;
    errno=0;
    if(prctl(PR_SET_PTRACER,PR_SET_PTRACER_ANY,0,0,0)!=-1 || errno!=EPERM)return 37;
    passed++;
    if(prctl(PR_GET_DUMPABLE,0,0,0,0)!=0)return 38;
    passed++;
    printf("I_Mortal synthetic filter cases passed: %u; production_ready=false\n",passed);
    return passed==26?0:39;
}
