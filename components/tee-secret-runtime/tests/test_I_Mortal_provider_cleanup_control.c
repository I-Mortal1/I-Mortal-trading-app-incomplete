#define _GNU_SOURCE
/* I_Mortal public control-flow fixture only. Compile with linker wrappers for
 * close, sigprocmask, sigaction, sigismember, syscall and waitid. No actual child,
 * descriptor close, signal policy, watchdog or kernel process operation occurs.
 */
#include "../provider_supervisor.h"
#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
static unsigned close_mask,watch_result,close_calls,entry_calls;
int __wrap_close(int fd){
    assert(fd==101||fd==102);close_calls++;
    return close_mask&(fd==101?1u:2u)?-1:0;
}
int __wrap_sigprocmask(int how,const sigset_t *set,sigset_t *old){
    assert(how==SIG_BLOCK&&!set&&old);return 0;
}
int __wrap_sigaction(int signal,const struct sigaction *action,struct sigaction *old){
    assert(signal==SIGPIPE&&!action&&old);old->sa_handler=SIG_IGN;return 0;
}
int __wrap_sigismember(const sigset_t *set,int signal){assert(set&&signal==SIGPIPE);return 1;}
long __wrap_syscall(long operation,...){(void)operation;abort();}
int __wrap_waitid(idtype_t kind,id_t id,siginfo_t *status,int flags){
    (void)kind;(void)id;(void)status;(void)flags;abort();
}
int imortal_provider_spawn(struct imortal_provider_child *child){
    *child=(struct imortal_provider_child){.pid=12345,.pidfd=101,.bootstrap=102};return 1;
}
int imortal_provider_watchdog(int pidfd,int bootstrap,unsigned timeout,
                             struct imortal_provider_retirement *retirement){
    assert(pidfd==101&&bootstrap==102&&timeout==250);
    retirement->reaped=1;return (int)watch_result;
}
static int never_entry(void *context){(void)context;entry_calls++;abort();}
int main(void){
    for(close_mask=0;close_mask<4;close_mask++)for(watch_result=0;watch_result<2;watch_result++){
        struct imortal_provider_supervision state={0};close_calls=0;
        int result=imortal_provider_supervise(&state,250,never_entry,NULL,NULL);
        assert(result==(close_mask==0&&watch_result==1));
        assert(state.completed==(unsigned)result);
        assert(state.cleanup_uncertain==(close_mask!=0));
        assert(state.retirement.reaped==1&&state.child.pidfd==-1&&state.child.bootstrap==-1);
        assert(close_calls==2&&entry_calls==0);
        assert(!imortal_provider_supervise(&state,250,never_entry,NULL,NULL));
        assert(close_calls==2&&state.cleanup_uncertain==(close_mask!=0));
        printf("I_Mortal-cleanup-control-%u-%u\n",close_mask,watch_result);
    }
    assert(!imortal_provider_supervise(NULL,250,never_entry,NULL,NULL));
    puts("I_Mortal-cleanup-null-state-denied");return 0;
}
