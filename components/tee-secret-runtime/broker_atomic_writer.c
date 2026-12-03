#define _GNU_SOURCE
#include "broker_atomic_writer.h"
#include "runtime_guard.h"
#include <signal.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

_Static_assert(ATOMIC_INT_LOCK_FREE==2,"I_Mortal lock-free attempt guard required");
static atomic_uint attempted;
static int signal_safe(void){
    struct sigaction action;
    /* Do not change process signal policy. Factory must install SIG_IGN before
     * admission so a broken pipe yields a terminal error, not uncontrolled exit. */
    return !sigaction(SIGPIPE,NULL,&action)&&action.sa_handler==SIG_IGN;
}
static int timely(const struct timespec *started,struct timespec *last,const struct timespec *deadline){
    struct timespec now;
    if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<0||
       now.tv_nsec<0||now.tv_nsec>=1000000000L||now.tv_sec<started->tv_sec||
       (now.tv_sec==started->tv_sec&&now.tv_nsec<started->tv_nsec)||
       now.tv_sec<last->tv_sec||(now.tv_sec==last->tv_sec&&now.tv_nsec<last->tv_nsec))return 0;
    if(deadline&&(deadline->tv_sec<0||deadline->tv_nsec<0||deadline->tv_nsec>=1000000000L||
       now.tv_sec>deadline->tv_sec||(now.tv_sec==deadline->tv_sec&&now.tv_nsec>=deadline->tv_nsec)))return 0;
    time_t seconds=now.tv_sec-started->tv_sec;
    if(!(seconds<15||(seconds==15&&now.tv_nsec<started->tv_nsec)))return 0;
    *last=now;return 1;
}
int imortal_broker_atomic_write(const struct imortal_receiver_message *input,
    const struct imortal_broker_writer_pipe *input_pipe,const uint8_t *frame,size_t size,
    imortal_broker_action_reserve reserve,void *context){
    if(atomic_exchange_explicit(&attempted,1,memory_order_relaxed)!=0)return 0;
    if(!input||!input_pipe||!frame||!reserve||size<=I_MORTAL_BROKER_FRAME_HEADER||
       size>I_MORTAL_BROKER_FRAME_MAX)return 0;
    const struct imortal_receiver_message claim=*input;
    const struct imortal_broker_writer_pipe pipe=*input_pipe;
    uint8_t bytes[I_MORTAL_BROKER_FRAME_MAX];memcpy(bytes,frame,size);
    struct timespec started,last,deadline={0};
    if(clock_gettime(CLOCK_MONOTONIC,&started)||started.tv_sec<0||started.tv_nsec<0||
       started.tv_nsec>=1000000000L)return 0;
    last=started;
    if(!signal_safe()||
       !imortal_broker_claimed_request_frame_check(bytes,size,&claim)||
       !imortal_broker_writer_pipe_check(&pipe,size)||!timely(&started,&last,NULL))return 0;
    if(reserve(claim,pipe,&deadline,context)!=1)return 0;
    /* Reservation is now burned even if any check or the sole write fails.
     * No callbacks after final topology check; exclusive ownership is essential. */
    if(!timely(&started,&last,&deadline)||!signal_safe()||
       !imortal_broker_claimed_request_frame_check(bytes,size,&claim)||
       !imortal_broker_writer_pipe_check(&pipe,size)||
       imortal_runtime_guard_check()||imortal_runtime_guard_owner()||!timely(&started,&last,&deadline))return 0;
    ssize_t count=write(pipe.descriptor,bytes,size);
    /* No EINTR/EAGAIN retry and no partial remainder; uncertainty is terminal. */
    return count>=0&&(size_t)count==size;
}
