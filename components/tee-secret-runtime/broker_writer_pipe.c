#define _GNU_SOURCE
#include "broker_writer_pipe.h"
#include "broker_request_frame.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <linux/magic.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

static int sample(const struct imortal_broker_writer_pipe *expected,size_t size){
    struct stat metadata;
    struct statfs filesystem;
    if(imortal_runtime_guard_check()||imortal_runtime_guard_owner()||
       fcntl(expected->descriptor,F_GETFL)!=(O_WRONLY|O_NONBLOCK)||
       fcntl(expected->descriptor,F_GETFD)!=FD_CLOEXEC||
       fstat(expected->descriptor,&metadata)||fstatfs(expected->descriptor,&filesystem)||
       filesystem.f_type!=PIPEFS_MAGIC||!S_ISFIFO(metadata.st_mode)||
       metadata.st_dev!=expected->device||metadata.st_ino!=expected->inode||
       metadata.st_uid!=expected->owner||metadata.st_gid!=expected->group)return 0;
    /* No guessed PIPE_BUF constant: the entire frame must fit this endpoint's
     * actual atomic-write limit. Indeterminate/error results deny. This is not
     * evidence of available capacity, peer identity or consumer readiness. */
    long limit=fpathconf(expected->descriptor,_PC_PIPE_BUF);
    return limit>0&&size<=(size_t)limit;
}

int imortal_broker_writer_pipe_check(const struct imortal_broker_writer_pipe *input,size_t size){
    if(!input||size<=I_MORTAL_BROKER_FRAME_HEADER||size>I_MORTAL_BROKER_FRAME_MAX)return 0;
    const struct imortal_broker_writer_pipe expected=*input;
    if(expected.descriptor<3||!expected.inode||!expected.owner||!expected.group||
       expected.owner!=geteuid()||expected.group!=getegid())return 0;
    /* Dedicated single-threaded native ownership remains mandatory. Sampling
     * twice detects observed drift; it does not exclude replacement races. */
    return sample(&expected,size)&&sample(&expected,size)&&
        !imortal_runtime_guard_check()&&!imortal_runtime_guard_owner();
}
