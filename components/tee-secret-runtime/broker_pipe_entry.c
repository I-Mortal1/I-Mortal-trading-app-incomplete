#define _GNU_SOURCE
#include "broker_pipe_entry.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <linux/magic.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

struct pipe_snapshot {
    struct stat metadata;
    int flags,fdflags;
};

static int sample(unsigned role,struct pipe_snapshot *out){
    if(role>2||!out)return 0;
    const int fd=5+(int)role;
    struct statfs filesystem;
    out->flags=fcntl(fd,F_GETFL);out->fdflags=fcntl(fd,F_GETFD);
    if(out->flags!=((role==0?O_RDONLY:O_WRONLY)|O_NONBLOCK)||out->fdflags!=0||
       fstat(fd,&out->metadata)||fstatfs(fd,&filesystem)||filesystem.f_type!=PIPEFS_MAGIC||
       !S_ISFIFO(out->metadata.st_mode)||out->metadata.st_uid!=geteuid()||
       out->metadata.st_gid!=getegid())return 0;
    return 1;
}

static int unchanged(const struct pipe_snapshot *a,const struct pipe_snapshot *b){
    return a->flags==b->flags&&a->fdflags==b->fdflags&&
        a->metadata.st_dev==b->metadata.st_dev&&a->metadata.st_ino==b->metadata.st_ino&&
        a->metadata.st_mode==b->metadata.st_mode&&a->metadata.st_uid==b->metadata.st_uid&&
        a->metadata.st_gid==b->metadata.st_gid&&a->metadata.st_rdev==b->metadata.st_rdev;
}

int imortal_broker_pipe_entry_check(const struct imortal_receiver_root_policy *input){
    if(!input)return 0;
    const struct imortal_receiver_root_policy policy=*input;
    if(policy.role!=IMORTAL_ROOT_PRINCIPAL||!imortal_receiver_root_policy_check(&policy))return 0;
    const int inventory[]={3,4,5,6,7};
    if(imortal_runtime_guard_null_standard_streams()||
       imortal_runtime_guard_inherited_descriptors(inventory,5))return 0;
    struct pipe_snapshot before[3],after;
    for(unsigned i=0;i<3;i++){
        if(!sample(i,&before[i]))return 0;
        for(unsigned j=0;j<i;j++)
            if(before[i].metadata.st_dev==before[j].metadata.st_dev&&
               before[i].metadata.st_ino==before[j].metadata.st_ino)return 0;
    }
    /* Complete re-sampling catches drift during another endpoint's check.
     * Dedicated native ownership/no concurrent FD replacement remains required. */
    for(unsigned i=0;i<3;i++)if(!sample(i,&after)||!unchanged(&before[i],&after))return 0;
    return !imortal_runtime_guard_inherited_descriptors(inventory,5);
}
