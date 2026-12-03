#define _GNU_SOURCE
#include "filesystem_guard.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <linux/landlock.h>
#include <linux/magic.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

/* Reviewed FS rights through ABI 5. Missing ABI/rights never degrade silently.
 * Network/socket and namespace restrictions belong to runtime_guard, while
 * inherited-descriptor admission remains mandatory at the worker entry. */
static const uint64_t handled=(1ULL<<16)-1;
static int installed;

int imortal_filesystem_guard(int storage_directory) {
    if(installed || storage_directory < -1 || imortal_runtime_guard_check())return -1;
    if(storage_directory>=0){
        struct stat st;int flags=fcntl(storage_directory,F_GETFL);
        if(flags<0 || (flags&O_PATH) || (flags&O_ACCMODE)!=O_RDONLY || fstat(storage_directory,&st) ||
           !S_ISDIR(st.st_mode) || st.st_uid!=geteuid() || (st.st_mode&07777)!=0700)return -1;
    }
    if(syscall(SYS_landlock_create_ruleset,NULL,0,LANDLOCK_CREATE_RULESET_VERSION)<5)return -1;
    /* No file-content right is granted beneath proc task metadata. */
    int tasks=open("/proc/self/task",O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(tasks<0)return -1;
    struct statfs fs;int result=-1;
    if(fstatfs(tasks,&fs) || fs.f_type!=PROC_SUPER_MAGIC)goto close_tasks;
    struct landlock_ruleset_attr rules={.handled_access_fs=handled};
    /* Only the filesystem prefix is used, independent of newer header fields. */
    int policy=(int)syscall(SYS_landlock_create_ruleset,&rules,sizeof(rules.handled_access_fs),0);
    if(policy<0)goto close_tasks;
    struct landlock_path_beneath_attr path={.parent_fd=tasks,.allowed_access=LANDLOCK_ACCESS_FS_READ_DIR};
    if(syscall(SYS_landlock_add_rule,policy,LANDLOCK_RULE_PATH_BENEATH,&path,0))goto close_policy;
    if(storage_directory>=0){
        path.parent_fd=storage_directory;
        path.allowed_access=LANDLOCK_ACCESS_FS_READ_FILE|LANDLOCK_ACCESS_FS_READ_DIR|
            LANDLOCK_ACCESS_FS_WRITE_FILE|LANDLOCK_ACCESS_FS_MAKE_REG|
            LANDLOCK_ACCESS_FS_REMOVE_FILE|LANDLOCK_ACCESS_FS_REFER|LANDLOCK_ACCESS_FS_TRUNCATE;
        if(syscall(SYS_landlock_add_rule,policy,LANDLOCK_RULE_PATH_BENEATH,&path,0))goto close_policy;
    }
    if(syscall(SYS_landlock_restrict_self,policy,0))goto close_policy;
    installed=1;
    result=imortal_runtime_guard_check()==0?0:-1;
close_policy:
    if(close(policy))result=-1;
close_tasks:
    if(close(tasks))result=-1;
    return result;
}
