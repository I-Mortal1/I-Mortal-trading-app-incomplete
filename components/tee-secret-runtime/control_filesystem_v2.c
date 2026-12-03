#define _GNU_SOURCE
#include "control_filesystem_v2.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <linux/landlock.h>
#include <linux/magic.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>
static unsigned attempted;
int imortal_control_filesystem_v2(void){
 if(attempted)return -1;
 attempted=1;
 if(imortal_runtime_guard_owner()!=0||imortal_runtime_guard_check()!=0||syscall(SYS_landlock_create_ruleset,NULL,0,LANDLOCK_CREATE_RULESET_VERSION)<5)return -1;
 int dirs[2]={-1,-1},policy=-1,result=-1;const char *names[]={"/proc/self/task","/proc/self/fd"};
 for(unsigned i=0;i<2;i++){
  dirs[i]=open(names[i],O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);struct statfs fs;
  if(dirs[i]<0||fstatfs(dirs[i],&fs)||fs.f_type!=PROC_SUPER_MAGIC)goto done;
 }
 struct landlock_ruleset_attr rules={.handled_access_fs=(1ULL<<16)-1};
 policy=(int)syscall(SYS_landlock_create_ruleset,&rules,sizeof(rules.handled_access_fs),0);if(policy<0)goto done;
 for(unsigned i=0;i<2;i++){
  struct landlock_path_beneath_attr path={.parent_fd=dirs[i],.allowed_access=LANDLOCK_ACCESS_FS_READ_DIR};
  if(syscall(SYS_landlock_add_rule,policy,LANDLOCK_RULE_PATH_BENEATH,&path,0))goto done;
 }
 if(syscall(SYS_landlock_restrict_self,policy,0)||imortal_runtime_guard_check()!=0)goto done;
 // Confirm the needed directory access survived any previously installed
 // stricter policy; Landlock cannot widen a prior domain. No accepting fallback.
 for(unsigned i=0;i<2;i++){int fd=open(names[i],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)goto done;if(close(fd))goto done;}
 result=0;
done:
 if(policy>=0&&close(policy))result=-1;
 for(unsigned i=0;i<2;i++)if(dirs[i]>=0&&close(dirs[i]))result=-1;
 return result;
}
