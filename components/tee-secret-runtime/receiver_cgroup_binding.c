#define _GNU_SOURCE
#include "receiver_cgroup_binding.h"
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
static int directory(int fd,const struct imortal_receiver_cgroup_pin *pin){
 if(fd<3||!pin->device||!pin->directory_inode||!pin->events_inode||
  pin->directory_inode==pin->events_inode)return 0;
 struct stat st;struct statfs fs;
 int flags=fcntl(fd,F_GETFL);
 if(flags<0||!(flags&O_DIRECTORY)||(flags&O_PATH)||(flags&O_ACCMODE)!=O_RDONLY)return 0;
 int descriptor=fcntl(fd,F_GETFD);
 return descriptor>=0&&(descriptor&FD_CLOEXEC)&&!fstat(fd,&st)&&S_ISDIR(st.st_mode)&&
  (uint64_t)st.st_dev==pin->device&&(uint64_t)st.st_ino==pin->directory_inode&&
  st.st_uid==pin->directory_uid&&st.st_gid==pin->directory_gid&&
  !fstatfs(fd,&fs)&&fs.f_type==0x63677270;
}
int imortal_receiver_cgroup_bound_read(int dirfd,const struct imortal_receiver_cgroup_pin *supplied,struct imortal_receiver_cgroup_events *out){
 if(!out)return 0;
 memset(out,0,sizeof(*out));
 if(!supplied)return 0;
 const struct imortal_receiver_cgroup_pin pin=*supplied;
 if(!directory(dirfd,&pin))return 0;
 int fd=openat(dirfd,"cgroup.events",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
 if(fd<3){if(fd>=0)close(fd);return 0;}
 struct imortal_receiver_cgroup_events result;
 int read_ok=imortal_receiver_cgroup_events_read(fd,pin.device,pin.events_inode,&result);
 int close_ok=close(fd)==0;
 if(!read_ok||!close_ok||!directory(dirfd,&pin))return 0;
 *out=result;return 1;
}
