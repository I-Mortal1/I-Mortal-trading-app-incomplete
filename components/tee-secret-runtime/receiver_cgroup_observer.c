#define _GNU_SOURCE
#include "receiver_cgroup_observer.h"
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#define CGROUP2_MAGIC 0x63677270
int imortal_receiver_cgroup_events_parse(const void *data,size_t length,struct imortal_receiver_cgroup_events *out){
 if(!out)return 0;
 memset(out,0,sizeof(*out));
 if(!data||!length||length>128)return 0;
 const unsigned char *p=data;size_t at=0;unsigned seen=0;
 struct imortal_receiver_cgroup_events result={0};
 while(at<length){
  unsigned bit;size_t key;
  if(length-at>=10&&!memcmp(p+at,"populated ",10)){bit=1;key=10;}
  else if(length-at>=7&&!memcmp(p+at,"frozen ",7)){bit=2;key=7;}
  else return 0;
  if((seen&bit)||length-at<key+2||p[at+key]<'0'||p[at+key]>'1'||p[at+key+1]!='\n')return 0;
  unsigned value=p[at+key]-'0';
  if(bit==1)result.populated=value;else result.frozen=value;
  seen|=bit;at+=key+2;
 }
 if(seen!=3)return 0;
 *out=result;return 1;
}
static int identity(int fd,uint64_t device,uint64_t inode){
 if(fd<3||!device||!inode)return 0;
 struct stat st;struct statfs fs;
 int flags=fcntl(fd,F_GETFL);
 if(flags<0||(flags&O_ACCMODE)!=O_RDONLY||(flags&O_PATH))return 0;
 int descriptor=fcntl(fd,F_GETFD);
 return descriptor>=0&&(descriptor&FD_CLOEXEC)&&
  !fstat(fd,&st)&&S_ISREG(st.st_mode)&&
  (uint64_t)st.st_dev==device&&(uint64_t)st.st_ino==inode&&
  !fstatfs(fd,&fs)&&fs.f_type==CGROUP2_MAGIC;
}
int imortal_receiver_cgroup_events_read(int fd,uint64_t device,uint64_t inode,struct imortal_receiver_cgroup_events *out){
 if(!out)return 0;
 memset(out,0,sizeof(*out));
 if(!identity(fd,device,inode))return 0;
 unsigned char data[129];ssize_t n=pread(fd,data,sizeof(data),0);
 struct imortal_receiver_cgroup_events result;
 if(n<=0||n>128||!identity(fd,device,inode)||
  !imortal_receiver_cgroup_events_parse(data,(size_t)n,&result))return 0;
 *out=result;return 1;
}
