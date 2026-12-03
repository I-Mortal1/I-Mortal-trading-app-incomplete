#define _GNU_SOURCE
#include "receiver_root_policy.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
int main(int argc,char **argv){
 assert(argc==3);int scenario=atoi(argv[1]);struct imortal_receiver_root_policy policy={.uid=getuid(),.gid=getgid(),.role=(unsigned)atoi(argv[2])};
 struct stat st;assert(!lstat("/",&st));policy.root_device=st.st_dev;policy.root_inode=st.st_ino;
 const char *names[]={"/proc/self/ns/mnt","/proc/self/ns/net","/proc/self/ns/pid","/proc/self/ns/user","/proc/self/ns/ipc","/proc/self/ns/uts"};
 for(unsigned i=0;i<6;i++){int fd=open(names[i],O_RDONLY|O_CLOEXEC);assert(fd>=0&&!fstat(fd,&st));policy.namespace_inode[i]=st.st_ino;close(fd);}
 switch(scenario){case 1:policy.root_inode++;break;case 2:policy.namespace_inode[0]++;break;case 3:policy.uid++;break;case 4:policy.role=3;break;case 5:policy.namespace_inode[5]=0;break;case 6:policy.gid++;break;case 8:policy.root_device=0;break;}
 int actual=imortal_receiver_root_policy_check(scenario==7?NULL:&policy);assert(actual==(scenario==0));return 0;
}
