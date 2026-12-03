#define _GNU_SOURCE
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
extern char **environ;
int main(int argc,char **argv){
 if(argc!=1||!argv||strcmp(argv[0],"imortal-execution-registry")||!environ||environ[0])return 91;
 int kind=0;socklen_t size=sizeof(kind);if(getsockopt(3,SOL_SOCKET,SO_TYPE,&kind,&size)||kind!=SOCK_SEQPACKET)return 92;
 char policy[64]={0};const char expected[]="PUBLIC_REGISTRY_BOOTSTRAP_V1";
 if(pread(4,policy,sizeof(expected)-1,0)!=(ssize_t)(sizeof(expected)-1)||memcmp(policy,expected,sizeof(expected)-1))return 93;
 if(pwrite(4,"X",1,0)!=-1||ftruncate(4,1)!=-1)return 94;
 if(fcntl(3,F_GETFD)&FD_CLOEXEC||fcntl(4,F_GETFD)&FD_CLOEXEC)return 95;
 if(fcntl(5,F_GETFD)>=0){struct stat st;if(fstat(5,&st)||!S_ISCHR(st.st_mode)||st.st_rdev!=makedev(1,3))return 96;close(5);}
 for(int fd=6;fd<128;fd++)if(fcntl(fd,F_GETFD)>=0)return 97;
 struct rlimit core;if(getrlimit(RLIMIT_CORE,&core)||core.rlim_cur||core.rlim_max||prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1)return 98;

 int readfd=open("write-sentinel",O_RDONLY|O_CLOEXEC);char value[6]={0};
 if(readfd<0||read(readfd,value,5)!=5||memcmp(value,"SAFE!",5)||close(readfd))return 101;
 errno=0;if(open("write-sentinel",O_WRONLY|O_CLOEXEC)!=-1||errno!=EACCES)return 102;
 errno=0;if(open("new-file",O_CREAT|O_WRONLY|O_EXCL,0600)!=-1||errno!=EACCES)return 103;
 errno=0;if(truncate("write-sentinel",0)!=-1||errno!=EACCES)return 104;
 errno=0;if(unlink("write-sentinel")!=-1||errno!=EACCES)return 105;
 errno=0;if(rename("write-sentinel","renamed")!=-1||errno!=EACCES)return 106;
 errno=0;if(mkdir("new-directory",0700)!=-1||errno!=EACCES)return 107;
 errno=0;if(symlink("write-sentinel","new-link")!=-1||errno!=EACCES)return 108;
 int null=open("/dev/null",O_WRONLY|O_CLOEXEC);
 if(null!=-1||errno!=EACCES)return 109;
 return 0;
}
