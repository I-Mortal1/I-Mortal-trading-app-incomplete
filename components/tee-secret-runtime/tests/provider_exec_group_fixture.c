#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef FAIL_ROLE
#define FAIL_ROLE 0
#endif
#ifndef STALL_ROLE
#define STALL_ROLE 0
#endif
extern char **environ;
int main(int argc,char **argv){
    if(argc!=1||environ[0])return 91;
    const char *names[]={"imortal-provider-registry","imortal-provider-record-release","imortal-native-admission"};
    unsigned role=0;for(unsigned i=0;i<3;i++)if(!strcmp(argv[0],names[i]))role=i+1;
    if(!role)return 92;
    int application=-1;
    for(int fd=3;fd<128;fd++)if(fcntl(fd,F_GETFD)>=0){struct stat st;if(application!=-1||fstat(fd,&st)||!S_ISFIFO(st.st_mode))return 93;application=fd;}
    if(application<3)return 94;
    char marker=(char)('0'+role);if(write(application,&marker,1)!=1)return 95;
    if(role==FAIL_ROLE)return 96;
    if(role==STALL_ROLE)for(;;)pause();
    return 0;
}
