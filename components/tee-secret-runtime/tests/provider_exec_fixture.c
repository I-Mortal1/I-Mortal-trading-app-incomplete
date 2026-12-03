#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
extern char **environ;
int main(int argc,char **argv){
    if(argc!=1||!argv||!argv[0]||!environ||environ[0])return 92;
    if(strcmp(argv[0],"imortal-provider-registry")&&strcmp(argv[0],"imortal-provider-record-release")&&strcmp(argv[0],"imortal-native-admission"))return 93;
    /* Optional explicitly declared public /dev/null application descriptor. */
    if(fcntl(3,F_GETFD)>=0){struct stat st;if(fstat(3,&st)||!S_ISCHR(st.st_mode)||st.st_rdev!=makedev(1,3))return 94;close(3);}
    for(int fd=4;fd<64;fd++)if(close(fd)==0)return 94;
    return 0;
}
