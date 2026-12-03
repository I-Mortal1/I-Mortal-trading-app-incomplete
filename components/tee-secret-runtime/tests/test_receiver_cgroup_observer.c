#define _GNU_SOURCE
#include "receiver_cgroup_observer.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
int main(void){
 struct imortal_receiver_cgroup_events out;unsigned checks=0;
 const char *valid[]={"populated 0\nfrozen 0\n","populated 1\nfrozen 0\n","populated 0\nfrozen 1\n","frozen 1\npopulated 1\n"};
 for(unsigned i=0;i<4;i++){assert(imortal_receiver_cgroup_events_parse(valid[i],strlen(valid[i]),&out));assert(out.populated==(i==1||i==3));assert(out.frozen==(i>=2));checks++;}
 const char *bad[]={"","populated 0\n","frozen 0\n","populated 0\nfrozen 0","populated 0\nfrozen 0\n\n","populated 0\nfrozen 0\nextra 0\n","populated 0\npopulated 0\nfrozen 0\n","populated 0\nfrozen 0\nfrozen 0\n","populated 2\nfrozen 0\n","populated -1\nfrozen 0\n","populated 00\nfrozen 0\n","populated 0 \nfrozen 0\n","populated\t0\nfrozen 0\n","populated 0\r\nfrozen 0\n","Populated 0\nfrozen 0\n","populated 0\nfrozen 2\n"};
 for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){out.populated=out.frozen=99;assert(!imortal_receiver_cgroup_events_parse(bad[i],strlen(bad[i]),&out));assert(!out.populated&&!out.frozen);checks++;}
 for(size_t n=1;n<strlen(valid[0]);n++){assert(!imortal_receiver_cgroup_events_parse(valid[0],n,&out));checks++;}
 char oversize[129];memset(oversize,'x',sizeof(oversize));assert(!imortal_receiver_cgroup_events_parse(oversize,sizeof(oversize),&out));checks++;
 const char nul[]="populated 0\nfrozen 0\n\0";assert(!imortal_receiver_cgroup_events_parse(nul,sizeof(nul)-1,&out));checks++;
 assert(!imortal_receiver_cgroup_events_parse(NULL,20,&out));checks++;
 assert(!imortal_receiver_cgroup_events_parse(valid[0],strlen(valid[0]),NULL));checks++;
 FILE *file=tmpfile();assert(file);int fd=fileno(file);assert(!fcntl(fd,F_SETFD,FD_CLOEXEC));assert(fwrite(valid[0],1,strlen(valid[0]),file)==strlen(valid[0]));assert(!fflush(file));struct stat st;assert(!fstat(fd,&st));
 assert(!imortal_receiver_cgroup_events_read(fd,st.st_dev,st.st_ino,&out));checks++;fclose(file);
 out.populated=out.frozen=99;assert(!imortal_receiver_cgroup_events_read(-1,1,1,&out));assert(!out.populated&&!out.frozen);checks++;
 /* Actual kernel read only: no cgroup creation/migration/control writes. */
 fd=open("/sys/fs/cgroup/init.scope/cgroup.events",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);assert(fd>=3);assert(!fstat(fd,&st));
 assert(imortal_receiver_cgroup_events_read(fd,st.st_dev,st.st_ino,&out));assert(out.populated==1);checks++;
 assert(!imortal_receiver_cgroup_events_read(fd,st.st_dev,st.st_ino+1,&out));checks++;
 out.populated=out.frozen=99;assert(!imortal_receiver_cgroup_events_read(fd,0,st.st_ino,&out));assert(!out.populated&&!out.frozen);
 out.populated=out.frozen=99;assert(!imortal_receiver_cgroup_events_read(fd,st.st_dev,0,&out));assert(!out.populated&&!out.frozen);checks++;
 assert(!fcntl(fd,F_SETFD,0));assert(!imortal_receiver_cgroup_events_read(fd,st.st_dev,st.st_ino,&out));checks++;
 close(fd);printf("%u\n",checks);return 0;
}
