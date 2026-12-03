#define _GNU_SOURCE
#include "receiver_cgroup_binding.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
int main(void){
 unsigned checks=0;struct imortal_receiver_cgroup_events out;
 int dir=open("/sys/fs/cgroup/init.scope",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);assert(dir>=3);
 int events=openat(dir,"cgroup.events",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);assert(events>=3);
 struct stat ds,es;assert(!fstat(dir,&ds)&&!fstat(events,&es));close(events);
 struct imortal_receiver_cgroup_pin pin={(uint64_t)ds.st_dev,(uint64_t)ds.st_ino,(uint64_t)es.st_ino,ds.st_uid,ds.st_gid};
 /* Local discovery here is a test fixture, NOT independent enrollment. */
 assert(imortal_receiver_cgroup_bound_read(dir,&pin,&out));assert(out.populated==1);checks++;
 for(unsigned i=0;i<7;i++){
  struct imortal_receiver_cgroup_pin bad=pin;
  switch(i){case 0:bad.device=0;break;case 1:bad.directory_inode=0;break;case 2:bad.events_inode=0;break;case 3:bad.directory_inode++;break;case 4:bad.events_inode++;break;case 5:bad.directory_uid++;break;case 6:bad.directory_gid++;break;}
  out.populated=out.frozen=99;assert(!imortal_receiver_cgroup_bound_read(dir,&bad,&out));assert(!out.populated&&!out.frozen);checks++;
 }
 struct imortal_receiver_cgroup_pin equal=pin;equal.events_inode=equal.directory_inode;
 out.populated=out.frozen=99;assert(!imortal_receiver_cgroup_bound_read(dir,&equal,&out));assert(!out.populated&&!out.frozen);
 assert(!imortal_receiver_cgroup_bound_read(dir,NULL,&out));checks++;
 assert(!imortal_receiver_cgroup_bound_read(dir,&pin,NULL));checks++;
 assert(!imortal_receiver_cgroup_bound_read(-1,&pin,&out));checks++;
 assert(!imortal_receiver_cgroup_bound_read(0,&pin,&out));assert(!out.populated&&!out.frozen);checks++;
 assert(!fcntl(dir,F_SETFD,0));assert(!imortal_receiver_cgroup_bound_read(dir,&pin,&out));checks++;
 assert(!fcntl(dir,F_SETFD,FD_CLOEXEC));
 int path=open("/sys/fs/cgroup/init.scope",O_PATH|O_DIRECTORY|O_CLOEXEC);assert(path>=3);assert(!imortal_receiver_cgroup_bound_read(path,&pin,&out));close(path);checks++;
 int other=open("/sys/fs/cgroup",O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(other>=3);assert(!imortal_receiver_cgroup_bound_read(other,&pin,&out));close(other);checks++;
 /* Many reads: no leaked temporary event descriptors. */
 int before=dup(dir);assert(before>=3);close(before);
 for(unsigned i=0;i<128;i++){assert(imortal_receiver_cgroup_bound_read(dir,&pin,&out));checks++;}
 int after=dup(dir);assert(after==before);close(after);checks++;
 char tmp[]="/tmp/imortal-cgroup-binding-XXXXXX";char *fake=mkdtemp(tmp);assert(fake);
 int fakefd=open(fake,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(fakefd>=3);
 int f=openat(fakefd,"cgroup.events",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);assert(f>=3);
 const char text[]="populated 0\nfrozen 0\n";assert(write(f,text,sizeof(text)-1)==sizeof(text)-1);assert(!fstat(fakefd,&ds)&&!fstat(f,&es));close(f);
 struct imortal_receiver_cgroup_pin fakepin={(uint64_t)ds.st_dev,(uint64_t)ds.st_ino,(uint64_t)es.st_ino,ds.st_uid,ds.st_gid};
 assert(!imortal_receiver_cgroup_bound_read(fakefd,&fakepin,&out));checks++;
 assert(!unlinkat(fakefd,"cgroup.events",0));close(fakefd);assert(!rmdir(fake));
 close(dir);assert(!imortal_receiver_cgroup_bound_read(dir,&pin,&out));checks++;
 printf("%u\n",checks);return 0;
}
