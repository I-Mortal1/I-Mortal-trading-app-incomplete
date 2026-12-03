#define _GNU_SOURCE
#include "control_local_measurements.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>
static int mode,calls;
int __real_imortal_control_observe(struct imortal_control_observation *);
int __wrap_imortal_control_observe(struct imortal_control_observation *o){
 int ok=__real_imortal_control_observe(o);if(ok&&mode==3&&++calls==2)o->parent_pid++;return ok;
}
int __real_imortal_control_executable_measure(unsigned char *);
int __wrap_imortal_control_executable_measure(unsigned char *o){return mode==4?0:__real_imortal_control_executable_measure(o);}
int main(int argc,char **argv){
 assert(argc==2);int scenario=atoi(argv[1]);assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
 struct imortal_control_local_measurements m;
 if(!imortal_control_local_collect(&m)){puts("DENY");return 0;}
 /* TEST ONLY local expectations; never independent approval or an adapter. */
 struct imortal_control_admission a={0};a.root=m.kernel.root;a.actor_pid=m.kernel.actor_pid;a.process_start_ticks=m.kernel.process_start_ticks;
 memcpy(a.boot_id,m.kernel.boot_id_hash,32);memcpy(a.native_elf,m.native_elf,32);memcpy(a.configuration,m.configuration,32);
 assert(imortal_control_local_matches(&m,&a));
 unsigned char *digests[]={a.boot_id,a.native_elf,a.configuration};
 for(unsigned d=0;d<3;d++)for(unsigned i=0;i<32;i++)for(unsigned bit=0;bit<8;bit++){
  digests[d][i]^=(unsigned char)(1u<<bit);assert(!imortal_control_local_matches(&m,&a));digests[d][i]^=(unsigned char)(1u<<bit);
 }
 for(unsigned i=0;i<6;i++){a.root.namespace_inode[i]++;assert(!imortal_control_local_matches(&m,&a));a.root.namespace_inode[i]--;}
#define DIFFER(field) do {a.field++;assert(!imortal_control_local_matches(&m,&a));a.field--;} while(0)
 DIFFER(root.role);DIFFER(root.uid);DIFFER(root.gid);DIFFER(root.root_device);DIFFER(root.root_inode);DIFFER(actor_pid);DIFFER(process_start_ticks);
 assert(!imortal_control_local_matches(NULL,&a)&&!imortal_control_local_matches(&m,NULL));
 /* Unmeasured authority fields are deliberately NOT validated by this subset. */
 a.creator_pid=m.kernel.bootstrap_creator_pid+1;a.creator_uid=1;a.epoch=123;
 assert(imortal_control_local_matches(&m,&a));
 if(scenario==1)assert(!fcntl(9,F_SETFD,FD_CLOEXEC));
 if(scenario==2)close(7);
 mode=scenario;calls=0;int flags[128];for(int i=3;i<128;i++)flags[i]=fcntl(i,F_GETFD);
 struct imortal_control_local_measurements result,zero={0};memset(&result,0x55,sizeof(result));
 int ok=imortal_control_local_collect(&result);assert(ok==(scenario==0));
 if(ok)assert(!memcmp(&m,&result,sizeof(m)));else assert(!memcmp(&result,&zero,sizeof(zero)));
 for(int i=3;i<128;i++)assert(flags[i]==fcntl(i,F_GETFD));
 assert(!imortal_control_local_collect(NULL));puts("PASS");return 0;
}
