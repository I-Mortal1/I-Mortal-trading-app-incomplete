#define _GNU_SOURCE
/* UNSIGNED TEST ADAPTER ONLY. Never package/link into a production host. */
#include "control_host_v2.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
struct fixture {unsigned mode,configuration_calls,host_calls,retire_calls,adoptions;uint8_t hash[32],policy[32];struct imortal_control_host_v2_admission *original;};
static struct fixture fixture;
static int configuration(struct imortal_control_bootstrap_v2 c,const uint8_t hash[32],void *p){struct fixture *f=p;f->configuration_calls++;
 if(memcmp(hash,f->hash,32)||memcmp(c.base.policy_binding,f->policy,32)||f->mode==0||(f->mode==2&&f->configuration_calls>1))return 0;
 if((f->mode==3||f->mode==8)&&f->configuration_calls==1)usleep(300000);
 return 1;}
static int clock_port(uint64_t *out,void *p){(void)p;*out=1001;return 1;}
static int admission(struct imortal_registry_profile p,void *c){(void)p;(void)c;return 1;}
static int identity(struct imortal_receiver_result_claim p,void *c){(void)p;(void)c;return 1;}
static int mapping(struct imortal_receiver_result_claim p,const uint8_t h[32],void *c){(void)p;(void)h;(void)c;return 1;}
static int message(struct imortal_provider_authority a,struct imortal_receiver_message m,void *c){(void)a;(void)m;(void)c;return 1;}
static int adopt(struct imortal_receiver_result_claim p,struct imortal_registry_challenge q,uint64_t expiry,void *c){(void)p;(void)q;(void)expiry;((struct fixture *)c)->adoptions++;return 0;}
static int publisher(struct imortal_receiver_result_channel p,struct imortal_receiver_result_claim q,void *c){(void)p;(void)q;(void)c;return 1;}
static int current(const uint8_t binding[32],void *p){struct fixture *f=p;f->host_calls++;
 /* Regression sentinel: provider context is not usable after retirement. */
 if(f->retire_calls)return 0;
 if(f->mode==16){char *args[]={"imortal-native-control-v2",NULL};if(imortal_control_host_v2_entry(1,args)!=77)return 0;}
 if(f->mode==11){f->original->retire=NULL;f->original->startup.configuration_current=NULL;}
 if(f->mode==12)((uint8_t *)binding)[0]^=1;
 if(f->mode==21)usleep(300000);
 return f->mode!=4&&!(f->mode==5&&imortal_runtime_guard_owner()==0)&&!memcmp(binding,f->policy,32);
}
static int retire(const uint8_t binding[32],void *p){struct fixture *f=p;f->retire_calls++;
 if(f->mode==18)usleep(300000);
 uint8_t report[8]={'I','M','H','S',(uint8_t)(imortal_runtime_guard_owner()==0),(uint8_t)f->retire_calls,(uint8_t)f->configuration_calls,(uint8_t)f->adoptions};
 if(memcmp(binding,f->policy,32)||send(6,report,8,MSG_NOSIGNAL)!=8)return 0;
 if(f->mode==7)((uint8_t *)binding)[0]^=1;
 return f->mode!=6;
}
int imortal_control_host_v2_enroll(struct imortal_control_host_v2_admission *out){
 uint8_t authority[73];if(!out||recv(6,authority,73,MSG_DONTWAIT)!=73||memcmp(authority,"IMCA0001",8))return 0;
 fixture.mode=authority[72];fixture.original=out;memcpy(fixture.hash,authority+8,32);memcpy(fixture.policy,authority+40,32);
 if(fixture.mode==13)return 0;
 struct stat st;if(lstat("/",&st))return 0;
 out->root=(struct imortal_receiver_root_policy){.root_device=st.st_dev,.root_inode=st.st_ino,.uid=getuid(),.gid=getgid(),.role=IMORTAL_ROOT_NATIVE_CONTROL};
 const char *names[]={"/proc/self/ns/mnt","/proc/self/ns/net","/proc/self/ns/pid","/proc/self/ns/user","/proc/self/ns/ipc","/proc/self/ns/uts"};
 for(unsigned i=0;i<6;i++){int fd=open(names[i],O_RDONLY|O_CLOEXEC);if(fd<0||fstat(fd,&st))return 0;out->root.namespace_inode[i]=st.st_ino;if(close(fd))return 0;}
 memcpy(out->configuration_sha256,fixture.hash,32);memcpy(out->policy_binding,fixture.policy,32);out->total_ms=(fixture.mode==8||fixture.mode==17||fixture.mode==18||fixture.mode==21)?250:15000;
 out->startup=(struct imortal_control_startup_v2_ports){.configuration_current=configuration,.configuration_context=&fixture,.lease={clock_port,message,admission,identity,adopt,adopt,&fixture},.principal_clock=clock_port,.principal_admission=admission,.principal_current=mapping,.principal_context=&fixture,.publisher_current=publisher,.publisher_context=&fixture};out->current=current;out->retire=retire;out->context=&fixture;
 if(fixture.mode==9)out->root.root_inode++;
 if(fixture.mode==10)out->startup.lease.adopt=NULL;
 if(fixture.mode==14)out->retire=NULL;
 if(fixture.mode==15)out->current=NULL;
 if(fixture.mode==19)out->total_ms=15001;
 if(fixture.mode==20)out->root.role=IMORTAL_ROOT_PRINCIPAL;
 if(fixture.mode==17)usleep(300000);
 return 1;
}
