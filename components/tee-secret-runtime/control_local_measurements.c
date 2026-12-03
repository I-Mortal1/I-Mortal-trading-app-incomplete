#include "control_local_measurements.h"
#include "control_config_measurement.h"
#include "control_executable_measurement.h"
#include "control_exec.h"
#include <string.h>
static int nonzero(const unsigned char *p){unsigned n=0;for(unsigned i=0;i<32;i++)n|=p[i];return n!=0;}
int imortal_control_local_collect(struct imortal_control_local_measurements *out){
 if(!out)return 0;
 memset(out,0,sizeof(*out));struct imortal_control_local_measurements m={0};struct imortal_control_observation after={0};
 if(!imortal_control_observe(&m.kernel)||!imortal_control_executable_measure(m.native_elf)||
  !imortal_control_config_measure(m.configuration)||!imortal_control_observe(&after)||
  memcmp(&m.kernel,&after,sizeof(after)))return 0;
 *out=m;return 1;
}
int imortal_control_local_matches(const struct imortal_control_local_measurements *m,const struct imortal_control_admission *a){
 if(!m||!a)return 0;
 const struct imortal_control_observation *k=&m->kernel;
 if(k->root.role!=IMORTAL_ROOT_NATIVE_CONTROL||a->root.role!=IMORTAL_ROOT_NATIVE_CONTROL||
  !k->actor_pid||!k->root.uid||!k->root.gid||!k->root.root_device||!k->root.root_inode||!k->process_start_ticks||
  k->actor_pid!=a->actor_pid||k->root.uid!=a->root.uid||k->root.gid!=a->root.gid||
  k->root.root_device!=a->root.root_device||k->root.root_inode!=a->root.root_inode||k->process_start_ticks!=a->process_start_ticks||
  !nonzero(k->boot_id_hash)||!nonzero(m->native_elf)||!nonzero(m->configuration)||
  memcmp(k->boot_id_hash,a->boot_id,32)||memcmp(m->native_elf,a->native_elf,32)||memcmp(m->configuration,a->configuration,32))return 0;
 for(unsigned i=0;i<6;i++)if(!k->root.namespace_inode[i]||k->root.namespace_inode[i]!=a->root.namespace_inode[i])return 0;
 return 1;
}
