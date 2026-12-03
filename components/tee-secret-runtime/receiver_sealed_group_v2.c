#include "receiver_sealed_group_v2.h"
#include <string.h>
#include <unistd.h>
struct launch {
 struct imortal_receiver_sealed_plan_v2 plans[3];
 int (*prepare)(unsigned,const struct imortal_provider_child [3],void *);
 void *context;
};
static int plans_valid(const struct imortal_receiver_sealed_plan_v2 p[3]){
 for(unsigned i=0;i<3;i++){
  if(p[i].root.role!=i+1||!p[i].root.uid||!p[i].root.gid||p[i].root.uid!=getuid()||p[i].root.gid!=getgid()||!p[i].root.root_device||!p[i].root.root_inode)return 0;
  for(unsigned n=0;n<6;n++)if(!p[i].root.namespace_inode[n])return 0;
  for(unsigned k=0;k<2;k++){
   const uint8_t *v=k?p[i].bootstrap_sha256:p[i].executable_sha256;unsigned nonzero=0;
   for(unsigned b=0;b<32;b++)nonzero|=v[b];
   if(!nonzero)return 0;
   for(unsigned j=0;j<i*2+k;j++)if(!memcmp(v,j%2?p[j/2].bootstrap_sha256:p[j/2].executable_sha256,32))return 0;
  }
 }
 return 1;
}
static int staged(struct launch *s,unsigned role){
 /* The adapter receives a separate public copy, never the loader's approved
  * plan. Reject accidental adapter rewrites even when it returns exactly 1.
  * This is not isolation from arbitrary malicious native code in this process. */
 const struct imortal_receiver_root_policy expected=s->plans[role-1].root;
 struct imortal_receiver_root_policy copy=expected;
 return imortal_receiver_role_root_enter_v2(role,&copy)==1&&
  copy.root_device==expected.root_device&&copy.root_inode==expected.root_inode&&
  copy.uid==expected.uid&&copy.gid==expected.gid&&copy.role==expected.role&&
  !memcmp(copy.namespace_inode,expected.namespace_inode,sizeof(copy.namespace_inode));
}
static int node(void *p){struct launch *s=p;return staged(s,1)?imortal_receiver_sealed_node_v2(s->plans):0;}
static int principal(void *p){struct launch *s=p;return staged(s,2)?imortal_receiver_sealed_principal_v2(s->plans):0;}
static int control(void *p){struct launch *s=p;return staged(s,3)?imortal_receiver_sealed_control_v2(s->plans):0;}
static int prepare(unsigned phase,const struct imortal_provider_child children[3],void *p){struct launch *s=p;return s->prepare(phase,children,s->context);}
int imortal_receiver_sealed_group_v2_run(struct imortal_receiver_sealed_group_v2 *s,unsigned timeout,
 const struct imortal_receiver_sealed_plan_v2 plans[3],
 int (*callback)(unsigned,const struct imortal_provider_child [3],void *),void *context,
 const struct imortal_receiver_group_guardian *upstream,int directory,
 const struct imortal_receiver_cgroup_pin *pin,const struct imortal_control_authority_channel *authority){
 if(!s||s->used||s->guardian.used)return 0;
 s->used=1;
 if(!plans||!callback||!upstream||!pin||!authority||timeout<250||timeout>15000)return 0;
 struct launch launch={.prepare=callback,.context=context};memcpy(launch.plans,plans,sizeof(launch.plans));
 if(!plans_valid(launch.plans))return 0;
 int (*const entries[3])(void *)={node,principal,control};
 return imortal_receiver_guardian_group_v2_run(&s->guardian,timeout,entries,prepare,&launch,upstream,directory,pin,authority);
}
int imortal_receiver_sealed_group_v2_observe(struct imortal_receiver_sealed_group_v2 *s){return s&&s->used?imortal_receiver_guardian_group_v2_observe(&s->guardian):0;}
