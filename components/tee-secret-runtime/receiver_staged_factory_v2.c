#include "receiver_staged_factory_v2.h"
#include <string.h>
#include <unistd.h>
struct launch {
 struct imortal_receiver_sealed_plan_v2 plans[3];
 uint8_t scopes[3][32];
 struct imortal_control_authority_channel authority;
 struct imortal_receiver_staged_authority_v2 phases[3];
};
static int same_plan(const struct imortal_receiver_sealed_plan_v2 *a,const struct imortal_receiver_sealed_plan_v2 *b){return a->root.root_device==b->root.root_device&&a->root.root_inode==b->root.root_inode&&a->root.uid==b->root.uid&&a->root.gid==b->root.gid&&a->root.role==b->root.role&&!memcmp(a->root.namespace_inode,b->root.namespace_inode,sizeof(a->root.namespace_inode))&&!memcmp(a->executable_sha256,b->executable_sha256,32)&&!memcmp(a->bootstrap_sha256,b->bootstrap_sha256,32);}
static int same_authority(const struct imortal_control_authority_channel *a,const struct imortal_control_authority_channel *b){return a->version==b->version&&a->role==b->role&&a->timeout_ms==b->timeout_ms&&a->creator_pid==b->creator_pid&&a->creator_uid==b->creator_uid&&a->creator_gid==b->creator_gid&&a->device==b->device&&a->inode==b->inode&&!memcmp(a->scope_binding,b->scope_binding,32);}
static int valid(const struct launch *s){
 for(unsigned i=0;i<3;i++){
  const struct imortal_receiver_root_policy *p=&s->plans[i].root;
  if(p->role!=i+1||!p->uid||!p->gid||p->uid!=getuid()||p->gid!=getgid()||!p->root_device||!p->root_inode)return 0;
  for(unsigned n=0;n<6;n++)if(!p->namespace_inode[n])return 0;
  unsigned nonzero=0;for(unsigned b=0;b<32;b++)nonzero|=s->scopes[i][b];if(!nonzero)return 0;
  for(unsigned j=0;j<i;j++)if(!memcmp(s->scopes[i],s->scopes[j],32))return 0;
  for(unsigned k=0;k<2;k++){const uint8_t *h=k?s->plans[i].bootstrap_sha256:s->plans[i].executable_sha256;nonzero=0;for(unsigned b=0;b<32;b++)nonzero|=h[b];if(!nonzero)return 0;for(unsigned j=0;j<i*2+k;j++)if(!memcmp(h,j%2?s->plans[j/2].bootstrap_sha256:s->plans[j/2].executable_sha256,32))return 0;}
 }
 return 1;
}
static int channel(const struct imortal_control_authority_channel *pin){struct imortal_receiver_staged_authority_v2 check={0};return imortal_receiver_staged_authority_v2_prepare(&check,3,pin);}
static int stage(unsigned role,void *opaque){
 struct launch *s=opaque;if(role<1||role>3||!imortal_receiver_staged_authority_v2_prepare(s->phases+role-1,role,&s->authority))return 0;
 struct imortal_receiver_sealed_plan_v2 copy=s->plans[role-1];
 if(imortal_receiver_native_stage_v2(role,&copy)!=1||!same_plan(&copy,s->plans+role-1)||
  !imortal_receiver_staged_authority_v2_check(s->phases+role-1))return 0;
 struct imortal_receiver_root_policy policy=s->plans[role-1].root;
 if(role==3)policy.role=IMORTAL_ROOT_PRINCIPAL; /* SDK layout only, not authority. */
 return imortal_receiver_root_policy_check(&policy);
}
static int enter(struct launch *s,unsigned role){
 if(!imortal_receiver_staged_authority_v2_finish(s->phases+role-1))return 0;
 if(role==1)return imortal_receiver_sealed_node_v2(s->plans);
 if(role==2)return imortal_receiver_sealed_principal_v2(s->plans);
 return imortal_receiver_sealed_control_v2(s->plans);
}
static int node(void *p){return enter(p,1);}static int principal(void *p){return enter(p,2);}static int control(void *p){return enter(p,3);}
static int admit(const struct imortal_provider_child children[3],void *opaque){
 struct launch *s=opaque;if(!channel(&s->authority))return 0;
 struct imortal_provider_child copied_children[3];memcpy(copied_children,children,sizeof(copied_children));
 struct imortal_receiver_sealed_plan_v2 plans[3];memcpy(plans,s->plans,sizeof(plans));
 uint8_t scopes[3][32];memcpy(scopes,s->scopes,sizeof(scopes));
 struct imortal_control_authority_channel authority=s->authority;
 if(imortal_receiver_native_staged_admit_v2(copied_children,plans,(const uint8_t (*)[32])scopes,&authority)!=1||!same_authority(&authority,&s->authority)||memcmp(scopes,s->scopes,sizeof(scopes)))return 0;
 for(unsigned i=0;i<3;i++)if(!same_plan(plans+i,s->plans+i)||copied_children[i].pid!=children[i].pid||copied_children[i].pidfd!=children[i].pidfd||copied_children[i].bootstrap!=children[i].bootstrap)return 0;
 return channel(&s->authority);
}
int imortal_receiver_staged_factory_v2_run(struct imortal_receiver_staged_factory_v2 *s,unsigned timeout,const struct imortal_receiver_sealed_plan_v2 plans[3],const uint8_t scopes[3][32],const struct imortal_control_authority_channel *authority,const struct imortal_receiver_group_guardian *upstream,int directory,const struct imortal_receiver_cgroup_pin *pin){
 if(!s||s->used||s->lifecycle.used)return 0;
 s->used=1;
 if(!plans||!scopes||!authority||!upstream||!pin||timeout<250||timeout>15000)return 0;
 struct launch launch={0};memcpy(launch.plans,plans,sizeof(launch.plans));memcpy(launch.scopes,scopes,sizeof(launch.scopes));launch.authority=*authority;
 if(!valid(&launch)||!channel(&launch.authority))return 0;
 const struct imortal_receiver_group_guardian guardian=*upstream;const struct imortal_receiver_cgroup_pin copied_pin=*pin;
 if(guardian.empty||directory==10||guardian.fd_count<1||guardian.fd_count>3)return 0;
 for(unsigned i=0;i<guardian.fd_count;i++)if(guardian.supervisor_only_fds[i]==10)return 0;
 int (*const entries[3])(void *)={node,principal,control};
 return imortal_receiver_staged_guardian_v2_run(&s->lifecycle,timeout,(const uint8_t (*)[32])launch.scopes,stage,entries,admit,&launch,&guardian,directory,&copied_pin);
}
int imortal_receiver_staged_factory_v2_observe(struct imortal_receiver_staged_factory_v2 *s){return s&&s->used?imortal_receiver_staged_guardian_v2_observe(&s->lifecycle):0;}
