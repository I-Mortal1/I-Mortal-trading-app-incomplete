/* I_Mortal measured native child-stage adapter, never application/model/FFI. */
#include "receiver_staged_factory_v2.h"
#include "receiver_namespace_enter_v1.h"
#include <stdatomic.h>
#include <string.h>
#include <unistd.h>
static _Atomic unsigned attempted;
int imortal_receiver_native_stage_v2(unsigned role,const struct imortal_receiver_sealed_plan_v2 *input){
 if(atomic_exchange_explicit(&attempted,1,memory_order_relaxed)||!input||role<1||role>3)return 0;
 const struct imortal_receiver_sealed_plan_v2 p=*input;
 if(p.root.role!=role)return 0;
 unsigned executable=0,bootstrap=0;
 for(unsigned i=0;i<32;i++){executable|=p.executable_sha256[i];bootstrap|=p.bootstrap_sha256[i];}
 if(!executable||!bootstrap||!memcmp(p.executable_sha256,p.bootstrap_sha256,32))return 0;
 if(!imortal_receiver_namespace_enter_v1(role,&p.root))return 0;
 struct imortal_receiver_root_policy policy=p.root;
 if(role==3)policy.role=IMORTAL_ROOT_PRINCIPAL; /* SDK layout, never principal authority. */
 /* A changed child must never return to a caller after layout rejection. */
 if(!imortal_receiver_root_policy_check(&policy))_exit(126);
 return 1;
}
