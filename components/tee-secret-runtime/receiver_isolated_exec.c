#include "receiver_root_policy.h"
#include "receiver_exec.h"
int imortal_receiver_isolated_node_exec(const struct imortal_receiver_root_policy *input,const uint8_t executable[32],const uint8_t bootstrap[32]){
 if(!input)return 0;
 const struct imortal_receiver_root_policy policy=*input;
 if(policy.role!=IMORTAL_ROOT_NODE||!imortal_receiver_root_policy_check(&policy))return 0;
 return imortal_receiver_exec(executable,bootstrap);
}
