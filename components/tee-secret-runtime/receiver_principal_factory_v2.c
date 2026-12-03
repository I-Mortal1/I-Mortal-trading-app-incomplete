#include "receiver_principal_factory_v2.h"
#include "control_authority_guarded.h"
#include "runtime_guard.h"
#include <string.h>
static unsigned attempted;
static struct imortal_receiver_principal_mapper *owned;
static int same_key(const struct imortal_registry_profile *p,const unsigned char *key,size_t length){
 return p->public_key_length==length&&!memcmp(p->public_key_der,key,length);
}
int imortal_receiver_principal_control_v2_begin(const struct imortal_control_descriptor_v2 *descriptors,
 const struct imortal_receiver_result_claim *claim,
 const struct imortal_provider_authority authorities[2],const struct imortal_registry_profile *root,
 const struct imortal_receiver_lease_ports *ports,const struct imortal_receiver_principal_mapper *mapper){
 if(attempted||!imortal_control_authority_guarded_metadata_ready())return 0;
 attempted=1;
 if(!descriptors||!claim||!authorities||!root||!ports||!mapper||!mapper->clock||!mapper->admission||!mapper->current||
  !mapper->profile.public_key_length||mapper->profile.public_key_length>128||
  same_key(&mapper->profile,root->public_key_der,root->public_key_length)||
  same_key(&mapper->profile,authorities[0].public_key_der,authorities[0].public_key_length)||
  same_key(&mapper->profile,authorities[1].public_key_der,authorities[1].public_key_length))return 0;
 struct imortal_registry_challenge challenge;
 if(!imortal_receiver_principal_challenge(claim,mapper->projection,sizeof(mapper->projection),&challenge))return 0;
 struct imortal_receiver_principal_mapper *copy=imortal_guarded_alloc(sizeof(*copy));if(!copy)return 0;
 *copy=*mapper;
 if(!imortal_receiver_control_v2_begin(descriptors,claim,authorities,root,ports,imortal_receiver_principal_resolve,copy)){
  (void)imortal_guarded_free(copy,sizeof(*copy));return 0;
 }
 owned=copy;return 1;
}
int imortal_receiver_principal_control_v2_step(void){
 if(imortal_runtime_guard_owner()||!owned)return -1;
 return imortal_receiver_control_v2_step();
}
int imortal_receiver_principal_control_v2_close(void){
 if(imortal_runtime_guard_owner()||!owned||!imortal_receiver_control_v2_close())return 0;
 if(imortal_guarded_free(owned,sizeof(*owned)))return 0;
 owned=NULL;return 1;
}
