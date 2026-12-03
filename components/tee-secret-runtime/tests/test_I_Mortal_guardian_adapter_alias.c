/* I_Mortal guardian adapter alias regression: public memory only.
 * No descriptor operations or authority callbacks may occur in these cases.
 * Unexecuted source candidate; requires a separately admitted diagnostic. */
#include "receiver_guardian_adapter.h"
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

union storage {
 max_align_t alignment;
 unsigned char bytes[4096];
};
int main(void){
 unsigned checks=0;
 for(unsigned mode=0;mode<10;mode++){
  union storage arena={0},before;
  struct imortal_receiver_guardian_adapter *state=(void *)&arena.bytes[0];
  const struct imortal_receiver_group_guardian *authority=(void *)&arena.bytes[1024];
  const struct imortal_receiver_cgroup_pin *pin=(void *)&arena.bytes[2048];
  struct imortal_receiver_group_guardian *output=(void *)&arena.bytes[3072];
  /* Fixed public arena offsets must keep the default objects disjoint. */
  _Static_assert(sizeof(*state)<=1024,"state fixture region");
  _Static_assert(sizeof(*authority)<=1024,"authority fixture region");
  _Static_assert(sizeof(*pin)<=1024,"pin fixture region");
  _Static_assert(sizeof(*output)<=1024,"output fixture region");
  switch(mode){
   case 0:output=(void *)state;break;
   case 1:output=(void *)&state->authority;break;
   case 2:output=(void *)authority;break;
   case 3:output=(void *)pin;break;
   case 4:authority=(void *)&state->authority;break;
   case 5:pin=&state->pin;break;
   case 6:output=NULL;break;
   case 7:state=NULL;break;
   case 8:authority=NULL;break;
   case 9:pin=NULL;break;
  }
  memcpy(&before,&arena,sizeof(arena));
  assert(!imortal_receiver_guardian_adapter_init(state,authority,-1,pin,output));
  assert(!memcmp(&before,&arena,sizeof(arena)));
  checks++;
 }
 printf("%u\n",checks);
 return 0;
}
