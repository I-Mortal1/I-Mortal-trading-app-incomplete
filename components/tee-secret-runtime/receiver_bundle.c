#include "receiver_bundle.h"
#include <string.h>
static uint64_t number(const uint8_t *bytes,unsigned count){
 uint64_t value=0;for(unsigned i=0;i<count;i++)value=(value<<8)|bytes[i];return value;
}
int imortal_receiver_bundle_decode(const struct imortal_receiver_message *input,
 const uint8_t *wire,size_t size,struct imortal_provider_receipt out[2]){
 if(!out)return 0;
 if(!input||!wire||size!=IMORTAL_RECEIVER_BUNDLE_SIZE){memset(out,0,2*sizeof(*out));return 0;}
 const struct imortal_receiver_message message=*input;
 uint8_t bytes[IMORTAL_RECEIVER_BUNDLE_SIZE];memcpy(bytes,wire,sizeof(bytes));
 memset(out,0,2*sizeof(*out));
 struct imortal_provider_request requests[2];
 if(!imortal_receiver_message_requests(&message,requests)||memcmp(bytes,"IMMR0001",8)||
  memcmp(bytes+8,requests[0].channel_digest,32)||memcmp(bytes+40,requests[1].channel_digest,32))return 0;
 struct imortal_provider_receipt receipts[2]={{0}};
 for(unsigned i=0;i<2;i++){
  const uint8_t *record=bytes+72+i*96;
  uint64_t issued=number(record+16,8),expires=number(record+24,8);
  if(memcmp(record,"IMPA0001",8)||number(record+8,4)!=i+1||number(record+12,4)!=1||
   issued<message.started_at||issued>INT64_MAX-15||expires<=issued||expires>issued+15)return 0;
  receipts[i].approved=1;receipts[i].issued_at=issued;receipts[i].expires_at=expires;
  memcpy(receipts[i].signature,record+32,64);
 }
 memcpy(out,receipts,sizeof(receipts));return 1;
}
int imortal_receiver_bundle_operation(struct imortal_receiver_bundle_attempt *state,
 const struct imortal_receiver_peers *peers,const struct imortal_provider_authority authorities[2],
 const struct imortal_receiver_message *message,const uint8_t *wire,size_t size,
 imortal_provider_clock clock,imortal_receiver_message_current current,
 imortal_receiver_message_consume consume,imortal_receiver_identity_current identity,void *context){
 if(!state||state->used)return 0;
 state->used=1;state->verified=0;
 if(state->operation.used)return 0;
 struct imortal_provider_receipt receipts[2];
 if(!imortal_receiver_bundle_decode(message,wire,size,receipts)||
  !imortal_receiver_operation_run(&state->operation,peers,authorities,message,receipts,clock,current,consume,identity,context))return 0;
 state->verified=1;return 1;
}
