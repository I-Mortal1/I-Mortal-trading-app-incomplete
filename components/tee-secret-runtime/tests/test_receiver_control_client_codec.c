#include "receiver_control_client.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void put(uint8_t *p,uint64_t value,unsigned n){for(unsigned i=0;i<n;i++)p[n-i-1]=(uint8_t)(value>>(8*i));}
int main(int argc,char **argv){
 assert(argc==2);unsigned mode=(unsigned)atoi(argv[1]);struct imortal_receiver_result_claim claim={0};memset(claim.message.frame_sha256,5,32);memset(claim.message.request_id,7,16);memset(claim.channel_binding,13,32);
 struct imortal_receiver_principal ids={0};strcpy(ids.account,"account");strcpy(ids.agent,"agent");strcpy(ids.device,"device");strcpy(ids.session,"session");uint8_t wire[1113]={0};assert(imortal_receiver_control_encode(3,42,1010000,&claim,&ids,wire));
 struct imortal_receiver_control_reply out;memset(&out,255,sizeof(out));unsigned op=3,seq=42;size_t size=1112;
 switch(mode){
 case 1:wire[0]^=1;break;case 2:wire[11]=2;break;case 3:wire[15]^=1;break;case 4:wire[19]=0;break;case 5:wire[20]=1;break;case 6:wire[32]^=1;break;case 7:wire[64]^=1;break;
 case 8:put(wire+24,0,8);break;case 9:put(wire+24,9007199254740992ULL,8);break;case 10:put(wire+80,0,2);break;case 11:put(wire+80,257,2);break;case 12:wire[82]=' ';break;case 13:wire[82]=255;break;case 14:wire[100]=1;break;
 case 15:size=1111;break;case 16:size=1113;break;case 19:assert(!imortal_receiver_control_reply_decode(wire,size,&claim,op,seq,NULL));return 0;case 20:op=5;break;case 21:seq=0;break;case 22:seq=257;break;
 case 23:op=2;put(wire+8,2,4);break;case 24:op=4;put(wire+8,4,4);memset(wire+80,0,1032);break;
 case 25:op=4;assert(imortal_receiver_control_encode(op,seq,0,&claim,NULL,wire));break;
 case 26:op=2;assert(imortal_receiver_control_encode(op,seq,1010000,&claim,NULL,wire));break;
 case 27:memset(&ids,'x',sizeof(ids));ids.account[256]=0;ids.agent[256]=0;ids.device[256]=0;ids.session[256]=0;assert(imortal_receiver_control_encode(3,42,1010000,&claim,&ids,wire));break;
 case 28:op=0;break;case 29:seq=257;put(wire+12,seq,4);break;case 30:put(wire+16,2,4);break;case 31:wire[23]=1;break;case 32:memset(wire+64,0,16);break;case 33:wire[0]=0;break;
 case 34:case 35:case 36:case 37:put(wire+80+(mode-34)*258,257,2);break;
 case 38:op=4;assert(imortal_receiver_control_encode(op,seq,0,&claim,NULL,wire));wire[20]=1;break;
 case 39:put(wire+24,9007199254740991ULL,8);break;
 }
 int valid=mode==0||mode==25||mode==26||mode==27||mode==39||mode==40;
 int result=imortal_receiver_control_reply_decode(mode==17?NULL:wire,size,mode==18?NULL:&claim,op,seq,&out);assert(result==valid);
 if(!result){const uint8_t *p=(const uint8_t *)&out;for(unsigned i=0;i<sizeof(out);i++)assert(!p[i]);return 0;}
 assert(out.opcode==op&&out.sequence==seq);
 if(mode==27)assert(strlen(out.principal.account)==256&&strlen(out.principal.session)==256);
 if(mode==39)assert(out.expires_ms==9007199254740991ULL);
 if(mode==40)assert(printf("{\"opcode\":3,\"sequence\":42,\"expires_ms\":1010000,\"public_ids\":[\"%s\",\"%s\",\"%s\",\"%s\"],\"authority_verified\":false,\"native_capability_returned\":false}\n",out.principal.account,out.principal.agent,out.principal.device,out.principal.session)>0);
 return 0;
}
