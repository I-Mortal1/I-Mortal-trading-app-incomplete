#include "receiver_control.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void put(uint8_t *p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++)p[n-i-1]=(uint8_t)(v>>(8*i));}
int main(int argc,char **argv){
 assert(argc==2);unsigned mode=(unsigned)atoi(argv[1]);struct imortal_receiver_result_claim c={0};memset(c.message.frame_sha256,5,32);memset(c.message.request_id,7,16);memset(c.channel_binding,13,32);
 uint8_t request[97]={0},reply[1112];memcpy(request,"IMLC0001",8);put(request+8,3,4);put(request+12,42,4);memcpy(request+16,c.message.frame_sha256,32);memcpy(request+48,c.message.request_id,16);memcpy(request+64,c.channel_binding,32);
 struct imortal_receiver_principal p={0};strcpy(p.account,"account");strcpy(p.agent,"agent");strcpy(p.device,"device");strcpy(p.session,"session");
 if(mode==24){assert(imortal_receiver_control_encode(3,42,1010000,&c,&p,reply));assert(fwrite(request,1,96,stdout)==96&&fwrite(reply,1,1112,stdout)==1112);return 0;}
 unsigned op=0,seq=0;
 if(mode<=11){
  switch(mode){case 1:request[0]^=1;break;case 2:put(request+8,0,4);break;case 3:put(request+8,5,4);break;case 4:put(request+12,0,4);break;case 5:put(request+12,257,4);break;case 6:request[16]^=1;break;case 7:request[48]^=1;break;case 8:request[64]^=1;break;}
  if(mode==11){assert(!imortal_receiver_control_decode(NULL,96,&c,&op,&seq));assert(!imortal_receiver_control_decode(request,96,NULL,&op,&seq));assert(!imortal_receiver_control_decode(request,96,&c,NULL,&seq));return 0;}
  int result=imortal_receiver_control_decode(request,mode==9?95:mode==10?97:96,&c,&op,&seq);assert(result==(mode==0));if(result)assert(op==3&&seq==42);else assert(!op&&!seq);return 0;
 }
 unsigned action=3,sequence=42;uint64_t expiry=1010000;struct imortal_receiver_principal *principal=&p;
 switch(mode){case 13:p.account[0]=0;break;case 14:p.agent[0]=' ';break;case 15:memset(p.session,'x',257);break;case 16:action=2;break;case 17:principal=NULL;break;case 18:expiry=0;break;case 19:action=4;principal=NULL;break;case 20:expiry=9007199254740992ULL;break;case 21:sequence=257;break;case 22:assert(!imortal_receiver_control_encode(3,42,expiry,&c,&p,NULL));return 0;case 23:p.device[0]=(char)255;break;}
 memset(reply,255,sizeof(reply));int result=imortal_receiver_control_encode(action,sequence,expiry,&c,principal,reply);assert(result==(mode==12));if(!result)for(unsigned i=0;i<sizeof(reply);i++)assert(!reply[i]);return 0;
}
