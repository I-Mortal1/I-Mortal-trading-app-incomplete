#include "control_bootstrap_v2.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static int denied(const uint8_t *data,size_t size){struct imortal_control_bootstrap_v2 out;memset(&out,0xa5,sizeof(out));int result=imortal_control_bootstrap_v2_decode(data,size,&out);if(!result){struct imortal_control_bootstrap_v2 zero={0};assert(!memcmp(&out,&zero,sizeof(out)));}return !result;}
int main(int argc,char **argv){
 assert(argc==2);uint8_t original[2529]={0},data[2529];FILE *f=fopen(argv[1],"rb");assert(f&&fread(original,1,2528,f)==2528&&fgetc(f)==EOF);assert(!fclose(f));
 struct imortal_control_bootstrap_v2 valid;assert(imortal_control_bootstrap_v2_decode(original,2528,&valid));assert(valid.base.startup_ms==1000&&valid.base.authorities[0].role==1&&valid.base.authorities[1].role==2&&valid.base.service_kinds[0]==1&&valid.base.service_kinds[1]==2);
 for(unsigned mode=0;mode<58;mode++){
  memcpy(data,original,sizeof(data));size_t size=2528;const uint8_t *input=data;
  switch(mode){
   case 0:break;case 1:size--;break;case 2:size++;break;case 3:data[0]^=1;break;case 4:data[12]=1;break;
   case 5:memset(data+16,0,32);break;case 6:data[8]=data[9]=data[10]=0;data[11]=249;break;case 7:data[10]=0x3a;data[11]=0x99;break;
   case 8:memcpy(data+48+16,data+48+256,32);break;case 9:memcpy(data+48+320,data+48+288,32);break;
   case 10:data[403]=0;break;case 11:data[407]=1;break;case 12:memset(data+408,0,4);break;case 13:memset(data+416,0,4);break;
   case 14:memset(data+432,0,8);break;case 15:memset(data+440,0,8);break;case 16:data[448]^=1;break;case 17:data[480]=1;break;
   case 18:memcpy(data+496+32,data+400+32,16);break;case 19:data[400+2*96+7]=3;break;
   case 20:data[883]=2;break;case 21:data[884]=1;break;case 22:memset(data+888,0,8);break;case 23:memset(data+888,255,8);break;
   case 24:data[896]^=1;break;case 25:data[928]^=1;break;case 26:data[1019]=1;break;
   case 27:memset(data+1168+27,0,64);break;case 28:data[1168+91]=1;break;case 29:memset(data+1168+96,0,2);break;
   case 30:data[1168+96]=2;data[1168+97]=0;break;case 31:data[1168+98+12]=0;break;case 32:data[1168+609]=1;break;
   case 33:data[1168+98]='h';break;case 34:memcpy(data+1024+16,data+880+16,32);memcpy(data+1024+48,data+880+48,91);break;
   case 35:memcpy(data+1792+96,data+1168+96,514);break;
   case 36:{unsigned n=(unsigned)data[1264]*256+data[1265];data[1168+98+n-1]='0';break;}
   case 37:memset(data+48,255,8);break;case 38:input=NULL;break;case 40:data[2419]=1;break;case 41:data[2423]=2;break;
   case 42:memset(data+2424,0,4);data[2427]=249;break;case 43:data[2426]=0x13;data[2427]=0x89;break;
   case 44:memset(data+2428,0,4);break;case 45:memset(data+2428,255,4);break;
   case 46:memset(data+2432,0,4);break;case 47:memset(data+2436,0,4);break;
   case 48:memset(data+2440,0,8);break;case 49:memset(data+2448,0,8);break;
   case 50:memset(data+2456,0,32);break;case 51:data[2488]=1;break;
   case 52:case 53:case 54:case 55:case 56:memcpy(data+2440,data+400+(mode-52)*96+32,16);break;
   case 57:memcpy(data,"IMCF0001",8);break;
   case 39:assert(!imortal_control_bootstrap_v2_decode(data,size,NULL));continue;
  }
  assert(denied(input,size)==(mode!=0));
 }
 for(size_t size=0;size<2528;size++)assert(denied(original,size));
 unsigned reserved=0;
 for(unsigned i=12;i<16;i++){memcpy(data,original,sizeof(data));data[i]=1;assert(denied(data,2528));reserved++;}
 for(unsigned c=0;c<5;c++)for(unsigned i=80;i<96;i++){memcpy(data,original,sizeof(data));data[400+c*96+i]=1;assert(denied(data,2528));reserved++;}
 for(unsigned c=0;c<2;c++)for(unsigned i=0;i<144;i++)if((i>=4&&i<8)||i>=139){memcpy(data,original,sizeof(data));data[880+c*144+i]=1;assert(denied(data,2528));reserved++;}
 for(unsigned c=0;c<2;c++)for(unsigned i=0;i<624;i++)if((i>=91&&i<96)||i>=610){memcpy(data,original,sizeof(data));data[1168+c*624+i]=1;assert(denied(data,2528));reserved++;}
 for(unsigned i=2488;i<2528;i++){memcpy(data,original,sizeof(data));data[i]=1;assert(denied(data,2528));reserved++;}
 assert(reserved==180);return 0;
}
